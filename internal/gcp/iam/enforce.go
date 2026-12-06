package iam

import (
	"context"
	"slices"
	"strings"
	"time"

	"cloud.google.com/go/iam/apiv1/iampb"
	"github.com/nrndev/pogi/internal/core"
	"github.com/nrndev/pogi/internal/gcp/gapi"
	"github.com/nrndev/pogi/internal/gcp/iamcond"
)

// IAM enforcement (pogi start --iam soft|strict): a request carrying an access token of a service
// account created in IAM, or of a user other than the default one, is checked against the IAM
// policies of the resource and of its project. Requests without such a token (none, the default
// credentials, pogi-token, an ID token) are never checked, recorded or denied.
//
// Bindings with a condition (request.time, resource.name, resource.type, resource.service; see package
// iamcond) count only while the condition holds.
//
// ponytail: deny policies, folder and organization policies and legacy members (projectOwner:) are not
// evaluated; a resource or project pogi cannot tell is allowed.

// defaultUser is who the OAuth endpoint's refresh tokens and authorization codes stand for.
const defaultUser = "user@example.com"

// policyService is a service that keeps IAM policies, such as Pub/Sub or Secret Manager.
type policyService interface {
	GetIamPolicy(context.Context, *iampb.GetIamPolicyRequest) (*iampb.Policy, error)
	SetIamPolicy(context.Context, *iampb.SetIamPolicyRequest) (*iampb.Policy, error)
}

func policies(hub *core.Hub, service string) policyService {
	p, _ := hub.Service(service).(policyService)
	return p
}

// member is the IAM member a bearer token stands for, "" when it is not one pogi checks.
func (s *Service) member(bearer string) string {
	t, ok := gapi.ParseAccessToken(bearer)
	switch {
	case !ok || t.Email == "" || t.Email == defaultUser:
		return ""
	case strings.HasSuffix(t.Email, ".gserviceaccount.com"):
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.st.Accounts[t.Email] == nil {
			return "" // a Google-managed or deleted account
		}
		return "serviceAccount:" + t.Email
	}
	return "user:" + t.Email
}

// authorize is the hub's Authorize hook for Google Cloud. It runs in every mode: off records the
// request and allows it.
func (s *Service) authorize(c *core.Ctx) *core.Error {
	member := s.member(c.Bearer)
	if member == "" || strings.HasSuffix(c.Op, "estIamPermissions") {
		return nil // TestIamPermissions needs no permission
	}
	c.Principal = member
	resource := resourceOf(c)
	perm, ok := Permission(c.Service, c.Op, resource)
	project := projectOf(c.Hub, c.Service, resource)
	if !ok || project == "" {
		s.record(call{member: member, service: c.Service, perm: c.Service + "/" + c.Op, verdict: "allowed", reason: "not modelled"})
		c.IAM = "allow " + c.Service + "/" + c.Op + " (not modelled)"
		return nil
	}
	resource = scoped(perm, resource)
	d := s.decide(member, c.Service, perm, resource, project, time.Now())
	allowed, why := d.Allowed, d.Reason
	verdict := "allowed"
	if !allowed {
		verdict = "denied"
	}
	s.record(call{member: member, service: c.Service, perm: perm, target: targetOf(c.Service, resource, project), sample: resource, project: project, verdict: verdict, reason: why})
	c.SetIAMScope(project) // the project's own mode applies, also when only the bucket named it
	if mode := c.IAMMode(); mode != "soft" && mode != "strict" {
		return nil // recorded only: the console turns it into bindings
	}
	if allowed {
		c.IAM = "allow " + perm
		return nil
	}
	c.IAM = "deny " + perm + ": " + why
	return core.Errorf(403, "PERMISSION_DENIED", "Permission '%s' denied on resource '//%s/%s' (or it may not exist).", perm, hostOf(c.Service), resource)
}

// scoped is the resource whose policy governs perm: creating X on a resource that names X is
// governed by X's parent.
func scoped(perm, resource string) string {
	p := strings.Split(perm, ".")
	if len(p) == 3 && p[2] == "create" && lastColl(resource) == p[1] && strings.Count(resource, "/") >= 3 {
		return resource[:strings.LastIndex(resource[:strings.LastIndex(resource, "/")], "/")]
	}
	return resource
}

// resourceOf is the resource name a request is about: the one gRPC found in the request message,
// else the one in the REST path (projects/p/topics/t:publish is projects/p/topics/t; a collection
// call such as projects/p/topics is about its parent, projects/p).
func resourceOf(c *core.Ctx) string {
	switch {
	case c.Resource != "":
		return c.Resource
	case c.Service == "gcs":
		if _, b, ok := strings.Cut(c.Path, "/storage/v1/b/"); ok {
			b, _, _ = strings.Cut(b, "/")
			return "projects/_/buckets/" + b
		}
		if b, _, _ := strings.Cut(strings.TrimPrefix(c.Path, "/"), "/"); b != "" && !strings.Contains(c.Path, "/storage/v1/") {
			return "projects/_/buckets/" + b // XML API, path style
		}
		return ""
	}
	_, p, ok := strings.Cut(c.Path, "/projects/")
	if !ok {
		return ""
	}
	seg := strings.Split("projects/"+p, "/")
	seg[len(seg)-1], _, _ = strings.Cut(seg[len(seg)-1], ":")
	return strings.Join(seg[:len(seg)&^1], "/")
}

// projectOf is the project a resource belongs to ("" when pogi cannot tell).
func projectOf(hub *core.Hub, service, resource string) string {
	seg := strings.Split(resource, "/")
	if len(seg) < 2 || seg[0] != "projects" {
		return ""
	}
	if seg[1] != "_" {
		return seg[1]
	}
	if b, ok := hub.Service(service).(interface{ BucketProject(string) string }); ok && len(seg) >= 4 {
		return b.BucketProject(seg[3])
	}
	return ""
}

// targetOf is where a binding that allows a call on resource belongs: the resource itself when it
// holds a policy, else the project.
func targetOf(service, resource, project string) string {
	seg := strings.Split(resource, "/")
	for n := len(seg) &^ 1; n >= 4; n -= 2 {
		if slices.Contains(policyColls(service), seg[n-2]) {
			return strings.Join(seg[:n], "/")
		}
	}
	return "projects/" + project
}

// policyAt is a policy and the resource that holds it.
type policyAt struct {
	resource string
	policy   *iampb.Policy
}

// policiesFor are the policies that apply to a resource: its own and those of the resources
// above it, then the project's.
func (s *Service) policiesFor(service, resource, project string) []policyAt {
	var out []policyAt
	get := func(svc, res string) {
		if ps := policies(s.hub, svc); ps != nil {
			if p, err := ps.GetIamPolicy(context.Background(), &iampb.GetIamPolicyRequest{Resource: res}); err == nil {
				out = append(out, policyAt{res, p})
			}
		}
	}
	if seg := strings.Split(resource, "/"); service == "gcs" {
		get(service, resource)
	} else {
		for n := 4; n <= len(seg); n += 2 {
			get(service, strings.Join(seg[:n], "/"))
		}
	}
	get("resourcemanager", "projects/"+project)
	return out
}

// Decision is the answer to "may this member do this": Allowed, and the binding that allowed it, or the
// reason it is not allowed. The 4c admin API shows it as the answer of a simulation.
type Decision struct {
	Allowed   bool   `json:"allowed"`
	Reason    string `json:"reason,omitempty"`    // why not, when it is not allowed
	Role      string `json:"role,omitempty"`      // the binding that allowed it: its role,
	Member    string `json:"member,omitempty"`    // the member in it (the caller, or allUsers),
	Condition string `json:"condition,omitempty"` // its condition expression, if it has one,
	Resource  string `json:"resource,omitempty"`  // and the resource whose policy holds it
}

// decide reports whether member holds perm on resource at a time, with the binding that decided. A binding
// with a condition counts only while the condition holds. authorize and Simulate both come here.
func (s *Service) decide(member, service, perm, resource, project string, at time.Time) Decision {
	attrs := attrsOf(service, resource, at)
	for _, pa := range s.policiesFor(service, resource, project) {
		for _, b := range pa.policy.Bindings {
			for _, m := range []string{member, "allAuthenticatedUsers", "allUsers"} {
				if slices.Contains(b.Members, m) && s.grants(b.Role, perm) && iamcond.Holds(b.Condition, attrs) {
					return Decision{Allowed: true, Role: b.Role, Member: m, Condition: b.GetCondition().GetExpression(), Resource: pa.resource}
				}
			}
		}
	}
	return Decision{Reason: member + " has no role that grants " + perm}
}

// attrsOf are the values an IAM condition reads for a call on resource.
func attrsOf(service, resource string, at time.Time) iamcond.Attrs {
	typ := "Resource"
	if n := lastColl(resource); n != "" {
		typ = strings.ToUpper(n[:1]) + n[1:]
		typ = strings.TrimSuffix(typ, "s")
		if strings.HasSuffix(n, "ies") {
			typ = strings.TrimSuffix(typ, "ie") + "y"
		}
	}
	h := hostOf(service)
	return iamcond.Attrs{Time: at, Name: resource, Type: h + "/" + typ, Service: h}
}

// hostOf is the Google API host of a pogi service, such as pubsub.googleapis.com.
func hostOf(service string) string {
	host := services[service].prefix
	switch host {
	case "datastore":
		host = "firestore"
	case "resourcemanager":
		host = "cloudresourcemanager"
	}
	return host + ".googleapis.com"
}

// grants reports whether a predefined or custom role includes the permission.
func (s *Service) grants(role, perm string) bool {
	if r := predefinedByName[role]; r != nil {
		_, ok := slices.BinarySearch(r.Perms, perm)
		return ok
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.st.Roles[role]
	return r != nil && !r.Deleted && slices.Contains(r.Perms, perm)
}
