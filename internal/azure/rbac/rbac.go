// Package rbac is Azure role-based access control for pogi: with `pogi start --iam soft|strict`
// every request carrying a bearer token of a service principal or managed identity that the user
// created is checked against its role assignments (a role definition's actions and notActions for
// Resource Manager calls, dataActions and notDataActions for the data plane). pogi's default
// credentials, requests without a token, and shared-key or SAS requests are never checked.
//
// A group's role assignments count for its members, nested groups included.
//
// ponytail: no deny assignments, no ABAC conditions, no management groups,
// and a custom role with several permission blocks reads as their union.
package rbac

import (
	"cmp"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"

	"github.com/nrndev/pogi/internal/azure/arm"
	"github.com/nrndev/pogi/internal/azure/entra"
	"github.com/nrndev/pogi/internal/core"
)

// Service is the Azure authorizer.
type Service struct {
	h    *core.Hub
	mu   sync.Mutex
	rec  map[string]*Principal
	prev map[string]map[string]any // role ID -> the custom definition an attach replaced
}

// services are the authorizers by hub: rbac is no service of its own, it comes up with Entra ID.
var services sync.Map

// New creates the authorizer and makes it the hub's Azure authorizer.
func New(h *core.Hub) *Service {
	s := &Service{h: h, prev: map[string]map[string]any{}}
	h.Authorize[core.Azure] = s.authorize
	services.Store(h, s)
	return s
}

func (s *Service) arm() *arm.Service {
	a, _ := s.h.Service("arm").(*arm.Service)
	return a
}

// authorize is the hub's Authorize hook. It runs in every mode: off records the request and allows it.
func (s *Service) authorize(c *core.Ctx) *core.Error {
	who, ok := entra.CallerOf(s.h, "Bearer "+c.Bearer)
	if !ok || who.Default || s.arm() == nil {
		return nil
	}
	a, ok := s.actionOf(c)
	if !ok || (!entra.Known(s.h, who) && !s.assigned(who.OID)) {
		return nil
	}
	c.Principal = who.OID
	verdict, reason := s.decide(who.OID, a)
	s.record(who, a, verdict, reason)
	if id, ok := arm.ParseID(a.Scope); ok && id.Subscription != "" {
		c.SetIAMScope(strings.ToLower(id.Subscription)) // the subscription's own mode applies
	}
	if mode := c.IAMMode(); mode != "soft" && mode != "strict" {
		return nil // recorded only: the console turns it into a role
	}
	if verdict == "allowed" {
		c.IAM = "allow " + a.Name
		return nil
	}
	c.IAM = "deny " + a.Name + ": " + reason
	code, msg := "AuthorizationFailed", "The client '"+who.OID+"' with object id '"+who.OID+"' does not have authorization to perform action '"+a.Name+
		"' over scope '"+a.Scope+"' or the scope is invalid. If access was recently granted, please refresh your credentials."
	switch c.Service {
	case "azblob", "azqueue", "aztable":
		code, msg = "AuthorizationPermissionMismatch", "This request is not authorized to perform this operation using this permission."
	case "keyvault":
		code, msg = "Forbidden", "Caller is not authorized to perform action on resource. Action: '"+a.Name+"'; Principal: "+who.OID+"; "+reason
	case "servicebus":
		msg = "Unauthorized access. '" + strings.TrimPrefix(a.Name, "Microsoft.ServiceBus/namespaces/messages/") + "' claim(s) are required to perform this operation. Resource: '" + a.Scope + "'."
	}
	return core.Errorf(http.StatusForbidden, code, "%s", msg)
}

// decide applies the principal's role assignments to one action: allowed or implicitDeny.
func (s *Service) decide(oid string, a act) (string, string) {
	d := s.decideBy(oid, a)
	if d.Allowed {
		return "allowed", d.Reason
	}
	return "implicitDeny", d.Reason
}

// Decision is the answer to "may this principal do this action over this scope": Allowed, and the role
// assignment that allowed it (its role, the scope it was made at, and the group it came through, if any), or the
// reason it is not allowed. The 4c admin API shows it as the answer of a simulation.
type Decision struct {
	Allowed   bool   `json:"allowed"`
	Reason    string `json:"reason"`
	Role      string `json:"role,omitempty"`      // the role's name
	RoleScope string `json:"roleScope,omitempty"` // where the assignment was made
	Via       string `json:"via,omitempty"`       // the object ID of the group it came through; empty when it was made to the principal
}

// decideBy is decide with the assignment that decided. authorize, the recorder and Simulate all come here.
func (s *Service) decideBy(oid string, a act) Decision {
	for _, g := range s.grantsFor(oid, a.Scope) {
		r := g.role
		allow, not := r.Actions, r.NotActions
		if a.Data {
			allow, not = r.Data, r.NotData
		}
		if matchAny(allow, a.Name) && !matchAny(not, a.Name) {
			why := "role " + r.Name
			if g.via != "" {
				why += " through group " + g.via
			}
			return Decision{Allowed: true, Reason: why, Role: r.Name, RoleScope: cmp.Or(g.scope, "/"), Via: g.via}
		}
	}
	return Decision{Reason: "no role assignment at " + a.Scope + " allows " + a.Name}
}

// Simulate answers "would the principal (an object ID) be allowed the action over the scope", whatever the
// mode, with the assignment that decided. data says the action is a data action. It uses the same check as a
// real call, so a group's assignments count.
func Simulate(hub *core.Hub, principal, action, scope string, data bool) (Decision, error) {
	s := service(hub)
	switch {
	case s == nil || s.arm() == nil:
		return Decision{}, errors.New("Azure role-based access control is off: the arm service is not running")
	case principal == "" || action == "":
		return Decision{}, errors.New("a principal (an object ID) and an action are needed")
	case !strings.HasPrefix(scope, "/"):
		return Decision{}, fmt.Errorf("scope %q must be a resource ID such as /subscriptions/ID/resourceGroups/NAME", scope)
	}
	return s.decideBy(principal, act{action, data, scope}), nil
}

// assignment is a role assignment: where, to whom, which role.
type assignment struct{ scope, principal, role, id string }

const assignMarker = "/providers/microsoft.authorization/roleassignments/"

func (s *Service) assignments() []assignment {
	var out []assignment
	for _, d := range s.arm().Generic("Microsoft.Authorization/roleAssignments") {
		id, _ := d["id"].(string)
		p, _ := d["properties"].(map[string]any)
		i := strings.Index(strings.ToLower(id), assignMarker)
		def, _ := p["roleDefinitionId"].(string)
		who, _ := p["principalId"].(string)
		if i >= 0 && who != "" {
			out = append(out, assignment{cmp.Or(id[:i], "/"), who, def[strings.LastIndexByte(def, '/')+1:], id})
		}
	}
	return out
}

// principals are the object IDs a principal's assignments can name: its own, then those of the groups it is in,
// nested groups included, each with the group it came through ("" for its own).
func (s *Service) principals(oid string) map[string]string {
	out := map[string]string{strings.ToLower(oid): ""}
	if g, ok := s.h.Service("graph").(interface{ GroupsOf(string) []string }); ok {
		for _, id := range g.GroupsOf(oid) {
			out[strings.ToLower(id)] = id
		}
	}
	return out
}

// assigned reports whether the principal, or a group it is in, holds any role assignment.
func (s *Service) assigned(oid string) bool {
	who := s.principals(oid)
	for _, a := range s.assignments() {
		if _, ok := who[strings.ToLower(a.principal)]; ok {
			return true
		}
	}
	return false
}

// grant is a role the principal holds over a scope, where it was assigned, and the group it came through.
type grant struct {
	role       arm.Role
	scope, via string
}

// grantsFor are the roles the principal holds over a scope: assigned there or at an ancestor, to the principal
// or to a group it is in. Its own assignments come first.
func (s *Service) grantsFor(oid, scope string) []grant {
	who := s.principals(oid)
	var own, viaGroup []grant
	for _, a := range s.assignments() {
		via, ok := who[strings.ToLower(a.principal)]
		if !ok || !covers(a.scope, scope) {
			continue
		}
		if r, ok := s.arm().Role(a.role); ok {
			if via == "" {
				own = append(own, grant{r, a.scope, ""})
			} else {
				viaGroup = append(viaGroup, grant{r, a.scope, via})
			}
		}
	}
	return append(own, viaGroup...)
}

// covers reports whether an assignment at scope reaches resource.
func covers(scope, resource string) bool {
	scope, resource = strings.TrimRight(strings.ToLower(scope), "/"), strings.ToLower(resource)
	return scope == "" || resource == scope || strings.HasPrefix(resource, scope+"/")
}

func matchAny(patterns []string, action string) bool {
	for _, p := range patterns {
		if glob(p, action) {
			return true
		}
	}
	return false
}

// glob matches an action against a pattern in which * stands for any text, ignoring case.
func glob(pattern, s string) bool {
	parts := strings.Split(strings.ToLower(pattern), "*")
	s = strings.ToLower(s)
	if len(parts) == 1 {
		return parts[0] == s
	}
	if !strings.HasPrefix(s, parts[0]) {
		return false
	}
	s = s[len(parts[0]):]
	for _, p := range parts[1 : len(parts)-1] {
		i := strings.Index(s, p)
		if i < 0 {
			return false
		}
		s = s[i+len(p):]
	}
	return strings.HasSuffix(s, parts[len(parts)-1])
}

// Held is a role a principal holds: where it was assigned, and the group it came through ("" when made
// to the principal itself).
type Held struct{ Role, Scope, Via, ID string }

// Access lists the role assignments that reach a principal: its own, then those of the groups it is in.
func Access(hub *core.Hub, oid string) ([]Held, error) {
	s := service(hub)
	if s == nil || s.arm() == nil {
		return nil, errors.New("Azure role-based access control is off: the arm service is not running")
	}
	who := s.principals(oid)
	var own, viaGroup []Held
	for _, a := range s.assignments() {
		via, ok := who[strings.ToLower(a.principal)]
		if !ok {
			continue
		}
		name := a.role
		if r, ok := s.arm().Role(a.role); ok {
			name = r.Name
		}
		if via == "" {
			own = append(own, Held{name, a.scope, "", a.id})
		} else {
			viaGroup = append(viaGroup, Held{name, a.scope, via, a.id})
		}
	}
	return append(own, viaGroup...), nil
}
