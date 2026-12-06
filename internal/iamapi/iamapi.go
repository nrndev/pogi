// Package iamapi is the admin API of IAM, /_pogi/api/iam: one small interface over the three clouds, which
// `pogi iam`, the MCP tools and the console use. It adds no evaluator: simulate calls each cloud's own check,
// the one that enforcement uses. Core cannot import the cloud packages, so this package is mounted by pogi.go.
package iamapi

import (
	"cmp"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	aiam "github.com/nrndev/pogi/internal/aws/iam"
	"github.com/nrndev/pogi/internal/azure/entra"
	"github.com/nrndev/pogi/internal/azure/graph"
	"github.com/nrndev/pogi/internal/azure/rbac"
	"github.com/nrndev/pogi/internal/core"
	giam "github.com/nrndev/pogi/internal/gcp/iam"
	"google.golang.org/grpc/status"
)

var clouds = []string{core.AWS, core.GCP, core.Azure}

type api struct{ h *core.Hub }

// Handler serves /_pogi/api/iam and below.
func Handler(h *core.Hub) http.Handler {
	a, m := &api{h}, http.NewServeMux()
	m.HandleFunc("GET /_pogi/api/iam", a.mode)
	m.HandleFunc("PUT /_pogi/api/iam", a.setMode)
	m.HandleFunc("GET /_pogi/api/iam/identities", a.identities)
	m.HandleFunc("GET /_pogi/api/iam/access", a.access)
	m.HandleFunc("POST /_pogi/api/iam/simulate", a.simulate)
	m.HandleFunc("GET /_pogi/api/iam/decisions", a.decisions)
	m.HandleFunc("GET /_pogi/api/iam/policy", a.policy)
	m.HandleFunc("POST /_pogi/api/iam/policy/attach", a.attach)
	return m
}

func write(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, code int, format string, a ...any) {
	write(w, code, map[string]string{"error": fmt.Sprintf(format, a...)})
}

func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		fail(w, 400, "the body is not the JSON this call takes: %v", err)
		return false
	}
	return true
}

// ---- mode ----

type accountMode struct {
	Cloud   string `json:"cloud"`
	ID      string `json:"id"`
	Name    string `json:"name"`
	Status  string `json:"status"`
	IAM     string `json:"iam"`     // its own mode, or "default"
	IAMMode string `json:"iamMode"` // the mode that applies to it
}

func (a *api) mode(w http.ResponseWriter, r *http.Request) {
	out := []accountMode{}
	for _, c := range a.h.Accounts("") {
		out = append(out, accountMode{c.Cloud, c.ID, c.Name, c.Status, c.IAM, c.IAMMode})
	}
	write(w, 200, map[string]any{"mode": a.h.IAMMode(), "accounts": out})
}

func (a *api) setMode(w http.ResponseWriter, r *http.Request) {
	var in struct{ Mode string }
	if !readJSON(w, r, &in) {
		return
	}
	if !slices.Contains([]string{"off", "soft", "strict"}, in.Mode) {
		fail(w, 400, "mode must be off, soft or strict (an account's own mode is set with PATCH /_pogi/api/accounts/{id})")
		return
	}
	a.h.SetIAMMode(in.Mode)
	write(w, 200, map[string]string{"mode": in.Mode})
}

// ---- inputs ----

// cloudOf reads and checks ?cloud=. An empty one is allowed when optional.
func cloudOf(w http.ResponseWriter, v string, optional bool) (string, bool) {
	switch {
	case v == "" && optional, slices.Contains(clouds, v):
		return v, true
	case v == "":
		fail(w, 400, "cloud is required: aws, gcp or azure")
	default:
		fail(w, 400, "cloud must be aws, gcp or azure, not %q", v)
	}
	return "", false
}

// accountOf checks that an account, project or subscription exists (a closed one still does). With no cloud it
// finds the cloud the account is in. With no account and a cloud, def says whether the cloud's default is meant.
func (a *api) accountOf(w http.ResponseWriter, cloud, id string, def bool) (string, string, bool) {
	if id == "" && def {
		return cloud, core.DefaultAccountOf(cloud), true
	}
	if id == "" {
		return cloud, "", true
	}
	for _, c := range clouds {
		if cloud != "" && cloud != c {
			continue
		}
		for _, acc := range a.h.Accounts(c) {
			if strings.EqualFold(acc.ID, id) {
				return c, acc.ID, true
			}
		}
	}
	fail(w, 400, "account: no account, project or subscription %q (GET /_pogi/api/accounts lists them)", id)
	return "", "", false
}

// ---- identities ----

// Identity is one thing that can hold access.
type Identity struct {
	Cloud   string `json:"cloud"`
	Account string `json:"account,omitempty"` // "" for Google users and Azure directory objects: they are in no single account
	Kind    string `json:"kind"`              // user, role, group, serviceAccount, servicePrincipal, managedIdentity
	ID      string `json:"id"`                // AWS: the ARN. Google: user:EMAIL or serviceAccount:EMAIL. Azure: the object ID
	Name    string `json:"name"`
	Created string `json:"created,omitempty"` // RFC 3339; Google keeps no creation time
	// FirstParty marks one of Microsoft's own Azure applications, which cannot be deleted.
	FirstParty bool `json:"firstParty,omitempty"`
}

// stamp is a time as RFC 3339, or "" for the zero time.
func stamp(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func (a *api) list(cloud string) []Identity {
	var out []Identity
	switch cloud {
	case core.AWS:
		if s, _ := a.h.Service("iam").(*aiam.Service); s != nil {
			for _, i := range s.Identities() {
				out = append(out, Identity{cloud, i.Account, i.Kind, i.ARN, i.Name, stamp(i.Created), false})
			}
		}
	case core.GCP:
		if s, _ := a.h.Service("gcpiam").(*giam.Service); s != nil {
			for _, i := range s.Identities() {
				out = append(out, Identity{cloud, i.Project, i.Kind, i.Member, i.Name, "", false})
			}
		}
	case core.Azure:
		if s, _ := a.h.Service("graph").(*graph.Service); s != nil {
			for _, i := range s.Identities() {
				out = append(out, Identity{cloud, "", i.Kind, i.OID, i.Name, stamp(i.Created), i.FirstParty})
			}
		}
		if s, _ := a.h.Service("entra").(*entra.Service); s != nil {
			for _, i := range s.ManagedIdentities() {
				out = append(out, Identity{cloud, i.Subscription, "managedIdentity", i.OID, i.Name, "", false})
			}
		}
	}
	return out
}

func (a *api) identities(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	cloud, ok := cloudOf(w, q.Get("cloud"), true)
	if !ok {
		return
	}
	cloud, account, ok := a.accountOf(w, cloud, q.Get("account"), false)
	if !ok {
		return
	}
	out := []Identity{}
	for _, c := range clouds {
		if cloud != "" && cloud != c {
			continue
		}
		for _, i := range a.list(c) {
			if account == "" || i.Account == "" || strings.EqualFold(i.Account, account) {
				out = append(out, i)
			}
		}
	}
	write(w, 200, map[string]any{"identities": out})
}

// identityOf finds the identity a call names in the cloud's account. Azure and Google also take the name.
func (a *api) identityOf(w http.ResponseWriter, cloud, account, id string) (Identity, bool) {
	if id == "" {
		fail(w, 400, "identity is required (GET /_pogi/api/iam/identities lists them)")
		return Identity{}, false
	}
	for _, i := range a.list(cloud) {
		named := cloud != core.AWS && (strings.EqualFold(i.Name, id) || cloud == core.GCP && strings.EqualFold(i.Name, strings.TrimPrefix(strings.TrimPrefix(id, "user:"), "serviceAccount:")))
		if (i.ID == id || named || cloud == core.Azure && strings.EqualFold(i.ID, id)) && (i.Account == "" || strings.EqualFold(i.Account, account)) {
			return i, true
		}
	}
	fail(w, 400, "identity: no %s identity %q in account %s (GET /_pogi/api/iam/identities?cloud=%s&account=%s lists them)", cloud, id, account, cloud, account)
	return Identity{}, false
}

// target reads cloud, account and identity of a call that is about one identity.
func (a *api) target(w http.ResponseWriter, cloud, account, id string) (Identity, string, bool) {
	cloud, ok := cloudOf(w, cloud, false)
	if !ok {
		return Identity{}, "", false
	}
	cloud, account, ok = a.accountOf(w, cloud, account, true)
	if !ok {
		return Identity{}, "", false
	}
	who, ok := a.identityOf(w, cloud, account, id)
	return who, account, ok
}

// ---- access ----

// Grant is one thing an identity holds. Kind is managed, inline or boundary (AWS policies), binding (a Google
// role binding) or assignment (an Azure role assignment).
type Grant struct {
	Kind      string `json:"kind"`
	Name      string `json:"name"`                // the policy or the role
	Scope     string `json:"scope,omitempty"`     // where a binding or assignment applies
	Via       string `json:"via,omitempty"`       // the group it comes through
	Condition string `json:"condition,omitempty"` // a Google binding's condition
	ID        string `json:"id,omitempty"`        // an AWS managed policy's ARN, or an Azure role assignment's ID
}

func (a *api) access(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	who, account, ok := a.target(w, q.Get("cloud"), q.Get("account"), q.Get("identity"))
	if !ok {
		return
	}
	grants := []Grant{}
	switch who.Cloud {
	case core.AWS:
		s, _ := a.h.Service("iam").(*aiam.Service)
		held, _ := s.Access(who.ID)
		for _, g := range held {
			grants = append(grants, Grant{Kind: g.Kind, Name: g.Name, Via: g.Via, ID: g.Arn})
		}
	case core.GCP:
		s, _ := a.h.Service("gcpiam").(*giam.Service)
		for _, g := range s.Access(who.ID, account) {
			grants = append(grants, Grant{Kind: "binding", Name: g.Role, Scope: g.Resource, Condition: g.Condition})
		}
	case core.Azure:
		held, err := rbac.Access(a.h, who.ID)
		if err != nil {
			fail(w, 501, "%v", err)
			return
		}
		for _, g := range held {
			if inSubscription(g.Scope, account) {
				grants = append(grants, Grant{Kind: "assignment", Name: g.Role, Scope: g.Scope, Via: g.Via, ID: g.ID})
			}
		}
	}
	write(w, 200, map[string]any{"cloud": who.Cloud, "account": account, "identity": who.ID, "name": who.Name, "grants": grants})
}

// inSubscription says whether a scope is in the subscription, or above it (the root and management groups).
func inSubscription(scope, sub string) bool {
	s := strings.ToLower(strings.TrimRight(scope, "/"))
	return !strings.HasPrefix(s, "/subscriptions/") || s == "/subscriptions/"+strings.ToLower(sub) || strings.HasPrefix(s, "/subscriptions/"+strings.ToLower(sub)+"/")
}

// ---- simulate ----

const maxContext = 20

func (a *api) simulate(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Cloud, Account, Identity, Action, Resource string
		Context                                    map[string]string
	}
	if !readJSON(w, r, &in) {
		return
	}
	switch {
	case strings.TrimSpace(in.Action) == "":
		fail(w, 400, "action is required%s", map[string]string{core.AWS: ", such as sqs:SendMessage", core.GCP: ", a permission such as pubsub.topics.publish", core.Azure: ", such as Microsoft.Storage/storageAccounts/read"}[in.Cloud])
		return
	case len(in.Context) > maxContext:
		fail(w, 400, "context: at most %d keys", maxContext)
		return
	}
	who, account, ok := a.target(w, in.Cloud, in.Account, in.Identity)
	if !ok {
		return
	}
	out := map[string]any{"cloud": who.Cloud, "account": account, "identity": who.ID, "action": in.Action, "resource": in.Resource}
	var allowed bool
	var reason, by, via, kind string
	switch who.Cloud {
	case core.AWS:
		s, _ := a.h.Service("iam").(*aiam.Service)
		if who.Kind == "group" {
			fail(w, 400, "identity: a group makes no requests: simulate one of its users")
			return
		}
		d := s.Explain(a.h, aiam.Query{Principal: who.ID, Action: in.Action, Resource: in.Resource, Keys: in.Context})
		allowed, reason, by, kind = d.Decision == "allowed", d.Reason, d.By, d.Decision
	case core.GCP:
		s, _ := a.h.Service("gcpiam").(*giam.Service)
		var at time.Time
		for k, v := range in.Context {
			if k != "time" {
				fail(w, 400, "context: Google Cloud takes the key time (RFC 3339), not %q", k)
				return
			}
			var err error
			if at, err = time.Parse(time.RFC3339, v); err != nil {
				fail(w, 400, "context: time must be RFC 3339, such as 2026-12-04T09:00:00Z")
				return
			}
		}
		if p := strings.Split(in.Resource, "/"); len(p) < 2 || p[0] != "projects" || p[1] != "_" && p[1] != account {
			fail(w, 400, "resource: name a resource of project %s, such as projects/%s/topics/orders", account, account)
			return
		}
		d, err := s.Simulate(r.Context(), who.ID, in.Action, in.Resource, at)
		if err != nil {
			fail(w, 400, "%s", status.Convert(err).Message())
			return
		}
		allowed, reason = d.Allowed, cmp.Or(d.Reason, "the request is allowed")
		if allowed {
			by = "the binding of role `" + d.Role + "` to " + d.Member + " on " + d.Resource
			if d.Condition != "" {
				by += ", with the condition `" + d.Condition + "`"
			}
		}
	case core.Azure:
		var data bool
		for k, v := range in.Context {
			b, err := strconv.ParseBool(v)
			if k != "data" || err != nil {
				fail(w, 400, "context: Azure takes only data=true or data=false (a data action), not %s=%s", k, v)
				return
			}
			data = b
		}
		if !strings.HasPrefix(in.Resource, "/") || !inSubscription(in.Resource, account) || strings.EqualFold(in.Resource, "/") {
			fail(w, 400, "resource: give a resource ID in subscription %s, such as /subscriptions/%s/resourceGroups/NAME", account, account)
			return
		}
		d, err := rbac.Simulate(a.h, who.ID, in.Action, in.Resource, data)
		if err != nil {
			fail(w, 400, "%v", err)
			return
		}
		allowed, reason, via = d.Allowed, d.Reason, d.Via
		if allowed {
			by = "the assignment of role `" + d.Role + "` at " + d.RoleScope
			if via != "" {
				by += ", through group " + via
			}
		}
	}
	out["decision"] = map[bool]string{true: "allowed", false: "denied"}[allowed]
	out["reason"], out["by"] = reason, by
	if via != "" {
		out["via"] = via
	}
	if kind != "" && !allowed {
		out["kind"] = kind // AWS: explicitDeny or implicitDeny
	}
	write(w, 200, out)
}

// ---- decisions ----

const maxLimit = 1000

type decisionRow struct {
	ID        int64     `json:"id"`
	Time      time.Time `json:"time"`
	Cloud     string    `json:"cloud"`
	Account   string    `json:"account,omitempty"`
	Service   string    `json:"service"`
	Op        string    `json:"op"`
	Principal string    `json:"principal,omitempty"`
	Status    int       `json:"status"`
	Decision  string    `json:"decision"` // allow or deny: in soft mode a deny is only logged
	Detail    string    `json:"detail"`
}

func (a *api) decisions(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	cloud, ok := cloudOf(w, q.Get("cloud"), true)
	if !ok {
		return
	}
	cloud, account, ok := a.accountOf(w, cloud, q.Get("account"), false)
	if !ok {
		return
	}
	limit := 50
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > maxLimit {
			fail(w, 400, "limit must be a number from 1 to %d", maxLimit)
			return
		}
		limit = n
	}
	out := []decisionRow{}
	for _, e := range slices.Backward(a.h.Requests.Query(0, 0, "", "", false)) {
		if len(out) == limit {
			break
		}
		if e.IAM == "" || cloud != "" && e.Cloud != cloud || account != "" && !strings.EqualFold(e.IAMAccount, account) {
			continue
		}
		d, _, _ := strings.Cut(e.IAM, " ")
		out = append(out, decisionRow{e.ID, e.Time, e.Cloud, e.IAMAccount, e.Service, e.Op, e.Principal, e.Status, d, e.IAM})
	}
	res := map[string]any{"mode": a.h.IAMMode(), "decisions": out}
	if m := a.h.IAMMode(); m != "soft" && m != "strict" {
		res["note"] = "the default mode is off: only accounts with their own soft or strict mode log decisions"
	}
	write(w, 200, res)
}
