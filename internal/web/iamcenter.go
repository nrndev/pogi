package web

// The IAM center: one page per cloud at /_pogi/iam with five tabs (?tab=): Identities, Access, Simulate,
// Decisions, and Record and generate (the older recorder pages in iam.go, iam_gcp.go and iam_azure.go).
// Every tab is rendered on the server and follows the console's account scope. The reads call the IAM admin
// API (internal/iamapi) in process; the writes are in iamcenter_write.go.

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
	"github.com/nrndev/pogi/internal/iamapi"
)

type iamTab struct{ ID, Label string }

var iamTabs = []iamTab{{"identities", "Identities"}, {"access", "Access"}, {"simulate", "Simulate"}, {"decisions", "Decisions"}, {"generate", "Record and generate"}}

// iamTabOf is the tab a request asks for. The recorder's own links and forms (?principal=, ?fmt=, ?role=,
// ?attached=) name no tab: they mean Record and generate.
func iamTabOf(r *http.Request) string {
	q := r.URL.Query()
	t := q.Get("tab")
	if t == "" && (q.Has("principal") || q.Has("fmt") || q.Has("role") || q.Has("attached")) {
		return "generate"
	}
	if slices.ContainsFunc(iamTabs, func(x iamTab) bool { return x.ID == t }) {
		return t
	}
	return "identities"
}

func init() {
	iamRouteFuncs = append(iamRouteFuncs, func(ui *UI, m *http.ServeMux) {
		ui.pages["iam-center"] = template.Must(template.Must(shell().Clone()).ParseFS(files, "templates/iam-center.html", "templates/iam-common.html"))
		m.HandleFunc("GET /_pogi/iam/identity", ui.iamBackToIdentities)
		m.HandleFunc("POST /_pogi/iam/identity", ui.iamIdentityPost)
		m.HandleFunc("POST /_pogi/iam/grant", ui.iamGrantPost)
	})
}

// iamAPI runs one call of the IAM admin API inside this process, as the MCP tools do, so the page and the API
// say the same thing. A refusal comes back as an error with the API's message.
func (ui *UI) iamAPI(method, path string, body, out any) error {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	w := httptest.NewRecorder()
	iamapi.Handler(ui.hub).ServeHTTP(w, httptest.NewRequest(method, "/_pogi/api/iam"+path, rd))
	if w.Code >= 300 {
		var e struct{ Error string }
		json.Unmarshal(w.Body.Bytes(), &e)
		return errors.New(cmp.Or(e.Error, http.StatusText(w.Code)))
	}
	return json.Unmarshal(w.Body.Bytes(), out)
}

// iamScoped is the console's account, project or subscription for a cloud: "" when the scope says "all".
func (ui *UI) iamScoped(r *http.Request, cloud string) string {
	s := ui.scope(r)
	id := map[string]string{core.AWS: s.Account, core.GCP: s.Project, core.Azure: s.Subscription}[cloud]
	if id == all {
		return ""
	}
	return id
}

// iamTarget is where a write goes: the scoped account, or the cloud's default when the scope says "all".
func (ui *UI) iamTarget(r *http.Request, cloud string) string {
	return cmp.Or(ui.iamScoped(r, cloud), core.DefaultAccountOf(cloud))
}

var iamKinds = map[string]string{"user": "User", "role": "Role", "group": "Group", "serviceAccount": "Service account",
	"servicePrincipal": "Service principal", "managedIdentity": "Managed identity"}

var iamNouns = map[string]string{core.AWS: "account", core.GCP: "project", core.Azure: "subscription"}

type iamIdent struct {
	iamapi.Identity
	KindName, When, Vals, Confirm string
	Picked                        bool
	CanDelete                     bool
}

type iamKey struct{ ID, Label, Status, When, Vals, Confirm string }

type iamLine struct{ Label, Value string }

// iamSecret is what a create made that is shown once: the page that answers the POST carries it, and no
// URL, log line or later page does.
type iamSecret struct {
	Title, Note string
	Lines       []iamLine
}

type iamSim struct {
	Err, Decision, Reason, By, Kind, Via string
}

type iamDecision struct {
	When, Account, Service, Op, Principal, Who, Verdict, Detail string
	Status                                                      int
}

type iamCenterData struct {
	iamHead
	Noun, Account, Target string
	Idents                []iamIdent
	Picked                *iamIdent
	Keys                  []iamKey
	Members               []iamKey
	Candidates            []iamIdent
	Secret                *iamSecret
	TrustDoc              string
	// access
	Who      string
	Grants   []iamapi.Grant
	GrantRow []iamGrantRow
	Roles    []string
	// simulate
	Action, Resource, Ctx, Time string
	Data                        bool
	Sim                         *iamSim
	Hint                        string
	// decisions
	Decisions    []iamDecision
	Page         int
	Newer, Older int
	Note         string
}

type iamGrantRow struct {
	iamapi.Grant
	Vals, Confirm string
	CanDetach     bool
}

// nameOf is the name of an identity of the page by its ID (the ID itself when it is not there).
func (d *iamCenterData) nameOf(id string) string {
	if i := slices.IndexFunc(d.Idents, func(x iamIdent) bool { return strings.EqualFold(x.ID, id) }); i >= 0 {
		return d.Idents[i].Name
	}
	return id
}

func iamWhen(s string) string {
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.Local().Format("2006-01-02 15:04")
	}
	return ""
}

func jsonVals(m map[string]string) string {
	b, _ := json.Marshal(m)
	return string(b)
}

// iamIdents lists the identities of the scoped account (all of them with "all"), in the order the API gives.
func (ui *UI) iamIdents(r *http.Request, cloud string) ([]iamIdent, error) {
	q := url.Values{"cloud": {cloud}}
	if a := ui.iamScoped(r, cloud); a != "" {
		q.Set("account", a)
	}
	var out struct{ Identities []iamapi.Identity }
	if err := ui.iamAPI("GET", "/identities?"+q.Encode(), nil, &out); err != nil {
		return nil, err
	}
	var rows []iamIdent
	for _, i := range out.Identities {
		row := iamIdent{Identity: i, KindName: iamKinds[i.Kind], When: iamWhen(i.Created), CanDelete: i.Kind != "managedIdentity" && !i.FirstParty}
		row.Vals = jsonVals(map[string]string{"c": cloud, "op": "delete", "id": i.ID})
		row.Confirm = fmt.Sprintf("Delete %s %s? Its keys and secrets go with it. This can't be undone.", strings.ToLower(row.KindName), i.Name)
		rows = append(rows, row)
	}
	return rows, nil
}

// iamCenter draws the four tabs that are not the recorder. secret is what a create just made, if anything.
func (ui *UI) iamCenter(w http.ResponseWriter, r *http.Request, head iamHead, secret *iamSecret) {
	q := r.URL.Query()
	cloud := head.View
	head.Sub = "Who exists, what each holds, what a request would get, and what pogi decided."
	d := iamCenterData{iamHead: head, Noun: iamNouns[cloud], Account: ui.iamScoped(r, cloud), Target: ui.iamTarget(r, cloud), Secret: secret}
	var err error
	if d.Idents, err = ui.iamIdents(r, cloud); err != nil {
		d.Hint = err.Error()
	}
	pick := q.Get("identity")
	if pick == "" && head.Tab != "identities" && len(d.Idents) > 0 {
		pick = d.Idents[0].ID
	}
	for i := range d.Idents {
		if d.Idents[i].ID == pick {
			d.Idents[i].Picked, d.Picked = true, &d.Idents[i]
		}
	}
	d.Who = pick
	switch head.Tab {
	case "identities":
		ui.iamIdentityDetail(r, &d)
	case "access":
		ui.iamAccessTab(r, &d)
	case "simulate":
		ui.iamSimulateTab(r, &d)
	case "decisions":
		ui.iamDecisionsTab(r, &d)
	}
	if secret != nil {
		w.Header().Set("Cache-Control", "no-store")
	}
	ui.render(w, r, "iam-center", "IAM", "iam", d)
}

// ---- access ----

func (ui *UI) iamAccessTab(r *http.Request, d *iamCenterData) {
	if d.Picked == nil {
		return
	}
	q := url.Values{"cloud": {d.View}, "identity": {d.Who}, "account": {d.Target}}
	var out struct{ Grants []iamapi.Grant }
	if err := ui.iamAPI("GET", "/access?"+q.Encode(), nil, &out); err != nil {
		d.Hint = err.Error()
		return
	}
	for _, g := range out.Grants {
		row := iamGrantRow{Grant: g}
		switch d.View {
		case core.AWS:
			row.CanDetach = g.Kind == "managed" && g.Via == ""
			row.Confirm = "Detach " + g.Name + " from " + d.Picked.Name + "?"
		case core.GCP:
			row.CanDetach = true
			row.Confirm = "Remove " + d.Picked.Name + " from the binding of " + g.Name + " on " + g.Scope + "?"
		case core.Azure:
			row.CanDetach = g.Via == "" && g.ID != ""
			row.Confirm = "Remove the assignment of " + g.Name + " at " + g.Scope + "?"
		}
		if g.Via != "" && d.View == core.Azure {
			row.Via = d.nameOf(g.Via)
		}
		row.Vals = jsonVals(map[string]string{"c": d.View, "op": "detach", "id": d.Who, "role": g.Name, "scope": g.Scope, "arn": g.ID, "condition": g.Condition})
		d.GrantRow = append(d.GrantRow, row)
	}
	d.Roles = ui.iamRoleChoices(d.View, d.Target)
}

// ---- simulate ----

func (ui *UI) iamSimulateTab(r *http.Request, d *iamCenterData) {
	q := r.URL.Query()
	d.Action, d.Resource, d.Ctx, d.Time, d.Data = strings.TrimSpace(q.Get("action")), strings.TrimSpace(q.Get("resource")), q.Get("ctx"), strings.TrimSpace(q.Get("time")), q.Get("data") != ""
	if d.Picked == nil || d.Action == "" {
		return // the form, with nothing asked yet
	}
	ctx := map[string]string{}
	switch d.View {
	case core.AWS:
		for _, line := range strings.Split(d.Ctx, "\n") {
			if line = strings.TrimSpace(line); line == "" {
				continue
			}
			k, v, ok := strings.Cut(line, "=")
			if !ok || strings.TrimSpace(k) == "" {
				d.Sim = &iamSim{Err: fmt.Sprintf("context: %q is not key=value, such as aws:SourceIp=10.0.0.1", line)}
				return
			}
			ctx[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	case core.GCP:
		if d.Time != "" {
			ctx["time"] = d.Time
		}
	case core.Azure:
		if d.Data {
			ctx["data"] = "true"
		}
	}
	in := map[string]any{"cloud": d.View, "account": d.Target, "identity": d.Who, "action": d.Action, "resource": d.Resource, "context": ctx}
	var out iamSim
	var raw struct {
		Decision, Reason, By, Kind, Via string
	}
	if err := ui.iamAPI("POST", "/simulate", in, &raw); err != nil {
		d.Sim = &iamSim{Err: err.Error()}
		return
	}
	out = iamSim{Decision: raw.Decision, Reason: raw.Reason, By: raw.By, Kind: raw.Kind}
	if raw.Via != "" { // the API names a group by its object ID: say its name
		out.Via, out.By = d.nameOf(raw.Via), strings.ReplaceAll(raw.By, raw.Via, d.nameOf(raw.Via))
	}
	d.Sim = &out
}

// ---- decisions ----

const iamPageSize = 25

// iamDecisionsTab shows the allow and would-deny log of the scoped account, newest first. The API has no
// offset, so a page asks for everything up to its own end: at most 1000 entries, 40 pages.
func (ui *UI) iamDecisionsTab(r *http.Request, d *iamCenterData) {
	page := 1
	fmt.Sscanf(r.URL.Query().Get("page"), "%d", &page)
	page = max(1, min(page, 1000/iamPageSize))
	q := url.Values{"cloud": {d.View}, "limit": {fmt.Sprint(min(page*iamPageSize+1, 1000))}}
	if d.Account != "" {
		q.Set("account", d.Account)
	}
	var out struct {
		Mode, Note string
		Decisions  []struct {
			Time                                              time.Time
			Account, Service, Op, Principal, Decision, Detail string
			Status                                            int
		}
	}
	if err := ui.iamAPI("GET", "/decisions?"+q.Encode(), nil, &out); err != nil {
		d.Hint = err.Error()
		return
	}
	d.Note, d.Page = out.Note, page
	rows := out.Decisions
	start := min((page-1)*iamPageSize, len(rows))
	end := min(start+iamPageSize, len(rows))
	if len(rows) > end && page < 1000/iamPageSize {
		d.Older = page + 1
	}
	if page > 1 {
		d.Newer = page - 1
	}
	for _, e := range rows[start:end] {
		who := e.Principal
		if _, _, _, res, ok := core.ParseARN(who); ok { // an AWS ARN: "user/ci" says enough, the full ARN is in the tooltip
			who = res
		}
		d.Decisions = append(d.Decisions, iamDecision{e.Time.Local().Format("2006-01-02 15:04:05"), e.Account, e.Service, e.Op, e.Principal, who, e.Decision, e.Detail, e.Status})
	}
}

func (ui *UI) iamBackToIdentities(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/_pogi/iam?tab=identities", http.StatusSeeOther)
}
