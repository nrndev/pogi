package web

// The Accounts page: every AWS account, Google Cloud project and Azure subscription pogi knows, with create,
// rename, close and reopen, each one's IAM mode, "use this account", and a drawer with what the account holds
// and credentials to act as one of its identities. It calls the same admin API as `pogi accounts`.

import (
	"cmp"
	"encoding/json"
	"errors"
	"html/template"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

func (ui *UI) accountRoutes(m *http.ServeMux) {
	{
		layout := shell()
		for _, p := range []string{"accounts", "account-new", "account"} {
			ui.pages[p] = template.Must(template.Must(layout.Clone()).ParseFS(files, "templates/"+p+".html"))
		}
		m.HandleFunc("GET /_pogi/accounts", ui.accounts)
		m.HandleFunc("POST /_pogi/accounts", ui.accountCreate)
		m.HandleFunc("GET /_pogi/accounts/new", ui.accountNew)
		m.HandleFunc("GET /_pogi/accounts/{id}", ui.account)
		m.HandleFunc("GET /_pogi/accounts/{id}/env", ui.accountEnv)
		m.HandleFunc("POST /_pogi/accounts/{id}/rename", ui.accountRename)
		m.HandleFunc("POST /_pogi/accounts/{id}/iam", ui.accountIAM)
		m.HandleFunc("POST /_pogi/accounts/{id}/close", ui.accountClose)
		m.HandleFunc("POST /_pogi/accounts/{id}/reopen", ui.accountReopen)
		m.HandleFunc("POST /_pogi/accounts/{id}/use", ui.accountUse)
	}
}

// cloudInfo is how each cloud calls its accounts.
type cloudDesc struct{ Cloud, Title, Noun, Close, Reopen string }

func descOf(cloud string) cloudDesc {
	return cloudInfo[slices.IndexFunc(cloudInfo, func(c cloudDesc) bool { return c.Cloud == cloud })]
}

var cloudInfo = []cloudDesc{
	{core.AWS, "AWS accounts", "account", "AWS suspends it", ""},
	{core.GCP, "Google Cloud projects", "project", "Google marks it pending deletion", "Undelete"},
	{core.Azure, "Azure subscriptions", "subscription", "Azure disables it", "Enable"},
}

type acctRow struct {
	core.Account
	Resources            int
	Current              bool
	CanClose, CanReopen  bool
	ReopenLabel, Confirm string
}

type acctCard struct {
	Cloud, Title, Noun string
	Rows               []acctRow
}

// acctCounts counts resources by cloud/id (and by service for one account), from the same walk as the scope lists.
func (ui *UI) acctCounts(cloud, id string) (total map[string]int, bySvc map[string]int) {
	total, bySvc = map[string]int{}, map[string]int{}
	ui.eachRow(func(c, svc string, _ core.Table, _ []string, d dims) {
		a := map[string]string{core.AWS: d.account, core.GCP: d.project, core.Azure: d.sub}[c]
		if a == "" {
			return
		}
		total[c+"/"+a]++
		if c == cloud && a == id {
			bySvc[svc]++
		}
	})
	return
}

// accountList is the hub's list, with the scope's current account marked.
func (ui *UI) accountRows(r *http.Request, cloud string) []acctRow {
	s := ui.scope(r)
	cur := map[string]string{core.AWS: s.Account, core.GCP: s.Project, core.Azure: s.Subscription}
	total, _ := ui.acctCounts("", "")
	var rows []acctRow
	for _, a := range ui.hub.Accounts(cloud) {
		ci := descOf(a.Cloud)
		row := acctRow{Account: a, Resources: total[a.Cloud+"/"+a.ID], Current: cur[a.Cloud] == a.ID,
			CanClose: a.Status != "closed" && a.Created && !a.Protected, CanReopen: a.Status == "closed" && ci.Reopen != "", ReopenLabel: ci.Reopen}
		row.Confirm = "Close " + ci.Noun + " " + cmp.Or(a.Name, a.ID) + " (" + a.ID + ")? " + ci.Close + ": its calls are refused, and its resources stay until a reset. "
		if ci.Reopen == "" {
			row.Confirm += "AWS has no reopen."
		} else {
			row.Confirm += "You can reopen it later (" + ci.Reopen + ")."
		}
		rows = append(rows, row)
	}
	slices.SortStableFunc(rows, func(a, b acctRow) int { // closed rows sit at the bottom
		return cmp.Compare(btoi(a.Status == "closed"), btoi(b.Status == "closed"))
	})
	return rows
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

func (ui *UI) accounts(w http.ResponseWriter, r *http.Request) {
	pick := ui.cloud(r)
	rows := ui.accountRows(r, "")
	var cards []acctCard
	for _, ci := range cloudInfo {
		if pick != "" && pick != ci.Cloud {
			continue
		}
		c := acctCard{Cloud: ci.Cloud, Title: ci.Title, Noun: ci.Noun}
		for _, row := range rows {
			if row.Cloud == ci.Cloud {
				c.Rows = append(c.Rows, row)
			}
		}
		cards = append(cards, c)
	}
	ui.render(w, r, "accounts", "Accounts", "accounts", map[string]any{"Cards": cards, "Global": ui.iamMode(), "Create": cmp.Or(pick, core.AWS)})
}

// call runs an admin API call and decodes its answer. A refusal comes back as an error with the API's message.
func (ui *UI) call(method, path string, body, out any) error {
	code, b := ui.hub.AccountCall(method, path, body)
	if code >= 300 {
		var e struct{ Error string }
		if json.Unmarshal(b, &e) != nil || e.Error == "" {
			e.Error = http.StatusText(code)
		}
		return errors.New(e.Error)
	}
	if out != nil {
		return json.Unmarshal(b, out)
	}
	return nil
}

type newForm struct {
	Cloud, Noun, Name, ID, Email, Err string
}

func (ui *UI) accountNew(w http.ResponseWriter, r *http.Request) {
	ui.accountNewForm(w, r, newForm{Cloud: r.URL.Query().Get("cloud")})
}

func (ui *UI) accountNewForm(w http.ResponseWriter, r *http.Request, f newForm) {
	if f.Cloud != core.GCP && f.Cloud != core.Azure {
		f.Cloud = core.AWS
	}
	f.Noun = descOf(f.Cloud).Noun
	ui.renderX(w, r, "account-new", "Create "+f.Noun, "accounts", "Accounts", f)
}

func (ui *UI) accountCreate(w http.ResponseWriter, r *http.Request) {
	f := newForm{Cloud: r.FormValue("cloud"), Name: strings.TrimSpace(r.FormValue("name")), ID: strings.TrimSpace(r.FormValue("id")), Email: strings.TrimSpace(r.FormValue("email"))}
	in := map[string]string{"cloud": f.Cloud, "name": f.Name}
	if f.ID != "" {
		in["id"] = f.ID
	}
	if f.Email != "" {
		in["email"] = f.Email
	}
	var row core.Account
	if err := ui.call("POST", "", in, &row); err != nil {
		f.Err = err.Error() // stays in the drawer, with what was typed
		ui.accountNewForm(w, r, f)
		return
	}
	msg := "Created " + cmp.Or(row.Name, row.ID)
	if row.Note != "" {
		msg += ". " + row.Note
	}
	done(w, r, "/_pogi/accounts", msg, nil)
}

func (ui *UI) accountRename(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.FormValue("name"))
	err := ui.call("PATCH", "/"+url.PathEscape(r.PathValue("id")), map[string]string{"name": name}, nil)
	done(w, r, "/_pogi/accounts", "Renamed to "+name, err)
}

// accountIAM saves at once and answers with a toast only: the select already shows the new value.
func (ui *UI) accountIAM(w http.ResponseWriter, r *http.Request) {
	mode := r.FormValue("iam")
	if err := ui.call("PATCH", "/"+url.PathEscape(r.PathValue("id")), map[string]string{"iam": mode}, nil); err != nil {
		trigger(w, "pogi-toast", map[string]string{"msg": err.Error(), "kind": "bad"})
		return
	}
	trigger(w, "pogi-toast", map[string]string{"msg": "IAM mode: " + mode})
}

func (ui *UI) accountClose(w http.ResponseWriter, r *http.Request) {
	err := ui.call("DELETE", "/"+url.PathEscape(r.PathValue("id")), nil, nil)
	done(w, r, "/_pogi/accounts", "Closed", err)
}

func (ui *UI) accountReopen(w http.ResponseWriter, r *http.Request) {
	err := ui.call("POST", "/"+url.PathEscape(r.PathValue("id"))+"/reopen", nil, nil)
	done(w, r, "/_pogi/accounts", "Reopened", err)
}

// accountUse sets the scope cookie of the account's cloud, as the scope popover does, and goes to Home
// (or to ?to=, a console page: the drawer's resource links).
func (ui *UI) accountUse(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	name := map[string]string{core.AWS: "account", core.GCP: "project", core.Azure: "subscription"}[core.AccountCloud(id)]
	if !scopeRE.MatchString(id) || id == all {
		done(w, r, "/_pogi/accounts", "", errors.New("not an account id"))
		return
	}
	http.SetCookie(w, &http.Cookie{Name: "pogi-" + name, Value: id, Path: "/_pogi/", SameSite: http.SameSiteLaxMode, Expires: time.Now().AddDate(1, 0, 0)})
	to := r.FormValue("to")
	if !strings.HasPrefix(to, "/_pogi/") {
		to = "/_pogi/"
	}
	done(w, r, to, "Using "+id, nil)
}

type identity struct{ As, Label, Kind string }

type acctDrawer struct {
	acctRow
	Noun       string
	Identities []identity
	Services   []svcCount
	Rename     bool
	Warn       string // what choosing an identity makes
}

type svcCount struct {
	Name, Title string
	N           int
}

// identitiesOf are the users and roles of an AWS account, the service accounts of a project and the service
// principals of the tenant (an Entra app is not kept in a subscription), from the existing IAM tables.
func (ui *UI) identitiesOf(cloud, id string) []identity {
	var out []identity
	ui.eachRow(func(c, svc string, t core.Table, row []string, d dims) {
		if c != cloud || len(row) < 2 {
			return
		}
		switch {
		case svc == "iam" && t.Name == "Users" && d.account == id:
			out = append(out, identity{"user:" + row[0], row[0], "user"})
		case svc == "iam" && t.Name == "Roles" && d.account == id:
			out = append(out, identity{"role:" + row[0], row[0], "role"})
		case svc == "gcpiam" && t.Name == "Service accounts" && d.project == id:
			out = append(out, identity{"sa:" + row[0], row[0], "service account"})
		case svc == "graph" && t.Name == "servicePrincipals" && len(row) > 2 && row[2] != "":
			out = append(out, identity{"sp:" + row[2], row[1], "service principal"})
		}
	})
	return out
}

var identityWarn = map[string]string{
	core.AWS:   "A user gets an access key if it has none. A role gets temporary credentials that end after an hour.",
	core.GCP:   "A service account gets a key file, written to the data dir, if it has none that still works.",
	core.Azure: "An app gets a new client secret each time you pick it.",
}

func (ui *UI) account(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var d acctDrawer
	for _, row := range ui.accountRows(r, core.AccountCloud(id)) {
		if row.ID == id {
			d.acctRow = row
		}
	}
	if d.ID == "" {
		http.Error(w, "no account, project or subscription "+id, http.StatusNotFound)
		return
	}
	_, by := ui.acctCounts(d.Cloud, id)
	for _, n := range core.SortedKeys(by) {
		title := n
		if s := ui.hub.Service(n); s != nil {
			title = s.Info().Title
		}
		d.Services = append(d.Services, svcCount{n, title, by[n]})
	}
	slices.SortStableFunc(d.Services, func(a, b svcCount) int { return cmp.Compare(b.N, a.N) })
	d.Noun = descOf(d.Cloud).Noun
	d.Identities, d.Rename, d.Warn = ui.identitiesOf(d.Cloud, id), r.URL.Query().Get("rename") != "", identityWarn[d.Cloud]
	ui.renderX(w, r, "account", cmp.Or(d.Name, d.ID), "accounts", cloudNames[d.Cloud]+" "+d.Noun, d)
}

// accountEnv is the credentials fragment of the drawer: copy blocks for the tools of the account's cloud.
func (ui *UI) accountEnv(w http.ResponseWriter, r *http.Request) {
	var out struct {
		Env     map[string][]string
		Expires *time.Time
		Note    string
	}
	data := map[string]any{}
	if err := ui.call("GET", "/"+url.PathEscape(r.PathValue("id"))+"/env?as="+url.QueryEscape(r.URL.Query().Get("as")), nil, &out); err != nil {
		data["Err"] = err.Error()
	} else {
		type block struct{ Tool, Label, Text string }
		var blocks []block
		for _, t := range [][2]string{{"aws", "AWS CLI and SDKs"}, {"gcloud", "gcloud"}, {"az", "Azure CLI"}, {"terraform", "Terraform"}} {
			if lines := out.Env[t[0]]; len(lines) > 0 {
				blocks = append(blocks, block{t[0], t[1], "export " + strings.Join(lines, "\nexport ")})
			}
		}
		data["Blocks"], data["Note"] = blocks, out.Note
		if out.Expires != nil {
			data["Expires"] = out.Expires.Format(time.RFC3339)
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := ui.pages["account"].ExecuteTemplate(w, "env", data); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}
