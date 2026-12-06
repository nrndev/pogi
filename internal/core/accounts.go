package core

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"google.golang.org/grpc/status"
)

// Account is one row of the account list: an AWS account, a Google Cloud project or an Azure subscription.
// Services fill Cloud, ID, Name, Email, Status, Created and Protected; the hub adds the IAM modes.
type Account struct {
	Cloud     string `json:"cloud"`
	ID        string `json:"id"`
	Name      string `json:"name"`
	Email     string `json:"email,omitempty"`
	Status    string `json:"status"`         // active | closed
	Created   bool   `json:"created"`        // made in pogi (organization, project or alias); false: only seen in use
	Protected bool   `json:"protected"`      // the default, or an organization's management account: it can't be closed
	IAM       string `json:"iam"`            // the account's own IAM mode (off | soft | strict), or "default"
	IAMMode   string `json:"iamMode"`        // the mode that applies to its requests
	Note      string `json:"note,omitempty"` // said once, in the answer to a create
}

// AccountSource is implemented by services that know accounts: Organizations, Resource Manager and the Azure
// Resource Manager. They return the accounts they hold, with no IAM fields.
type AccountSource interface {
	Accounts() []Account
}

// NewAccount is a request to create an account. Name is required; ID and Email are optional.
type NewAccount struct {
	Name, ID, Email string
}

// AccountManager is implemented by the one service of a cloud that owns its accounts. The admin API calls it, so
// an account made there follows the same rules as one made with the cloud's own API.
type AccountManager interface {
	CreateAccount(NewAccount) (Account, error)
	RenameAccount(id, name string) error
	CloseAccount(id string) error  // refused for an account that is not closable (see Account.Protected)
	ReopenAccount(id string) error // refused where the real cloud has no reopen
}

// Credentials are what one identity of an account signs in with, as KEY=value lines per tool.
type Credentials struct {
	Env     map[string][]string `json:"env"`               // by tool: aws, gcloud, az, terraform
	Expires *time.Time          `json:"expires,omitempty"` // temporary credentials stop working then
	Note    string              `json:"note,omitempty"`
}

// Credentialer is implemented by a service of each cloud that can make credentials for an identity of an account:
// STS for AWS (the account's root, a user's access key, a role's temporary credentials), Google IAM (the project,
// a service account key file) and Graph for Azure (the subscription, a service principal's new secret). as is ""
// for the account itself, else kind:name (user:NAME, role:NAME, sa:EMAIL, sp:APPID).
type Credentialer interface {
	Credentials(a Account, as string) (Credentials, error)
}

var (
	awsAccountRE = regexp.MustCompile(`^[0-9]{12}$`)
	guidRE       = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	projectRE    = regexp.MustCompile(`(?:^|/)projects/([a-z][a-z0-9-]{4,28}[a-z0-9])(?:[/:?]|$)`)
	subscriptRE  = regexp.MustCompile(`(?i)^/subscriptions/([0-9a-f-]{36})(?:/|$)`)
)

// IsGUID says whether s is an Azure subscription id.
func IsGUID(s string) bool { return guidRE.MatchString(s) }

// AccountCloud is the cloud an account id names: 12 digits is AWS, a GUID is Azure, anything else a Google project.
func AccountCloud(id string) string {
	switch {
	case awsAccountRE.MatchString(id):
		return AWS
	case guidRE.MatchString(id):
		return Azure
	}
	return GCP
}

// DefaultAccountOf is the account, project or subscription that always exists in a cloud.
func DefaultAccountOf(cloud string) string {
	switch cloud {
	case GCP:
		return DefaultProject
	case Azure:
		return AzureSubscription
	}
	return DefaultAccount
}

// accountOf is the account, project or subscription a request is for: the caller's account (AWS), the project
// in the resource name or path (Google), or the subscription in the path (Azure). "" when it names none.
func accountOf(c *Ctx) string {
	switch c.Cloud {
	case AWS:
		return c.Account
	case GCP:
		if m := projectRE.FindStringSubmatch(cmp.Or(c.Resource, c.Path)); m != nil {
			return m[1]
		}
	case Azure:
		if m := subscriptRE.FindStringSubmatch(c.Path); m != nil {
			return strings.ToLower(m[1])
		}
	}
	return ""
}

// accountState is what the hub itself knows about accounts. Only iam and names are saved: the closed set is
// rebuilt by the services that own the accounts, and seen is what this run has met.
type accountState struct {
	create sync.Mutex // one create at a time, so two of the same name cannot both pass the name check
	mu     sync.RWMutex
	iam    map[string]string          // "cloud/id" -> off | soft | strict
	names  map[string]string          // "cloud/id" -> name set with PutAccountName (AWS)
	seen   map[string]bool            // "cloud/id" of every account a request has named
	closed map[string]map[string]bool // cloud -> ids
}

func akey(cloud, id string) string { return cloud + "/" + id }

// accountFile is the saved form of the hub's account settings.
type accountFile struct {
	IAM   map[string]string `json:"iam,omitempty"`
	Names map[string]string `json:"names,omitempty"`
}

// Save, Load and Reset make accountState a Stateful, kept beside the services (snapshots, --persist).
func (a *accountState) Save() ([]byte, error) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return json.Marshal(accountFile{a.iam, a.names})
}

func (a *accountState) Load(b []byte) error {
	var f accountFile
	if err := json.Unmarshal(b, &f); err != nil {
		return err
	}
	for k, m := range f.IAM {
		if !validMode(m) {
			return errors.New("account " + k + " has the unknown IAM mode " + m)
		}
	}
	a.mu.Lock()
	a.iam, a.names = f.IAM, f.Names
	a.mu.Unlock()
	return nil
}

func (a *accountState) Reset() {
	a.mu.Lock()
	a.iam, a.names = nil, nil
	a.mu.Unlock()
}

func validMode(m string) bool { return m == "off" || m == "soft" || m == "strict" }

// IAMModeFor is the IAM mode that applies to one account, project or subscription: its own, else the global one.
func (h *Hub) IAMModeFor(cloud, id string) string {
	h.acct.mu.RLock()
	m := h.acct.iam[akey(cloud, id)]
	h.acct.mu.RUnlock()
	return cmp.Or(m, h.IAMMode())
}

// SetAccountIAM gives an account its own IAM mode; "" or "default" goes back to the global mode.
func (h *Hub) SetAccountIAM(cloud, id, mode string) error {
	if mode == "default" {
		mode = ""
	}
	if mode != "" && !validMode(mode) {
		return errors.New("unknown IAM mode " + mode + " (off, soft, strict or default)")
	}
	h.acct.mu.Lock()
	defer h.acct.mu.Unlock()
	if mode == "" {
		delete(h.acct.iam, akey(cloud, id))
		return nil
	}
	if h.acct.iam == nil {
		h.acct.iam = map[string]string{}
	}
	h.acct.iam[akey(cloud, id)] = mode
	return nil
}

// IAMMode is the mode that applies to this request: its account's own, else the global one. Authorizers use it
// instead of Hub.IAMMode.
func (c *Ctx) IAMMode() string {
	if c.Hub == nil {
		return ""
	}
	if c.mode == "" {
		c.mode = c.Hub.IAMModeFor(c.Cloud, accountOf(c))
	}
	return c.mode
}

// SetIAMScope tells the request which account an authorizer found, when the path did not name it (a Google
// bucket's project): the mode of that account applies from then on.
func (c *Ctx) SetIAMScope(id string) { c.mode, c.scope = c.Hub.IAMModeFor(c.Cloud, id), id }

// iamAccount is the account an IAM decision was for: the one an authorizer found, else the one the path names.
// "" when the request has no decision.
func (c *Ctx) iamAccount() string {
	if c.IAM == "" {
		return ""
	}
	return cmp.Or(c.scope, accountOf(c), c.Account)
}

// AccountName is the name of an AWS account: the one PutAccountName set, else the one its organization gives it,
// else "". Organizations and the Account Management API both read it here, so they never disagree.
func (h *Hub) AccountName(id string) string {
	if n := h.AccountNameSet(id); n != "" {
		return n
	}
	for _, a := range h.sourceAccounts(AWS) {
		if a.ID == id && a.Name != "" {
			return a.Name
		}
	}
	return ""
}

// AccountNameSet is only the name PutAccountName set, "" when none: safe to call with a service's lock held.
func (h *Hub) AccountNameSet(id string) string {
	h.acct.mu.RLock()
	defer h.acct.mu.RUnlock()
	return h.acct.names[akey(AWS, id)]
}

// SetAccountName is PutAccountName.
func (h *Hub) SetAccountName(id, name string) {
	h.acct.mu.Lock()
	if h.acct.names == nil {
		h.acct.names = map[string]string{}
	}
	h.acct.names[akey(AWS, id)] = name
	h.acct.mu.Unlock()
}

// noteSeen records that a request named an account, so the list shows it as "in use".
func (h *Hub) noteSeen(cloud, id string) {
	if id == "" {
		return
	}
	k := akey(cloud, id)
	h.acct.mu.RLock()
	ok := h.acct.seen[k]
	h.acct.mu.RUnlock()
	if ok {
		return
	}
	h.acct.mu.Lock()
	if h.acct.seen == nil {
		h.acct.seen = map[string]bool{}
	}
	if len(h.acct.seen) < maxSeen {
		h.acct.seen[k] = true
	}
	h.acct.mu.Unlock()
}

// maxSeen caps the accounts a run remembers from requests alone: a client that names a new project in every URL
// must not grow the hub's memory without end. Accounts that were created are listed from their services anyway.
const maxSeen = 10000

func (h *Hub) sourceAccounts(cloud string) []Account {
	var out []Account
	for _, s := range h.services {
		if src, ok := s.(AccountSource); ok && s.Info().Cloud == cloud {
			out = append(out, src.Accounts()...)
		}
	}
	return out
}

// Accounts lists the accounts of one cloud ("" for all), created and in use, in id order. A created account
// has Created set; one a request only named, or an access key of its own, does not.
func (h *Hub) Accounts(cloud string) []Account {
	var out []Account
	for _, cl := range []string{AWS, GCP, Azure} {
		if cloud != "" && cl != cloud {
			continue
		}
		rows := map[string]*Account{}
		add := func(a Account) {
			a.Cloud = cl
			if a.Status == "" {
				a.Status = "active"
			}
			r := rows[a.ID]
			if r == nil {
				rows[a.ID] = &a
				return
			}
			r.Created = r.Created || a.Created
			r.Protected = r.Protected || a.Protected
			r.Name = cmp.Or(r.Name, a.Name)
			r.Email = cmp.Or(r.Email, a.Email)
			if a.Status == "closed" {
				r.Status = "closed"
			}
		}
		for _, a := range h.sourceAccounts(cl) {
			add(a)
		}
		h.mu.RLock()
		if cl == AWS {
			for _, id := range h.idents {
				add(Account{ID: id.Account})
			}
		}
		h.mu.RUnlock()
		h.acct.mu.RLock()
		for k := range h.acct.seen {
			if c, id, _ := strings.Cut(k, "/"); c == cl {
				add(Account{ID: id})
			}
		}
		for k, n := range h.acct.names {
			if c, id, _ := strings.Cut(k, "/"); c == cl && rows[id] != nil {
				rows[id].Name = n
			}
		}
		h.acct.mu.RUnlock()
		d := DefaultAccountOf(cl) // always there
		add(Account{ID: d, Name: "pogi", Created: true, Protected: true})
		for _, id := range SortedKeys(rows) {
			a := *rows[id]
			h.acct.mu.RLock()
			a.IAM = cmp.Or(h.acct.iam[akey(cl, id)], "default")
			h.acct.mu.RUnlock()
			a.IAMMode = h.IAMModeFor(cl, id)
			out = append(out, a)
		}
	}
	return out
}

// account finds one row of the list.
func (h *Hub) account(id string) (Account, bool) {
	list := h.Accounts(AccountCloud(id))
	i := slices.IndexFunc(list, func(a Account) bool { return a.ID == id })
	if i < 0 {
		return Account{}, false
	}
	return list[i], true
}

// ---- admin API ----

// AccountCall runs one call of the accounts admin API (/_pogi/api/accounts...) inside this process and returns
// its status and JSON body. The console uses it, so a page and the API follow the same rules and say the same errors.
func (h *Hub) AccountCall(method, path string, body any) (int, []byte) {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req := httptest.NewRequest(method, "/_pogi/api/accounts"+path, rd)
	w := httptest.NewRecorder()
	h.adminMux().ServeHTTP(w, req)
	return w.Code, w.Body.Bytes()
}

func (h *Hub) apiAccounts(w http.ResponseWriter, r *http.Request) {
	cloud := r.URL.Query().Get("cloud")
	if cloud != "" && cloud != AWS && cloud != GCP && cloud != Azure {
		writeJSON(w, 400, map[string]string{"error": "cloud must be aws, gcp or azure"})
		return
	}
	list := h.Accounts(cloud)
	if list == nil {
		list = []Account{}
	}
	writeJSON(w, 200, map[string]any{"iam": h.IAMMode(), "accounts": list})
}

// SetClosed replaces the set of closed accounts of a cloud. The service that owns the accounts calls it
// whenever one closes or reopens, and when its state is loaded or reset.
func (h *Hub) SetClosed(cloud string, ids []string) {
	m := map[string]bool{}
	for _, id := range ids {
		m[id] = true
	}
	h.acct.mu.Lock()
	if h.acct.closed == nil {
		h.acct.closed = map[string]map[string]bool{}
	}
	h.acct.closed[cloud] = m
	h.acct.mu.Unlock()
}

// apiError answers with the error's own status: a *Error, a gRPC status from a Google service, else 500.
func apiError(w http.ResponseWriter, err error) {
	var e *Error
	switch st, ok := status.FromError(err); {
	case errors.As(err, &e):
		writeJSON(w, e.Status, map[string]string{"error": e.Msg})
	case ok:
		writeJSON(w, grpcHTTP[st.Code()], map[string]string{"error": st.Message()})
	default:
		writeJSON(w, 500, map[string]string{"error": err.Error()})
	}
}

func badRequest(w http.ResponseWriter, format string, a ...any) {
	writeJSON(w, 400, map[string]string{"error": sprintf(format, a...)})
}

// readJSON decodes a small request body and refuses unknown members, so a typo is not ignored.
func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		badRequest(w, "the body is not the JSON this call takes: %v", err)
		return false
	}
	return true
}

// manager is the service that owns the accounts of a cloud, or nil when it is off.
func (h *Hub) manager(cloud string) (AccountManager, string) {
	for _, s := range h.services {
		if m, ok := s.(AccountManager); ok && s.Info().Cloud == cloud {
			return m, s.Info().Name
		}
	}
	return nil, ""
}

// checkName refuses an empty, over-long or control-character name.
func checkName(name string) string {
	switch {
	case strings.TrimSpace(name) == "":
		return "name is required"
	case len(name) > 100:
		return "name is longer than 100 characters"
	case strings.IndexFunc(name, unicode.IsControl) >= 0:
		return "name has a control character"
	}
	return ""
}

// checkID refuses an id that is not the format of its cloud. Google project ids are checked by Resource Manager.
func checkID(cloud, id string) string {
	switch {
	case id == "":
		return ""
	case cloud == AWS && !awsAccountRE.MatchString(id):
		return "id " + sprintf("%q", id) + " is not a 12-digit AWS account id"
	case cloud == Azure && !guidRE.MatchString(id):
		return "id " + sprintf("%q", id) + " is not a subscription id (a GUID)"
	case cloud == GCP && (awsAccountRE.MatchString(id) || guidRE.MatchString(id)):
		return "id " + sprintf("%q", id) + " is not a Google project id (it reads as an AWS account or an Azure subscription)"
	}
	return ""
}

// nameTaken says whether a created account of the cloud other than skip already has the name.
func (h *Hub) nameTaken(cloud, name, skip string) bool {
	return slices.ContainsFunc(h.Accounts(cloud), func(a Account) bool {
		return a.Created && a.ID != skip && strings.EqualFold(a.Name, name)
	})
}

func (h *Hub) apiAccountCreate(w http.ResponseWriter, r *http.Request) {
	var in struct{ Cloud, Name, ID, Email, IAM string }
	if !readJSON(w, r, &in) {
		return
	}
	in.Name, in.ID = strings.TrimSpace(in.Name), strings.TrimSpace(in.ID)
	switch {
	case in.Cloud != AWS && in.Cloud != GCP && in.Cloud != Azure:
		badRequest(w, "cloud must be aws, gcp or azure")
		return
	case checkName(in.Name) != "":
		badRequest(w, "%s", checkName(in.Name))
		return
	case checkID(in.Cloud, in.ID) != "":
		badRequest(w, "%s", checkID(in.Cloud, in.ID))
		return
	case in.Email != "" && (in.Cloud != AWS || !strings.Contains(in.Email, "@") || len(in.Email) > 128):
		badRequest(w, "email is for AWS accounts only, and must be an address")
		return
	case in.IAM != "" && in.IAM != "default" && !validMode(in.IAM):
		badRequest(w, "iam must be off, soft, strict or default")
		return
	}
	acc, err := h.CreateAccount(in.Cloud, NewAccount{Name: in.Name, ID: in.ID, Email: in.Email})
	if err != nil {
		apiError(w, err)
		return
	}
	if in.IAM != "" {
		h.SetAccountIAM(in.Cloud, acc.ID, in.IAM)
		h.syncAll("accounts")
	}
	row, _ := h.account(acc.ID)
	row.Note = acc.Note
	writeJSON(w, 201, row)
}

// CreateAccount makes an account through the service that owns the accounts of its cloud, with that service's own
// rules, and refuses an id that is already created or a name that is taken. One create runs at a time.
func (h *Hub) CreateAccount(cloud string, in NewAccount) (Account, error) {
	m, svc := h.manager(cloud)
	if m == nil {
		return Account{}, Errorf(http.StatusNotImplemented, "ServiceNotEnabled", "pogi cannot create %s accounts: the service that holds them is off", cloud)
	}
	h.acct.create.Lock()
	defer h.acct.create.Unlock()
	if row, ok := h.account(in.ID); ok && in.ID != "" && row.Created {
		return Account{}, Errorf(http.StatusConflict, "AlreadyExists", "%s %s already exists", cloud, in.ID)
	}
	if h.nameTaken(cloud, in.Name, "") {
		return Account{}, Errorf(http.StatusConflict, "AlreadyExists", "a %s account is already named %q", cloud, in.Name)
	}
	acc, err := m.CreateAccount(in)
	h.syncAll(svc)
	return acc, err
}

func (h *Hub) apiAccountPatch(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var in struct{ Name, IAM *string }
	if !readJSON(w, r, &in) {
		return
	}
	row, ok := h.account(id)
	switch {
	case !ok:
		writeJSON(w, 404, map[string]string{"error": sprintf("no account, project or subscription %q (GET /_pogi/api/accounts lists them)", id)})
		return
	case in.Name == nil && in.IAM == nil:
		badRequest(w, "send name, iam or both")
		return
	case in.Name != nil && checkName(*in.Name) != "":
		badRequest(w, "%s", checkName(*in.Name))
		return
	case in.IAM != nil && *in.IAM != "default" && !validMode(*in.IAM):
		badRequest(w, "iam must be off, soft, strict or default")
		return
	case in.Name != nil && row.Cloud != AWS && !row.Created:
		writeJSON(w, 409, map[string]string{"error": sprintf("%s %s is only in use, not created: create it before you rename it", row.Cloud, id)})
		return
	}
	if in.Name != nil {
		name := strings.TrimSpace(*in.Name)
		h.acct.create.Lock()
		defer h.acct.create.Unlock()
		if h.nameTaken(row.Cloud, name, id) {
			writeJSON(w, 409, map[string]string{"error": sprintf("a %s account is already named %q", row.Cloud, name)})
			return
		}
		m, svc := h.manager(row.Cloud)
		if m == nil {
			writeJSON(w, 501, map[string]string{"error": "pogi cannot rename " + row.Cloud + " accounts: the service that holds them is off"})
			return
		}
		if err := m.RenameAccount(id, name); err != nil {
			apiError(w, err)
			return
		}
		h.syncAll(svc)
	}
	if in.IAM != nil {
		h.SetAccountIAM(row.Cloud, id, *in.IAM)
	}
	h.syncAll("accounts")
	row, _ = h.account(id)
	writeJSON(w, 200, row)
}

var sprintf = fmt.Sprintf

// closedErr refuses a request for a closed account, with the error the real cloud gives. It is the one place
// that does: every service's Intercept and Google's gRPC check come through Check. The lookup is a map read,
// and nothing at all while no account is closed.
//   - AWS: a suspended account's calls get S3's documented AccountProblem (403).
//   - Google: a project pending deletion gets 403 PERMISSION_DENIED, as Resource Manager still answers
//     (undelete, get) so the project can come back.
//   - Azure: a Disabled subscription refuses writes with ReadOnlyDisabledSubscription (409), and still reads;
//     the Microsoft.Subscription actions (enable) always pass.
//
// ClosedError is the error a call gets when it is for a closed account, project or subscription, or nil. A call
// made in process skips the hub's own check, so the console asks for it before a write.
func (h *Hub) ClosedError(cloud, service, account, method, path string) error {
	if e := h.closedErr(&Ctx{Cloud: cloud, Service: service, Account: account, Method: method, Path: path}); e != nil {
		return e
	}
	return nil
}

func (h *Hub) closedErr(c *Ctx) *Error {
	h.acct.mu.RLock()
	ids := h.acct.closed[c.Cloud]
	h.acct.mu.RUnlock()
	if len(ids) == 0 {
		return nil
	}
	id := accountOf(c)
	if !ids[id] {
		return nil
	}
	switch c.Cloud {
	case AWS:
		return Errorf(http.StatusForbidden, "AccountProblem", "There is a problem with your AWS account that prevents the operation from completing successfully. Contact AWS Support for further assistance.")
	case GCP:
		if c.Service == "resourcemanager" {
			return nil
		}
		return Errorf(http.StatusForbidden, "PERMISSION_DENIED", "Permission denied on resource project %s.", id)
	case Azure:
		switch c.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			return nil
		}
		if strings.Contains(strings.ToLower(c.Path), "/providers/microsoft.subscription/") {
			return nil
		}
		return Errorf(http.StatusConflict, "ReadOnlyDisabledSubscription", "The subscription '%s' is disabled and therefore marked as read only. You cannot perform any write actions on this subscription until it is re-enabled.", id)
	}
	return nil
}

func (h *Hub) apiAccountClose(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	row, ok := h.account(id)
	switch {
	case !ok:
		writeJSON(w, 404, map[string]string{"error": sprintf("no account, project or subscription %q (GET /_pogi/api/accounts lists them)", id)})
		return
	case row.Protected:
		why := "is the default " + map[string]string{AWS: "account", GCP: "project", Azure: "subscription"}[row.Cloud]
		if id != DefaultAccountOf(row.Cloud) {
			why = "is the management account of an organization"
		}
		writeJSON(w, 409, map[string]string{"error": sprintf("%s %s %s and cannot be closed", row.Cloud, id, why)})
		return
	case !row.Created:
		writeJSON(w, 409, map[string]string{"error": sprintf("%s %s is only in use, not created: there is nothing to close", row.Cloud, id)})
		return
	}
	h.accountState(w, row, func(m AccountManager) error { return m.CloseAccount(id) })
}

func (h *Hub) apiAccountReopen(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	row, ok := h.account(id)
	switch {
	case !ok:
		writeJSON(w, 404, map[string]string{"error": sprintf("no account, project or subscription %q (GET /_pogi/api/accounts lists them)", id)})
		return
	case row.Status != "closed":
		writeJSON(w, 409, map[string]string{"error": sprintf("%s %s is not closed", row.Cloud, id)})
		return
	}
	h.accountState(w, row, func(m AccountManager) error { return m.ReopenAccount(id) })
}

// accountState runs a close or reopen on the cloud's account service and answers with the new row.
func (h *Hub) accountState(w http.ResponseWriter, row Account, f func(AccountManager) error) {
	m, svc := h.manager(row.Cloud)
	if m == nil {
		writeJSON(w, 501, map[string]string{"error": "the service that holds " + row.Cloud + " accounts is off"})
		return
	}
	if err := f(m); err != nil {
		apiError(w, err)
		return
	}
	h.syncAll(svc)
	row, _ = h.account(row.ID)
	writeJSON(w, 200, row)
}

// apiAccountEnv answers GET /_pogi/api/accounts/{id}/env?as=<identity>: the lines that sign tools in as the
// account itself or as one of its identities. Making a key or secret is a write, logged as a console write.
func (h *Hub) apiAccountEnv(w http.ResponseWriter, r *http.Request) {
	id, as := r.PathValue("id"), r.URL.Query().Get("as")
	row, ok := h.account(id)
	switch {
	case !ok:
		writeJSON(w, 404, map[string]string{"error": sprintf("no account, project or subscription %q (GET /_pogi/api/accounts lists them)", id)})
		return
	case row.Status == "closed":
		writeJSON(w, 409, map[string]string{"error": sprintf("%s %s is closed: its calls are refused", row.Cloud, id)})
		return
	case len(as) > 200:
		badRequest(w, "as is longer than 200 characters")
		return
	}
	var cr Credentialer
	for _, s := range h.services {
		if c, ok := s.(Credentialer); ok && s.Info().Cloud == row.Cloud {
			cr = c
			break
		}
	}
	if cr == nil {
		writeJSON(w, 501, map[string]string{"error": "pogi cannot make " + row.Cloud + " credentials: the service that does is off"})
		return
	}
	c, err := cr.Credentials(row, as)
	if err != nil {
		apiError(w, err)
		return
	}
	for _, tool := range []string{"aws", "gcloud", "az", "terraform"} {
		if c.Env[tool] == nil {
			if c.Env == nil {
				c.Env = map[string][]string{}
			}
			c.Env[tool] = []string{}
		}
	}
	h.syncAll()
	writeJSON(w, 200, struct {
		Cloud   string `json:"cloud"`
		Account string `json:"account"`
		As      string `json:"as"`
		Credentials
	}{row.Cloud, id, as, c})
}
