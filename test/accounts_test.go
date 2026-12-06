package test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/organizations"
	"github.com/aws/aws-sdk-go-v2/service/sqs"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/nrndev/pogi"
	"github.com/nrndev/pogi/internal/awstest"
	"github.com/nrndev/pogi/internal/core"
	"github.com/nrndev/pogi/internal/gcp/gapi"
)

// do sends a request to pogi's admin API or a cloud API and returns the status and body.
func do(t *testing.T, method, url, body string, hdr ...string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(method, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(b)
}

type acctList struct {
	IAM      string
	Accounts []core.Account
}

func accounts(t *testing.T, srv *pogi.Running, query string) map[string]core.Account {
	t.Helper()
	code, b := do(t, "GET", srv.URL+"/_pogi/api/accounts"+query, "")
	var l acctList
	if code != 200 || json.Unmarshal([]byte(b), &l) != nil {
		t.Fatalf("list: %d %s", code, b)
	}
	out := map[string]core.Account{}
	for _, a := range l.Accounts {
		out[a.ID] = a
	}
	return out
}

func TestAccountList(t *testing.T) {
	srv := pogi.Start(t)
	got := accounts(t, srv, "")
	for _, id := range []string{"000000000000", "pogi", core.AzureSubscription} {
		if a := got[id]; !a.Created || !a.Protected || a.Status != "active" || a.IAM != "default" {
			t.Errorf("default %s: %+v", id, a)
		}
	}
	// A key that is 12 digits is an account that is only in use; so is a project named in a URL and a subscription.
	sq := sqs.NewFromConfig(awstest.ConfigAs(t, srv.URL, "123456789012", "x", ""))
	if _, err := sq.ListQueues(context.Background(), &sqs.ListQueuesInput{}); err != nil {
		t.Fatal(err)
	}
	do(t, "GET", srv.URL+"/v1/projects/seen-project/topics", "")
	do(t, "GET", srv.URL+"/subscriptions/11111111-2222-3333-4444-555555555555?api-version=2022-12-01", "")
	got = accounts(t, srv, "")
	for _, id := range []string{"123456789012", "seen-project", "11111111-2222-3333-4444-555555555555"} {
		if a := got[id]; a.ID == "" || a.Created || a.Protected {
			t.Errorf("in use %s: %+v", id, a)
		}
	}
	if only := accounts(t, srv, "?cloud=gcp"); len(only) != 2 || only["pogi"].Cloud != "gcp" {
		t.Errorf("?cloud=gcp: %+v", only)
	}
	if code, b := do(t, "GET", srv.URL+"/_pogi/api/accounts?cloud=oracle", ""); code != 400 || !strings.Contains(b, "cloud must be") {
		t.Errorf("bad cloud: %d %s", code, b)
	}
}

// Microsoft.Subscription: an alias makes a subscription, rename and cancel change it, enable brings it back.
func TestAzureSubscriptionAlias(t *testing.T) {
	srv := pogi.Start(t)
	arm := func(method, path, body string) (int, map[string]any) {
		code, b := do(t, method, srv.URL+path+"?api-version=2021-10-01", body, "Content-Type", "application/json")
		var m map[string]any
		json.Unmarshal([]byte(b), &m)
		return code, m
	}
	code, m := arm("PUT", "/providers/Microsoft.Subscription/aliases/dev", `{"properties":{"displayName":"Dev","workload":"DevTest"}}`)
	props, _ := m["properties"].(map[string]any)
	sub, _ := props["subscriptionId"].(string)
	if code != 201 || !core.IsGUID(sub) || props["provisioningState"] != "Succeeded" || props["displayName"] != "Dev" {
		t.Fatalf("create alias: %d %v", code, m)
	}
	if code, m := arm("PUT", "/providers/Microsoft.Subscription/aliases/dev", `{"properties":{"displayName":"Dev"}}`); code != 200 || m["properties"].(map[string]any)["subscriptionId"] != sub {
		t.Errorf("the same alias again: %d %v", code, m)
	}
	if code, m := arm("PUT", "/providers/Microsoft.Subscription/aliases/dev", `{"properties":{"subscriptionId":"11111111-2222-3333-4444-555555555555"}}`); code != 409 {
		t.Errorf("an alias for another subscription: %d %v", code, m)
	}
	if code, m := arm("PUT", "/providers/Microsoft.Subscription/aliases/nameless", `{"properties":{}}`); code != 400 {
		t.Errorf("no displayName: %d %v", code, m)
	}
	if code, m := arm("GET", "/providers/Microsoft.Subscription/aliases/dev", ""); code != 200 || m["name"] != "dev" {
		t.Errorf("get alias: %d %v", code, m)
	}
	if code, m := arm("GET", "/providers/Microsoft.Subscription/aliases", ""); code != 200 || len(m["value"].([]any)) != 1 {
		t.Errorf("list aliases: %d %v", code, m)
	}
	state := func() (string, string) {
		_, m := arm("GET", "/subscriptions/"+sub, "")
		return m["displayName"].(string), m["state"].(string)
	}
	if code, m := arm("POST", "/subscriptions/"+sub+"/providers/Microsoft.Subscription/rename", `{"subscriptionName":"Staging"}`); code != 200 || m["value"] != sub {
		t.Fatalf("rename: %d %v", code, m)
	}
	if n, st := state(); n != "Staging" || st != "Enabled" {
		t.Errorf("after rename: %s %s", n, st)
	}
	arm("POST", "/subscriptions/"+sub+"/providers/Microsoft.Subscription/cancel", "")
	if _, st := state(); st != "Disabled" {
		t.Errorf("after cancel: %s", st)
	}
	arm("POST", "/subscriptions/"+sub+"/providers/Microsoft.Subscription/enable", "")
	if _, st := state(); st != "Enabled" {
		t.Errorf("after enable: %s", st)
	}
	if code, _ := arm("POST", "/subscriptions/99999999-0000-0000-0000-000000000000/providers/Microsoft.Subscription/cancel", ""); code != 404 {
		t.Errorf("cancel of an unknown subscription: %d", code)
	}
	if code, _ := arm("POST", "/subscriptions/"+sub+"/providers/Microsoft.Subscription/rename", `{}`); code != 400 {
		t.Errorf("rename without a name: %d", code)
	}
	if a := accounts(t, srv, "?cloud=azure")[sub]; !a.Created || a.Name != "Staging" {
		t.Errorf("in the list: %+v", a)
	}
	arm("DELETE", "/providers/Microsoft.Subscription/aliases/dev", "")
	if code, _ := arm("GET", "/providers/Microsoft.Subscription/aliases/dev", ""); code != 404 {
		t.Errorf("deleted alias: %d", code)
	}
	if _, st := state(); st != "Enabled" {
		t.Errorf("deleting the alias must keep the subscription: %s", st)
	}
}

// acctCall calls the account API and returns the status and the row.
func acctCall(t *testing.T, srv *pogi.Running, method, path, body string) (int, core.Account, string) {
	t.Helper()
	code, b := do(t, method, srv.URL+"/_pogi/api/accounts"+path, body)
	var a core.Account
	json.Unmarshal([]byte(b), &a)
	return code, a, b
}

func TestAccountCreateAndRename(t *testing.T) {
	srv := pogi.Start(t)
	// AWS: no organization yet, so one is made first.
	code, a, b := acctCall(t, srv, "POST", "", `{"cloud":"aws","name":"dev","email":"dev@example.com"}`)
	if code != 201 || len(a.ID) != 12 || !a.Created || a.Name != "dev" || !strings.Contains(a.Note, "made one first") {
		t.Fatalf("aws create: %d %s", code, b)
	}
	code, b2, _ := acctCall(t, srv, "POST", "", `{"cloud":"aws","name":"stage","id":"222222222222"}`)
	if code != 201 || b2.ID != "222222222222" || b2.Note != "" || !strings.HasSuffix(b2.Email, "@example.com") {
		t.Fatalf("aws create with an id: %d %+v", code, b2)
	}
	org := organizationsOf(t, srv)
	if len(org) != 3 { // management, dev, stage
		t.Errorf("organization accounts: %v", org)
	}
	// Google and Azure.
	code, p, b := acctCall(t, srv, "POST", "", `{"cloud":"gcp","name":"Shop Backend"}`)
	if code != 201 || p.ID != "shop-backend" || p.Name != "Shop Backend" {
		t.Fatalf("gcp create: %d %s", code, b)
	}
	code, s, b := acctCall(t, srv, "POST", "", `{"cloud":"azure","name":"Platform"}`)
	if code != 201 || !core.IsGUID(s.ID) || s.Name != "Platform" || !s.Created {
		t.Fatalf("azure create: %d %s", code, b)
	}
	// Each shows in the list and in its own cloud's API.
	got := accounts(t, srv, "")
	for _, id := range []string{a.ID, "222222222222", "shop-backend", s.ID} {
		if !got[id].Created {
			t.Errorf("%s is not listed as created: %+v", id, got[id])
		}
	}
	if code, b := do(t, "GET", srv.URL+"/v3/projects/shop-backend", ""); code != 200 || !strings.Contains(b, `"displayName":"Shop Backend"`) {
		t.Errorf("project in Resource Manager: %d %s", code, b)
	}
	// Rename goes through each cloud's own rules; AWS names are shared with PutAccountName.
	for id, name := range map[string]string{a.ID: "development", "shop-backend": "Shop", s.ID: "Platform 2"} {
		if code, r, b := acctCall(t, srv, "PATCH", "/"+id, `{"name":"`+name+`"}`); code != 200 || r.Name != name {
			t.Errorf("rename %s: %d %s", id, code, b)
		}
	}
	if org := organizationsOf(t, srv); org[a.ID] != "development" {
		t.Errorf("Organizations shows the old name: %v", org)
	}
	if code, b := do(t, "GET", srv.URL+"/v3/projects/shop-backend", ""); !strings.Contains(b, `"displayName":"Shop"`) {
		t.Errorf("Resource Manager shows the old name: %d %s", code, b)
	}
	if _, b := do(t, "GET", srv.URL+"/subscriptions/"+s.ID+"?api-version=2022-12-01", ""); !strings.Contains(b, `"displayName":"Platform 2"`) {
		t.Errorf("ARM shows the old name: %s", b)
	}
}

func TestAccountCreateRefusals(t *testing.T) {
	srv := pogi.Start(t)
	acctCall(t, srv, "POST", "", `{"cloud":"aws","name":"dev","id":"111111111111"}`)
	acctCall(t, srv, "POST", "", `{"cloud":"gcp","name":"Shop Backend"}`)
	for _, c := range []struct {
		method, path, body string
		code               int
		msg                string
	}{
		{"POST", "", `{"cloud":"oracle","name":"x"}`, 400, "cloud must be"},
		{"POST", "", `{"cloud":"aws"}`, 400, "name is required"},
		{"POST", "", `{"cloud":"aws","name":"x","id":"12345"}`, 400, "12-digit"},
		{"POST", "", `{"cloud":"azure","name":"x","id":"nope"}`, 400, "GUID"},
		{"POST", "", `{"cloud":"gcp","name":"x","id":"123456789012"}`, 400, "not a Google project id"},
		{"POST", "", `{"cloud":"gcp","name":"x","id":"Bad_ID"}`, 400, "Invalid project ID"},
		{"POST", "", `{"cloud":"gcp","name":"x","email":"a@b.c"}`, 400, "email is for AWS"},
		{"POST", "", `{"cloud":"aws","name":"x","iam":"maybe"}`, 400, "iam must be"},
		{"POST", "", `{"cloud":"aws","name":"x","color":"red"}`, 400, "unknown field"},
		{"POST", "", `not json`, 400, "not the JSON"},
		{"POST", "", `{"cloud":"aws","name":"other","id":"111111111111"}`, 409, "already exists"},
		{"POST", "", `{"cloud":"aws","name":"DEV"}`, 409, "already named"},
		{"POST", "", `{"cloud":"gcp","name":"other","id":"shop-backend"}`, 409, "already exists"},
		{"PATCH", "/999999999999999", `{"name":"x"}`, 404, "no account"},
		{"PATCH", "/111111111111", `{}`, 400, "send name"},
		{"PATCH", "/111111111111", `{"iam":"maybe"}`, 400, "iam must be"},
		{"PATCH", "/111111111111", `{"name":""}`, 400, "name is required"},
		{"PATCH", "/shop-backend", `{"name":"dev"}`, 200, ""}, // a Google project may share a name with an AWS account
		{"PATCH", "/111111111111", `{"name":"dev","bogus":1}`, 400, "unknown field"},
	} {
		code, b := do(t, c.method, srv.URL+"/_pogi/api/accounts"+c.path, c.body)
		if code != c.code || !strings.Contains(b, c.msg) {
			t.Errorf("%s %s %s: %d %s (want %d %q)", c.method, c.path, c.body, code, b, c.code, c.msg)
		}
	}
	// A project that was never created can be used but not renamed.
	do(t, "GET", srv.URL+"/v1/projects/seen-project/topics", "")
	if code, b := do(t, "PATCH", srv.URL+"/_pogi/api/accounts/seen-project", `{"name":"x"}`); code != 409 || !strings.Contains(b, "only in use") {
		t.Errorf("rename of a project that is in use: %d %s", code, b)
	}
}

// Two creates of the same name at once: one wins, the other is refused.
func TestAccountCreateTwiceAtOnce(t *testing.T) {
	srv := pogi.Start(t)
	codes := make(chan int, 8)
	for range 8 {
		go func() {
			code, _ := do(t, "POST", srv.URL+"/_pogi/api/accounts", `{"cloud":"azure","name":"same"}`)
			codes <- code
		}()
	}
	n201 := 0
	for range 8 {
		if <-codes == 201 {
			n201++
		}
	}
	if n201 != 1 {
		t.Errorf("%d creates of one name succeeded", n201)
	}
}

// organizationsOf lists the organization's accounts by id and name, as the AWS API says them.
func organizationsOf(t *testing.T, srv *pogi.Running) map[string]string {
	t.Helper()
	sdk := organizations.NewFromConfig(awstest.Config(t, srv.URL))
	out, err := sdk.ListAccounts(context.Background(), &organizations.ListAccountsInput{})
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]string{}
	for _, a := range out.Accounts {
		m[aws.ToString(a.Id)] = aws.ToString(a.Name)
	}
	return m
}

// setIAM gives an account its own IAM mode through the admin API.
func setIAM(t *testing.T, srv *pogi.Running, id, mode string) {
	t.Helper()
	if code, _, b := acctCall(t, srv, "PATCH", "/"+id, `{"iam":"`+mode+`"}`); code != 200 {
		t.Fatalf("set %s to %s: %d %s", id, mode, code, b)
	}
}

// One pogi, IAM strict in account A and off in account B, in each cloud: the same unprivileged caller is
// refused in A and allowed in B.
func TestIAMModePerAccountAWS(t *testing.T) {
	ctx := context.Background()
	srv := pogi.Start(t) // global mode off
	const a, b = "111111111111", "222222222222"
	queues := func(account string) error {
		root := awstest.ConfigAs(t, srv.URL, account, "x", "")
		admin := iam.NewFromConfig(root)
		if _, err := admin.CreateUser(ctx, &iam.CreateUserInput{UserName: aws.String("worker")}); err != nil {
			t.Fatal(err)
		}
		key, err := admin.CreateAccessKey(ctx, &iam.CreateAccessKeyInput{UserName: aws.String("worker")})
		if err != nil {
			t.Fatal(err)
		}
		_, err = sqs.NewFromConfig(awstest.ConfigAs(t, srv.URL, *key.AccessKey.AccessKeyId, *key.AccessKey.SecretAccessKey, "")).ListQueues(ctx, &sqs.ListQueuesInput{})
		return err
	}
	for _, id := range []string{a, b} { // an account is listed once a request names it
		sqs.NewFromConfig(awstest.ConfigAs(t, srv.URL, id, "x", "")).ListQueues(ctx, &sqs.ListQueuesInput{})
	}
	setIAM(t, srv, a, "strict")
	setIAM(t, srv, b, "off")
	if err := queues(a); err == nil || !strings.Contains(err.Error(), "not authorized") {
		t.Errorf("strict account: %v", err)
	}
	if err := queues(b); err != nil {
		t.Errorf("account with IAM off: %v", err)
	}
	if got := accounts(t, srv, "?cloud=aws"); got[a].IAM != "strict" || got[b].IAM != "off" || got[a].IAMMode != "strict" {
		t.Errorf("list: %+v %+v", got[a], got[b])
	}
	// "default" goes back to the global mode.
	setIAM(t, srv, a, "default")
	if got := accounts(t, srv, "?cloud=aws"); got[a].IAM != "default" || got[a].IAMMode != "off" {
		t.Errorf("after default: %+v", got[a])
	}
}

func TestIAMModePerAccountGoogle(t *testing.T) {
	srv := pogi.Start(t)
	call := func(method, path, token, body string) int {
		hdr := []string{"Content-Type", "application/json"}
		if token != "" {
			hdr = append(hdr, "Authorization", "Bearer "+token)
		}
		code, _ := do(t, method, srv.URL+path, body, hdr...)
		return code
	}
	for _, p := range []string{"alpha-proj", "beta-proj"} {
		do(t, "PUT", srv.URL+"/v1/projects/"+p+"/topics/orders", "")
		_, b := do(t, "POST", srv.URL+"/v1/projects/"+p+"/serviceAccounts", `{"accountId":"worker","serviceAccount":{}}`, "Content-Type", "application/json")
		var sa struct{ Email string }
		json.Unmarshal([]byte(b), &sa)
		if sa.Email == "" {
			t.Fatalf("service account in %s: %s", p, b)
		}
		tok := gapi.AccessToken(sa.Email, "", time.Hour)
		if p == "alpha-proj" {
			setIAM(t, srv, p, "strict")
		} else {
			setIAM(t, srv, p, "off")
		}
		want := map[string]int{"alpha-proj": 403, "beta-proj": 200}[p]
		if code := call("POST", "/v1/projects/"+p+"/topics/orders:publish", tok, `{"messages":[{"data":"aGk="}]}`); code != want {
			t.Errorf("publish in %s: %d, want %d", p, code, want)
		}
	}
}

func TestIAMModePerAccountAzure(t *testing.T) {
	srv := pogi.Start(t)
	const a, b = "aaaaaaaa-0000-0000-0000-000000000001", "bbbbbbbb-0000-0000-0000-000000000002"
	arm := func(method, path, token, body string) (int, map[string]any) {
		hdr := []string{"Content-Type", "application/json", "Metadata", "true"}
		if token != "" {
			hdr = append(hdr, "Authorization", "Bearer "+token)
		}
		code, out := do(t, method, srv.URL+path, body, hdr...)
		var m map[string]any
		json.Unmarshal([]byte(out), &m)
		return code, m
	}
	code, doc := arm("PUT", "/subscriptions/"+core.AzureSubscription+"/resourceGroups/pogi/providers/Microsoft.ManagedIdentity/userAssignedIdentities/worker?api-version=2022-04-01", "", `{"location":"eastus"}`)
	if code/100 != 2 {
		t.Fatalf("identity: %d %v", code, doc)
	}
	clientID := doc["properties"].(map[string]any)["clientId"].(string)
	code, tok := arm("GET", "/metadata/identity/oauth2/token?api-version=2018-02-01&resource="+url.QueryEscape(srv.URL)+"&client_id="+clientID, "", "")
	if code != 200 {
		t.Fatalf("token: %d %v", code, tok)
	}
	token := tok["access_token"].(string)
	for _, id := range []string{a, b} { // a subscription is listed once a request names it
		if c, _ := arm("GET", "/subscriptions/"+id+"?api-version=2022-12-01", "", ""); c != 200 {
			t.Fatal(c)
		}
	}
	setIAM(t, srv, a, "strict")
	setIAM(t, srv, b, "off")
	list := "/providers/Microsoft.Storage/storageAccounts?api-version=2022-09-01"
	if c, m := arm("GET", "/subscriptions/"+a+list, token, ""); c != 403 || m["error"].(map[string]any)["code"] != "AuthorizationFailed" {
		t.Errorf("strict subscription: %d %v", c, m)
	}
	if c, m := arm("GET", "/subscriptions/"+b+list, token, ""); c != 200 {
		t.Errorf("subscription with IAM off: %d %v", c, m)
	}
}

// A per-account IAM mode and an AWS account name survive a restart with --persist and ride in snapshots;
// a reset clears them.
func TestAccountSettingsPersist(t *testing.T) {
	dir := t.TempDir()
	srv := pogi.New(pogi.Config{DataDir: dir, Persist: true}, nil)
	if err := srv.Hub.OpenStorage(); err != nil {
		t.Fatal(err)
	}
	h := srv.Hub
	h.SetAccountIAM(core.AWS, "111111111111", "strict")
	h.SetAccountIAM(core.GCP, "alpha-proj", "soft")
	h.SetAccountName("111111111111", "dev")
	snap, err := h.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	h.Close() // saves once more

	again := pogi.New(pogi.Config{DataDir: dir, Persist: true}, nil)
	if err := again.Hub.OpenStorage(); err != nil {
		t.Fatal(err)
	}
	defer again.Hub.Close()
	check := func(when string) {
		t.Helper()
		g := again.Hub
		if g.IAMModeFor(core.AWS, "111111111111") != "strict" || g.IAMModeFor(core.GCP, "alpha-proj") != "soft" || g.IAMModeFor(core.AWS, "222222222222") != g.IAMMode() {
			t.Errorf("%s: modes are not as saved", when)
		}
		if g.AccountNameSet("111111111111") != "dev" {
			t.Errorf("%s: the name is lost", when)
		}
	}
	check("after a restart")
	again.Hub.Reset()
	if again.Hub.AccountNameSet("111111111111") != "" || again.Hub.IAMModeFor(core.AWS, "111111111111") != again.Hub.IAMMode() {
		t.Error("a reset left the settings")
	}
	if err := again.Hub.Restore(snap); err != nil {
		t.Fatal(err)
	}
	check("after loading a snapshot")
}

// Closing an account works as it does on the real cloud, and one place refuses the calls.
func TestCloseAWSAccount(t *testing.T) {
	ctx := context.Background()
	srv := pogi.Start(t)
	_, a, _ := acctCall(t, srv, "POST", "", `{"cloud":"aws","name":"dev"}`)
	queues := func(id string) error {
		_, err := sqs.NewFromConfig(awstest.ConfigAs(t, srv.URL, id, "x", "")).ListQueues(ctx, &sqs.ListQueuesInput{})
		return err
	}
	if err := queues(a.ID); err != nil {
		t.Fatal(err)
	}
	if code, r, b := acctCall(t, srv, "DELETE", "/"+a.ID, ""); code != 200 || r.Status != "closed" {
		t.Fatalf("close: %d %s", code, b)
	}
	if err := queues(a.ID); err == nil || !strings.Contains(err.Error(), "AccountProblem") {
		t.Errorf("a call as the closed account: %v", err)
	}
	if err := queues("000000000000"); err != nil {
		t.Errorf("the management account is refused: %v", err)
	}
	if got := accounts(t, srv, "?cloud=aws"); got[a.ID].Status != "closed" || !got[a.ID].Created {
		t.Errorf("the list: %+v", got[a.ID])
	}
	for _, c := range []struct {
		method, path string
		code         int
		msg          string
	}{
		{"POST", "/" + a.ID + "/reopen", 409, "cannot reopen"},
		{"DELETE", "/" + a.ID, 400, "already closed"},
		{"DELETE", "/000000000000", 409, "default account"},
		{"DELETE", "/999999999999", 404, "no account"},
		{"POST", "/000000000000/reopen", 409, "is not closed"},
	} {
		if code, _, b := acctCall(t, srv, c.method, c.path, ""); code != c.code || !strings.Contains(b, c.msg) {
			t.Errorf("%s %s: %d %s (want %d %q)", c.method, c.path, code, b, c.code, c.msg)
		}
	}
	// A key that only names an account nobody created cannot be closed; a reset clears the closing.
	queues("333333333333")
	if code, _, b := acctCall(t, srv, "DELETE", "/333333333333", ""); code != 409 || !strings.Contains(b, "only in use") {
		t.Errorf("close of an account in use: %d %s", code, b)
	}
	do(t, "POST", srv.URL+"/_pogi/api/reset", "")
	if err := queues(a.ID); err != nil {
		t.Errorf("after a reset: %v", err)
	}
}

func TestCloseAWSManagementAccount(t *testing.T) {
	srv := pogi.Start(t)
	acctCall(t, srv, "POST", "", `{"cloud":"aws","name":"dev"}`)
	if code, _, b := acctCall(t, srv, "DELETE", "/000000000000", ""); code != 409 {
		t.Errorf("the management account was closed: %d %s", code, b)
	}
}

func TestCloseGoogleProject(t *testing.T) {
	srv := pogi.Start(t)
	_, p, _ := acctCall(t, srv, "POST", "", `{"cloud":"gcp","name":"Shop Backend"}`)
	topic := "/v1/projects/" + p.ID + "/topics/orders"
	if code, b := do(t, "PUT", srv.URL+topic, ""); code != 200 {
		t.Fatalf("create topic: %d %s", code, b)
	}
	if code, r, b := acctCall(t, srv, "DELETE", "/"+p.ID, ""); code != 200 || r.Status != "closed" {
		t.Fatalf("close: %d %s", code, b)
	}
	if code, b := do(t, "GET", srv.URL+topic, ""); code != 403 || !strings.Contains(b, "PERMISSION_DENIED") {
		t.Errorf("a call to the closed project: %d %s", code, b)
	}
	if code, b := do(t, "GET", srv.URL+"/v3/projects/"+p.ID, ""); code != 200 || !strings.Contains(b, "DELETE_REQUESTED") {
		t.Errorf("Resource Manager still answers: %d %s", code, b)
	}
	if got := accounts(t, srv, "?cloud=gcp"); got[p.ID].Status != "closed" {
		t.Errorf("the list: %+v", got[p.ID])
	}
	if code, _, b := acctCall(t, srv, "DELETE", "/pogi", ""); code != 409 || !strings.Contains(b, "default project") {
		t.Errorf("the default project: %d %s", code, b)
	}
	if code, r, b := acctCall(t, srv, "POST", "/"+p.ID+"/reopen", ""); code != 200 || r.Status != "active" {
		t.Fatalf("reopen: %d %s", code, b)
	}
	if code, b := do(t, "GET", srv.URL+topic, ""); code != 200 {
		t.Errorf("after reopen: %d %s", code, b)
	}
	// Google's own DeleteProject and Undelete close and reopen it the same way.
	do(t, "DELETE", srv.URL+"/v3/projects/"+p.ID, "")
	if code, _ := do(t, "GET", srv.URL+topic, ""); code != 403 {
		t.Errorf("after DeleteProject: %d", code)
	}
	do(t, "POST", srv.URL+"/v3/projects/"+p.ID+":undelete", "{}", "Content-Type", "application/json")
	if code, _ := do(t, "GET", srv.URL+topic, ""); code != 200 {
		t.Errorf("after undelete: %d", code)
	}
}

func TestCloseAzureSubscription(t *testing.T) {
	srv := pogi.Start(t)
	_, s, _ := acctCall(t, srv, "POST", "", `{"cloud":"azure","name":"Platform"}`)
	group := "/subscriptions/" + s.ID + "/resourceGroups/rg1?api-version=2021-04-01"
	put := func() (int, string) {
		return do(t, "PUT", srv.URL+group, `{"location":"eastus"}`, "Content-Type", "application/json")
	}
	if code, b := put(); code != 200 && code != 201 {
		t.Fatalf("create group: %d %s", code, b)
	}
	if code, r, b := acctCall(t, srv, "DELETE", "/"+s.ID, ""); code != 200 || r.Status != "closed" {
		t.Fatalf("close: %d %s", code, b)
	}
	if code, b := put(); code != 409 || !strings.Contains(b, "ReadOnlyDisabledSubscription") {
		t.Errorf("a write to the disabled subscription: %d %s", code, b)
	}
	if code, b := do(t, "GET", srv.URL+group, ""); code != 200 {
		t.Errorf("a read must still work: %d %s", code, b)
	}
	if _, b := do(t, "GET", srv.URL+"/subscriptions/"+s.ID+"?api-version=2022-12-01", ""); !strings.Contains(b, `"state":"Disabled"`) {
		t.Errorf("state: %s", b)
	}
	if code, _, b := acctCall(t, srv, "DELETE", "/"+core.AzureSubscription, ""); code != 409 || !strings.Contains(b, "default subscription") {
		t.Errorf("the default subscription: %d %s", code, b)
	}
	if code, r, b := acctCall(t, srv, "POST", "/"+s.ID+"/reopen", ""); code != 200 || r.Status != "active" {
		t.Fatalf("reopen: %d %s", code, b)
	}
	if code, b := put(); code != 200 && code != 201 {
		t.Errorf("after reopen: %d %s", code, b)
	}
	// Azure's own cancel and enable do the same, and enable itself is never refused.
	do(t, "POST", srv.URL+"/subscriptions/"+s.ID+"/providers/Microsoft.Subscription/cancel?api-version=2021-10-01", "")
	if code, _ := put(); code != 409 {
		t.Errorf("after cancel: %d", code)
	}
	if code, _ := do(t, "POST", srv.URL+"/subscriptions/"+s.ID+"/providers/Microsoft.Subscription/enable?api-version=2021-10-01", ""); code != 200 {
		t.Errorf("enable on a disabled subscription: %d", code)
	}
}

// A closed account stays closed after a restart with --persist and after a snapshot load.
func TestClosedSurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	srv := pogi.New(pogi.Config{DataDir: dir, Persist: true}, nil)
	if err := srv.Hub.OpenStorage(); err != nil {
		t.Fatal(err)
	}
	m := func(h *core.Hub) core.AccountManager {
		for _, s := range h.Services() {
			if m, ok := s.(core.AccountManager); ok && s.Info().Cloud == core.GCP {
				return m
			}
		}
		t.Fatal("no google account service")
		return nil
	}
	if _, err := m(srv.Hub).CreateAccount(core.NewAccount{Name: "Shop Backend"}); err != nil {
		t.Fatal(err)
	}
	if err := m(srv.Hub).CloseAccount("shop-backend"); err != nil {
		t.Fatal(err)
	}
	snap, _ := srv.Hub.Snapshot()
	srv.Hub.Close()

	again := pogi.New(pogi.Config{DataDir: dir, Persist: true}, nil)
	if err := again.Hub.OpenStorage(); err != nil {
		t.Fatal(err)
	}
	defer again.Hub.Close()
	closed := func() string {
		for _, a := range again.Hub.Accounts(core.GCP) {
			if a.ID == "shop-backend" {
				return a.Status
			}
		}
		return "missing"
	}
	if closed() != "closed" {
		t.Errorf("after a restart: %s", closed())
	}
	again.Hub.Reset()
	if closed() != "missing" {
		t.Errorf("after a reset: %s", closed())
	}
	if err := again.Hub.Restore(snap); err != nil {
		t.Fatal(err)
	}
	if closed() != "closed" {
		t.Errorf("after loading the snapshot: %s", closed())
	}
}

type envAnswer struct {
	Cloud, Account, As string
	Env                map[string][]string
	Expires            string
	Note               string
}

func envFor(t *testing.T, srv *pogi.Running, id, as string) (int, envAnswer, string) {
	t.Helper()
	code, b := do(t, "GET", srv.URL+"/_pogi/api/accounts/"+id+"/env?as="+url.QueryEscape(as), "")
	var e envAnswer
	json.Unmarshal([]byte(b), &e)
	return code, e, b
}

// line finds the value of a variable in an answer's lines for one tool.
func line(e envAnswer, tool, name string) string {
	for _, l := range e.Env[tool] {
		if v, ok := strings.CutPrefix(l, name+"="); ok {
			return v
		}
	}
	return ""
}

func TestAccountEnvAWS(t *testing.T) {
	ctx := context.Background()
	srv := pogi.Start(t)
	const acct = "111111111111"
	root := awstest.ConfigAs(t, srv.URL, acct, "x", "")
	admin := iam.NewFromConfig(root)
	admin.CreateUser(ctx, &iam.CreateUserInput{UserName: aws.String("worker")})
	admin.CreateRole(ctx, &iam.CreateRoleInput{RoleName: aws.String("deployer"),
		AssumeRolePolicyDocument: aws.String(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole"}]}`)})
	sqs.NewFromConfig(awstest.ConfigAs(t, srv.URL, "222222222222", "x", "")).ListQueues(ctx, &sqs.ListQueuesInput{}) // a second account, in use
	who := func(e envAnswer) string {
		cfg := awstest.ConfigAs(t, srv.URL, line(e, "aws", "AWS_ACCESS_KEY_ID"), line(e, "aws", "AWS_SECRET_ACCESS_KEY"), line(e, "aws", "AWS_SESSION_TOKEN"))
		out, err := sts.NewFromConfig(cfg).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
		if err != nil {
			t.Fatal(err)
		}
		return aws.ToString(out.Arn)
	}
	code, e, b := envFor(t, srv, acct, "")
	if code != 200 || e.Cloud != "aws" || who(e) != "arn:aws:iam::"+acct+":root" || e.Expires != "" || len(e.Env["gcloud"]) != 0 || len(e.Env["terraform"]) != len(e.Env["aws"]) {
		t.Fatalf("root: %d %s", code, b)
	}
	code, e, b = envFor(t, srv, acct, "user:worker")
	if code != 200 || !strings.HasPrefix(line(e, "aws", "AWS_ACCESS_KEY_ID"), "AKIA") || who(e) != "arn:aws:iam::"+acct+":user/worker" {
		t.Fatalf("user: %d %s", code, b)
	}
	_, again, _ := envFor(t, srv, acct, "user:worker")
	if line(again, "aws", "AWS_ACCESS_KEY_ID") != line(e, "aws", "AWS_ACCESS_KEY_ID") {
		t.Error("a second ask made another key")
	}
	code, e, b = envFor(t, srv, acct, "role:deployer")
	if code != 200 || line(e, "aws", "AWS_SESSION_TOKEN") == "" || e.Expires == "" || !strings.Contains(e.Note, "expire") || !strings.Contains(who(e), ":assumed-role/deployer/") {
		t.Fatalf("role: %d %s", code, b)
	}
	// The two writes are in Activity, marked console, in the account.
	_, reqs := do(t, "GET", srv.URL+"/_pogi/api/requests?limit=50", "")
	if !strings.Contains(reqs, `"op":"CreateAccessKey"`) || !strings.Contains(reqs, `"op":"AssumeRole"`) || !strings.Contains(reqs, `"console":true`) {
		t.Errorf("the writes are not logged: %s", reqs)
	}
	for _, c := range []struct {
		id, as string
		code   int
		msg    string
	}{
		{acct, "user:nobody", 404, "cannot be found"},
		{"222222222222", "user:worker", 404, "cannot be found"}, // another account
		{acct, "role:nobody", 404, "cannot be found"},
		{acct, "sa:x@y", 400, "as must be"},
		{acct, "user:", 400, "as must be"},
		{"999999999999", "", 404, "no account"},
	} {
		if code, _, b := envFor(t, srv, c.id, c.as); code != c.code || !strings.Contains(b, c.msg) {
			t.Errorf("%s as %q: %d %s", c.id, c.as, code, b)
		}
	}
}

func TestAccountEnvGoogle(t *testing.T) {
	srv := pogi.Start(t)
	mk := func(project string) string {
		do(t, "PUT", srv.URL+"/v1/projects/"+project+"/topics/t", "")
		_, b := do(t, "POST", srv.URL+"/v1/projects/"+project+"/serviceAccounts", `{"accountId":"worker","serviceAccount":{}}`, "Content-Type", "application/json")
		var sa struct{ Email string }
		json.Unmarshal([]byte(b), &sa)
		return sa.Email
	}
	email := mk("alpha-proj")
	mk("beta-proj")
	code, e, b := envFor(t, srv, "alpha-proj", "")
	if code != 200 || line(e, "gcloud", "CLOUDSDK_CORE_PROJECT") != "alpha-proj" || line(e, "terraform", "GOOGLE_PROJECT") != "alpha-proj" || len(e.Env["aws"]) != 0 {
		t.Fatalf("project: %d %s", code, b)
	}
	code, e, b = envFor(t, srv, "alpha-proj", "sa:"+email)
	path := line(e, "terraform", "GOOGLE_APPLICATION_CREDENTIALS")
	if code != 200 || path == "" || path != line(e, "gcloud", "CLOUDSDK_AUTH_CREDENTIAL_FILE_OVERRIDE") || !strings.HasPrefix(path, srv.Hub.Cfg.DataDir) {
		t.Fatalf("service account: %d %s", code, b)
	}
	file, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var kf map[string]any
	json.Unmarshal(file, &kf)
	if kf["type"] != "service_account" || kf["client_email"] != email || kf["project_id"] != "alpha-proj" {
		t.Errorf("key file: %v", kf)
	}
	if st, _ := os.Stat(path); st.Mode().Perm() != 0o600 {
		t.Errorf("key file mode %v", st.Mode())
	}
	_, e2, _ := envFor(t, srv, "alpha-proj", "sa:"+email)
	if line(e2, "terraform", "GOOGLE_APPLICATION_CREDENTIALS") != path {
		t.Error("a second ask wrote another file")
	}
	if again, _ := os.ReadFile(path); string(again) != string(file) {
		t.Error("a second ask replaced the key")
	}
	for _, c := range []struct {
		id, as string
		code   int
		msg    string
	}{
		{"beta-proj", "sa:" + email, 404, "does not exist"}, // a service account of another project
		{"alpha-proj", "sa:nobody@alpha-proj.iam.gserviceaccount.com", 404, "does not exist"},
		{"alpha-proj", "x", 400, "as must be"},
	} {
		if code, _, b := envFor(t, srv, c.id, c.as); code != c.code || !strings.Contains(b, c.msg) {
			t.Errorf("%s as %q: %d %s", c.id, c.as, code, b)
		}
	}
}

func TestAccountEnvAzure(t *testing.T) {
	srv := pogi.Start(t)
	_, s, _ := acctCall(t, srv, "POST", "", `{"cloud":"azure","name":"Platform"}`)
	code, e, b := envFor(t, srv, s.ID, "")
	if code != 200 || line(e, "az", "AZURE_SUBSCRIPTION_ID") != s.ID || line(e, "terraform", "ARM_SUBSCRIPTION_ID") != s.ID || line(e, "terraform", "ARM_TENANT_ID") == "" {
		t.Fatalf("subscription: %d %s", code, b)
	}
	_, app := do(t, "POST", srv.URL+"/v1.0/applications", `{"displayName":"deployer"}`, "Content-Type", "application/json", "Authorization", "Bearer pogi-token")
	var a struct {
		AppID string `json:"appId"`
	}
	json.Unmarshal([]byte(app), &a)
	if a.AppID == "" {
		t.Fatalf("application: %s", app)
	}
	code, e, b = envFor(t, srv, s.ID, "sp:"+a.AppID)
	secret := line(e, "terraform", "ARM_CLIENT_SECRET")
	if code != 200 || secret == "" || line(e, "terraform", "ARM_CLIENT_ID") != a.AppID || line(e, "az", "AZURE_CLIENT_SECRET") != secret {
		t.Fatalf("service principal: %d %s", code, b)
	}
	_, e2, _ := envFor(t, srv, s.ID, "sp:"+a.AppID)
	if line(e2, "terraform", "ARM_CLIENT_SECRET") == secret {
		t.Error("a second ask must make a new secret")
	}
	// The secret signs in at pogi's token endpoint.
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {a.AppID}, "client_secret": {secret}, "scope": {"https://management.azure.com/.default"}}
	if code, b := do(t, "POST", srv.URL+"/"+line(e, "az", "AZURE_TENANT_ID")+"/oauth2/v2.0/token", form.Encode(), "Content-Type", "application/x-www-form-urlencoded"); code != 200 || !strings.Contains(b, "access_token") {
		t.Errorf("token with the new secret: %d %s", code, b)
	}
	if code, _, b := envFor(t, srv, s.ID, "sp:11111111-1111-1111-1111-111111111111"); code != 404 || !strings.Contains(b, "No app") {
		t.Errorf("unknown app: %d %s", code, b)
	}
	if code, _, b := envFor(t, srv, s.ID, "user:x"); code != 400 || !strings.Contains(b, "as must be") {
		t.Errorf("bad as: %d %s", code, b)
	}
	acctCall(t, srv, "DELETE", "/"+s.ID, "")
	if code, _, b := envFor(t, srv, s.ID, ""); code != 409 || !strings.Contains(b, "closed") {
		t.Errorf("closed: %d %s", code, b)
	}
}
