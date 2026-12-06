package test

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/sqs"
	"github.com/nrndev/pogi"
	aiam "github.com/nrndev/pogi/internal/aws/iam"
	"github.com/nrndev/pogi/internal/awstest"
	"github.com/nrndev/pogi/internal/azure/rbac"
	"github.com/nrndev/pogi/internal/core"
	"github.com/nrndev/pogi/internal/gcp/gapi"
	giam "github.com/nrndev/pogi/internal/gcp/iam"
)

// iamCall calls /_pogi/api/iam and returns the status and the JSON body as a map.
func iamCall(t *testing.T, srv *pogi.Running, method, path, body string) (int, map[string]any) {
	t.Helper()
	code, b := do(t, method, srv.URL+"/_pogi/api/iam"+path, body)
	var m map[string]any
	if err := json.Unmarshal([]byte(b), &m); err != nil {
		t.Fatalf("%s %s: %d not JSON: %s", method, path, code, b)
	}
	return code, m
}

func wantErr(t *testing.T, srv *pogi.Running, method, path, body, field string) {
	t.Helper()
	code, m := iamCall(t, srv, method, path, body)
	if msg, _ := m["error"].(string); code != 400 || !strings.Contains(msg, field) {
		t.Errorf("%s %s %s: want 400 naming %q, got %d %v", method, path, body, field, code, m)
	}
}

// Every input is checked where it enters, and the error names the field.
func TestIAMAPIRefusals(t *testing.T) {
	srv := pogi.Start(t)
	for _, c := range []struct{ method, path, body, field string }{
		{"PUT", "", `{"mode":"loud"}`, "mode"},
		{"PUT", "", `{"mod":"soft"}`, "mod"},
		{"GET", "/identities?cloud=gcloud", "", "cloud"},
		{"GET", "/identities?cloud=aws&account=999999999999", "", "account"},
		{"GET", "/access?account=000000000000&identity=x", "", "cloud"},
		{"GET", "/access?cloud=aws", "", "identity"},
		{"GET", "/access?cloud=aws&identity=arn:aws:iam::000000000000:user/ghost", "", "identity"},
		{"POST", "/simulate", `{"cloud":"aws","identity":"x"}`, "action"},
		{"POST", "/simulate", `{"cloud":"azure","action":"a"}`, "identity"},
		{"POST", "/simulate", `{"cloud":"nope","action":"a","identity":"x"}`, "cloud"},
		{"POST", "/simulate", `not json`, "JSON"},
		{"GET", "/decisions?limit=0", "", "limit"},
		{"GET", "/decisions?limit=1001", "", "limit"},
		{"GET", "/decisions?limit=many", "", "limit"},
		{"GET", "/decisions?account=nobody", "", "account"},
		{"GET", "/policy?cloud=aws&identity=x&format=xml", "", "identity"},
		{"POST", "/policy/attach", `{"cloud":"gcp","identity":"user:ghost@example.com"}`, "identity"},
	} {
		wantErr(t, srv, c.method, c.path, c.body, c.field)
	}
	if code, m := iamCall(t, srv, "PUT", "", `{"mode":"soft"}`); code != 200 || m["mode"] != "soft" {
		t.Fatalf("set mode: %d %v", code, m)
	}
	if _, m := iamCall(t, srv, "GET", "", ""); m["mode"] != "soft" || len(m["accounts"].([]any)) < 3 {
		t.Errorf("mode: %v", m)
	}
	if _, m := iamCall(t, srv, "GET", "/decisions?limit=1000", ""); m["decisions"] == nil {
		t.Errorf("decisions: %v", m)
	}
}

func awsUser(t *testing.T, srv *pogi.Running, account, name, policy string) string {
	t.Helper()
	ctx := context.Background()
	admin := iam.NewFromConfig(awstest.ConfigAs(t, srv.URL, account, "x", ""))
	u, err := admin.CreateUser(ctx, &iam.CreateUserInput{UserName: aws.String(name)})
	if err != nil {
		t.Fatal(err)
	}
	if policy != "" {
		if _, err := admin.PutUserPolicy(ctx, &iam.PutUserPolicyInput{UserName: aws.String(name), PolicyName: aws.String("send"), PolicyDocument: aws.String(policy)}); err != nil {
			t.Fatal(err)
		}
	}
	return *u.User.Arn
}

const sendPolicy = `{"Version":"2012-10-17","Statement":[{"Sid":"AllowSend","Effect":"Allow","Action":"sqs:SendMessage","Resource":"*"}]}`

// Two accounts with a user of the same name are told apart, and a closed account still answers.
func TestIAMAPIAWS(t *testing.T) {
	srv := pogi.Start(t)
	const a, b = "111111111111", "222222222222"
	arnA, arnB := awsUser(t, srv, a, "alice", sendPolicy), awsUser(t, srv, b, "alice", "")
	sim := func(account, arn, action string) map[string]any {
		t.Helper()
		code, m := iamCall(t, srv, "POST", "/simulate", `{"cloud":"aws","account":"`+account+`","identity":"`+arn+`","action":"`+action+`","resource":"*"}`)
		if code != 200 {
			t.Fatalf("simulate: %d %v", code, m)
		}
		return m
	}
	if _, m := iamCall(t, srv, "GET", "/identities?cloud=aws&account="+a, ""); len(m["identities"].([]any)) != 1 || m["identities"].([]any)[0].(map[string]any)["id"] != arnA {
		t.Errorf("identities of A: %v", m)
	}
	if m := sim(a, arnA, "sqs:SendMessage"); m["decision"] != "allowed" || !strings.Contains(m["by"].(string), "AllowSend") {
		t.Errorf("A allowed: %v", m)
	}
	if m := sim(a, arnA, "sqs:DeleteQueue"); m["decision"] != "denied" || m["kind"] != "implicitDeny" {
		t.Errorf("A denied: %v", m)
	}
	if m := sim(b, arnB, "sqs:SendMessage"); m["decision"] != "denied" {
		t.Errorf("B has no policy: %v", m)
	}
	// B's account does not know A's user, though the name is the same
	if code, m := iamCall(t, srv, "POST", "/simulate", `{"cloud":"aws","account":"`+b+`","identity":"`+arnA+`","action":"sqs:SendMessage"}`); code != 400 {
		t.Errorf("A's user in B: %d %v", code, m)
	}
	if _, m := iamCall(t, srv, "GET", "/access?cloud=aws&account="+a+"&identity="+url.QueryEscape(arnA), ""); len(m["grants"].([]any)) != 1 || m["grants"].([]any)[0].(map[string]any)["kind"] != "inline" {
		t.Errorf("access: %v", m)
	}

	// simulating never records and never logs a decision
	srv.Hub.SetIAMMode("soft")
	before := len(srv.Hub.Requests.Query(0, 0, "", "", false))
	rec := len(giamRecorded(srv))
	sim(a, arnA, "sqs:SendMessage")
	if n := len(srv.Hub.Requests.Query(0, 0, "", "", false)); n != before {
		t.Errorf("simulate logged %d requests", n-before)
	}
	if len(giamRecorded(srv)) != rec {
		t.Error("simulate recorded a call")
	}

	// a closed account still answers reads and simulations
	code, out := do(t, "POST", srv.URL+"/_pogi/api/accounts", `{"cloud":"aws","name":"retired"}`)
	var acc core.Account
	if json.Unmarshal([]byte(out), &acc) != nil || code != 201 && code != 200 {
		t.Fatalf("create: %d %s", code, out)
	}
	arnC := awsUser(t, srv, acc.ID, "alice", sendPolicy)
	if code, out := do(t, "DELETE", srv.URL+"/_pogi/api/accounts/"+acc.ID, ""); code != 200 {
		t.Fatalf("close: %d %s", code, out)
	}
	if m := sim(acc.ID, arnC, "sqs:SendMessage"); m["decision"] != "allowed" {
		t.Errorf("closed account: %v", m)
	}
	if code, _ := iamCall(t, srv, "GET", "/access?cloud=aws&account="+acc.ID+"&identity="+url.QueryEscape(arnC), ""); code != 200 {
		t.Errorf("access on a closed account: %d", code)
	}
}

func giamRecorded(srv *pogi.Running) []giam.Principal { return giam.Recorded(srv.Hub) }

func TestIAMAPIGoogle(t *testing.T) {
	srv := pogi.Start(t)
	svc := srv.Hub.Service("gcpiam").(*giam.Service)
	if err := svc.CreateUser("alice@example.com"); err != nil {
		t.Fatal(err)
	}
	code, b := do(t, "POST", srv.URL+"/v1/projects/pogi:setIamPolicy", `{"policy":{"version":3,"bindings":[{"role":"roles/pubsub.viewer","members":["user:alice@example.com"],"condition":{"title":"c","expression":"request.time < timestamp(\"2099-01-01T00:00:00Z\")"}}]}}`)
	if code != 200 {
		t.Fatalf("bind: %d %s", code, b)
	}
	_, m := iamCall(t, srv, "GET", "/identities?cloud=gcp&account=pogi", "")
	if ids := m["identities"].([]any); len(ids) != 1 || ids[0].(map[string]any)["id"] != "user:alice@example.com" {
		t.Errorf("identities: %v", m)
	}
	_, m = iamCall(t, srv, "GET", "/access?cloud=gcp&identity=alice@example.com", "") // the bare email is taken too
	if g := m["grants"].([]any); len(g) != 1 || g[0].(map[string]any)["name"] != "roles/pubsub.viewer" || !strings.Contains(g[0].(map[string]any)["condition"].(string), "2099") {
		t.Errorf("access: %v", m)
	}
	body := `{"cloud":"gcp","identity":"user:alice@example.com","action":"pubsub.topics.get","resource":"projects/pogi/topics/orders"`
	if _, m = iamCall(t, srv, "POST", "/simulate", body+`}`); m["decision"] != "allowed" || !strings.Contains(m["by"].(string), "roles/pubsub.viewer") || !strings.Contains(m["by"].(string), "condition") {
		t.Errorf("allowed: %v", m)
	}
	// after the condition's time: the same binding no longer counts
	if _, m = iamCall(t, srv, "POST", "/simulate", body+`,"context":{"time":"2100-01-01T00:00:00Z"}}`); m["decision"] != "denied" {
		t.Errorf("after the time: %v", m)
	}
	if _, m = iamCall(t, srv, "POST", "/simulate", strings.Replace(body, "topics.get", "topics.delete", 1)+`}`); m["decision"] != "denied" || m["reason"] == "" {
		t.Errorf("denied: %v", m)
	}
	wantErr(t, srv, "POST", "/simulate", body+`,"context":{"colour":"red"}}`, "context")
	wantErr(t, srv, "POST", "/simulate", body+`,"context":{"time":"yesterday"}}`, "time")
	wantErr(t, srv, "POST", "/simulate", strings.Replace(body, "projects/pogi", "projects/other", 1)+`}`, "resource")
	wantErr(t, srv, "POST", "/simulate", strings.Replace(body, "pubsub.topics.get", "nope.things.get", 1)+`}`, "")
}

func TestIAMAPIAzure(t *testing.T) {
	srv := pogi.Start(t, pogi.Config{Services: []string{"arm", "entra", "graph", "azblob"}})
	const sub = core.AzureSubscription
	rg := "/subscriptions/" + sub + "/resourceGroups/rg1"
	put := func(path string, body any) map[string]any {
		t.Helper()
		bb, _ := json.Marshal(body)
		code, out := do(t, "PUT", srv.URL+path+"?api-version=2022-04-01", string(bb), "Content-Type", "application/json")
		if code/100 != 2 {
			t.Fatalf("PUT %s: %d %s", path, code, out)
		}
		var m map[string]any
		json.Unmarshal([]byte(out), &m)
		return m
	}
	put(rg, map[string]any{"location": "eastus"})
	id := put(rg+"/providers/Microsoft.ManagedIdentity/userAssignedIdentities/worker", map[string]any{"location": "eastus"})
	oid := id["properties"].(map[string]any)["principalId"].(string)
	const reader = "acdd72a7-3385-48ef-bd42-f606fba81ae7"
	put(rg+"/providers/Microsoft.Authorization/roleAssignments/"+core.UUID(), map[string]any{"properties": map[string]any{
		"roleDefinitionId": "/subscriptions/" + sub + "/providers/Microsoft.Authorization/roleDefinitions/" + reader, "principalId": oid, "principalType": "ServicePrincipal"}})

	_, m := iamCall(t, srv, "GET", "/identities?cloud=azure&account="+sub, "")
	found := false
	for _, i := range m["identities"].([]any) {
		found = found || i.(map[string]any)["id"] == oid && i.(map[string]any)["kind"] == "managedIdentity"
	}
	if !found {
		t.Errorf("managed identity not listed: %v", m)
	}
	_, m = iamCall(t, srv, "GET", "/access?cloud=azure&identity=worker", "") // by name
	if g := m["grants"].([]any); len(g) != 1 || g[0].(map[string]any)["name"] != "Reader" || g[0].(map[string]any)["scope"] != rg {
		t.Errorf("access: %v", m)
	}
	body := `{"cloud":"azure","identity":"` + oid + `","action":"Microsoft.Resources/subscriptions/resourceGroups/read","resource":"` + rg + `/providers/Microsoft.Storage/storageAccounts/s"}`
	if _, m = iamCall(t, srv, "POST", "/simulate", body); m["decision"] != "allowed" || !strings.Contains(m["by"].(string), "Reader") || !strings.Contains(m["by"].(string), rg) {
		t.Errorf("allowed: %v", m)
	}
	if _, m = iamCall(t, srv, "POST", "/simulate", strings.Replace(body, "resourceGroups/read", "resourceGroups/delete", 1)); m["decision"] != "denied" {
		t.Errorf("denied: %v", m)
	}
	wantErr(t, srv, "POST", "/simulate", strings.Replace(body, `"resource":"`+rg, `"resource":"/subscriptions/11111111-2222-3333-4444-555555555555/resourceGroups/x`, 1), "resource")
	wantErr(t, srv, "POST", "/simulate", strings.Replace(body, `"resource"`, `"context":{"data":"maybe"},"resource"`, 1), "context")
}

// who makes calls as one non-default identity in each cloud, so each cloud's recorder has something. It
// returns the AWS user's ARN, the Google member and the Azure object ID.
func iamTraffic(t *testing.T, srv *pogi.Running) (arn, member, oid string) {
	t.Helper()
	ctx := context.Background()
	const acct = "333333333333"
	arn = awsUser(t, srv, acct, "bob", "")
	key, err := iam.NewFromConfig(awstest.ConfigAs(t, srv.URL, acct, "x", "")).CreateAccessKey(ctx, &iam.CreateAccessKeyInput{UserName: aws.String("bob")})
	if err != nil {
		t.Fatal(err)
	}
	sqs.NewFromConfig(awstest.ConfigAs(t, srv.URL, *key.AccessKey.AccessKeyId, *key.AccessKey.SecretAccessKey, "")).ListQueues(ctx, &sqs.ListQueuesInput{}) // denied in strict, recorded in every mode

	if err := srv.Hub.Service("gcpiam").(*giam.Service).CreateUser("carol@example.com"); err != nil {
		t.Fatal(err)
	}
	do(t, "GET", srv.URL+"/v1/projects/pogi/topics", "", "Authorization", "Bearer "+gapi.AccessToken("carol@example.com", "", time.Hour))
	member = "user:carol@example.com"

	rg := "/subscriptions/" + core.AzureSubscription + "/resourceGroups/rg1"
	for _, p := range []string{rg, rg + "/providers/Microsoft.ManagedIdentity/userAssignedIdentities/dave"} {
		code, out := do(t, "PUT", srv.URL+p+"?api-version=2022-04-01", `{"location":"eastus"}`, "Content-Type", "application/json")
		if code/100 != 2 {
			t.Fatalf("PUT %s: %d %s", p, code, out)
		}
		var m struct {
			Properties struct{ ClientID, PrincipalID string }
		}
		json.Unmarshal([]byte(out), &m)
		if m.Properties.ClientID != "" {
			oid = m.Properties.PrincipalID
			_, tok := do(t, "GET", srv.URL+"/metadata/identity/oauth2/token?api-version=2018-02-01&resource="+url.QueryEscape(srv.URL)+"&client_id="+m.Properties.ClientID, "", "Metadata", "true")
			var tk struct {
				Access_token string
			}
			json.Unmarshal([]byte(tok), &tk)
			do(t, "GET", srv.URL+rg+"/providers/Microsoft.Storage/storageAccounts?api-version=2022-09-01", "", "Authorization", "Bearer "+tk.Access_token)
		}
	}
	return arn, member, oid
}

func recordedCounts(srv *pogi.Running) (a, g, z int) {
	return len(aiam.Recorded(srv.Hub)), len(giam.Recorded(srv.Hub)), len(rbac.Recorded(srv.Hub))
}

// What is recorded survives a snapshot and a restart, for every cloud, and a reset clears it.
func TestIAMRecorderPersists(t *testing.T) {
	cfg := pogi.Config{DataDir: t.TempDir(), Persist: true}
	srv := pogi.Start(t, cfg)
	arn, member, oid := iamTraffic(t, srv)
	a, g, z := recordedCounts(srv)
	if a == 0 || g == 0 || z == 0 {
		t.Fatalf("nothing recorded: aws %d, gcp %d, azure %d", a, g, z)
	}
	snap, err := srv.Hub.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	srv.Hub.Reset()
	if a, g, z := recordedCounts(srv); a+g+z != 0 {
		t.Errorf("a reset left aws %d, gcp %d, azure %d", a, g, z)
	}
	if err := srv.Hub.Restore(snap); err != nil {
		t.Fatal(err)
	}
	check := func(when string, s *pogi.Running) {
		t.Helper()
		if a2, g2, z2 := recordedCounts(s); a2 != a || g2 != g || z2 != z {
			t.Errorf("%s: aws %d/%d, gcp %d/%d, azure %d/%d", when, a2, a, g2, g, z2, z)
		}
		for _, c := range []struct{ cloud, id string }{{"aws", arn}, {"gcp", member}, {"azure", oid}} {
			code, m := iamCall(t, s, "GET", "/policy?cloud="+c.cloud+"&account="+map[string]string{"aws": "333333333333", "gcp": "pogi", "azure": core.AzureSubscription}[c.cloud]+"&identity="+url.QueryEscape(c.id), "")
			if code != 200 || m["policy"] == "" {
				t.Errorf("%s: policy of %s: %d %v", when, c.id, code, m)
			}
		}
	}
	check("after a snapshot", srv)
	srv.Hub.Close() // saves

	cfg2 := cfg
	again := pogi.Start(t, cfg2)
	check("after a restart", again)
}

// The generated policy comes from what the identity really called, and attaching it makes the
// same call allowed. The decision log can be filtered by account.
func TestIAMAPIPolicyAndDecisions(t *testing.T) {
	srv := pogi.Start(t)
	srv.Hub.SetIAMMode("soft")
	arn, member, oid := iamTraffic(t, srv)
	const acct = "333333333333"

	code, m := iamCall(t, srv, "GET", "/policy?cloud=aws&account="+acct+"&identity="+url.QueryEscape(arn), "")
	if doc, _ := m["policy"].(string); code != 200 || !strings.Contains(doc, "sqs:ListQueues") {
		t.Fatalf("aws policy: %d %v", code, m)
	}
	if _, m = iamCall(t, srv, "GET", "/policy?cloud=aws&account="+acct+"&identity="+url.QueryEscape(arn)+"&format=terraform", ""); !strings.Contains(m["policy"].(string), "aws_iam_policy") {
		t.Errorf("terraform: %v", m)
	}
	sim := `{"cloud":"aws","account":"` + acct + `","identity":"` + arn + `","action":"sqs:ListQueues","resource":"*"}`
	if _, m = iamCall(t, srv, "POST", "/simulate", sim); m["decision"] != "denied" {
		t.Fatalf("before attach: %v", m)
	}
	if code, m = iamCall(t, srv, "POST", "/policy/attach", `{"cloud":"aws","account":"`+acct+`","identity":"`+arn+`"}`); code != 200 || m["attachment"] == nil {
		t.Fatalf("attach: %d %v", code, m)
	}
	if _, m = iamCall(t, srv, "POST", "/simulate", sim); m["decision"] != "allowed" || !strings.Contains(m["by"].(string), "pogi-bob") {
		t.Errorf("after attach: %v", m)
	}

	if code, m = iamCall(t, srv, "GET", "/policy?cloud=gcp&identity="+url.QueryEscape(member), ""); code != 200 || !strings.Contains(m["policy"].(string), "gcloud") && !strings.Contains(m["policy"].(string), "iam") {
		t.Errorf("gcp policy: %d %v", code, m)
	}
	if code, m = iamCall(t, srv, "GET", "/policy?cloud=azure&identity="+oid, ""); code != 200 || !strings.Contains(m["policy"].(string), "Actions") {
		t.Errorf("azure policy: %d %v", code, m)
	}
	// an identity nothing was recorded for
	awsUser(t, srv, acct, "quiet", "")
	if code, m = iamCall(t, srv, "GET", "/policy?cloud=aws&account="+acct+"&identity="+url.QueryEscape("arn:aws:iam::"+acct+":user/quiet"), ""); code != 404 {
		t.Errorf("nothing recorded: %d %v", code, m)
	}
	wantErr(t, srv, "GET", "/policy?cloud=aws&account="+acct+"&identity="+url.QueryEscape(arn)+"&format=cli", "", "format")
	wantErr(t, srv, "GET", "/policy?cloud=aws&account="+acct+"&identity="+url.QueryEscape(arn)+"&custom=true", "", "custom")

	// decisions: AWS strict-would-deny entries of the account, newest first, and none of another account
	srv.Hub.SetAccountIAM(core.AWS, acct, "soft")
	if code, m = iamCall(t, srv, "GET", "/decisions?cloud=aws&account="+acct, ""); code != 200 {
		t.Fatal(code, m)
	}
	rows, _ := m["decisions"].([]any)
	for i, r := range rows {
		row := r.(map[string]any)
		if row["account"] != acct || row["cloud"] != "aws" || row["decision"] != "allow" && row["decision"] != "deny" {
			t.Errorf("row %d: %v", i, row)
		}
		if i > 0 && row["id"].(float64) > rows[i-1].(map[string]any)["id"].(float64) {
			t.Errorf("not newest first: %v", rows)
		}
	}
	// Google and Azure rows carry their project and subscription, not the AWS account every request has
	for cloud, id := range map[string]string{"gcp": "pogi", "azure": core.AzureSubscription} {
		_, m = iamCall(t, srv, "GET", "/decisions?cloud="+cloud+"&account="+id, "")
		if rows, _ := m["decisions"].([]any); len(rows) == 0 || rows[0].(map[string]any)["account"] != id {
			t.Errorf("%s decisions of %s: %v", cloud, id, m)
		}
	}
	if _, m = iamCall(t, srv, "GET", "/decisions?cloud=aws&account=000000000000&limit=5", ""); len(m["decisions"].([]any)) != 0 {
		t.Errorf("another account's decisions: %v", m)
	}
}
