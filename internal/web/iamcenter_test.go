package web_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/sqs"

	"github.com/nrndev/pogi/internal/awstest"
)

// noSecretLogged fails if the secret is in any request log entry: its path, headers or bodies.
func noSecretLogged(t *testing.T, c *console, secret string) {
	t.Helper()
	for _, e := range c.srv.Hub.Requests.Query(0, 0, "", "", false) {
		if strings.Contains(e.Path+e.ReqBody+e.RespBody+e.Error, secret) {
			t.Fatalf("the secret is in the request log: %s %s %s", e.Op, e.Path, e.RespBody)
		}
	}
}

func secretOf(t *testing.T, body, label string) string {
	t.Helper()
	m := regexp.MustCompile(label + `</div><div class="codewrap"><pre class="code" id="sec-\d" [^>]*>([^<]+)</pre>`).FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no %q in the secret card:\n%s", label, body)
	}
	return m[1]
}

// The AWS center: every tab, create and delete, the cloud's own errors, a key shown once, attach and detach,
// simulate, and decisions cut by the console's account.
func TestIAMCenterAWS(t *testing.T) {
	c := start(t, "iam", "sts", "sqs", "organizations")
	id := func(p string) string { return "/_pogi/iam?c=aws&tab=" + p }
	page := c.get(id("identities"))
	want(t, page, `role="tablist" aria-label="IAM center"`, `aria-selected="true" class="on" href="/_pogi/iam?c=aws&tab=identities"`, "New user", "New role", "New group", "No identities yet")
	for _, tab := range []string{"access", "simulate", "decisions", "generate", "bogus"} {
		want(t, c.get(id(tab)), `role="tablist"`)
	}
	want(t, c.get(id("access")), "No identities yet")

	// create a user, a group and a role; the role's trust policy trusts the account by default
	c.post("/_pogi/iam/identity", url.Values{"c": {"aws"}, "op": {"create-user"}, "name": {"ci"}})
	c.post("/_pogi/iam/identity", url.Values{"c": {"aws"}, "op": {"create-group"}, "name": {"devs"}})
	want(t, c.get(id("identities")), "arn:aws:iam::000000000000:user/ci", "arn:aws:iam::000000000000:group/devs", "&#34;AWS&#34;:&#34;arn:aws:iam::000000000000:root&#34;")
	body, _ := c.post("/_pogi/iam/identity", url.Values{"c": {"aws"}, "op": {"create-role"}, "name": {"app"},
		"trust": {`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::000000000000:root"},"Action":"sts:AssumeRole"}]}`}})
	want(t, body, "arn:aws:iam::000000000000:role/app", "Created role app")

	// bad input is the cloud's own error, shown on the page
	body, _ = c.post("/_pogi/iam/identity", url.Values{"c": {"aws"}, "op": {"create-user"}, "name": {""}})
	want(t, body, `class="flash"`, "ValidationError")
	body, _ = c.post("/_pogi/iam/identity", url.Values{"c": {"aws"}, "op": {"create-role"}, "name": {"bad"}, "trust": {"{not json"}})
	want(t, body, `class="flash"`, "MalformedPolicyDocument")
	body, _ = c.post("/_pogi/iam/identity", url.Values{"c": {"aws"}, "op": {"create-user"}, "name": {"ci"}})
	want(t, body, `class="flash"`, "EntityAlreadyExists")

	// an access key is shown once, and is in no URL and no log line
	user := "arn:aws:iam::000000000000:user/ci"
	body, final := c.post("/_pogi/iam/identity", url.Values{"c": {"aws"}, "op": {"create-key"}, "id": {user}, "keep": {user}})
	secret := secretOf(t, body, "Secret access key")
	keyID := secretOf(t, body, "Access key ID")
	want(t, body, "only time the secret is shown")
	if strings.Contains(final, secret) {
		t.Fatal("the secret is in the URL")
	}
	noSecretLogged(t, c, secret)
	page = c.get(id("identities") + "&identity=" + url.QueryEscape(user))
	want(t, page, keyID, "Active")
	wantNot(t, page, secret, "only time the secret is shown")

	// a user that still has a key cannot be deleted: the cloud says so
	body, _ = c.post("/_pogi/iam/identity", url.Values{"c": {"aws"}, "op": {"delete"}, "id": {user}})
	want(t, body, `class="flash"`, "DeleteConflict")
	c.post("/_pogi/iam/identity", url.Values{"c": {"aws"}, "op": {"delete-key"}, "id": {user}, "key": {keyID}})
	wantNot(t, c.get(id("identities")+"&identity="+url.QueryEscape(user)), keyID)

	// access: attach and detach a managed policy
	pol := "arn:aws:iam::aws:policy/ReadOnlyAccess"
	want(t, c.get(id("access")+"&identity="+url.QueryEscape(user)), "Attach a managed policy", "Nothing yet")
	body, _ = c.post("/_pogi/iam/grant", url.Values{"c": {"aws"}, "op": {"attach"}, "id": {user}, "role": {pol}})
	want(t, body, "ReadOnlyAccess", "Detach")
	body, _ = c.post("/_pogi/iam/grant", url.Values{"c": {"aws"}, "op": {"attach"}, "id": {user}, "role": {"arn:aws:iam::000000000000:policy/none"}})
	want(t, body, `class="flash"`, "NoSuchEntity")
	body, _ = c.post("/_pogi/iam/grant", url.Values{"c": {"aws"}, "op": {"detach"}, "id": {user}, "arn": {pol}})
	want(t, body, "Nothing yet")

	// simulate: denied with nothing attached, allowed with an inline policy; a bad question is an inline error
	sim := id("simulate") + "&identity=" + url.QueryEscape(user) + "&action=sqs:SendMessage&resource=*"
	want(t, c.get(sim), `id="sim-decision">Denied`)
	c.post("/_pogi/iam/grant", url.Values{"c": {"aws"}, "op": {"attach"}, "id": {user}, "role": {"arn:aws:iam::aws:policy/AmazonSQSFullAccess"}})
	want(t, c.get(sim), `id="sim-decision">Allowed`, "Decided by")
	want(t, c.get(id("simulate")+"&identity="+url.QueryEscape(user)+"&action=sqs:SendMessage&ctx=nonsense"), `class="flash"`, "key=value")

	// a delete that works
	c.post("/_pogi/iam/identity", url.Values{"c": {"aws"}, "op": {"delete"}, "id": {"arn:aws:iam::000000000000:group/devs"}})
	wantNot(t, c.get(id("identities")), "group/devs")
}

// Decisions are cut by the console's account, and are paged.
func TestIAMCenterDecisionsFollowTheScope(t *testing.T) {
	ctx := context.Background()
	c := start(t, "iam", "sts", "sqs", "organizations")
	c.post("/_pogi/iam/identity", url.Values{"c": {"aws"}, "op": {"create-user"}, "name": {"ci"}})
	body, _ := c.post("/_pogi/iam/identity", url.Values{"c": {"aws"}, "op": {"create-key"}, "id": {"arn:aws:iam::000000000000:user/ci"}})
	key, secret := secretOf(t, body, "Access key ID"), secretOf(t, body, "Secret access key")
	c.post("/_pogi/accounts/000000000000/iam", url.Values{"iam": {"soft"}})
	q := sqs.NewFromConfig(awstest.ConfigAs(t, c.base, key, secret, ""))
	for range 30 {
		q.CreateQueue(ctx, &sqs.CreateQueueInput{QueueName: &key})
	}
	page := c.get("/_pogi/iam?c=aws&tab=decisions")
	want(t, page, "user/ci", `class="st warn">deny`, "Page 1", "tab=decisions&page=2")
	want(t, c.get("/_pogi/iam?c=aws&tab=decisions&page=2"), "Page 2", "Newer")
	// another account sees none of them
	u, _ := url.Parse(c.base)
	c.c.Jar.SetCookies(u, []*http.Cookie{{Name: "pogi-account", Value: "123456789012", Path: "/_pogi/"}})
	wantNot(t, c.get("/_pogi/iam?c=aws&tab=decisions"), "user/ci")
}

// The Google Cloud center: a service account, its key (shown once), a user, a binding with a condition, and a
// simulation that follows the binding.
func TestIAMCenterGCP(t *testing.T) {
	c := start(t, "gcpiam", "resourcemanager", "pubsub")
	id := func(p string) string { return "/_pogi/iam?c=gcp&tab=" + p }
	want(t, c.get(id("identities")), "New service account", "New user", "belong to no project")
	c.post("/_pogi/iam/identity", url.Values{"c": {"gcp"}, "op": {"create-sa"}, "name": {"orders"}, "display": {"Orders"}})
	c.post("/_pogi/iam/identity", url.Values{"c": {"gcp"}, "op": {"create-user"}, "email": {"alice@example.com"}})
	sa := "serviceAccount:orders@pogi.iam.gserviceaccount.com"
	want(t, c.get(id("identities")), sa[len("serviceAccount:"):], "alice@example.com")
	body, _ := c.post("/_pogi/iam/identity", url.Values{"c": {"gcp"}, "op": {"create-sa"}, "name": {"A"}})
	want(t, body, `class="flash"`)
	body, _ = c.post("/_pogi/iam/identity", url.Values{"c": {"gcp"}, "op": {"create-user"}, "email": {"nobody"}})
	want(t, body, `class="flash"`, "not an email address")

	body, final := c.post("/_pogi/iam/identity", url.Values{"c": {"gcp"}, "op": {"create-key"}, "id": {sa}, "keep": {sa}})
	want(t, body, "only time the key file is shown", "private_key")
	if strings.Contains(final, "private_key") {
		t.Fatal("the key is in the URL")
	}
	m := regexp.MustCompile(`&#34;private_key_id&#34;: &#34;([0-9a-f]+)&#34;`).FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no key id in the key file:\n%s", body)
	}
	noSecretLogged(t, c, "BEGIN PRIVATE KEY")
	want(t, c.get(id("identities")+"&identity="+url.QueryEscape(sa)), m[1])
	wantNot(t, c.get(id("identities")+"&identity="+url.QueryEscape(sa)), "BEGIN PRIVATE KEY")

	// a binding with a condition, an unknown role, then the simulation, then detach
	cond := `request.time < timestamp("2099-01-01T00:00:00Z")`
	body, _ = c.post("/_pogi/iam/grant", url.Values{"c": {"gcp"}, "op": {"attach"}, "id": {sa}, "role": {"roles/pubsub.publisher"}, "condition": {cond}})
	want(t, body, "roles/pubsub.publisher", "2099-01-01")
	body, _ = c.post("/_pogi/iam/grant", url.Values{"c": {"gcp"}, "op": {"attach"}, "id": {sa}, "role": {"roles/nonsense.role"}})
	want(t, body, `class="flash"`, "roles/nonsense.role")
	sim := id("simulate") + "&identity=" + url.QueryEscape(sa) + "&action=pubsub.topics.publish&resource=projects/pogi/topics/orders"
	want(t, c.get(sim), `id="sim-decision">Allowed`, "2099-01-01")
	want(t, c.get(sim+"&time=2100-01-01T00:00:00Z"), `id="sim-decision">Denied`)
	want(t, c.get(sim+"&time=yesterday"), `class="flash"`, "RFC 3339")
	body, _ = c.post("/_pogi/iam/grant", url.Values{"c": {"gcp"}, "op": {"detach"}, "id": {sa}, "role": {"roles/pubsub.publisher"}, "condition": {cond}})
	wantNot(t, body, "2099-01-01")
	want(t, c.get(sim), `id="sim-decision">Denied`)

	c.post("/_pogi/iam/identity", url.Values{"c": {"gcp"}, "op": {"delete"}, "id": {"user:alice@example.com"}})
	wantNot(t, c.get(id("identities")), "user:alice@example.com")
	want(t, c.get(id("decisions")), "Enforcement is")
}

// The Azure center: a user, a group with members, a service principal with its client secret (shown once), a
// role assignment through the scoped subscription, and a simulation that counts the group.
func TestIAMCenterAzure(t *testing.T) {
	c := start(t, "graph", "arm", "entra")
	id := func(p string) string { return "/_pogi/iam?c=azure&tab=" + p }
	want(t, c.get(id("identities")), "New user", "New group", "New service principal")
	c.post("/_pogi/iam/identity", url.Values{"c": {"azure"}, "op": {"create-user"}, "upn": {"alice@pogi.onmicrosoft.com"}})
	c.post("/_pogi/iam/identity", url.Values{"c": {"azure"}, "op": {"create-group"}, "name": {"ops"}})
	body, _ := c.post("/_pogi/iam/identity", url.Values{"c": {"azure"}, "op": {"create-user"}, "upn": {"alice@pogi.onmicrosoft.com"}})
	want(t, body, `class="flash"`, "already exists")
	body, final := c.post("/_pogi/iam/identity", url.Values{"c": {"azure"}, "op": {"create-sp"}, "name": {"deployer"}})
	secret := secretOf(t, body, "Client secret")
	want(t, body, "only time the client secret is shown", "Client ID", "Tenant ID")
	if strings.Contains(final, secret) {
		t.Fatal("the secret is in the URL")
	}
	noSecretLogged(t, c, secret)
	page := c.get(id("identities"))
	wantNot(t, page, secret)
	var user, group string
	for _, i := range identitiesOf(t, c, "azure") {
		switch i.Name {
		case "alice@pogi.onmicrosoft.com":
			user = i.ID
		case "ops":
			group = i.ID
		}
	}
	// group membership, then a role for the group that the user gets through it
	c.post("/_pogi/iam/identity", url.Values{"c": {"azure"}, "op": {"add-member"}, "id": {group}, "member": {user}})
	want(t, c.get(id("identities")+"&identity="+group), "alice@pogi.onmicrosoft.com", "Remove")
	body, _ = c.post("/_pogi/iam/grant", url.Values{"c": {"azure"}, "op": {"attach"}, "id": {group}, "role": {"Reader"}})
	want(t, body, "Reader", "/subscriptions/00000000-0000-0000-0000-000000000000")
	body, _ = c.post("/_pogi/iam/grant", url.Values{"c": {"azure"}, "op": {"attach"}, "id": {group}, "role": {"No such role"}})
	want(t, body, `class="flash"`, "no role named")
	body, _ = c.post("/_pogi/iam/grant", url.Values{"c": {"azure"}, "op": {"attach"}, "id": {group}, "role": {"Reader"}, "scope": {"/subscriptions/11111111-1111-1111-1111-111111111111"}})
	want(t, body, `class="flash"`, "subscription 00000000")
	want(t, c.get(id("access")+"&identity="+user), "Reader", "group ops")
	sim := id("simulate") + "&identity=" + user + "&action=Microsoft.Storage/storageAccounts/read&resource=/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg"
	want(t, c.get(sim), `id="sim-decision">Allowed`, "through group ops")
	// remove the member, and the user loses it
	c.post("/_pogi/iam/identity", url.Values{"c": {"azure"}, "op": {"remove-member"}, "id": {group}, "member": {user}})
	want(t, c.get(sim), `id="sim-decision">Denied`)
	// detach the group's assignment
	asg := regexp.MustCompile(`"arn":"([^"]*[Rr]ole[Aa]ssignments[^"]*)"`).FindStringSubmatch(strings.ReplaceAll(c.get(id("access")+"&identity="+group), "&#34;", `"`))
	if asg == nil {
		t.Fatal("no detach button for the group's assignment")
	}
	body, _ = c.post("/_pogi/iam/grant", url.Values{"c": {"azure"}, "op": {"detach"}, "id": {group}, "arn": {asg[1]}})
	want(t, body, "Nothing yet")
	c.post("/_pogi/iam/identity", url.Values{"c": {"azure"}, "op": {"delete"}, "id": {group}})
	wantNot(t, c.get(id("identities")), ">ops<")

	// Microsoft's own applications: no Delete button, the server refuses a direct delete, and they are
	// not offered as group members
	c.post("/_pogi/iam/identity", url.Values{"c": {"azure"}, "op": {"create-group"}, "name": {"platform"}})
	var graph, platform string
	for _, i := range identitiesOf(t, c, "azure") {
		switch i.Name {
		case "Microsoft Graph":
			graph = i.ID
		case "platform":
			platform = i.ID
		}
	}
	if graph == "" || platform == "" {
		t.Fatalf("missing identities: graph=%q platform=%q", graph, platform)
	}
	want(t, c.get(id("identities")+"&identity="+graph), "Microsoft Graph")
	list := c.get(id("identities"))
	want(t, list, `aria-label="Delete platform"`) // others can be deleted
	wantNot(t, list, `aria-label="Delete Microsoft Graph"`, `aria-label="Delete Windows Azure Service Management API"`)
	body, _ = c.post("/_pogi/iam/identity", url.Values{"c": {"azure"}, "op": {"delete"}, "id": {graph}})
	want(t, body, `class="flash"`, "first-party application")
	want(t, c.get(id("identities")), "Microsoft Graph")
	detail := c.get(id("identities") + "&identity=" + platform)
	sel := regexp.MustCompile(`(?s)<select[^>]*id="m-add".*?</select>`).FindString(detail)
	if sel == "" {
		t.Fatal("no member picker")
	}
	wantNot(t, sel, "Microsoft Graph", "Windows Azure Service Management API")
	want(t, sel, "alice@pogi.onmicrosoft.com")
}

type identityRow struct{ ID, Name string }

// identitiesOf reads the identities of a cloud from the admin API.
func identitiesOf(t *testing.T, c *console, cloud string) []identityRow {
	t.Helper()
	var out struct{ Identities []identityRow }
	res, err := http.Get(c.base + "/_pogi/api/iam/identities?cloud=" + cloud)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if err := json.NewDecoder(res.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out.Identities
}

// A new identity goes to the scoped account, and a closed account refuses writes with the cloud's own error.
func TestIAMCenterScopeAndClosedAccount(t *testing.T) {
	c := start(t, "iam", "sts", "organizations", "gcpiam", "resourcemanager")
	c.post("/_pogi/accounts", url.Values{"cloud": {"aws"}, "name": {"staging"}})
	var acct string
	for _, a := range c.srv.Hub.Accounts("aws") {
		if a.Name == "staging" {
			acct = a.ID
		}
	}
	u, _ := url.Parse(c.base)
	c.c.Jar.SetCookies(u, []*http.Cookie{{Name: "pogi-account", Value: acct, Path: "/_pogi/"}})
	c.post("/_pogi/iam/identity", url.Values{"c": {"aws"}, "op": {"create-user"}, "name": {"ci"}})
	want(t, c.get("/_pogi/iam?c=aws&tab=identities"), "arn:aws:iam::"+acct+":user/ci")
	// the default account does not have it
	c.c.Jar.SetCookies(u, []*http.Cookie{{Name: "pogi-account", Value: "000000000000", Path: "/_pogi/"}})
	wantNot(t, c.get("/_pogi/iam?c=aws&tab=identities"), ":user/ci")
	// closed: the write is refused
	c.post("/_pogi/accounts/"+acct+"/close", nil)
	c.c.Jar.SetCookies(u, []*http.Cookie{{Name: "pogi-account", Value: acct, Path: "/_pogi/"}})
	body, _ := c.post("/_pogi/iam/identity", url.Values{"c": {"aws"}, "op": {"create-user"}, "name": {"late"}})
	want(t, body, `class="flash"`)
	wantNot(t, c.get("/_pogi/iam?c=aws&tab=identities"), "user/late")

	// Google: a closed project refuses a new service account
	c.post("/_pogi/accounts", url.Values{"cloud": {"gcp"}, "name": {"side"}, "id": {"side-proj"}})
	c.post("/_pogi/accounts/side-proj/close", nil)
	c.c.Jar.SetCookies(u, []*http.Cookie{{Name: "pogi-project", Value: "side-proj", Path: "/_pogi/"}})
	body, _ = c.post("/_pogi/iam/identity", url.Values{"c": {"gcp"}, "op": {"create-sa"}, "name": {"late"}})
	want(t, body, `class="flash"`)
}
