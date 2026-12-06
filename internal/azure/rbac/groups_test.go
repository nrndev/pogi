package rbac_test

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/nrndev/pogi"
	"github.com/nrndev/pogi/internal/azure/arm"
	"github.com/nrndev/pogi/internal/azure/armtest"
	"github.com/nrndev/pogi/internal/azure/rbac"
)

// graph calls Microsoft Graph with pogi's default credential.
func (a *az) graph(method, path string, body any) (int, map[string]any) {
	a.t.Helper()
	cred := armtest.Must(a.env.Cred.GetToken(context.Background(), policy.TokenRequestOptions{Scopes: []string{a.env.Base + "/.default"}}))
	return a.do(method, path, "", cred.Token, body)
}

func (a *az) group(name string) string {
	a.t.Helper()
	st, g := a.graph("POST", "/v1.0/groups", map[string]any{"displayName": name, "mailEnabled": false, "mailNickname": name, "securityEnabled": true})
	if st != 201 {
		a.t.Fatalf("create group: %d %v", st, g)
	}
	return g["id"].(string)
}

func (a *az) member(group, member string) (int, map[string]any) {
	return a.graph("POST", "/v1.0/groups/"+group+"/members/$ref", map[string]any{"@odata.id": a.env.Base + "/v1.0/directoryObjects/" + member})
}

// A member of a group gets the group's role assignments, nested groups too, until it leaves the group.
func TestGroupMembershipCounts(t *testing.T) {
	a := start(t)
	app, secret, oid := a.servicePrincipal("worker")
	tok := a.spToken(app, secret)
	app, secret, _ = a.servicePrincipal("outsider")
	otherTok := a.spToken(app, secret)
	inner, outer := a.group("inner"), a.group("outer")
	if st, g := a.member(inner, oid); st != 204 {
		t.Fatalf("add member: %d %v", st, g)
	}
	if st, _ := a.member(outer, inner); st != 204 {
		t.Fatal("nest the group")
	}
	if st, _ := a.listBlobs(tok); st != 403 {
		t.Fatalf("before the assignment: %d", st)
	}

	// the role goes to the outer group: the worker holds it through two levels, the outsider does not
	a.assign(outer, blobRW, rg)
	if st, doc := a.listBlobs(tok); st == 403 {
		t.Fatalf("through nested groups: %d %v", st, doc)
	}
	if st, _ := a.listBlobs(otherTok); st != 403 {
		t.Fatalf("a non-member: %d", st)
	}
	d, err := rbac.Simulate(a.env.Srv.Hub, oid, "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read", rg+"/providers/Microsoft.Storage/storageAccounts/pogistore", true)
	if err != nil || !d.Allowed || d.Role != "Storage Blob Data Contributor" || d.RoleScope != rg || d.Via != outer {
		t.Fatalf("simulate: %+v %v", d, err)
	}
	if d, _ = rbac.Simulate(a.env.Srv.Hub, oid, "Microsoft.Compute/virtualMachines/delete", rg, false); d.Allowed || d.Reason == "" {
		t.Fatalf("simulate a call no role allows: %+v", d)
	}
	if _, err := rbac.Simulate(a.env.Srv.Hub, oid, "x", "rg", false); err == nil {
		t.Fatal("simulate with a bad scope")
	}

	// a group in itself, or in a group below it, is a cycle: refused
	if st, g := a.member(outer, outer); st != 400 || !strings.Contains(g["error"].(map[string]any)["message"].(string), "cycle") {
		t.Fatalf("a group in itself: %d %v", st, g)
	}
	if st, _ := a.member(inner, outer); st != 400 {
		t.Fatalf("a group in its own member: %d", st)
	}

	// the member leaves the inner group: access goes away
	if st, _ := a.graph("DELETE", "/v1.0/groups/"+inner+"/members/"+oid+"/$ref", nil); st != 204 {
		t.Fatal("remove member")
	}
	if st, _ := a.listBlobs(tok); st != 403 {
		t.Fatalf("after leaving: %d", st)
	}
}

// postToken asks the token endpoint for a client-credentials token.
func (a *az) postToken(app, secret string) (int, string) {
	a.t.Helper()
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {app}, "client_secret": {secret}, "scope": {a.env.Base + "/.default"}}
	req, _ := http.NewRequest("POST", a.env.Base+"/"+arm.TenantID+"/oauth2/v2.0/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := a.env.Opts.Transport.Do(req)
	if err != nil {
		a.t.Fatal(err)
	}
	defer resp.Body.Close()
	var sb strings.Builder
	buf := make([]byte, 4096)
	for n, _ := resp.Body.Read(buf); n > 0; n, _ = resp.Body.Read(buf) {
		sb.Write(buf[:n])
	}
	return resp.StatusCode, sb.String()
}

func (a *az) appWithSecret() (appID, secret string) {
	appID, secret, _ = a.servicePrincipal("ci")
	return appID, secret
}

// servicePrincipal makes an app registration with a secret and its service principal.
func (a *az) servicePrincipal(name string) (appID, secret, oid string) {
	a.t.Helper()
	_, app := a.graph("POST", "/v1.0/applications", map[string]any{"displayName": name})
	_, sp := a.graph("POST", "/v1.0/servicePrincipals", map[string]any{"appId": app["appId"]})
	_, pw := a.graph("POST", "/v1.0/applications/"+app["id"].(string)+"/addPassword", map[string]any{})
	return app["appId"].(string), pw["secretText"].(string), sp["id"].(string)
}

// spToken signs the service principal in and returns its access token.
func (a *az) spToken(app, secret string) string {
	a.t.Helper()
	st, b := a.postToken(app, secret)
	if st != 200 {
		a.t.Fatalf("token: %d %s", st, b)
	}
	return b[strings.Index(b, `"access_token":"`)+len(`"access_token":"`):][:strings.Index(b[strings.Index(b, `"access_token":"`)+len(`"access_token":"`):], `"`)]
}

// A wrong client secret is refused in every IAM mode (it is a failed sign-in, not an IAM decision), and an app
// with no secrets is let in.
func TestClientSecretModes(t *testing.T) {
	a := start(t)
	app, secret := a.appWithSecret()
	if st, _ := a.postToken(app, secret); st != 200 {
		t.Fatalf("right secret: %d", st)
	}
	if st, b := a.postToken(app, "wrong"); st != 401 || !strings.Contains(b, "AADSTS7000215") || !strings.Contains(b, "invalid_client") {
		t.Fatalf("wrong secret: %d %s", st, b)
	}
	if st, b := a.postToken(app, ""); st != 401 || !strings.Contains(b, "invalid_client") {
		t.Fatalf("no secret: %d %s", st, b)
	}
	_, app2 := a.graph("POST", "/v1.0/applications", map[string]any{"displayName": "plain"})
	if st, b := a.postToken(app2["appId"].(string), "anything"); st != 200 {
		t.Fatalf("an app with no secrets: %d %s", st, b)
	}

	soft := armtest.Start(t, pogi.Config{IAM: "soft"})
	s := &az{t: t, env: soft}
	app, _ = s.appWithSecret()
	if st, b := s.postToken(app, "wrong"); st != 401 || !strings.Contains(b, "AADSTS7000215") {
		t.Fatalf("soft mode, wrong secret: %d %s", st, b)
	}
}
