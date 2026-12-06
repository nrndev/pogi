package web_test

import (
	"net/url"
	"strings"
	"testing"
)

// The Accounts page: create, a refused create, rename, close, use this account, and the credentials fragment.
func TestAccountsPage(t *testing.T) {
	c := start(t, "organizations", "iam", "sts", "s3")
	want(t, c.get("/_pogi/accounts"), "AWS accounts", "000000000000", "Default (off)", "Google Cloud projects")

	body, _ := c.post("/_pogi/accounts", url.Values{"cloud": {"aws"}, "name": {"staging"}})
	want(t, body, "staging", "Active")
	var id string
	for _, a := range c.srv.Hub.Accounts("aws") {
		if a.Name == "staging" {
			id = a.ID
		}
	}
	if id == "" {
		t.Fatal("staging was not created")
	}

	// a refused create says why, in the drawer's form, with what was typed
	body, _ = c.post("/_pogi/accounts", url.Values{"cloud": {"aws"}, "name": {"staging"}})
	want(t, body, "already named", `value="staging"`)
	body, _ = c.post("/_pogi/accounts", url.Values{"cloud": {"aws"}, "name": {"x"}, "id": {"12"}})
	want(t, body, "12-digit")

	c.post("/_pogi/accounts/"+id+"/rename", url.Values{"name": {"prod"}})
	want(t, c.get("/_pogi/accounts/"+id), "prod", "Sign in as")
	want(t, c.get("/_pogi/accounts/"+id+"/env?as="), "AWS_ACCESS_KEY_ID="+id)
	want(t, c.get("/_pogi/accounts/"+id+"/env?as=user:nobody"), `class="flash"`)

	c.post("/_pogi/accounts/"+id+"/iam", url.Values{"iam": {"strict"}})
	if m := c.srv.Hub.IAMModeFor("aws", id); m != "strict" {
		t.Fatalf("IAM mode = %q", m)
	}

	if body, _ = c.post("/_pogi/accounts/000000000000/close", nil); !strings.Contains(body, "cannot be closed") {
		t.Fatalf("closing the default account: %s", body)
	}
	body, _ = c.post("/_pogi/accounts/"+id+"/close", nil)
	want(t, body, "Closed")
	wantNot(t, c.get("/_pogi/accounts"), "Reopen") // AWS has no reopen

	_, final := c.post("/_pogi/accounts/"+id+"/use", nil)
	if final != "/_pogi/" {
		t.Fatalf("use ended on %s", final)
	}
	want(t, c.get("/_pogi/"), id)
	want(t, c.get("/_pogi/scope/values"), `"Value":"`+id+`"`)
}

// The IAM page's mode buttons set the mode for all accounts, so they show that mode, and say when the scoped
// account has its own.
func TestIAMHeadShowsTheDefaultMode(t *testing.T) {
	c := start(t, "iam", "sts")
	c.srv.Hub.SetIAMMode("soft")
	c.post("/_pogi/accounts/000000000000/iam", url.Values{"iam": {"strict"}})
	body := c.get("/_pogi/iam")
	want(t, body, `value="soft" class="on"`, "this account: <a")
	wantNot(t, body, `value="strict" class="on"`)
}
