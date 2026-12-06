package seed_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/nrndev/pogi"
	"github.com/nrndev/pogi/internal/config"
	"github.com/nrndev/pogi/internal/core"
	"github.com/nrndev/pogi/internal/seed"
)

const accountsYAML = `accounts:
  aws: [{id: "111111111111", name: dev, iam: strict}, {id: "222222222222", name: stage}]
  gcp: [{id: shop-backend, name: Shop Backend, iam: soft}]
  azure: [{name: Platform, iam: off}]
identities:
  gcp: {serviceAccounts: [{name: worker, project: shop-backend}]}
  azure: {servicePrincipals: [{name: ci, secret: s3cret-value}]}
`

func listed(t *testing.T, srv *pogi.Running) map[string]core.Account {
	t.Helper()
	res, err := http.Get(srv.URL + "/_pogi/api/accounts")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var l struct{ Accounts []core.Account }
	if err := json.NewDecoder(res.Body).Decode(&l); err != nil {
		t.Fatal(err)
	}
	out := map[string]core.Account{}
	for _, a := range l.Accounts {
		out[a.ID] = a
	}
	return out
}

// pogi.yaml's accounts and identities exist at the start and again after a reset, and the file decides the IAM mode.
func TestSeedAccounts(t *testing.T) {
	f := load(t, accountsYAML)
	srv := pogi.Start(t, pogi.Config{File: f})
	sub := config.StableGUID("subscription", "Platform")
	check := func(when string) {
		t.Helper()
		got := listed(t, srv)
		for id, want := range map[string][2]string{"111111111111": {"dev", "strict"}, "222222222222": {"stage", "default"},
			"shop-backend": {"Shop Backend", "soft"}, sub: {"Platform", "off"}} {
			if a := got[id]; !a.Created || a.Name != want[0] || a.IAM != want[1] {
				t.Errorf("%s: %s is %+v, want %v", when, id, a, want)
			}
		}
		// the Google service account and the Azure principal with its fixed secret
		res, _ := http.Get(srv.URL + "/v1/projects/shop-backend/serviceAccounts/worker@shop-backend.iam.gserviceaccount.com")
		if res.StatusCode != 200 {
			t.Errorf("%s: service account: %d", when, res.StatusCode)
		}
		form := url.Values{"grant_type": {"client_credentials"}, "client_id": {config.StableGUID("app", "ci")}, "client_secret": {"s3cret-value"}, "scope": {"https://management.azure.com/.default"}}
		res, err := http.Post(srv.URL+"/"+"00000000-0000-0000-0000-000000000000"+"/oauth2/v2.0/token", "application/x-www-form-urlencoded", strings.NewReader(form.Encode()))
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(res.Body)
		if res.StatusCode != 200 {
			t.Errorf("%s: sign in as the principal: %d %s", when, res.StatusCode, b)
		}
	}
	check("at start")
	// A second apply changes nothing and does not fail on what exists.
	if err := seedAgain(srv, f); err != nil {
		t.Fatal(err)
	}
	check("applied twice")
	srv.Hub.SetAccountIAM(core.AWS, "111111111111", "off") // someone changes it by hand ...
	srv.Hub.Reset()
	check("after a reset") // ... and a reset brings the file's setting back
}

func TestSeedAccountsRefuse(t *testing.T) {
	// the name of an AWS account is taken: the error names the file and the entry
	f := load(t, "accounts:\n  aws: [{id: \"111111111111\", name: dev}, {id: \"222222222222\", name: DEV}]\n")
	srv := pogi.Start(t)
	err := seedAgain(srv, f)
	if err == nil || !strings.Contains(err.Error(), "accounts.aws 222222222222") || !strings.Contains(err.Error(), "already named") {
		t.Errorf("a name that is taken: %v", err)
	}
}

func seedAgain(srv *pogi.Running, f *config.File) error { return seed.Apply(srv.Hub, f) }
