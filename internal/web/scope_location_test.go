package web_test

import (
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"testing"

	"github.com/nrndev/pogi"
)

// The Google and Azure location filters start at the configured region. A row in another region is
// hidden; global and multi-region rows show; "All locations" shows everything.
func TestLocationFilterStartsAtDefault(t *testing.T) {
	srv := pogi.Start(t, pogi.Config{Services: []string{"gcs", "arm", "keyvault", "azdatabases"}, GCPRegion: "europe-west1", AzureLoc: "westeurope"})
	jar, _ := cookiejar.New(nil)
	c := &console{t, srv.URL, &http.Client{Jar: jar}, srv}
	for _, b := range []struct{ name, loc string }{{"in-region", "europe-west1"}, {"in-eu", "EU"}, {"in-us", "US"}, {"elsewhere", "us-east1"}} {
		send(t, srv, "POST", "/storage/v1/b?project=pogi", `{"name":"`+b.name+`","location":"`+b.loc+`"}`)
	}
	for _, v := range []struct{ name, loc string }{{"kv-here", "westeurope"}, {"kv-there", "japaneast"}} {
		send(t, srv, "PUT", "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/pogi/providers/Microsoft.KeyVault/vaults/"+v.name+"?api-version=2023-07-01",
			`{"location":"`+v.loc+`","properties":{"tenantId":"t","sku":{"family":"A","name":"standard"}}}`)
	}
	page := c.get("/_pogi/resources/gcs")
	want(t, page, "in-region", "in-eu", `<option value="europe-west1" selected>`, `<option value="*" >`)
	wantNot(t, page, "in-us", "elsewhere")
	want(t, c.get("/_pogi/resources/keyvault"), "kv-here")
	wantNot(t, c.get("/_pogi/resources/keyvault"), "kv-there")

	c.post("/_pogi/scope", url.Values{"location": {"*"}, "azlocation": {"*"}, "back": {"/_pogi/"}})
	want(t, c.get("/_pogi/resources/gcs"), "in-region", "in-eu", "in-us", "elsewhere")
	want(t, c.get("/_pogi/resources/keyvault"), "kv-here", "kv-there")

	c.post("/_pogi/scope", url.Values{"reset": {"1"}, "back": {"/_pogi/"}})
	wantNot(t, c.get("/_pogi/resources/gcs"), "elsewhere")
}
