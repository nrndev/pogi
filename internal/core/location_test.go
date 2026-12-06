package core

import "testing"

func TestLogLocation(t *testing.T) {
	for _, c := range []struct{ cloud, path, req, resp, want string }{
		{GCP, "/compute/v1/projects/p/zones/europe-west1-b/instances", "", "", "europe-west1"},
		{GCP, "/v1/projects/p/locations/asia-east1/services", "", "", "asia-east1"},
		{GCP, "/storage/v1/b", `{"name":"x","location":"US"}`, "", "US"},
		{GCP, "/sql/v1beta4/projects/p/instances", `{"region":"us-east1"}`, "", "us-east1"},
		{GCP, "/storage/v1/b", `{"name":"x"}`, "", "global"},
		{GCP, "/storage/v1/b", `{`, "", "global"},
		{Azure, "/subscriptions/s/resourceGroups/g", `{"location":"westeurope"}`, "", "westeurope"},
		{Azure, "/subscriptions/s/resourceGroups/g/providers/Microsoft.KeyVault/vaults/v", "", `{"location":"uksouth"}`, "uksouth"},
		{Azure, "/subscriptions/s/providers/Microsoft.Compute/locations/japaneast/vmSizes", "", "", "japaneast"},
		{Azure, "/subscriptions", "", `{"value":[]}`, "global"},
		{GCP, "/v1/x", "", `{"location":"us-east1"}`, "global"}, // a Google response is not read
	} {
		if got := logLocation(c.cloud, c.path, []byte(c.req), []byte(c.resp)); got != c.want {
			t.Errorf("%s %s: got %q, want %q", c.cloud, c.path, got, c.want)
		}
	}
}
