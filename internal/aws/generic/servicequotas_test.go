package generic

import "testing"

// The embedded catalog loads, every quota has a code and a value, and every quota's service is listed.
func TestServiceQuotaCatalog(t *testing.T) {
	c := quotaCat()
	if len(c.Services) < 283 || findQuota("vpc", "L-F678F1CE") == nil {
		t.Fatalf("catalog too small: %d services", len(c.Services))
	}
	for svc, qs := range c.Quotas {
		if c.Services[svc] == "" {
			t.Errorf("%s has quotas but no service name", svc)
		}
		for _, q := range qs {
			if q["QuotaCode"] == nil || q["Value"] == nil {
				t.Errorf("%s: incomplete quota %v", svc, q)
			}
		}
	}
}
