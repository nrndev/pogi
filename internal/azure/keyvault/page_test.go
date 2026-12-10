package keyvault

import (
	"net/url"
	"testing"
)

// A $skiptoken pogi never issued is refused with 400 BadParameter, not read as page 1.
func TestPageRefusesMadeUpToken(t *testing.T) {
	items := []any{1, 2, 3}
	for _, tok := range []string{"abc", "-1", "4x"} {
		c := &call{query: url.Values{"$skiptoken": {tok}}}
		if _, err := c.page(items); err == nil {
			t.Errorf("token %q was accepted", tok)
		}
	}
	c := &call{query: url.Values{"$skiptoken": {"1"}, "maxresults": {"1"}}}
	if out, err := c.page(items); err != nil || len(out["value"].([]any)) != 1 {
		t.Errorf("good token: %v %v", out, err)
	}
}
