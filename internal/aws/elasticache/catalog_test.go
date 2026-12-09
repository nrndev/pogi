package elasticache

import "testing"

func TestCatalogLoads(t *testing.T) {
	c := catalog()
	if len(c.Params) != 13 || len(c.Offerings) == 0 || len(c.Updates) == 0 || len(c.EngineVersions) == 0 {
		t.Fatalf("catalog is incomplete: %d families, %d offerings", len(c.Params), len(c.Offerings))
	}
	if v := version("redis", "7.1"); v != "7.1.0" {
		t.Errorf("version(redis, 7.1) = %s, want 7.1.0", v)
	}
	if engineVersionOK("valkey", "7.0") || !engineVersionOK("valkey", "8.0") {
		t.Error("valkey 7.0 is not offered, 8.0 is")
	}
	ps, ns, next := paramsResult("redis7", false, nil, "", "", 20)
	if len(ps)+len(ns) != 20 || next == "" {
		t.Errorf("first page has %d+%d parameters, marker %q", len(ps), len(ns), next)
	}
}
