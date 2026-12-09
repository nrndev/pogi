package generic

import "testing"

func TestXRayCanon(t *testing.T) {
	in := `{"trace_id":"t","id":"i","name":"n","start_time":1793915525.5,"end_time":2.0,"http":{"request":{"method":"GET","url":"u"},"response":{"status":200}},"annotations":{"a":1}}`
	want := `{"id":"i","name":"n","start_time":1.7939155255E9,"trace_id":"t","end_time":2.0,"http":{"request":{"url":"u","method":"GET"},"response":{"status":200}},"annotations":{"a":1}}`
	if got := xrayCanon(in); got != want {
		t.Fatalf("got %s", got)
	}
}

func TestXRayFilterBareFlagEquals(t *testing.T) {
	for _, src := range []string{`fault = true`, `error != false`, `service("café-日本語") { fault = true } AND annotation.tag = "x"`} {
		if x, msg := xrayParse(src); x == nil {
			t.Fatalf("%s: %s", src, msg)
		}
	}
}
