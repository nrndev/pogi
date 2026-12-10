package pattern

import "testing"

func TestMatch(t *testing.T) {
	event := `{"source":"orders","detail-type":"Order Placed","detail":{"total":120.5,"currency":"usd","items":["book","pen"],
		"customer":{"tier":"gold","ip":"10.0.0.7"},"coupon":null}}`
	cases := []struct {
		pattern string
		want    bool
	}{
		{`{"source":["orders"]}`, true},
		{`{"source":["billing"]}`, false},
		{`{"detail":{"total":[{"numeric":[">",100,"<=",200]}]}}`, true},
		{`{"detail":{"total":[{"numeric":[">",500]}]}}`, false},
		{`{"detail":{"currency":[{"equals-ignore-case":"USD"}]}}`, true},
		{`{"detail-type":[{"prefix":"Order"}]}`, true},
		{`{"detail-type":[{"suffix":{"equals-ignore-case":"PLACED"}}]}`, true},
		{`{"detail":{"items":["pen"]}}`, true}, // arrays match on any element
		{`{"detail":{"items":[{"anything-but":["book","pen"]}]}}`, false},
		{`{"detail":{"customer":{"tier":[{"anything-but":{"prefix":"bronze"}}]}}}`, true},
		{`{"detail":{"customer":{"ip":[{"cidr":"10.0.0.0/24"}]}}}`, true},
		{`{"detail":{"missing":[{"exists":false}]}}`, true},
		{`{"detail":{"currency":[{"exists":true}]}}`, true},
		{`{"detail":{"coupon":[null]}}`, true},
		{`{"source":[{"wildcard":"ord*s"}]}`, true},
		{`{"$or":[{"source":["nope"]},{"detail":{"customer":{"tier":["gold"]}}}]}`, true},
		{`{"$or":[{"source":["nope"]},{"detail-type":["nope"]}]}`, false},
		{`{"detail.customer.tier":["gold"]}`, true}, // a dotted key is a path
		{`{"detail":{"customer.tier":["gold"]}}`, true},
		{`{"detail":{"customer.tier":["bronze"]}}`, false},
		{`{"detail":{"currency":[{"anything-but":{"prefix":["x","us"]}}]}}`, false}, // lists in anything-but
		{`{"detail":{"currency":[{"anything-but":{"equals-ignore-case":["EUR","GBP"]}}]}}`, true},
		{`{"source":[{"wildcard":"orders\\*"}]}`, false}, // \* is a literal star
	}
	for _, c := range cases {
		p, err := Compile(c.pattern)
		if err != nil {
			t.Fatalf("%s: %v", c.pattern, err)
		}
		if got := p.MatchJSON([]byte(event)); got != c.want {
			t.Errorf("%s: got %v, want %v", c.pattern, got, c.want)
		}
	}
	for _, bad := range []string{`{"source":"orders"}`, `{"a":[{"numeric":[">"]}]}`, `{"a":[{"nope":1}]}`, `[1]`} {
		if _, err := Compile(bad); err == nil {
			t.Errorf("%s should not compile", bad)
		}
	}
}

func TestDottedEventKeyReachedByNestedPattern(t *testing.T) {
	p, err := Compile(`{"detail":{"a":{"b":["x"]}}}`)
	if err != nil {
		t.Fatal(err)
	}
	if !p.MatchJSON([]byte(`{"detail":{"a.b":"x"}}`)) || !p.MatchJSON([]byte(`{"detail":{"a":{"b":"x"}}}`)) {
		t.Fatal("literal dotted key and nested path must both match")
	}
	if p.MatchJSON([]byte(`{"detail":{"a":"x"}}`)) {
		t.Fatal("shallow value must not match")
	}
	q, _ := Compile(`{"detail.a.b":["x"]}`)
	if !q.MatchJSON([]byte(`{"detail":{"a.b":"x"}}`)) {
		t.Fatal("top-level dotted pattern must reach a literal dotted key")
	}
}

func TestNestedArrayAndExists(t *testing.T) {
	p, _ := Compile(`{"detail":{"xs":["b"]}}`)
	if !p.MatchJSON([]byte(`{"detail":{"xs":[["b"]]}}`)) || p.MatchJSON([]byte(`{"detail":{"xs":[]}}`)) {
		t.Fatal("an array nested in the field array is searched; an empty array has no element")
	}
	e, _ := Compile(`{"detail":{"k":[{"exists":true}]}}`)
	for ev, want := range map[string]bool{`{"detail":{"k":{}}}`: false, `{"detail":{"k":[]}}`: false, `{"detail":{"k":[1]}}`: true, `{"detail":{"k":null}}`: true} {
		if got := e.MatchJSON([]byte(ev)); got != want {
			t.Fatalf("exists:true on %s = %v, want %v", ev, got, want)
		}
	}
}
