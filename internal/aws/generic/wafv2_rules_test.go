package generic

import (
	"strings"
	"testing"
)

func wafRule(name string, prio float64, stmt map[string]any) any {
	return map[string]any{"Name": name, "Priority": prio, "Statement": stmt, "Action": map[string]any{"Count": map[string]any{}}}
}

func wafByte(constraint string, field map[string]any, tt ...string) map[string]any {
	var ts []any
	for _, t := range tt {
		ts = append(ts, map[string]any{"Type": t})
	}
	return map[string]any{"ByteMatchStatement": map[string]any{"PositionalConstraint": constraint, "FieldToMatch": field, "TextTransformations": ts}}
}

// Capacity: a base cost per statement, 10 for each distinct transformation across the list, 10 for query arguments.
func TestWafCapacity(t *testing.T) {
	uri := map[string]any{"UriPath": map[string]any{}}
	for _, tc := range []struct {
		name  string
		rules []any
		want  float64
	}{
		{"starts with", []any{wafRule("a", 0, wafByte("STARTS_WITH", uri, "NONE"))}, 2},
		{"contains, one transformation", []any{wafRule("a", 0, wafByte("CONTAINS", uri, "LOWERCASE"))}, 20},
		{"query arguments", []any{wafRule("a", 0, wafByte("STARTS_WITH", map[string]any{"AllQueryArguments": map[string]any{}}, "NONE"))}, 12},
		{"a transformation shared by two rules counts once", []any{wafRule("a", 0, wafByte("EXACTLY", uri, "LOWERCASE")), wafRule("b", 1, wafByte("EXACTLY", uri, "LOWERCASE"))}, 14},
		{"rate based, one custom key", []any{wafRule("a", 0, map[string]any{"RateBasedStatement": map[string]any{"CustomKeys": []any{map[string]any{"IP": map[string]any{}}}}})}, 32},
	} {
		if got, _ := wafCapacity(nil, tc.rules); got != tc.want {
			t.Errorf("%s: capacity %v, want %v", tc.name, got, tc.want)
		}
	}
}

// What AWS refuses on a rule list, with its field and wording.
func TestWafCheckRules(t *testing.T) {
	uri := map[string]any{"UriPath": map[string]any{}}
	dup := []any{wafRule("a", 1, wafByte("EXACTLY", uri, "NONE")), wafRule("a", 2, wafByte("EXACTLY", uri, "NONE"))}
	prio := []any{wafRule("a", 1, wafByte("EXACTLY", uri, "NONE")), wafRule("b", 1, wafByte("EXACTLY", uri, "NONE"))}
	pre := wafByte("EXACTLY", uri, "NONE")
	pre["ByteMatchStatement"].(map[string]any)["PreParseTextTransformations"] = []any{map[string]any{"Type": "URL_DECODE"}}
	rate := func(m map[string]any) any { return wafRule("r", 0, map[string]any{"RateBasedStatement": m}) }
	for name, tc := range map[string]struct {
		in   map[string]any
		want string
	}{
		"duplicate rule name":     {map[string]any{"Rules": dup}, "duplicated some of the information"},
		"duplicate priority":      {map[string]any{"Rules": prio}, "duplicate priority"},
		"two default actions":     {map[string]any{"DefaultAction": map[string]any{"Allow": 1, "Block": 1}}, "field: DEFAULT_ACTION"},
		"pre-parse on a URI path": {map[string]any{"Rules": []any{wafRule("a", 0, pre)}}, "PRE_PARSE_TEXT_TRANSFORMATION"},
		"bad rate window":         {map[string]any{"Rules": []any{rate(map[string]any{"EvaluationWindowSec": 90.0, "AggregateKeyType": "IP"})}}, "parameter: 90"},
		"constant key, no scope":  {map[string]any{"Rules": []any{rate(map[string]any{"AggregateKeyType": "CONSTANT"})}}, "field: SCOPE_DOWN"},
		"rate inside NOT":         {map[string]any{"Rules": []any{wafRule("n", 0, map[string]any{"NotStatement": map[string]any{"Statement": map[string]any{"RateBasedStatement": map[string]any{"AggregateKeyType": "IP"}}}})}}, "RATE_BASED_STATEMENT"},
	} {
		err := wafCheckRules(nil, "WebACL", tc.in)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error %v, want one with %q", name, err, tc.want)
		}
	}
	if err := wafCheckRules(nil, "WebACL", map[string]any{"DefaultAction": map[string]any{"Allow": 1}, "Rules": []any{wafRule("a", 1, wafByte("EXACTLY", uri, "NONE")), wafRule("b", 2, wafByte("EXACTLY", uri, "NONE"))}}); err != nil {
		t.Errorf("a good rule list was refused: %v", err)
	}
}

func TestWafRegex(t *testing.T) {
	for p, want := range map[string]bool{`(?:admin|root)`: true, `[[:alpha:]]+`: true, `(abc)`: true, `\C`: true, `(?=.*x)`: false, `(?<=/)a`: false, `(`: false, `.*`: false} {
		if wafRegex(p) != want {
			t.Errorf("wafRegex(%q) = %v, want %v", p, !want, want)
		}
	}
}
