package generic

import "testing"

func lim(f float64) *float64 { return &f }

// The messages and member paths are the ones AWS prints.
func TestValidateLimits(t *testing.T) {
	str := &shape{Type: "string", Min: lim(1), Max: lim(5)}
	enum := &shape{Type: "string", Enum: []string{"A", "B"}}
	num := &shape{Type: "integer", Min: lim(1), Max: lim(10)}
	item := &shape{Type: "structure", Members: map[string]*ref{"Name": {sh: str}}, names: []string{"Name"}}
	list := &shape{Type: "list", Min: lim(1), Max: lim(2), Member: &ref{sh: item}}
	ids := &shape{Type: "list", Member: &ref{sh: num}}
	in := &shape{Type: "structure", Required: []string{"Must"}, names: []string{"Ids", "Items", "Kind", "MaxResults", "Name"},
		Members: map[string]*ref{"Name": {sh: str}, "Kind": {sh: enum}, "MaxResults": {sh: num}, "Items": {sh: list}, "Ids": {sh: ids}}}
	for _, c := range []struct {
		name     string
		in       map[string]any
		required bool
		want     string
	}{
		{"fine", map[string]any{"Name": "abc", "Kind": "A", "MaxResults": 5.0}, false, ""},
		{"int min", map[string]any{"MaxResults": -5.0}, false,
			"1 validation error detected: Value '-5' at 'maxResults' failed to satisfy constraint: Member must have value greater than or equal to 1"},
		{"int max", map[string]any{"MaxResults": 11.0}, false,
			"1 validation error detected: Value '11' at 'maxResults' failed to satisfy constraint: Member must have value less than or equal to 10"},
		{"string too long", map[string]any{"Name": "abcdef"}, false,
			"1 validation error detected: Value 'abcdef' at 'name' failed to satisfy constraint: Member must have length less than or equal to 5"},
		{"string too short", map[string]any{"Name": ""}, false,
			"1 validation error detected: Value '' at 'name' failed to satisfy constraint: Member must have length greater than or equal to 1"},
		{"enum", map[string]any{"Kind": "C"}, false,
			"1 validation error detected: Value 'C' at 'kind' failed to satisfy constraint: Member must satisfy enum value set: [A, B]"},
		{"list size", map[string]any{"Items": []any{}}, false,
			"1 validation error detected: Value '[]' at 'items' failed to satisfy constraint: Member must have length greater than or equal to 1"},
		{"member in a list", map[string]any{"Items": []any{map[string]any{"Name": "ok"}, map[string]any{"Name": "toolong"}}}, false,
			"1 validation error detected: Value 'toolong' at 'items.2.member.name' failed to satisfy constraint: Member must have length less than or equal to 5"},
		{"scalar in a list", map[string]any{"Ids": []any{1.0, 0.0}}, false,
			"1 validation error detected: Value '0' at 'ids.2.member' failed to satisfy constraint: Member must have value greater than or equal to 1"},
		{"two errors", map[string]any{"MaxResults": 0.0, "Name": "abcdef"}, false,
			"2 validation errors detected: Value '0' at 'maxResults' failed to satisfy constraint: Member must have value greater than or equal to 1; " +
				"Value 'abcdef' at 'name' failed to satisfy constraint: Member must have length less than or equal to 5"},
		{"required", map[string]any{}, true,
			"1 validation error detected: Value null at 'must' failed to satisfy constraint: Member must not be null"},
		{"required is not checked for hand-written services", map[string]any{}, false, ""},
		{"a value of the wrong type is left to the service", map[string]any{"MaxResults": "many"}, false, ""},
	} {
		if got := validate(in, c.in, c.required, nil, rules{}, "Op"); got != c.want {
			t.Errorf("%s:\n got %q\nwant %q", c.name, got, c.want)
		}
	}
}

// A pattern is checked only for the shapes AWS was seen to enforce, as a whole-string match; a failed one
// leaves out the value when the service does.
func TestValidatePattern(t *testing.T) {
	id := &shape{Name: "TableName", Type: "string", Pattern: "[a-z]+"}
	other := &shape{Name: "Other", Type: "string", Pattern: "[a-z]+"}
	odd := &shape{Name: "Odd", Type: "string", Pattern: "(?<=a)b"} // Go cannot read it: not checked
	secret := &shape{Name: "Secret", Type: "string", Pattern: "[a-z]+", Sensitive: true}
	in := &shape{Type: "structure", names: []string{"Id", "Odd", "Other", "Secret"},
		Members: map[string]*ref{"Id": {sh: id}, "Other": {sh: other}, "Odd": {sh: odd}, "Secret": {sh: secret}}}
	rl := rules{patterns: set("TableName", "Odd", "Secret"), omitOps: map[string]bool{"Quiet": true}}
	for _, c := range []struct {
		name, op string
		in       map[string]any
		want     string
	}{
		{"fine", "Op", map[string]any{"Id": "abc"}, ""},
		{"whole string", "Op", map[string]any{"Id": "abc1"},
			"1 validation error detected: Value 'abc1' at 'id' failed to satisfy constraint: Member must satisfy regular expression pattern: [a-z]+"},
		{"shape not enforced", "Op", map[string]any{"Other": "ABC"}, ""},
		{"pattern Go cannot read", "Op", map[string]any{"Odd": "zz"}, ""},
		{"a sensitive value is left out", "Op", map[string]any{"Secret": "ABC"},
			"1 validation error detected: Value at 'secret' failed to satisfy constraint: Member must satisfy regular expression pattern: [a-z]+"},
		{"value left out", "Quiet", map[string]any{"Id": "ABC"},
			"1 validation error detected: Value at 'id' failed to satisfy constraint: Member must satisfy regular expression pattern: [a-z]+"},
	} {
		if got := validate(in, c.in, false, nil, rl, c.op); got != c.want {
			t.Errorf("%s:\n got %q\nwant %q", c.name, got, c.want)
		}
	}
}

// AWS shows the bad value for ListCustomModels though Bedrock leaves it out elsewhere; only a behavioral check
// records it, so gen_limit_rules.py's SEEN carries it.
func TestBedrockListCustomModelsShowsValue(t *testing.T) {
	if r := limitRules["bedrock"]; !r.omits("GetCustomModel") || r.omits("ListCustomModels") {
		t.Fatal("bedrock should leave the value out, except in ListCustomModels")
	}
}

// A secret's value is hidden anyway, so a recorded message about one (Cognito's Username) must not mark its
// operation as one that hides every value: AWS shows AdminAddUserToGroup's GroupName.
func TestSecretDoesNotHideOperation(t *testing.T) {
	for svc, op := range map[string]string{"cognito-idp": "AdminAddUserToGroup", "stepfunctions": "SendTaskSuccess"} {
		if limitRules[svc].omits(op) {
			t.Errorf("%s %s should show the bad value", svc, op)
		}
	}
}

// API Gateway words a body member "<op>Input.name", a path or query member "name", lists of enums as a whole, and
// lists the values of an enum in the order AWS does.
func TestValidateAPIGatewaySpelling(t *testing.T) {
	kind := &shape{Name: "Kind", Type: "string", Enum: []string{"A", "B"}}
	types := &shape{Type: "list", Member: &ref{sh: &shape{Name: "T", Type: "string", Enum: []string{"X", "Y"}}}}
	in := &shape{Type: "structure", names: []string{"kind", "types", "type_"},
		Members: map[string]*ref{"kind": {sh: kind}, "types": {sh: types}, "type_": {sh: kind, Location: "querystring", LocationName: "type_q"}}}
	rl := rules{input: true, enums: map[string][]string{"Kind": {"B", "A"}}}
	for _, c := range []struct {
		name string
		in   map[string]any
		want string
	}{
		{"body member", map[string]any{"kind": "Z"}, "1 validation error detected: Value 'Z' at 'createThingInput.kind' failed to satisfy constraint: Member must satisfy enum value set: [B, A]"},
		{"query member", map[string]any{"type_": "Z"}, "1 validation error detected: Value 'Z' at 'type_' failed to satisfy constraint: Member must satisfy enum value set: [B, A]"},
		{"list of enums", map[string]any{"types": []any{"X", "Q"}}, "1 validation error detected: Value '[X, Q]' at 'createThingInput.types' failed to satisfy constraint: Member must satisfy constraint: [Member must satisfy enum value set: [X, Y]]"},
	} {
		if got := validate(in, c.in, false, nil, rl, "CreateThing"); got != c.want {
			t.Errorf("%s:\n got %q\nwant %q", c.name, got, c.want)
		}
	}
}

// EventBridge's spellings: a map's keys fail as one error that shows the whole map, a structure prints as
// Java does (members in the model's order, a number left out is 0), and an empty string fails its pattern first.
func TestValidateEventBridgeWording(t *testing.T) {
	key := &shape{Name: "Key", Type: "string", Max: lim(5), Pattern: "[a-z]+"}
	m := &shape{Type: "map", Key: &ref{sh: key}, Value: &ref{sh: &shape{Type: "string"}}}
	item := &shape{Name: "Item", Type: "structure", Members: map[string]*ref{"name": {sh: &shape{Type: "string"}}, "base": {sh: &shape{Type: "integer"}}}, names: []string{"base", "name"}}
	list := &shape{Type: "list", Max: lim(1), Member: &ref{sh: item}}
	id := &shape{Name: "Id", Type: "string", Min: lim(1), Pattern: "[a-z]+"}
	in := &shape{Type: "structure", names: []string{"Headers", "Id", "Items"},
		Members: map[string]*ref{"Headers": {sh: m}, "Items": {sh: list}, "Id": {sh: id}}}
	rl := rules{coll: true, java: true, patFirstAll: true, patterns: set("Id"), order: map[string][]string{"Item": {"name", "base"}}}
	for _, c := range []struct {
		name string
		in   map[string]any
		want string
	}{
		{"map key", map[string]any{"Headers": map[string]any{"X1": "v"}},
			"1 validation error detected: Value '{X1=v}' at 'headers' failed to satisfy constraint: Map keys must satisfy constraint: [Member must have length less than or equal to 5, Member must satisfy regular expression pattern: [a-z]+]"},
		{"java list", map[string]any{"Items": []any{map[string]any{"name": "a"}, map[string]any{"name": "b"}}},
			"1 validation error detected: Value '[Item(name=a, base=0), Item(name=b, base=0)]' at 'items' failed to satisfy constraint: Member must have length less than or equal to 1"},
		{"empty id", map[string]any{"Id": ""},
			"2 validation errors detected: Value '' at 'id' failed to satisfy constraint: Member must satisfy regular expression pattern: [a-z]+; Value '' at 'id' failed to satisfy constraint: Member must have length greater than or equal to 1"},
	} {
		if got := validate(in, c.in, false, nil, rl, "Op"); got != c.want {
			t.Errorf("%s:\n got %q\nwant %q", c.name, got, c.want)
		}
	}
}
