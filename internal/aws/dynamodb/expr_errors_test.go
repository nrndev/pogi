package dynamodb

import (
	"strings"
	"testing"
)

// TestExprErrors checks the wording of expression errors: the text near a syntax error as written, function
// misuse, and that names and values are checked only after the syntax is.
func TestExprErrors(t *testing.T) {
	s := func(v string) *Value { return &Value{S: &v} }
	n := func(v string) *Value { return &Value{N: &v} }
	vals := map[string]*Value{":v": s("x"), ":n": n("1")}
	for _, tc := range []struct{ expr, want string }{
		{"a[abc] = :v", `Syntax error; token: "abc", near: "[abc]"`},
		{"a..b = :v", `Syntax error; token: ".", near: "..b"`},
		{"begins_with()", `Syntax error; token: ")", near: "()"`},
		{"attribute_exist(a)", "Invalid function name; function: attribute_exist"},
		{"attribute_exists(a) > :v", "The function is not allowed to be used this way in an expression; function: attribute_exists"},
		{"size(a)", "The function is not allowed to be used this way in an expression; function: size"},
		{"if_not_exists(a, :v) = :v", "The function is not allowed in a condition expression; function: if_not_exists"},
		{"begins_with(a, :n)", "Incorrect operand type for operator or function; operator or function: begins_with, operand type: N"},
		{"a < :undefined", ""}, // placeholders are resolved after the syntax is right...
		{"a = a", "The first operand must be distinct from the remaining operands for this operator or function; operator: =, first operand: [a]"},
	} {
		x, err := newExprs(nil, vals)
		if err != nil {
			t.Fatal(err)
		}
		_, err = x.cond(tc.expr, "FilterExpression")
		if tc.want == "" {
			if err == nil || !strings.Contains(err.Error(), "not defined") {
				t.Errorf("%s: want an undefined-value error, got %v", tc.expr, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: want %q, got %v", tc.expr, tc.want, err)
		}
	}
	x, _ := newExprs(nil, vals)
	if _, err := x.projection("abort,"); err == nil || !strings.Contains(err.Error(), `token: "<EOF>", near: ","`) {
		t.Errorf("a reserved word must not hide a syntax error: %v", err) // ...so a reserved word does not hide a syntax error
	}
	if _, err := x.cond("(a) = :v", "FilterExpression"); err != nil {
		t.Errorf("redundant parentheses around an operand: %v", err)
	}
}

func TestCheckShapeLenient(t *testing.T) {
	var in struct {
		ConsistentRead bool
		Limit          int
	}
	fixed, err := checkShape([]byte(`{"ConsistentRead":"true","Limit":23.5}`), &in)
	if err != nil || fixed == nil {
		t.Fatalf("fixed %s, err %v", fixed, err)
	}
	if _, err := checkShape([]byte(`{"Limit":true}`), &in); err == nil || err.Error() != "TRUE_VALUE cannot be converted to Integer" {
		t.Fatalf("got %v", err)
	}
}
