package iamcond

import (
	"strings"
	"testing"
	"time"

	"cloud.google.com/go/iam/apiv1/iampb"
	"google.golang.org/genproto/googleapis/type/expr"
)

func TestEval(t *testing.T) {
	a := Attrs{Time: time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC), Name: "projects/p/topics/orders-1", Type: "pubsub.googleapis.com/Topic", Service: "pubsub.googleapis.com"}
	for src, want := range map[string]bool{
		`request.time < timestamp("2030-01-01T00:00:00Z")`:                                                true,
		`request.time >= timestamp("2030-01-01T00:00:00Z")`:                                               false, // a time that has passed
		`resource.name.startsWith("projects/p/topics/orders")`:                                            true,
		`resource.name.endsWith('-2')`:                                                                    false,
		`resource.type == "pubsub.googleapis.com/Topic" && resource.service != "x"`:                       true,
		`!(resource.name == "a") || false`:                                                                true,
		`resource.type == "x" || (resource.name.startsWith("projects/q") && true)`:                        false,
		`request.time > timestamp("2026-01-01T00:00:00Z") && resource.service == "pubsub.googleapis.com"`: true,
	} {
		e, err := Compile(src)
		if err != nil {
			t.Fatalf("%s: %v", src, err)
		}
		if got := e.Eval(a); got != want {
			t.Errorf("%s = %v, want %v", src, got, want)
		}
	}
}

func TestRefused(t *testing.T) {
	for src, names := range map[string]string{
		`resource.name.matches("a.*")`:              "matches",
		`request.auth.claims.email == "a"`:          "request.auth.claims.email",
		`resource.name in ["a"]`:                    "in",
		`1 + 1 == 2`:                                "1",
		`resource.name == 5`:                        "5",
		`request.time < "x"`:                        "cannot compare",
		`timestamp("tomorrow") > request.time`:      "RFC 3339",
		`resource.name`:                             "true or false",
		`resource.name.startsWith(resource.type)`:   "one string",
		`resource.name == "a" &&`:                   "ends early",
		`(resource.name == "a"`:                     "not closed",
		`resource.name == "a" resource.name == "b"`: "unexpected",
		`request.time.startsWith("a")`:              "needs a string",
		``:                                          "empty",
	} {
		_, err := Compile(src)
		if src == "" {
			err = Check(src)
		}
		if err == nil || !strings.Contains(err.Error(), names) {
			t.Errorf("%q: got %v, want an error with %q", src, err, names)
		}
	}
}

func TestValidate(t *testing.T) {
	b := &iampb.Binding{Role: "roles/viewer", Members: []string{"user:a@example.com"}, Condition: &expr.Expr{Expression: `resource.name.startsWith("projects/p")`}}
	if err := Validate(&iampb.Policy{Version: 3, Bindings: []*iampb.Binding{b}}); err != nil {
		t.Fatal(err)
	}
	if err := Validate(&iampb.Policy{Version: 1, Bindings: []*iampb.Binding{b}}); err == nil || !strings.Contains(err.Error(), "version 3") {
		t.Errorf("version 1: %v", err)
	}
	b.Condition.Expression = `resource.name.matches("x")`
	if err := Validate(&iampb.Policy{Version: 3, Bindings: []*iampb.Binding{b}}); err == nil || !strings.Contains(err.Error(), "matches") {
		t.Errorf("unsupported: %v", err)
	}
	if Holds(b.Condition, Attrs{}) {
		t.Error("an expression pogi cannot read must not hold")
	}
}
