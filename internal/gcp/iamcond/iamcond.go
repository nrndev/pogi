// Package iamcond checks and evaluates Google Cloud IAM conditions: the small CEL expressions on a role
// binding, such as `request.time < timestamp("2030-01-01T00:00:00Z") && resource.name.startsWith("projects/p/topics/t")`.
//
// pogi supports these keys: request.time, resource.name, resource.type and resource.service. It supports
// these operators and functions: == != < > <= >= && || ! ( ), startsWith, endsWith and timestamp().
// Anything else is refused when the policy is set, with an error that names the part pogi does not
// support. An expression is never treated as true because pogi could not read it.
package iamcond

import (
	"fmt"
	"strings"
	"time"

	"cloud.google.com/go/iam/apiv1/iampb"
	"google.golang.org/genproto/googleapis/type/expr"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Attrs are the values a condition can read, for one request.
type Attrs struct {
	Time    time.Time // request.time
	Name    string    // resource.name, e.g. projects/_/buckets/b
	Type    string    // resource.type, e.g. storage.googleapis.com/Bucket
	Service string    // resource.service, e.g. storage.googleapis.com
}

// Expr is a checked condition.
type Expr struct{ root node }

type kind int

const (
	tString kind = iota
	tTime
	tBool
)

var kindName = [...]string{"string", "timestamp", "bool"}

// node evaluates to a string, a time or a bool, as its kind says.
type node struct {
	kind kind
	op   string // literal, key, call, "!", "&&", "||" or a comparison
	str  string
	t    time.Time
	b    bool
	args []node
}

// Compile checks an expression and makes it ready to run. The error names what is not supported.
func Compile(src string) (*Expr, error) {
	p := &parser{src: src}
	if err := p.lex(); err != nil {
		return nil, err
	}
	n, err := p.or()
	if err != nil {
		return nil, err
	}
	if p.i < len(p.toks) {
		return nil, p.unsupported("unexpected " + p.toks[p.i].text)
	}
	if n.kind != tBool {
		return nil, fmt.Errorf("the condition must give true or false, not a %s", kindName[n.kind])
	}
	return &Expr{n}, nil
}

// Eval runs the expression. A condition that cannot be evaluated does not hold.
func (e *Expr) Eval(a Attrs) bool { return e.root.eval(a).b }

// Holds reports whether a binding's condition holds. No condition always holds; one that does not compile
// never holds (setIamPolicy refuses these, so it only happens to a state written by another version).
func Holds(c *expr.Expr, a Attrs) bool {
	if c == nil || strings.TrimSpace(c.Expression) == "" {
		return true
	}
	e, err := Compile(c.Expression)
	return err == nil && e.Eval(a)
}

// Validate refuses a policy whose conditions pogi cannot run, as INVALID_ARGUMENT. Conditions need policy version 3.
func Validate(p *iampb.Policy) error {
	for _, b := range p.GetBindings() {
		if b.Condition == nil {
			continue
		}
		if err := Check(b.Condition.Expression); err != nil {
			return status.Errorf(codes.InvalidArgument, "Invalid IAM condition on the binding for role %q: %v", b.Role, err)
		}
		if p.Version < 3 {
			return status.Errorf(codes.InvalidArgument, "Invalid IAM policy: a policy with conditions must have version 3 (set \"version\": 3, and ask for it with requestedPolicyVersion 3 when you read the policy).")
		}
	}
	return nil
}

// Check is Compile for callers that only need the error. An empty expression is an error.
func Check(src string) error {
	if strings.TrimSpace(src) == "" {
		return fmt.Errorf("the condition expression is empty")
	}
	_, err := Compile(src)
	return err
}

func (n node) eval(a Attrs) node {
	switch n.op {
	case "key":
		switch n.str {
		case "request.time":
			return node{kind: tTime, t: a.Time}
		case "resource.name":
			return node{kind: tString, str: a.Name}
		case "resource.type":
			return node{kind: tString, str: a.Type}
		default:
			return node{kind: tString, str: a.Service}
		}
	case "!":
		return node{kind: tBool, b: !n.args[0].eval(a).b}
	case "&&":
		return node{kind: tBool, b: n.args[0].eval(a).b && n.args[1].eval(a).b}
	case "||":
		return node{kind: tBool, b: n.args[0].eval(a).b || n.args[1].eval(a).b}
	case "startsWith":
		return node{kind: tBool, b: strings.HasPrefix(n.args[0].eval(a).str, n.args[1].eval(a).str)}
	case "endsWith":
		return node{kind: tBool, b: strings.HasSuffix(n.args[0].eval(a).str, n.args[1].eval(a).str)}
	case "==", "!=", "<", ">", "<=", ">=":
		l, r := n.args[0].eval(a), n.args[1].eval(a)
		c := 0
		switch l.kind {
		case tString:
			c = strings.Compare(l.str, r.str)
		case tTime:
			c = l.t.Compare(r.t)
		case tBool:
			if l.b != r.b {
				c = 1
			}
		}
		return node{kind: tBool, b: map[string]bool{"==": c == 0, "!=": c != 0, "<": c < 0, ">": c > 0, "<=": c <= 0, ">=": c >= 0}[n.op]}
	}
	return n // a literal
}
