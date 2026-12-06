package generic

import (
	"fmt"
	"testing"

	"github.com/nrndev/pogi/internal/core"
)

// TestUnionsHaveOneMember runs every operation of every service with the smallest valid input and checks
// that each union in the answer has exactly one member set. The AWS SDKs reject any other answer
// (botocore: "must have one and only one member set").
func TestUnionsHaveOneMember(t *testing.T) {
	for _, name := range core.SortedKeys(loadIndex()) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h, _ := core.ServeTest(t, func(h *core.Hub) core.Service { return New(h, name) })
			s := h.Service(name).(*Service)
			m, err := s.model()
			if err != nil {
				t.Fatal(err)
			}
			for _, opn := range core.SortedKeys(m.ops) {
				op := m.ops[opn]
				if !hasUnion(op.out, map[*shape]bool{}) {
					continue
				}
				in := map[string]any{}
				if op.Input != nil {
					in = minimal(op.Input, "", 0).(map[string]any)
				}
				out, err := doQuiet(s, opn, in)
				if err != nil {
					continue
				}
				if bad := badUnion(op.out, out, op.out.Name); bad != "" {
					t.Errorf("%s: %s", opn, bad)
				}
			}
		})
	}
}

// hasUnion says whether a union can appear under a shape.
func hasUnion(sh *shape, seen map[*shape]bool) bool {
	if sh == nil || seen[sh] {
		return false
	}
	seen[sh] = true
	switch sh.Type {
	case "structure":
		if sh.Union {
			return true
		}
		for _, mr := range sh.Members {
			if hasUnion(mr.sh, seen) {
				return true
			}
		}
	case "list":
		return hasUnion(sh.Member.sh, seen)
	case "map":
		return hasUnion(sh.Value.sh, seen)
	}
	return false
}

// badUnion names the first union under v that does not have exactly one member set.
func badUnion(sh *shape, v any, path string) string {
	if sh == nil || sh.Document || v == nil {
		return ""
	}
	switch sh.Type {
	case "structure":
		mm, _ := v.(map[string]any)
		set := 0
		for _, n := range sh.names {
			if mm[n] == nil {
				continue
			}
			set++
			if bad := badUnion(sh.Members[n].sh, mm[n], path+"."+n); bad != "" {
				return bad
			}
		}
		if sh.Union && set != 1 {
			return fmt.Sprintf("%s (%s) has %d members set: %v", path, sh.Name, set, mm)
		}
	case "list":
		l, _ := v.([]any)
		for i, x := range l {
			if bad := badUnion(sh.Member.sh, x, fmt.Sprintf("%s[%d]", path, i)); bad != "" {
				return bad
			}
		}
	case "map":
		mm, _ := v.(map[string]any)
		for k, x := range mm {
			if bad := badUnion(sh.Value.sh, x, path+"."+k); bad != "" {
				return bad
			}
		}
	}
	return ""
}

// doQuiet runs an operation in-process; an override that needs the HTTP request (which Do has none of) counts as an error.
func doQuiet(s *Service, op string, in map[string]any) (out map[string]any, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("%v", r)
		}
	}()
	return s.Do(accountA, "us-east-1", op, in)
}

// A stored value that matches several members of a union keeps the first; one that matches none does not fit.
func TestCoerceUnion(t *testing.T) {
	str := &shape{Type: "string"}
	u := &shape{Type: "structure", Union: true, Members: map[string]*ref{"a": {sh: str}, "b": {sh: str}}, names: []string{"a", "b"}}
	if v, ok := coerce(u, map[string]any{"b": "2", "a": "1"}); !ok || fmt.Sprint(v) != "map[a:1]" {
		t.Errorf("two members: %v %v", v, ok)
	}
	if v, ok := coerce(u, map[string]any{"c": "3"}); ok {
		t.Errorf("no member: %v fits", v)
	}
}
