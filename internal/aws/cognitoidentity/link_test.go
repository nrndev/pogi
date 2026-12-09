package cognitoidentity

import (
	"testing"
	"time"
)

// After two identities merge, a login that both hold resolves to the same one every time
// (it used to depend on the order of a map).
func TestLinkMergeIsStable(t *testing.T) {
	a, b := Login{"idp-a", "1"}, Login{"idp-b", "2"}
	for range 50 {
		s := &Service{st: state{Identities: map[string]*Identity{}}}
		left := link(t, s, []Login{a})
		time.Sleep(time.Millisecond)
		right := link(t, s, []Login{b})
		if left.Id == right.Id {
			t.Fatal("two providers minted one identity")
		}
		merged := link(t, s, []Login{a, b})
		if merged.Id != left.Id {
			t.Fatalf("merge kept %s, want the oldest identity %s", merged.Id, left.Id)
		}
		for range 20 {
			if got := link(t, s, []Login{b}); got.Id != merged.Id {
				t.Fatalf("login b resolves to %s after the merge, want %s", got.Id, merged.Id)
			}
		}
	}
}

func link(t *testing.T, s *Service, ls []Login) *Identity {
	t.Helper()
	x, err := s.link(&Pool{poolShape: poolShape{IdentityPoolId: "us-east-1:pool"}}, "", ls)
	if err != nil {
		t.Fatal(err)
	}
	return x
}

// An identity takes one user of each provider: a second one is refused, and nothing is linked.
func TestLinkSecondUserRefused(t *testing.T) {
	s := &Service{st: state{Identities: map[string]*Identity{}}}
	x := link(t, s, []Login{{"idp", "1"}})
	p := &Pool{poolShape: poolShape{IdentityPoolId: "us-east-1:pool"}}
	if _, err := s.link(p, x.Id, []Login{{"idp", "2"}}); err == nil {
		t.Fatal("a second user of the provider was linked")
	}
	if len(x.Logins) != 1 {
		t.Fatalf("logins = %v", x.Logins)
	}
}
