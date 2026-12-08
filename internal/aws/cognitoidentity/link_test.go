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
		left := s.link("us-east-1:pool", "", []Login{a})
		time.Sleep(time.Millisecond)
		right := s.link("us-east-1:pool", "", []Login{b})
		if left.Id == right.Id {
			t.Fatal("two providers minted one identity")
		}
		merged := s.link("us-east-1:pool", "", []Login{a, b})
		if merged.Id != left.Id {
			t.Fatalf("merge kept %s, want the oldest identity %s", merged.Id, left.Id)
		}
		for range 20 {
			if got := s.link("us-east-1:pool", "", []Login{b}); got.Id != merged.Id {
				t.Fatalf("login b resolves to %s after the merge, want %s", got.Id, merged.Id)
			}
		}
	}
}
