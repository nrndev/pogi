package pubsub

import (
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// A page token pogi never issued is refused, not read as page 1.
func TestPageRefusesMadeUpToken(t *testing.T) {
	for _, tok := range []string{"abc", "-1", "1x"} {
		if _, _, err := page([]string{"a", "b", "c"}, 1, tok); status.Code(err) != codes.InvalidArgument {
			t.Errorf("token %q: %v", tok, err)
		}
	}
	if _, _, err := page([]string{"a", "b", "c"}, 1, "1"); err != nil {
		t.Errorf("a good token: %v", err)
	}
}
