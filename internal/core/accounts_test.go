package core

import (
	"fmt"
	"testing"
)

// Accounts met only in requests are remembered up to maxSeen, so a client naming a new project in every URL
// cannot grow the hub without end.
func TestNoteSeenIsCapped(t *testing.T) {
	h := NewHub(Config{DataDir: t.TempDir()}, nil)
	for i := range maxSeen + 5 {
		h.noteSeen(GCP, fmt.Sprintf("p-%d", i))
	}
	if n := len(h.acct.seen); n != maxSeen {
		t.Fatalf("seen holds %d accounts, want the cap %d", n, maxSeen)
	}
}
