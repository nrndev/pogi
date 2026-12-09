package codebuild

import "testing"

// A token that is not valid base64 must be refused, even if its readable part is a number.
func TestPageOfRejectsBadBase64(t *testing.T) {
	if _, _, err := pageOf([]int{1, 2, 3}, "MDAw!", 0); err == nil {
		t.Fatal("token MDAw! was accepted")
	}
}
