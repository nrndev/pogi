package stepfunctions

import (
	"encoding/base64"
	"testing"
)

// A token that is not valid base64 must be refused, even if its readable part is a number.
func TestPaginateAsRejectsBadBase64(t *testing.T) {
	good := base64.StdEncoding.EncodeToString([]byte(pageToken + "0000000001"))
	if _, _, err := paginateAs("", []int{1, 2, 3}, 1, good); err != nil {
		t.Fatalf("good token refused: %v", err)
	}
	if _, _, err := paginateAs("", []int{1, 2, 3}, 1, good+"!"); err == nil {
		t.Fatal("token with a stray character was accepted")
	}
}
