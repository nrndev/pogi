package eks

import (
	"net/http/httptest"
	"testing"
)

// A token that is not valid base64 must be refused, even if its readable part is a number.
func TestPageRejectsBadBase64(t *testing.T) {
	r := httptest.NewRequest("GET", "/?nextToken=MDAw!", nil)
	if _, _, err := page(r, []int{1, 2, 3}, "bad token", 10); err == nil {
		t.Fatal("token MDAw! was accepted")
	}
}
