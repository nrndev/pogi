package athena

import "testing"

// A token Athena never issued is refused, not read as page 1.
func TestPageRefusesMadeUpToken(t *testing.T) {
	items := []int{1, 2, 3}
	for _, tok := range []string{"abc", "-1", "4x"} {
		if _, _, err := page(items, tok, 1, 50); code(err) != "InvalidRequestException" {
			t.Errorf("token %q: %v", tok, err)
		}
	}
	if got, next, err := page(items, "1", 1, 50); err != nil || len(got) != 1 || next != "2" {
		t.Errorf("good token: %v %q %v", got, next, err)
	}
}
