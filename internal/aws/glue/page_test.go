package glue

import "testing"

// A token Glue never issued is refused as AWS does, not read as page 1.
func TestPageRefusesMadeUpToken(t *testing.T) {
	items := []int{1, 2, 3}
	for _, tok := range []string{"abc", "-1", "1x"} {
		if _, _, err := page(items, tok, 1); code(err) != "InvalidInputException" {
			t.Errorf("token %q: %v", tok, err)
		}
	}
	if got, next, err := page(items, "1", 1); err != nil || len(got) != 1 || next != "2" {
		t.Errorf("good token: %v %q %v", got, next, err)
	}
	// Past the end: the list shrank after pogi issued the token. An empty last page, as AWS gives.
	if got, next, err := page(items, "4", 1); err != nil || len(got) != 0 || next != "" {
		t.Errorf("past the end: %v %q %v", got, next, err)
	}
}
