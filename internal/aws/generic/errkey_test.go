package generic

import "testing"

// A JSON error carries its message under the member the model's exception shape declares.
func TestMessageKeyFromModel(t *testing.T) {
	m, err := loadModel(loadIndex()["wafv2"])
	if err != nil {
		t.Fatal(err)
	}
	if k := m.messageKey("WAFNonexistentItemException"); k != "Message" {
		t.Errorf("a known error: key %q, want Message", k)
	}
	if k := m.messageKey("NoSuchError"); k != "message" {
		t.Errorf("an unknown error: key %q, want message", k)
	}
}
