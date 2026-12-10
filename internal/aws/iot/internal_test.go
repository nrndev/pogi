package iot

import "testing"

func TestPageAt(t *testing.T) {
	items := []int{1, 2, 3}
	got, next, _ := pageAt(items, "", "2")
	if len(got) != 2 || next != "2" {
		t.Fatalf("first page: %v %v", got, next)
	}
	got, next, _ = pageAt(items, "2", "2")
	if len(got) != 1 || next != nil {
		t.Fatalf("last page: %v %v", got, next)
	}
}

// A marker IoT never issued is refused, not read as page 1.
func TestPageAtRefusesMadeUpToken(t *testing.T) {
	for _, tok := range []string{"abc", "-1", "4x"} {
		if _, _, err := pageAt([]int{1, 2, 3}, tok, "1"); err == nil {
			t.Errorf("token %q was accepted", tok)
		}
	}
}

func TestCheckPolicyDocument(t *testing.T) {
	if err := checkPolicyDocument(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"iot:*","Resource":"*"}]}`); err != nil {
		t.Fatalf("valid document rejected: %v", err)
	}
	for _, bad := range []string{``, `not json`, `{"Statement":[{"Effect":"Maybe","Action":"iot:*","Resource":"*"}]}`} {
		if checkPolicyDocument(bad) == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
