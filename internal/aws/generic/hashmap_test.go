package generic

import (
	"strconv"
	"strings"
	"testing"
)

// hashMap prints keys in Java HashMap order, as AWS shows a rejected map.
func TestHashMapOrder(t *testing.T) {
	m := map[string]any{}
	for i := 0; i <= 50; i++ {
		m["tag"+strconv.Itoa(i)] = "sub"
	}
	got := hashMap(m)
	// AWS's message for 51 principal tags starts with these.
	if !strings.HasPrefix(got, "{tag40=sub, tag41=sub, tag42=sub") || !strings.Contains(got, "tag49=sub, tag39=sub, tag50=sub, tag10=sub") {
		t.Fatalf("order = %s", got)
	}
}
