package firehose

import (
	"testing"
	"time"
)

func TestJavaFormat(t *testing.T) {
	at := time.Date(2026, 12, 9, 4, 5, 6, 0, time.UTC)
	for layout, want := range map[string]string{
		"yyyy/MM/dd/HH": "2026/12/09/04",
		"DDD":           "343",
		"'year='yyyy":   "year=2026",
		"yy-M-d":        "26-12-9",
		"'it''s'":       "it's",
		"MMM EEE":       "Dec Wed",
	} {
		if got := javaFormat(layout, at); got != want {
			t.Errorf("%q = %q, want %q", layout, got, want)
		}
	}
}
