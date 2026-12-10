package events

import (
	"strings"
	"testing"
)

func TestEntryShape(t *testing.T) {
	empty, long := "", strings.Repeat("x", 501)
	for name, e := range map[string]entry{
		"long bus name":      {EventBusName: strings.Repeat("b", 1601)},
		"empty trace header": {TraceHeader: &empty},
		"long trace header":  {TraceHeader: &long},
	} {
		if e.shape(0) == nil {
			t.Errorf("%s: want a validation error", name)
		}
	}
	ok := "Root=1-abc"
	if err := (&entry{TraceHeader: &ok}).shape(0); err != nil {
		t.Errorf("valid entry refused: %v", err)
	}
}

func TestMultiLineTemplate(t *testing.T) {
	ok := &InputTransformer{InputTemplate: "\"Order <o> is <s>\"\n\"Matched by <r>\"", InputPathsMap: map[string]string{"o": "$.a", "s": "$.b", "r": "$.c"}}
	if err := ok.check("t"); err != nil {
		t.Errorf("one JSON string per line refused: %v", err)
	}
	bad := &InputTransformer{InputTemplate: "\"a\"\n{oops"}
	if bad.check("t") == nil {
		t.Error("a broken line accepted")
	}
}
