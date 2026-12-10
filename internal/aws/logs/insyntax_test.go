package logs

import "testing"

func TestQueryErrors(t *testing.T) {
	for q, want := range map[string]string{
		"fields @message | frobnicate x":           "unexpected symbol found frobnicate at line 1 and position 18",
		"fields @message |":                        "unexpected symbol found <EOF> at line 1 and position 17",
		"filter a\n| fields @message,":             "unexpected symbol found <EOF> at line 2 and position 18",
		"dedup a | sort a":                         "unexpected symbol found sort at line 1 and position 10",
		"fields coalesce() as c":                   "Too Few Arguments ([0,21])",
		"fields strcontains(a, 'x', true, 1) as c": "Too Many Arguments ([0,39])",
		"stats bogusfn(ms) as z":                   "Unrecognized function name: bogusfn ([6,16])",
		"fields abs() as v":                        "Query cannot be compiled",
		"fields a | limit 100001":                  "Row limit exceeded. Specified: 100001. Maximum: 100000 ([11,22])",
	} {
		_, err := parseQuery(q)
		qe, ok := err.(*qerr)
		if !ok {
			t.Errorf("%q: error %v", q, err)
			continue
		}
		if got := qe.format(0); got != want {
			t.Errorf("%q: got %q want %q", q, got, want)
		}
	}
	if _, err := parseQuery("fields a, concat(b, 'x') as c | filter a > 1 | sort c desc | limit 5"); err != nil {
		t.Errorf("good query refused: %v", err)
	}
}
