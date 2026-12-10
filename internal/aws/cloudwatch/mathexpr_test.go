package cloudwatch

import (
	"slices"
	"testing"
)

func series(pts ...float64) mval {
	m := map[int64]float64{}
	for i, v := range pts {
		if v >= 0 { // a negative value leaves a gap
			m[int64(i)*60] = v
		}
	}
	return mval{list: []*mser{{pts: m, period: 60}}}
}

func values(t *testing.T, v mval) []float64 {
	t.Helper()
	if v.isNum || len(v.list) != 1 {
		t.Fatalf("want one series, got %+v", v)
	}
	var out []float64
	for _, k := range slices.Sorted(mapKeys(v.list[0].pts)) {
		out = append(out, v.list[0].pts[k])
	}
	return out
}

func TestMetricMath(t *testing.T) {
	grid := func(int64) []int64 { return []int64{0, 60, 120} }
	for expr, want := range map[string][]float64{
		"m1+m2":               {11, 20, 43}, // a gap counts as 0
		"m1*m2":               {10, 0, 120}, //
		"FILL(m2, 0)":         {1, 0, 3},    //
		"IF(m1>15, m1, 5)":    {5, 20, 40},
		"IF(m1>15, m1)":       {20, 40},
		"AVG([m1,m2])":        {5.5, 10, 21.5},
		"RUNNING_SUM(m1)":     {10, 30, 70},
		"DIFF(m1)":            {10, 20},
		"m1/SUM(m1)*70":       {10.0 / 70 * 70, 20.0 / 70 * 70, 40.0 / 70 * 70},
		"SUM(METRICS(\"1\"))": {10, 20, 40},
	} {
		e := &menv{vals: map[string]mval{"m1": series(10, 20, 40), "m2": series(1, -1, 3)}, exprs: map[string]string{}, busy: map[string]bool{}, order: []string{"m1", "m2"}, grid: grid}
		v, err := e.evalMath(expr)
		if err != nil {
			t.Errorf("%s: %v", expr, err)
			continue
		}
		if got := values(t, v); !slices.Equal(got, want) {
			t.Errorf("%s = %v, want %v", expr, got, want)
		}
	}
	e := &menv{vals: map[string]mval{"m1": series(10, 20, 40), "m2": series(2, 1, 2)}, exprs: map[string]string{}, busy: map[string]bool{}}
	if v, err := e.evalMath("m1/(m2-1)"); err != nil || !e.dropped || len(v.list[0].pts) != 2 {
		t.Errorf("division by zero must drop the point: %v %v %v", v, err, e.dropped)
	}
	for _, bad := range []string{"SUM(", "m9+m1", "m1 +"} {
		if _, err := e.evalMath(bad); err == nil {
			t.Errorf("%q must be refused", bad)
		}
	}
}

func TestSearchTerms(t *testing.T) {
	m := &Metric{Namespace: "NS", Name: "Network-Errors_2", Dimensions: []Dimension{{"FunctionName", "ProjectA-api"}}}
	for q, want := range map[string]bool{
		"network-errors": true, "Network_Errors": true, `MetricName="Network-Errors_2"`: true, "ProjectA": true,
		"(Errors OR Disk) AND api": true, "NOT api": false, "ProjectB": false, `FunctionName=api`: true,
	} {
		sp, err := parseSearch(q)
		if err != nil || sp.match(m) != want {
			t.Errorf("%q: got %v, %v want %v", q, sp.match != nil && sp.match(m), err, want)
		}
	}
}
