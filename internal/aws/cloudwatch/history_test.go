package cloudwatch

import (
	"strings"
	"testing"
	"time"
)

func TestStateData(t *testing.T) {
	now := time.Date(2026, 12, 7, 10, 0, 30, 0, time.UTC)
	got := stateData(now, "Sum", 60, 1, []float64{}, 2)
	want := `{"version":"1.0","queryDate":"2026-12-07T10:00:30.000+0000","statistic":"Sum","period":60,"recentDatapoints":[],"threshold":1.0,` +
		`"evaluatedDatapoints":[{"timestamp":"2026-12-07T10:00:00.000+0000"},{"timestamp":"2026-12-07T09:59:00.000+0000"}]}`
	if got != want {
		t.Errorf("stateData =\n%s\nwant\n%s", got, want)
	}
}

func TestConfigHistoryListsChangedFields(t *testing.T) {
	thr := 0.5
	old := Alarm{AlarmName: "a", Statistic: "Average", Period: 60, Threshold: &thr, ComparisonOperator: "GreaterThanThreshold"}
	cur := old
	cur.ComparisonOperator = "LessThanThreshold"
	got := configHistory(cur, &old)
	if !strings.Contains(got, `"type":"Update"`) || !strings.Contains(got, `"originalUpdatedFields":{"alarmConfigurationUpdatedTimestamp":`) ||
		!strings.Contains(got, `"comparisonOperator":"GreaterThanThreshold"}}`) || strings.Contains(got, `"originalUpdatedFields":{"alarmConfigurationUpdatedTimestamp":"0001-01-01T00:00:00.000+0000","period"`) {
		t.Errorf("update history = %s", got)
	}
}
