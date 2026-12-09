package appautoscaling

import (
	"strings"
	"testing"

	"github.com/nrndev/pogi/internal/aws/autoscaling"
)

func msg(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func TestRegisterRules(t *testing.T) {
	one, ten, zero := 1, 10, 0
	for _, c := range []struct {
		name, want string
		err        error
	}{
		{"dimension of another namespace", unsupported, checkResourceID("dynamodb", "table/t", "ecs:service:DesiredCount")},
		{"index id on a table dimension", unsupported, checkResourceID("dynamodb", "table/t", "dynamodb:index:ReadCapacityUnits")},
		{"bare lambda function", unsupported, checkResourceID("lambda", "function:f", "lambda:function:ProvisionedConcurrency")},
		{"lambda $LATEST", "$LATEST is not a supported qualifier for Auto Scaling", checkResourceID("lambda", "function:f:$LATEST", "lambda:function:ProvisionedConcurrency")},
		{"good table", "", checkResourceID("dynamodb", "table/t", "dynamodb:table:ReadCapacityUnits")},
		{"new without min", "Minimum capacity must be specified", checkBounds("ecs:service:DesiredCount", nil, nil, true)},
		{"new without max", "Maximum capacity must be specified", checkBounds("ecs:service:DesiredCount", &one, nil, true)},
		{"dynamodb floor", "Minimum capacity cannot be less than 1", checkBounds("dynamodb:table:ReadCapacityUnits", &zero, &ten, true)},
		{"ecs floor of 0", "", checkBounds("ecs:service:DesiredCount", &zero, &ten, true)},
		{"inverted", "Maximum capacity cannot be less than minimum capacity", checkBounds("ecs:service:DesiredCount", &ten, &one, true)},
	} {
		if got := msg(c.err); !strings.Contains(got, c.want) || (c.want == "" && got != "") {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

func TestScheduleRules(t *testing.T) {
	if err := checkSchedule("rate(5 days)"); err != nil {
		t.Error(err)
	}
	if got := msg(checkSchedule("cron(not a cron)")); !strings.Contains(got, "error at position 0, details: Illegal characters for this position: 'NOT'") {
		t.Errorf("cron: %q", got)
	}
	if got := msg(checkSchedule("rate(5 fortnights)")); !strings.Contains(got, "Schedule expressions must have the following syntax") {
		t.Errorf("rate: %q", got)
	}
	if checkActionName("a/b") == nil || checkActionName(" a") == nil || checkActionName("ok-name") != nil {
		t.Error("action names")
	}
	if checkTimezone("europe/london") == nil || checkTimezone("Europe/London") != nil || checkTimezone("") != nil {
		t.Error("timezones")
	}
}

func TestPaging(t *testing.T) {
	from, to, next, err := page(55, 0, "")
	if err != nil || from != 0 || to != 50 || next == "" {
		t.Fatalf("first page %d %d %q %v", from, to, next, err)
	}
	from, to, next, err = page(55, 0, next)
	if err != nil || from != 50 || to != 55 || next != "" {
		t.Fatalf("second page %d %d %q %v", from, to, next, err)
	}
	if _, _, _, err = page(55, 0, "not-a-token=="); err == nil {
		t.Fatal("a bad token passed")
	}
}

// A DynamoDB target-tracking policy gets AWS's four alarms, but no scale-in alarm when it may not scale in.
func TestDynamoDBAlarmsWithoutScaleIn(t *testing.T) {
	r := ref{ns: "dynamodb", id: "table/orders", dim: "dynamodb:table:ReadCapacityUnits"}
	kinds := func(disable bool) (out []string) {
		_, _, specs := alarmSet(r, &autoscaling.Tracking{TargetValue: 70, DisableScaleIn: disable}, 5)
		for _, s := range specs {
			out = append(out, s.kind)
		}
		return out
	}
	if got := strings.Join(kinds(false), " "); got != "AlarmHigh AlarmLow ProvisionedCapacityHigh ProvisionedCapacityLow" {
		t.Fatalf("alarms: %s", got)
	}
	if got := strings.Join(kinds(true), " "); got != "AlarmHigh ProvisionedCapacityHigh ProvisionedCapacityLow" {
		t.Fatalf("alarms with DisableScaleIn: %s", got)
	}
}
