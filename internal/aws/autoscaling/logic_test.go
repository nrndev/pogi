package autoscaling

import (
	"testing"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

func ptr[T any](v T) *T { return &v }

func TestPageOf(t *testing.T) {
	from, to, next, err := pageOf(5, ptr(2), "", 50, 100, "bad %s")
	if err != nil || from != 0 || to != 2 || next == "" {
		t.Fatalf("first page: %d %d %q %v", from, to, next, err)
	}
	from, to, next, err = pageOf(5, ptr(2), next, 50, 100, "bad %s")
	if err != nil || from != 2 || to != 4 || next == "" {
		t.Fatalf("second page: %d %d %q %v", from, to, next, err)
	}
	if _, _, _, err = pageOf(5, ptr(2), "garbage", 50, 100, "bad %s"); err == nil {
		t.Fatal("bad token accepted")
	}
	if _, _, _, err = pageOf(5, ptr(101), "", 50, 100, ""); err == nil {
		t.Fatal("too big page accepted")
	}
	if _, _, _, err = pageOf(5, ptr(0), "", 50, 100, ""); err == nil {
		t.Fatal("zero page accepted")
	}
}

func TestCheckSteps(t *testing.T) {
	step := func(lo, up *float64) StepAdjustment {
		return StepAdjustment{MetricIntervalLowerBound: lo, MetricIntervalUpperBound: up}
	}
	if checkSteps(nil) == nil {
		t.Fatal("no steps accepted")
	}
	if checkSteps([]StepAdjustment{step(nil, ptr(10.0)), step(ptr(10.0), nil)}) != nil {
		t.Fatal("adjacent steps refused")
	}
	if checkSteps([]StepAdjustment{step(nil, ptr(10.0)), step(ptr(5.0), nil)}) == nil {
		t.Fatal("overlap accepted")
	}
	if checkSteps(make([]StepAdjustment, 21)) == nil {
		t.Fatal("21 steps accepted")
	}
}

func TestStandby(t *testing.T) {
	g := &group{Group: Group{AutoScalingGroupName: "g", MinSize: 1, MaxSize: 3, DesiredCapacity: 2,
		Instances: []Instance{{InstanceId: "i-1", LifecycleState: "InService"}, {InstanceId: "i-2", LifecycleState: "InService"}}}}
	if _, err := g.setStandby([]string{"i-1", "i-2"}, true, true); err == nil {
		t.Fatal("went under min size")
	}
	if _, err := g.setStandby([]string{"i-9"}, true, true); err == nil {
		t.Fatal("unknown instance accepted")
	}
	if _, err := g.setStandby([]string{"i-1"}, true, true); err != nil || g.DesiredCapacity != 1 || g.Instances[0].LifecycleState != "Standby" {
		t.Fatalf("enter: %v desired=%d", err, g.DesiredCapacity)
	}
	if _, err := g.setStandby([]string{"i-1"}, true, true); err == nil {
		t.Fatal("entered twice")
	}
	if _, err := g.setStandby([]string{"i-1"}, false, false); err != nil || g.DesiredCapacity != 2 || g.Instances[0].LifecycleState != "InService" {
		t.Fatalf("exit: %v desired=%d", err, g.DesiredCapacity)
	}
}

func TestRefreshSettle(t *testing.T) {
	start := core.Time(time.Now().Add(-time.Minute))
	r := &Refresh{Status: "Pending", StartTime: &start, Old: []string{"i-1"}}
	g := &group{Group: Group{Instances: []Instance{{InstanceId: "i-1"}}}, Refreshes: []*Refresh{r}}
	g.settle(time.Now())
	if r.Status != "InProgress" {
		t.Fatalf("with old instances left: %s", r.Status)
	}
	g.Instances = nil // the tick replaced it (new id)
	g.settle(time.Now())
	if r.Status != "Successful" || r.PercentageComplete != 100 || r.EndTime == nil {
		t.Fatalf("after replacement: %+v", r)
	}
	c := &Refresh{Status: "Cancelling", StartTime: &start, Old: []string{"i-2"}}
	g = &group{Group: Group{Instances: []Instance{{InstanceId: "i-2"}}}, Refreshes: []*Refresh{c}}
	g.settle(time.Now())
	if c.Status != "Cancelled" {
		t.Fatalf("cancel: %s", c.Status)
	}
}
