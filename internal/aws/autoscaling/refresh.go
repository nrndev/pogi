package autoscaling

import (
	"cmp"
	"slices"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// An instance refresh replaces a group's instances. pogi marks the instances it found at the start unhealthy: the
// next tick replaces them (check, then reconcile), and the refresh is Successful once none of them is left. A group with
// nothing to replace is Pending for a second and then Successful, as AWS does.

// Refresh is an instance refresh in its wire shape.
type Refresh struct {
	InstanceRefreshId, AutoScalingGroupName, Status, StatusReason string
	StartTime, EndTime                                            *core.Time
	PercentageComplete, InstancesToUpdate                         int
	Strategy                                                      string
	Preferences                                                   *RefreshPreferences
	Old                                                           []string `json:"old,omitempty" query:"-"` // instances to replace
}

// RefreshPreferences are the preferences of a refresh; pogi stores them and uses none.
type RefreshPreferences struct {
	MinHealthyPercentage, MaxHealthyPercentage, InstanceWarmup *int
	SkipMatching, AutoRollback                                 bool
	AlarmSpecification                                         *struct{ Alarms []string }
	CheckpointPercentages                                      []int
	CheckpointDelay                                            *int
	ScaleInProtectedInstances, StandbyInstances                string
}

func active(status string) bool {
	return status == "Pending" || status == "InProgress" || status == "Cancelling" || status == "Baking"
}

// settle moves a group's refreshes along; lock held. It runs on reads and on every tick.
func (g *group) settle(now time.Time) {
	for _, r := range g.Refreshes {
		if !active(r.Status) {
			continue
		}
		left := 0
		for _, id := range r.Old {
			if slices.ContainsFunc(g.Instances, func(i Instance) bool { return i.InstanceId == id }) {
				left++
			}
		}
		switch {
		case len(r.Old) == 0 && now.Sub(time.Time(*r.StartTime)) < time.Second:
			continue // AWS shows a refresh of an empty group as Pending for a moment
		case r.Status == "Cancelling":
			r.Status = "Cancelled"
		case left == 0:
			r.Status, r.PercentageComplete = "Successful", 100
		default:
			r.Status, r.PercentageComplete = "InProgress", (len(r.Old)-left)*100/len(r.Old)
			continue
		}
		t := core.Time(now.UTC())
		r.EndTime = &t
	}
}

func (s *Service) startRefresh(c *core.Ctx, in *struct {
	AutoScalingGroupName string
	Strategy             string
	Preferences          *RefreshPreferences
	DesiredConfiguration *struct{ LaunchTemplate *TemplateSpec }
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g, err := s.group(c, in.AutoScalingGroupName, notFoundNull)
	if err != nil {
		return nil, err
	}
	p := in.Preferences
	if p == nil {
		p = &RefreshPreferences{}
	}
	if p.AutoRollback && in.DesiredConfiguration == nil {
		return nil, invalid("The request isn’t valid. The AutoRollback parameter cannot be set to true when the DesiredConfiguration parameter is empty. Set AutoRollback to false or specify a desired configuration and try again.")
	}
	g.settle(time.Now())
	for _, r := range g.Refreshes {
		if active(r.Status) {
			return nil, core.Errorf(400, "InstanceRefreshInProgress", "An Instance Refresh is already in progress and blocks the execution of this Instance Refresh.")
		}
	}
	ninety, warm := 90, g.DefaultInstanceWarmup
	if p.MinHealthyPercentage == nil {
		p.MinHealthyPercentage = &ninety
	}
	if p.InstanceWarmup == nil {
		p.InstanceWarmup = &warm
	}
	if p.AlarmSpecification == nil {
		p.AlarmSpecification = &struct{ Alarms []string }{}
	}
	start := core.Time(time.Now().UTC())
	r := &Refresh{InstanceRefreshId: core.UUID(), AutoScalingGroupName: g.AutoScalingGroupName, Status: "Pending", StartTime: &start,
		Strategy: cmp.Or(in.Strategy, "Rolling"), Preferences: p, Old: instanceIDs(g.Instances)}
	r.InstancesToUpdate = len(r.Old)
	for i := range g.Instances {
		g.Instances[i].HealthStatus = "Unhealthy" // the next tick replaces them
	}
	g.Refreshes = append([]*Refresh{r}, g.Refreshes...)
	return map[string]string{"InstanceRefreshId": r.InstanceRefreshId}, nil
}

func (s *Service) describeRefreshes(c *core.Ctx, in *struct {
	AutoScalingGroupName string
	InstanceRefreshIds   []string
	MaxRecords           *int
	NextToken            string
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g, err := s.group(c, in.AutoScalingGroupName)
	if err != nil {
		return nil, err
	}
	g.settle(time.Now())
	out := []Refresh{}
	for _, r := range g.Refreshes {
		if len(in.InstanceRefreshIds) == 0 || slices.Contains(in.InstanceRefreshIds, r.InstanceRefreshId) {
			out = append(out, *r)
		}
	}
	return page(out, "InstanceRefreshes", in.MaxRecords, in.NextToken, 50, 100, "The token '%s' is invalid")
}

func (s *Service) cancelRefresh(c *core.Ctx, in *struct{ AutoScalingGroupName string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g, err := s.group(c, in.AutoScalingGroupName, "AutoScalingGroup name not found - Auto Scaling group with name %s not found")
	if err != nil {
		return nil, err
	}
	g.settle(time.Now())
	for _, r := range g.Refreshes {
		if active(r.Status) {
			r.Status = "Cancelling"
			return map[string]string{"InstanceRefreshId": r.InstanceRefreshId}, nil
		}
	}
	return nil, core.Errorf(400, "ActiveInstanceRefreshNotFound", "No in progress, baking, pending, or cancelling Instance Refresh found for Auto Scaling group %s.", in.AutoScalingGroupName)
}

func (s *Service) rollbackRefresh(c *core.Ctx, in *struct{ AutoScalingGroupName string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g, err := s.group(c, in.AutoScalingGroupName, "AutoScalingGroup name not found - Auto Scaling group with name %s not found")
	if err != nil {
		return nil, err
	}
	if v := g.LaunchTemplate; v == nil || v.Version == nil || strings.HasPrefix(*v.Version, "$") {
		return nil, core.Errorf(400, "IrreversibleInstanceRefresh", "This Auto Scaling group's launch template version isn't compatible with a rollback. Rollbacks are not supported when the Auto Scaling group uses the launch template's '$Latest' or '$Default' version.")
	}
	return nil, core.Errorf(400, "ActiveInstanceRefreshNotFound", "No in progress, baking, pending, or cancelling Instance Refresh found for Auto Scaling group %s.", in.AutoScalingGroupName)
}
