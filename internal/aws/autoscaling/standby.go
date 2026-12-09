package autoscaling

import (
	"fmt"
	"slices"

	"github.com/nrndev/pogi/internal/core"
)

// standby is how many of the group's instances are in Standby: they do not count toward its desired capacity.
func (g *group) standby() int {
	n := 0
	for _, i := range g.Instances {
		if i.LifecycleState == "Standby" {
			n++
		}
	}
	return n
}

type standbyInput struct {
	AutoScalingGroupName           string
	InstanceIds                    []string
	ShouldDecrementDesiredCapacity *bool
}

func (s *Service) enterStandby(c *core.Ctx, in *standbyInput) (any, error) {
	if in.ShouldDecrementDesiredCapacity == nil {
		return nil, invalid("1 validation error detected: Value null at 'shouldDecrementDesiredCapacity' failed to satisfy constraint: Member must not be null")
	}
	return s.moveStandby(c, in, true)
}

func (s *Service) exitStandby(c *core.Ctx, in *standbyInput) (any, error) {
	return s.moveStandby(c, in, false)
}

func (s *Service) moveStandby(c *core.Ctx, in *standbyInput, enter bool) (any, error) {
	s.mu.Lock()
	g, err := s.group(c, in.AutoScalingGroupName)
	var acts []Activity
	var tgs []string
	if err == nil {
		tgs = slices.Clone(g.TargetGroupARNs)
		acts, err = g.setStandby(in.InstanceIds, enter, in.ShouldDecrementDesiredCapacity != nil && *in.ShouldDecrementDesiredCapacity)
	}
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if enter {
		s.targets(c.Account, c.Region, tgs, nil, in.InstanceIds)
	} else {
		s.targets(c.Account, c.Region, tgs, in.InstanceIds, nil)
	}
	s.reconcile(c.Account, c.Region, in.AutoScalingGroupName, "an instance was moved in or out of standby")
	return map[string]any{"Activities": acts}, nil
}

// setStandby moves instances into or out of Standby; lock held. Entering with decrement lowers the desired capacity (and
// may not go under the minimum); entering without it makes the group launch a replacement. Leaving raises it again.
func (g *group) setStandby(ids []string, enter, decrement bool) ([]Activity, error) {
	from, to := "InService", "Standby"
	if !enter {
		from, to = to, from
	}
	for _, id := range ids {
		k := slices.IndexFunc(g.Instances, func(i Instance) bool { return i.InstanceId == id })
		switch {
		case k < 0:
			return nil, invalid("The instance %s is not part of Auto Scaling group %s.", id, g.AutoScalingGroupName)
		case g.Instances[k].LifecycleState != from:
			return nil, invalid("The instance %s is not in %s.", id, from)
		}
	}
	if enter && decrement && g.DesiredCapacity-len(ids) < g.MinSize {
		return nil, invalid("AutoScalingGroup %s has min-size=%d, max-size=%d, and desired-size=%d. To place into standby %s, please update the AutoScalingGroup sizes appropriately.",
			g.AutoScalingGroupName, g.MinSize, g.MaxSize, g.DesiredCapacity, count(len(ids), "instance"))
	}
	var acts []Activity
	old := g.DesiredCapacity
	for _, id := range ids {
		g.Instances[slices.IndexFunc(g.Instances, func(i Instance) bool { return i.InstanceId == id })].LifecycleState = to
	}
	switch {
	case enter && decrement:
		g.DesiredCapacity -= len(ids)
	case !enter:
		g.DesiredCapacity += len(ids)
	}
	for _, id := range ids {
		if enter {
			acts = append(acts, g.record("Moving EC2 instance to Standby: "+id, fmt.Sprintf("an instance was moved to standby in response to a user request, shrinking the capacity from %d to %d", old, g.DesiredCapacity), "InProgress", ""))
		} else {
			acts = append(acts, g.record("Moving EC2 instance out of Standby: "+id, fmt.Sprintf("an instance was moved out of standby in response to a user request, increasing the capacity from %d to %d", old, g.DesiredCapacity), "PreInService", ""))
		}
	}
	return acts, nil
}
