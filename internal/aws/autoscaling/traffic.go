package autoscaling

import (
	"slices"
	"strings"

	"github.com/nrndev/pogi/internal/core"
)

// instanceTargets checks that target groups take instances: an IP or Lambda target group cannot join an Auto Scaling
// group. A target group ELBv2 does not know is let through (ELBv2 may not be enabled).
func (s *Service) instanceTargets(c *core.Ctx, arns []string) error {
	for _, a := range arns {
		var out struct{ TargetGroups []struct{ TargetType string } }
		if s.hub.Call(c.Account, c.Region, "ElasticLoadBalancing_v10", "DescribeTargetGroups", map[string]any{"TargetGroupArns": []string{a}}, &out) != nil {
			continue
		}
		if len(out.TargetGroups) > 0 && out.TargetGroups[0].TargetType != "instance" {
			return invalid("Provided Target Group '%s' has invalid target type. Please ensure all provided Target Groups have target type of instance.", a)
		}
	}
	return nil
}

func (s *Service) trafficSources(attach bool) func(*core.Ctx, *struct {
	AutoScalingGroupName string
	TrafficSources       []TrafficSource
}) (any, error) {
	return func(c *core.Ctx, in *struct {
		AutoScalingGroupName string
		TrafficSources       []TrafficSource
	}) (any, error) {
		s.mu.Lock()
		_, err := s.group(c, in.AutoScalingGroupName, notFoundNull)
		s.mu.Unlock()
		if err != nil {
			return nil, err
		}
		var arns, names []string
		for i, t := range in.TrafficSources {
			if t.Type == "" {
				t.Type = "elbv2"
			}
			in.TrafficSources[i] = t
			if t.Type == "elbv2" {
				arns = append(arns, t.Identifier)
			} else if t.Type == "elb" {
				names = append(names, t.Identifier)
			}
		}
		if attach {
			if err := s.instanceTargets(c, arns); err != nil {
				return nil, err
			}
		}
		s.mu.Lock()
		g, err := s.group(c, in.AutoScalingGroupName, notFoundNull)
		if err != nil {
			s.mu.Unlock()
			return nil, err
		}
		var ids []string
		for _, t := range in.TrafficSources {
			g.TrafficSources = slices.DeleteFunc(slices.Clone(g.TrafficSources), func(x TrafficSource) bool { return x.Identifier == t.Identifier })
			if attach {
				g.TrafficSources = append(g.TrafficSources, t)
			}
		}
		g.TargetGroupARNs = slices.DeleteFunc(slices.Clone(g.TargetGroupARNs), func(t string) bool { return slices.Contains(arns, t) })
		g.LoadBalancerNames = slices.DeleteFunc(slices.Clone(g.LoadBalancerNames), func(t string) bool { return slices.Contains(names, t) })
		if attach {
			g.TargetGroupARNs = append(g.TargetGroupARNs, arns...)
			g.LoadBalancerNames = append(g.LoadBalancerNames, names...)
		}
		ids = instanceIDs(g.Instances)
		s.mu.Unlock()
		if attach {
			s.targets(c.Account, c.Region, arns, ids, nil)
		} else {
			s.targets(c.Account, c.Region, arns, nil, ids)
		}
		return nil, nil
	}
}

func (s *Service) describeTrafficSources(c *core.Ctx, in *struct {
	AutoScalingGroupName, TrafficSourceType string
	MaxRecords                              *int
	NextToken                               string
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g, err := s.group(c, in.AutoScalingGroupName, notFoundNamed)
	if err != nil {
		return nil, err
	}
	type state struct{ Identifier, State, Type string }
	out := []state{}
	for _, t := range g.TrafficSources {
		if in.TrafficSourceType == "" || strings.EqualFold(t.Type, in.TrafficSourceType) {
			out = append(out, state{t.Identifier, "InService", t.Type})
		}
	}
	return page(out, "TrafficSources", in.MaxRecords, in.NextToken, 50, 100, "The token '%s' is invalid")
}
