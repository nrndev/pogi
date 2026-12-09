package autoscaling

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// launched is what LaunchInstances answered for a client token: replaying the token returns it again.
type launched struct {
	Params    string
	Instances []Instance
}

type launchedOut struct {
	InstanceType, MarketType, SubnetId, AvailabilityZone, AvailabilityZoneId string
	InstanceIds                                                              []string
}

func (s *Service) launchInstances(c *core.Ctx, in *struct {
	AutoScalingGroupName string
	RequestedCapacity    *int
	ClientToken          string
	AvailabilityZones    []string
	AvailabilityZoneIds  []string
	SubnetIds            []string
}) (any, error) {
	s.rec.Lock()
	defer s.rec.Unlock()
	switch {
	case in.RequestedCapacity == nil:
		return nil, invalid("1 validation error detected: Value null at 'requestedCapacity' failed to satisfy constraint: Member must not be null")
	case in.ClientToken == "":
		return nil, invalid("1 validation error detected: Value null at 'clientToken' failed to satisfy constraint: Member must not be null")
	}
	n := *in.RequestedCapacity
	params := fmt.Sprint(n, in.AvailabilityZones, in.AvailabilityZoneIds, in.SubnetIds)
	s.mu.Lock()
	g, err := s.group(c, in.AutoScalingGroupName, "AutoScalingGroup not found - No such Auto Scaling group: %s")
	if err != nil {
		s.mu.Unlock()
		return nil, err
	}
	if prev, ok := g.Launches[in.ClientToken]; ok {
		s.mu.Unlock()
		if prev.Params != params {
			return nil, core.Errorf(400, "IdempotentParameterMismatch", "Different request parameters found in the last request used with the provided token name")
		}
		return launchReply(g.AutoScalingGroupName, in.ClientToken, prev.Instances), nil
	}
	if g.DesiredCapacity+n > g.MaxSize {
		err = invalid("Desired capacity:%d must be between the specified min size:%d and max size:%d", g.DesiredCapacity+n, g.MinSize, g.MaxSize)
	}
	run, proto := g.launchInput(s.st.Configs[key(c.Account, c.Region, g.LaunchConfigurationName)])
	places := append(slices.Clone(in.SubnetIds), in.AvailabilityZones...)
	tgs := slices.Clone(g.TargetGroupARNs)
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	zoneIDs := s.zoneIDs(c.Account, c.Region)
	proto.LaunchTemplate = s.pinned(c.Account, c.Region, proto.LaunchTemplate)
	var made []Instance
	var failed error
	for k := range n {
		run["SubnetId"], run["Placement"] = nil, nil
		if len(places) > 0 {
			if p := places[k%len(places)]; strings.HasPrefix(p, "subnet-") {
				run["SubnetId"] = p
			} else {
				run["Placement"] = map[string]string{"AvailabilityZone": p}
			}
		}
		var out struct {
			Instances []struct {
				InstanceId, InstanceType string
				Placement                struct{ AvailabilityZone string }
			}
		}
		if failed = s.hub.Call(c.Account, c.Region, "AmazonEC2", "RunInstances", run, &out); failed != nil {
			break
		}
		i := proto
		i.InstanceId, i.InstanceType, i.AvailabilityZone = out.Instances[0].InstanceId, out.Instances[0].InstanceType, out.Instances[0].Placement.AvailabilityZone
		i.AvailabilityZoneId = zoneIDs[i.AvailabilityZone]
		made = append(made, i)
	}
	s.targets(c.Account, c.Region, tgs, instanceIDs(made), nil)
	s.mu.Lock()
	if g = s.st.Groups[key(c.Account, c.Region, in.AutoScalingGroupName)]; g != nil {
		old := g.DesiredCapacity
		g.DesiredCapacity += len(made)
		for _, i := range made {
			g.Instances = append(g.Instances, i)
			g.record("Launching a new EC2 instance: "+i.InstanceId, fmt.Sprintf("a user request launched an instance, changing the desired capacity from %d to %d", old, g.DesiredCapacity), "Successful", "")
		}
		if failed == nil {
			g.Launches[in.ClientToken] = launched{params, made}
		}
	}
	s.mu.Unlock()
	if failed != nil {
		return nil, invalid("%s", core.AsError(failed).Msg)
	}
	return launchReply(in.AutoScalingGroupName, in.ClientToken, made), nil
}

func launchReply(group, token string, made []Instance) map[string]any {
	byPlace := map[string]*launchedOut{}
	var order []string
	for _, i := range made {
		o := byPlace[i.AvailabilityZone]
		if o == nil {
			o = &launchedOut{InstanceType: i.InstanceType, MarketType: "on-demand", AvailabilityZone: i.AvailabilityZone, AvailabilityZoneId: i.AvailabilityZoneId}
			byPlace[i.AvailabilityZone] = o
			order = append(order, i.AvailabilityZone)
		}
		o.InstanceIds = append(o.InstanceIds, i.InstanceId)
	}
	out := []launchedOut{}
	for _, z := range order {
		out = append(out, *byPlace[z])
	}
	return map[string]any{"AutoScalingGroupName": group, "ClientToken": token, "Instances": core.Listed[launchedOut](out), "Errors": core.Listed[string]{}}
}

// forecastPoint is one metric's forecast: hourly points, zero because pogi has no history to learn from.
type forecastPoint struct {
	Timestamps []core.Time
	Values     []float64 `query:",double"`
}

func (s *Service) predictiveForecast(c *core.Ctx, in *struct {
	AutoScalingGroupName, PolicyName string
	StartTime, EndTime               core.Time
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g, err := s.group(c, in.AutoScalingGroupName, "Group %s not found.")
	if err != nil {
		return nil, err
	}
	p, err := g.policy(in.PolicyName)
	if err != nil {
		return nil, invalid("Policy %s not found.", in.PolicyName)
	}
	if p.PolicyType != "PredictiveScaling" || p.PredictiveScalingConfiguration == nil {
		return nil, invalid("Policy %s is not a predictive scaling policy.", in.PolicyName)
	}
	start, end := time.Time(in.StartTime), time.Time(in.EndTime)
	var stamps []core.Time
	for t := start.Truncate(time.Hour).Add(time.Hour); t.Before(end) && len(stamps) < 192; t = t.Add(time.Hour) {
		stamps = append(stamps, core.Time(t.UTC()))
	}
	type load struct {
		Timestamps          []core.Time
		Values              []float64 `query:",double"`
		MetricSpecification any
	}
	loads := []load{}
	for _, m := range p.PredictiveScalingConfiguration.MetricSpecifications {
		loads = append(loads, load{stamps, make([]float64, len(stamps)), m})
	}
	capacity := make([]float64, len(stamps))
	for i := range capacity {
		capacity[i] = float64(g.DesiredCapacity)
	}
	return map[string]any{"LoadForecast": core.Listed[load](loads), "CapacityForecast": forecastPoint{stamps, capacity},
		"UpdateTime": core.Time(time.Now().UTC())}, nil
}
