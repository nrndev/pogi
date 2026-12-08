package autoscaling

import "github.com/nrndev/pogi/internal/core"

// The static lists AWS returns from the Describe...Types calls, in AWS's order.
func (s *Service) catalogOps() map[string]core.Handler {
	type (
		adjustment  struct{ AdjustmentType string }
		process     struct{ ProcessName string }
		metric      struct{ Metric string }
		granularity struct{ Granularity string }
	)
	strs := func(key string, items ...string) core.Handler {
		return h(func(*core.Ctx, *struct{}) (any, error) { return map[string]any{key: items}, nil })
	}
	return map[string]core.Handler{
		"DescribeAdjustmentTypes": h(func(*core.Ctx, *struct{}) (any, error) {
			return map[string]any{"AdjustmentTypes": []adjustment{{"ChangeInCapacity"}, {"ExactCapacity"}, {"PercentChangeInCapacity"}}}, nil
		}),
		"DescribeScalingProcessTypes": h(func(*core.Ctx, *struct{}) (any, error) {
			out := []process{}
			for _, n := range sortedProcesses {
				out = append(out, process{n})
			}
			return map[string]any{"Processes": out}, nil
		}),
		"DescribeTerminationPolicyTypes": strs("TerminationPolicyTypes", "AllocationStrategy", "ClosestToNextInstanceHour", "Default", "Lambda",
			"NewestInstance", "OldestInstance", "OldestLaunchConfiguration", "OldestLaunchTemplate"),
		"DescribeLifecycleHookTypes": strs("LifecycleHookTypes", "autoscaling:EC2_INSTANCE_LAUNCHING", "autoscaling:EC2_INSTANCE_TERMINATING"),
		"DescribeAutoScalingNotificationTypes": strs("AutoScalingNotificationTypes", "autoscaling:EC2_INSTANCE_LAUNCH",
			"autoscaling:EC2_INSTANCE_LAUNCH_ERROR", "autoscaling:EC2_INSTANCE_TERMINATE", "autoscaling:EC2_INSTANCE_TERMINATE_ERROR",
			"autoscaling:EC2_ROOT_VOLUME_REPLACEMENT", "autoscaling:EC2_ROOT_VOLUME_REPLACEMENT_ERROR", "autoscaling:TEST_NOTIFICATION"),
		"DescribeMetricCollectionTypes": h(func(*core.Ctx, *struct{}) (any, error) {
			m := []metric{}
			for _, n := range metricNames {
				m = append(m, metric{n})
			}
			return map[string]any{"Metrics": m, "Granularities": []granularity{{"1Minute"}}}, nil
		}),
	}
}

// sortedProcesses are the scaling processes in AWS's order (also the order of the "valid names" in its errors).
var sortedProcesses = []string{"AZRebalance", "AddToLoadBalancer", "AlarmNotification", "HealthCheck", "InstanceRefresh", "Launch",
	"ReplaceUnhealthy", "ScheduledActions", "Terminate"}
