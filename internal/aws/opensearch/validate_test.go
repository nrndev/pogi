package opensearch

import (
	"strings"
	"testing"
)

func TestValidate(t *testing.T) {
	small := map[string]any{"InstanceType": "t3.small.search", "InstanceCount": 1.0}
	for _, c := range []struct {
		name string
		cfg  map[string]any
		want string // part of the error; "" means accepted
	}{
		{"ok", map[string]any{"ClusterConfig": small, "EBSOptions": map[string]any{"EBSEnabled": true, "VolumeType": "gp3", "VolumeSize": 10.0}}, ""},
		{"policy", map[string]any{"AccessPolicies": "nope"}, "invalid Json"},
		{"hour", map[string]any{"SnapshotOptions": map[string]any{"AutomatedSnapshotStartHour": 25.0}}, "not a valid hour"},
		{"iops on gp2", map[string]any{"EBSOptions": map[string]any{"VolumeType": "gp2", "Iops": 5000.0}}, "IOPS is only valid"},
		{"throughput on gp2", map[string]any{"EBSOptions": map[string]any{"VolumeType": "gp2", "Throughput": 250.0}}, "Throughput is only valid"},
		{"iops floor", map[string]any{"ClusterConfig": small, "EBSOptions": map[string]any{"VolumeType": "gp3", "Iops": 100.0}}, "IOPS must be between 3000 and 11800"},
		{"volume cap", map[string]any{"ClusterConfig": small, "EngineVersion": "OpenSearch_2.11", "EBSOptions": map[string]any{"VolumeType": "gp3", "VolumeSize": 200.0}},
			"Volume size must be between 10 and 100 for t3.small.search instance type and version OpenSearch_2.11"},
		{"ultrawarm data node", map[string]any{"ClusterConfig": map[string]any{"InstanceType": "ultrawarm1.medium.search"}}, "ultrawarm1.medium.elasticsearch"},
		{"three zones", map[string]any{"ClusterConfig": map[string]any{"ZoneAwarenessEnabled": true, "InstanceCount": 2.0,
			"ZoneAwarenessConfig": map[string]any{"AvailabilityZoneCount": 3.0}}}, "minimum of three data nodes"},
		{"zone multiple", map[string]any{"ClusterConfig": map[string]any{"ZoneAwarenessEnabled": true, "InstanceCount": 3.0}}, "multiple of the number of Availability Zones"},
	} {
		err := validate(c.cfg)
		switch {
		case c.want == "" && err != nil:
			t.Errorf("%s: %v", c.name, err)
		case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
			t.Errorf("%s: got %v, want %q", c.name, err, c.want)
		}
	}
}
