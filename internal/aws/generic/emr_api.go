package generic

import (
	"encoding/base64"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/nrndev/pogi/internal/core"
)

// EMR's clusters, instance groups and fleets, policies, tags and the account's block public access. State
// of a cluster lives in its Resource data: "_groups", "_fleets" (what ListInstanceGroups and
// ListInstanceFleets show), "_asp" (auto scaling policies by group id), "_msp" (managed scaling policy) and
// "_atp" (auto termination policy).

var emrClusterStates = []string{"STARTING", "BOOTSTRAPPING", "RUNNING", "WAITING", "TERMINATING", "TERMINATED", "TERMINATED_WITH_ERRORS"}

func emrID(prefix string) string { return prefix + core.RandString(13, core.UpperNum) }

// emrPage cuts a page of items at an opaque marker (the offset, in base64). An unknown marker is an error.
func emrPage(op string, items []any, marker string, size int) (page []any, next string, ok bool) {
	off := 0
	if marker != "" {
		b, err := base64.StdEncoding.DecodeString(marker)
		pre := "emr:" + op + ":" // a marker is good for the operation that issued it
		n, err2 := strconv.Atoi(strings.TrimPrefix(string(b), pre))
		if err != nil || err2 != nil || !strings.HasPrefix(string(b), pre) || n < 0 {
			return nil, "", false
		}
		n = min(n, len(items)) // past the end: the list shrank since pogi issued the token
		off = n
	}
	end := min(off+size, len(items))
	if end < len(items) {
		next = base64.StdEncoding.EncodeToString([]byte("emr:" + op + ":" + strconv.Itoa(end)))
	}
	return items[off:end], next, true
}

// emrEbs is the EBS volumes of a type that has no instance store: EMR gives it two 32 GB gp2 volumes.
func emrEbs(t string, cfg any) []any {
	if m := mapOf(cfg); m != nil {
		var out []any
		for _, b := range asList(m["EbsBlockDeviceConfigs"]) {
			bm := mapOf(b)
			n := 1
			if v, ok := intOf(bm["VolumesPerInstance"]); ok && v > 0 {
				n = v
			}
			for range n {
				out = append(out, map[string]any{"VolumeSpecification": bm["VolumeSpecification"]})
			}
		}
		if out != nil {
			return out
		}
	}
	fam := t[:strings.Index(t+".", ".")]
	if strings.HasSuffix(fam, "d") || strings.HasPrefix(fam, "i") || strings.HasPrefix(fam, "d") {
		return []any{}
	}
	v := map[string]any{"SizeInGB": 32.0, "VolumeType": "gp2"}
	n := 2
	if sz := t[strings.Index(t, ".")+1:]; strings.HasPrefix(sz, "2x") || strings.HasPrefix(sz, "4x") {
		n = 4 // ponytail: guess, larger sizes get four volumes
	}
	out := make([]any, n)
	for i := range out {
		out[i] = map[string]any{"VolumeSpecification": v}
	}
	return out
}

func emrNewGroup(g map[string]any, role string) map[string]any {
	t := str(g["InstanceType"])
	n, _ := intOf(g["InstanceCount"])
	out := map[string]any{"Id": emrID("ig-"), "Name": g["Name"], "Market": orDefault(g["Market"], "ON_DEMAND"), "InstanceGroupType": role,
		"InstanceType": t, "RequestedInstanceCount": float64(n), "Configurations": orEmpty(asList(g["Configurations"])), "ConfigurationsVersion": 0.0,
		"EbsBlockDevices": emrEbs(t, g["EbsConfiguration"]), "ShrinkPolicy": map[string]any{}}
	if g["BidPrice"] != nil {
		out["BidPrice"] = g["BidPrice"]
	}
	if g["EbsConfiguration"] != nil {
		out["EbsOptimized"] = mapOf(g["EbsConfiguration"])["EbsOptimized"]
	}
	if g["CustomAmiId"] != nil {
		out["CustomAmiId"] = g["CustomAmiId"]
	}
	return out
}

// emrBuildInstances works out the instance groups or fleets of a new cluster from its Instances setting.
func emrBuildInstances(data, inst map[string]any, placement []any) {
	var groups []any
	multi := false
	for _, g := range asList(inst["InstanceGroups"]) {
		m := mapOf(g)
		if str(m["InstanceRole"]) == "MASTER" {
			if n, _ := intOf(m["InstanceCount"]); n == 3 {
				multi = true
			}
		}
		groups = append(groups, emrNewGroup(m, str(m["InstanceRole"])))
	}
	if len(groups) == 0 && str(inst["MasterInstanceType"]) != "" {
		groups = append(groups, emrNewGroup(map[string]any{"Name": "Master", "InstanceType": inst["MasterInstanceType"], "InstanceCount": 1.0}, "MASTER"))
		if n, _ := intOf(inst["InstanceCount"]); n > 1 {
			groups = append(groups, emrNewGroup(map[string]any{"Name": "Core", "InstanceType": orDefault(inst["SlaveInstanceType"], inst["MasterInstanceType"]), "InstanceCount": float64(n - 1)}, "CORE"))
		}
	}
	var fleets []any
	for _, f := range asList(inst["InstanceFleets"]) {
		m := mapOf(f)
		if n, _ := intOf(m["TargetOnDemandCapacity"]); str(m["InstanceFleetType"]) == "MASTER" && n == 3 {
			multi = true
		}
		var specs []any
		for _, t := range asList(m["InstanceTypeConfigs"]) {
			tm := mapOf(t)
			sp := map[string]any{"InstanceType": tm["InstanceType"], "WeightedCapacity": orDefault(tm["WeightedCapacity"], 1.0), "EbsBlockDevices": emrEbs(str(tm["InstanceType"]), tm["EbsConfiguration"])}
			for _, k := range []string{"BidPrice", "BidPriceAsPercentageOfOnDemandPrice", "Priority", "CustomAmiId", "Configurations"} {
				if tm[k] != nil {
					sp[k] = tm[k]
				}
			}
			if sp["BidPrice"] == nil && sp["BidPriceAsPercentageOfOnDemandPrice"] == nil {
				sp["BidPriceAsPercentageOfOnDemandPrice"] = 100.0
			}
			if eo, ok := mapOf(tm["EbsConfiguration"])["EbsOptimized"]; ok {
				sp["EbsOptimized"] = eo
			}
			specs = append(specs, sp)
		}
		od, _ := intOf(m["TargetOnDemandCapacity"])
		sp, _ := intOf(m["TargetSpotCapacity"])
		fl := map[string]any{"Id": emrID("if-"), "Name": m["Name"], "InstanceFleetType": m["InstanceFleetType"], "TargetOnDemandCapacity": float64(od),
			"TargetSpotCapacity": float64(sp), "InstanceTypeSpecifications": orEmpty(specs)}
		if m["LaunchSpecifications"] != nil {
			fl["LaunchSpecifications"] = m["LaunchSpecifications"]
		}
		if m["ResizeSpecifications"] != nil {
			fl["ResizeSpecifications"] = m["ResizeSpecifications"]
		} else if str(m["InstanceFleetType"]) == "CORE" {
			fl["ResizeSpecifications"] = map[string]any{"SpotResizeSpecification": map[string]any{"TimeoutDurationMinutes": 60.0}}
		}
		fleets = append(fleets, fl)
	}
	data["_groups"], data["_fleets"] = orEmpty(groups), orEmpty(fleets)
	data["TerminationProtected"] = inst["TerminationProtected"] == true || multi
	var pg []any
	for _, p := range placement {
		if str(mapOf(p)["PlacementStrategy"]) != "NONE" {
			pg = append(pg, p)
		}
	}
	data["PlacementGroups"] = orEmpty(pg)
}

// emrApps are the applications a cluster installs: the ones asked for, with the versions of the release.
func emrApps(label string, asked []any) []any {
	var out []any
	for _, a := range asked {
		m := mapOf(a)
		app := map[string]any{"Name": m["Name"]}
		for k, v := range m {
			if k != "Name" {
				app[k] = v
			}
		}
		for n, v := range emrAppVersions[label] {
			if strings.EqualFold(n, str(m["Name"])) {
				app["Name"], app["Version"] = n, v
			}
		}
		out = append(out, app)
	}
	return orEmpty(out)
}

func emrGroupList(r *Resource) []map[string]any {
	var out []map[string]any
	for _, g := range asList(r.Data["_groups"]) {
		out = append(out, mapOf(g))
	}
	return out
}

// emrGroupState is the state of the instance groups and fleets for a cluster state.
func emrGroupState(r *Resource) string {
	state, _, _ := emrState(r)
	return map[string]string{"STARTING": "PROVISIONING", "WAITING": "RUNNING", "RUNNING": "RUNNING", "TERMINATING": "TERMINATING", "TERMINATED": "TERMINATED"}[state]
}

// emrGroups are the cluster's instance groups as ListInstanceGroups shows them.
func emrGroups(r *Resource) []any {
	gs := emrGroupState(r)
	var out []any
	for _, g := range emrGroupList(r) {
		o := map[string]any{}
		for k, v := range g {
			if !strings.HasPrefix(k, "_") {
				o[k] = v
			}
		}
		n, _ := g["RequestedInstanceCount"].(float64)
		running := n
		if gs != "RUNNING" {
			running = 0
		}
		o["RunningInstanceCount"] = running
		o["Status"] = map[string]any{"State": gs, "StateChangeReason": map[string]any{}, "Timeline": map[string]any{"CreationDateTime": r.Created.Format(timeFmt)}}
		if p := mapOf(mapOf(r.Data["_asp"])[str(g["Id"])]); p != nil {
			o["AutoScalingPolicy"] = map[string]any{"Status": map[string]any{"State": "ATTACHED", "StateChangeReason": map[string]any{}}, "Constraints": p["Constraints"], "Rules": p["Rules"]}
		}
		out = append(out, o)
	}
	return out
}

func emrFleets(r *Resource) []any {
	gs := emrGroupState(r)
	var out []any
	for _, f := range asList(r.Data["_fleets"]) {
		m := mapOf(f)
		o := map[string]any{}
		for k, v := range m {
			o[k] = v
		}
		od, sp := m["TargetOnDemandCapacity"], m["TargetSpotCapacity"]
		if gs != "RUNNING" {
			od, sp = 0.0, 0.0
		}
		o["ProvisionedOnDemandCapacity"], o["ProvisionedSpotCapacity"] = od, sp
		o["Status"] = map[string]any{"State": map[string]string{"PROVISIONING": "PROVISIONING", "RUNNING": "RUNNING", "TERMINATING": "TERMINATING", "TERMINATED": "TERMINATED"}[gs],
			"StateChangeReason": map[string]any{}, "Timeline": map[string]any{"CreationDateTime": r.Created.Format(timeFmt)}}
		out = append(out, o)
	}
	return out
}

func emrTerminated(r *Resource) bool {
	st, _, _ := emrState(r)
	return st == "TERMINATING" || st == "TERMINATED"
}

var emrNoModify = "A job flow that is shutting down, terminated, or finished may not be modified."

func init() {
	// OnError converts engine messages; the ops below are checked first.
	Override("emr", "ListClusters", emrListClusters)
	Override("emr", "ModifyCluster", func(c *Call) (map[string]any, error) {
		r, err := emrFind(c, str(c.In["ClusterId"]))
		if err != nil {
			return nil, err
		}
		if v, ok := c.In["StepConcurrencyLevel"]; ok {
			n, _ := intOf(v)
			if n < 1 || n > 6400 {
				return nil, core.Errorf(400, "InvalidRequestException", "Invalid step concurrency level.")
			}
			if n > 256 && str(r.Data["StepExecutionMode"]) != "DISTRIBUTED" {
				return nil, core.Errorf(400, "InvalidRequestException", "Invalid step concurrency level. Allowed level is from 1 to 256")
			}
			r.Data["StepConcurrencyLevel"] = v
			c.Put(r)
		}
		return map[string]any{"StepConcurrencyLevel": orDefault(r.Data["StepConcurrencyLevel"], 1.0)}, nil
	})
	Override("emr", "ListInstanceGroups", func(c *Call) (map[string]any, error) {
		r, err := emrFind(c, str(c.In["ClusterId"]))
		if err != nil {
			return nil, err
		}
		if len(asList(r.Data["_fleets"])) > 0 {
			return nil, core.Errorf(400, "InvalidRequestException", "Instance fleets and instance groups are mutually exclusive. The EMR cluster specified in the request uses instance fleets. The ListInstanceGroups operation does not support clusters that use instance fleets. Use the ListInstanceFleets operation instead.")
		}
		return map[string]any{"InstanceGroups": orEmpty(emrGroups(r))}, nil
	})
	Override("emr", "ListInstanceFleets", func(c *Call) (map[string]any, error) {
		r, err := emrFind(c, str(c.In["ClusterId"]))
		if err != nil {
			return nil, err
		}
		if len(emrGroupList(r)) > 0 {
			return nil, core.Errorf(400, "InvalidRequestException", "Instance fleets and instance groups are mutually exclusive. The EMR cluster specified in the request uses instance groups. The ListInstanceFleets operation does not support clusters that use instance groups. Use the ListInstanceGroups operation instead.")
		}
		return map[string]any{"InstanceFleets": orEmpty(emrFleets(r))}, nil
	})
	Override("emr", "ListInstances", func(c *Call) (map[string]any, error) {
		r, err := emrFind(c, str(c.In["ClusterId"]))
		if err != nil {
			return nil, err
		}
		var out []any
		types, states := asList(c.In["InstanceGroupTypes"]), asList(c.In["InstanceStates"])
		for gi, g := range emrGroups(r) {
			g := g.(map[string]any)
			if len(types) > 0 && !slices.Contains(types, g["InstanceGroupType"]) {
				continue
			}
			if want := asList(c.In["InstanceGroupIds"]); len(want) > 0 && !slices.Contains(want, g["Id"]) {
				continue
			}
			for i := range int(g["RunningInstanceCount"].(float64)) {
				st := "RUNNING"
				if len(states) > 0 && !slices.Contains(states, any(st)) {
					continue
				}
				ip := "10.0." + strconv.Itoa(gi) + "." + strconv.Itoa(i+10)
				out = append(out, map[string]any{"Id": "ci-" + core.RandString(13, core.UpperNum), "Ec2InstanceId": "i-" + strings.ToLower(core.RandString(17, core.UpperNum)),
					"PrivateIpAddress": ip, "PrivateDnsName": "ip-" + strings.ReplaceAll(ip, ".", "-") + "." + c.Region + ".compute.internal",
					"InstanceGroupId": g["Id"], "InstanceType": g["InstanceType"], "Market": g["Market"],
					"Status":     map[string]any{"State": st, "StateChangeReason": map[string]any{}, "Timeline": map[string]any{"CreationDateTime": r.Created.Format(timeFmt)}},
					"EbsVolumes": []any{}})
			}
		}
		return map[string]any{"Instances": orEmpty(out)}, nil
	})
	Override("emr", "AddInstanceGroups", func(c *Call) (map[string]any, error) {
		r, err := emrFind(c, str(c.In["JobFlowId"]))
		if err != nil {
			return nil, err
		}
		if emrTerminated(r) {
			return nil, emrVal("%s", emrNoModify)
		}
		var ids []any
		groups := asList(r.Data["_groups"])
		for _, g := range asList(c.In["InstanceGroups"]) {
			m := mapOf(g)
			if t := str(m["InstanceType"]); !emrTypeOK(t) {
				return nil, emrVal("Instance type '%s' is not supported.", t)
			}
			ng := emrNewGroup(m, str(m["InstanceRole"]))
			groups = append(groups, ng)
			ids = append(ids, ng["Id"])
		}
		r.Data["_groups"] = groups
		c.Put(r)
		return map[string]any{"JobFlowId": r.ID, "InstanceGroupIds": orEmpty(ids), "ClusterArn": r.ARN}, nil
	})
	Override("emr", "ModifyInstanceGroups", func(c *Call) (map[string]any, error) {
		mods := asList(c.In["InstanceGroups"])
		for i, m := range mods {
			if str(mapOf(m)["InstanceGroupId"]) == "" {
				return nil, emrVal("1 validation error detected: Value null at 'instanceGroups.%d.member.instanceGroupId' failed to satisfy constraint: Member must not be null", i+1)
			}
		}
		var r *Resource
		if id := str(c.In["ClusterId"]); id != "" || len(mods) == 0 {
			if id == "" {
				return map[string]any{}, nil
			}
			var err error
			if r, err = emrFind(c, id); err != nil {
				return nil, err
			}
		} else {
			r = emrClusterOfGroup(c, str(mapOf(mods[0])["InstanceGroupId"]))
			if r == nil {
				return nil, emrVal("Instance group id '%s' is not valid.", str(mapOf(mods[0])["InstanceGroupId"]))
			}
		}
		groups := asList(r.Data["_groups"])
		for _, m := range mods {
			m := mapOf(m)
			var g map[string]any
			for _, x := range groups {
				if mapOf(x)["Id"] == m["InstanceGroupId"] {
					g = mapOf(x)
				}
			}
			if g == nil {
				return nil, emrVal("Instance group id '%s' is not valid.", str(m["InstanceGroupId"]))
			}
			if emrTerminated(r) {
				return nil, emrVal("%s", emrNoModify)
			}
			if n, ok := m["InstanceCount"]; ok {
				if f, _ := n.(float64); f < 0 {
					return nil, emrVal("Instance count must not be negative.")
				}
				g["RequestedInstanceCount"] = n
			}
			if cf, ok := m["Configurations"]; ok {
				g["Configurations"] = cf
				v, _ := g["ConfigurationsVersion"].(float64)
				g["ConfigurationsVersion"] = v + 1
			}
		}
		r.Data["_groups"] = groups
		c.Put(r)
		return map[string]any{}, nil
	})
	Override("emr", "AddInstanceFleet", func(c *Call) (map[string]any, error) {
		r, err := emrFind(c, str(c.In["ClusterId"]))
		if err != nil {
			return nil, err
		}
		if emrTerminated(r) {
			return nil, emrVal("%s", emrNoModify)
		}
		tmp := map[string]any{}
		emrBuildInstances(tmp, map[string]any{"InstanceFleets": []any{c.In["InstanceFleet"]}}, nil)
		fl := asList(tmp["_fleets"])
		r.Data["_fleets"] = append(asList(r.Data["_fleets"]), fl...)
		c.Put(r)
		return map[string]any{"ClusterId": r.ID, "InstanceFleetId": mapOf(fl[0])["Id"], "ClusterArn": r.ARN}, nil
	})
	Override("emr", "ModifyInstanceFleet", func(c *Call) (map[string]any, error) {
		r, err := emrFind(c, str(c.In["ClusterId"]))
		if err != nil {
			return nil, err
		}
		mod := mapOf(c.In["InstanceFleet"])
		for _, f := range asList(r.Data["_fleets"]) {
			if fm := mapOf(f); fm["Id"] == mod["InstanceFleetId"] {
				for _, k := range []string{"TargetOnDemandCapacity", "TargetSpotCapacity"} {
					if n, ok := mod[k].(float64); ok && n < 0 {
						return nil, core.Errorf(400, "InvalidRequestException", "Invalid instance fleet capacity '%d' specified for instance fleet '%s', must be a non-negative number.", int64(n), str(mod["InstanceFleetId"]))
					}
				}
				for _, k := range []string{"TargetOnDemandCapacity", "TargetSpotCapacity", "ResizeSpecifications"} {
					if v, ok := mod[k]; ok {
						fm[k] = v
					}
				}
				c.Put(r)
				return map[string]any{}, nil
			}
		}
		return nil, emrReq("InvalidInstanceFleetId", "Instance fleet id '%s' is not valid.", str(mod["InstanceFleetId"]))
	})
	Override("emr", "PutAutoScalingPolicy", func(c *Call) (map[string]any, error) {
		r, g, err := emrGroupOf(c)
		if err != nil {
			return nil, err
		}
		if g["InstanceGroupType"] == "MASTER" {
			return nil, emrVal("Auto Scaling policy should not be specified for Master Instance Groups.")
		}
		p := mapOf(c.In["AutoScalingPolicy"])
		asp := mapOf(r.Data["_asp"])
		if asp == nil {
			asp = map[string]any{}
		}
		asp[str(g["Id"])] = map[string]any{"Constraints": p["Constraints"], "Rules": orEmpty(asList(p["Rules"]))}
		r.Data["_asp"] = asp
		c.Put(r)
		return map[string]any{"ClusterId": r.ID, "InstanceGroupId": g["Id"], "ClusterArn": r.ARN, "AutoScalingPolicy": map[string]any{
			"Status": map[string]any{"State": "ATTACHING", "StateChangeReason": map[string]any{}}, "Constraints": p["Constraints"], "Rules": orEmpty(asList(p["Rules"]))}}, nil
	})
	Override("emr", "RemoveAutoScalingPolicy", func(c *Call) (map[string]any, error) {
		r, g, err := emrGroupOf(c)
		if err != nil {
			return nil, err
		}
		asp := mapOf(r.Data["_asp"])
		if asp[str(g["Id"])] == nil {
			return nil, emrVal("Auto Scaling policy was not found for instance group '%s'.", str(g["Id"]))
		}
		delete(asp, str(g["Id"]))
		c.Put(r)
		return map[string]any{}, nil
	})
	Override("emr", "PutManagedScalingPolicy", func(c *Call) (map[string]any, error) {
		r, err := emrFind(c, str(c.In["ClusterId"]))
		if err != nil {
			return nil, err
		}
		p := mapOf(c.In["ManagedScalingPolicy"])
		lim := mapOf(p["ComputeLimits"])
		lo, _ := lim["MinimumCapacityUnits"].(float64)
		hi, _ := lim["MaximumCapacityUnits"].(float64)
		if hi < lo {
			return nil, emrVal("Invalid configuration for managed scaling. The specified max capacity must be greater than min capacity.")
		}
		r.Data["_msp"] = p
		c.Put(r)
		return map[string]any{}, nil
	})
	Override("emr", "GetManagedScalingPolicy", func(c *Call) (map[string]any, error) {
		r, err := emrFind(c, str(c.In["ClusterId"]))
		if err != nil {
			return nil, err
		}
		if p := r.Data["_msp"]; p != nil {
			return map[string]any{"ManagedScalingPolicy": p}, nil
		}
		return map[string]any{}, nil
	})
	Override("emr", "RemoveManagedScalingPolicy", func(c *Call) (map[string]any, error) {
		r, err := emrFind(c, str(c.In["ClusterId"]))
		if err != nil {
			return nil, err
		}
		delete(r.Data, "_msp")
		c.Put(r)
		return map[string]any{}, nil
	})
	Override("emr", "PutAutoTerminationPolicy", func(c *Call) (map[string]any, error) {
		r, err := emrFind(c, str(c.In["ClusterId"]))
		if err != nil {
			return nil, err
		}
		p := mapOf(c.In["AutoTerminationPolicy"])
		if v, ok := p["IdleTimeout"].(float64); ok && (v < 60 || v > 604800) {
			return nil, emrVal("Auto-termination policy IdleTimeout must be within a minimum of 60 seconds, and a maximum of 604800 seconds.")
		}
		r.Data["_atp"] = p
		c.Put(r)
		return map[string]any{}, nil
	})
	Override("emr", "GetAutoTerminationPolicy", func(c *Call) (map[string]any, error) {
		r, err := emrFind(c, str(c.In["ClusterId"]))
		if err != nil {
			return nil, err
		}
		if p := r.Data["_atp"]; p != nil {
			return map[string]any{"AutoTerminationPolicy": p}, nil
		}
		return map[string]any{}, nil
	})
	Override("emr", "RemoveAutoTerminationPolicy", func(c *Call) (map[string]any, error) {
		r, err := emrFind(c, str(c.In["ClusterId"]))
		if err != nil {
			return nil, err
		}
		delete(r.Data, "_atp")
		c.Put(r)
		return map[string]any{}, nil
	})
	Override("emr", "AddTags", func(c *Call) (map[string]any, error) {
		return emrTags(c, func(t map[string]string) {
			for k, v := range tagMap(c.In["Tags"]) {
				t[k] = v
			}
		})
	})
	Override("emr", "RemoveTags", func(c *Call) (map[string]any, error) {
		return emrTags(c, func(t map[string]string) {
			for _, k := range asList(c.In["TagKeys"]) {
				delete(t, str(k))
			}
		})
	})
	Override("emr", "PutBlockPublicAccessConfiguration", func(c *Call) (map[string]any, error) {
		cfg := mapOf(c.In["BlockPublicAccessConfiguration"])
		for _, rg := range asList(cfg["PermittedPublicSecurityGroupRuleRanges"]) {
			lo, _ := mapOf(rg)["MinRange"].(float64)
			hi, hasHi := mapOf(rg)["MaxRange"].(float64)
			if hasHi && lo > hi {
				return nil, core.Errorf(400, "InvalidRequestException", "The specified port range (%d, %d) is not valid. Min Range must be less than or equal to Max Range.", int(lo), int(hi))
			}
		}
		now := c.now()
		c.Put(&Resource{Type: "BlockPublicAccess", Key: "default", ID: "default", Account: c.Account, Region: c.Region, Created: now, Updated: now,
			Data: map[string]any{"Config": map[string]any{"BlockPublicSecurityGroupRules": cfg["BlockPublicSecurityGroupRules"],
				"PermittedPublicSecurityGroupRuleRanges": orEmpty(asList(cfg["PermittedPublicSecurityGroupRuleRanges"]))}}})
		return map[string]any{}, nil
	})
	Override("emr", "GetBlockPublicAccessConfiguration", func(c *Call) (map[string]any, error) {
		cfg := any(map[string]any{"BlockPublicSecurityGroupRules": true, "PermittedPublicSecurityGroupRuleRanges": []any{map[string]any{"MinRange": 22.0, "MaxRange": 22.0}}})
		created := time.Unix(0, 0).UTC()
		by := "arn:aws:iam::" + c.Account + ":root"
		if r := c.Get("BlockPublicAccess", "default"); r != nil {
			cfg, created = r.Data["Config"], r.Updated
		}
		return map[string]any{"BlockPublicAccessConfiguration": cfg, "BlockPublicAccessConfigurationMetadata": map[string]any{"CreatedByArn": by, "CreationDateTime": created.Format(timeFmt)}}, nil
	})
	Override("emr", "DescribeJobFlows", func(c *Call) (map[string]any, error) {
		return nil, emrVal("DescribeJobFlows API is deprecated. Please refer to http://docs.aws.amazon.com/ElasticMapReduce/latest/API/API_DescribeJobFlows.html for further information.")
	})
}

// emrClusterOfGroup is the cluster that has an instance group, or nil.
func emrClusterOfGroup(c *Call, id string) *Resource {
	for _, r := range c.List("Cluster") {
		for _, g := range emrGroupList(r) {
			if g["Id"] == id {
				return r
			}
		}
	}
	return nil
}

// emrGroupOf finds the cluster and instance group of a scaling-policy call. An unknown group is reported
// before an unknown cluster, as EMR does.
func emrGroupOf(c *Call) (*Resource, map[string]any, error) {
	gid := str(c.In["InstanceGroupId"])
	owner := emrClusterOfGroup(c, gid)
	if owner == nil {
		return nil, nil, emrVal("Instance group id '%s' is not valid.", gid)
	}
	r, err := emrFind(c, str(c.In["ClusterId"]))
	if err != nil {
		return nil, nil, err
	}
	for _, g := range emrGroupList(r) {
		if g["Id"] == gid {
			return r, g, nil
		}
	}
	return nil, nil, emrVal("Instance group id '%s' is not valid.", gid)
}

func emrTags(c *Call, edit func(map[string]string)) (map[string]any, error) {
	id := str(c.In["ResourceId"])
	r := c.Get("Cluster", id)
	if r == nil {
		r = c.Get("Studio", id)
	}
	if r == nil {
		return nil, emrNoCluster(c.Op, id)
	}
	if c.Op == "AddTags" && len(asList(c.In["Tags"])) == 0 {
		return nil, core.Errorf(400, "InvalidRequestException", "Tags cannot be null or empty.")
	}
	if c.Op == "AddTags" {
		for _, v := range tagMap(c.In["Tags"]) {
			for _, ch := range v {
				if !unicode.IsLetter(ch) && !unicode.IsDigit(ch) && !unicode.IsSpace(ch) && !strings.ContainsRune(`_.:/=+\-`, ch) {
					return nil, core.Errorf(400, "InvalidRequestException", "Invalid tag value: '%s'. Tag values may only contain unicode letters, digits, whitespace, or one of these symbols: '_ . : / = + \\ -'.", v)
				}
			}
		}
	}
	if r.Tags == nil {
		r.Tags = map[string]string{}
	}
	edit(r.Tags)
	if len(r.Tags) == 0 {
		r.Tags = nil
	}
	c.Put(r)
	return map[string]any{}, nil
}

func emrListClusters(c *Call) (map[string]any, error) {
	want := asList(c.In["ClusterStates"])
	var bad []string
	for _, s := range want {
		if !slices.Contains(emrClusterStates, str(s)) {
			bad = append(bad, str(s))
		}
	}
	if len(bad) > 0 {
		return nil, emrReq("InvalidClusterStates", "Cluster states [%s] are not valid.", strings.Join(bad, ", "))
	}
	after, hasA := emrTime(c.In["CreatedAfter"])
	before, hasB := emrTime(c.In["CreatedBefore"])
	if hasA && hasB && after.After(before) {
		return nil, emrReq("INVALID_DATES_CREATED_AFTER_AFTER_CREATED_BEFORE", "createdAfter date cannot be after createdBefore date.")
	}
	rs := c.List("Cluster")
	sort.SliceStable(rs, func(i, j int) bool { return rs[i].Created.After(rs[j].Created) }) // newest first, like EMR
	var out []any
	for _, r := range rs {
		st, _, _ := emrState(r)
		if len(want) > 0 && !slices.Contains(want, any(st)) || hasA && r.Created.Before(after) || hasB && r.Created.After(before) {
			continue
		}
		full := emrClusterOut(r)
		out = append(out, map[string]any{"Id": r.ID, "Name": full["Name"], "Status": full["Status"], "ClusterArn": r.ARN, "NormalizedInstanceHours": 0.0})
	}
	page, next, ok := emrPage(c.Op, out, str(c.In["Marker"]), 50)
	if !ok {
		return nil, emrReq("MalformedMarker", "Marker '%s' is not valid.", str(c.In["Marker"]))
	}
	res := map[string]any{"Clusters": orEmpty(page)}
	if next != "" {
		res["Marker"] = next
	}
	return res, nil
}

// emrTime reads a timestamp input (the engine hands them over as RFC 3339 text).
func emrTime(v any) (time.Time, bool) {
	t, err := time.Parse(time.RFC3339Nano, str(v))
	return t, err == nil
}
