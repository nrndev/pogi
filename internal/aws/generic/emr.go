package generic

import (
	"slices"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// EMR: clusters go STARTING, WAITING (or RUNNING while a step is open, and
// TERMINATED once the steps are done on a cluster that does not stay alive);
// steps go PENDING, RUNNING, COMPLETED. Metadata only, nothing runs. A cluster
// is a "Cluster" resource keeping its RunJobFlow input and its steps; its
// state is worked out when it is read.
func init() {
	OnError("emr", emrOnError)
	// members AWS sends and takes that the SDK model lacks
	modelPatches["emr"] = func(m *model) {
		for _, sh := range []string{"Cluster", "RunJobFlowInput"} {
			m.addMember(sh, "StepExecutionMode", "String")
			m.addMember(sh, "SystemLogUploadDisabled", "Boolean")
		}
	}
	Override("emr", "RunJobFlow", func(c *Call) (map[string]any, error) {
		if err := emrCheckRun(c); err != nil {
			return nil, err
		}
		now := c.now()
		id := "j-" + core.RandString(13, core.UpperNum)
		data := map[string]any{}
		for k, v := range c.In {
			if k != "Tags" && k != "Steps" {
				data[k] = v
			}
		}
		inst, _ := c.In["Instances"].(map[string]any)
		data["_keep"] = inst["KeepJobFlowAliveWhenNoSteps"] == true
		var steps []any
		for _, s := range asList(c.In["Steps"]) {
			steps = append(steps, emrNewStep(s, now))
		}
		data["_steps"] = orEmpty(steps)
		emrBuildInstances(data, inst, asList(c.In["PlacementGroupConfigs"]))
		data["Applications"] = emrApps(str(c.In["ReleaseLabel"]), asList(c.In["Applications"]))
		r := &Resource{Type: "Cluster", Key: id, ID: id, IDs: map[string]string{"ClusterId": id}, ARN: c.arnOf("cluster/"+id, nil), Account: c.Account, Region: c.Region,
			Data: data, Tags: tagMap(c.In["Tags"]), Created: now, Updated: now}
		if len(r.Tags) == 0 {
			r.Tags = nil
		}
		c.Put(r)
		return map[string]any{"JobFlowId": id, "ClusterArn": r.ARN}, nil
	})
	Override("emr", "DescribeCluster", func(c *Call) (map[string]any, error) {
		r, err := emrFind(c, str(c.In["ClusterId"]))
		if err != nil {
			return nil, err
		}
		return map[string]any{"Cluster": emrClusterOut(r)}, nil
	})
	Override("emr", "AddJobFlowSteps", func(c *Call) (map[string]any, error) {
		r, err := emrFind(c, str(c.In["JobFlowId"]))
		if err != nil {
			return nil, err
		}
		if st, _, _ := emrState(r); st == "TERMINATING" || st == "TERMINATED" {
			return nil, core.Errorf(400, "ValidationException", "A job flow that is shutting down, terminated, or finished may not be modified.")
		}
		steps := asList(r.Data["_steps"])
		var ids []any
		for _, s := range asList(c.In["Steps"]) {
			ns := emrNewStep(s, c.now())
			steps = append(steps, ns)
			ids = append(ids, ns["Id"])
		}
		r.Data["_steps"] = steps
		c.Put(r)
		return map[string]any{"StepIds": orEmpty(ids)}, nil
	})
	Override("emr", "ListSteps", func(c *Call) (map[string]any, error) {
		r, err := emrFind(c, str(c.In["ClusterId"]))
		if err != nil {
			return nil, err
		}
		states, ids := asList(c.In["StepStates"]), asList(c.In["StepIds"])
		for _, st := range states {
			if !slices.Contains(emrStepStates, str(st)) {
				return nil, emrReq("InvalidStepStates", "Step states [%s] are not valid.", str(st))
			}
		}
		var out []any
		for _, s := range slices.Backward(asList(r.Data["_steps"])) { // newest first, like EMR
			so := emrStepOut(r, s.(map[string]any))
			if len(states) > 0 && !slices.Contains(states, any(so["Status"].(map[string]any)["State"])) || len(ids) > 0 && !slices.Contains(ids, so["Id"]) {
				continue
			}
			out = append(out, so)
		}
		return map[string]any{"Steps": orEmpty(out)}, nil
	})
	Override("emr", "DescribeStep", func(c *Call) (map[string]any, error) {
		r, err := emrFind(c, str(c.In["ClusterId"]))
		if err != nil {
			return nil, err
		}
		for _, s := range asList(r.Data["_steps"]) {
			if m := s.(map[string]any); m["Id"] == c.In["StepId"] {
				return map[string]any{"Step": emrStepOut(r, m)}, nil
			}
		}
		return nil, c.Invalid("Step id '%s' is not valid.", str(c.In["StepId"]))
	})
	Override("emr", "CancelSteps", func(c *Call) (map[string]any, error) {
		r, err := emrFind(c, str(c.In["ClusterId"]))
		if err != nil {
			return nil, err
		}
		var infos []any
		for _, id := range asList(c.In["StepIds"]) {
			info := map[string]any{"StepId": id, "Status": "FAILED", "Reason": "No step with this id exists."}
			for _, s := range asList(r.Data["_steps"]) {
				if m := s.(map[string]any); m["Id"] == id {
					if emrStepOut(r, m)["Status"].(map[string]any)["State"] == "PENDING" {
						m["canceled"] = true
						info["Status"], info["Reason"] = "SUBMITTED", nil
						delete(info, "Reason")
					} else {
						info["Reason"] = "Step is not pending."
					}
				}
			}
			infos = append(infos, info)
		}
		c.Put(r)
		return map[string]any{"CancelStepsInfoList": infos}, nil
	})
	Override("emr", "TerminateJobFlows", func(c *Call) (map[string]any, error) {
		var rs []*Resource
		for _, id := range asList(c.In["JobFlowIds"]) {
			r, err := emrFind(c, str(id))
			if err != nil {
				return nil, err
			}
			if r.Data["TerminationProtected"] == true {
				return nil, core.Errorf(400, "ValidationException", "Could not shut down one or more job flows since they are termination protected.")
			}
			rs = append(rs, r)
		}
		for _, r := range rs {
			if r.Data["_term"] == nil {
				Begin(r, "term")
				r.Data["_term"] = true
				c.Put(r)
			}
		}
		return map[string]any{}, nil
	})
	emrSet := func(op, member, key string) {
		Override("emr", op, func(c *Call) (map[string]any, error) {
			for _, id := range asList(c.In["JobFlowIds"]) {
				r, err := emrFind(c, str(id))
				if err != nil {
					return nil, err
				}
				r.Data[key] = c.In[member]
				c.Put(r)
			}
			return map[string]any{}, nil
		})
	}
	emrSet("SetTerminationProtection", "TerminationProtected", "TerminationProtected")
	emrSet("SetVisibleToAllUsers", "VisibleToAllUsers", "VisibleToAllUsers")
	emrSet("SetUnhealthyNodeReplacement", "UnhealthyNodeReplacement", "UnhealthyNodeReplacement")
	emrSet("SetKeepJobFlowAliveWhenNoSteps", "KeepJobFlowAliveWhenNoSteps", "_keep")
	Override("emr", "ListBootstrapActions", func(c *Call) (map[string]any, error) {
		r, err := emrFind(c, str(c.In["ClusterId"]))
		if err != nil {
			return nil, err
		}
		var out []any
		for _, b := range asList(r.Data["BootstrapActions"]) {
			m, _ := b.(map[string]any)
			sb, _ := m["ScriptBootstrapAction"].(map[string]any)
			out = append(out, map[string]any{"Name": m["Name"], "ScriptPath": sb["Path"], "Args": orEmpty(asList(sb["Args"]))})
		}
		return map[string]any{"BootstrapActions": orEmpty(out)}, nil
	})
}

func emrFind(c *Call, id string) (*Resource, error) {
	if r := c.Get("Cluster", id); r != nil {
		return r, nil
	}
	if _, has := c.In["ClusterId"]; !has && c.In["JobFlowId"] == nil && c.In["ResourceId"] == nil && c.In["JobFlowIds"] == nil {
		id = "null" // a missing id is worded 'null'
	}
	return nil, emrNoCluster(c.Op, id)
}

func emrInstances(r *Resource) map[string]any {
	m, _ := r.Data["Instances"].(map[string]any)
	return m
}

func emrNewStep(cfg any, now time.Time) map[string]any {
	m, _ := cfg.(map[string]any)
	return map[string]any{"Id": "s-" + core.RandString(13, core.UpperNum), "Name": m["Name"], "ActionOnFailure": orDefault(m["ActionOnFailure"], "CONTINUE"),
		"Config": m["HadoopJarStep"], "Added": now.Format(time.RFC3339Nano)}
}

func orDefault(v, def any) any {
	if v == nil || v == "" {
		return def
	}
	return v
}

// emrStepState is where a step is in PENDING, RUNNING, COMPLETED.
func emrStepState(r *Resource, s map[string]any) string {
	if s["canceled"] == true {
		return "CANCELLED"
	}
	if Step(r, "cluster", "STARTING", "WAITING") == "STARTING" {
		return "PENDING"
	}
	t, _ := time.Parse(time.RFC3339Nano, str(s["Added"]))
	return Step(&Resource{Created: t}, "s", "PENDING", "RUNNING", "COMPLETED")
}

func emrStepOut(r *Resource, s map[string]any) map[string]any {
	state := emrStepState(r, s)
	added, _ := time.Parse(time.RFC3339Nano, str(s["Added"]))
	tl := map[string]any{"CreationDateTime": added.Format(timeFmt)}
	if state == "RUNNING" || state == "COMPLETED" {
		tl["StartDateTime"] = added.Format(timeFmt)
	}
	if state == "COMPLETED" {
		tl["EndDateTime"] = time.Now().UTC().Format(timeFmt)
	}
	cfg := map[string]any{}
	for k, v := range mapOf(orDefault(s["Config"], map[string]any{})) {
		cfg[k] = v
	}
	if cfg["Properties"] == nil {
		cfg["Properties"] = map[string]any{}
	}
	if cfg["Args"] == nil {
		cfg["Args"] = []any{}
	}
	return map[string]any{"Id": s["Id"], "Name": s["Name"], "ActionOnFailure": s["ActionOnFailure"], "Config": cfg,
		"Status": map[string]any{"State": state, "StateChangeReason": map[string]any{}, "Timeline": tl}}
}

// emrState is the cluster's state and, for the final ones, why.
func emrState(r *Resource) (state, code, msg string) {
	if r.Data["_term"] != nil {
		return Step(r, "term", "TERMINATING", "TERMINATED"), "USER_REQUEST", "Terminated by user request"
	}
	if Step(r, "cluster", "STARTING", "WAITING") == "STARTING" {
		return "STARTING", "", ""
	}
	for _, s := range asList(r.Data["_steps"]) {
		if st := emrStepState(r, s.(map[string]any)); st != "COMPLETED" && st != "CANCELLED" {
			return "RUNNING", "", ""
		}
	}
	if r.Data["_keep"] != true {
		return "TERMINATED", "ALL_STEPS_COMPLETED", "Steps completed"
	}
	return "WAITING", "", "Cluster ready after last step completed."
}

func emrClusterOut(r *Resource) map[string]any {
	state, code, msg := emrState(r)
	tl := map[string]any{"CreationDateTime": r.Created.Format(timeFmt)}
	if state != "STARTING" {
		tl["ReadyDateTime"] = r.Created.Add(time.Duration(lifecycleDelay.Load())).Format(timeFmt)
	}
	if state == "TERMINATED" {
		tl["EndDateTime"] = time.Now().UTC().Format(timeFmt)
	}
	reason := map[string]any{}
	if code != "" {
		reason["Code"] = code
	}
	if msg != "" {
		reason["Message"] = msg
	}
	inst := emrInstances(r)
	out := map[string]any{
		"Id": r.ID, "Name": r.Data["Name"], "ClusterArn": r.ARN, "ReleaseLabel": r.Data["ReleaseLabel"], "LogUri": r.Data["LogUri"],
		"Status":                   map[string]any{"State": state, "StateChangeReason": reason, "Timeline": tl},
		"AutoTerminate":            r.Data["_keep"] != true,
		"TerminationProtected":     r.Data["TerminationProtected"] == true,
		"VisibleToAllUsers":        r.Data["VisibleToAllUsers"] != false,
		"UnhealthyNodeReplacement": r.Data["UnhealthyNodeReplacement"] == true,
		"Applications":             orEmpty(asList(r.Data["Applications"])),
		"Configurations":           emrConfsOut(asList(r.Data["Configurations"])),
		"Tags":                     []any{},
		"InstanceCollectionType":   "INSTANCE_GROUP",
		"NormalizedInstanceHours":  0.0,
		"KerberosAttributes":       orDefault(r.Data["KerberosAttributes"], map[string]any{}),
		"PlacementGroups":          orEmpty(asList(r.Data["PlacementGroups"])),
		"SessionEnabled":           false,
		"StepExecutionMode":        orDefault(r.Data["StepExecutionMode"], "STANDARD"),
		"SystemLogUploadDisabled":  r.Data["SystemLogUploadDisabled"] == true,
		"ScaleDownBehavior":        orDefault(r.Data["ScaleDownBehavior"], "TERMINATE_AT_TASK_COMPLETION"),
		"ServiceRole":              r.Data["ServiceRole"],
		"StepConcurrencyLevel":     orDefault(r.Data["StepConcurrencyLevel"], 1.0),
		"Ec2InstanceAttributes": map[string]any{"Ec2KeyName": inst["Ec2KeyName"], "Ec2SubnetId": inst["Ec2SubnetId"], "IamInstanceProfile": r.Data["JobFlowRole"],
			"EmrManagedMasterSecurityGroup": inst["EmrManagedMasterSecurityGroup"], "EmrManagedSlaveSecurityGroup": inst["EmrManagedSlaveSecurityGroup"],
			"ServiceAccessSecurityGroup": inst["ServiceAccessSecurityGroup"], "AdditionalMasterSecurityGroups": inst["AdditionalMasterSecurityGroups"],
			"AdditionalSlaveSecurityGroups": inst["AdditionalSlaveSecurityGroups"],
			"RequestedEc2AvailabilityZones": emrZones(inst), "RequestedEc2SubnetIds": emrSubnets(inst)},
	}
	if len(asList(r.Data["_fleets"])) > 0 {
		out["InstanceCollectionType"] = "INSTANCE_FLEET"
	}
	for _, k := range []string{"CustomAmiId", "EbsRootVolumeSize", "RepoUpgradeOnBoot", "OSReleaseLabel", "SecurityConfiguration", "AutoScalingRole", "LogEncryptionKmsKeyId"} {
		if v, ok := r.Data[k]; ok {
			out[k] = v
		}
	}
	if state != "STARTING" {
		out["MasterPublicDnsName"] = "ec2-" + strings.ToLower(r.ID[2:]) + ".compute.localhost"
	}
	if len(r.Tags) > 0 {
		var tags []any
		for _, k := range core.SortedKeys(r.Tags) {
			tags = append(tags, map[string]any{"Key": k, "Value": r.Tags[k]})
		}
		out["Tags"] = tags
	}
	for k, v := range out {
		if v == nil {
			delete(out, k)
		}
	}
	for k, v := range out["Ec2InstanceAttributes"].(map[string]any) {
		if v == nil {
			delete(out["Ec2InstanceAttributes"].(map[string]any), k)
		}
	}
	return out
}

func emrZones(inst map[string]any) []any {
	if p := mapOf(inst["Placement"]); p != nil {
		if zs := asList(p["AvailabilityZones"]); zs != nil {
			return zs
		}
	}
	return []any{}
}

func emrSubnets(inst map[string]any) []any {
	if l := asList(inst["Ec2SubnetIds"]); l != nil {
		return l
	}
	if s := str(inst["Ec2SubnetId"]); s != "" {
		return []any{s}
	}
	return []any{}
}

var emrStepStates = []string{"PENDING", "CANCEL_PENDING", "RUNNING", "COMPLETED", "CANCELLED", "FAILED", "INTERRUPTED"}

// emrConfsOut gives every configuration (and nested one) a Properties map, as EMR describes them.
func emrConfsOut(l []any) []any {
	out := []any{}
	for _, x := range l {
		m := mapOf(x)
		if m == nil {
			continue
		}
		cp := map[string]any{}
		for k, v := range m {
			cp[k] = v
		}
		if mapOf(cp["Properties"]) == nil {
			cp["Properties"] = map[string]any{}
		}
		if n := asList(cp["Configurations"]); len(n) > 0 {
			cp["Configurations"] = emrConfsOut(n)
		}
		out = append(out, cp)
	}
	return out
}
