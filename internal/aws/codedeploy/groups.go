package codedeploy

import (
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/nrndev/pogi/internal/core"
)

// roleTrust is what IAM offers: a role's trust policy.
type roleTrust interface {
	RoleTrust(account, name string) (trust string, maxSession int, ok bool)
}

// checkRole refuses a service role CodeDeploy cannot assume. Without IAM in
// the emulator it accepts any ARN.
func (s *Service) checkRole(arn string) error {
	if !strings.HasPrefix(arn, "arn:") {
		return invalid("InvalidRoleException", "ARNs must start with 'arn:': %s", arn)
	}
	r, ok := s.hub.Service("iam").(roleTrust)
	_, _, account, res, valid := core.ParseARN(arn)
	if !ok || !valid || !strings.HasPrefix(res, "role/") {
		return nil
	}
	trust, _, found := r.RoleTrust(account, res[strings.LastIndex(res, "/")+1:])
	if !found || !strings.Contains(trust, "codedeploy.amazonaws.com") {
		return invalid("InvalidRoleException", "AWS CodeDeploy does not have the permissions required to assume the role %s.", arn)
	}
	return nil
}

func present(g map[string]any, k string) bool {
	v, ok := g[k]
	return ok && v != nil
}

// checkGroup applies the rules CodeDeploy has for a deployment group, on
// create and on update (g is the whole group). It also normalizes what AWS
// normalizes. The ECS rules are in checkECSGroup. Lock held.
func (s *Service) checkGroup(platform string, g map[string]any) error {
	if arn := str(g, "serviceRoleArn"); arn != "" {
		if err := s.checkRole(arn); err != nil {
			return err
		}
	}
	for _, f := range filters(g["ec2TagFilters"]) {
		if f.Type != "" && f.Type != "KEY_ONLY" && f.Type != "VALUE_ONLY" && f.Type != "KEY_AND_VALUE" {
			return invalid("InvalidEC2TagException", "The tag filter type %s is not valid.", f.Type)
		}
	}
	if l, _ := g["ec2TagFilters"].([]any); len(l) > 0 && present(g, "ec2TagSet") {
		return invalid("InvalidEC2TagCombinationException", "The request specified both Ec2TagFilters and Ec2TagSet, but only one of these data types can be used in a single call. Remove one tag specification type, and then try again.")
	}
	if l, _ := g["onPremisesInstanceTagFilters"].([]any); len(l) > 0 && present(g, "onPremisesTagSet") {
		return invalid("InvalidOnPremisesTagCombinationException", "The request specified both OnPremisesTagFilters and OnPremisesTagSet, but only one of these data types can be used in a single call. Remove one tag specification type, and then try again.")
	}
	if ac, ok := g["alarmConfiguration"].(map[string]any); ok {
		alarms, _ := ac["alarms"].([]any)
		if en, _ := ac["enabled"].(bool); en && len(alarms) == 0 {
			return invalid("InvalidAlarmConfigException", "Deployment Groups need to have at least one alarms attached if they are monitored.")
		}
		seen := map[string]bool{}
		for i, a := range alarms {
			n := str(asMap(a), "name")
			if seen[n] {
				return invalid("InvalidAlarmConfigException", "Name %s of Alarm %d already exists.", n, i+1)
			}
			seen[n] = true
		}
	}
	if ar, ok := g["autoRollbackConfiguration"].(map[string]any); ok {
		events, _ := ar["events"].([]any)
		en, _ := ar["enabled"].(bool)
		switch {
		case en && len(events) == 0:
			return invalid("InvalidAutoRollbackConfigException", "Deployment Groups need to have at least one event specified when auto rollback is enabled")
		case !en && len(events) == 0:
			delete(g, "autoRollbackConfiguration") // an empty, disabled config carries nothing
		}
	}
	style := asMap(g["deploymentStyle"])
	if str(style, "deploymentType") == "BLUE_GREEN" && str(style, "deploymentOption") == "WITHOUT_TRAFFIC_CONTROL" && platform != "ECS" {
		return invalid("InvalidDeploymentStyleException", "BLUE_GREEN deployment type not supported with WITHOUT_TRAFFIC_CONTROL option")
	}
	if bg, ok := g["blueGreenDeploymentConfiguration"].(map[string]any); ok {
		if platform == "Lambda" {
			return invalid("InvalidBlueGreenDeploymentConfigurationException", "For Lambda deployment group, blueGreenDeploymentConfiguration can not be specified")
		}
		if t, ok := bg["terminateBlueInstancesOnDeploymentSuccess"].(map[string]any); ok && t["terminationWaitTimeInMinutes"] == nil {
			t["terminationWaitTimeInMinutes"] = float64(0)
		}
		if r, ok := bg["deploymentReadyOption"].(map[string]any); ok && r["waitTimeInMinutes"] == nil {
			r["waitTimeInMinutes"] = float64(0)
		}
	}
	for _, tg := range tgNames(g) {
		if len(tg) > 32 {
			return invalid("InvalidLoadBalancerInfoException", "The target group name %s specified in targetGroupInfoList exceeds the maximum allowed length of 32 characters.", tg)
		}
	}
	return nil
}

func asMap(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

// tgNames are the target group names of a group's loadBalancerInfo list.
func tgNames(g map[string]any) []string {
	var out []string
	l, _ := asMap(g["loadBalancerInfo"])["targetGroupInfoList"].([]any)
	for _, t := range l {
		out = append(out, str(asMap(t), "name"))
	}
	return out
}

// ---- which instances a Server deployment group selects ----

var instanceIDRE = regexp.MustCompile(`<instanceId>(i-[0-9a-f]+)</instanceId>`)

type tagFilter struct{ Key, Value, Type string }

func filters(v any) []tagFilter {
	var out []tagFilter
	b, _ := json.Marshal(v)
	json.Unmarshal(b, &out)
	return out
}

// ec2Matching are the IDs of running EC2 instances that carry one of the tags.
func (s *Service) ec2Matching(account, region string, fs []tagFilter) map[string]bool {
	ids := map[string]bool{}
	for _, f := range fs {
		name, val := "tag:"+f.Key, f.Value
		switch f.Type {
		case "KEY_ONLY":
			name, val = "tag-key", f.Key
		case "VALUE_ONLY":
			name = "tag-value"
		}
		form := url.Values{"Action": {"DescribeInstances"}, "Version": {"2016-11-15"}, "Filter.1.Name": {name}, "Filter.1.Value.1": {val},
			"Filter.2.Name": {"instance-state-name"}, "Filter.2.Value.1": {"running"}}
		st, _, body := s.hub.Do(account, region, "ec2", http.MethodPost, "/", http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}, []byte(form.Encode()))
		if st != http.StatusOK {
			continue
		}
		for _, m := range instanceIDRE.FindAllSubmatch(body, -1) {
			ids[string(m[1])] = true
		}
	}
	return ids
}

// selected counts the instances a Server deployment group selects: EC2
// instances by tag, on-premises instances by tag, or any when the group names
// an Auto Scaling group (its members are not looked up). Lock held.
func (s *Service) selected(account, region string, g map[string]any) int {
	if l, _ := g["autoScalingGroups"].([]any); len(l) > 0 {
		return len(l)
	}
	n := 0
	n += len(s.ec2Matching(account, region, filters(g["ec2TagFilters"])))
	if set := asMap(g["ec2TagSet"]); set != nil {
		lists, _ := set["ec2TagSetList"].([]any)
		var all map[string]bool
		for _, l := range lists { // every list must match: keep the instances all of them found
			m := s.ec2Matching(account, region, filters(l))
			if all == nil {
				all = m
				continue
			}
			for id := range all {
				if !m[id] {
					delete(all, id)
				}
			}
		}
		n += len(all)
	}
	prefix := account + "/" + region + "/"
	match := func(fs []tagFilter, i *Instance) bool {
		return slices.ContainsFunc(fs, func(f tagFilter) bool { return TagFilter(f).matches(i.Tags) })
	}
	op := filters(g["onPremisesInstanceTagFilters"])
	var sets [][]tagFilter
	if set := asMap(g["onPremisesTagSet"]); set != nil {
		lists, _ := set["onPremisesTagSetList"].([]any)
		for _, l := range lists {
			sets = append(sets, filters(l))
		}
	}
	for k, i := range s.st.Instances {
		if !strings.HasPrefix(k, prefix) {
			continue
		}
		ok := len(op) > 0 && match(op, i)
		if len(sets) > 0 {
			ok = true
			for _, fs := range sets {
				ok = ok && match(fs, i)
			}
		}
		if ok {
			n++
		}
	}
	return n
}
