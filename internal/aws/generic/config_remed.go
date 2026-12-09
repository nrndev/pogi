package generic

import (
	"strings"
	"time"
)

// Remediation configurations (one for each rule), their executions and exceptions.
// ponytail: an execution is only recorded: no SSM automation runs, and it ends as SUCCEEDED at once.
func init() {
	noRem := func(rule string) error {
		return s2Err("NoSuchRemediationConfigurationException", "No RemediationConfiguration for rule %s exists", rule)
	}
	Override("config", "PutRemediationConfigurations", func(c *Call) (map[string]any, error) {
		failed := []any{}
		for _, it := range asList(c.In["RemediationConfigurations"]) {
			rc := s2Clone(s2Map(it))
			rule := str(rc["ConfigRuleName"])
			if c.Get("ConfigRule", rule) == nil {
				failed = append(failed, map[string]any{"FailedItems": []any{rc}, "FailureMessage": "The ConfigRule '" + rule + "' provided in the request is invalid. Please check the configRule name."})
				continue
			}
			arn := ""
			if old := c.Get("RemediationConfiguration", rule); old != nil {
				arn = old.ARN
			} else {
				arn = c.arnOf("remediation-configuration/"+rule+"/"+cfgUUID(), nil)
			}
			rc["Arn"] = arn
			if rc["Parameters"] == nil {
				rc["Parameters"] = map[string]any{}
			}
			s2Store(c, "RemediationConfiguration", rule, rule, arn, rc)
		}
		return map[string]any{"FailedBatches": failed}, nil
	})
	Override("config", "DescribeRemediationConfigurations", func(c *Call) (map[string]any, error) {
		var items []any
		for _, n := range s2Names(c.In["ConfigRuleNames"]) {
			if r := c.Get("RemediationConfiguration", n); r != nil {
				items = append(items, r.Data)
			}
		}
		return map[string]any{"RemediationConfigurations": orEmpty(items)}, nil
	})
	Override("config", "DeleteRemediationConfiguration", func(c *Call) (map[string]any, error) {
		rule := str(c.In["ConfigRuleName"])
		if !c.Svc.Delete(c.Account, c.Region, "RemediationConfiguration", rule) {
			return nil, noRem(rule)
		}
		return map[string]any{}, nil
	})

	// the key of a resource in a remediation call
	rkey := func(m map[string]any) (typ, id string) {
		if m["resourceType"] != nil {
			return str(m["resourceType"]), str(m["resourceId"])
		}
		return str(m["ResourceType"]), str(m["ResourceId"])
	}
	nonCompliant := func(c *Call, rule, typ, id string) bool {
		e := c.Get("Evaluation", rule+"/"+typ+"/"+id)
		return e != nil && str(e.Data["ComplianceType"]) == "NON_COMPLIANT"
	}
	Override("config", "StartRemediationExecution", func(c *Call) (map[string]any, error) {
		rule := str(c.In["ConfigRuleName"])
		rc := c.Get("RemediationConfiguration", rule)
		if rc == nil {
			return nil, s2Err("NoSuchRemediationConfigurationException", "There is no applicable RemediationConfiguration setup for AWS Config rule %s", rule)
		}
		keys := asList(c.In["ResourceKeys"])
		if want := str(rc.Data["ResourceType"]); want != "" {
			var types []string
			mismatch := false
			for _, k := range keys {
				t, _ := rkey(s2Map(k))
				types = append(types, t)
				mismatch = mismatch || t != want
			}
			if mismatch {
				return nil, s2Err("NoSuchRemediationConfigurationException", "There is no applicable RemediationConfiguration for resource type(s) [%s]", strings.Join(types, ", "))
			}
		}
		failed := []any{}
		now := s2Time(time.Now())
		for _, k := range keys {
			t, id := rkey(s2Map(k))
			if !nonCompliant(c, rule, t, id) {
				failed = append(failed, k)
				continue
			}
			key := rule + "/" + t + "/" + id
			s2Store(c, "RemediationExecution", key, key, "", map[string]any{"ConfigRuleName": rule, "ResourceKey": map[string]any{"resourceType": t, "resourceId": id},
				"State": "SUCCEEDED", "InvocationTime": now, "LastUpdatedTime": now})
		}
		out := map[string]any{"FailedItems": failed}
		if len(failed) > 0 {
			out["FailureMessage"] = "There are no non-compliant EvaluationResult for the resource(s) that are trying to be remediated. Please wait several minutes and try again when the resource(s) are non-compliant."
		}
		return out, nil
	})
	Override("config", "DescribeRemediationExecutionStatus", func(c *Call) (map[string]any, error) {
		rule := str(c.In["ConfigRuleName"])
		if c.Get("ConfigRule", rule) == nil {
			return nil, s2Err("NoSuchConfigRuleException", "The ConfigRule '%s' provided in the request is invalid. Please check the configRule name.", rule)
		}
		var items []any
		for _, e := range c.List("RemediationExecution") {
			if str(e.Data["ConfigRuleName"]) == rule {
				items = append(items, map[string]any{"ResourceKey": e.Data["ResourceKey"], "State": e.Data["State"], "InvocationTime": e.Data["InvocationTime"], "LastUpdatedTime": e.Data["LastUpdatedTime"]})
			}
		}
		return map[string]any{"RemediationExecutionStatuses": orEmpty(items)}, nil
	})

	Override("config", "PutRemediationExceptions", func(c *Call) (map[string]any, error) {
		rule := str(c.In["ConfigRuleName"])
		if c.Get("ConfigRule", rule) == nil {
			return nil, s2Err("NoSuchConfigRuleException", "The ConfigRule '%s' provided in the request is invalid. Please check the configRule name.", rule)
		}
		var missing []string
		for _, k := range asList(c.In["ResourceKeys"]) {
			if t, id := rkey(s2Map(k)); !nonCompliant(c, rule, t, id) {
				missing = append(missing, "("+t+", "+id+")")
			}
		}
		if len(missing) > 0 {
			return nil, s2Err("InvalidParameterValueException", "Could not find resources: %s: %s", rule, strings.Join(missing, ", "))
		}
		for _, k := range asList(c.In["ResourceKeys"]) {
			t, id := rkey(s2Map(k))
			d := map[string]any{"ConfigRuleName": rule, "ResourceType": t, "ResourceId": id}
			if c.In["Message"] != nil {
				d["Message"] = c.In["Message"]
			}
			if c.In["ExpirationTime"] != nil {
				d["ExpirationTime"] = c.In["ExpirationTime"]
			}
			key := rule + "/" + t + "/" + id
			s2Store(c, "RemediationException", key, key, "", d)
		}
		return map[string]any{"FailedBatches": []any{}}, nil
	})
	Override("config", "DescribeRemediationExceptions", func(c *Call) (map[string]any, error) {
		rule := str(c.In["ConfigRuleName"])
		if c.Get("ConfigRule", rule) == nil {
			return nil, s2Err("NoSuchConfigRuleException", "The ConfigRule '%s' provided in the request is invalid. Please check the configRule name.", rule)
		}
		var items []any
		for _, e := range c.List("RemediationException") {
			if str(e.Data["ConfigRuleName"]) == rule {
				items = append(items, e.Data)
			}
		}
		return map[string]any{"RemediationExceptions": orEmpty(items)}, nil
	})
	Override("config", "DeleteRemediationExceptions", func(c *Call) (map[string]any, error) {
		rule := str(c.In["ConfigRuleName"])
		if c.Get("ConfigRule", rule) == nil {
			return nil, s2Err("NoSuchConfigRuleException", "The ConfigRule '%s' provided in the request is invalid. Please check the configRule name.", rule)
		}
		for _, k := range asList(c.In["ResourceKeys"]) {
			if t, id := rkey(s2Map(k)); c.Get("RemediationException", rule+"/"+t+"/"+id) == nil {
				return nil, s2Err("NoSuchRemediationExceptionException", "Specified RemediationException could not be found.")
			}
		}
		for _, k := range asList(c.In["ResourceKeys"]) {
			t, id := rkey(s2Map(k))
			c.Svc.Delete(c.Account, c.Region, "RemediationException", rule+"/"+t+"/"+id)
		}
		return map[string]any{"FailedBatches": []any{}}, nil
	})
}
