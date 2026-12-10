package generic

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
	"go.yaml.in/yaml/v3"
)

var cfgValidation = regexp.MustCompile(`^\d+ validation errors? detected: `)

// Conformance packs. A put starts a short workflow (packWorkflow): while it runs, a second put or a delete
// is refused with ResourceInUseException. It ends in CREATE_COMPLETE (UPDATE_COMPLETE for a pack that was
// complete) when a configuration recorder exists, and in CREATE_FAILED with AWS's reason when none does.
// ponytail: the pack's rules are listed from its template but never created or run, so they have no results.
const packWorkflow = 3 * time.Second

func init() {
	// Config answers a bad input ValidationException, where the engine says InvalidParameterValueException.
	OnError("config", func(c *Call, err error) error {
		e := core.AsError(err)
		if !cfgValidation.MatchString(e.Msg) {
			return err
		}
		switch {
		case strings.Contains(e.Msg, "enum value set") && strings.HasSuffix(c.Op, "ResourceTypes"):
			// a resource type that is not one of AWS Config's
			return core.Errorf(400, "ValidationException", "The resource type you specified is not supported by AWS Config. Verify the resource type, and try again.")
		case strings.Contains(e.Msg, "enum value set") && c.Op == "StartRemediationExecution":
			// AWS looks for the remediation configuration of the types before it checks them
			var types []string
			for _, k := range asList(c.In["ResourceKeys"]) {
				types = append(types, str(s2Map(k)["resourceType"]))
			}
			return core.Errorf(400, "NoSuchRemediationConfigurationException", "There is no applicable RemediationConfiguration for resource type(s) [%s]", strings.Join(types, ", "))
		}
		return core.Errorf(400, "ValidationException", "%s", e.Msg)
	})
	Override("config", "PutConformancePack", func(c *Call) (map[string]any, error) {
		name := str(c.In["ConformancePackName"])
		specs, err := cfgPackRules(str(c.In["TemplateBody"]))
		if err != nil {
			return nil, err
		}
		old := c.Get("ConformancePack", name)
		if old != nil && cfgPackBusy(old) {
			return nil, cfgPackInUse(name)
		}
		d := map[string]any{"ConformancePackName": name, "ConformancePackInputParameters": orEmpty(asList(c.In["ConformancePackInputParameters"])),
			"Type": "CUSTOM", "_kind": "CREATE", "_ok": len(c.List("ConfigurationRecorder")) > 0, "_req": time.Now().UTC().Format(time.RFC3339Nano)}
		for _, k := range []string{"DeliveryS3Bucket", "DeliveryS3KeyPrefix", "TemplateSSMDocumentDetails"} {
			if c.In[k] != nil {
				d[k] = c.In[k]
			}
		}
		id, arn := "conformance-pack-"+strings.ToLower(randHex(9)), ""
		if old != nil {
			id, arn = str(old.Data["ConformancePackId"]), old.ARN
			if cfgPackState(old) == "CREATE_COMPLETE" || cfgPackState(old) == "UPDATE_COMPLETE" {
				d["_kind"] = "UPDATE"
			}
		} else {
			arn = c.arnOf("conformance-pack/"+name+"/"+id, nil)
		}
		d["ConformancePackId"], d["ConformancePackArn"] = id, arn
		// The pack's rules carry the pack's id after their names, and exist once the pack is made.
		cfgDropPackRules(c, name)
		rules := []any{}
		for _, sp := range specs {
			rn := str(sp["name"]) + "-" + id
			rules = append(rules, rn)
			if d["_ok"] == true {
				rule := s2Clone(s2Map(sp["props"]))
				if ip, ok := rule["InputParameters"].(map[string]any); ok {
					b, _ := json.Marshal(ip)
					rule["InputParameters"] = string(b)
				}
				rid := "config-rule-" + strings.ToLower(randHex(6))
				rule["ConfigRuleName"], rule["ConfigRuleId"], rule["ConfigRuleState"] = rn, rid, "ACTIVE"
				rule["ConfigRuleArn"], rule["CreatedBy"], rule["_pack"] = c.arnOf("config-rule/"+rid, nil), "config-conforms.amazonaws.com", name
				s2Store(c, "ConfigRule", rn, rn, str(rule["ConfigRuleArn"]), rule)
			}
		}
		d["_rules"] = rules
		c.Res = s2Store(c, "ConformancePack", name, name, arn, d)
		s2Tags(c, c.Res)
		return map[string]any{"ConformancePackArn": arn}, nil
	})
	Override("config", "DeleteConformancePack", func(c *Call) (map[string]any, error) {
		name := str(c.In["ConformancePackName"])
		r, err := cfgPack(c, name, false)
		if err != nil {
			return nil, err
		}
		if cfgPackBusy(r) {
			return nil, cfgPackInUse(name)
		}
		cfgDropPackRules(c, name)
		c.Svc.Delete(c.Account, c.Region, "ConformancePack", name)
		return map[string]any{}, nil
	})
	Override("config", "DescribeConformancePacks", func(c *Call) (map[string]any, error) {
		rs, err := cfgPacks(c, true)
		if err != nil {
			return nil, err
		}
		var items []any
		for _, r := range rs {
			d := map[string]any{}
			for k, v := range r.Data {
				if k[0] != '_' {
					d[k] = v
				}
			}
			d["LastUpdateRequestedTime"] = r.Data["_req"]
			items = append(items, d)
		}
		return cfgPaged(c, "ConformancePackDetails", items)
	})
	Override("config", "DescribeConformancePackStatus", func(c *Call) (map[string]any, error) {
		rs, err := cfgPacks(c, false)
		if err != nil {
			return nil, err
		}
		var items []any
		for _, r := range rs {
			state := cfgPackState(r)
			d := map[string]any{"ConformancePackName": r.Name, "ConformancePackId": r.Data["ConformancePackId"], "ConformancePackArn": r.ARN,
				"ConformancePackState": state, "Type": "CUSTOM", "LastUpdateRequestedTime": r.Data["_req"]}
			if !strings.HasSuffix(state, "IN_PROGRESS") {
				req, _ := time.Parse(time.RFC3339Nano, str(r.Data["_req"]))
				d["LastUpdateCompletedTime"] = s2Time(req.Add(packWorkflow))
				if strings.HasSuffix(state, "FAILED") {
					d["ConformancePackStatusReason"] = fmt.Sprintf(`Resource handler returned message: "Invalid request provided: NoAvailableConfigurationRecorder" (RequestToken: %s, HandlerErrorCode: InvalidRequest)`, cfgUUID())
				} else {
					d["StackArn"] = fmt.Sprintf("arn:aws:cloudformation:%s:%s:stack/awsconfigconforms-%s-%s/%s", c.key(), c.Account, r.Name, r.Data["ConformancePackId"], cfgUUID())
				}
			}
			items = append(items, d)
		}
		return cfgPaged(c, "ConformancePackStatusDetails", items)
	})
	Override("config", "DescribeConformancePackCompliance", func(c *Call) (map[string]any, error) {
		r, err := cfgPack(c, str(c.In["ConformancePackName"]), false)
		if err != nil {
			return nil, err
		}
		rules, err := cfgPackFilter(r, s2Map(c.In["Filters"])["ConfigRuleNames"])
		if err != nil {
			return nil, err
		}
		want := str(s2Map(c.In["Filters"])["ComplianceType"])
		var items []any
		if strings.HasSuffix(cfgPackState(r), "COMPLETE") {
			evals := c.List("Evaluation")
			for _, n := range rules {
				if ct := cfgRuleCompliance(evals, str(n)); want == "" || ct == want {
					items = append(items, map[string]any{"ConfigRuleName": n, "ComplianceType": ct, "Controls": []any{}})
				}
			}
		}
		out, _ := cfgPaged(c, "ConformancePackRuleComplianceList", items)
		out["ConformancePackName"] = r.Name
		return out, nil
	})
	Override("config", "GetConformancePackComplianceDetails", func(c *Call) (map[string]any, error) {
		r, err := cfgPack(c, str(c.In["ConformancePackName"]), false)
		if err != nil {
			return nil, err
		}
		f := s2Map(c.In["Filters"])
		rules, err := cfgPackFilter(r, f["ConfigRuleNames"])
		if err != nil {
			return nil, err
		}
		var items []any
		if strings.HasSuffix(cfgPackState(r), "COMPLETE") {
			for _, e := range c.List("Evaluation") {
				d := e.Data
				if !cfgHas(rules, str(d["ConfigRuleName"])) || f["ComplianceType"] != nil && str(f["ComplianceType"]) != str(d["ComplianceType"]) ||
					f["ResourceType"] != nil && str(f["ResourceType"]) != str(d["ComplianceResourceType"]) || f["ResourceId"] != nil && str(f["ResourceId"]) != str(d["ComplianceResourceId"]) {
					continue
				}
				items = append(items, map[string]any{
					"EvaluationResultIdentifier": map[string]any{
						"EvaluationResultQualifier": map[string]any{"ConfigRuleName": d["ConfigRuleName"], "ResourceType": d["ComplianceResourceType"], "ResourceId": d["ComplianceResourceId"]},
						"OrderingTimestamp":         d["OrderingTimestamp"]},
					"ComplianceType": d["ComplianceType"], "Annotation": d["Annotation"],
					"ConfigRuleInvokedTime": s2Time(e.Updated), "ResultRecordedTime": s2Time(e.Updated)})
			}
		}
		out, _ := cfgPaged(c, "ConformancePackRuleEvaluationResults", items)
		out["ConformancePackName"] = r.Name
		return out, nil
	})
	Override("config", "GetConformancePackComplianceSummary", func(c *Call) (map[string]any, error) {
		var items []any
		evals := c.List("Evaluation")
		for _, n := range s2Names(c.In["ConformancePackNames"]) {
			r, err := cfgPack(c, n, false)
			if err != nil {
				return nil, err
			}
			status := "INSUFFICIENT_DATA"
			for _, rn := range asList(r.Data["_rules"]) {
				switch ct := cfgRuleCompliance(evals, str(rn)); {
				case ct == "NON_COMPLIANT":
					status = ct
				case ct == "COMPLIANT" && status != "NON_COMPLIANT":
					status = ct
				}
			}
			items = append(items, map[string]any{"ConformancePackName": n, "ConformancePackComplianceStatus": status})
		}
		return cfgPaged(c, "ConformancePackComplianceSummaryList", items)
	})
	Override("config", "ListConformancePackComplianceScores", func(c *Call) (map[string]any, error) {
		for _, n := range s2Names(s2Map(c.In["Filters"])["ConformancePackNames"]) {
			if c.Get("ConformancePack", n) == nil {
				return nil, s2Err("InvalidParameterValueException", "No such conformance pack exists. Conformance Pack(s): [%s]", n)
			}
		}
		return map[string]any{"ConformancePackComplianceScores": []any{}}, nil
	})
}

func cfgUUID() string {
	return randHex(8) + "-" + randHex(4) + "-" + randHex(4) + "-" + randHex(4) + "-" + randHex(12)
}

func cfgHas(l []any, s string) bool {
	for _, e := range l {
		if str(e) == s {
			return true
		}
	}
	return false
}

func cfgPackInUse(name string) error {
	return s2Err("ResourceInUseException", "A workflow is currently in progress for the Conformance Pack: %s. Please try later.", name)
}

// cfgPackBusy says whether a pack's put workflow is still running.
func cfgPackBusy(r *Resource) bool { return strings.HasSuffix(cfgPackState(r), "IN_PROGRESS") }

// cfgPackState is the state of the pack's last put, from the time it was made.
func cfgPackState(r *Resource) string {
	req, _ := time.Parse(time.RFC3339Nano, str(r.Data["_req"]))
	kind := str(r.Data["_kind"])
	switch {
	case time.Since(req) < packWorkflow:
		return kind + "_IN_PROGRESS"
	case r.Data["_ok"] == true:
		return kind + "_COMPLETE"
	}
	return kind + "_FAILED"
}

// cfgPack finds a pack; a missing one is NoSuchConformancePackException.
func cfgPack(c *Call, name string, list bool) (*Resource, error) {
	r := c.Get("ConformancePack", name)
	if r == nil {
		if list {
			name = "[" + name + "]"
		}
		return nil, s2Err("NoSuchConformancePackException", "No such conformance pack exists. Conformance Pack(s): %s", name)
	}
	return r, nil
}

// cfgPacks returns the packs a request names, or all; strict makes a missing name an error (in a list).
func cfgPacks(c *Call, strict bool) ([]*Resource, error) {
	names := s2Names(c.In["ConformancePackNames"])
	if len(names) == 0 {
		return c.List("ConformancePack"), nil
	}
	var out []*Resource
	var missing []string
	for _, n := range names {
		if r := c.Get("ConformancePack", n); r != nil {
			out = append(out, r)
		} else {
			missing = append(missing, n)
		}
	}
	if strict && len(missing) > 0 {
		return nil, s2Err("NoSuchConformancePackException", "No such conformance pack exists. Conformance Pack(s): [%s]", strings.Join(missing, ", "))
	}
	return out, nil
}

// cfgPaged cuts a list by Limit and NextToken.
func cfgPaged(c *Call, member string, items []any) (map[string]any, error) {
	page, next, ok := s2Page(items, c.In["Limit"], str(c.In["NextToken"]))
	if !ok {
		return nil, s2Err("InvalidNextTokenException", "The nextToken provided is invalid")
	}
	out := map[string]any{member: orEmpty(page)}
	if next != "" {
		out["NextToken"] = next
	}
	return out, nil
}

// cfgPackRules checks a conformance pack template and returns the rules it declares (name and properties).
func cfgPackRules(body string) ([]map[string]any, error) {
	bad := s2Err("ConformancePackTemplateValidationException", "Template passed in the input parameter is invalid")
	if strings.TrimSpace(body) == "" {
		return nil, nil // a template in S3 or in an SSM document is not read
	}
	var t map[string]any
	if yaml.Unmarshal([]byte(body), &t) != nil || t == nil {
		return nil, bad
	}
	res, ok := t["Resources"].(map[string]any)
	if !ok || len(res) == 0 {
		return nil, bad
	}
	var rules []map[string]any
	for _, id := range core.SortedKeys(res) {
		v := res[id]
		r := s2Map(v)
		switch str(r["Type"]) {
		case "AWS::Config::ConfigRule":
			n := str(s2Map(r["Properties"])["ConfigRuleName"])
			if n == "" {
				n = id
			}
			rules = append(rules, map[string]any{"name": n, "props": s2Clone(s2Map(r["Properties"]))})
		case "AWS::Config::RemediationConfiguration":
		default:
			return nil, s2Err("ConformancePackTemplateValidationException", "Invalid conformance pack template provided. Errors found: [Unsupported resource type(s) provided in the template]. Fix your template and try again.")
		}
	}
	return rules, nil
}

// cfgDropPackRules deletes the rules a pack made.
func cfgDropPackRules(c *Call, pack string) {
	for _, r := range c.List("ConfigRule") {
		if str(r.Data["_pack"]) == pack {
			c.Svc.Delete(c.Account, c.Region, "ConfigRule", r.Key)
		}
	}
}

// cfgPackFilter checks a ConfigRuleNames filter against the pack's rules, and returns the rules it selects.
func cfgPackFilter(r *Resource, v any) ([]any, error) {
	rules := asList(r.Data["_rules"])
	names := s2Names(v)
	for _, n := range names {
		if !cfgHas(rules, n) {
			return nil, s2Err("NoSuchConfigRuleInConformancePackException", "No rule with name %s exists in conformance pack %s", n, r.Name)
		}
	}
	if len(names) == 0 {
		return rules, nil
	}
	return asList(v), nil
}

// cfgRuleCompliance rolls the results of a rule up: any non-compliant one makes it non-compliant.
func cfgRuleCompliance(evals []*Resource, rule string) string {
	ct := "INSUFFICIENT_DATA"
	for _, e := range evals {
		if str(e.Data["ConfigRuleName"]) != rule {
			continue
		}
		switch str(e.Data["ComplianceType"]) {
		case "NON_COMPLIANT":
			return "NON_COMPLIANT"
		case "COMPLIANT":
			ct = "COMPLIANT"
		}
	}
	return ct
}
