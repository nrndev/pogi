package generic

import (
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// Resource discovery. pogi's Config records no resources, so every lookup finds none: lists are empty,
// a read of one resource is "not discovered", and a batch read hands every key back as unprocessed.
// ponytail: filling this from the other services (an S3 bucket as AWS::S3::Bucket) would make a lookup find them.
var (
	selectRe = regexp.MustCompile(`(?is)^(\s*SELECT\s+)(\S.*)$`)
	stopRe   = regexp.MustCompile(`(?i)(^|\s)(FROM|WHERE|GROUP|ORDER)\b`)
)

func init() {
	aggregator := func(c *Call) error {
		if c.Get("ConfigurationAggregator", str(c.In["ConfigurationAggregatorName"])) == nil {
			return s2Err("NoSuchConfigurationAggregatorException", "The configuration aggregator does not exist. Check the configuration aggregator name and try again.")
		}
		return nil
	}
	sel := func(agg bool) func(c *Call) (map[string]any, error) {
		return func(c *Call) (map[string]any, error) {
			if agg {
				if err := aggregator(c); err != nil {
					return nil, err
				}
			}
			expr := str(c.In["Expression"])
			m := selectRe.FindStringSubmatch(expr)
			if m == nil {
				return nil, s2Err("InvalidExpressionException", "syntax error at line 1, column %d", len(expr)-len(strings.TrimLeft(expr, " \t"))+8)
			}
			fields := stopRe.Split(m[2], 2)[0]
			if strings.TrimSpace(fields) == "" {
				return nil, s2Err("InvalidExpressionException", "syntax error at line 1, column %d", len(m[1])+1)
			}
			var names []any
			for _, f := range strings.Split(fields, ",") {
				names = append(names, map[string]any{"Name": strings.TrimSpace(f)})
			}
			return map[string]any{"QueryInfo": map[string]any{"SelectFields": names}, "Results": []any{}}, nil
		}
	}
	Override("config", "SelectResourceConfig", sel(false))
	Override("config", "SelectAggregateResourceConfig", sel(true))
	Override("config", "ListDiscoveredResources", func(c *Call) (map[string]any, error) {
		if len(asList(c.In["resourceIds"])) > 0 && str(c.In["resourceName"]) != "" {
			return nil, s2Err("ValidationException", "Both Resource ID and Resource Name cannot be specified in the request")
		}
		return map[string]any{"resourceIdentifiers": []any{}}, nil
	})
	Override("config", "ListAggregateDiscoveredResources", func(c *Call) (map[string]any, error) {
		if err := aggregator(c); err != nil {
			return nil, err
		}
		return map[string]any{"ResourceIdentifiers": []any{}}, nil
	})
	Override("config", "BatchGetResourceConfig", func(c *Call) (map[string]any, error) {
		return map[string]any{"baseConfigurationItems": []any{}, "unprocessedResourceKeys": []any{}}, nil
	})
	Override("config", "BatchGetAggregateResourceConfig", func(c *Call) (map[string]any, error) {
		if err := aggregator(c); err != nil {
			return nil, err
		}
		return map[string]any{"BaseConfigurationItems": []any{}, "UnprocessedResourceIdentifiers": orEmpty(asList(c.In["ResourceIdentifiers"]))}, nil
	})
	Override("config", "GetAggregateResourceConfig", func(c *Call) (map[string]any, error) {
		if err := aggregator(c); err != nil {
			return nil, err
		}
		return nil, s2Err("ResourceNotDiscoveredException", "You have specified a resource that is either unknown or has not been discovered.")
	})
	Override("config", "GetResourceConfigHistory", func(c *Call) (map[string]any, error) {
		return nil, s2Err("ResourceNotDiscoveredException", "Resource %s of resourceType:%s is unknown or has not been discovered", str(c.In["resourceId"]), str(c.In["resourceType"]))
	})
}

func init() {
	Override("config", "GetCustomRulePolicy", func(c *Call) (map[string]any, error) {
		name := str(c.In["ConfigRuleName"])
		r := c.Get("ConfigRule", name)
		if r == nil {
			return nil, s2Err("NoSuchConfigRuleException", "The ConfigRule '%s' provided in the request is invalid. Please check the configRule name.", name)
		}
		return map[string]any{"PolicyText": s2Map(s2Map(r.Data["Source"])["CustomPolicyDetails"])["PolicyText"]}, nil
	})
	for _, op := range []string{"PutResourceConfig", "DeleteResourceConfig"} {
		Override("config", op, func(c *Call) (map[string]any, error) {
			for _, r := range c.List("ConfigurationRecorder") {
				if r.Data["_recording"] == true {
					return map[string]any{}, nil // ponytail: a custom resource is accepted but not kept
				}
			}
			return nil, s2Err("NoRunningConfigurationRecorderException", "You must create and start a configuration recorder before you call the %s API.", op)
		})
	}
	Override("config", "DeliverConfigSnapshot", func(c *Call) (map[string]any, error) {
		for _, r := range c.List("ConfigurationRecorder") {
			if r.Data["_recording"] == true {
				name := str(c.In["deliveryChannelName"])
				if c.Get("DeliveryChannel", name) == nil {
					return nil, s2Err("NoSuchDeliveryChannelException", "Cannot find delivery channel with specified name '%s'.", name)
				}
				return map[string]any{"configSnapshotId": cfgUUID()}, nil
			}
		}
		return nil, s2Err("NoRunningConfigurationRecorderException", "Configuration recorder is turned off. Turn on configuration recorder.")
	})
	Override("config", "DescribePendingAggregationRequests", func(c *Call) (map[string]any, error) {
		return map[string]any{"PendingAggregationRequests": []any{}}, nil
	})
	Override("config", "GetDiscoveredResourceCounts", func(c *Call) (map[string]any, error) {
		return map[string]any{"resourceCounts": []any{}, "totalDiscoveredResources": 0}, nil
	})
}

// Aggregator reads: the aggregator must exist, and it has nothing to report, as no account sends it data here.
// ponytail: not filled from the rules and packs of the account itself.
func init() {
	for op, out := range map[string]map[string]any{
		"DescribeConfigurationAggregatorSourcesStatus":  {"AggregatedSourceStatusList": []any{}},
		"GetAggregateDiscoveredResourceCounts":          {"GroupedResourceCounts": []any{}, "TotalDiscoveredResources": 0},
		"GetAggregateConfigRuleComplianceSummary":       {"AggregateComplianceCounts": []any{}},
		"DescribeAggregateComplianceByConfigRules":      {"AggregateComplianceByConfigRules": []any{}},
		"GetAggregateComplianceDetailsByConfigRule":     {"AggregateEvaluationResults": []any{}},
		"DescribeAggregateComplianceByConformancePacks": {"AggregateComplianceByConformancePacks": []any{}},
		"GetAggregateConformancePackComplianceSummary":  {"AggregateConformancePackComplianceSummaries": []any{map[string]any{"ComplianceSummary": map[string]any{"CompliantConformancePackCount": 0, "NonCompliantConformancePackCount": 0}}}},
		"GetAggregateConformancePackComplianceDetails":  {"AggregateConformancePackComplianceDetails": []any{}},
	} {
		Override("config", op, func(c *Call) (map[string]any, error) {
			if c.Get("ConfigurationAggregator", str(c.In["ConfigurationAggregatorName"])) == nil {
				return nil, s2Err("NoSuchConfigurationAggregatorException", "The configuration aggregator does not exist. Check the configuration aggregator name and try again.")
			}
			return s2Clone(out), nil
		})
	}
	Override("config", "GetComplianceDetailsByResource", func(c *Call) (map[string]any, error) {
		var items []any
		for _, e := range c.List("Evaluation") {
			d := e.Data
			if str(d["ComplianceResourceId"]) == str(c.In["ResourceId"]) && str(d["ComplianceResourceType"]) == str(c.In["ResourceType"]) {
				items = append(items, map[string]any{
					"EvaluationResultIdentifier": map[string]any{
						"EvaluationResultQualifier": map[string]any{"ConfigRuleName": d["ConfigRuleName"], "ResourceType": d["ComplianceResourceType"], "ResourceId": d["ComplianceResourceId"]},
						"OrderingTimestamp":         d["OrderingTimestamp"]},
					"ComplianceType": d["ComplianceType"], "Annotation": d["Annotation"], "ResultToken": d["ResultToken"],
					"ResultRecordedTime": s2Time(e.Updated), "ConfigRuleInvokedTime": s2Time(e.Updated)})
			}
		}
		return map[string]any{"EvaluationResults": orEmpty(items)}, nil
	})
	Override("config", "DeleteEvaluationResults", func(c *Call) (map[string]any, error) {
		name := str(c.In["ConfigRuleName"])
		if c.Get("ConfigRule", name) == nil {
			return nil, s2Err("NoSuchConfigRuleException", "The ConfigRule '%s' provided in the request is invalid. Please check the configRule name.", name)
		}
		for _, e := range c.List("Evaluation") {
			if str(e.Data["ConfigRuleName"]) == name {
				c.Svc.Delete(c.Account, c.Region, "Evaluation", e.Key)
			}
		}
		return map[string]any{}, nil
	})
	Override("config", "ListTagsForResource", func(c *Call) (map[string]any, error) {
		ts := c.targets()
		if len(ts) == 0 {
			return nil, c.NotFound("resource not found")
		}
		var tags []any
		for _, k := range core.SortedKeys(ts[0].Tags) {
			tags = append(tags, map[string]any{"Key": k, "Value": ts[0].Tags[k]})
		}
		return map[string]any{"Tags": orEmpty(tags)}, nil
	})
}

// Compliance summaries are counted from the evaluations kept for the rules.
func init() {
	counts := func(compliant, non int) map[string]any {
		return map[string]any{"ComplianceSummaryTimestamp": s2Time(time.Now()),
			"CompliantResourceCount":    map[string]any{"CapExceeded": false, "CappedCount": compliant},
			"NonCompliantResourceCount": map[string]any{"CapExceeded": false, "CappedCount": non}}
	}
	Override("config", "GetComplianceSummaryByConfigRule", func(c *Call) (map[string]any, error) {
		evals := c.List("Evaluation")
		ok, bad := 0, 0
		for _, r := range c.List("ConfigRule") {
			switch cfgRuleCompliance(evals, r.Name) {
			case "COMPLIANT":
				ok++
			case "NON_COMPLIANT":
				bad++
			}
		}
		return map[string]any{"ComplianceSummary": counts(ok, bad)}, nil
	})
	Override("config", "GetComplianceSummaryByResourceType", func(c *Call) (map[string]any, error) {
		per := map[string]map[string]string{} // type -> resource -> worst result
		for _, e := range c.List("Evaluation") {
			t, id := str(e.Data["ComplianceResourceType"]), str(e.Data["ComplianceResourceId"])
			if per[t] == nil {
				per[t] = map[string]string{}
			}
			if ct := str(e.Data["ComplianceType"]); per[t][id] != "NON_COMPLIANT" && (ct == "COMPLIANT" || ct == "NON_COMPLIANT") {
				per[t][id] = ct
			}
		}
		types := s2Names(c.In["ResourceTypes"])
		if len(types) == 0 {
			types = core.SortedKeys(per)
		}
		var items []any
		for _, t := range types {
			ok, bad := 0, 0
			for _, ct := range per[t] {
				if ct == "COMPLIANT" {
					ok++
				} else {
					bad++
				}
			}
			items = append(items, map[string]any{"ResourceType": t, "ComplianceSummary": counts(ok, bad)})
		}
		return map[string]any{"ComplianceSummariesByResourceType": orEmpty(items)}, nil
	})
}

func init() {
	Override("config", "DescribeComplianceByResource", func(c *Call) (map[string]any, error) {
		per := map[[2]string]string{} // (type, id) -> worst result
		for _, e := range c.List("Evaluation") {
			k := [2]string{str(e.Data["ComplianceResourceType"]), str(e.Data["ComplianceResourceId"])}
			if ct := str(e.Data["ComplianceType"]); per[k] != "NON_COMPLIANT" && (ct == "COMPLIANT" || ct == "NON_COMPLIANT") {
				per[k] = ct
			}
		}
		if t, id := str(c.In["ResourceType"]), str(c.In["ResourceId"]); t != "" && id != "" {
			if per[[2]string{t, id}] == "" {
				per[[2]string{t, id}] = "INSUFFICIENT_DATA"
			}
		}
		want := s2Names(c.In["ComplianceTypes"])
		var items []any
		for k, ct := range per {
			if t := str(c.In["ResourceType"]); t != "" && t != k[0] || str(c.In["ResourceId"]) != "" && str(c.In["ResourceId"]) != k[1] {
				continue
			}
			if len(want) == 0 || slices.Contains(want, ct) {
				items = append(items, map[string]any{"ResourceType": k[0], "ResourceId": k[1], "Compliance": map[string]any{"ComplianceType": ct}})
			}
		}
		return map[string]any{"ComplianceByResources": orEmpty(items)}, nil
	})
}
