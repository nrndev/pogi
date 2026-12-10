package generic

import (
	"regexp"
	"slices"
	"strings"
	"time"
)

// AWS Config: recorders, delivery channels, rules and evaluations keep the behaviour clients rely on.
// The recorder and the channel are structures inside the Put call (so the engine cannot name them),
// recording has a status, and evaluations round-trip from PutEvaluations to GetComplianceDetailsByConfigRule.
//
// ponytail: a conformance pack is stored, but its template is not expanded into rules;
// a custom rule is never invoked, evaluations come from PutEvaluations/PutExternalEvaluation
// (the result token is the rule's name or ARN).
func init() {
	Override("config", "PutConfigurationRecorder", func(c *Call) (map[string]any, error) {
		rec := s2Clone(s2Map(c.In["ConfigurationRecorder"]))
		name := str(rec["name"])
		if name == "" {
			name = "default"
			rec["name"] = name
		}
		if others := c.List("ConfigurationRecorder"); len(others) > 0 && others[0].Name != name {
			return nil, s2Err("MaxNumberOfConfigurationRecordersExceededException", "Failed to put configuration recorder '%s' because the maximum number of configuration recorders: 1 is reached.", name)
		}
		g := s2Map(rec["recordingGroup"])
		if rec["recordingGroup"] == nil {
			g = map[string]any{"allSupported": true, "includeGlobalResourceTypes": false}
		}
		// AWS fills in the rest of the group: how it records, and the lists that are empty.
		strategy := "INCLUSION_BY_RESOURCE_TYPES"
		if g["allSupported"] == true {
			strategy = "ALL_SUPPORTED_RESOURCE_TYPES"
		} else if len(s2Map(g["exclusionByResourceTypes"])) > 0 {
			strategy = "EXCLUSION_BY_RESOURCE_TYPES"
		}
		if g["recordingStrategy"] == nil {
			g["recordingStrategy"] = map[string]any{"useOnly": strategy}
		}
		if g["exclusionByResourceTypes"] == nil {
			g["exclusionByResourceTypes"] = map[string]any{"resourceTypes": []any{}}
		}
		if g["resourceTypes"] == nil {
			g["resourceTypes"] = []any{}
		}
		if g["includeGlobalResourceTypes"] == nil {
			g["includeGlobalResourceTypes"] = false
		}
		rec["recordingGroup"], rec["recordingScope"] = g, "PAID"
		if rec["recordingMode"] == nil {
			rec["recordingMode"] = map[string]any{"recordingFrequency": "CONTINUOUS", "recordingModeOverrides": []any{}}
		}
		arn := str(rec["arn"])
		if old := c.Get("ConfigurationRecorder", name); old != nil {
			arn = old.ARN
		} else if arn == "" {
			arn = c.arnOf("configuration-recorder/"+name+"/"+randHex(10), nil)
		}
		rec["arn"] = arn
		c.Res = s2Store(c, "ConfigurationRecorder", name, name, arn, rec)
		s2Tags(c, c.Res)
		return map[string]any{}, nil
	})
	Override("config", "DescribeConfigurationRecorders", func(c *Call) (map[string]any, error) {
		rs, err := cfgPick(c, "ConfigurationRecorder", "ConfigurationRecorderNames", "NoSuchConfigurationRecorderException", "The name of the configuration recorder you entered cannot be found. Verify the configuration recorder name, and try again.")
		if err != nil {
			return nil, err
		}
		var out []any
		for _, r := range rs {
			out = append(out, r.Data)
		}
		return map[string]any{"ConfigurationRecorders": orEmpty(out)}, nil
	})
	Override("config", "ListConfigurationRecorders", func(c *Call) (map[string]any, error) {
		scope := map[string]bool{}
		for _, f := range asList(c.In["Filters"]) {
			if str(s2Map(f)["filterName"]) == "recordingScope" {
				for _, v := range s2Names(s2Map(f)["filterValue"]) {
					scope[v] = true
				}
			}
		}
		var out []any
		for _, r := range append(c.List("ConfigurationRecorder"), c.List("ServiceLinkedRecorder")...) {
			if len(scope) == 0 || scope[str(r.Data["recordingScope"])] {
				m := map[string]any{"arn": r.ARN, "name": r.Name, "recordingScope": r.Data["recordingScope"]}
				if sp := r.Data["servicePrincipal"]; sp != nil {
					m["servicePrincipal"] = sp
				}
				out = append(out, m)
			}
		}
		return map[string]any{"ConfigurationRecorderSummaries": orEmpty(out)}, nil
	})
	// Resource types are added to, and taken from, a recorder that records chosen types.
	for _, op := range []string{"AssociateResourceTypes", "DisassociateResourceTypes"} {
		Override("config", op, func(c *Call) (map[string]any, error) {
			var rec *Resource
			for _, r := range c.List("ConfigurationRecorder") {
				if r.ARN == str(c.In["ConfigurationRecorderArn"]) {
					rec = r
				}
			}
			if rec == nil {
				return nil, s2Err("NoSuchConfigurationRecorderException", "The name of the configuration recorder you entered cannot be found. Verify the configuration recorder name, and try again.")
			}
			valid := map[string]bool{}
			for _, t := range c.m.shapes["ResourceType"].Enum {
				valid[t] = true
			}
			g := s2Map(rec.Data["recordingGroup"])
			types := s2Names(g["resourceTypes"])
			for _, t := range s2Names(c.In["ResourceTypes"]) {
				if !valid[t] {
					return nil, s2Err("ValidationException", "The resource type you specified is not supported by AWS Config. Verify the resource type, and try again.")
				}
				has := slices.Contains(types, t)
				if op == "AssociateResourceTypes" && !has {
					types = append(types, t)
				} else if op == "DisassociateResourceTypes" {
					types = slices.DeleteFunc(types, func(x string) bool { return x == t })
				}
			}
			g["resourceTypes"] = orEmpty(cfgAny(types))
			c.Put(rec)
			return map[string]any{"ConfigurationRecorder": rec.Data}, nil
		})
	}
	// Service-linked recorders belong to an AWS service. Only a few services have one.
	slr := map[string]bool{"observabilityadmin.amazonaws.com": true, "telemetry-enablement.observabilityadmin.amazonaws.com": true}
	noPrincipal := func() error {
		return s2Err("ValidationException", "The service principal of the configuration recorder you entered cannot be found. Verify the configuration recorder service principal, and try again.")
	}
	Override("config", "PutServiceLinkedConfigurationRecorder", func(c *Call) (map[string]any, error) {
		sp := str(c.In["ServicePrincipal"])
		if !slr[sp] {
			return nil, noPrincipal()
		}
		if c.Get("ServiceLinkedRecorder", sp) != nil {
			return nil, c.Err("ConflictException", "A service-linked configuration recorder with the specified service principal already exists.")
		}
		name := "slcr-" + randHex(17)
		arn := c.arnOf("service-linked-configuration-recorder/"+name, nil)
		c.Res = s2Store(c, "ServiceLinkedRecorder", sp, name, arn, map[string]any{"arn": arn, "name": name, "servicePrincipal": sp, "recordingScope": "INTERNAL"})
		s2Tags(c, c.Res)
		return map[string]any{"Arn": arn, "Name": name}, nil
	})
	Override("config", "DeleteServiceLinkedConfigurationRecorder", func(c *Call) (map[string]any, error) {
		sp := str(c.In["ServicePrincipal"])
		if !slr[sp] {
			return nil, noPrincipal()
		}
		r := c.Get("ServiceLinkedRecorder", sp)
		if r == nil {
			return nil, s2Err("NoSuchConfigurationRecorderException", "Configuration recorder (AccountId: %s, Service Principal: %s) cannot be found", c.Account, sp)
		}
		c.Svc.Delete(c.Account, c.Region, "ServiceLinkedRecorder", sp)
		return map[string]any{"Arn": r.ARN, "Name": r.Name}, nil
	})
	Override("config", "DescribeConfigurationRecorderStatus", func(c *Call) (map[string]any, error) {
		rs, err := cfgPick(c, "ConfigurationRecorder", "ConfigurationRecorderNames", "NoSuchConfigurationRecorderException", "The name of the configuration recorder you entered cannot be found. Verify the configuration recorder name, and try again.")
		if err != nil {
			return nil, err
		}
		var out []any
		for _, r := range rs {
			st := map[string]any{"arn": r.ARN, "name": r.Name, "recording": r.Data["_recording"] == true}
			for k, from := range map[string]string{"lastStartTime": "_start", "lastStopTime": "_stop", "lastStatusChangeTime": "_change"} {
				if v := r.Data[from]; v != nil {
					st[k] = v
				}
			}
			if r.Data["_start"] != nil {
				st["lastStatus"] = "Success"
			}
			out = append(out, st)
		}
		return map[string]any{"ConfigurationRecordersStatus": orEmpty(out)}, nil
	})
	for op, on := range map[string]bool{"StartConfigurationRecorder": true, "StopConfigurationRecorder": false} {
		Override("config", op, func(c *Call) (map[string]any, error) {
			name := str(c.In["ConfigurationRecorderName"])
			r := c.Get("ConfigurationRecorder", name)
			if r == nil {
				return nil, s2Err("NoSuchConfigurationRecorderException", "The name of the configuration recorder you entered cannot be found. Verify the configuration recorder name, and try again.")
			}
			if on && len(c.List("DeliveryChannel")) == 0 {
				return nil, s2Err("NoAvailableDeliveryChannelException", "Delivery channel is not available to start configuration recorder.")
			}
			now := s2Time(time.Now())
			r.Data["_recording"], r.Data["_change"] = on, now
			if on {
				r.Data["_start"] = now
			} else {
				r.Data["_stop"] = now
			}
			c.Put(r)
			return map[string]any{}, nil
		})
	}
	Override("config", "DeleteConfigurationRecorder", func(c *Call) (map[string]any, error) {
		name := str(c.In["ConfigurationRecorderName"])
		if !c.Svc.Delete(c.Account, c.Region, "ConfigurationRecorder", name) {
			return nil, s2Err("NoSuchConfigurationRecorderException", "The name of the configuration recorder you entered cannot be found. Verify the configuration recorder name, and try again.")
		}
		return map[string]any{}, nil
	})

	Override("config", "PutDeliveryChannel", func(c *Call) (map[string]any, error) {
		ch := s2Clone(s2Map(c.In["DeliveryChannel"]))
		name := str(ch["name"])
		if name == "" {
			name = "default"
			ch["name"] = name
		}
		if !cfgChannelName.MatchString(name) {
			return nil, s2Err("InvalidDeliveryChannelNameException", "The delivery channel name '%s' is not valid, only  lower case and upper case alphanumerics, underscores, and hyphens are allowed.", name)
		}
		if a := str(ch["snsTopicARN"]); a != "" && !strings.HasPrefix(a, "arn:") {
			return nil, s2Err("InvalidSNSTopicARNException", "The sns topic arn '%s' is not valid.", a)
		}
		if a := str(ch["s3KmsKeyArn"]); a != "" && !cfgKmsArn.MatchString(a) {
			return nil, s2Err("InvalidS3KmsKeyArnException", "The arn '%s' is not a valid kms key or alias arn.", a)
		}
		if others := c.List("DeliveryChannel"); len(others) > 0 && others[0].Name != name {
			return nil, s2Err("MaxNumberOfDeliveryChannelsExceededException", "Failed to put delivery channel '%s' because the maximum number of delivery channels: 1 is reached.", name)
		}
		if len(c.List("ConfigurationRecorder")) == 0 {
			return nil, s2Err("NoAvailableConfigurationRecorderException", "Configuration recorder is not available to put delivery channel.")
		}
		if str(ch["s3BucketName"]) == "" {
			return nil, s2Err("InvalidDeliveryChannelNameException", "The s3BucketName is required.")
		}
		if h := c.Hub(); h != nil && !costBucketExists(h, c.Account, c.Region, str(ch["s3BucketName"])) {
			role := ""
			if rs := c.List("ConfigurationRecorder"); len(rs) > 0 {
				role = str(rs[0].Data["roleARN"])
			}
			return nil, s2Err("InsufficientDeliveryPolicyException", "Insufficient delivery policy to s3 bucket: %s, unable to assume role: %s.", str(ch["s3BucketName"]), role)
		}
		s2Store(c, "DeliveryChannel", name, name, "", ch)
		return map[string]any{}, nil
	})
	Override("config", "DescribeDeliveryChannels", func(c *Call) (map[string]any, error) {
		rs, err := cfgPick(c, "DeliveryChannel", "DeliveryChannelNames", "NoSuchDeliveryChannelException", "Cannot find delivery channel with specified name '%s'.")
		if err != nil {
			return nil, err
		}
		var out []any
		for _, r := range rs {
			out = append(out, r.Data)
		}
		return map[string]any{"DeliveryChannels": orEmpty(out)}, nil
	})
	Override("config", "DescribeDeliveryChannelStatus", func(c *Call) (map[string]any, error) {
		rs, err := cfgPick(c, "DeliveryChannel", "DeliveryChannelNames", "NoSuchDeliveryChannelException", "Cannot find delivery channel with specified name '%s'.")
		if err != nil {
			return nil, err
		}
		var out []any
		for _, r := range rs {
			out = append(out, map[string]any{"name": r.Name,
				"configHistoryDeliveryInfo":  map[string]any{"lastStatus": "SUCCESS"},
				"configSnapshotDeliveryInfo": map[string]any{"lastStatus": "SUCCESS"},
				"configStreamDeliveryInfo":   map[string]any{"lastStatus": "Not_Applicable"}})
		}
		return map[string]any{"DeliveryChannelsStatus": orEmpty(out)}, nil
	})
	Override("config", "DeleteDeliveryChannel", func(c *Call) (map[string]any, error) {
		name := str(c.In["DeliveryChannelName"])
		if c.Get("DeliveryChannel", name) == nil {
			return nil, s2Err("NoSuchDeliveryChannelException", "Cannot find delivery channel with specified name '%s'.", name)
		}
		for _, r := range c.List("ConfigurationRecorder") {
			if r.Data["_recording"] == true {
				return nil, s2Err("LastDeliveryChannelDeleteFailedException", "Failed to delete last specified delivery channel with name '%s', because there,"+
					" is a running configuration recorder.", name)
			}
		}
		c.Svc.Delete(c.Account, c.Region, "DeliveryChannel", name)
		return map[string]any{}, nil
	})

	Override("config", "PutConfigRule", func(c *Call) (map[string]any, error) {
		rule := s2Clone(s2Map(c.In["ConfigRule"]))
		name := str(rule["ConfigRuleName"])
		if name == "" {
			return nil, s2Err("InvalidParameterValueException", "ConfigRuleName is required.")
		}
		if owner := str(s2Map(rule["Source"])["Owner"]); owner == "AWS" && str(s2Map(rule["Source"])["SourceIdentifier"]) == "" {
			return nil, s2Err("InvalidParameterValueException", "SourceIdentifier is required for an AWS managed rule.")
		} else if owner == "AWS" && str(s2Map(rule["Source"])["SourceIdentifier"]) == cfgProcessCheck {
			return nil, s2Err("InvalidParameterValueException", "The sourceIdentifier %s is invalid. Please refer to the documentation for a list of valid sourceIdentifiers that can be used when AWS is the Owner.", cfgProcessCheck)
		}
		if len(c.List("ConfigurationRecorder")) == 0 {
			return nil, s2Err("NoAvailableConfigurationRecorderException", "You must create a configuration recorder before you can create or update a Config rule.")
		}
		if rule["EvaluationModes"] == nil {
			rule["EvaluationModes"] = []any{map[string]any{"Mode": "DETECTIVE"}}
		}
		rule["RuleEvaluationVisibility"] = "EXTERNAL"
		id, arn := "config-rule-"+randHex(6), ""
		if old := c.Get("ConfigRule", name); old != nil {
			id, arn = str(old.Data["ConfigRuleId"]), old.ARN
		} else {
			arn = c.arnOf("config-rule/"+id, nil)
		}
		rule["ConfigRuleId"], rule["ConfigRuleArn"], rule["ConfigRuleState"] = id, arn, "ACTIVE"
		c.Res = s2Store(c, "ConfigRule", name, name, arn, rule)
		s2Tags(c, c.Res)
		return map[string]any{}, nil
	})
	Override("config", "DescribeConfigRules", func(c *Call) (map[string]any, error) {
		rs, err := cfgPick(c, "ConfigRule", "ConfigRuleNames", "NoSuchConfigRuleException", "One or more ConfigRules provided in the request are invalid. Please check the configRule names.")
		if err != nil {
			return nil, err
		}
		var items []any
		for _, r := range rs {
			d := s2Clone(r.Data)
			if cp := s2Map(s2Map(d["Source"])["CustomPolicyDetails"]); len(cp) > 0 {
				cp["PolicyText"] = "" // Describe leaves the policy out; GetCustomRulePolicy has it
			}
			items = append(items, d)
		}
		page, next, ok := s2Page(items, nil, str(c.In["NextToken"]))
		if !ok {
			return nil, s2Err("InvalidNextTokenException", "The nextToken provided is invalid")
		}
		out := map[string]any{"ConfigRules": orEmpty(page)}
		if next != "" {
			out["NextToken"] = next
		}
		return out, nil
	})
	Override("config", "DeleteConfigRule", func(c *Call) (map[string]any, error) {
		name := str(c.In["ConfigRuleName"])
		if c.Get("RemediationConfiguration", name) != nil {
			return nil, s2Err("ResourceInUseException", "The rule %s currently has a RemediationConfiguration. Please delete the RemediationConfiguration and try again.", name)
		}
		if !c.Svc.Delete(c.Account, c.Region, "ConfigRule", name) {
			return nil, s2Err("NoSuchConfigRuleException", "The ConfigRule '%s' provided in the request is invalid. Please check the configRule name.", name)
		}
		for _, e := range c.List("Evaluation") { // its results go with it
			if str(e.Data["ConfigRuleName"]) == name {
				c.Svc.Delete(c.Account, c.Region, "Evaluation", e.Key)
			}
		}
		return map[string]any{}, nil
	})
	Override("config", "StartConfigRulesEvaluation", func(c *Call) (map[string]any, error) {
		names := s2Names(c.In["ConfigRuleNames"])
		for _, n := range names {
			if c.Get("ConfigRule", n) == nil {
				return nil, s2Err("NoSuchConfigRuleException", "The ConfigRule '%s' provided in the request is invalid. Please check the configRule name.", n)
			}
		}
		for _, n := range names {
			r := c.Get("ConfigRule", n)
			r.Data["_eval"] = true
			c.Put(r)
		}
		return map[string]any{}, nil
	})
	Override("config", "DescribeConfigRuleEvaluationStatus", func(c *Call) (map[string]any, error) {
		rs, err := cfgPick(c, "ConfigRule", "ConfigRuleNames", "NoSuchConfigRuleException", "One or more ConfigRules provided in the request are invalid. Please check the configRule names.")
		if err != nil {
			return nil, err
		}
		var out []any
		for _, r := range rs {
			st := map[string]any{"ConfigRuleName": r.Name, "ConfigRuleArn": r.ARN, "ConfigRuleId": r.Data["ConfigRuleId"],
				"FirstActivatedTime": s2Time(r.Created), "FirstEvaluationStarted": r.Data["_eval"] == true}
			if r.Data["_eval"] == true {
				st["LastSuccessfulEvaluationTime"], st["LastSuccessfulInvocationTime"] = s2Time(r.Updated), s2Time(r.Updated)
			}
			out = append(out, st)
		}
		return map[string]any{"ConfigRulesEvaluationStatus": orEmpty(out)}, nil
	})

	Override("config", "PutEvaluations", func(c *Call) (map[string]any, error) {
		token := str(c.In["ResultToken"])
		var rule *Resource
		for _, r := range c.List("ConfigRule") {
			if r.Name == token || r.ARN == token {
				rule = r
			}
		}
		if rule == nil {
			return nil, s2Err("InvalidResultTokenException", "Result Token provided is invalid")
		}
		failed := []any{}
		for _, e := range asList(c.In["Evaluations"]) {
			ev := s2Map(e)
			if ct := str(ev["ComplianceType"]); !slices.Contains([]string{"COMPLIANT", "NON_COMPLIANT", "NOT_APPLICABLE"}, ct) {
				return nil, s2Err("InvalidParameterValueException", "Invalid compliance type '%s' in an evaluation: use COMPLIANT, NON_COMPLIANT or NOT_APPLICABLE.", ct)
			}
			if c.In["TestMode"] != true {
				cfgEvaluate(c, rule.Name, ev, token)
			}
		}
		return map[string]any{"FailedEvaluations": failed}, nil
	})
	Override("config", "PutExternalEvaluation", func(c *Call) (map[string]any, error) {
		name := str(c.In["ConfigRuleName"])
		if c.Get("ConfigRule", name) == nil {
			return nil, s2Err("NoSuchConfigRuleException", "The ConfigRule '%s' provided in the request is invalid. Please check the configRule name.", name)
		}
		if str(s2Map(c.Get("ConfigRule", name).Data["Source"])["SourceIdentifier"]) != cfgProcessCheck {
			return nil, s2Err("InvalidParameterValueException", "This API can only be applied to rules with sourceIdentifier as %s.", cfgProcessCheck)
		}
		cfgEvaluate(c, name, s2Map(c.In["ExternalEvaluation"]), "")
		return map[string]any{}, nil
	})
	Override("config", "GetComplianceDetailsByConfigRule", func(c *Call) (map[string]any, error) {
		name := str(c.In["ConfigRuleName"])
		if c.Get("ConfigRule", name) == nil {
			return nil, s2Err("NoSuchConfigRuleException", "The ConfigRule '%s' provided in the request is invalid. Please check the configRule name.", name)
		}
		want := s2Names(c.In["ComplianceTypes"])
		var items []any
		for _, e := range c.List("Evaluation") {
			if str(e.Data["ConfigRuleName"]) == name && (len(want) == 0 || slices.Contains(want, str(e.Data["ComplianceType"]))) {
				items = append(items, map[string]any{
					"EvaluationResultIdentifier": map[string]any{
						"EvaluationResultQualifier": map[string]any{"ConfigRuleName": name, "ResourceType": e.Data["ComplianceResourceType"], "ResourceId": e.Data["ComplianceResourceId"]},
						"OrderingTimestamp":         e.Data["OrderingTimestamp"]},
					"ComplianceType": e.Data["ComplianceType"], "Annotation": e.Data["Annotation"], "ResultToken": e.Data["ResultToken"],
					"ResultRecordedTime": s2Time(e.Updated), "ConfigRuleInvokedTime": s2Time(e.Updated)})
			}
		}
		page, next, ok := s2Page(items, c.In["Limit"], str(c.In["NextToken"]))
		if !ok {
			return nil, s2Err("InvalidNextTokenException", "The nextToken provided is invalid")
		}
		out := map[string]any{"EvaluationResults": orEmpty(page)}
		if next != "" {
			out["NextToken"] = next
		}
		return out, nil
	})
	Override("config", "DescribeComplianceByConfigRule", func(c *Call) (map[string]any, error) {
		rs, err := cfgPick(c, "ConfigRule", "ConfigRuleNames", "NoSuchConfigRuleException", "One or more ConfigRules provided in the request are invalid. Please check the configRule names.")
		if err != nil {
			return nil, err
		}
		want := s2Names(c.In["ComplianceTypes"])
		evals := c.List("Evaluation")
		var out []any
		for _, r := range rs {
			ct, n := "INSUFFICIENT_DATA", 0.0
			for _, e := range evals {
				if str(e.Data["ConfigRuleName"]) != r.Name {
					continue
				}
				switch str(e.Data["ComplianceType"]) {
				case "NON_COMPLIANT":
					ct, n = "NON_COMPLIANT", n+1
				case "COMPLIANT":
					if ct != "NON_COMPLIANT" {
						ct = "COMPLIANT"
					}
				}
			}
			if len(want) == 0 || slices.Contains(want, ct) {
				out = append(out, map[string]any{"ConfigRuleName": r.Name, "Compliance": map[string]any{"ComplianceType": ct,
					"ComplianceContributorCount": map[string]any{"CappedCount": n, "CapExceeded": false}}})
			}
		}
		return map[string]any{"ComplianceByConfigRules": orEmpty(out)}, nil
	})
}

var (
	cfgChannelName = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	cfgKmsArn      = regexp.MustCompile(`^arn:[a-z-]+:kms:[a-z0-9-]+:\d{12}:(key|alias)/.+$`)
)

const cfgProcessCheck = "AWS_CONFIG_PROCESS_CHECK"

// cfgPick returns the resources of a type, or those named by a list member of the request;
// a name that does not exist is the type's NoSuch exception.
func cfgPick(c *Call, typ, member, code, msg string) ([]*Resource, error) {
	names := s2Names(c.In[member])
	if len(names) == 0 {
		return c.List(typ), nil
	}
	var out []*Resource
	for _, n := range names {
		r := c.Get(typ, n)
		if r == nil {
			return nil, s2Err(code, "%s", strings.ReplaceAll(msg, "%s", n))
		}
		out = append(out, r)
	}
	return out, nil
}

// cfgEvaluate records the latest evaluation of a resource by a rule.
func cfgEvaluate(c *Call, rule string, ev map[string]any, token string) {
	ev = s2Clone(ev)
	if ts, ok := normTime(ev["OrderingTimestamp"]); ok {
		ev["OrderingTimestamp"] = ts
	}
	ev["ConfigRuleName"], ev["ResultToken"] = rule, token
	key := rule + "/" + str(ev["ComplianceResourceType"]) + "/" + str(ev["ComplianceResourceId"])
	s2Store(c, "Evaluation", key, key, "", ev)
}

// cfgAny turns a list of strings into a list of values.
func cfgAny(l []string) []any {
	out := make([]any, len(l))
	for i, v := range l {
		out[i] = v
	}
	return out
}

// orEmpty is a list that encodes as [] rather than being left out.
func orEmpty(l []any) []any {
	if l == nil {
		return []any{}
	}
	return l
}

func init() {
	modelPatches["config"] = func(m *model) {
		m.addMember("ConformancePackDetail", "Type", "String")
		m.addMember("ConformancePackStatusDetail", "Type", "String")
		m.addMember("ConfigRule", "RuleEvaluationVisibility", "String")
	}
}
