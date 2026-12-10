package generic

import (
	"regexp"
	"strings"
)

// Stored queries, retention configuration and the errors of the tag calls.
func init() {
	// A tag call on an ARN that does not exist names the ARN and the account.
	errText["config"] = func(c *Call, dup bool) error {
		if strings.Contains(c.Op, "Aggregator") && !dup {
			return s2Err("NoSuchConfigurationAggregatorException", "The configuration aggregator does not exist. Check the configuration aggregator name and try again.")
		}
		if dup || !strings.Contains(c.Op, "Tag") && !strings.Contains(c.Op, "Untag") {
			return nil
		}
		return s2Err("ResourceNotFoundException", "Resource %s does not exist for account %s", str(c.In["ResourceArn"]), c.Account)
	}

	queryGone := func(n string) error {
		return s2Err("ResourceNotFoundException", "The query '%s' provided in the request is invalid. Please check the query name.", n)
	}
	Override("config", "PutStoredQuery", func(c *Call) (map[string]any, error) {
		q := s2Clone(s2Map(c.In["StoredQuery"]))
		name := str(q["QueryName"])
		id, arn := "query-"+strings.ToLower(randHex(16)), ""
		if old := c.Get("StoredQuery", name); old != nil {
			id, arn = str(old.Data["QueryId"]), old.ARN
		} else {
			arn = c.arnOf("stored-query/"+name+"/"+id, nil)
		}
		q["QueryId"], q["QueryArn"] = id, arn
		c.Res = s2Store(c, "StoredQuery", name, name, arn, q)
		s2Tags(c, c.Res)
		return map[string]any{"QueryArn": arn}, nil
	})
	Override("config", "GetStoredQuery", func(c *Call) (map[string]any, error) {
		name := str(c.In["QueryName"])
		r := c.Get("StoredQuery", name)
		if r == nil {
			return nil, queryGone(name)
		}
		return map[string]any{"StoredQuery": r.Data}, nil
	})
	Override("config", "DeleteStoredQuery", func(c *Call) (map[string]any, error) {
		name := str(c.In["QueryName"])
		if !c.Svc.Delete(c.Account, c.Region, "StoredQuery", name) {
			return nil, queryGone(name)
		}
		return map[string]any{}, nil
	})
	Override("config", "ListStoredQueries", func(c *Call) (map[string]any, error) {
		var items []any
		for _, r := range c.List("StoredQuery") {
			m := map[string]any{"QueryId": r.Data["QueryId"], "QueryArn": r.ARN, "QueryName": r.Name}
			if d := r.Data["Description"]; d != nil {
				m["Description"] = d
			}
			items = append(items, m)
		}
		page, next, ok := s2Page(items, c.In["MaxResults"], str(c.In["NextToken"]))
		if !ok {
			return nil, s2Err("InvalidNextTokenException", "The nextToken provided is invalid")
		}
		out := map[string]any{"StoredQueryMetadata": orEmpty(page)}
		if next != "" {
			out["NextToken"] = next
		}
		return out, nil
	})

	// There is one retention configuration, and it is named "default".
	noRetention := func(n string) error {
		return s2Err("NoSuchRetentionConfigurationException", "Cannot find retention configuration with specified name '%s'.", n)
	}
	Override("config", "PutRetentionConfiguration", func(c *Call) (map[string]any, error) {
		d := map[string]any{"Name": "default", "RetentionPeriodInDays": c.In["RetentionPeriodInDays"]}
		s2Store(c, "RetentionConfiguration", "default", "default", "", d)
		return map[string]any{"RetentionConfiguration": d}, nil
	})
	Override("config", "DescribeRetentionConfigurations", func(c *Call) (map[string]any, error) {
		rs, err := cfgPick(c, "RetentionConfiguration", "RetentionConfigurationNames", "NoSuchRetentionConfigurationException", "Cannot find retention configuration with specified name '%s'.")
		if err != nil {
			return nil, err
		}
		var items []any
		for _, r := range rs {
			items = append(items, r.Data)
		}
		page, next, ok := s2Page(items, c.In["Limit"], str(c.In["NextToken"]))
		if !ok {
			return nil, s2Err("InvalidNextTokenException", "The nextToken provided is invalid")
		}
		out := map[string]any{"RetentionConfigurations": orEmpty(page)}
		if next != "" {
			out["NextToken"] = next
		}
		return out, nil
	})
	Override("config", "DeleteRetentionConfiguration", func(c *Call) (map[string]any, error) {
		name := str(c.In["RetentionConfigurationName"])
		if !c.Svc.Delete(c.Account, c.Region, "RetentionConfiguration", name) {
			return nil, noRetention(name)
		}
		return map[string]any{}, nil
	})
}

// Connectors (Azure only) and third-party recorders. A connector needs Azure AD to verify its tenant, so none
// can be made; AWS knows no principal for a third-party recorder here, so every put is refused as it refuses an
// unknown service principal.
var (
	cfgPrincipal = regexp.MustCompile(`^[\w+=,.@-]+$`)
	cfgAggName   = regexp.MustCompile(`^[\w-]+$`)
)

var cfgGUID = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

func init() {
	badArn := func() error { return s2Err("ValidationException", "The connector ARN provided is not valid.") }
	Override("config", "PutConnector", func(c *Call) (map[string]any, error) {
		az := s2Map(s2Map(c.In["ConnectorConfiguration"])["azure"])
		if len(az) == 0 {
			return nil, s2Err("ValidationException", "ConnectorConfiguration must contain at least one provider")
		}
		if !cfgGUID.MatchString(str(az["tenantIdentifier"])) {
			return nil, s2Err("ValidationException", "Invalid tenant identifier")
		}
		if !cfgGUID.MatchString(str(az["clientIdentifier"])) {
			return nil, s2Err("ValidationException", "Invalid client identifier")
		}
		// AWS checks the tenant with Azure AD, and pogi has no Azure AD to ask: no connector can be made.
		return nil, s2Err("ValidationException", "Unable to verify Azure credentials for the provided tenant configuration.")
	})
	Override("config", "GetConnector", func(c *Call) (map[string]any, error) { return nil, badArn() })
	Override("config", "DeleteConnector", func(c *Call) (map[string]any, error) { return nil, badArn() })
	Override("config", "ListConnectors", func(c *Call) (map[string]any, error) {
		return map[string]any{"ConnectorSummaries": []any{}}, nil
	})
	Override("config", "PutThirdPartyServiceLinkedConfigurationRecorder", func(c *Call) (map[string]any, error) {
		if !cfgPrincipal.MatchString(str(c.In["ServicePrincipal"])) {
			return nil, s2Err("ValidationException", "1 validation error detected: Value at 'servicePrincipal' failed to satisfy constraint: Member must satisfy regular expression pattern: [\\w+=,.@-]+")
		}
		return nil, s2Err("ValidationException", "The service principal of the configuration recorder you entered cannot be found. Verify the configuration recorder service principal, and try again.")
	})
}

// An aggregator takes accounts or an organization, and either all regions or a list of them.
func init() {
	// TagResource takes at most 128 characters for a key and 256 for a value, no aws: keys and no repeated key.
	Override("config", "TagResource", func(c *Call) (map[string]any, error) {
		seen := map[string]bool{}
		for i, t := range asList(c.In["Tags"]) {
			k, v := str(s2Map(t)["Key"]), str(s2Map(t)["Value"])
			switch {
			case len([]rune(k)) > 128:
				return nil, s2Err("ValidationException", "1 validation error detected: Value '%s' at 'tags.%d.member.key' failed to satisfy constraint: Member must have length less than or equal to 128", k, i+1)
			case len([]rune(v)) > 256:
				return nil, s2Err("ValidationException", "1 validation error detected: Value '%s' at 'tags.%d.member.value' failed to satisfy constraint: Member must have length less than or equal to 256", v, i+1)
			case strings.HasPrefix(strings.ToLower(k), "aws:"):
				return nil, s2Err("ValidationException", "One or more parameter value is invalid")
			case seen[k]:
				return nil, s2Err("ValidationException", "Duplicate tags exists in tags list")
			}
			seen[k] = true
		}
		return c.Default()
	})
	Override("config", "PutConfigurationAggregator", func(c *Call) (map[string]any, error) {
		if n := str(c.In["ConfigurationAggregatorName"]); !cfgAggName.MatchString(n) {
			return nil, s2Err("ValidationException", "1 validation error detected: Value '%s' at 'configurationAggregatorName' failed to satisfy constraint: Member must satisfy regular expression pattern: [\\w\\-]+", n)
		}
		acct, org := asList(c.In["AccountAggregationSources"]), s2Map(c.In["OrganizationAggregationSource"])
		if len(acct) > 0 && len(org) > 0 {
			return nil, s2Err("InvalidParameterValueException", "The configuration aggregator cannot be created because your request contains both the AccountAggregationSource and the OrganizationAggregationSource. Include only one aggregation source and try again.")
		}
		srcs := []map[string]any{}
		for _, a := range acct {
			srcs = append(srcs, s2Map(a))
		}
		if len(org) > 0 {
			srcs = append(srcs, org)
		}
		for _, src := range srcs {
			all, list := src["AllAwsRegions"] == true, len(asList(src["AwsRegions"])) > 0
			if all && list {
				return nil, s2Err("InvalidParameterValueException", "Your configuration aggregator contains a list of regions and also specifies the use of all regions. You must choose one of these options.")
			}
			if !all && !list {
				return nil, s2Err("InvalidParameterValueException", "Your request does not specify any regions. Select AWS Config-supported regions and try again.")
			}
		}
		return c.Default()
	})
}
