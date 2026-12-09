package generic

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"

	"github.com/nrndev/pogi/internal/core"
)

// The parts of AWS WAF around web ACLs: API keys, the managed rule group catalog, revenue and traffic
// reports (always empty: pogi sees no traffic), permission policies, logging and resource associations.
// ponytail: pogi does not filter requests, so no report ever has data.

var wafVersionKey = regexp.MustCompile(`^[\w#:.\-/]+$`)

var wafDomain = regexp.MustCompile(`^[\w.\-/]+$`)

const wafNotAuthorized = "This account is not authorized to use Mobile-SDK"

// wafAPIKey is the key for a set of domains: the same domains always give the same key.
func wafAPIKey(c *Call, domains []string) string {
	seed := sha256.Sum256([]byte(c.Account + "/" + c.Region + "/" + str(c.In["Scope"]) + "/" + strings.Join(domains, "\n")))
	buf := make([]byte, 0, 384)
	for i := 0; len(buf) < 384; i++ {
		h := sha256.Sum256(append(seed[:], byte(i)))
		buf = append(buf, h[:]...)
	}
	return base64.StdEncoding.EncodeToString(buf[:384]) + "_0_1"
}

var wafKeyForm = regexp.MustCompile(`^[A-Za-z0-9+/]{100,}={0,2}_\d+_\d+$`)

func wafKeyOf(c *Call) (*Resource, error) {
	k := str(c.In["APIKey"])
	if !wafKeyForm.MatchString(k) {
		return nil, wafInvalid("", k, wafBadForm)
	}
	r := c.Get("APIKey", k)
	if r == nil {
		return nil, wafErr("WAFNonexistentItemException", wafGone)
	}
	return r, nil
}

func wafARNFields(arn string) []string { return strings.SplitN(arn, ":", 6) }

// wafResourceKind is the kind of resource an ARN names, as ListResourcesForWebACL's ResourceType says, or ""
// when AWS WAF cannot protect it.
func wafResourceKind(arn string) string {
	p := wafARNFields(arn)
	if len(p) < 6 || p[0] != "arn" {
		return ""
	}
	switch {
	case p[2] == "elasticloadbalancing" && strings.Contains(p[5], "loadbalancer/app/"):
		return "APPLICATION_LOAD_BALANCER"
	case p[2] == "apigateway" && strings.Contains(p[5], "/restapis/") && strings.Contains(p[5], "/stages/"):
		return "API_GATEWAY"
	case p[2] == "appsync" && strings.HasPrefix(p[5], "apis/"):
		return "APPSYNC"
	case p[2] == "cognito-idp" && strings.HasPrefix(p[5], "userpool/"):
		return "COGNITO_USER_POOL"
	case p[2] == "apprunner" && strings.HasPrefix(p[5], "service/"):
		return "APP_RUNNER_SERVICE"
	case p[2] == "ec2" && strings.HasPrefix(p[5], "verified-access-instance/"):
		return "VERIFIED_ACCESS_INSTANCE"
	case p[2] == "amplify" && strings.HasPrefix(p[5], "apps/"):
		return "AMPLIFY"
	}
	return ""
}

// wafLogDest checks one log destination: an ARN of a log group, Firehose stream or bucket named aws-waf-logs-...
func wafLogDest(arn string) error {
	p := wafARNFields(arn)
	if len(p) < 6 || p[0] != "arn" {
		return wafInvalid("LOG_DESTINATION", arn, wafBadARN)
	}
	name := p[5]
	switch p[2] {
	case "logs":
		name = strings.TrimPrefix(name, "log-group:")
	case "firehose":
		if p[4] == "" {
			return wafInvalid("", arn, wafBadARN)
		}
		name = strings.TrimPrefix(name, "deliverystream/")
	case "s3":
	default:
		return wafInvalid("LOG_DESTINATION", arn, wafBadARN)
	}
	if !strings.HasPrefix(name, "aws-waf-logs-") {
		return wafInvalid("LOG_DESTINATION", arn, wafBadARN)
	}
	return nil
}

// wafExists says whether the resource an ARN names exists in the emulator. A service that is not
// running, or a kind of resource pogi cannot look up, counts as existing.
func wafExists(c *Call, kind, arn string) bool {
	h := c.Hub()
	if h == nil {
		return true
	}
	p := wafARNFields(arn)
	switch kind {
	case "API_GATEWAY":
		if h.Service("apigateway") == nil {
			return true
		}
		_, path, _ := strings.Cut(p[5], "/restapis/")
		status, _, _ := h.Do(p[4], p[3], "apigateway", "GET", "/restapis/"+path, nil, nil)
		return status < 300
	case "APPSYNC":
		if h.Service("appsync") == nil {
			return true
		}
		status, _, _ := h.Do(c.Account, p[3], "appsync", "GET", "/v1/"+p[5], nil, nil)
		return status < 300
	}
	return true
}

// wafLogGroupExists says whether a CloudWatch Logs log group named by an ARN exists.
func wafLogGroupExists(c *Call, arn string) bool {
	p := wafARNFields(arn)
	h := c.Hub()
	if h == nil || p[2] != "logs" {
		return true
	}
	name := strings.TrimSuffix(strings.TrimPrefix(p[5], "log-group:"), ":*")
	var out struct {
		LogGroups []struct{ LogGroupName string } `json:"logGroups"`
	}
	if err := h.Call(p[4], p[3], "Logs_20140328", "DescribeLogGroups", map[string]any{"logGroupNamePrefix": name}, &out); err != nil {
		return core.AsError(err).Code == "ServiceNotEnabled"
	}
	return slices.ContainsFunc(out.LogGroups, func(g struct{ LogGroupName string }) bool { return g.LogGroupName == name })
}

func wafPolicyOK(doc string) bool {
	var p struct {
		Statement []struct {
			Effect, Principal any
			Action            any
		}
	}
	if json.Unmarshal([]byte(doc), &p) != nil || len(p.Statement) == 0 {
		return false
	}
	allowed := []string{"wafv2:CreateWebACL", "wafv2:UpdateWebACL", "wafv2:PutFirewallManagerRuleGroups", "wafv2:GetRuleGroup"}
	for _, s := range p.Statement {
		var acts []any
		switch a := s.Action.(type) {
		case string:
			acts = []any{a}
		case []any:
			acts = a
		}
		if s.Effect != "Allow" || s.Principal == nil || len(acts) == 0 {
			return false
		}
		for _, a := range acts {
			if !slices.Contains(allowed, str(a)) {
				return false
			}
		}
	}
	return true
}

func wafTime(v any) time.Time {
	s, _ := normTime(v)
	t, _ := time.Parse(time.RFC3339Nano, s)
	return t
}

func init() {
	// API keys.
	Override("wafv2", "CreateAPIKey", func(c *Call) (map[string]any, error) {
		var domains []string
		for _, d := range asList(c.In["TokenDomains"]) {
			domains = append(domains, str(d))
		}
		for _, d := range domains {
			if len(d) < 1 || len(d) > 253 || !wafDomain.MatchString(d) {
				return nil, core.Errorf(400, "ValidationException", `1 validation error detected: Value '[%s]' at 'tokenDomains' failed to satisfy constraint: Member must satisfy constraint: [Member must have length less than or equal to 253, Member must have length greater than or equal to 1, Member must satisfy regular expression pattern: ^[\w\.\-/]+$]`, strings.Join(domains, ", "))
			}
		}
		if len(domains) > 5 {
			return nil, wafErr("WAFLimitsExceededException", "AWS WAF couldn’t perform the operation because you exceeded your resource limit NUM_TOKEN_DOMAINS_IN_API_KEY")
		}
		for _, d := range domains {
			if etld, err := publicsuffix.EffectiveTLDPlusOne(strings.ToLower(d)); err != nil || etld == "" || strings.Contains(d, "/") {
				return nil, wafInvalid("TOKEN_DOMAIN", d, wafBadForm)
			}
		}
		slices.Sort(domains)
		key := wafAPIKey(c, domains)
		if c.Get("APIKey", key) == nil {
			now := c.now()
			list := make([]any, len(domains))
			for i, d := range domains {
				list[i] = d
			}
			c.Put(&Resource{Type: "APIKey", Key: key, Name: key, Account: c.Account, Region: c.key(), Created: now, Updated: now,
				Data: map[string]any{"TokenDomains": list, "Scope": str(c.In["Scope"])}})
		}
		return map[string]any{"APIKey": key}, nil
	})
	Override("wafv2", "ListAPIKeys", func(c *Call) (map[string]any, error) {
		out := []any{}
		for _, r := range c.List("APIKey") {
			if r.Data["Scope"] == str(c.In["Scope"]) {
				out = append(out, map[string]any{"APIKey": r.Key, "CreationTimestamp": float64(r.Created.Unix()), "TokenDomains": r.Data["TokenDomains"], "Version": 1})
			}
		}
		h := sha256.Sum256([]byte(c.Account + c.Region + str(c.In["Scope"])))
		id := fmt.Sprintf("%x", h[:6])
		// ponytail: the URL names this emulator; it does not serve the CAPTCHA SDK.
		return map[string]any{"APIKeySummaries": out, "ApplicationIntegrationURL": "https://" + c.Core.Host + "/captcha-sdk/" + id + "/"}, nil
	})
	Override("wafv2", "GetDecryptedAPIKey", func(c *Call) (map[string]any, error) {
		r, err := wafKeyOf(c)
		if err != nil {
			return nil, err
		}
		return map[string]any{"TokenDomains": r.Data["TokenDomains"], "CreationTimestamp": float64(r.Created.Unix())}, nil
	})
	Override("wafv2", "DeleteAPIKey", func(c *Call) (map[string]any, error) {
		r, err := wafKeyOf(c)
		if err != nil {
			return nil, err
		}
		c.Svc.Delete(c.Account, c.Region, "APIKey", r.Key)
		return map[string]any{}, nil
	})

	// The catalog of managed rule groups and marketplace products.
	Override("wafv2", "ListAvailableManagedRuleGroups", func(c *Call) (map[string]any, error) {
		return map[string]any{"ManagedRuleGroups": wafAny(wafCat().Groups)}, nil
	})
	Override("wafv2", "DescribeAllManagedProducts", func(c *Call) (map[string]any, error) {
		return map[string]any{"ManagedProducts": wafAny(wafCat().Products)}, nil
	})
	Override("wafv2", "DescribeManagedProductsByVendor", func(c *Call) (map[string]any, error) {
		out := []any{}
		for _, p := range wafCat().Products {
			if p["VendorName"] == c.In["VendorName"] {
				out = append(out, p)
			}
		}
		return map[string]any{"ManagedProducts": out}, nil
	})
	group := func(c *Call) error {
		for _, g := range wafCat().Groups {
			if g["VendorName"] == c.In["VendorName"] && g["Name"] == c.In["Name"] {
				return nil
			}
		}
		return wafErr("WAFNonexistentItemException", fmt.Sprintf("ManagedRules with name %s by vendor %s does not exist. Please check your inputs.", str(c.In["Name"]), str(c.In["VendorName"])))
	}
	Override("wafv2", "DescribeManagedRuleGroup", func(c *Call) (map[string]any, error) {
		if err := group(c); err != nil {
			return nil, err
		}
		n := str(c.In["Name"])
		if v := str(c.In["VersionName"]); v != "" && !wafManagedHas(str(c.In["VendorName"]), n, v) {
			return nil, wafErr("WAFNonexistentItemException", wafGone)
		}
		return map[string]any{"Capacity": wafOr(wafManagedWCU[n], 50), "VersionName": "Version_1.0", "LabelNamespace": "awswaf:managed:" + strings.ToLower(str(c.In["VendorName"])) + ":" + n + ":",
			"Rules": []any{}, "AvailableLabels": []any{}, "ConsumedLabels": []any{}}, nil
	})
	Override("wafv2", "ListAvailableManagedRuleGroupVersions", func(c *Call) (map[string]any, error) {
		if err := group(c); err != nil {
			return nil, err
		}
		v, ok := wafCat().Versions[str(c.In["VendorName"])+"/"+str(c.In["Name"])]
		if !ok {
			v.Default, v.Versions = "Version_1.0", []map[string]any{{"Name": "Version_1.0", "LastUpdateTimestamp": float64(time.Date(2021, 1, 1, 0, 0, 0, 0, time.UTC).Unix())}}
		}
		return map[string]any{"CurrentDefaultVersion": v.Default, "Versions": wafAny(v.Versions), "NextMarker": v.Versions[len(v.Versions)-1]["Name"]}, nil
	})

	// Managed rule sets are sold by marketplace vendors: an account has none.
	Override("wafv2", "ListManagedRuleSets", func(c *Call) (map[string]any, error) {
		return map[string]any{"ManagedRuleSets": []any{}}, nil
	})
	for _, op := range []string{"GetManagedRuleSet", "UpdateManagedRuleSetVersionExpiryDate", "PutManagedRuleSetVersions"} {
		Override("wafv2", op, func(c *Call) (map[string]any, error) { return nil, wafManagedSetErr(c) })
	}

	// Reports: pogi sees no traffic and has no payments, so they are empty.
	money := func(c *Call) error {
		if str(c.In["Scope"]) == "REGIONAL" {
			return wafErr("WAFInvalidOperationException", wafNoMonetization)
		}
		return nil
	}
	Override("wafv2", "GetRevenueStatistics", func(c *Call) (map[string]any, error) {
		if err := money(c); err != nil {
			return nil, err
		}
		if t := str(c.In["StatisticType"]); t == "TOP_SOURCES_BY_REVENUE" {
			if c.In["GroupBy"] == nil {
				return nil, wafInvalid("SCOPE_VALUE", "GroupBy", "GroupBy is required when StatisticType is TOP_SOURCES_BY_REVENUE.")
			}
			return map[string]any{"SourceStatistics": []any{}}, nil
		}
		return map[string]any{"RevenuePathStatistics": []any{}}, nil
	})
	Override("wafv2", "GetRevenueStatisticsSummary", func(c *Call) (map[string]any, error) {
		if err := money(c); err != nil {
			return nil, err
		}
		return map[string]any{"RevenueBreakdown": map[string]any{"Currency": c.In["Currency"], "TotalAmount": "0.000000", "TotalMonetizeServed": 0, "TotalSettled": 0, "UnverifiedAmount": "0.000000", "VerifiedAmount": "0.000000"}}, nil
	})
	Override("wafv2", "GetRevenueStatisticsTimeSeries", func(c *Call) (map[string]any, error) {
		if err := money(c); err != nil {
			return nil, err
		}
		return map[string]any{"DataPoints": []any{}}, nil
	})
	Override("wafv2", "ListSettlementRecords", func(c *Call) (map[string]any, error) {
		if err := money(c); err != nil {
			return nil, err
		}
		seen := map[string]bool{}
		for _, f := range asList(c.In["Filters"]) {
			n := str(wafMap(f)["Name"])
			if seen[n] {
				return nil, wafInvalid("SCOPE_VALUE", n, "Duplicate filter name '"+n+"' for ListSettlementRecords.")
			}
			seen[n] = true
		}
		return map[string]any{"Settlements": []any{}}, nil
	})
	Override("wafv2", "GetTopPathStatisticsByTraffic", func(c *Call) (map[string]any, error) {
		return map[string]any{"PathStatistics": []any{}, "TotalRequestCount": 0}, nil
	})
	Override("wafv2", "GetSampledRequests", func(c *Call) (map[string]any, error) {
		w := wafMap(c.In["TimeWindow"])
		floor := c.now().Add(-3 * time.Hour)
		if wafTime(w["EndTime"]).Before(floor) {
			return nil, core.Errorf(400, "WAFInvalidParameterException", "Start time and end time must be strictly after current time - 3 hours")
		}
		start := wafTime(w["StartTime"])
		if start.Before(floor) {
			start = floor
		}
		return map[string]any{"SampledRequests": []any{}, "PopulationSize": 0, "TimeWindow": map[string]any{"StartTime": float64(start.Unix()), "EndTime": w["EndTime"]}}, nil
	})
	Override("wafv2", "GetRateBasedStatementManagedKeys", func(c *Call) (map[string]any, error) {
		acl := c.Get("WebACL", str(c.In["WebACLName"]), str(c.In["Scope"]), str(c.In["WebACLId"]))
		if acl == nil {
			return nil, wafErr("WAFNonexistentItemException", wafGone)
		}
		for _, r := range asList(acl.Data["Rules"]) {
			m := wafMap(r)
			if b := wafMap(wafMap(m["Statement"])["RateBasedStatement"]); m["Name"] == c.In["RuleName"] && b != nil {
				if k := str(b["AggregateKeyType"]); k != "IP" && k != "FORWARDED_IP" {
					return nil, wafErr("WAFUnsupportedAggregateKeyTypeException", "The rule that you've named doesn't aggregate solely on the IP address or solely on the forwarded IP address. This call is only available for rate-based rules with an AggregateKeyType setting of IP or FORWARDED_IP.")
				}
				return map[string]any{"ManagedKeysIPV4": map[string]any{"Addresses": []any{}, "IPAddressVersion": "IPV4"}, "ManagedKeysIPV6": map[string]any{"Addresses": []any{}, "IPAddressVersion": "IPV6"}}, nil
			}
		}
		return nil, wafErr("WAFNonexistentItemException", wafGone)
	})
	Override("wafv2", "DeleteFirewallManagerRuleGroups", func(c *Call) (map[string]any, error) {
		for _, r := range c.List("WebACL") {
			if r.ARN == str(c.In["WebACLArn"]) {
				if str(c.In["WebACLLockToken"]) != str(r.Data["LockToken"]) {
					return nil, wafErr("WAFOptimisticLockException", wafStale)
				}
				r.Data["LockToken"] = core.UUID()
				c.Put(r)
				return map[string]any{"NextWebACLLockToken": r.Data["LockToken"]}, nil
			}
		}
		return nil, wafErr("WAFNonexistentItemException", wafGone)
	})
	for _, op := range []string{"ListMobileSdkReleases", "GetMobileSdkRelease", "GenerateMobileSdkReleaseUrl"} {
		Override("wafv2", op, func(c *Call) (map[string]any, error) {
			return nil, wafErr("WAFInvalidOperationException", wafNotAuthorized)
		})
	}

	// Permission policies share a rule group with other accounts.
	group2 := func(c *Call) (*Resource, error) {
		if g := wafGroupARN(c, str(c.In["ResourceArn"])); g != nil {
			return g, nil
		}
		return nil, wafErr("WAFNonexistentItemException", wafGone)
	}
	Override("wafv2", "PutPermissionPolicy", func(c *Call) (map[string]any, error) {
		g, err := group2(c)
		if err != nil {
			return nil, err
		}
		if !wafPolicyOK(str(c.In["Policy"])) {
			return nil, wafErr("WAFInvalidPermissionPolicyException", "The policy specification doesn't meet the requirements to be attached to an AWS WAF resource.")
		}
		g.Data["Policy"] = c.In["Policy"]
		c.Put(g)
		return map[string]any{}, nil
	})
	Override("wafv2", "GetPermissionPolicy", func(c *Call) (map[string]any, error) {
		g, err := group2(c)
		if err != nil || g.Data["Policy"] == nil {
			return nil, cmpErr(err, wafErr("WAFNonexistentItemException", wafGone))
		}
		return map[string]any{"Policy": g.Data["Policy"]}, nil
	})
	Override("wafv2", "DeletePermissionPolicy", func(c *Call) (map[string]any, error) {
		g, err := group2(c)
		if err != nil || g.Data["Policy"] == nil {
			return nil, cmpErr(err, wafErr("WAFNonexistentItemException", wafGone))
		}
		delete(g.Data, "Policy")
		c.Put(g)
		return map[string]any{}, nil
	})

	// Tags: the aws: prefix is AWS's own, and the entity must exist.
	Override("wafv2", "UntagResource", func(c *Call) (map[string]any, error) {
		if len(c.targets()) == 0 {
			return nil, wafErr("WAFNonexistentItemException", wafGone)
		}
		return c.Default()
	})
}

func cmpErr(a, b error) error {
	if a != nil {
		return a
	}
	return b
}

// wafManagedSetErr is the answer to a call on a managed rule set: an account has none.
func wafManagedSetErr(c *Call) error {
	if v, ok := c.In["VersionsToPublish"].(map[string]any); ok {
		var bad bool
		var parts []string
		for _, k := range core.SortedKeys(v) {
			bad = bad || len(k) < 1 || len(k) > 64 || !wafVersionKey.MatchString(k)
			life := "null"
			if f := wafMap(v[k])["ForecastedLifetime"]; f != nil {
				life = fmt.Sprint(f)
			}
			parts = append(parts, k+"=VersionToPublish(associatedRuleGroupArn="+str(wafMap(v[k])["AssociatedRuleGroupArn"])+", forecastedLifetime="+life+")")
		}
		if bad {
			return core.Errorf(400, "ValidationException", `1 validation error detected: Value '{%s}' at 'versionsToPublish' failed to satisfy constraint: Map keys must satisfy constraint: [Member must have length less than or equal to 64, Member must have length greater than or equal to 1, Member must satisfy regular expression pattern: ^[\w#:\.\-/]+$]`, strings.Join(parts, ", "))
		}
		for _, e := range v {
			if a := str(wafMap(e)["AssociatedRuleGroupArn"]); !strings.HasPrefix(a, "arn:aws:wafv2:"+c.Region+":") {
				return wafInvalid("RESOURCE_ARN", a, wafBadARN)
			}
		}
	}
	return wafErr("WAFNonexistentItemException", wafGone)
}
