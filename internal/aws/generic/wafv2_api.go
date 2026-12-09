package generic

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/nrndev/pogi/internal/core"
)

// AWS WAF's own words for its errors (the apostrophes are curly, as AWS writes them).
const (
	wafGone    = "AWS WAF couldn’t perform the operation because your resource doesn’t exist."
	wafDup     = "AWS WAF couldn’t perform the operation because some resource in your request is a duplicate of an existing one."
	wafStale   = "AWS WAF couldn’t save your changes because someone changed the resource after you started to edit it. Reapply your changes."
	wafInUse   = "AWS WAF couldn’t perform the operation because your resource is being used by another resource or it’s associated with another resource."
	wafBadARN  = "The ARN isn't valid. A valid ARN begins with arn: and includes other information separated by colons or slashes."
	wafBadForm = "The parameter contains formatting that is not valid."
	wafUnavail = "AWS WAF couldn’t retrieve the resource that you requested. Retry your request."
)

func wafErr(code, msg string) error { return core.Errorf(400, code, "%s", msg) }

// wafInvalid is a WAFInvalidParameterException with its Field, Parameter and Reason members. An empty
// field is written "null" in the message and left out of the body, as AWS does.
func wafInvalid(field, param, reason string) error {
	f, extra := "null", map[string]any{"Parameter": param, "Reason": reason}
	if field != "" {
		f, extra["Field"] = field, field
	}
	return &core.ErrorWith{E: core.Errorf(400, "WAFInvalidParameterException", "Error reason: %s, field: %s, parameter: %s", reason, f, param), Extra: extra}
}

// wafMissing is AWS's answer to a request that leaves out an identifier: an AccessDeniedException that
// prints the request the way AWS's own code does (members in model order, first letter lower case).
func wafMissing(c *Call) error {
	var parts []string
	names := slices.Clone(c.op.in.names)
	order := []string{"Name", "Scope", "Id", "ARN", "NextMarker", "Limit"} // the members of AWS's own request classes, in its order
	rank := func(n string) int { return cmp.Or(slices.Index(order, n)+1, 99) }
	slices.SortStableFunc(names, func(a, b string) int { return cmp.Compare(rank(a), rank(b)) })
	for _, n := range names {
		v := "null"
		if x, ok := c.In[n]; ok {
			v = fmt.Sprint(x)
		}
		parts = append(parts, strings.ToLower(n[:1])+n[1:]+"="+v)
	}
	return wafErr("AccessDeniedException", fmt.Sprintf("Critical information is missing in your request: %sRequest(%s).", c.Op, strings.Join(parts, ", ")))
}

// wafScope checks the Scope of a request: it must be there, be CLOUDFRONT or REGIONAL, and CLOUDFRONT
// only works in us-east-1.
func wafScope(c *Call) error {
	if c.op.in == nil || c.op.in.Members["Scope"] == nil {
		return nil
	}
	if str(c.In["ARN"]) != "" {
		return nil // the ARN names the scope
	}
	if a := str(c.In["WebAclArn"]); a != "" && (strings.Contains(a, ":regional/") != (str(c.In["Scope"]) == "REGIONAL")) {
		return wafInvalid("RESOURCE_ARN", a, wafBadARN)
	}
	switch s := str(c.In["Scope"]); {
	case s == "" && c.In["Scope"] == nil:
		return wafMissing(c)
	case s == "CLOUDFRONT" && c.Region != "us-east-1", s != "CLOUDFRONT" && s != "REGIONAL" && strings.ToUpper(s) == s:
		return wafInvalid("SCOPE_VALUE", s, "The scope is not valid.")
	}
	return nil
}

// wafKey is the id a Get, Update or Delete names an entity by.
func wafKeyed(c *Call) error {
	if c.op.in == nil || c.op.in.Members["Id"] == nil || c.In["ARN"] != nil {
		return nil
	}
	if c.In["Name"] == nil || c.In["Id"] == nil {
		return wafMissing(c)
	}
	return nil
}

// wafARN checks an ARN a Get call names the entity by: it must be an ARN of this region and the right
// kind of entity.
func wafARN(c *Call) error {
	arn := str(c.In["ARN"])
	if arn == "" {
		return nil
	}
	p := strings.SplitN(arn, ":", 6)
	if len(p) < 6 || p[0] != "arn" || p[2] != "wafv2" || p[3] != c.Region {
		return wafInvalid("RESOURCE_ARN", arn, wafBadARN)
	}
	if p[4] != c.Account {
		return wafErr("UnrecognizedClientException", "No account found for the given parameters")
	}
	if f := strings.Split(p[5], "/"); len(f) != 4 || f[1] != strings.ToLower(strings.TrimPrefix(c.Op, "Get")) {
		return wafErr("AccessDeniedException", "Invalid ARN provided for "+c.Op+"Request "+arn)
	}
	return nil
}

func init() {
	Check("wafv2", "GetWebACL", wafARN)
	Check("wafv2", "GetRuleGroup", wafARN)
	for _, op := range []string{"CheckCapacity", "CreateAPIKey", "CreateIPSet", "CreateRegexPatternSet", "CreateRuleGroup", "CreateWebACL", "DeleteAPIKey",
		"DeleteIPSet", "DeleteRegexPatternSet", "DeleteRuleGroup", "DeleteWebACL", "DescribeAllManagedProducts", "DescribeManagedProductsByVendor",
		"DescribeManagedRuleGroup", "GetDecryptedAPIKey", "GetIPSet", "GetManagedRuleSet", "GetRateBasedStatementManagedKeys", "GetRegexPatternSet",
		"GetRevenueStatistics", "GetRevenueStatisticsSummary", "GetRevenueStatisticsTimeSeries", "GetRuleGroup", "GetSampledRequests",
		"GetTopPathStatisticsByTraffic", "GetWebACL", "ListAPIKeys", "ListAvailableManagedRuleGroupVersions", "ListAvailableManagedRuleGroups",
		"ListIPSets", "ListLoggingConfigurations", "ListManagedRuleSets", "ListRegexPatternSets", "ListRuleGroups", "ListSettlementRecords",
		"ListWebACLs", "PutManagedRuleSetVersions", "UpdateIPSet", "UpdateManagedRuleSetVersionExpiryDate", "UpdateRegexPatternSet", "UpdateRuleGroup", "UpdateWebACL"} {
		Check("wafv2", op, wafScope)
		Check("wafv2", op, wafKeyed)
	}
	// The model words a failed rule as a WAFInvalidParameterException; AWS answers the request-shape rules
	// (patterns, ranges, enums) with a ValidationException.
	OnError("wafv2", func(c *Call, err error) error {
		var e *core.Error
		if x, ok := err.(*core.Error); ok {
			e = x
		}
		if e != nil && e.Code == "WAFInvalidParameterException" && strings.Contains(e.Msg, " validation error") {
			if c.Op == "PutManagedRuleSetVersions" && strings.Contains(e.Msg, "at 'lockToken'") {
				return wafManagedSetErr(c) // AWS does not check this call's lock token format
			}
			if err := wafScope(c); err != nil {
				return err // a scope AWS refuses is reported before a malformed identifier
			}
			if strings.Contains(e.Msg, "Member must not be null") && strings.Contains(e.Msg, "at 'scope'") {
				return wafMissing(c)
			}
			if s := str(c.In["Scope"]); strings.Contains(e.Msg, "at 'scope'") && s != "" && strings.ToUpper(s) == s {
				return wafInvalid("SCOPE_VALUE", s, "The scope is not valid.")
			}
			return core.Errorf(400, "ValidationException", "%s", e.Msg)
		}
		return err
	})
}

// wafList answers a List call for one kind of entity: sorted by name, from after the marker, at most Limit
// of them, and NextMarker is always the last name returned.
func wafList(typ, key string) func(c *Call) (map[string]any, error) {
	return func(c *Call) (map[string]any, error) {
		all := c.List(typ)
		slices.SortFunc(all, func(a, b *Resource) int { return cmp.Compare(a.IDs["Name"], b.IDs["Name"]) })
		limit := int(asFloat(c.In["Limit"]))
		out := []any{}
		last := ""
		for _, r := range all {
			if r.IDs["Scope"] != str(c.In["Scope"]) || r.IDs["Name"] <= str(c.In["NextMarker"]) {
				continue
			}
			if limit > 0 && len(out) >= limit {
				break
			}
			out = append(out, map[string]any{"ARN": r.ARN, "Description": cmp.Or(str(r.Data["Description"]), ""), "Id": r.IDs["Id"], "LockToken": r.Data["LockToken"], "Name": r.IDs["Name"]})
			last = r.IDs["Name"]
		}
		res := map[string]any{key: out}
		if last != "" {
			res["NextMarker"] = last
		}
		return res, nil
	}
}
