package generic

import (
	"cmp"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/nrndev/pogi/internal/core"
)

// WAF v2: web ACLs, rule groups, IP sets and regex pattern sets with lock
// tokens that change on every update, associations, logging configurations and
// a computed capacity. Requests are not filtered (ponytail: the rules are only stored).

// wafKinds are the four entities that share one shape of API.
var wafKinds = []struct{ typ, path string }{{"WebACL", "webacl"}, {"RuleGroup", "rulegroup"}, {"IPSet", "ipset"}, {"RegexPatternSet", "regexpatternset"}}

// wafFind is the entity a request names, by name, scope and id or by ARN.
func wafFind(c *Call, typ string) *Resource {
	if arn := str(c.In["ARN"]); arn != "" {
		for _, r := range c.List(typ) {
			if r.ARN == arn {
				return r
			}
		}
		return nil
	}
	return c.Get(typ, str(c.In["Name"]), str(c.In["Scope"]), str(c.In["Id"]))
}

// wafAddresses checks the CIDR blocks of an IP set (a bare IP needs /32 or /128) and that they fit its IP
// address version, and writes IPv6 blocks in the long form AWS WAF stores.
func wafAddresses(c *Call, version string, in map[string]any) error {
	list := asList(in["Addresses"])
	for i, a := range list {
		p, err := netip.ParsePrefix(str(a))
		if err != nil || version == "IPV4" && !p.Addr().Is4() || version == "IPV6" && p.Addr().Is4() {
			return wafInvalid("IP_ADDRESS", str(a), wafBadForm)
		}
		if p.Addr().Is6() {
			b := p.Addr().As16()
			g := make([]string, 8)
			for k := range g {
				g[k] = fmt.Sprintf("%02x%02x", b[2*k], b[2*k+1])
			}
			list[i] = strings.Join(g, ":") + "/" + strconv.Itoa(p.Bits())
		}
	}
	return nil
}

func wafNotFound(c *Call, typ string) error {
	return wafErr("WAFNonexistentItemException", wafGone)
}

func wafLock(c *Call, r *Resource) error {
	if str(c.In["LockToken"]) != str(r.Data["LockToken"]) {
		return wafErr("WAFOptimisticLockException", wafStale)
	}
	return nil
}

// wafEntity is an entity as Get describes it.
func wafEntity(r *Resource) map[string]any {
	out := map[string]any{}
	for k, v := range r.Data {
		if k != "LockToken" && k != "Scope" {
			out[k] = v
		}
	}
	out["Id"], out["Name"], out["ARN"] = r.IDs["Id"], r.IDs["Name"], r.ARN
	if out["Description"] == nil {
		out["Description"] = ""
	}
	if r.Type == "WebACL" || r.Type == "RuleGroup" {
		if out["Rules"] == nil {
			out["Rules"] = []any{}
		}
	}
	if r.Type == "WebACL" || r.Type == "RuleGroup" {
		out["LabelNamespace"] = "awswaf:" + r.Account + ":" + strings.ToLower(r.Type) + ":" + r.IDs["Name"] + ":"
	}
	if r.Type == "WebACL" {
		out["ManagedByFirewallManager"], out["RetrofittedByFirewallManager"] = false, false
		if out["OnSourceDDoSProtectionConfig"] == nil {
			out["OnSourceDDoSProtectionConfig"] = map[string]any{"ALBLowReputationMode": "ACTIVE_UNDER_DDOS"}
		}
		if out["Capacity"] == nil {
			out["Capacity"] = 0.0
		}
	}
	return out
}

func asFloat(v any) float64 {
	f, _ := v.(float64)
	return f
}

func init() {
	for _, k := range wafKinds {
		Override("wafv2", "Create"+k.typ, func(c *Call) (map[string]any, error) {
			if k.typ == "IPSet" {
				if err := wafAddresses(c, str(c.In["IPAddressVersion"]), c.In); err != nil {
					return nil, err
				}
			}
			capacity, err := wafWrite(c, k.typ, c.In, nil)
			if err != nil {
				return nil, err
			}
			for _, r := range c.List(k.typ) {
				if r.IDs["Name"] == str(c.In["Name"]) && r.IDs["Scope"] == str(c.In["Scope"]) {
					return nil, wafErr("WAFDuplicateItemException", wafDup)
				}
			}
			id := core.UUID()
			region, sc := c.Region, "regional"
			if str(c.In["Scope"]) == "CLOUDFRONT" {
				region, sc = "us-east-1", "global"
			}
			data, add, _ := takeTags(c.op.in, c.In)
			now, name := c.now(), str(c.In["Name"])
			r := &Resource{Type: k.typ, Key: name + "/" + str(c.In["Scope"]) + "/" + id, IDs: map[string]string{"Name": name, "Scope": str(c.In["Scope"]), "Id": id}, Name: name, ID: id,
				ARN: core.ARN("wafv2", region, c.Account, sc+"/"+k.path+"/"+name+"/"+id), Account: c.Account, Region: c.key(), Data: data, Created: now, Updated: now}
			r.Data["LockToken"] = core.UUID()
			wafNormalize(r.Data)
			if k.typ == "WebACL" {
				r.Data["Capacity"] = capacity
			}
			applyTags(r, add, nil)
			c.Put(r)
			c.Res = r
			return map[string]any{"Summary": map[string]any{"Name": r.IDs["Name"], "Id": id, "Description": cmp.Or(str(r.Data["Description"]), ""), "LockToken": r.Data["LockToken"], "ARN": r.ARN}}, nil
		})
		Override("wafv2", "Get"+k.typ, func(c *Call) (map[string]any, error) {
			r := wafFind(c, k.typ)
			if r == nil {
				return nil, wafNotFound(c, k.typ)
			}
			return map[string]any{k.typ: wafEntity(r), "LockToken": r.Data["LockToken"]}, nil
		})
		Override("wafv2", "Update"+k.typ, func(c *Call) (map[string]any, error) {
			r := wafFind(c, k.typ)
			if r == nil {
				return nil, wafNotFound(c, k.typ)
			}
			if err := wafLock(c, r); err != nil {
				return nil, err
			}
			if k.typ == "IPSet" {
				if err := wafAddresses(c, str(r.Data["IPAddressVersion"]), c.In); err != nil {
					return nil, err
				}
			}
			capacity, err := wafWrite(c, k.typ, c.In, r)
			if err != nil {
				return nil, err
			}
			// An update replaces the whole configuration; the IP version is fixed at creation.
			data := map[string]any{}
			if k.typ == "IPSet" {
				data["IPAddressVersion"] = r.Data["IPAddressVersion"]
			}
			for n, v := range c.In {
				if n != "Id" && n != "Name" && n != "Scope" && n != "LockToken" {
					data[n] = v
				}
			}
			if r.Type == "RuleGroup" && data["Capacity"] == nil {
				data["Capacity"] = r.Data["Capacity"]
			}
			if r.Type == "WebACL" {
				data["Capacity"] = capacity
			}
			data["LockToken"] = core.UUID()
			wafNormalize(data)
			r.Data, r.Updated = data, c.now()
			c.Put(r)
			return map[string]any{"NextLockToken": data["LockToken"]}, nil
		})
		Override("wafv2", "Delete"+k.typ, func(c *Call) (map[string]any, error) {
			r := wafFind(c, k.typ)
			if r == nil {
				return nil, wafNotFound(c, k.typ)
			}
			if err := wafLock(c, r); err != nil {
				return nil, err
			}
			if used := wafUsers(c, r); used {
				return nil, wafErr("WAFAssociatedItemException", wafInUse)
			}
			c.Svc.mu.Lock()
			delete(c.Svc.st.Res, r.skey())
			c.Svc.mu.Unlock()
			return map[string]any{}, nil
		})
	}

	Override("wafv2", "ListWebACLs", wafList("WebACL", "WebACLs"))
	Override("wafv2", "ListRuleGroups", wafList("RuleGroup", "RuleGroups"))
	Override("wafv2", "ListIPSets", wafList("IPSet", "IPSets"))
	Override("wafv2", "ListRegexPatternSets", wafList("RegexPatternSet", "RegexPatternSets"))
	Override("wafv2", "ListTagsForResource", func(c *Call) (map[string]any, error) {
		if len(c.targets()) == 0 {
			return nil, wafErr("WAFNonexistentItemException", wafGone)
		}
		out, err := c.Default()
		if err == nil {
			out["NextMarker"] = ""
			if t, ok := out["TagInfoForResource"].(map[string]any); ok && t["TagList"] == nil {
				t["TagList"] = []any{}
			}
		}
		return out, err
	})

	// A resource holds at most 50 tags, counting the ones it already has.
	Override("wafv2", "TagResource", func(c *Call) (map[string]any, error) {
		add, targets := tagMap(c.In["Tags"]), c.targets()
		if len(targets) == 0 {
			return nil, wafErr("WAFNonexistentItemException", wafGone)
		}
		for k := range add {
			if strings.HasPrefix(strings.ToLower(k), "aws:") {
				return nil, wafErr("WAFTagOperationException", "You tried to tag your resources with system tag keys. These tags have an aws: prefix and are reserved by AWS. Change your tag keys, and try again.")
			}
		}
		c.Svc.mu.Lock()
		over := false
		for _, r := range targets {
			n := len(add)
			for k := range r.Tags {
				if _, ok := add[k]; !ok {
					n++
				}
			}
			over = over || n > 50
		}
		c.Svc.mu.Unlock()
		if over {
			return nil, c.Err("WAFLimitsExceededException", "A resource can have at most 50 tags")
		}
		return c.Default()
	})

	// A web ACL is associated with resources (load balancers, API stages) by ARN.
	Override("wafv2", "AssociateWebACL", func(c *Call) (map[string]any, error) {
		var acl *Resource
		for _, r := range c.List("WebACL") {
			if r.ARN == str(c.In["WebACLArn"]) {
				acl = r
			}
		}
		if acl == nil {
			return nil, wafErr("WAFNonexistentItemException", wafGone)
		}
		kind := wafResourceKind(str(c.In["ResourceArn"]))
		if kind == "" {
			return nil, wafInvalid("RESOURCE_ARN", str(c.In["ResourceArn"]), wafBadARN)
		}
		if !wafExists(c, kind, str(c.In["ResourceArn"])) {
			return nil, wafErr("WAFUnavailableEntityException", wafUnavail)
		}
		now := c.now()
		c.Put(&Resource{Type: "WebACLAssociation", Key: str(c.In["ResourceArn"]), Name: str(c.In["ResourceArn"]), Account: c.Account, Region: c.key(), Created: now, Updated: now,
			Data: map[string]any{"WebACLArn": acl.ARN}})
		return map[string]any{}, nil
	})
	Override("wafv2", "DisassociateWebACL", func(c *Call) (map[string]any, error) {
		if wafResourceKind(str(c.In["ResourceArn"])) == "" {
			return nil, wafInvalid("RESOURCE_ARN", str(c.In["ResourceArn"]), wafBadARN)
		}
		if !c.Svc.Delete(c.Account, c.Region, "WebACLAssociation", str(c.In["ResourceArn"])) {
			return nil, wafErr("WAFNonexistentItemException", wafGone)
		}
		return map[string]any{}, nil
	})
	Override("wafv2", "GetWebACLForResource", func(c *Call) (map[string]any, error) {
		if wafResourceKind(str(c.In["ResourceArn"])) == "" {
			return nil, wafInvalid("RESOURCE_ARN", str(c.In["ResourceArn"]), wafBadARN)
		}
		a := c.Get("WebACLAssociation", str(c.In["ResourceArn"]))
		if a == nil {
			if !wafExists(c, wafResourceKind(str(c.In["ResourceArn"])), str(c.In["ResourceArn"])) {
				return nil, wafErr("WAFNonexistentItemException", wafGone)
			}
			return map[string]any{}, nil
		}
		for _, r := range c.List("WebACL") {
			if r.ARN == a.Data["WebACLArn"] {
				return map[string]any{"WebACL": wafEntity(r)}, nil
			}
		}
		return map[string]any{}, nil
	})
	Override("wafv2", "ListResourcesForWebACL", func(c *Call) (map[string]any, error) {
		out := []any{}
		for _, a := range c.List("WebACLAssociation") {
			if a.Data["WebACLArn"] == c.In["WebACLArn"] && (c.In["ResourceType"] == nil || wafResourceKind(a.Key) == str(c.In["ResourceType"])) {
				out = append(out, a.Key)
			}
		}
		return map[string]any{"ResourceArns": out}, nil
	})
	Override("wafv2", "CheckCapacity", func(c *Call) (map[string]any, error) {
		if err := wafCheckRules(c, "Capacity", c.In); err != nil {
			return nil, err
		}
		n, err := wafCapacity(c, asList(c.In["Rules"]))
		return map[string]any{"Capacity": n}, err
	})

	// A logging configuration is keyed by the ARN inside its structure.
	Override("wafv2", "PutLoggingConfiguration", func(c *Call) (map[string]any, error) {
		lc, _ := c.In["LoggingConfiguration"].(map[string]any)
		arn := str(lc["ResourceArn"])
		var acl *Resource
		for _, r := range c.List("WebACL") {
			if r.ARN == arn {
				acl = r
			}
		}
		if acl == nil {
			return nil, wafErr("WAFNonexistentItemException", wafGone)
		}
		for _, d := range asList(lc["LogDestinationConfigs"]) {
			if err := wafLogDest(str(d)); err != nil {
				return nil, err
			}
			// A destination in another region than the web ACL cannot be found.
			if p := wafARNFields(str(d)); p[2] != "s3" && p[3] != strings.Split(arn, ":")[3] || !wafLogGroupExists(c, str(d)) {
				return nil, wafErr("WAFNonexistentItemException", wafGone)
			}
		}
		for k, v := range map[string]any{"LogScope": "CUSTOMER", "LogType": "WAF_LOGS", "ManagedByFirewallManager": false} {
			if lc[k] == nil {
				lc[k] = v
			}
		}
		now := c.now()
		c.Put(&Resource{Type: "LoggingConfiguration", Key: arn, Name: arn, Account: c.Account, Region: c.key(), Created: now, Updated: now, Data: lc})
		return map[string]any{"LoggingConfiguration": lc}, nil
	})
	Override("wafv2", "GetLoggingConfiguration", func(c *Call) (map[string]any, error) {
		r := c.Get("LoggingConfiguration", str(c.In["ResourceArn"]))
		if r == nil {
			return nil, wafErr("WAFNonexistentItemException", wafGone)
		}
		return map[string]any{"LoggingConfiguration": r.Data}, nil
	})
	Override("wafv2", "DeleteLoggingConfiguration", func(c *Call) (map[string]any, error) {
		if !c.Svc.Delete(c.Account, c.Region, "LoggingConfiguration", str(c.In["ResourceArn"])) {
			return nil, wafErr("WAFNonexistentItemException", wafGone)
		}
		return map[string]any{}, nil
	})
	Override("wafv2", "ListLoggingConfigurations", func(c *Call) (map[string]any, error) {
		out := []any{}
		for _, r := range c.List("LoggingConfiguration") {
			out = append(out, r.Data)
		}
		return map[string]any{"LoggingConfigurations": out}, nil
	})
}

// wafUsers says whether another entity or an association refers to r.
func wafUsers(c *Call, r *Resource) bool {
	for _, k := range wafKinds {
		for _, o := range c.List(k.typ) {
			if b, _ := json.Marshal(o.Data); o.ARN != r.ARN && strings.Contains(string(b), r.ARN) {
				return true
			}
		}
	}
	for _, a := range c.List("WebACLAssociation") {
		if a.Data["WebACLArn"] == r.ARN {
			return true
		}
	}
	return false
}

// wafNormalize fills what AWS stores for an entity the caller left out: an empty description, rules in
// priority order, and the default 300 second window of a rate-based statement.
func wafNormalize(data map[string]any) {
	if data["Description"] == nil {
		data["Description"] = ""
	}
	rules := asList(data["Rules"])
	slices.SortStableFunc(rules, func(a, b any) int {
		x, _ := a.(map[string]any)
		y, _ := b.(map[string]any)
		return cmp.Compare(asFloat(x["Priority"]), asFloat(y["Priority"]))
	})
	if data["Rules"] != nil {
		data["Rules"] = rules
	}
	var walk func(v any)
	walk = func(v any) {
		switch x := v.(type) {
		case []any:
			for _, e := range x {
				walk(e)
			}
		case map[string]any:
			if m, ok := x["RateBasedStatement"].(map[string]any); ok && m["EvaluationWindowSec"] == nil {
				m["EvaluationWindowSec"] = 300.0
			}
			for _, e := range x {
				walk(e)
			}
		}
	}
	walk(rules)
}
