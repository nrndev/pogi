package generic

import (
	"github.com/nrndev/pogi/internal/core"
	"regexp"
	"slices"
	"strconv"
	"strings"

	_ "embed"
	"encoding/json"
	"sync"
)

// The rules AWS WAF checks when a web ACL or rule group is written, and the capacity (WCU) a rule list uses.

//go:embed wafv2_catalog.json
var wafCatalogJSON []byte

// wafCat is AWS's managed rule group and marketplace product catalog, as recorded from AWS.
var wafCat = sync.OnceValue(func() (cat struct {
	Groups   []map[string]any `json:"groups"`
	Products []map[string]any `json:"products"`
	Versions map[string]struct {
		Default  string           `json:"default"`
		Versions []map[string]any `json:"versions"`
	} `json:"versions"`
}) {
	json.Unmarshal(wafCatalogJSON, &cat)
	return
})

// wafManagedWCU is the capacity of AWS's managed rule groups (the numbers in AWS's documentation).
var wafManagedWCU = map[string]float64{"AWSManagedRulesCommonRuleSet": 700, "AWSManagedRulesAdminProtectionRuleSet": 100, "AWSManagedRulesKnownBadInputsRuleSet": 200,
	"AWSManagedRulesSQLiRuleSet": 200, "AWSManagedRulesLinuxRuleSet": 200, "AWSManagedRulesUnixRuleSet": 100, "AWSManagedRulesWindowsRuleSet": 200,
	"AWSManagedRulesPHPRuleSet": 100, "AWSManagedRulesWordPressRuleSet": 100, "AWSManagedRulesAmazonIpReputationList": 25, "AWSManagedRulesAnonymousIpList": 50,
	"AWSManagedRulesBotControlRuleSet": 50, "AWSManagedRulesATPRuleSet": 50, "AWSManagedRulesACFPRuleSet": 50, "AWSManagedRulesAntiDDoSRuleSet": 50}

// wafAny makes a list of maps a []any, the list type the engine writes out.
func wafAny(l []map[string]any) []any {
	out := make([]any, len(l))
	for i, m := range l {
		out[i] = m
	}
	return out
}

func wafMap(v any) map[string]any { m, _ := v.(map[string]any); return m }

// wafWalk calls f for every statement map under v (a rule, a statement, or a list of them), with its parent kind.
func wafWalk(v any, parent string, f func(kind string, body map[string]any, parent string)) {
	switch x := v.(type) {
	case []any:
		for _, e := range x {
			wafWalk(e, parent, f)
		}
	case map[string]any:
		for k, e := range x {
			if k == "Statement" || k == "Statements" || k == "ScopeDownStatement" {
				wafWalk(e, parent, f)
			} else if body, ok := e.(map[string]any); ok && strings.HasSuffix(k, "Statement") {
				f(k, body, parent)
				wafWalk(body, k, f)
			}
		}
	}
}

// wafCapacity is the capacity units a rule list uses: a base cost for each statement type, plus 10 for
// each distinct text transformation (counted once across the whole list), 10 for a query-argument field,
// the base cost again for a JSON body, and 30 for each custom key of a rate-based statement.
func wafCapacity(c *Call, rules []any) (float64, error) {
	var n float64
	seen := map[string]bool{}
	for _, r := range rules {
		wafWalkRule(wafMap(r), func(kind string, body map[string]any) {
			base := 0.0
			switch kind {
			case "ByteMatchStatement":
				base = 2
				if p := str(body["PositionalConstraint"]); p == "CONTAINS" || p == "CONTAINS_WORD" {
					base = 10
				}
			case "GeoMatchStatement", "IPSetReferenceStatement", "LabelMatchStatement", "SizeConstraintStatement", "AsnMatchStatement":
				base = 1
			case "RegexMatchStatement":
				base = 3
			case "RegexPatternSetReferenceStatement":
				base = 25
			case "SqliMatchStatement":
				base = 20
				if str(body["SensitivityLevel"]) == "HIGH" {
					base = 30
				}
			case "XssMatchStatement":
				base = 40
			case "RateBasedStatement":
				base = 2 + 30*float64(len(asList(body["CustomKeys"])))
			case "ManagedRuleGroupStatement":
				base = wafOr(wafManagedWCU[str(body["Name"])], 50)
			case "RuleGroupReferenceStatement":
				for _, g := range c.List("RuleGroup") {
					if g.ARN == str(body["ARN"]) {
						base = asFloat(g.Data["Capacity"])
					}
				}
			}
			if f := wafMap(body["FieldToMatch"]); f != nil {
				if f["AllQueryArguments"] != nil || f["SingleQueryArgument"] != nil {
					base += 10
				}
				if f["JsonBody"] != nil {
					base *= 2
				}
			}
			n += base
			for _, key := range []string{"TextTransformations", "PreParseTextTransformations"} {
				for _, t := range asList(body[key]) {
					if ty := str(wafMap(t)["Type"]); ty != "NONE" && !seen[key+ty] {
						seen[key+ty] = true
						n += 10
					}
				}
			}
		})
	}
	return n, nil
}

func wafOr(a, b float64) float64 {
	if a != 0 {
		return a
	}
	return b
}

// wafWalkRule calls f for every statement of a rule, nested ones included.
func wafWalkRule(rule map[string]any, f func(kind string, body map[string]any)) {
	wafWalk(rule, "", func(kind string, body map[string]any, _ string) { f(kind, body) })
}

func wafRuleErr(reason, field, param string) error { return wafInvalid(field, param, reason) }

const (
	wafOne         = "You have used none or multiple values for a field that requires exactly one value."
	wafDupInfo     = "You have duplicated some of the information in the parameter."
	wafDupPrio     = "You have a duplicate priority. Priorities must be unique."
	wafNeedField   = "A required field is missing from the parameter."
	wafCapacityMsg = "You exceeded the capacity limit for a rule group or web ACL."
	wafRefMissing  = "AWS WAF couldn't find a resource that a parameter references."
)

// wafCheckRules applies the rules AWS WAF enforces on a rule list. kind is "WebACL" or "RuleGroup".
func wafCheckRules(c *Call, kind string, in map[string]any) error {
	if kind == "WebACL" {
		if d, ok := in["DefaultAction"].(map[string]any); ok && len(d) != 1 {
			return wafInvalid("DEFAULT_ACTION", "DefaultAction", wafOne)
		}
	}
	names, prios := map[string]bool{}, map[float64]bool{}
	for _, r := range asList(in["Rules"]) {
		m := wafMap(r)
		if names[str(m["Name"])] {
			return wafInvalid("RULE", str(m["Name"]), wafDupInfo)
		}
		names[str(m["Name"])] = true
		if p := asFloat(m["Priority"]); prios[p] {
			return wafInvalid("RULE", strconv.FormatFloat(p, 'f', -1, 64), wafDupPrio)
		} else {
			prios[p] = true
		}
		a, o := wafMap(m["Action"]), wafMap(m["OverrideAction"])
		if (m["Action"] == nil) == (m["OverrideAction"] == nil) || len(a) > 1 || len(o) > 1 || m["Action"] != nil && len(a) == 0 || m["OverrideAction"] != nil && len(o) == 0 {
			return wafInvalid("RULE", "Rule", wafOne)
		}
		var err error
		wafWalkRule(m, func(k string, body map[string]any) {
			if err == nil {
				err = wafCheckStatement(c, k, body, in)
			}
		})
		if err != nil {
			return err
		}
		wafWalk(m, "", func(k string, body map[string]any, parent string) {
			if err == nil && k == "RateBasedStatement" && (parent == "AndStatement" || parent == "OrStatement" || parent == "NotStatement") {
				err = wafInvalid("RATE_BASED_STATEMENT", "RateBasedStatement", "A reference in your rule statement is not valid.")
			}
		})
		if err != nil {
			return err
		}
	}
	return nil
}

func wafCheckStatement(c *Call, kind string, b map[string]any, in map[string]any) error {
	switch kind {
	case "RateBasedStatement":
		if w := b["EvaluationWindowSec"]; w != nil {
			if s := asFloat(w); s != 60 && s != 120 && s != 300 && s != 600 {
				return wafInvalid("RATE_BASED_STATEMENT", strconv.FormatFloat(s, 'f', -1, 64), "Your request in not valid.")
			}
		}
		switch str(b["AggregateKeyType"]) {
		case "CONSTANT":
			if b["ScopeDownStatement"] == nil {
				return wafInvalid("SCOPE_DOWN", "RateBasedStatement", wafNeedField)
			}
		case "FORWARDED_IP":
			if b["ForwardedIPConfig"] == nil {
				return wafInvalid("FORWARDED_IP_CONFIG", "RateBasedStatement", wafNeedField)
			}
		case "CUSTOM_KEYS":
			if len(asList(b["CustomKeys"])) == 0 {
				return wafInvalid("CUSTOM_KEYS", "RateBasedStatement", "You are missing at-least one of condition between some parameters or all parameters of object.")
			}
		}
	case "RuleGroupReferenceStatement":
		g := wafGroupARN(c, str(b["ARN"]))
		if g == nil {
			return wafErr("WAFNonexistentItemException", wafGone)
		}
		for _, o := range asList(b["RuleActionOverrides"]) {
			n := str(wafMap(o)["Name"])
			if !slices.ContainsFunc(asList(g.Data["Rules"]), func(r any) bool { return str(wafMap(r)["Name"]) == n }) {
				return wafInvalid("RULE_GROUP_REFERENCE_STATEMENT", n, wafRefMissing)
			}
		}
	case "ManagedRuleGroupStatement":
		if !wafManagedHas(str(b["VendorName"]), str(b["Name"]), str(b["Version"])) {
			return wafErr("WAFNonexistentItemException", wafGone)
		}
	case "IPSetReferenceStatement", "RegexPatternSetReferenceStatement":
		typ := map[string]string{"IPSetReferenceStatement": "IPSet", "RegexPatternSetReferenceStatement": "RegexPatternSet"}[kind]
		found := false
		for _, r := range c.List(typ) {
			found = found || r.ARN == str(b["ARN"])
		}
		if !found {
			return wafErr("WAFNonexistentItemException", wafGone)
		}
	}
	if pre := asList(b["PreParseTextTransformations"]); len(pre) > 0 {
		f := wafMap(b["FieldToMatch"])
		if f["SingleQueryArgument"] == nil && f["AllQueryArguments"] == nil {
			return wafInvalid("PRE_PARSE_TEXT_TRANSFORMATION", "PreParseTextTransformation", "PreParseTextTransformations is only supported for SingleQueryArgument and AllQueryArguments field to match types.")
		}
	}
	return nil
}

// wafManagedHas says whether AWS has such a managed rule group (and version, when named).
func wafManagedHas(vendor, name, version string) bool {
	for _, g := range wafCat().Groups {
		if g["VendorName"] == vendor && g["Name"] == name {
			if v, ok := wafCat().Versions[vendor+"/"+name]; ok && version != "" {
				return slices.ContainsFunc(v.Versions, func(e map[string]any) bool { return e["Name"] == version })
			}
			return true
		}
	}
	return false
}

func wafGroupARN(c *Call, arn string) *Resource {
	for _, g := range c.List("RuleGroup") {
		if g.ARN == arn {
			return g
		}
	}
	return nil
}

// wafRegex says whether a regular expression is accepted: AWS WAF refuses look-around, and a pattern
// that can match nothing at all (".*").
func wafRegex(p string) bool {
	for _, la := range []string{"(?=", "(?!", "(?<=", "(?<!"} {
		if strings.Contains(p, la) {
			return false
		}
	}
	re, err := regexp.Compile(strings.ReplaceAll(p, `\C`, ".")) // AWS accepts \C (one byte), which Go does not know
	return err == nil && !re.MatchString("")
}

// wafWrite checks what a Create or Update call writes (a rule list, its references, monetization, regular
// expressions) and returns the capacity it uses. old is the entity being updated, nil on create.
func wafWrite(c *Call, typ string, in map[string]any, old *Resource) (float64, error) {
	switch typ {
	case "RegexPatternSet":
		for _, e := range asList(in["RegularExpressionList"]) {
			if p := str(wafMap(e)["RegexString"]); !wafRegex(p) {
				return 0, wafInvalid("REGEX_PATTERN_SET", p, wafBadForm)
			}
		}
		return 0, nil
	case "WebACL", "RuleGroup":
	default:
		return 0, nil
	}
	if in["MonetizationConfig"] != nil && str(c.In["Scope"]) == "REGIONAL" {
		return 0, wafErr("WAFInvalidOperationException", wafNoMonetization)
	}
	if err := wafCheckRules(c, typ, in); err != nil {
		return 0, err
	}
	rules := asList(in["Rules"])
	for _, r := range rules {
		m := wafMap(r)
		a := wafMap(m["Action"])
		if a["Monetize"] != nil {
			if in["MonetizationConfig"] == nil {
				return 0, core.Errorf(400, "WAFInvalidParameterException", "MonetizeAction requires MonetizationConfig to be configured on the %s. Provide a MonetizationConfig with payment network details.", typ)
			}
			if wafMap(wafMap(m["Statement"])["RateBasedStatement"]) != nil {
				return 0, wafInvalid("RULE_ACTION", "MonetizeAction(priceMultiplier=null)", "The parameter value isn't supported.")
			}
		}
		if k := str(wafMap(wafMap(a["Block"])["CustomResponse"])["CustomResponseBodyKey"]); k != "" && wafMap(in["CustomResponseBodies"])[k] == nil {
			return 0, wafInvalid("CUSTOM_RESPONSE", k, wafRefMissing)
		}
	}
	if mc := wafMap(in["MonetizationConfig"]); mc != nil && len(asList(mc["ConnectedAccountConfigs"])) > 0 {
		return 0, wafErr("WAFNonexistentItemException", "The specified connected account does not exist. Verify the ConnectedAccountArn. If the account was deleted and recreated, it has a new ARN - use the current one from the Payments console.")
	}
	if t := wafMap(wafMap(in["ChallengeConfig"])["ImmunityTimeProperty"]); t != nil && asFloat(t["ImmunityTime"]) < 300 {
		return 0, wafInvalid("CHALLENGE_CONFIG", strconv.FormatFloat(asFloat(t["ImmunityTime"]), 'f', -1, 64), "The parameter value is out of bounds.")
	}
	n, err := wafCapacity(c, rules)
	if err != nil {
		return 0, err
	}
	switch {
	case typ == "WebACL" && n > 5000:
		return 0, wafInvalid("WEB_ACL", strconv.FormatFloat(n, 'f', -1, 64), wafCapacityMsg)
	case typ == "RuleGroup":
		have := asFloat(in["Capacity"])
		if old != nil {
			have = asFloat(old.Data["Capacity"])
		}
		if n > have {
			return 0, wafInvalid("RULE_GROUP", strconv.FormatFloat(n, 'f', -1, 64), wafCapacityMsg)
		}
	}
	return n, nil
}

const wafNoMonetization = "Monetization is not available for regional resources. Use CloudFront scope to configure monetization."
