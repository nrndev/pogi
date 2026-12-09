package iot

import (
	"encoding/json"
	"net/netip"
	"regexp"
	"strings"

	"github.com/nrndev/pogi/internal/core"
)

func malformed(format string, a ...any) error {
	return core.Errorf(400, "MalformedPolicyException", "Policy document is Malformed: "+format, a...)
}

var condOps = map[string]bool{}

func init() {
	for _, o := range strings.Fields(`StringEquals StringNotEquals StringEqualsIgnoreCase StringNotEqualsIgnoreCase StringLike StringNotLike
		NumericEquals NumericNotEquals NumericLessThan NumericLessThanEquals NumericGreaterThan NumericGreaterThanEquals
		DateEquals DateNotEquals DateLessThan DateLessThanEquals DateGreaterThan DateGreaterThanEquals
		Bool BinaryEquals IpAddress NotIpAddress ArnEquals ArnNotEquals ArnLike ArnNotLike Null`) {
		condOps[o] = true
	}
}

// checkPolicyDocument rejects what AWS IoT rejects when a policy is created: bad JSON, a version other than
// 2012-10-17, a missing Effect, Action or Resource, a Principal, an unknown condition operator or a bad IP range.
// Wording follows AWS's. Looser documents (an object for Statement, a lower-case effect) are accepted, as in AWS.
func checkPolicyDocument(doc string) error {
	var d struct {
		Version   string          `json:"Version"`
		Statement json.RawMessage `json:"Statement"`
	}
	if json.Unmarshal([]byte(doc), &d) != nil {
		return malformed("Invalid policy syntax.")
	}
	if d.Version != "2012-10-17" {
		return malformed("Unknown policy document version. It must be version 2012-10-17")
	}
	var stmts []map[string]json.RawMessage
	if json.Unmarshal(d.Statement, &stmts) != nil {
		var one map[string]json.RawMessage
		if json.Unmarshal(d.Statement, &one) != nil {
			return malformed("Invalid policy syntax.")
		}
		stmts = append(stmts, one)
	}
	for _, st := range stmts {
		for _, f := range []string{"Effect", "Action", "Resource"} {
			if _, ok := st[f]; !ok {
				if _, not := st["Not"+f]; !(f != "Effect" && not) {
					return malformed("Missing required field %s", f)
				}
			}
		}
		if _, ok := st["Principal"]; ok {
			return malformed("Has prohibited field Principal")
		}
		var cond map[string]map[string]json.RawMessage
		_ = json.Unmarshal(st["Condition"], &cond)
		for op, kv := range cond {
			base := strings.TrimSuffix(op, "IfExists")
			if i := strings.IndexByte(base, ':'); i >= 0 && (base[:i] == "ForAllValues" || base[:i] == "ForAnyValue") {
				base = base[i+1:]
			}
			if !condOps[base] {
				return malformed("Invalid Condition type : %s", op)
			}
			if base == "IpAddress" || base == "NotIpAddress" {
				for _, raw := range kv {
					var ips []string
					if json.Unmarshal(raw, &ips) != nil {
						var ip string
						_ = json.Unmarshal(raw, &ip)
						ips = []string{ip}
					}
					for _, ip := range ips {
						if _, err := netip.ParsePrefix(ip); err != nil {
							if _, err := netip.ParseAddr(ip); err != nil {
								return malformed("Invalid IP address in Conditions")
							}
						}
					}
				}
			}
		}
	}
	return nil
}

var policyNameRe = regexp.MustCompile(`^[\w+=,.@-]{1,128}$`)

func policyNameInvalid(name string) error {
	if policyNameRe.MatchString(name) {
		return nil
	}
	return invalid("1 validation error detected: Value at 'policyName' failed to satisfy constraint: Member must satisfy regular expression pattern: [\\w+=,.@-]+")
}
