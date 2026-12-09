package generic

import (
	"errors"
	"math/rand/v2"
	"regexp"

	"github.com/nrndev/pogi/internal/core"
)

// Bedrock AgentCore (control plane): CRUD only; nothing runs. The engine stores the resources; this file
// gives them AWS's ids (the name, a dash and ten characters), the states they pass through, the checks
// AWS makes before it changes one, and its error wording. The tables hold what differs per type.

const acSvc = "bedrock-agentcore-control"

// acHooks are the steps of one operation: checks that run before the engine, and changes to its output after.
type acHooks struct {
	pre  []func(c *Call) error
	post []func(c *Call, out map[string]any)
}

// errACDone, returned by a check, ends the call with an empty answer (a delete of what is not there).
var errACDone = errors.New("done")

var acOps = map[string]*acHooks{}

func acHook(op string) *acHooks { return acHookOf(acSvc, op) }

func acHookOf(svc, op string) *acHooks {
	h := acOps[svc+"/"+op]
	if h == nil {
		h = &acHooks{}
		acOps[svc+"/"+op] = h
		Override(svc, op, func(c *Call) (map[string]any, error) {
			for _, f := range h.pre {
				if err := f(c); err == errACDone {
					return map[string]any{}, nil
				} else if err != nil {
					return nil, err
				}
			}
			out, err := c.Default()
			if err == nil {
				for _, f := range h.post {
					f(c, out)
				}
			}
			return out, err
		})
	}
	return h
}

func acPre(op string, f func(c *Call) error) { h := acHook(op); h.pre = append(h.pre, f) }
func acPost(op string, f func(c *Call, out map[string]any)) {
	h := acHook(op)
	h.post = append(h.post, f)
}

// acID is an id of the kind AgentCore makes: the name, a dash and ten characters. Gateways, targets and
// rate limits use lower-case letters and digits, the rest also upper-case letters.
// acMint makes a create operation give its resource AWS's id before the engine makes up one.
func acMint(op, member, name string, lower bool) {
	acPre(op, func(c *Call) error {
		n := ""
		if name != "" {
			n = str(c.In[name])
		}
		c.In[member] = acID(n, lower)
		return nil
	})
}

func acID(name string, lower bool) string {
	set := "0123456789abcdefghijklmnopqrstuvwxyz"
	if !lower {
		set += "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	}
	b := make([]byte, 10)
	for i := range b {
		b[i] = set[rand.IntN(len(set))]
	}
	if name == "" {
		return string(b)
	}
	return name + "-" + string(b)
}

// acIDs says, per create operation, which request member the engine reads the new id from, which member
// carries the name the id starts with ("" for an id of ten characters only), and whether the id is lower case.
var acIDs = map[string]struct {
	member, name string
	lower        bool
}{
	"CreateGateway":          {"gatewayIdentifier", "name", true},
	"CreateGatewayTarget":    {"targetId", "", true},
	"CreateGatewayRateLimit": {"rateLimitId", "", true},
}

const (
	acGatewayGone = "Failed to retrieve gateway because it doesn't exist. Retry the request with a different resource identifier."
	acTargetGone  = "Failed to retrieve target because it doesn't exist. Retry the request with a different resource identifier."
)

// acNotFound is the not-found error of each operation, with {member} for a request member.
var acNotFound = map[string]string{
	"GetGatewayTarget": acTargetGone, "UpdateGatewayTarget": acTargetGone, "DeleteGatewayTarget": acTargetGone,
	"GetGatewayRateLimit": "Rate limit not found: {rateLimitId}", "UpdateGatewayRateLimit": "Rate limit not found: {rateLimitId}", "DeleteGatewayRateLimit": "Rate limit not found: {rateLimitId}",
	"GetGatewayRule": "GatewayRule {ruleId} not found", "UpdateGatewayRule": "GatewayRule {ruleId} not found", "DeleteGatewayRule": "GatewayRule {ruleId} not found",
}

var acHole = regexp.MustCompile(`\{\w+\}`)

// acFill puts the request's members into a message template.
func acFill(c *Call, msg string) string {
	return acHole.ReplaceAllStringFunc(msg, func(m string) string {
		switch m {
		case "{op}":
			return c.Op
		case "{account}":
			return c.Account
		}
		return str(c.In[m[1:len(m)-1]])
	})
}

func init() {
	acNotFound["GetGateway"] = acGatewayGone
	// A not-found error says what AWS says, not the engine's "Gateway not found".
	OnError(acSvc, func(c *Call, err error) error {
		e, ok := err.(*core.Error)
		msg, has := acNotFound[c.Op]
		if !ok || !has || e.Code != "ResourceNotFoundException" {
			return err
		}
		return c.Err("ResourceNotFoundException", "%s", acFill(c, msg))
	})

	for op, a := range acIDs {
		acMint(op, a.member, a.name, a.lower)
	}

	acPost("CreateAgentRuntime", func(c *Call, out map[string]any) { // the version a runtime starts at
		if r := c.Res; r != nil {
			r.Data["agentRuntimeVersion"] = "1"
			c.Put(r)
			out["agentRuntimeVersion"] = "1"
		}
	})
	acGateways()
}
