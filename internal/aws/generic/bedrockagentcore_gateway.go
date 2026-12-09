package generic

import (
	"github.com/nrndev/pogi/internal/core"
)

// Gateways: CREATING for a moment, then READY; the calls that change one wait for READY.

const (
	acNotReady  = "Cannot perform operation %s when gateway is in CREATING status"
	acRuleReady = "Gateway %s is not in READY state. Current status: Creating"
)

// acGateway is the gateway an operation names, or the not-found error.
func acGateway(c *Call) (*Resource, error) {
	r := aiFind(c, "Gateway", "gatewayIdentifier")
	if r == nil {
		return nil, c.Err("ResourceNotFoundException", "%s", acGatewayGone)
	}
	return r, nil
}

func acGatewayStatus(r *Resource) string { return str(derived(acSvc, r)["status"]) }

func acGateways() {
	Derive(acSvc, "Gateway", func(r *Resource) map[string]any {
		st := Step(r, "s", "CREATING", "READY")
		if r.Data["_t_s"] != nil && r.Data["_u"] != nil {
			st = Step(r, "s", "UPDATING", "READY")
		}
		id := r.IDs["gatewayIdentifier"]
		wid := map[string]any{}
		if st != "CREATING" {
			wid["workloadIdentityArn"] = core.ARN("bedrock-agentcore", r.Region, r.Account, "workload-identity-directory/default/workload-identity/"+id)
		}
		return map[string]any{"status": st, "gatewayId": id, "workloadIdentityDetails": wid}
	})
	// Targets and rules need a gateway that is READY.
	for _, op := range []string{"CreateGatewayTarget", "UpdateGatewayTarget", "DeleteGatewayTarget", "SynchronizeGatewayTargets"} {
		acPre(op, func(c *Call) error {
			g, err := acGateway(c)
			if err == nil && acGatewayStatus(g) == "CREATING" {
				return c.Err("ValidationException", acNotReady, c.Op)
			}
			return err
		})
	}
	for _, op := range []string{"CreateGatewayRule", "UpdateGatewayRule", "DeleteGatewayRule"} {
		acPre(op, func(c *Call) error {
			g, err := acGateway(c)
			if err == nil && acGatewayStatus(g) == "CREATING" {
				return c.Err("ValidationException", acRuleReady, str(c.In["gatewayIdentifier"]))
			}
			return err
		})
	}
	for _, op := range []string{"CreateGatewayRateLimit", "ListGatewayTargets", "ListGatewayRateLimits", "ListGatewayRules"} {
		acPre(op, func(c *Call) error { _, err := acGateway(c); return err })
	}
	acPre("DeleteGateway", func(c *Call) error {
		g, err := acGateway(c)
		if err == nil && acGatewayStatus(g) == "CREATING" {
			return c.Err("ValidationException", "DeleteGateway operation can't be performed on gateway when it is in Creating state. Retry the request when the gateway is in a valid state.")
		}
		return err
	})
	// The URL is on pogi's own host (a customer reaches nothing else); nothing serves it yet.
	acPost("CreateGateway", func(c *Call, out map[string]any) {
		r := c.Res
		host := "localhost"
		if c.Core != nil && c.Core.Host != "" {
			host = c.Core.Host
		}
		r.Data["gatewayUrl"] = "https://" + host + "/gateway/" + r.IDs["gatewayIdentifier"] + "/mcp"
		c.Put(r)
		out["gatewayUrl"] = r.Data["gatewayUrl"]
	})
	acPost("DeleteGateway", func(c *Call, out map[string]any) { out["status"] = "DELETING" })
	acPre("UpdateGateway", func(c *Call) error { _, err := acGateway(c); return err })
	acPost("UpdateGateway", func(c *Call, out map[string]any) {
		if r := c.Res; r != nil {
			Begin(r, "s")
			r.Data["_u"] = true
			c.Put(r)
			for k, v := range derived(acSvc, r) {
				out[k] = v
			}
		}
	})
}

func init() {
	// A rate limit is CREATING, then ACTIVE; a change makes it UPDATING for a moment.
	Derive(acSvc, "GatewayRateLimit", func(r *Resource) map[string]any {
		st := Step(r, "s", "CREATING", "ACTIVE")
		if r.Data["_u"] != nil {
			st = Step(r, "s", "UPDATING", "ACTIVE")
		}
		return map[string]any{"status": st, "gatewayIdentifier": r.IDs["gatewayIdentifier"], "rateLimitId": r.IDs["rateLimitId"]}
	})
	acPost("UpdateGatewayRateLimit", func(c *Call, out map[string]any) {
		if r := c.Res; r != nil {
			Begin(r, "s")
			r.Data["_u"] = true
			c.Put(r)
			out["status"] = "UPDATING"
		}
	})
	acPost("DeleteGatewayRateLimit", func(c *Call, out map[string]any) { out["status"] = "DELETING" })

	// A target change names the credential providers, and a target that is not there.
	acPre("UpdateGatewayTarget", func(c *Call) error {
		if len(asList(c.In["credentialProviderConfigurations"])) == 0 {
			return c.Err("ValidationException", "Credential provider configurations is not defined")
		}
		return nil
	})
	acPre("SynchronizeGatewayTargets", func(c *Call) error {
		for _, id := range aiStrList(c.In["targetIdList"]) {
			if c.Get("GatewayTarget", str(c.In["gatewayIdentifier"]), id) == nil {
				return c.Err("ResourceNotFoundException", "%s", acTargetGone)
			}
		}
		return nil
	})
}
