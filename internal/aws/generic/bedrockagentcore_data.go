package generic

import (
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// Bedrock AgentCore (data plane): what a call names must exist in the control plane (a memory, a payment
// manager, a browser), and browser and code interpreter sessions are kept as records. No browser or
// interpreter runs, so the tools that need one are not here.

const adSvc = "bedrock-agentcore"

// acControlList is the resources of a control plane type in this account and region.
func acControlList(c *Call, typ string) []*Resource {
	if h := c.Hub(); h != nil {
		if s, ok := h.Service(acSvc).(*Service); ok {
			return s.List(c.Account, c.Region, typ)
		}
	}
	return nil
}

// acKnown says whether a control plane resource of the type is named by id, name or ARN.
func acKnown(c *Call, typ, v string) bool {
	return v != "" && slices.ContainsFunc(acControlList(c, typ), func(r *Resource) bool {
		return v == r.ID || v == r.Name || v == r.ARN || slices.Contains(acValues(r.IDs), v)
	})
}

func acValues(m map[string]string) []string {
	var out []string
	for _, v := range m {
		out = append(out, v)
	}
	return out
}

func adPre(op string, f func(c *Call) error) {
	h := acHookOf(adSvc, op)
	h.pre = append(h.pre, f)
}

func init() {
	for op, p := range map[string]struct{ typ, member, msg string }{
		"CreateEvent": {"Memory", "memoryId", "Memory not found: {memoryId}"}, "ListEvents": {"Memory", "memoryId", "Memory not found: {memoryId}"},
		"GetEvent": {"Memory", "memoryId", "Memory not found: {memoryId}"}, "DeleteEvent": {"Memory", "memoryId", "Memory not found: {memoryId}"},
		"ListActors": {"Memory", "memoryId", "Memory not found: {memoryId}"}, "ListSessions": {"Memory", "memoryId", "Memory not found: {memoryId}"},
		"IngestData":               {"Memory", "memoryId", "Memory not found: {memoryId}"},
		"StartMemoryExtractionJob": {"Memory", "memoryId", "MemoryItem does not exist"}, "ListMemoryExtractionJobs": {"Memory", "memoryId", "MemoryItem does not exist"},
		"BatchCreateMemoryRecords": {"Memory", "memoryId", "MemoryItem does not exist"}, "BatchUpdateMemoryRecords": {"Memory", "memoryId", "MemoryItem does not exist"},
		"BatchDeleteMemoryRecords": {"Memory", "memoryId", "MemoryItem does not exist"}, "GetMemoryRecord": {"Memory", "memoryId", "MemoryItem does not exist"},
		"DeleteMemoryRecord": {"Memory", "memoryId", "MemoryItem does not exist"}, "ListMemoryRecords": {"Memory", "memoryId", "MemoryItem does not exist"},
		"RetrieveMemoryRecords":     {"Memory", "memoryId", "MemoryItem does not exist"},
		"SaveBrowserSessionProfile": {"BrowserProfile", "profileIdentifier", "Browser profile not found: {profileIdentifier}"},
	} {
		adPre(op, func(c *Call) error {
			if !acKnown(c, p.typ, str(c.In[p.member])) {
				return c.Err("ResourceNotFoundException", "%s", acFill(c, p.msg))
			}
			return nil
		})
	}
	// A payment manager that is not there answers 403, whatever is asked of it.
	for _, op := range []string{"CreatePaymentInstrument", "GetPaymentInstrument", "ListPaymentInstruments", "DeletePaymentInstrument", "GetPaymentInstrumentBalance",
		"CreatePaymentSession", "GetPaymentSession", "ListPaymentSessions", "DeletePaymentSession", "ProcessPayment"} {
		adPre(op, func(c *Call) error {
			arn := str(c.In["paymentManagerArn"])
			if !strings.HasPrefix(arn, "arn:") {
				return c.Err("ValidationException", "paymentManagerArn is missing or does not match the required pattern")
			}
			if !acKnown(c, "PaymentManager", arn) {
				return c.Err("AccessDeniedException", "Payment manager not found")
			}
			return nil
		})
	}
	OnError(adSvc, func(c *Call, err error) error {
		if e, ok := err.(*core.Error); ok && e.Code == "ResourceNotFoundException" && strings.HasSuffix(c.Op, "ABTest") {
			return c.Err("ResourceNotFoundException", "AB test not found: abTestId=%s", str(c.In["abTestId"]))
		}
		return err
	})
	adSessions()
}

var adSessionID = regexp.MustCompile(`^[0-9a-zA-Z]{1,40}$`)

// adKind is one of the two session kinds: the control plane type, the built-in identifier, the member that
// names it and what a missing one is called.
var adKinds = map[string]struct{ typ, builtin, member, noun, stopGone string }{
	"Browser":         {"Browser", "aws.browser.v1", "browserIdentifier", "Browser", "Session not found: {sessionId}"},
	"CodeInterpreter": {"CodeInterpreter", "aws.codeinterpreter.v1", "codeInterpreterIdentifier", "Code Interpreter", "Sandbox session not found: {sessionId}"},
}

func adSessions() {
	for kind, k := range adKinds {
		typ := kind + "Session"
		check := func(c *Call) error { // the browser or interpreter must be the built-in one or one made
			v := str(c.In[k.member])
			if v != k.builtin && !acKnown(c, k.typ, v) {
				return c.Err("ResourceNotFoundException", "%s not found: %s", k.noun, v)
			}
			return nil
		}
		session := func(c *Call) (*Resource, error) {
			id := str(c.In["sessionId"])
			if !adSessionID.MatchString(id) {
				return nil, c.Err("ValidationException", "1 validation error detected: Value at 'sessionId' failed to satisfy constraint: Member must satisfy regular expression pattern: [0-9a-zA-Z]{1,40}")
			}
			for _, r := range c.List(typ) {
				if r.IDs["sessionId"] == id && r.IDs[k.member] == str(c.In[k.member]) {
					return r, nil
				}
			}
			return nil, c.Err("ResourceNotFoundException", "Session not found: %s", id)
		}
		Override(adSvc, "Start"+typ, func(c *Call) (map[string]any, error) {
			if err := check(c); err != nil {
				return nil, err
			}
			id, now := strings.ToUpper(randHex(32)), time.Now().UTC()
			data := map[string]any{"status": "READY", "sessionTimeoutSeconds": 900.0}
			for _, m := range []string{"name", "sessionTimeoutSeconds", "viewPort", "extensions", "enterprisePolicies", "profileConfiguration", "proxyConfiguration", "certificates", "filesystemConfigurations"} {
				if v, ok := c.In[m]; ok {
					data[m] = v
				}
			}
			out := map[string]any{k.member: str(c.In[k.member]), "sessionId": id, "createdAt": now.Format(time.RFC3339Nano)}
			if kind == "Browser" {
				host := "localhost"
				if c.Core != nil && c.Core.Host != "" {
					host = c.Core.Host
				}
				streams := map[string]any{"automationStream": map[string]any{"streamEndpoint": "wss://" + host + "/browser-streams/" + id + "/automation", "streamStatus": "ENABLED"},
					"liveViewStream": map[string]any{"streamEndpoint": "https://" + host + "/browser-streams/" + id + "/live-view"}}
				data["streams"], out["streams"] = streams, streams
			}
			c.Put(&Resource{Type: typ, Key: id, IDs: map[string]string{"sessionId": id, k.member: str(c.In[k.member])}, ID: id, Account: c.Account, Region: c.Svc.region(c.Region), Data: data, Created: now, Updated: now})
			return out, nil
		})
		Override(adSvc, "Get"+typ, func(c *Call) (map[string]any, error) {
			r, err := session(c)
			if err != nil {
				return nil, err
			}
			out := map[string]any{k.member: str(c.In[k.member]), "sessionId": r.ID, "createdAt": r.Created.Format(time.RFC3339Nano), "lastUpdatedAt": r.Updated.Format(time.RFC3339Nano)}
			for key, v := range r.Data {
				out[key] = v
			}
			for _, m := range []string{"certificates", "filesystemConfigurations", "enterprisePolicies", "extensions", "profileConfiguration", "proxyConfiguration", "sessionReplayArtifact"} {
				if _, ok := out[m]; !ok {
					out[m] = nil
				}
			}
			if kind == "CodeInterpreter" {
				delete(out, "lastUpdatedAt")
			}
			return out, nil
		})
		Override(adSvc, "Stop"+typ, func(c *Call) (map[string]any, error) {
			r, err := session(c)
			if err != nil {
				if e, ok := err.(*core.Error); ok && e.Code == "ResourceNotFoundException" {
					return nil, c.Err("ResourceNotFoundException", "%s", acFill(c, k.stopGone))
				}
				return nil, err
			}
			if r.Data["status"] == "TERMINATED" {
				return nil, c.Err("ConflictException", "Session already terminated: %s", r.ID)
			}
			r.Data["status"], r.Updated = "TERMINATED", time.Now().UTC()
			c.Put(r)
			return map[string]any{k.member: str(c.In[k.member]), "sessionId": r.ID, "lastUpdatedAt": r.Updated.Format(time.RFC3339Nano)}, nil
		})
		Override(adSvc, "List"+typ+"s", func(c *Call) (map[string]any, error) {
			if err := check(c); err != nil {
				return nil, err
			}
			if n, ok := c.In["maxResults"]; ok && aiNum(n) > 100 {
				return nil, c.Err("ValidationException", "1 validation error detected: Value at 'maxResults' failed to satisfy constraint: Member must have value less than or equal to 100")
			}
			if s := str(c.In["status"]); s != "" && s != "READY" && s != "TERMINATED" {
				return nil, c.Err("ValidationException", "1 validation error detected: Value at 'status' failed to satisfy constraint: Member must satisfy enum value set: [TERMINATED, READY]")
			}
			items := []any{}
			for _, r := range c.List(typ) {
				if r.IDs[k.member] != str(c.In[k.member]) || (str(c.In["status"]) != "" && r.Data["status"] != c.In["status"]) {
					continue
				}
				items = append(items, map[string]any{k.member: r.IDs[k.member], "sessionId": r.ID, "name": r.Data["name"], "status": r.Data["status"],
					"createdAt": r.Created.Format(time.RFC3339Nano), "lastUpdatedAt": r.Updated.Format(time.RFC3339Nano)})
			}
			return map[string]any{"items": items, "nextToken": nil}, nil
		})
	}
}
