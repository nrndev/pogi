package generic

import (
	"regexp"
	"strings"
	"time"
)

// The resource types of AgentCore that follow one pattern: an id AWS makes, an ARN, the states after a
// create, a conflict error for a taken name, and AWS's not-found wording.

type acKind struct {
	create   string   // the create operation
	idName   string   // the request member whose value the id starts with
	arn      string   // the ARN, with the id members in braces
	states   []string // the status after a create, then later ("" if the type has none)
	deleted  string   // the status a delete reports ("" if it reports none)
	dup      string   // the conflict code and message; %s is the name
	dupCode  string
	gone     string // the not-found message of a get, update and delete; {member} is a request member
	goneDel  string // ... of a delete, when it differs
	mixedCas bool   // ids with upper-case letters
}

var acKinds = map[string]acKind{
	"Browser":                   {create: "CreateBrowser", idName: "name", arn: "browser-custom/{browserId}", states: []string{"READY"}, deleted: "DELETED", dupCode: "ConflictException", dup: "Browser with name '%s' already exists in this account", gone: "Browser with ID {browserId} does not exist", mixedCas: true},
	"BrowserProfile":            {create: "CreateBrowserProfile", idName: "name", arn: "browser-profile/{profileId}", states: []string{"READY"}, deleted: "DELETED", dupCode: "ConflictException", dup: "Browser profile with name '%s' already exists in this account", gone: "Browser profile with ID {profileId} does not exist", mixedCas: true},
	"CodeInterpreter":           {create: "CreateCodeInterpreter", idName: "name", arn: "code-interpreter-custom/{codeInterpreterId}", states: []string{"READY"}, deleted: "DELETED", dupCode: "ConflictException", dup: "CodeInterpreter with name '%s' already exists in this account", gone: "Code interpreter with ID {codeInterpreterId} does not exist", mixedCas: true},
	"ConfigurationBundle":       {create: "CreateConfigurationBundle", idName: "bundleName", arn: "configuration-bundle/{bundleId}", deleted: "DELETING", gone: "Configuration bundle not found", mixedCas: true},
	"Memory":                    {create: "CreateMemory", idName: "name", arn: "memory/{memoryId}", states: []string{"CREATING", "ACTIVE"}, deleted: "DELETING", gone: "Resource not found during {op}: Failed to retrieve memory item for ID: {memoryId}", mixedCas: true},
	"Evaluator":                 {create: "CreateEvaluator", idName: "evaluatorName", arn: "evaluator/{evaluatorId}", states: []string{"ACTIVE"}, deleted: "DELETING", gone: "Evaluator does not exist", mixedCas: true},
	"PolicyEngine":              {create: "CreatePolicyEngine", idName: "name", arn: "policy-engine/{policyEngineId}", states: []string{"CREATING", "ACTIVE"}, deleted: "DELETING", gone: "Policy engine with ID {policyEngineId} not found"},
	"Policy":                    {create: "CreatePolicy", idName: "name", arn: "policy-engine/{policyEngineId}/policy/{policyId}", states: []string{"CREATING", "ACTIVE"}, deleted: "DELETING", dupCode: "ConflictException", dup: "Policy with the same name already exists", gone: "Policy with ID {policyId} not found"},
	"WorkloadIdentity":          {create: "CreateWorkloadIdentity", arn: "workload-identity-directory/default/workload-identity/{name}", gone: "WorkloadIdentity with id {name} not found.", goneDel: "WorkloadIdentity with name {name} not found."},
	"ApiKeyCredentialProvider":  {create: "CreateApiKeyCredentialProvider", arn: "token-vault/default/apikeycredentialprovider/{name}", dupCode: "ValidationException", dup: "Credential provider with name: %s already exists", gone: "ApiKeyCredentialProvider not found for {name}"},
	"Oauth2CredentialProvider":  {create: "CreateOauth2CredentialProvider", arn: "token-vault/default/oauth2credentialprovider/{name}", dupCode: "ValidationException", dup: "Credential provider with name: %s already exists", gone: "CredentialProvider not found"},
	"PaymentCredentialProvider": {create: "CreatePaymentCredentialProvider", arn: "token-vault/default/paymentcredentialprovider/{name}", gone: "PaymentCredentialProvider not found"},
}

// acParents are the operations that name a parent which must be there: the parent's type, the request
// member that names it, and the message.
var acParents = map[string]struct{ typ, member, msg string }{
	"CreatePolicy": {"PolicyEngine", "policyEngineId", "Policy engine with ID {policyEngineId} not found"},
	"ListPolicies": {"PolicyEngine", "policyEngineId", "Policy engine with ID {policyEngineId} not found"},
	"GetPolicy":    {"PolicyEngine", "policyEngineId", "Policy engine with ID {policyEngineId} not found"},
	"DeletePolicy": {"PolicyEngine", "policyEngineId", "Policy engine with ID {policyEngineId} not found"},
	"UpdatePolicy": {"PolicyEngine", "policyEngineId", "Policy engine with ID {policyEngineId} not found"},
}

// acPatterns are the name rules AWS enforces: the operation, the request member and the pattern. AWS
// words the failure without the value.
var acPatterns = map[string]struct{ member, pattern string }{
	"CreateMemory":              {"name", "[a-zA-Z][a-zA-Z0-9_]{0,47}"},
	"CreateConfigurationBundle": {"bundleName", "[a-zA-Z][a-zA-Z0-9_]{0,99}"},
	"CreateConsentPortal":       {"name", "[a-zA-Z0-9_-]{1,50}"},
	"CreateWorkloadIdentity":    {"name", "[A-Za-z0-9_.-]+"},
}

var acIDMember = map[string]string{ // the id member of each type
	"Browser": "browserId", "BrowserProfile": "profileId", "CodeInterpreter": "codeInterpreterId", "ConfigurationBundle": "bundleId", "Memory": "memoryId", "Evaluator": "evaluatorId",
	"PolicyEngine": "policyEngineId", "Policy": "policyId",
}

func init() {
	for typ, k := range acKinds {
		arnTemplates[acSvc+"/"+typ] = k.arn
		if m := acIDMember[typ]; m != "" {
			acMint(k.create, m, k.idName, !k.mixedCas)
		}
		acNotFound["Get"+typ], acNotFound["Update"+typ] = k.gone, k.gone
		acNotFound["Delete"+typ] = firstOf(k.goneDel, k.gone)
		if k.states != nil {
			Derive(acSvc, typ, func(r *Resource) map[string]any {
				st := Step(r, "s", k.states...)
				if r.Data["_u"] != nil && len(k.states) > 1 {
					st = Step(r, "s", "UPDATING", k.states[len(k.states)-1])
				}
				out := map[string]any{"status": st}
				switch typ {
				case "Memory":
					if r.Data["strategies"] == nil {
						out["strategies"] = []any{}
					}
					{
						out["extractionHealth"] = map[string]any{"failedMemoryExtractionJobCount": 0.0}
					}
				case "Evaluator":
					out["evaluatorType"], out["lockedForModification"], out["provider"] = "Custom", false, "Custom"
				case "Policy":
					if r.Data["enforcementMode"] == nil {
						out["enforcementMode"] = "ACTIVE"
					}
				}
				return out
			})
		}
		if typ == "Memory" || typ == "Policy" {
			acPost("Update"+typ, func(c *Call, out map[string]any) {
				if r := c.Res; r != nil {
					Begin(r, "s")
					r.Data["_u"] = true
					c.Put(r)
					if m, ok := out["memory"].(map[string]any); ok {
						m["status"] = "UPDATING"
					} else {
						out["status"] = "UPDATING"
					}
				}
			})
		}
		if typ == "PolicyEngine" || typ == "Policy" {
			acPost("Delete"+typ, func(c *Call, out map[string]any) { out["statusReasons"] = []any{"Deletion initiated by user"} })
		}
		if k.deleted != "" {
			acPost("Delete"+typ, func(c *Call, out map[string]any) { out["status"] = k.deleted })
		}
		if k.dup != "" {
			acPre(k.create, func(c *Call) error {
				m := firstOf(k.idName, "name")
				name := str(c.In[m])
				for _, r := range c.List(typ) {
					if name != "" && (str(r.Data[m]) == name || r.Name == name) && r.IDs["policyEngineId"] == str(c.In["policyEngineId"]) {
						return c.Err(k.dupCode, "%s", strings.Replace(k.dup, "%s", name, 1))
					}
				}
				return nil
			})
		}
	}
	for op, p := range acParents {
		acPre(op, func(c *Call) error {
			if aiFind(c, p.typ, p.member) == nil {
				return c.Err("ResourceNotFoundException", "%s", acFill(c, p.msg))
			}
			return nil
		})
	}
	for op, p := range acPatterns {
		re := regexp.MustCompile("^(?:" + p.pattern + ")$")
		acPre(op, func(c *Call) error {
			if v, ok := c.In[p.member].(string); ok && !re.MatchString(v) {
				return c.Err("ValidationException", "1 validation error detected: Value at '%s' failed to satisfy constraint: Member must satisfy regular expression pattern: %s", p.member, p.pattern)
			}
			return nil
		})
	}
}

func firstOf(a ...string) string {
	for _, s := range a {
		if s != "" {
			return s
		}
	}
	return ""
}

var _ = strings.ToLower

// A credential provider keeps its secret in a secret of its own (made by AWS, MANAGED), and the
// OAuth2 one answers with its callback URL and the provider's discovery document.
func init() {
	secret := func(r *Resource, kind string) map[string]any {
		return map[string]any{"secretArn": "arn:aws:secretsmanager:" + r.Region + ":" + r.Account + ":secret:bedrock-agentcore-identity!default/" + kind + "/" + r.Name + "-" + acID("", false)[:6]}
	}
	seed := func(typ, kind, key string) func(c *Call, out map[string]any) {
		return func(c *Call, out map[string]any) {
			r := c.Res
			r.Data[key] = secret(r, kind)
			r.Data[strings.Replace(key, "Arn", "Source", 1)] = "MANAGED"
			if typ == "Oauth2CredentialProvider" {
				host := "localhost"
				if c.Core != nil && c.Core.Host != "" {
					host = c.Core.Host
				}
				r.Data["callbackUrl"] = "https://" + host + "/identities/oauth2/callback/" + acID("", true)
				r.Data["status"] = "READY"
				acOAuthOutput(r)
			}
			c.Put(r)
			for k, v := range c.Fill(r) {
				out[k] = v
			}
		}
	}
	acPost("CreateApiKeyCredentialProvider", seed("ApiKeyCredentialProvider", "apikey", "apiKeySecretArn"))
	acPost("CreateOauth2CredentialProvider", seed("Oauth2CredentialProvider", "oauth2", "clientSecretArn"))
}

const (
	acPayMgr = "Payment manager not found: {paymentManagerId}"
	acNoData = "The specified dataset does not exist. Please verify the datasetId and try again."
)

func init() {
	for op, m := range map[string]string{
		"GetConfigurationBundle": "Configuration bundle not found", "UpdateConfigurationBundle": "Configuration bundle not found", "DeleteConfigurationBundle": "Configuration bundle not found",
		"GetConfigurationBundleVersion": "Configuration bundle not found",
		"GetConsentPortal":              "No consent portal found for id {consentPortalIdentifier}", "DeleteConsentPortal": "No consent portal found for id {consentPortalIdentifier}",
		"GetDataset": acNoData, "DeleteDataset": acNoData, "UpdateDataset": acNoData, "AddDatasetExamples": acNoData, "DeleteDatasetExamples": acNoData, "CreateDatasetVersion": acNoData,
		"GetHarness": "Agent with name {harnessId} not found.", "UpdateHarness": "Agent with name {harnessId} not found.", "DeleteHarness": "Agent with name {harnessId} not found.",
		"CreateHarnessEndpoint": "Agent with name {harnessId} not found.",
		"GetHarnessEndpoint":    "Endpoint {endpointName} not found for harness {harnessId}.", "DeleteHarnessEndpoint": "Endpoint {endpointName} not found for harness {harnessId}.",
		"GetOnlineEvaluationConfig": "Online evaluation configuration not found", "DeleteOnlineEvaluationConfig": "Online evaluation configuration not found", "UpdateOnlineEvaluationConfig": "Online evaluation configuration not found",
		"GetPaymentManager": acPayMgr, "DeletePaymentManager": acPayMgr, "UpdatePaymentManager": acPayMgr,
		"GetPaymentConnector":      "Payment connector not found: {paymentConnectorId}",
		"DeletePaymentConnector":   "Payment connector not found: connectorId={paymentConnectorId}, managerId={paymentManagerId}",
		"GetAgentRuntime":          "Agent with agentId: {agentRuntimeId}, accountId: {account}, and version: null not found!",
		"ListAgentRuntimeVersions": "Agent with agentId: {agentRuntimeId}, accountId: {account} not found!",
		"GetAgentRuntimeEndpoint":  "Agent endpoint with name {endpointName} not found for agent {agentRuntimeId}",
		"GetCapacityProvider":      "No capacity provider found with id {capacityProviderId}", "UpdateCapacityProvider": "No capacity provider found with id {capacityProviderId}", "DeleteCapacityProvider": "No capacity provider found with id {capacityProviderId}",
	} {
		acNotFound[op] = m
	}
	for op, p := range map[string]struct{ typ, member, msg string }{
		"CreateAgentRuntimeEndpoint": {"AgentRuntime", "agentRuntimeId", "Agent with agentId: {agentRuntimeId} not found"},
		"DeleteAgentRuntimeEndpoint": {"AgentRuntime", "agentRuntimeId", "Agent '{agentRuntimeId}' was not found. Please check the agent ID and try again."},
		"CreatePaymentConnector":     {"PaymentManager", "paymentManagerId", "Payment manager not found: managerId={paymentManagerId}"},
		"CreateHarnessEndpoint":      {"Harness", "harnessId", "Agent with name {harnessId} not found."},
	} {
		acParents[op] = p
		acPre(op, func(c *Call) error {
			if aiFind(c, p.typ, p.member) == nil {
				return c.Err("ResourceNotFoundException", "%s", acFill(c, p.msg))
			}
			return nil
		})
	}
	// A page of at least one.
	for _, op := range []string{"ListAgentRuntimes", "ListCodeInterpreters", "ListBrowsers", "ListBrowserProfiles"} {
		acPre(op, func(c *Call) error {
			if v, ok := c.In["maxResults"]; ok && aiNum(v) < 1 {
				return c.Err("ValidationException", "1 validation error detected: Value '%d' at 'maxResults' failed to satisfy constraint: Member must have value greater than or equal to 1", int(aiNum(v)))
			}
			return nil
		})
	}
	acPre("ListBrowserProfiles", func(c *Call) error {
		if v, ok := c.In["name"].(string); ok && !acProfileName.MatchString(v) {
			return c.Err("ValidationException", "1 validation error detected: Value '%s' at 'name' failed to satisfy constraint: Member must satisfy regular expression pattern: [a-zA-Z][a-zA-Z0-9_]{0,47}", v)
		}
		return nil
	})
	// A delete of a key that is not there succeeds.
	acPre("DeleteApiKeyCredentialProvider", func(c *Call) error {
		if aiFind(c, "ApiKeyCredentialProvider", "name") == nil {
			return errACDone
		}
		return nil
	})
	acPre("UpdateWorkloadIdentity", func(c *Call) error {
		for _, u := range aiStrList(c.In["allowedResourceOauth2ReturnUrls"]) {
			if !acReturnURL.MatchString(u) || len(u) > 2048 {
				return c.Err("ValidationException", "1 validation error detected: Value at 'allowedResourceOauth2ReturnUrls' failed to satisfy constraint: Member must satisfy constraint: [Member must have length less than or equal to 2048, Member must have length greater than or equal to 1, Member must satisfy regular expression pattern: \\w+:(\\/?\\/?)[^\\s]+]")
			}
		}
		return nil
	})
	acPre("DeleteBrowserProfile", func(c *Call) error {
		if str(c.In["clientToken"]) == "" {
			return c.Err("ValidationException", "Client token cannot be null or blank for browser profile deletion")
		}
		return nil
	})
	// The token vault is one per account, and there is nothing in it to set up.
	Override(acSvc, "GetTokenVault", func(c *Call) (map[string]any, error) {
		return map[string]any{"tokenVaultId": "default", "kmsConfiguration": map[string]any{"keyType": "ServiceManagedKey", "kmsKeyArn": nil}, "lastModifiedDate": float64(acStart.UnixMilli()) / 1000}, nil
	})
}

var (
	acReturnURL   = regexp.MustCompile(`^\w+:(/?/?)[^\s]+$`)
	acProfileName = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_]{0,47}$`)
	acStart       = time.Now()
)

// acDiscovery is the discovery document of the vendors whose address is known.
var acDiscovery = map[string]string{
	"googleOauth2ProviderConfig":     "https://accounts.google.com/.well-known/openid-configuration",
	"salesforceOauth2ProviderConfig": "https://login.salesforce.com/.well-known/openid-configuration",
}

// acOAuthOutput sets what a provider answers with from what it was given: the same, without the secret.
func acOAuthOutput(r *Resource) {
	in, _ := r.Data["oauth2ProviderConfigInput"].(map[string]any)
	if in == nil {
		return
	}
	o := map[string]any{}
	for k, v := range in {
		cfg, _ := v.(map[string]any)
		res := map[string]any{}
		for ck, cv := range cfg {
			if ck != "clientSecret" {
				res[ck] = cv
			}
		}
		if u := acDiscovery[k]; u != "" {
			res["oauthDiscovery"] = map[string]any{"discoveryUrl": u}
		}
		o[k] = res
	}
	r.Data["oauth2ProviderConfigOutput"] = o
}

func init() {
	acPost("UpdateOauth2CredentialProvider", func(c *Call, out map[string]any) {
		if r := c.Res; r != nil {
			acOAuthOutput(r)
			c.Put(r)
			out["oauth2ProviderConfigOutput"] = r.Data["oauth2ProviderConfigOutput"]
		}
	})
}
