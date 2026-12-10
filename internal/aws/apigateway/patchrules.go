package apigateway

import (
	"slices"
	"strings"
)

// Which paths each v1 Update call accepts, and how AWS words the refusal. Two wordings exist:
//   - listed: the call names its paths per op ("Invalid patch path  '/x' specified for op 'replace'. Must be one of: [...]",
//     or "Please choose supported operations" when the op takes no path at all);
//   - plain: "Invalid patch path /x", with the paths each op may touch given as a prefix list.
type listedRule struct{ add, replace, remove []string }

var listedRules = map[string]listedRule{
	"UpdateAccount":              {[]string{"/cloudwatchRoleArn"}, []string{"/cloudwatchRoleArn"}, []string{"/cloudwatchRoleArn"}},
	"UpdateApiKey":               {[]string{"/stages", "/labels"}, []string{"/description", "/enabled", "/name", "/customerId"}, []string{"/stages", "/labels"}},
	"UpdateAuthorizer":           {[]string{"/providerARNs", "/identitySource"}, []string{"/name", "/type", "/authType", "/authorizerUri", "/authorizerCredentials", "/identitySource", "/identityValidationExpression", "/authorizerResultTtlInSeconds"}, []string{"/providerARNs", "/identitySource"}},
	"UpdateClientCertificate":    {nil, []string{"/description"}, nil},
	"UpdateDeployment":           {nil, []string{"/description"}, nil},
	"UpdateDocumentationPart":    {nil, []string{"/properties"}, nil},
	"UpdateDocumentationVersion": {nil, []string{"/description"}, nil},
	"UpdateModel":                {nil, []string{"/description", "/schema"}, nil},
	"UpdateRequestValidator":     {nil, []string{"/name", "/validateRequestParameters", "/validateRequestBody"}, nil},
	"UpdateResource":             {nil, []string{"/parentId", "/pathPart"}, nil},
	"UpdateUsage":                {nil, []string{"/remaining"}, nil},
	"UpdateVpcLink":              {nil, []string{"/name", "/description"}, nil},
	"UpdateUsagePlan": {
		add:     []string{"/apiStages", "/productCode", "/quota/period", "/quota/limit", "/quota/offset", "/throttle/rateLimit", "/throttle/burstLimit", "/apiStages/<apidId:stageName>/throttle/<resourcePath>/<httpMethod>/rateLimit", "/apiStages/<apidId:stageName>/throttle/<resourcePath>/<httpMethod>/burstLimit", "/apiStages/<apidId:stageName>/throttle"},
		replace: []string{"/name", "/description", "/productCode", "/quota/period", "/quota/limit", "/quota/offset", "/throttle/rateLimit", "/throttle/burstLimit", "/apiStages/<apidId:stageName>/throttle/<resourcePath>/<httpMethod>/rateLimit", "/apiStages/<apidId:stageName>/throttle/<resourcePath>/<httpMethod>/burstLimit", "/apiStages/<apidId:stageName>/throttle"},
		remove:  []string{"/apiStages", "/quota", "/throttle", "/productCode", "/apiStages/<apidId:stageName>/throttle/<resourcePath>/<httpMethod>", "/apiStages/<apidId:stageName>/throttle"},
	},
}

// plainRule lists, for each op, the path prefixes it may touch; any other path is "Invalid patch path <p>".
type plainRule struct{ add, replace, remove []string }

var plainRules = map[string]plainRule{
	"UpdateRestApi": {
		add: restApiPaths, replace: restApiPaths, remove: restApiPaths,
	},
	"UpdateGatewayResponse": {
		add: []string{"/responseParameters", "/responseTemplates"}, replace: []string{"/statusCode", "/responseParameters", "/responseTemplates"}, remove: []string{"/responseParameters", "/responseTemplates"},
	},
	"UpdateIntegration": {
		add: integrationPaths, replace: integrationPaths, remove: integrationPaths,
	},
	"UpdateMethod": {
		add: methodPaths, replace: methodPaths, remove: methodPaths,
	},
	"UpdateMethodResponse": {
		add: []string{"/responseParameters", "/responseModels"}, replace: []string{"/responseParameters", "/responseModels"}, remove: []string{"/responseParameters", "/responseModels"},
	},
	"UpdateIntegrationResponse": {
		add: integrationResponsePaths, replace: integrationResponsePaths, remove: integrationResponsePaths,
	},
}

var (
	restApiPaths = []string{"/name", "/description", "/apiKeySource", "/binaryMediaTypes", "/minimumCompressionSize", "/policy", "/version",
		"/disableExecuteApiEndpoint", "/endpointConfiguration/types", "/endpointConfiguration/vpcEndpointIds", "/endpointConfiguration/ipAddressType",
		"/securityPolicy", "/endpointAccessMode"}
	integrationPaths = []string{"/uri", "/httpMethod", "/timeoutInMillis", "/passthroughBehavior", "/cacheNamespace", "/cacheKeyParameters",
		"/requestParameters", "/requestTemplates", "/credentials", "/connectionType", "/connectionId", "/contentHandling", "/tlsConfig", "/responseTransferMode"}
	methodPaths = []string{"/authorizationType", "/authorizerId", "/apiKeyRequired", "/requestValidatorId", "/operationName", "/requestParameters",
		"/requestModels", "/authorizationScopes"}
	integrationResponsePaths = []string{"/selectionPattern", "/responseParameters", "/responseTemplates", "/contentHandling"}
)

// checkPatchPaths refuses the operations the call does not take, in AWS's wording.
func checkPatchPaths(call string, ops []patchOp) error {
	if call == "UpdateStage" {
		for _, op := range ops {
			if op.Op == "add" {
				return badRequest("Invalid add operation with path: %s", op.Path)
			}
			if !slices.Contains([]string{"replace", "remove", "copy"}, op.Op) {
				return badRequest("Invalid patch operation specified. Must be one of: 'replace', 'remove', 'copy'")
			}
		}
		return nil
	}
	if rule, ok := listedRules[call]; ok {
		for _, op := range ops {
			if !slices.Contains([]string{"add", "replace", "remove"}, op.Op) {
				return badRequest("Invalid patch operation specified. Must be 'add'|'remove'|'replace'")
			}
			var allowed []string
			switch op.Op {
			case "add":
				allowed = rule.add
			case "replace":
				allowed = rule.replace
			case "remove":
				allowed = rule.remove
			}
			if len(allowed) == 0 {
				return badRequest("Invalid patch path  '%s' specified for op '%s'. Please choose supported operations", op.Path, op.Op)
			}
			if !underAny(op.Path, allowed) {
				return badRequest("Invalid patch path  '%s' specified for op '%s'. Must be one of: [%s]", op.Path, op.Op, strings.Join(allowed, ", "))
			}
		}
		return nil
	}
	if rule, ok := plainRules[call]; ok {
		for _, op := range ops {
			if call == "UpdateRestApi" && !slices.Contains([]string{"add", "replace", "remove"}, op.Op) {
				return badRequest("Invalid patch operation specified. Must be one of: [add, replace, remove]")
			}
			var allowed []string
			switch op.Op {
			case "add":
				allowed = rule.add
			case "replace":
				allowed = rule.replace
			case "remove":
				allowed = rule.remove
			}
			if !underAny(op.Path, allowed) {
				return badRequest("Invalid patch path %s", op.Path)
			}
		}
	}
	return nil
}

// underAny is true when path is one of the prefixes or below one.
func underAny(path string, prefixes []string) bool {
	return slices.ContainsFunc(prefixes, func(p string) bool {
		return path == p || strings.HasPrefix(path, p+"/") || strings.Contains(p, "<") && strings.HasPrefix(path, p[:strings.Index(p, "<")])
	})
}
