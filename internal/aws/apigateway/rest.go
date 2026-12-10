package apigateway

import (
	"bytes"
	"cmp"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/nrndev/pogi/internal/core"
)

// The v1 wire shapes double as state: their JSON is what AWS returns.

// RestApi is a v1 REST API.
type RestApi struct {
	ID                        string                 `json:"id"`
	Name                      string                 `json:"name"`
	Description               string                 `json:"description,omitempty"`
	CreatedDate               Time                   `json:"createdDate"`
	Version                   string                 `json:"version,omitempty"`
	BinaryMediaTypes          []string               `json:"binaryMediaTypes,omitempty"`
	MinimumCompressionSize    *int                   `json:"minimumCompressionSize,omitempty"`
	ApiKeySource              string                 `json:"apiKeySource,omitempty"`
	EndpointConfiguration     *EndpointConfiguration `json:"endpointConfiguration,omitempty"`
	Policy                    string                 `json:"policy,omitempty"`
	Tags                      map[string]string      `json:"tags,omitempty"`
	DisableExecuteApiEndpoint bool                   `json:"disableExecuteApiEndpoint"`
	SecurityPolicy            string                 `json:"securityPolicy,omitempty"`
	EndpointAccessMode        string                 `json:"endpointAccessMode,omitempty"`
	RootResourceID            string                 `json:"rootResourceId"`
	ApiStatus                 string                 `json:"apiStatus,omitempty"`
	Warnings                  []string               `json:"warnings,omitempty"` // import answers only, never stored
}

type EndpointConfiguration struct {
	Types          []string `json:"types,omitempty"`
	VpcEndpointIds []string `json:"vpcEndpointIds,omitempty"`
	IpAddressType  string   `json:"ipAddressType,omitempty"`
}

// restAPI is a REST API with everything under it.
// liveSettings is what a deployment copies from the API: the stages keep serving it until the next deployment.
type liveSettings struct {
	Set            bool
	Disabled       bool
	MinCompression *int
}

type restAPI struct {
	RestApi
	Account     string                 `json:"account"`
	Region      string                 `json:"region"`
	Resources   map[string]*Resource   `json:"resources"`
	Deployments map[string]*Deployment `json:"deployments"`
	Stages      map[string]*Stage      `json:"stages"`
	Authorizers map[string]*Authorizer `json:"authorizers"`
	Live        liveSettings           `json:"live,omitempty"` // the API-level settings the stages serve: they change with a deployment
	// stored for templates and clients; requests are not checked against them
	Models       map[string]*Model            `json:"models,omitempty"`           // by name
	Validators   map[string]*RequestValidator `json:"validators,omitempty"`       // by id
	GatewayResps map[string]*GatewayResponse  `json:"gatewayResponses,omitempty"` // by response type
	DocParts     map[string]*DocPart          `json:"docParts,omitempty"`         // documentation parts by id
	DocVersions  map[string]*DocVersion       `json:"docVersions,omitempty"`      // by version name
	Snaps        map[string]apiSummary        `json:"snaps,omitempty"`            // what each deployment captured, by deployment id
}

// Model is a JSON schema models of requests and responses refer to.
type Model struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	Schema      string `json:"schema,omitempty"`
	ContentType string `json:"contentType,omitempty"`
}

type RequestValidator struct {
	ID                        string `json:"id"`
	Name                      string `json:"name"`
	ValidateRequestBody       bool   `json:"validateRequestBody"`
	ValidateRequestParameters bool   `json:"validateRequestParameters"`
}

type GatewayResponse struct {
	ResponseType       string            `json:"responseType"`
	StatusCode         string            `json:"statusCode,omitempty"`
	ResponseParameters map[string]string `json:"responseParameters"`
	ResponseTemplates  map[string]string `json:"responseTemplates"`
	DefaultResponse    bool              `json:"defaultResponse"`
}

type Resource struct {
	ID              string             `json:"id"`
	ParentID        string             `json:"parentId,omitempty"`
	PathPart        string             `json:"pathPart,omitempty"`
	Path            string             `json:"path"`
	ResourceMethods map[string]*Method `json:"resourceMethods,omitempty"`
}

// resourceView is a resource as the Get calls show it: its methods are empty stubs unless embed=methods asks for them.
type resourceView struct {
	*Resource
	ResourceMethods map[string]any `json:"resourceMethods,omitempty"`
}

func (res *Resource) view(r *http.Request) *resourceView {
	v := &resourceView{Resource: res}
	if len(res.ResourceMethods) > 0 {
		v.ResourceMethods = map[string]any{}
		for verb, m := range res.ResourceMethods {
			if slices.Contains(r.URL.Query()["embed"], "methods") {
				v.ResourceMethods[verb] = m
			} else {
				v.ResourceMethods[verb] = map[string]any{}
			}
		}
	}
	return v
}

type Method struct {
	HTTPMethod          string                     `json:"httpMethod"`
	AuthorizationType   string                     `json:"authorizationType"`
	AuthorizerID        string                     `json:"authorizerId,omitempty"`
	ApiKeyRequired      bool                       `json:"apiKeyRequired"`
	RequestValidatorID  string                     `json:"requestValidatorId,omitempty"`
	OperationName       string                     `json:"operationName,omitempty"`
	RequestParameters   map[string]bool            `json:"requestParameters,omitempty"`
	RequestModels       map[string]string          `json:"requestModels,omitempty"`
	AuthorizationScopes []string                   `json:"authorizationScopes,omitempty"`
	MethodResponses     map[string]*MethodResponse `json:"methodResponses,omitempty"`
	MethodIntegration   *Integration               `json:"methodIntegration,omitempty"`
}

type MethodResponse struct {
	StatusCode         string            `json:"statusCode"`
	ResponseParameters map[string]bool   `json:"responseParameters,omitempty"`
	ResponseModels     map[string]string `json:"responseModels,omitempty"`
}

// Integration is a method's backend; HTTPMethod is the integration's own method.
type Integration struct {
	Type                 string                          `json:"type"`
	HTTPMethod           string                          `json:"httpMethod,omitempty"`
	URI                  string                          `json:"uri,omitempty"`
	ConnectionType       string                          `json:"connectionType,omitempty"`
	ConnectionID         string                          `json:"connectionId,omitempty"`
	Credentials          string                          `json:"credentials,omitempty"`
	RequestParameters    map[string]string               `json:"requestParameters,omitempty"`
	RequestTemplates     map[string]string               `json:"requestTemplates,omitempty"`
	PassthroughBehavior  string                          `json:"passthroughBehavior,omitempty"`
	ContentHandling      string                          `json:"contentHandling,omitempty"`
	ResponseTransferMode string                          `json:"responseTransferMode,omitempty"`
	TimeoutInMillis      int                             `json:"timeoutInMillis"`
	CacheNamespace       string                          `json:"cacheNamespace,omitempty"`
	CacheKeyParameters   []string                        `json:"cacheKeyParameters"`
	IntegrationResponses map[string]*IntegrationResponse `json:"integrationResponses,omitempty"`
	TlsConfig            any                             `json:"tlsConfig,omitempty"`
}

type IntegrationResponse struct {
	StatusCode         string            `json:"statusCode"`
	SelectionPattern   string            `json:"selectionPattern"`
	ResponseParameters map[string]string `json:"responseParameters,omitempty"`
	ResponseTemplates  map[string]string `json:"responseTemplates,omitempty"`
	ContentHandling    string            `json:"contentHandling,omitempty"`
}

// nullEmpty shows a template that was set to "" as null, as AWS does.
func nullEmpty(m map[string]string) map[string]*string {
	if m == nil {
		return nil
	}
	out := make(map[string]*string, len(m))
	for k, v := range m {
		if v != "" {
			out[k] = &v
		} else {
			out[k] = nil
		}
	}
	return out
}

func (ir IntegrationResponse) MarshalJSON() ([]byte, error) {
	type plain IntegrationResponse
	return json.Marshal(struct {
		plain
		ResponseTemplates map[string]*string `json:"responseTemplates,omitempty"`
	}{plain(ir), nullEmpty(ir.ResponseTemplates)})
}

func (in Integration) MarshalJSON() ([]byte, error) {
	type plain Integration
	return json.Marshal(struct {
		plain
		RequestTemplates map[string]*string `json:"requestTemplates,omitempty"`
	}{plain(in), nullEmpty(in.RequestTemplates)})
}

// apiSummary is a deployment's snapshot: resource path, then verb, then the method's auth settings.
type apiSummary map[string]map[string]map[string]any

// deploymentView adds the snapshot to a deployment when the caller asked for embed=apisummary.
func (a *restAPI) deploymentView(d *Deployment, r *http.Request) any {
	for _, e := range r.URL.Query()["embed"] {
		if strings.EqualFold(e, "apisummary") {
			sum := a.Snaps[d.ID]
			if sum == nil {
				sum = apiSummary{}
			}
			return &struct {
				*Deployment
				ApiSummary apiSummary `json:"apiSummary"`
			}{d, sum}
		}
	}
	return d
}

type Deployment struct {
	ID          string `json:"id"`
	Description string `json:"description,omitempty"`
	CreatedDate Time   `json:"createdDate"`
}

// MarshalJSON shows variables as {} when they were given empty, and leaves them out when never given.
func (s Stage) MarshalJSON() ([]byte, error) {
	type plain Stage
	v := struct {
		plain
		Variables *map[string]string `json:"variables,omitempty"`
	}{plain: plain(s)}
	if s.Variables != nil {
		v.Variables = &s.Variables
	}
	return json.Marshal(v)
}

// AccessLog is a stage's access log setting.
type AccessLog struct {
	DestinationArn string `json:"destinationArn,omitempty"`
	Format         string `json:"format,omitempty"`
}

type Stage struct {
	DeploymentID         string            `json:"deploymentId,omitempty"`
	StageName            string            `json:"stageName"`
	Description          string            `json:"description,omitempty"`
	CacheClusterEnabled  bool              `json:"cacheClusterEnabled"`
	CacheClusterSize     string            `json:"cacheClusterSize,omitempty"`
	CacheClusterStatus   string            `json:"cacheClusterStatus,omitempty"`
	MethodSettings       map[string]any    `json:"methodSettings"`
	Variables            map[string]string `json:"variables,omitempty"`
	DocumentationVersion string            `json:"documentationVersion,omitempty"`
	AccessLogSettings    *AccessLog        `json:"accessLogSettings,omitempty"`
	CanarySettings       any               `json:"canarySettings,omitempty"`
	TracingEnabled       bool              `json:"tracingEnabled"`
	WebAclArn            string            `json:"webAclArn,omitempty"`
	ClientCertificateID  string            `json:"clientCertificateId,omitempty"`
	Tags                 map[string]string `json:"tags,omitempty"`
	CreatedDate          Time              `json:"createdDate"`
	LastUpdatedDate      Time              `json:"lastUpdatedDate"`
}

// defaults fills what AWS always shows for a stage: no cache cluster and no method settings.
func (st *Stage) defaults() {
	if st.MethodSettings == nil {
		st.MethodSettings = map[string]any{}
	}
	// ponytail: the cache is there at once; AWS takes minutes to go from CREATE_IN_PROGRESS to AVAILABLE.
	st.CacheClusterStatus = "NOT_AVAILABLE"
	if st.CacheClusterEnabled {
		st.CacheClusterStatus = "AVAILABLE"
	}
}

type Authorizer struct {
	ID                           string   `json:"id"`
	Name                         string   `json:"name"`
	Type                         string   `json:"type"`
	ProviderARNs                 []string `json:"providerARNs,omitempty"`
	AuthType                     string   `json:"authType,omitempty"`
	AuthorizerURI                string   `json:"authorizerUri,omitempty"`
	AuthorizerCredentials        string   `json:"authorizerCredentials,omitempty"`
	IdentitySource               string   `json:"identitySource,omitempty"`
	IdentityValidationExpression string   `json:"identityValidationExpression,omitempty"`
	AuthorizerResultTtlInSeconds *int     `json:"authorizerResultTtlInSeconds,omitempty"`
}

type ApiKey struct {
	ID              string            `json:"id"`
	Value           string            `json:"value,omitempty"`
	Name            string            `json:"name,omitempty"`
	CustomerID      string            `json:"customerId,omitempty"`
	Description     string            `json:"description,omitempty"`
	Enabled         bool              `json:"enabled"`
	StageKeys       []string          `json:"stageKeys"` // "<api id>/<stage>"
	CreatedDate     Time              `json:"createdDate"`
	LastUpdatedDate Time              `json:"lastUpdatedDate"`
	Tags            map[string]string `json:"tags,omitempty"`
}

type UsagePlan struct {
	ID          string            `json:"id"`
	Name        string            `json:"name"`
	Description string            `json:"description,omitempty"`
	ApiStages   []ApiStage        `json:"apiStages"`
	Throttle    any               `json:"throttle,omitempty"`
	Quota       any               `json:"quota,omitempty"`
	ProductCode string            `json:"productCode,omitempty"`
	Tags        map[string]string `json:"tags"`
}

type ApiStage struct {
	ApiID    string `json:"apiId"`
	Stage    string `json:"stage"`
	Throttle any    `json:"throttle,omitempty"`
}

// restHandler is a management operation on the REST API named in the path.
type restHandler func(a *restAPI, r *http.Request, c *core.Ctx) (int, any, error)

// v1 resolves the caller's REST API {api} for h; lock held.
func (s *Service) v1(h restHandler) handler {
	return func(r *http.Request, c *core.Ctx) (int, any, error) {
		a := s.st.Rest[r.PathValue("api")]
		if a == nil || a.Account != c.Account || a.Region != c.Region {
			return 0, nil, notFound("Invalid API identifier specified %s:%s", c.Account, r.PathValue("api"))
		}
		return h(a, r, c)
	}
}

// v1Stage is v1 for the operations that name a stage: AWS answers a missing API with the stage message.
func (s *Service) v1Stage(h restHandler) handler {
	return func(r *http.Request, c *core.Ctx) (int, any, error) {
		if a := s.st.Rest[r.PathValue("api")]; a == nil || a.Account != c.Account || a.Region != c.Region {
			return 0, nil, notFound("Invalid stage identifier specified")
		}
		return s.v1(h)(r, c)
	}
}

// v1Resource is v1 for PutMethod: AWS answers a missing API with the resource message.
func (s *Service) v1Resource(h restHandler) handler {
	return func(r *http.Request, c *core.Ctx) (int, any, error) {
		if a := s.st.Rest[r.PathValue("api")]; a == nil || a.Account != c.Account || a.Region != c.Region {
			return 0, nil, notFound("Invalid Resource identifier specified")
		}
		return s.v1(h)(r, c)
	}
}

// view is the REST API as a read answers it: tags are {} when there are none (Create leaves them out).
func (a *restAPI) view() *restApiView {
	out := &restApiView{RestApi: a.RestApi, Tags: a.Tags}
	if out.Tags == nil {
		out.Tags = map[string]string{}
	}
	return out
}

// restApiView shows tags even when empty; its Tags hides the one in RestApi when encoded.
type restApiView struct {
	RestApi
	Tags map[string]string `json:"tags"`
}

// checkEnums refuses a key source or access mode AWS does not know; it runs after an update.
func (a *RestApi) checkEnums() error {
	if !slices.Contains([]string{"HEADER", "AUTHORIZER"}, cmp.Or(a.ApiKeySource, "HEADER")) {
		return badRequest("Invalid Api Key Source.")
	}
	if !slices.Contains([]string{"", "STRICT", "BASIC"}, a.EndpointAccessMode) {
		return badRequest("Invalid endpoint access mode")
	}
	return nil
}

func (a *restAPI) resource(id string) (*Resource, error) { return find(a.Resources, id, "Resource") }

// method returns the resource and method named in the path; m is nil when only the resource exists.
func (a *restAPI) method(r *http.Request) (res *Resource, m *Method, err error) {
	if res, err = a.resource(r.PathValue("res")); err != nil {
		return nil, nil, err
	}
	if m = res.ResourceMethods[r.PathValue("verb")]; m == nil {
		return res, nil, notFound("Invalid Method identifier specified")
	}
	return res, m, nil
}

// integration returns the integration of the method named in the path.
func (a *restAPI) integration(r *http.Request) (*Integration, error) {
	res, m, err := a.method(r)
	if res != nil && m == nil {
		return nil, notFound("Invalid Method identifier specified")
	}
	if err != nil {
		return nil, err
	}
	if m.MethodIntegration == nil {
		return nil, notFound("Invalid Integration identifier specified")
	}
	return m.MethodIntegration, nil
}

func (s *Service) restRoutes() {
	const api = "/restapis/{api}"
	const res = api + "/resources/{res}"
	const verb = res + "/methods/{verb}"
	const integ = verb + "/integration"
	s.route("POST /restapis", "CreateRestApi", s.createRestApi)
	s.route("GET /restapis", "GetRestApis", func(r *http.Request, c *core.Ctx) (int, any, error) {
		list := []*restApiView{}
		for _, id := range core.SortedKeys(s.st.Rest) {
			if a := s.st.Rest[id]; a.Account == c.Account && a.Region == c.Region {
				list = append(list, a.view())
			}
		}
		out, err := pageOf(r, list)
		return 200, out, err
	})
	s.route("GET "+api, "GetRestApi", s.v1(func(a *restAPI, r *http.Request, c *core.Ctx) (int, any, error) {
		return 200, a.view(), nil
	}))
	s.route("PATCH "+api, "UpdateRestApi", s.v1(func(a *restAPI, r *http.Request, c *core.Ctx) (int, any, error) {
		before := a.RestApi
		err := patch(r, &a.RestApi)
		if err == nil {
			err = a.checkEnums()
		}
		if err != nil {
			a.RestApi = before
			return 0, nil, err
		}
		return 200, a.view(), nil
	}))
	s.route("PUT "+api, "PutRestApi", s.v1(func(a *restAPI, r *http.Request, c *core.Ctx) (int, any, error) {
		upd := clone(a) // a bad document leaves the API untouched
		warnings, err := upd.load(core.Body(r), r.URL.Query().Get("mode") == "overwrite", r.URL.Query().Get("basepath"))
		if err == nil {
			err = failOnWarnings(r, warnings)
		}
		if err != nil {
			return 0, nil, err
		}
		*a = *upd
		out := a.view()
		out.Warnings = warnings
		return 200, out, nil
	}))
	s.route("DELETE "+api, "DeleteRestApi", s.v1(func(a *restAPI, r *http.Request, c *core.Ctx) (int, any, error) {
		var used []string
		for _, name := range core.SortedKeys(s.st.Domains) {
			for _, bm := range s.st.Domains[name].Mappings {
				if bm.RestAPIID == a.ID && !slices.Contains(used, name) {
					used = append(used, name)
				}
			}
		}
		if len(used) > 0 {
			return 0, nil, badRequest("Deleting RestApi %s failed. Please remove all base path mappings related to the RestApi in your domains: %s", a.ID, strings.Join(used, ", "))
		}
		delete(s.st.Rest, a.ID)
		return http.StatusAccepted, nil, nil
	}))

	// resources
	s.route("GET "+api+"/resources", "GetResources", s.v1(func(a *restAPI, r *http.Request, c *core.Ctx) (int, any, error) {
		list := slices.SortedFunc(maps.Values(a.Resources), func(x, y *Resource) int { return strings.Compare(x.Path, y.Path) })
		views := make([]*resourceView, len(list))
		for i, res := range list {
			views[i] = res.view(r)
		}
		out, err := pageOf(r, views)
		return 200, out, err
	}))
	s.route("GET "+res, "GetResource", s.v1Resource(func(a *restAPI, r *http.Request, c *core.Ctx) (int, any, error) {
		res, err := a.resource(r.PathValue("res"))
		if err != nil {
			return 0, nil, err
		}
		return 200, res.view(r), nil
	}))
	s.route("POST "+res, "CreateResource", s.v1(createResource))
	s.route("PATCH "+res, "UpdateResource", s.v1(s.updateResource))
	s.route("DELETE "+res, "DeleteResource", s.v1(func(a *restAPI, r *http.Request, c *core.Ctx) (int, any, error) {
		res, err := a.resource(r.PathValue("res"))
		if err != nil {
			return 0, nil, err
		}
		if res.ID == a.RootResourceID {
			return 0, nil, badRequest("Cannot delete the root resource")
		}
		for id, x := range a.Resources {
			if x.Path == res.Path || strings.HasPrefix(x.Path, res.Path+"/") {
				delete(a.Resources, id)
			}
		}
		return http.StatusAccepted, nil, nil
	}))

	// methods and method responses
	s.route("PUT "+verb, "PutMethod", s.v1Resource(func(a *restAPI, r *http.Request, c *core.Ctx) (int, any, error) {
		res, m, err := a.method(r)
		if res == nil {
			return 0, nil, err
		}
		if m != nil {
			return 0, nil, conflict("Method already exists for this resource")
		}
		m = &Method{}
		if err := decode(r, m); err != nil {
			return 0, nil, err
		}
		if !slices.Contains([]string{"GET", "PUT", "POST", "DELETE", "PATCH", "OPTIONS", "HEAD", "ANY"}, strings.ToUpper(r.PathValue("verb"))) {
			return 0, nil, badRequest("Invalid HttpMethod specified. Valid options are GET,PUT,POST,DELETE,PATCH,OPTIONS,HEAD,ANY")
		}
		if id := m.RequestValidatorID; id != "" && a.Validators[id] == nil {
			return 0, nil, badRequest("Invalid Request Validator identifier specified")
		}
		if (m.AuthorizationType == "CUSTOM" || m.AuthorizationType == "COGNITO_USER_POOLS") && a.Authorizers[m.AuthorizerID] == nil {
			return 0, nil, badRequest("Invalid authorizer ID specified. Setting the authorization type to CUSTOM or COGNITO_USER_POOLS requires a valid authorizer.")
		}
		for _, k := range core.SortedKeys(m.RequestParameters) {
			if !methodParam.MatchString(k) {
				return 0, nil, badRequest("Invalid mapping expression specified: Validation Result: warnings : [], errors : [Invalid mapping expression specified: %s]", k)
			}
		}
		m.HTTPMethod = strings.ToUpper(r.PathValue("verb"))
		if m.AuthorizationType == "" {
			m.AuthorizationType = "NONE"
		}
		if res.ResourceMethods == nil {
			res.ResourceMethods = map[string]*Method{}
		}
		res.ResourceMethods[m.HTTPMethod] = m
		return http.StatusCreated, m, nil
	}))
	s.route("GET "+verb, "GetMethod", s.v1(func(a *restAPI, r *http.Request, c *core.Ctx) (int, any, error) {
		_, m, err := a.method(r)
		return 200, m, err
	}))
	s.route("PATCH "+verb, "UpdateMethod", s.v1(func(a *restAPI, r *http.Request, c *core.Ctx) (int, any, error) {
		_, m, err := a.method(r)
		if err != nil {
			return 0, nil, err
		}
		before := *m // a refused patch leaves the method as it was
		err = patch(r, m)
		if err == nil && (m.AuthorizationType == "CUSTOM" || m.AuthorizationType == "COGNITO_USER_POOLS") && a.Authorizers[m.AuthorizerID] == nil {
			err = badRequest("Invalid authorizer ID specified. Setting the authorization type to CUSTOM or COGNITO_USER_POOLS requires a valid authorizer.")
		}
		if err != nil {
			*m = before
			return 0, nil, err
		}
		return 200, m, nil
	}))
	s.route("DELETE "+verb, "DeleteMethod", s.v1(func(a *restAPI, r *http.Request, c *core.Ctx) (int, any, error) {
		res, m, err := a.method(r)
		if err != nil {
			return 0, nil, err
		}
		delete(res.ResourceMethods, m.HTTPMethod)
		return http.StatusNoContent, nil, nil
	}))
	s.route("PUT "+verb+"/responses/{code}", "PutMethodResponse", s.v1(func(a *restAPI, r *http.Request, c *core.Ctx) (int, any, error) {
		_, m, err := a.method(r)
		if err != nil {
			return 0, nil, err
		}
		mr := &MethodResponse{}
		if err := decode(r, mr); err != nil {
			return 0, nil, err
		}
		mr.StatusCode = r.PathValue("code")
		if m.MethodResponses[mr.StatusCode] != nil {
			return 0, nil, conflict("Response already exists for this resource")
		}
		for _, name := range core.SortedKeys(mr.ResponseModels) {
			if md := mr.ResponseModels[name]; a.Models[md] == nil {
				return 0, nil, badRequest("Invalid model identifier specified: %s", md)
			}
		}
		if m.MethodResponses == nil {
			m.MethodResponses = map[string]*MethodResponse{}
		}
		m.MethodResponses[mr.StatusCode] = mr
		return http.StatusCreated, mr, nil
	}))
	methodResponse := func(a *restAPI, r *http.Request) (*Method, *MethodResponse, error) {
		_, m, err := a.method(r)
		if err != nil {
			return nil, nil, err
		}
		if mr := m.MethodResponses[r.PathValue("code")]; mr != nil {
			return m, mr, nil
		}
		return nil, nil, notFound("Invalid Response status code specified")
	}
	s.route("GET "+verb+"/responses/{code}", "GetMethodResponse", s.v1(func(a *restAPI, r *http.Request, c *core.Ctx) (int, any, error) {
		_, mr, err := methodResponse(a, r)
		return 200, mr, err
	}))
	s.route("PATCH "+verb+"/responses/{code}", "UpdateMethodResponse", s.v1(func(a *restAPI, r *http.Request, c *core.Ctx) (int, any, error) {
		_, mr, err := methodResponse(a, r)
		if err != nil {
			return 0, nil, err
		}
		return http.StatusCreated, mr, patch(r, mr)
	}))
	s.route("DELETE "+verb+"/responses/{code}", "DeleteMethodResponse", s.v1(func(a *restAPI, r *http.Request, c *core.Ctx) (int, any, error) {
		m, mr, err := methodResponse(a, r)
		if err != nil {
			return 0, nil, err
		}
		delete(m.MethodResponses, mr.StatusCode)
		return http.StatusNoContent, nil, nil
	}))

	// integrations and integration responses
	s.route("PUT "+integ, "PutIntegration", s.v1(func(a *restAPI, r *http.Request, c *core.Ctx) (int, any, error) {
		res, m, err := a.method(r)
		if err != nil {
			return 0, nil, err
		}
		in := &Integration{}
		if err := decode(r, in); err != nil {
			return 0, nil, err
		}
		if err := in.validate(); err != nil {
			return 0, nil, err
		}
		if err := m.checkMappings(in.RequestParameters); err != nil {
			return 0, nil, err
		}
		in.CacheNamespace = cmp.Or(in.CacheNamespace, res.ID)
		m.MethodIntegration = in
		return http.StatusCreated, in, nil
	}))
	s.route("GET "+integ, "GetIntegration", s.v1(func(a *restAPI, r *http.Request, c *core.Ctx) (int, any, error) {
		in, err := a.integration(r)
		return 200, in, err
	}))
	s.route("PATCH "+integ, "UpdateIntegration", s.v1(func(a *restAPI, r *http.Request, c *core.Ctx) (int, any, error) {
		in, err := a.integration(r)
		if err != nil {
			return 0, nil, err
		}
		err = patch(r, in)
		in.hideMockConnection()
		return 200, in, err
	}))
	s.route("DELETE "+integ, "DeleteIntegration", s.v1(func(a *restAPI, r *http.Request, c *core.Ctx) (int, any, error) {
		_, m, err := a.method(r)
		if err != nil {
			return 0, nil, err
		}
		if m.MethodIntegration == nil {
			return 0, nil, notFound("Invalid Integration identifier specified")
		}
		m.MethodIntegration = nil
		return http.StatusNoContent, nil, nil
	}))
	s.route("PUT "+integ+"/responses/{code}", "PutIntegrationResponse", s.v1(func(a *restAPI, r *http.Request, c *core.Ctx) (int, any, error) {
		in, err := a.integration(r)
		if err != nil {
			return 0, nil, err
		}
		ir := &IntegrationResponse{}
		if err := decode(r, ir); err != nil {
			return 0, nil, err
		}
		ir.StatusCode = r.PathValue("code")
		if in.IntegrationResponses == nil {
			in.IntegrationResponses = map[string]*IntegrationResponse{}
		}
		in.IntegrationResponses[ir.StatusCode] = ir
		return http.StatusCreated, ir, nil
	}))
	integrationResponse := func(a *restAPI, r *http.Request) (*Integration, *IntegrationResponse, error) {
		in, err := a.integration(r)
		if err != nil {
			return nil, nil, err
		}
		if ir := in.IntegrationResponses[r.PathValue("code")]; ir != nil {
			return in, ir, nil
		}
		return nil, nil, notFound("Invalid Response status code specified")
	}
	s.route("GET "+integ+"/responses/{code}", "GetIntegrationResponse", s.v1(func(a *restAPI, r *http.Request, c *core.Ctx) (int, any, error) {
		_, ir, err := integrationResponse(a, r)
		return 200, ir, err
	}))
	s.route("PATCH "+integ+"/responses/{code}", "UpdateIntegrationResponse", s.v1(func(a *restAPI, r *http.Request, c *core.Ctx) (int, any, error) {
		_, ir, err := integrationResponse(a, r)
		if err != nil {
			return 0, nil, err
		}
		before := *ir
		err = patch(r, ir)
		if err == nil && ir.ContentHandling != "" && !slices.Contains([]string{"CONVERT_TO_BINARY", "CONVERT_TO_TEXT"}, ir.ContentHandling) {
			err = badRequest("Invalid ContentHandlingType specified. Valid options are CONVERT_TO_BINARY,CONVERT_TO_TEXT")
		}
		if err != nil {
			*ir = before
			return 0, nil, err
		}
		return 200, ir, nil
	}))
	s.route("DELETE "+integ+"/responses/{code}", "DeleteIntegrationResponse", s.v1(func(a *restAPI, r *http.Request, c *core.Ctx) (int, any, error) {
		in, ir, err := integrationResponse(a, r)
		if err != nil {
			return 0, nil, err
		}
		delete(in.IntegrationResponses, ir.StatusCode)
		return http.StatusNoContent, nil, nil
	}))

	// deployments and stages
	s.route("POST "+api+"/deployments", "CreateDeployment", s.v1(createDeployment))
	crud1(s, api+"/deployments", "Deployment", func(a *restAPI) map[string]*Deployment { return a.Deployments }, func(a *restAPI, d *Deployment) error {
		for _, st := range a.Stages {
			if st.DeploymentID == d.ID {
				return badRequest("Active stages pointing to this deployment must be moved or deleted")
			}
		}
		return nil
	})
	s.route("POST "+api+"/stages", "CreateStage", s.v1(func(a *restAPI, r *http.Request, c *core.Ctx) (int, any, error) {
		st := &Stage{}
		if err := decode(r, st); err != nil {
			return 0, nil, err
		}
		if st.StageName == "" {
			return 0, nil, badRequest("Stage name must be non-empty")
		}
		if a.Stages[st.StageName] != nil {
			return 0, nil, conflict("Stage already exists")
		}
		if a.Deployments[st.DeploymentID] == nil {
			return 0, nil, badRequest("Deployment id does not exist")
		}
		for _, k := range core.SortedKeys(st.Variables) {
			if len(k) > 64 {
				return 0, nil, badRequest("The stage variable key '%s' is too long.  The maximum length is 64.", k)
			}
			if !stageVarName.MatchString(k) {
				return 0, nil, badRequest("Invalid stage variable name: %s.  Please use names with only word characters.", k)
			}
		}
		st.CreatedDate = Time(time.Now())
		st.LastUpdatedDate = st.CreatedDate
		st.defaults()
		a.Stages[st.StageName] = st
		return http.StatusCreated, st, nil
	}))
	crud1(s, api+"/stages", "Stage", func(a *restAPI) map[string]*Stage { return a.Stages }, func(a *restAPI, st *Stage) error {
		var doms []string
		for _, name := range core.SortedKeys(s.st.Domains) {
			for _, bm := range s.st.Domains[name].Mappings {
				if bm.RestAPIID == a.ID && bm.Stage == st.StageName {
					doms = append(doms, name)
					break
				}
			}
		}
		if len(doms) > 0 {
			return badRequest("Deleting stage %s failed. Please remove all base path mappings related to the stage in your domains: %s", st.StageName, strings.Join(doms, ","))
		}
		return nil
	})

	// authorizers
	s.route("POST "+api+"/authorizers", "CreateAuthorizer", s.v1(func(a *restAPI, r *http.Request, c *core.Ctx) (int, any, error) {
		au := &Authorizer{}
		if err := decode(r, au); err != nil {
			return 0, nil, err
		}
		if !slices.Contains([]string{"TOKEN", "REQUEST", "COGNITO_USER_POOLS"}, au.Type) || au.Name == "" {
			if au.Name == "" {
				return 0, nil, badRequest("Invalid request input")
			}
			return 0, nil, badRequest("Invalid AuthorizerType specified.")
		}
		if t := au.AuthorizerResultTtlInSeconds; t != nil && (*t < 0 || *t > 3600) {
			return 0, nil, badRequest(ttlRange)
		}
		if au.Type == "TOKEN" && au.IdentitySource != "" && !tokenSource.MatchString(au.IdentitySource) {
			return 0, nil, badRequest("Invalid token source expression: %s. The source must be a method request header, matching 'method.request.header.[a-zA-Z0-9._-]+'", au.IdentitySource)
		}
		if au.Type != "COGNITO_USER_POOLS" {
			if au.AuthorizerURI == "" {
				return 0, nil, badRequest("URI is a required field in an Authorizer")
			}
			if t := au.AuthorizerResultTtlInSeconds; (t == nil || *t != 0) && strings.TrimSpace(au.IdentitySource) == "" {
				return 0, nil, badRequest("Invalid request input")
			}
			if au.AuthorizerResultTtlInSeconds == nil {
				ttl := 300
				au.AuthorizerResultTtlInSeconds = &ttl
			}
			au.AuthType = cmp.Or(au.AuthType, "custom")
		} else {
			au.AuthType = cmp.Or(au.AuthType, "cognito_user_pools")
		}
		au.ID = newID6()
		a.Authorizers[au.ID] = au
		return http.StatusCreated, au, nil
	}))
	crud1(s, api+"/authorizers", "Authorizer", func(a *restAPI) map[string]*Authorizer { return a.Authorizers }, func(a *restAPI, au *Authorizer) error {
		if res, m := a.methodWhere(func(m *Method) bool { return m.AuthorizerID == au.ID }); m != nil {
			return conflict("Cannot delete authorizer '%s', is referenced in method: %s/%s", au.Name, m.HTTPMethod, res.Path)
		}
		return nil
	})

	s.route("POST "+api+"/models", "CreateModel", s.v1(func(a *restAPI, r *http.Request, c *core.Ctx) (int, any, error) {
		m := &Model{}
		if err := decode(r, m); err != nil {
			return 0, nil, err
		}
		if m.Name == "" {
			return 0, nil, badRequest("A model needs a name")
		}
		var raw map[string]json.RawMessage
		if json.Unmarshal(core.Body(r), &raw); string(raw["contentType"]) == `""` {
			return 0, nil, badRequest("Invalid content type specified: ")
		}
		if a.Models[m.Name] != nil {
			return 0, nil, conflict("Model name already exists for this REST API")
		}
		if err := a.checkSchema(m.Schema); err != nil {
			return 0, nil, err
		}
		if a.Models == nil {
			a.Models = map[string]*Model{}
		}
		m.ID, m.ContentType = newID6(), cmp.Or(m.ContentType, "application/json")
		a.Models[m.Name] = m
		return http.StatusCreated, m, nil
	}))
	crud1(s, api+"/models", "Model", func(a *restAPI) map[string]*Model { return a.Models }, func(a *restAPI, md *Model) error {
		if res, m := a.methodWhere(func(m *Method) bool { return slices.Contains(slices.Collect(maps.Values(m.RequestModels)), md.Name) }); m != nil {
			return conflict("Cannot delete model '%s', is referenced in method request: %s/%s", md.Name, res.Path, m.HTTPMethod)
		}
		if res, m := a.methodWhere(func(m *Method) bool { return m.responseUses(md.Name) }); m != nil {
			return conflict("Cannot delete model '%s', is referenced in method response: %s/%s", md.Name, res.Path, m.HTTPMethod)
		}
		return nil
	})
	s.route("POST "+api+"/requestvalidators", "CreateRequestValidator", s.v1(func(a *restAPI, r *http.Request, c *core.Ctx) (int, any, error) {
		v := &RequestValidator{}
		if err := decode(r, v); err != nil {
			return 0, nil, err
		}
		if a.Validators == nil {
			a.Validators = map[string]*RequestValidator{}
		}
		v.ID = newID6()
		a.Validators[v.ID] = v
		return http.StatusCreated, v, nil
	}))
	crud1(s, api+"/requestvalidators", "RequestValidator", func(a *restAPI) map[string]*RequestValidator { return a.Validators }, func(a *restAPI, v *RequestValidator) error {
		if res, m := a.methodWhere(func(m *Method) bool { return m.RequestValidatorID == v.ID }); m != nil {
			return conflict("Cannot delete Request Validator '%s' referenced in method: %s/%s", v.Name, m.HTTPMethod, res.Path)
		}
		return nil
	})
	s.gatewayResponseRoutes()

	s.keyRoutes()
	s.tagRoutes("/tags", "PUT", http.StatusNoContent)
}

// crud1 serves GetXs, GetX, UpdateX (patch operations) and DeleteX of one v1
// sub-resource kind; deletable can veto a delete.
// look is find with the wording AWS uses for each kind: models are named, stages and validators read differently.
// methodWhere finds the first method (in path, then verb order) that match accepts.
func (a *restAPI) methodWhere(match func(*Method) bool) (*Resource, *Method) {
	for _, id := range slices.SortedFunc(maps.Keys(a.Resources), func(x, y string) int { return strings.Compare(a.Resources[x].Path, a.Resources[y].Path) }) {
		res := a.Resources[id]
		for _, verb := range core.SortedKeys(res.ResourceMethods) {
			if m := res.ResourceMethods[verb]; match(m) {
				return res, m
			}
		}
	}
	return nil, nil
}

func (m *Method) responseUses(model string) bool {
	for _, mr := range m.MethodResponses {
		if slices.Contains(slices.Collect(maps.Values(mr.ResponseModels)), model) {
			return true
		}
	}
	return false
}

// boolQuery reads a true/false query parameter; anything else is refused as AWS does.
func boolQuery(r *http.Request, name string) (bool, error) {
	switch v := r.URL.Query().Get(name); v {
	case "", "false":
		return false, nil
	case "true":
		return true, nil
	default:
		return false, core.Errorf(400, "SerializationException", "'%s' can not be converted to Boolean", v)
	}
}

func look[T any](m map[string]*T, id, name string) (*T, error) {
	switch name {
	case "Model":
		if m[id] == nil {
			return nil, notFound("Invalid model name specified: %s", id)
		}
	case "Stage":
		name = "stage"
	case "RequestValidator":
		name = "Request Validator"
	}
	return find(m, id, name)
}

func crud1[T any](s *Service, path, name string, of func(*restAPI) map[string]*T, deletable func(*restAPI, *T) error) {
	s.route("GET "+path, "Get"+name+"s", s.v1(func(a *restAPI, r *http.Request, c *core.Ctx) (int, any, error) {
		list := make([]*T, 0, len(of(a)))
		for _, k := range core.SortedKeys(of(a)) {
			list = append(list, of(a)[k])
		}
		if name == "Stage" { // GetStages has no paging
			return 200, map[string]any{"item": list}, nil
		}
		if name == "Deployment" {
			views := make([]any, len(list))
			for i, d := range list {
				views[i] = a.deploymentView(any(d).(*Deployment), r)
			}
			out, err := pageOf(r, views)
			return 200, out, err
		}
		out, err := pageOf(r, list)
		return 200, out, err
	}))
	s.route("GET "+path+"/{id}", "Get"+name, s.v1(func(a *restAPI, r *http.Request, c *core.Ctx) (int, any, error) {
		v, err := look(of(a), r.PathValue("id"), name)
		if d, ok := any(v).(*Deployment); ok && err == nil {
			return 200, a.deploymentView(d, r), nil
		}
		return 200, v, err
	}))
	s.route("PATCH "+path+"/{id}", "Update"+name, s.v1(func(a *restAPI, r *http.Request, c *core.Ctx) (int, any, error) {
		v, err := look(of(a), r.PathValue("id"), name)
		if err != nil {
			return 0, nil, err
		}
		before := *v
		err = patch(r, v)
		if au, ok := any(v).(*Authorizer); ok && err == nil {
			if t := au.AuthorizerResultTtlInSeconds; t != nil && (*t < 0 || *t > 3600) {
				err = badRequest(ttlRange)
			} else if au.Type != "COGNITO_USER_POOLS" && (t != nil && *t != 0) && strings.TrimSpace(au.IdentitySource) == "" {
				err = badRequest("Invalid request input")
			}
			if err != nil {
				*v = before
			}
		}
		if st, ok := any(v).(*Stage); ok && err == nil {
			if al := st.AccessLogSettings; al != nil {
				if len(utf16.Encode([]rune(al.Format))) > 3000 { // AWS counts UTF-16 code units
					err = badRequest("Access log format must be less than or equal to 3000 characters")
				} else if al.DestinationArn != "" && !strings.HasPrefix(al.DestinationArn, "arn:") {
					err = badRequest("Invalid ARN specified in the request. ARNs must start with 'arn:': %s", al.DestinationArn)
				}
			}
			if id := st.ClientCertificateID; err == nil && id != "" && (s.st.Certs[id] == nil || s.st.Certs[id].Account != c.Account) {
				err = badRequest("Invalid client certificate id specified")
			}
			if err != nil {
				*v = before
				return 0, nil, err
			}
			st.defaults()
			st.LastUpdatedDate = Time(time.Now())
		}
		return 200, v, err
	}))
	s.route("DELETE "+path+"/{id}", "Delete"+name, s.v1(func(a *restAPI, r *http.Request, c *core.Ctx) (int, any, error) {
		v, err := look(of(a), r.PathValue("id"), name)
		if err == nil && deletable != nil {
			err = deletable(a, v)
		}
		if err != nil {
			return 0, nil, err
		}
		delete(of(a), r.PathValue("id"))
		delete(a.Snaps, r.PathValue("id"))
		return http.StatusAccepted, nil, nil
	}))
}

const ttlRange = "Authorizer result TTL outside allowable range. TTL must be between 0 and 3600 seconds."

var tokenSource = regexp.MustCompile(`^method\.request\.header\.[a-zA-Z0-9._-]+$`)

var methodParam = regexp.MustCompile(`^method\.request\.(querystring|header|path)\.[^.]+$`)

var versionKey = regexp.MustCompile(`"(swagger|openapi)"\s*:`)

var stageName = regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)

var stageVarName = regexp.MustCompile(`^\w+$`)

// keyView shows tags even when empty, as AWS does.
func keyView(k *ApiKey) any {
	v := &struct {
		*ApiKey
		Tags map[string]string `json:"tags"`
	}{k, k.Tags}
	if v.Tags == nil {
		v.Tags = map[string]string{}
	}
	return v
}

// checkPlan validates a new usage plan and fills what AWS fills: no stages is [], a quota has an offset.
func (s *Service) checkPlan(c *core.Ctx, p *UsagePlan) error {
	if q, ok := p.Quota.(map[string]any); ok {
		period, _ := q["period"].(string)
		if period != "" && !slices.Contains([]string{"DAY", "WEEK", "MONTH"}, period) {
			return badRequest("Invalid Usage Plan quota period specified. Must be one of [DAY, WEEK, MONTH]")
		}
		if lim, ok := q["limit"].(float64); ok && lim < 0 {
			return badRequest("Usage Plan quota limit must be a non-negative numeric")
		}
		off, _ := q["offset"].(float64)
		if period == "DAY" && off != 0 {
			return badRequest("Usage Plan quota offset must be zero in the DAY period")
		}
		if max := map[string]float64{"WEEK": 6, "MONTH": 27}[period]; period != "" && (off < 0 || off > max) {
			return badRequest("Usage Plan quota offset must be between 0 and %d inclusive in the %s period", int(max), period)
		}
		q["offset"] = off
	}
	if t, ok := p.Throttle.(map[string]any); ok {
		rate, _ := t["rateLimit"].(float64)
		burst, _ := t["burstLimit"].(float64)
		if rate < 0 || burst < 0 {
			return badRequest("Usage Plan throttle rate limit and burst limit must be numeric and greater than zero")
		}
	}
	for _, st := range p.ApiStages {
		a := s.st.Rest[st.ApiID]
		if a == nil || a.Account != c.Account || a.Region != c.Region {
			return notFound("Invalid API identifier specified %s:%s", c.Account, st.ApiID)
		}
		if a.Stages[st.Stage] == nil {
			return notFound("API Stage not found: %s:%s", st.ApiID, st.Stage)
		}
	}
	if p.Tags == nil {
		p.Tags = map[string]string{}
	}
	if p.ApiStages == nil {
		p.ApiStages = []ApiStage{}
	}
	return nil
}

// stageKey is "<api id>/<stage>" for a stage of one of the caller's REST APIs.
func (s *Service) stageKey(c *core.Ctx, api, stage string) (string, error) {
	a := s.st.Rest[api]
	if a == nil || a.Account != c.Account || a.Region != c.Region {
		return "", notFound("Invalid API identifier specified %s:%s", c.Account, api)
	}
	if a.Stages[stage] == nil {
		return "", notFound("Invalid stage identifier specified")
	}
	return api + "/" + stage, nil
}

// patchStages applies the /stages operations of an UpdateApiKey (add or remove "<api id>/<stage>"); patch skips them.
func (s *Service) patchStages(r *http.Request, c *core.Ctx, k *ApiKey) error {
	var in struct{ PatchOperations []patchOp }
	if err := decode(r, &in); err != nil {
		return err
	}
	for _, op := range in.PatchOperations {
		if op.Path != "/stages" {
			continue
		}
		api, stage, _ := strings.Cut(op.Value, "/")
		switch op.Op {
		case "add":
			key, err := s.stageKey(c, api, stage)
			if err != nil {
				return err
			}
			if !slices.Contains(k.StageKeys, key) {
				k.StageKeys = append(k.StageKeys, key)
			}
		case "remove":
			k.StageKeys = slices.DeleteFunc(k.StageKeys, func(x string) bool { return x == op.Value })
		}
	}
	return nil
}

// keyRoutes serves API keys and usage plans. Each belongs to the account that made it.
func (s *Service) keyRoutes() {
	s.route("POST /apikeys", "CreateApiKey", func(r *http.Request, c *core.Ctx) (int, any, error) {
		if r.URL.Query().Get("mode") == "import" {
			c.Op = "ImportApiKeys"
			return s.importKeys(r, c)
		}
		var in struct {
			Name, Description, Value, CustomerID string
			Enabled                              bool
			Tags                                 map[string]string
			StageKeys                            []struct{ RestApiId, StageName string }
		}
		if err := decode(r, &in); err != nil {
			return 0, nil, err
		}
		if n := len(in.Value); in.Value != "" && n < 20 {
			return 0, nil, badRequest("API Key value should be at least 20 characters")
		} else if n > 128 {
			return 0, nil, badRequest("API Key value exceeds maximum size of 128 characters")
		}
		for _, k := range s.st.Keys {
			if in.Value != "" && k.Value == in.Value && s.st.KeyOwner[k.ID] == c.Account {
				return 0, nil, conflict("API Key already exists")
			}
		}
		stages := []string{}
		for _, sk := range in.StageKeys {
			key, err := s.stageKey(c, sk.RestApiId, sk.StageName)
			if err != nil {
				return 0, nil, err
			}
			stages = append(stages, key)
		}
		now := Time(time.Now())
		k := &ApiKey{ID: newID(), Name: in.Name, Description: in.Description, CustomerID: in.CustomerID, Enabled: in.Enabled, StageKeys: stages,
			Value: cmp.Or(in.Value, core.RandString(40, core.AlphaNum)), Tags: in.Tags, CreatedDate: now, LastUpdatedDate: now}
		s.st.Keys[k.ID], s.st.KeyOwner[k.ID] = k, c.Account
		return http.StatusCreated, k, nil
	})
	// withValue hides the key value unless the caller asked for it.
	withValue := func(k *ApiKey, show bool) *ApiKey {
		out := *k
		if !show {
			out.Value = ""
		}
		if out.StageKeys == nil {
			out.StageKeys = []string{}
		}
		return &out
	}
	s.route("GET /apikeys", "GetApiKeys", func(r *http.Request, c *core.Ctx) (int, any, error) {
		show, err := boolQuery(r, "includeValues")
		if err != nil {
			return 0, nil, err
		}
		list := []*ApiKey{}
		for _, id := range core.SortedKeys(s.st.Keys) {
			if _, err := owned(s.st.Keys, s.st.KeyOwner, c.Account, id, ""); err != nil {
				continue
			}
			if n := r.URL.Query().Get("name"); n != "" && !strings.HasPrefix(s.st.Keys[id].Name, n) {
				continue
			}
			list = append(list, withValue(s.st.Keys[id], show))
		}
		out, err := pageOf(r, list)
		return 200, out, err
	})
	s.route("GET /apikeys/{id}", "GetApiKey", func(r *http.Request, c *core.Ctx) (int, any, error) {
		k, err := owned(s.st.Keys, s.st.KeyOwner, c.Account, r.PathValue("id"), "API Key")
		if err != nil {
			return 0, nil, err
		}
		show, err := boolQuery(r, "includeValue")
		if err != nil {
			return 0, nil, err
		}
		return 200, keyView(withValue(k, show)), nil
	})
	s.route("PATCH /apikeys/{id}", "UpdateApiKey", func(r *http.Request, c *core.Ctx) (int, any, error) {
		k, err := owned(s.st.Keys, s.st.KeyOwner, c.Account, r.PathValue("id"), "API Key")
		if err != nil {
			return 0, nil, err
		}
		if err := s.patchStages(r, c, k); err != nil {
			return 0, nil, err
		}
		if err := patch(r, k); err != nil {
			return 0, nil, err
		}
		k.LastUpdatedDate = Time(time.Now())
		return 200, keyView(withValue(k, false)), nil
	})
	s.route("DELETE /apikeys/{id}", "DeleteApiKey", func(r *http.Request, c *core.Ctx) (int, any, error) {
		id := r.PathValue("id")
		if _, err := owned(s.st.Keys, s.st.KeyOwner, c.Account, id, "API Key"); err != nil {
			return 0, nil, err
		}
		delete(s.st.Keys, id)
		delete(s.st.KeyOwner, id)
		for p, keys := range s.st.PlanKeys {
			s.st.PlanKeys[p] = slices.DeleteFunc(keys, func(k string) bool { return k == id })
		}
		return http.StatusAccepted, nil, nil
	})

	s.route("POST /usageplans", "CreateUsagePlan", func(r *http.Request, c *core.Ctx) (int, any, error) {
		p := &UsagePlan{}
		if err := decode(r, p); err != nil {
			return 0, nil, err
		}
		if err := s.checkPlan(c, p); err != nil {
			return 0, nil, err
		}
		p.ID = newID()
		s.st.Plans[p.ID], s.st.PlanOwner[p.ID] = p, c.Account
		out := struct { // the create answer leaves out empty tags; reads show {}
			*UsagePlan
			Tags map[string]string `json:"tags,omitempty"`
		}{p, p.Tags}
		return http.StatusCreated, out, nil
	})
	s.route("GET /usageplans", "GetUsagePlans", func(r *http.Request, c *core.Ctx) (int, any, error) {
		mine := map[string]*UsagePlan{}
		for id, p := range s.st.Plans {
			if _, err := owned(s.st.Plans, s.st.PlanOwner, c.Account, id, ""); err == nil {
				mine[id] = p
			}
		}
		list := make([]*UsagePlan, 0, len(mine))
		for _, k := range core.SortedKeys(mine) {
			list = append(list, mine[k])
		}
		out, err := pageOf(r, list)
		return 200, out, err
	})
	s.route("GET /usageplans/{id}", "GetUsagePlan", func(r *http.Request, c *core.Ctx) (int, any, error) {
		p, err := s.plan(c.Account, r.PathValue("id"))
		return 200, p, err
	})
	s.route("PATCH /usageplans/{id}", "UpdateUsagePlan", func(r *http.Request, c *core.Ctx) (int, any, error) {
		p, err := s.plan(c.Account, r.PathValue("id"))
		if err != nil {
			return 0, nil, err
		}
		before := *p
		before.ApiStages = slices.Clone(p.ApiStages)
		err = s.patchPlan(r, p)
		if err == nil {
			err = s.checkPlan(c, p)
		}
		if err != nil {
			*p = before
			return 0, nil, err
		}
		return 200, p, nil
	})
	s.route("DELETE /usageplans/{id}", "DeleteUsagePlan", func(r *http.Request, c *core.Ctx) (int, any, error) {
		p, err := s.plan(c.Account, r.PathValue("id"))
		if err != nil {
			return 0, nil, err
		}
		if len(p.ApiStages) > 0 {
			return 0, nil, badRequest("Cannot delete Usage Plan %s because there are API Stages associated with it, including %s:%s", p.ID, p.ApiStages[0].ApiID, p.ApiStages[0].Stage)
		}
		delete(s.st.Plans, r.PathValue("id"))
		delete(s.st.PlanOwner, r.PathValue("id"))
		delete(s.st.PlanKeys, r.PathValue("id"))
		return http.StatusAccepted, nil, nil
	})
	planKey := func(k *ApiKey) map[string]string {
		return map[string]string{"id": k.ID, "type": "API_KEY", "value": k.Value, "name": k.Name}
	}
	s.route("POST /usageplans/{id}/keys", "CreateUsagePlanKey", func(r *http.Request, c *core.Ctx) (int, any, error) {
		var in struct{ KeyID, KeyType string }
		if err := decode(r, &in); err != nil {
			return 0, nil, err
		}
		p, err := s.plan(c.Account, r.PathValue("id"))
		if err != nil {
			return 0, nil, err
		}
		if in.KeyType != "API_KEY" {
			return 0, nil, badRequest("Invalid Usage Plan key type specified. Must be one of [API_KEY]")
		}
		k, err := owned(s.st.Keys, s.st.KeyOwner, c.Account, in.KeyID, "API Key")
		if err != nil {
			return 0, nil, err
		}
		if slices.Contains(s.st.PlanKeys[p.ID], k.ID) {
			return 0, nil, conflict("API Key is already subscribed to Usage Plan")
		}
		s.st.PlanKeys[p.ID] = append(s.st.PlanKeys[p.ID], k.ID)
		return http.StatusCreated, planKey(k), nil
	})
	s.route("GET /usageplans/{id}/keys", "GetUsagePlanKeys", func(r *http.Request, c *core.Ctx) (int, any, error) {
		list := []any{}
		if _, err := s.plan(c.Account, r.PathValue("id")); err != nil {
			return 200, map[string]any{"item": list}, nil // AWS lists no keys for a plan that is gone
		}
		for _, id := range s.st.PlanKeys[r.PathValue("id")] {
			if k := s.st.Keys[id]; strings.HasPrefix(k.Name, r.URL.Query().Get("name")) {
				list = append(list, planKey(k))
			}
		}
		out, err := pageOf(r, list)
		return 200, out, err
	})
	s.route("GET /usageplans/{id}/keys/{key}", "GetUsagePlanKey", func(r *http.Request, c *core.Ctx) (int, any, error) {
		if _, err := s.plan(c.Account, r.PathValue("id")); err != nil {
			return 0, nil, notFound("Invalid API Key identifier specified") // AWS looks the key up first
		}
		if !slices.Contains(s.st.PlanKeys[r.PathValue("id")], r.PathValue("key")) {
			if s.st.Keys[r.PathValue("key")] == nil {
				return 0, nil, notFound("Invalid API Key identifier specified")
			}
			return 0, nil, notFound("Invalid Usage Plan ID specified")
		}
		return 200, planKey(s.st.Keys[r.PathValue("key")]), nil
	})
	s.route("DELETE /usageplans/{id}/keys/{key}", "DeleteUsagePlanKey", func(r *http.Request, c *core.Ctx) (int, any, error) {
		if _, err := s.plan(c.Account, r.PathValue("id")); err != nil {
			return 0, nil, err
		}
		keys := s.st.PlanKeys[r.PathValue("id")]
		if !slices.Contains(keys, r.PathValue("key")) {
			if s.st.Keys[r.PathValue("key")] == nil {
				return 0, nil, notFound("Invalid API Key identifier specified")
			}
			return 0, nil, notFound("Invalid Usage Plan ID specified")
		}
		s.st.PlanKeys[r.PathValue("id")] = slices.DeleteFunc(keys, func(k string) bool { return k == r.PathValue("key") })
		return http.StatusAccepted, nil, nil
	})
}

func (s *Service) createRestApi(r *http.Request, c *core.Ctx) (int, any, error) {
	var in RestApi
	importing := r.URL.Query().Get("mode") == "import"
	if importing {
		c.Op = "ImportRestApi"
	} else if err := decode(r, &in); err != nil {
		return 0, nil, err
	}
	if !importing {
		var raw map[string]json.RawMessage
		json.Unmarshal(core.Body(r), &raw)
		if in.Name == "" {
			return 0, nil, badRequest("Name cannot be an empty string")
		}
		if d, ok := raw["description"]; ok && string(d) == `""` {
			return 0, nil, badRequest("Description cannot be an empty string")
		}
		if ec := in.EndpointConfiguration; ec != nil && slices.ContainsFunc(ec.Types, func(t string) bool { return !slices.Contains([]string{"PRIVATE", "EDGE", "REGIONAL"}, t) }) {
			return 0, nil, core.Errorf(400, "ValidationException", "1 validation error detected: Value '[%s]' at 'createRestApiInput.endpointConfiguration.types' failed to satisfy constraint: Member must satisfy constraint: [Member must satisfy enum value set: [PRIVATE, EDGE, REGIONAL]]", strings.Join(ec.Types, ", "))
		}
	}
	if in.SecurityPolicy == "TLS_1_2" && in.EndpointConfiguration != nil && !slices.Contains(in.EndpointConfiguration.Types, "EDGE") {
		return 0, nil, badRequest("Specified security policy is not supported: TLS_1_2")
	}
	in.ID = cmp.Or(in.Tags["_custom_id_"], newID()) // LocalStack's way to pick the id
	if s.st.Rest[in.ID] != nil || s.st.HTTP[in.ID] != nil {
		return 0, nil, conflict("An API with id %s already exists", in.ID)
	}
	root := &Resource{ID: newID(), Path: "/"}
	in.RootResourceID, in.CreatedDate, in.ApiKeySource, in.ApiStatus = root.ID, Time(time.Now()), cmp.Or(in.ApiKeySource, "HEADER"), "AVAILABLE"
	if in.EndpointConfiguration == nil {
		in.EndpointConfiguration = &EndpointConfiguration{Types: []string{"EDGE"}}
	}
	if t := r.URL.Query().Get("endpointConfigurationTypes"); importing && t != "" {
		in.EndpointConfiguration.Types = strings.Split(t, ",")
	}
	in.EndpointConfiguration.IpAddressType = cmp.Or(in.EndpointConfiguration.IpAddressType, "ipv4")
	in.SecurityPolicy = cmp.Or(in.SecurityPolicy, "TLS_1_0")
	a := &restAPI{RestApi: in, Account: c.Account, Region: c.Region, Resources: map[string]*Resource{root.ID: root},
		Deployments: map[string]*Deployment{}, Stages: map[string]*Stage{}, Authorizers: map[string]*Authorizer{}}
	a.Models = map[string]*Model{
		"Empty": {ID: newID6(), Name: "Empty", ContentType: "application/json", Description: "This is a default empty schema model",
			Schema: "{\n  \"$schema\": \"http://json-schema.org/draft-04/schema#\",\n  \"title\" : \"Empty Schema\",\n  \"type\" : \"object\"\n}"},
		"Error": {ID: newID6(), Name: "Error", ContentType: "application/json", Description: "This is a default error schema model",
			Schema: "{\n  \"$schema\" : \"http://json-schema.org/draft-04/schema#\",\n  \"title\" : \"Error Schema\",\n  \"type\" : \"object\",\n  \"properties\" : {\n    \"message\" : { \"type\" : \"string\" }\n  }\n}"},
	}
	var warnings []string
	if importing {
		var err error
		if warnings, err = a.load(core.Body(r), true, r.URL.Query().Get("basepath")); err == nil {
			err = failOnWarnings(r, warnings)
		}
		if err != nil {
			return 0, nil, err
		}
	}
	if a.Name == "" {
		return 0, nil, badRequest("A REST API name is required")
	}
	s.st.Rest[a.ID] = a
	out := a.RestApi
	out.Warnings = warnings
	return http.StatusCreated, &out, nil
}

// failOnWarnings rejects an import that gave warnings when ?failonwarnings=true.
func failOnWarnings(r *http.Request, warnings []string) error {
	if len(warnings) > 0 && r.URL.Query().Get("failonwarnings") == "true" {
		return badRequest("Warnings found during import:\n\t%s", strings.Join(warnings, "\n\t"))
	}
	return nil
}

func createResource(a *restAPI, r *http.Request, c *core.Ctx) (int, any, error) {
	parent, err := a.resource(r.PathValue("res"))
	if err != nil {
		return 0, nil, err
	}
	var in struct {
		PathPart string `json:"pathPart"`
	}
	if err := decode(r, &in); err != nil {
		return 0, nil, err
	}
	if in.PathPart == "" || strings.Contains(in.PathPart, "/") {
		return 0, nil, badRequest("Resource's path part only allow a-zA-Z0-9._-: or a valid greedy path variable and curly braces at the beginning and the end.")
	}
	if strings.HasSuffix(parent.PathPart, "+}") {
		return 0, nil, badRequest("Cannot create a child of a resource with a greedy path variable: %s", parent.PathPart)
	}
	for _, sib := range a.Resources {
		switch {
		case sib.ParentID != parent.ID:
		case sib.PathPart == in.PathPart:
			return 0, nil, conflict("Another resource with the same parent already has this name: %s", in.PathPart)
		case strings.HasPrefix(sib.PathPart, "{") && strings.HasPrefix(in.PathPart, "{"):
			return 0, nil, badRequest("A sibling (%s) of this resource already has a variable path part -- only one is allowed", sib.PathPart)
		}
	}
	return http.StatusCreated, a.child(parent, in.PathPart), nil
}

// child adds a resource under parent.
func (a *restAPI) child(parent *Resource, part string) *Resource {
	res := &Resource{ID: newID6(), ParentID: parent.ID, PathPart: part, Path: strings.TrimSuffix(parent.Path, "/") + "/" + part}
	a.Resources[res.ID] = res
	return res
}

// hideMockConnection drops the connection type of a MOCK integration: AWS never reports one.
func (in *Integration) hideMockConnection() {
	if in.Type == "MOCK" {
		in.ConnectionType = ""
	}
}

var integrationParam = regexp.MustCompile(`^integration\.request\.(querystring|header|path)\.[^.]+$`)

// checkMappings refuses integration request parameters AWS refuses: a target that is not a header, query string or
// path name, and a source that names a method request parameter the method does not declare.
func (m *Method) checkMappings(params map[string]string) error {
	for _, k := range core.SortedKeys(params) {
		if !integrationParam.MatchString(k) {
			return badRequest("Invalid mapping expression specified: Validation Result: warnings : [], errors : [Invalid mapping expression specified: %s]", k)
		}
		if v := params[k]; methodParam.MatchString(v) {
			if _, ok := m.RequestParameters[v]; !ok {
				return badRequest("Invalid mapping expression specified: Validation Result: warnings : [], errors : [Invalid mapping expression parameter specified: %s]", v)
			}
		}
	}
	return nil
}

func (in *Integration) validate() error {
	switch in.Type {
	case "MOCK":
	case "AWS", "AWS_PROXY", "HTTP", "HTTP_PROXY":
		if in.URI != "" && in.HTTPMethod == "" {
			return badRequest("Enumeration value for HttpMethod must be non-empty")
		}
		if in.URI == "" {
			return badRequest("Integrations of type %s require a uri and an httpMethod", in.Type)
		}
		if strings.HasPrefix(in.URI, "arn:") && strings.HasPrefix(in.Type, "AWS") && !strings.Contains(in.URI, ":path/") && !strings.Contains(in.URI, ":action/") {
			return badRequest("AWS ARN for integration must contain path or action")
		}
	default:
		return badRequest("Invalid integration type %q: use AWS, AWS_PROXY, HTTP, HTTP_PROXY or MOCK", in.Type)
	}
	size := 0
	for _, t := range in.RequestTemplates {
		size += len(t)
	}
	if size > 300*1024 {
		return badRequest("The resource being saved is too large. Consider reducing the number of modeled parameters, the number of response mappings, or perhaps the size of your VTL templates if used.")
	}
	if in.TimeoutInMillis != 0 && (in.TimeoutInMillis < 50 || in.TimeoutInMillis > 29000) {
		return badRequest("Timeout should be between 50 ms and 29000 ms")
	}
	if in.TimeoutInMillis == 0 {
		in.TimeoutInMillis = 29000
	}
	if !slices.Contains([]string{"", "WHEN_NO_MATCH", "NEVER", "WHEN_NO_TEMPLATES"}, in.PassthroughBehavior) {
		return badRequest("Invalid PassthroughBehavior specified. Valid options are WHEN_NO_MATCH,NEVER,WHEN_NO_TEMPLATES")
	}
	if strings.HasPrefix(in.Type, "HTTP") && !strings.HasPrefix(in.URI, "http://") && !strings.HasPrefix(in.URI, "https://") && !strings.HasPrefix(in.URI, "${") {
		return badRequest("Invalid HTTP endpoint specified for URI")
	}
	if in.Credentials != "" && !strings.HasPrefix(in.Credentials, "arn:") {
		return badRequest("Invalid ARN specified in the request")
	}
	if in.ConnectionType == "VPC_LINK" && in.ConnectionID == "" {
		return badRequest("ConnectionId should be set to the vpcLinkId or stage variable on connection type VPC_LINK")
	}
	if in.CacheKeyParameters == nil {
		in.CacheKeyParameters = []string{} // AWS answers [], not a missing field
	}
	in.PassthroughBehavior = cmp.Or(in.PassthroughBehavior, "WHEN_NO_MATCH")
	in.ConnectionType = cmp.Or(in.ConnectionType, "INTERNET")
	in.hideMockConnection()
	in.ResponseTransferMode = cmp.Or(in.ResponseTransferMode, "BUFFERED")
	return nil
}

func createDeployment(a *restAPI, r *http.Request, c *core.Ctx) (int, any, error) {
	var in struct {
		StageName        string            `json:"stageName"`
		StageDescription string            `json:"stageDescription"`
		Description      string            `json:"description"`
		Variables        map[string]string `json:"variables"`
		CanarySettings   map[string]any    `json:"canarySettings"`
		TracingEnabled   *bool             `json:"tracingEnabled"`
		CacheEnabled     *bool             `json:"cacheClusterEnabled"`
		CacheSize        string            `json:"cacheClusterSize"`
	}
	if err := decode(r, &in); err != nil {
		return 0, nil, err
	}
	if in.StageName != "" && strings.TrimSpace(in.StageName) == "" {
		return 0, nil, badRequest("Stage name must be non-empty")
	}
	if in.StageName != "" && !stageName.MatchString(in.StageName) {
		return 0, nil, badRequest("Stage name only allows a-zA-Z0-9_")
	}
	if in.CanarySettings != nil && in.StageName == "" {
		return 0, nil, badRequest("Invalid deployment content specified.Non null and non empty stageName must be provided for canary deployment. Provided value is null")
	}
	if in.CanarySettings != nil && a.Stages[in.StageName] == nil {
		return 0, nil, badRequest("Invalid deployment content specified.Stage %s must already be created before making a canary release deployment", in.StageName)
	}
	methods := 0
	for _, res := range a.Resources {
		for _, m := range res.ResourceMethods {
			if m.MethodIntegration == nil {
				return 0, nil, badRequest("No integration defined for method")
			}
			methods++
		}
	}
	if methods == 0 {
		return 0, nil, badRequest("The REST API doesn't contain any methods")
	}
	now := Time(time.Now())
	d := &Deployment{ID: newID6(), Description: in.Description, CreatedDate: now}
	a.Deployments[d.ID] = d
	a.Live = liveSettings{true, a.DisableExecuteApiEndpoint, a.MinimumCompressionSize}
	snap := apiSummary{}
	for _, res := range a.Resources {
		for verb, m := range res.ResourceMethods {
			if snap[res.Path] == nil {
				snap[res.Path] = map[string]map[string]any{}
			}
			snap[res.Path][verb] = map[string]any{"authorizationType": m.AuthorizationType, "apiKeyRequired": m.ApiKeyRequired}
		}
	}
	if a.Snaps == nil {
		a.Snaps = map[string]apiSummary{}
	}
	a.Snaps[d.ID] = snap
	if in.StageName != "" {
		st := a.Stages[in.StageName]
		if st == nil {
			st = &Stage{StageName: in.StageName, Description: in.StageDescription, CreatedDate: now}
			st.defaults()
			a.Stages[in.StageName] = st
		}
		st.LastUpdatedDate = now
		if in.CanarySettings != nil { // a canary deployment takes part of the traffic and leaves the stage's own deployment alone
			in.CanarySettings["deploymentId"] = d.ID
			if _, ok := in.CanarySettings["useStageCache"]; !ok {
				in.CanarySettings["useStageCache"] = false
			}
			st.CanarySettings = in.CanarySettings
		} else {
			st.DeploymentID = d.ID
		}
		if in.Variables != nil {
			st.Variables = in.Variables
		}
		if in.TracingEnabled != nil {
			st.TracingEnabled = *in.TracingEnabled
		}
		if in.CacheEnabled != nil {
			st.CacheClusterEnabled = *in.CacheEnabled
		}
		if in.CacheSize != "" {
			st.CacheClusterSize = in.CacheSize
		}
		st.defaults()
	}
	return http.StatusCreated, d, nil
}

// load imports an OpenAPI 3 or Swagger 2 JSON document with
// x-amazon-apigateway-integration extensions. overwrite replaces every
// resource and the API's name and description; otherwise methods are merged.
// It returns warnings for parts it could not read (they do not stop the import).
// Of the security schemes, the API key one sets apiKeyRequired, the
// x-amazon-apigateway-authorizer ones become authorizers (token, request or
// Cognito) and awsSigv4 means AWS_IAM; a method's security list picks one.
// ponytail: JSON only, no YAML or basePath handling; add when needed.
func (a *restAPI) load(body []byte, overwrite bool, basepath string) (warnings []string, _ error) {
	var doc struct {
		Swagger string `json:"swagger"`
		OpenAPI string `json:"openapi"`
		Info    struct {
			Title       string `json:"title"`
			Description string `json:"description"`
			Version     string `json:"version"`
		} `json:"info"`
		Paths            map[string]map[string]json.RawMessage `json:"paths"`
		BinaryMediaTypes []string                              `json:"x-amazon-apigateway-binary-media-types"`
		ApiKeySource     string                                `json:"x-amazon-apigateway-api-key-source"`
		Security         json.RawMessage                       `json:"security"`
		Schemes          map[string]securityScheme             `json:"securityDefinitions"` // Swagger 2
		Components       struct {
			Schemes map[string]securityScheme `json:"securitySchemes"`
		} `json:"components"`
		Definitions map[string]json.RawMessage `json:"definitions"`
		BasePath    string                     `json:"basePath"`
		GatewayResp map[string]struct {
			StatusCode         string            `json:"statusCode"`
			ResponseParameters map[string]string `json:"responseParameters"`
			ResponseTemplates  map[string]string `json:"responseTemplates"`
		} `json:"x-amazon-apigateway-gateway-responses"`
	}
	if len(bytes.TrimSpace(body)) == 0 {
		return nil, badRequest("Invalid swagger definition - request body was empty")
	}
	if json.Unmarshal(body, &doc) != nil {
		if versionKey.Match(body) { // the version is there but the document is broken
			return nil, badRequest("Invalid OpenAPI input.")
		}
		return nil, badRequest("Unable to determine OAS/Swagger version")
	}
	if doc.Swagger == "" && doc.OpenAPI == "" {
		return nil, badRequest("Unable to determine OAS/Swagger version")
	}
	var prefix string // what the base path puts in front of every path: nothing, all of it, or its last segment
	switch strings.ToLower(basepath) {
	case "", "ignore":
	case "prepend":
		prefix = strings.TrimSuffix(doc.BasePath, "/")
	case "split":
		if segs := strings.FieldsFunc(doc.BasePath, func(r rune) bool { return r == '/' }); len(segs) > 0 {
			prefix = "/" + segs[len(segs)-1]
		}
	default:
		return nil, badRequest("Unrecognized base path option: %s", basepath)
	}
	schemes := doc.Components.Schemes
	if schemes == nil {
		schemes = doc.Schemes
	}
	// authIDs maps a scheme name to the authorizer made for it.
	authIDs := map[string]string{}
	for _, name := range core.SortedKeys(schemes) {
		if sc := schemes[name]; sc.Authorizer != nil {
			authIDs[name] = a.importAuthorizer(name, sc)
		}
	}
	// readSecurity reads a security list: whether the API key scheme is named,
	// and the authorization (type, authorizer id, scopes) of the first scheme that sets one.
	type auth struct {
		keyRequired bool
		typ, id     string
		scopes      []string
	}
	readSecurity := func(raw json.RawMessage) (auth, error) {
		var reqs []map[string][]string
		if err := json.Unmarshal(raw, &reqs); err != nil {
			return auth{}, err
		}
		out := auth{typ: "NONE"}
		for _, req := range reqs {
			for _, name := range core.SortedKeys(req) {
				sc := schemes[name]
				switch {
				case sc.Type == "apiKey" && sc.In == "header" && strings.EqualFold(sc.Name, "x-api-key"):
					out.keyRequired = true
				case authIDs[name] != "" && out.typ == "NONE":
					out.typ, out.id, out.scopes = "CUSTOM", authIDs[name], req[name]
					if sc.Authorizer.Type == "cognito_user_pools" {
						out.typ = "COGNITO_USER_POOLS"
					}
				case sc.AuthType == "awsSigv4" && out.typ == "NONE":
					out.typ = "AWS_IAM"
				}
			}
		}
		return out, nil
	}
	global := auth{typ: "NONE"}
	if doc.Security != nil {
		var err error
		if global, err = readSecurity(doc.Security); err != nil {
			warnings = append(warnings, "Invalid OpenAPI input: security must be an array of requirement objects")
		}
	}
	if doc.ApiKeySource != "" {
		a.ApiKeySource = doc.ApiKeySource
	}
	if overwrite {
		root := a.Resources[a.RootResourceID]
		root.ResourceMethods = nil
		a.Resources = map[string]*Resource{root.ID: root}
		a.Name, a.Description = cmp.Or(doc.Info.Title, a.Name), doc.Info.Description
	}
	a.Version = cmp.Or(doc.Info.Version, a.Version)
	if doc.BinaryMediaTypes != nil {
		a.BinaryMediaTypes = doc.BinaryMediaTypes
	}
	for _, p := range core.SortedKeys(doc.Paths) {
		res := a.Resources[a.RootResourceID]
		for _, part := range strings.FieldsFunc(prefix+p, func(r rune) bool { return r == '/' }) {
			var next *Resource
			for _, x := range a.Resources {
				if x.ParentID == res.ID && x.PathPart == part {
					next = x
				}
			}
			if next == nil {
				next = a.child(res, part)
			}
			res = next
		}
		for verb, raw := range doc.Paths[p] {
			verb = strings.ToUpper(verb)
			if verb == "X-AMAZON-APIGATEWAY-ANY-METHOD" {
				verb = "ANY"
			}
			if !slices.Contains([]string{"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "ANY"}, verb) {
				continue // parameters, summary, …
			}
			var op struct {
				OperationID string                     `json:"operationId"`
				Security    json.RawMessage            `json:"security"`
				Responses   map[string]json.RawMessage `json:"responses"`
				Integration *struct {
					Integration
					Responses map[string]IntegrationResponse `json:"responses"`
				} `json:"x-amazon-apigateway-integration"`
			}
			if err := json.Unmarshal(raw, &op); err != nil {
				return nil, badRequest("Invalid OpenAPI operation %s %s: %v", verb, p, err)
			}
			au := global
			if op.Security != nil { // an operation's own list replaces the API-wide one
				var err error
				if au, err = readSecurity(op.Security); err != nil {
					au = global
					warnings = append(warnings, "Invalid OpenAPI input: security of "+verb+" "+p+" must be an array of requirement objects")
				}
			}
			m := &Method{HTTPMethod: verb, AuthorizationType: au.typ, AuthorizerID: au.id, AuthorizationScopes: au.scopes, OperationName: op.OperationID,
				ApiKeyRequired: au.keyRequired, MethodResponses: map[string]*MethodResponse{}}
			for _, code := range core.SortedKeys(op.Responses) {
				if code != "default" {
					m.MethodResponses[code] = &MethodResponse{StatusCode: code}
				}
				var resp struct {
					Schema struct {
						Ref string `json:"$ref"`
					} `json:"schema"`
				}
				json.Unmarshal(op.Responses[code], &resp)
				if name, ok := strings.CutPrefix(resp.Schema.Ref, "#/definitions/"); ok && doc.Definitions[name] == nil {
					warnings = append(warnings, "Reference to model '"+name+"' not found. Ignoring.", "Invalid format for model application/json for method "+verb)
				}
			}
			if x := op.Integration; x != nil && !slices.Contains([]string{"", "HTTP", "HTTP_PROXY", "AWS", "AWS_PROXY", "MOCK"}, strings.ToUpper(x.Type)) {
				warnings = append(warnings, fmt.Sprintf("Unknown integration type '%s' for '%s %s'. Ignoring.", x.Type, verb, p))
				op.Integration = nil
			}
			if x := op.Integration; x != nil {
				in := x.Integration
				in.Type, in.HTTPMethod = strings.ToUpper(in.Type), strings.ToUpper(in.HTTPMethod)
				in.URI, in.Credentials = cfnVars(in.URI, a), cfnVars(in.Credentials, a)
				in.PassthroughBehavior, in.CacheNamespace = strings.ToUpper(in.PassthroughBehavior), res.ID
				resolveVars(a, in.RequestTemplates, in.RequestParameters)
				if err := in.validate(); err != nil {
					return nil, err
				}
				for pattern, ir := range x.Responses {
					if pattern != "default" {
						ir.SelectionPattern = pattern
					}
					if in.IntegrationResponses == nil {
						in.IntegrationResponses = map[string]*IntegrationResponse{}
					}
					resolveVars(a, ir.ResponseTemplates, ir.ResponseParameters)
					if ir.StatusCode != "" {
						in.IntegrationResponses[ir.StatusCode] = &ir
					}
				}
				m.MethodIntegration = &in
			}
			if res.ResourceMethods == nil {
				res.ResourceMethods = map[string]*Method{}
			}
			res.ResourceMethods[verb] = m
		}
	}
	for _, typ := range core.SortedKeys(doc.GatewayResp) {
		g := doc.GatewayResp[typ]
		resolveVars(a, g.ResponseParameters, g.ResponseTemplates)
		if a.GatewayResps == nil {
			a.GatewayResps = map[string]*GatewayResponse{}
		}
		a.GatewayResps[typ] = &GatewayResponse{ResponseType: typ, StatusCode: g.StatusCode, ResponseParameters: g.ResponseParameters, ResponseTemplates: g.ResponseTemplates}
	}
	return warnings, nil
}

// securityScheme is the part of an OpenAPI security scheme pogi reads.
type securityScheme struct {
	Type       string `json:"type"`
	Name       string `json:"name"`
	In         string `json:"in"`
	AuthType   string `json:"x-amazon-apigateway-authtype"`
	Authorizer *struct {
		Type                         string   `json:"type"`
		ProviderARNs                 []string `json:"providerARNs"`
		AuthorizerURI                string   `json:"authorizerUri"`
		AuthorizerCredentials        string   `json:"authorizerCredentials"`
		IdentitySource               string   `json:"identitySource"`
		IdentityValidationExpression string   `json:"identityValidationExpression"`
		AuthorizerResultTtlInSeconds *int     `json:"authorizerResultTtlInSeconds"`
	} `json:"x-amazon-apigateway-authorizer"`
}

// importAuthorizer creates (or, on a second import, updates) the authorizer a
// security scheme describes and returns its id.
func (a *restAPI) importAuthorizer(name string, sc securityScheme) string {
	x := sc.Authorizer
	typ := strings.ToUpper(x.Type)
	if typ == "TOKEN" || typ == "COGNITO_USER_POOLS" {
		// a token authorizer reads the header the scheme names
		if x.IdentitySource == "" && sc.In == "header" && sc.Name != "" {
			x.IdentitySource = "method.request.header." + sc.Name
		}
	}
	au := &Authorizer{Name: name, Type: typ, ProviderARNs: x.ProviderARNs, AuthType: sc.AuthType,
		AuthorizerURI: cfnVars(x.AuthorizerURI, a), AuthorizerCredentials: cfnVars(x.AuthorizerCredentials, a), IdentitySource: x.IdentitySource,
		IdentityValidationExpression: x.IdentityValidationExpression, AuthorizerResultTtlInSeconds: x.AuthorizerResultTtlInSeconds}
	for _, old := range a.Authorizers {
		if old.Name == name {
			au.ID = old.ID
		}
	}
	if au.ID == "" {
		au.ID = newID6()
	}
	a.Authorizers[au.ID] = au
	return au.ID
}

// cfnVars fills in the CloudFormation-style variables that AWS resolves when
// it imports a spec: ${AWS::Partition}, ${AWS::Region} and ${AWS::AccountId}.
// resolveVars applies cfnVars to the values of the maps.
func resolveVars(a *restAPI, maps ...map[string]string) {
	for _, m := range maps {
		for k, v := range m {
			m[k] = cfnVars(v, a)
		}
	}
}

func cfnVars(s string, a *restAPI) string {
	return strings.NewReplacer("${AWS::Partition}", core.Partition(a.Region), "${AWS::Region}", a.Region, "${AWS::AccountId}", a.Account).Replace(s)
}

// importKeys reads ImportApiKeys: a CSV with a header row naming Key (required), name, description, enabled,
// customerId and stageKeys (column names are not case sensitive). Nothing is imported when a row is bad.
func (s *Service) importKeys(r *http.Request, c *core.Ctx) (int, any, error) {
	body := core.Body(r)
	if len(body) == 0 {
		return 0, nil, badRequest("1 validation error detected: Value null at 'body' failed to satisfy constraint: Member must not be null")
	}
	rows, err := csv.NewReader(bytes.NewReader(body)).ReadAll()
	if err != nil || len(rows) == 0 {
		return 0, nil, badRequest("Missing required column 'Key' ")
	}
	col := map[string]int{}
	for i, h := range rows[0] {
		col[strings.ToLower(strings.TrimSpace(h))] = i
	}
	cell := func(row []string, name string) string {
		if i, ok := col[name]; ok && i < len(row) {
			return strings.TrimSpace(row[i])
		}
		return ""
	}
	if _, ok := col["key"]; !ok {
		return 0, nil, badRequest("Missing required column 'Key' ")
	}
	// A bad row is skipped with a warning; the rows before and after it are still imported. Of two rows with
	// the same key value the last one wins, silently.
	warnings := []string{}
	byValue := map[string]*ApiKey{}
	var order []string
	for n, row := range rows[1:] {
		v := cell(row, "key")
		if len(v) < 20 || len(v) > 128 {
			bound := map[bool]string{true: "at least 20", false: "at most 128"}[len(v) < 20]
			warnings = append(warnings, fmt.Sprintf("Skipped invalid record: %d. API Key value should be %s characters", n+1, bound))
			continue
		}
		now := Time(time.Now())
		if _, ok := byValue[v]; !ok {
			order = append(order, v)
		}
		byValue[v] = &ApiKey{ID: newID(), Name: cell(row, "name"), Description: cell(row, "description"), CustomerID: cell(row, "customerid"),
			Enabled: !strings.EqualFold(cell(row, "enabled"), "false"), Value: v, StageKeys: []string{}, CreatedDate: now, LastUpdatedDate: now}
	}
	ids := []string{}
	for _, v := range order {
		dup := ""
		for _, k := range s.st.Keys {
			if k.Value == v && s.st.KeyOwner[k.ID] == c.Account {
				dup = k.ID
			}
		}
		if dup != "" { // a value that is already a key of the account answers that key's id
			ids = append(ids, dup)
			continue
		}
		k := byValue[v]
		s.st.Keys[k.ID], s.st.KeyOwner[k.ID] = k, c.Account
		ids = append(ids, k.ID)
	}
	if err := failOnWarnings(r, warnings); err != nil {
		return 0, nil, err
	}
	return http.StatusCreated, map[string]any{"ids": ids, "warnings": warnings}, nil
}

// checkSchema rejects a model schema that is not JSON or points at a definition it does not have.
func (a *restAPI) checkSchema(schema string) error {
	if schema == "" {
		return nil
	}
	var doc struct {
		Definitions map[string]json.RawMessage `json:"definitions"`
	}
	if json.Unmarshal([]byte(schema), &doc) != nil {
		return badRequest("Invalid model specified: Validation Result: warnings : [], errors : [Invalid model schema specified]")
	}
	for _, m := range refPattern.FindAllStringSubmatch(schema, -1) {
		if doc.Definitions[m[1]] == nil && a.Models[m[1]] == nil {
			return badRequest("Invalid model specified: Validation Result: warnings : [], errors : [Invalid model specified: %s]", m[1])
		}
	}
	return nil
}

var refPattern = regexp.MustCompile(`"\$ref"\s*:\s*"#/definitions/([^"]+)"`)

// patchPlan applies an UpdateUsagePlan: add and remove of "/apiStages" (value "<api id>:<stage>") are done here, the rest by patch.
func (s *Service) patchPlan(r *http.Request, p *UsagePlan) error {
	var in struct{ PatchOperations []patchOp }
	if err := decode(r, &in); err != nil {
		return err
	}
	for _, op := range in.PatchOperations {
		if op.Path != "/apiStages" || op.Op != "add" && op.Op != "remove" {
			continue
		}
		api, stage, _ := strings.Cut(op.Value, ":")
		st := ApiStage{ApiID: api, Stage: stage}
		switch i := slices.IndexFunc(p.ApiStages, func(x ApiStage) bool { return x.ApiID == api && x.Stage == stage }); {
		case op.Op == "add" && i >= 0:
			return conflict("Stage already associated with the usage plan")
		case op.Op == "add":
			p.ApiStages = append(p.ApiStages, st)
		case i >= 0:
			p.ApiStages = slices.Delete(p.ApiStages, i, i+1)
		default:
			return badRequest("Invalid patch path /apiStages: stage %s:%s is not associated with the usage plan", api, stage)
		}
	}
	return patch(r, p)
}
