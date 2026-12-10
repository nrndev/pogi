package apigateway

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// requestCheck is a method's request validator with the schemas of its request models.
type requestCheck struct {
	body, params bool
	models       map[string]string // content type → JSON schema
	required     []string          // required request parameters, as "header.X", "querystring.X" or "path.X"
}

// requestCheck copies what the method's validator needs; nil when the method has none. Lock held.
func (a *restAPI) requestCheck(m *Method) *requestCheck {
	v := a.Validators[m.RequestValidatorID]
	if v == nil {
		return nil
	}
	rc := &requestCheck{body: v.ValidateRequestBody, params: v.ValidateRequestParameters, models: map[string]string{}}
	for ct, name := range m.RequestModels {
		if model := a.Models[name]; model != nil {
			rc.models[ct] = model.Schema
		}
	}
	for k, req := range m.RequestParameters {
		if p, ok := strings.CutPrefix(k, "method.request."); ok && req {
			rc.required = append(rc.required, p)
		}
	}
	slices.Sort(rc.required)
	return rc
}

// run refuses the request the validator rejects, with API Gateway's 400.
func (rc *requestCheck) run(x *call) error {
	if rc == nil {
		return nil
	}
	if rc.params {
		var missing []string
		for _, p := range rc.required {
			kind, name, _ := strings.Cut(p, ".")
			if kind == "path" && x.params[name] != "" || kind == "header" && x.r.Header.Get(name) != "" || kind == "querystring" && x.r.URL.Query().Has(name) {
				continue
			}
			missing = append(missing, name)
		}
		if len(missing) > 0 {
			return core.Errorf(400, "BadRequestException", "Missing required request parameters: [%s]", strings.Join(missing, ", "))
		}
	}
	if rc.body {
		ct := mediaType(x.r.Header.Get("Content-Type"))
		if schema, ok := rc.models[ct]; ok && bodyIssue(schema, core.Body(x.r)) != nil {
			x.issue = fmt.Sprintf("Request body does not match model schema for content type %s: %v", ct, bodyIssue(schema, core.Body(x.r)))
			return core.Errorf(400, "BadRequestException", "Invalid request body")
		}
	}
	return nil
}

// testRequest is the input of TestInvokeMethod and TestInvokeAuthorizer.
type testRequest struct {
	PathWithQueryString string              `json:"pathWithQueryString"`
	Body                string              `json:"body"`
	Headers             map[string]string   `json:"headers"`
	MultiValueHeaders   map[string][]string `json:"multiValueHeaders"`
	StageVariables      map[string]string   `json:"stageVariables"`
}

// testCall makes the data-plane call a test request stands for (outside the lock): the request is built from the
// input, for the resource when the input names no path. The stage is the one AWS uses for tests.
func (s *Service) testCall(r *http.Request, c *core.Ctx, a *restAPI, in testRequest, method string, res *Resource) (*call, error) {
	target := cmp.Or(in.PathWithQueryString, res.Path)
	u, err := url.Parse(target)
	if err != nil {
		return nil, badRequest("Invalid pathWithQueryString: %v", err)
	}
	hdr := http.Header{}
	for k, vs := range in.MultiValueHeaders {
		hdr[http.CanonicalHeaderKey(k)] = vs
	}
	for k, v := range in.Headers {
		hdr.Set(k, v)
	}
	// the test request joins this call's context, so core.Body can be read more than once
	req := core.WithBody(httptest.NewRequest(method, "http://"+r.Host+u.RequestURI(), bytes.NewReader([]byte(in.Body))).WithContext(r.Context()), []byte(in.Body))
	req.Header = hdr
	params := map[string]string{}
	if p, _, ok := match(res.Path, u.Path); ok {
		params = p
	}
	return &call{r: req, c: c, id: core.UUID(), apiID: a.ID, account: a.Account, region: a.Region, stage: "test-invoke-stage",
		vars: in.StageVariables, full: u.Path, path: u.Path, resource: res.Path, resID: res.ID, params: params, binary: slices.Clone(a.BinaryMediaTypes)}, nil
}

func (s *Service) testInvokeRoutes() {
	const verb = "/restapis/{api}/resources/{res}/methods/{verb}"
	s.route("POST "+verb, "TestInvokeMethod", func(r *http.Request, c *core.Ctx) (int, any, error) {
		var in testRequest
		if err := decode(r, &in); err != nil {
			return 0, nil, err
		}
		a := s.st.Rest[r.PathValue("api")]
		if a == nil || a.Account != c.Account || a.Region != c.Region {
			return 0, nil, notFound("Invalid API identifier specified %s:%s", c.Account, r.PathValue("api"))
		}
		res, m, err := a.method(r)
		if err != nil {
			return 0, nil, err
		}
		if res == nil || m.MethodIntegration == nil {
			return 0, nil, badRequest("No integration defined for method")
		}
		x, err := s.testCall(r, c, a, in, strings.ToUpper(r.PathValue("verb")), res)
		if err != nil {
			return 0, nil, err
		}
		x.method, x.check = clone(m), a.requestCheck(m)
		x.method.AuthorizationType = "NONE" // a test call skips authorizers, keys and the resource policy
		x.authz = nil
		// the call runs outside the lock: integrations may call other services, or pogi itself
		s.mu.Unlock()
		defer s.mu.Lock()
		rec := httptest.NewRecorder()
		start := time.Now()
		var log strings.Builder
		fmt.Fprintf(&log, "Execution log for request %s\n", x.id)
		line := func(f string, a ...any) {
			fmt.Fprintf(&log, "%s : %s\n", time.Now().UTC().Format("Mon Jan  2 15:04:05 UTC 2006"), fmt.Sprintf(f, a...))
		}
		line("Starting execution for request: %s", x.id)
		line("HTTP Method: %s, Resource Path: %s", x.r.Method, x.path)
		line("Method request path: %s", braces(x.params))
		line("Method request query string: %s", braces(flatten(x.r.URL.Query())))
		line("Method request headers: %s", braces(flatten(x.r.Header)))
		line("Method request body before transformations: %s", core.Body(x.r))
		err = x.check.run(x)
		if x.issue != "" {
			line("%s", x.issue)
		}
		if err == nil {
			if in := x.method.MethodIntegration; in.Type == "MOCK" || in.Type == "AWS" || in.Type == "HTTP" {
				if b, rerr := x.request(in); rerr == nil {
					line("Endpoint request body after transformations: %s", b)
				}
			}
			err = s.runRest(rec, x)
		}
		if err != nil {
			fail(rec, c, err)
		}
		out := rec.Body.String()
		if err != nil { // the test answer spells the error body like the recording does
			out = fmt.Sprintf(`{"message": %q}`, core.AsError(err).Msg)
		}
		if err != nil && x.loopsCut {
			line("Execution failed due to configuration error: Unable to transform response")
		}
		line("Method response body after transformations: %s", out)
		line("Method response headers: %s", braces(flatten(rec.Header())))
		line("Successfully completed execution")
		line("Method completed with status: %d", rec.Code)
		h := map[string]string{}
		mh := map[string][]string{}
		for k, vs := range rec.Header() {
			h[k], mh[k] = vs[0], vs
		}
		if err != nil { // a refused test call shows only the error type, spelled as AWS does
			code := core.AsError(err).Code
			h, mh = map[string]string{"x-amzn-ErrorType": code}, map[string][]string{"x-amzn-ErrorType": {code}}
		}
		return 200, map[string]any{"status": rec.Code, "body": out, "headers": h, "multiValueHeaders": mh,
			"latency": time.Since(start).Milliseconds(), "log": log.String()}, nil
	})

	s.route("POST /restapis/{api}/authorizers/{id}", "TestInvokeAuthorizer", func(r *http.Request, c *core.Ctx) (int, any, error) {
		var in testRequest
		if err := decode(r, &in); err != nil {
			return 0, nil, err
		}
		a := s.st.Rest[r.PathValue("api")]
		if a == nil || a.Account != c.Account || a.Region != c.Region {
			return 0, nil, notFound("Invalid API identifier specified %s:%s", c.Account, r.PathValue("api"))
		}
		az, err := find(a.Authorizers, r.PathValue("id"), "Authorizer")
		if err != nil {
			return 0, nil, err
		}
		x, err := s.testCall(r, c, a, in, "GET", &Resource{Path: "/", ID: a.RootResourceID})
		if err != nil {
			return 0, nil, err
		}
		x.stage, x.path = "ESTestInvoke-stage", "/"
		x.authz = clone(az)
		s.mu.Unlock()
		defer s.mu.Lock()
		return 200, s.testAuthorizer(x), nil
	})
}

// testAuthorizer runs the call's authorizer and reports what AWS does: a clientStatus (0 for a call that ran, 401
// when the identity source is missing, 500 when the function failed), the policy and principal the function
// answered, and a log that names the function.
func (s *Service) testAuthorizer(x *call) map[string]any {
	start := time.Now()
	az := x.authz
	out := map[string]any{"clientStatus": 0}
	var log strings.Builder
	fmt.Fprintf(&log, "Execution log for request %s\n", x.id)
	line := func(f string, a ...any) {
		fmt.Fprintf(&log, "%s : %s\n", time.Now().UTC().Format("Mon Jan  2 15:04:05 UTC 2006"), fmt.Sprintf(f, a...))
	}
	line("Starting authorizer: %s for request: %s", az.ID, x.id)
	defer func() {
		out["log"], out["latency"] = log.String(), time.Since(start).Milliseconds()
	}()
	if az.Type == "COGNITO_USER_POOLS" {
		claims, ok := jwtClaims(x.identity(cmp.Or(az.IdentitySource, "method.request.header.Authorization")))
		if !ok {
			out["clientStatus"] = 401
			return out
		}
		out["claims"] = claims
		return out
	}
	event := map[string]any{"type": az.Type, "methodArn": x.arn()}
	if az.Type == "TOKEN" {
		token := x.identity(az.IdentitySource)
		if token == "" || az.IdentityValidationExpression != "" && !bodyMatchesRe(az.IdentityValidationExpression, token) {
			out["clientStatus"] = 401
			line("Unauthorized: identity source missing or not valid")
			return out
		}
		event["authorizationToken"] = token
	} else {
		for _, src := range strings.Split(az.IdentitySource, ",") {
			if strings.TrimSpace(src) != "" && x.identity(src) == "" {
				out["clientStatus"] = 401
				line("Unauthorized: identity source %s is missing", strings.TrimSpace(src))
				return out
			}
		}
		json.Unmarshal(restEvent(x, ""), &event)
		delete(event, "body")
		delete(event, "isBase64Encoded")
	}
	line("Using authorizer function %s", functionARN(az.AuthorizerURI, x.vars))
	res, err := s.authorizer(x, az.AuthorizerURI, event)
	if err != nil {
		out["clientStatus"] = core.AsError(err).Status
		line("Authorizer function failed: %s", core.AsError(err).Msg)
		return out
	}
	policy, _ := json.Marshal(res["policyDocument"])
	out["policy"], out["principalId"] = string(policy), res["principalId"]
	if m, ok := res["context"].(map[string]any); ok {
		line("Authorizer context: %v", core.SortedKeys(m))
	}
	line("Successfully completed authorizer")
	return out
}

func braces(m map[string]string) string {
	keys := core.SortedKeys(m)
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = k + "=" + m[k]
	}
	return "{" + strings.Join(parts, ", ") + "}"
}

func flatten[M ~map[string][]string](m M) map[string]string {
	out := map[string]string{}
	for k, vs := range m {
		out[k] = strings.Join(vs, ",")
	}
	return out
}
