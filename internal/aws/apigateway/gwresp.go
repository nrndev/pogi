package apigateway

import (
	"cmp"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"github.com/nrndev/pogi/internal/core"
)

// defaultStatus is the status code each gateway response type answers with until it is changed.
var defaultStatus = map[string]string{
	"INTEGRATION_FAILURE": "504", "RESOURCE_NOT_FOUND": "404", "REQUEST_TOO_LARGE": "413", "THROTTLED": "429", "UNSUPPORTED_MEDIA_TYPE": "415",
	"AUTHORIZER_CONFIGURATION_ERROR": "500", "BAD_REQUEST_PARAMETERS": "400", "BAD_REQUEST_BODY": "400", "WAF_FILTERED": "403", "EXPIRED_TOKEN": "403",
	"ACCESS_DENIED": "403", "INVALID_API_KEY": "403", "UNAUTHORIZED": "401", "API_CONFIGURATION_ERROR": "500", "QUOTA_EXCEEDED": "429",
	"INTEGRATION_TIMEOUT": "504", "MISSING_AUTHENTICATION_TOKEN": "403", "INVALID_SIGNATURE": "403", "AUTHORIZER_FAILURE": "500",
}

// gatewayResponse is the response of type t: the one the API set, else AWS's default. The defaults of the 4XX (5XX) types
// follow DEFAULT_4XX (DEFAULT_5XX) once that is set, as in AWS, and still say defaultResponse is true.
func (a *restAPI) gatewayResponse(t string) *GatewayResponse {
	if g := a.GatewayResps[t]; g != nil {
		return g
	}
	g := plainResponse(t)
	if class := a.GatewayResps["DEFAULT_"+strings.ToUpper(statusClass(t))]; class != nil && class.ResponseType != t {
		g.ResponseParameters, g.ResponseTemplates = class.ResponseParameters, class.ResponseTemplates
		if class.StatusCode != "" {
			g.StatusCode = class.StatusCode
		}
	}
	return g
}

// plainResponse is AWS's own default for type t, before any DEFAULT_4XX or DEFAULT_5XX of the API.
func plainResponse(t string) *GatewayResponse {
	return &GatewayResponse{ResponseType: t, StatusCode: defaultStatus[t], ResponseParameters: map[string]string{},
		ResponseTemplates: map[string]string{"application/json": `{"message":$context.error.messageString}`}, DefaultResponse: true}
}

// statusClass is "4xx" or "5xx" for a response type by its default status ("" for DEFAULT_*).
func statusClass(t string) string {
	if s := defaultStatus[t]; s != "" {
		return s[:1] + "xx"
	}
	return ""
}

func (s *Service) gatewayResponseRoutes() {
	const path = "/restapis/{api}/gatewayresponses"
	s.route("PUT "+path+"/{id}", "PutGatewayResponse", s.v1(func(a *restAPI, r *http.Request, c *core.Ctx) (int, any, error) {
		g := &GatewayResponse{}
		if err := decode(r, g); err != nil {
			return 0, nil, err
		}
		t := r.PathValue("id")
		base := *plainResponse(t) // what is not given keeps AWS's default, not DEFAULT_4XX's
		if old := a.GatewayResps[t]; old != nil {
			base = *old
		}
		base.DefaultResponse = false
		if g.StatusCode != "" {
			base.StatusCode = g.StatusCode
		}
		for k := range g.ResponseParameters {
			if !strings.HasPrefix(k, "gatewayresponse.header.") {
				return 0, nil, badRequest("Invalid mapping expression specified: Validation Result: warnings : [], errors : [Invalid mapping expression specified: %s]", k)
			}
		}
		if g.ResponseParameters != nil {
			base.ResponseParameters = g.ResponseParameters
		}
		if g.ResponseTemplates != nil {
			base.ResponseTemplates = g.ResponseTemplates
		}
		if a.GatewayResps == nil {
			a.GatewayResps = map[string]*GatewayResponse{}
		}
		a.GatewayResps[t] = &base
		return http.StatusCreated, &base, nil
	}))
	s.route("GET "+path, "GetGatewayResponses", s.v1(func(a *restAPI, r *http.Request, c *core.Ctx) (int, any, error) {
		list := []*GatewayResponse{}
		for _, t := range gatewayResponseTypes {
			list = append(list, a.gatewayResponse(t))
		}
		return 200, map[string]any{"item": list}, nil
	}))
	s.route("GET "+path+"/{id}", "GetGatewayResponse", s.v1(func(a *restAPI, r *http.Request, c *core.Ctx) (int, any, error) {
		return 200, a.gatewayResponse(r.PathValue("id")), nil
	}))
	s.route("PATCH "+path+"/{id}", "UpdateGatewayResponse", s.v1(func(a *restAPI, r *http.Request, c *core.Ctx) (int, any, error) {
		g := *a.gatewayResponse(r.PathValue("id"))
		if err := checkGwRemovals(r, &g); err != nil {
			return 0, nil, err
		}
		if err := patch(r, &g); err != nil {
			return 0, nil, err
		}
		g.DefaultResponse = false
		if a.GatewayResps == nil {
			a.GatewayResps = map[string]*GatewayResponse{}
		}
		a.GatewayResps[g.ResponseType] = &g
		return 200, &g, nil
	}))
	s.route("DELETE "+path+"/{id}", "DeleteGatewayResponse", s.v1(func(a *restAPI, r *http.Request, c *core.Ctx) (int, any, error) {
		delete(a.GatewayResps, r.PathValue("id")) // deleting a default response is not an error: it is reset
		return http.StatusAccepted, nil, nil
	}))
}

// checkGwRemovals refuses a remove of a response parameter or template that is not set.
func checkGwRemovals(r *http.Request, g *GatewayResponse) error {
	var in struct{ PatchOperations []patchOp }
	if decode(r, &in) != nil {
		return nil // patch reports it
	}
	for _, op := range in.PatchOperations {
		if op.Op != "remove" {
			continue
		}
		for _, f := range []struct {
			prefix string
			set    map[string]string
		}{{"/responseParameters/", g.ResponseParameters}, {"/responseTemplates/", g.ResponseTemplates}} {
			if name, ok := strings.CutPrefix(op.Path, f.prefix); ok {
				if _, set := f.set[strings.NewReplacer("~1", "/", "~0", "~").Replace(name)]; !set {
					return notFound("Invalid parameter name specified")
				}
			}
		}
	}
	return nil
}

// gwType is the gateway response type a data-plane error belongs to ("" when it has none).
func gwType(x *call, e *core.Error) string {
	switch e.Code {
	case "MissingAuthenticationTokenException":
		return "MISSING_AUTHENTICATION_TOKEN"
	case "ForbiddenException":
		if x.method != nil && x.method.ApiKeyRequired {
			return "INVALID_API_KEY"
		}
		return "MISSING_AUTHENTICATION_TOKEN"
	case "AccessDeniedException":
		return "ACCESS_DENIED"
	case "UnauthorizedException":
		return "UNAUTHORIZED"
	case "UnsupportedMediaTypeException":
		return "UNSUPPORTED_MEDIA_TYPE"
	case "AuthorizerConfigurationException":
		return "AUTHORIZER_CONFIGURATION_ERROR"
	case "TooManyRequestsException":
		return "THROTTLED"
	case "LimitExceededException":
		return "QUOTA_EXCEEDED"
	case "IntegrationTimeoutException":
		return "INTEGRATION_TIMEOUT"
	case "BadGatewayException":
		return "INTEGRATION_FAILURE"
	case "InternalServerErrorException":
		return "API_CONFIGURATION_ERROR"
	case "NotFoundException":
		return "RESOURCE_NOT_FOUND"
	case "BadRequestException":
		if e.Status == http.StatusUnsupportedMediaType {
			return "UNSUPPORTED_MEDIA_TYPE"
		}
		if strings.HasPrefix(e.Msg, "Missing required request parameters") {
			return "BAD_REQUEST_PARAMETERS"
		}
		return "BAD_REQUEST_BODY"
	}
	return ""
}

// customGateway answers err with the API's own gateway response for its type, as execute-api does.
// It reports false when the API has not customized that type (or its DEFAULT_4XX/5XX), so the default body is sent.
func (s *Service) customGateway(w http.ResponseWriter, x *call, a *restAPI, err error) bool {
	e := core.AsError(err)
	t := gwType(x, e)
	x.c.ErrCode = e.Code
	if t == "" {
		return false
	}
	s.mu.Lock()
	g := clone(a.GatewayResps[t])
	if g == nil {
		if class := statusClass(t); class != "" {
			g = clone(a.GatewayResps["DEFAULT_"+strings.ToUpper(class)])
		}
	}
	s.mu.Unlock()
	if g == nil {
		return false
	}
	msg := e.Msg
	errv := newVmap()
	q, _ := json.Marshal(msg)
	esc := func(v string) string { b, _ := json.Marshal(v); return string(b[1 : len(b)-1]) } // as AWS shows them inside JSON
	errv.put("message", esc(msg))
	errv.put("messageString", string(q))
	errv.put("responseType", t)
	errv.put("validationErrorString", esc(x.issue))
	x.gwerr = errv
	h := w.Header()
	for k, v := range g.ResponseParameters {
		name, ok := strings.CutPrefix(k, "gatewayresponse.header.")
		if !ok {
			continue
		}
		switch {
		case strings.HasPrefix(v, "'"):
			h.Set(name, strings.Trim(v, "'"))
		case strings.HasPrefix(v, "context."):
			h.Set(name, x.context(strings.TrimPrefix(v, "context.")))
		case strings.HasPrefix(v, "stageVariables."):
			h.Set(name, x.vars[strings.TrimPrefix(v, "stageVariables.")])
		case strings.HasPrefix(v, "method.request.header."):
			h.Set(name, x.r.Header.Get(strings.TrimPrefix(v, "method.request.header.")))
		case strings.HasPrefix(v, "method.request.querystring."):
			h.Set(name, x.r.URL.Query().Get(strings.TrimPrefix(v, "method.request.querystring.")))
		case strings.HasPrefix(v, "method.request.path."):
			h.Set(name, x.params[strings.TrimPrefix(v, "method.request.path.")])
		}
	}
	body := []byte(`{"message":` + string(q) + `}`)
	if e.Code == "BadRequestException" {
		body = []byte(`{"message": ` + string(q) + `}`)
	}
	ct := "application/json"
	if c, tmpl, ok := template(g.ResponseTemplates, x.r.Header.Get("Accept")); ok {
		body, ct = []byte(x.render(tmpl, nil)), c
	}
	h.Set("Content-Type", cmp.Or(h.Get("Content-Type"), ct))
	h.Set("x-amzn-ErrorType", e.Code)
	status, _ := strconv.Atoi(g.StatusCode)
	w.WriteHeader(cmp.Or(status, e.Status))
	w.Write(body)
	return true
}
