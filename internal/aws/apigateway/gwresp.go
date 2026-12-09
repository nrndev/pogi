package apigateway

import (
	"net/http"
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
	g := &GatewayResponse{ResponseType: t, StatusCode: defaultStatus[t], ResponseParameters: map[string]string{},
		ResponseTemplates: map[string]string{"application/json": `{"message":$context.error.messageString}`}, DefaultResponse: true}
	if class := a.GatewayResps["DEFAULT_"+strings.ToUpper(statusClass(t))]; class != nil && class.ResponseType != t {
		g.ResponseParameters, g.ResponseTemplates = class.ResponseParameters, class.ResponseTemplates
		if class.StatusCode != "" {
			g.StatusCode = class.StatusCode
		}
	}
	return g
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
		base := *a.gatewayResponse(t) // what is not given keeps its default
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
