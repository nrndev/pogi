package apigateway

import (
	"cmp"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// The v1 account, documentation, client certificate, VPC link, usage and cache calls.

// ---- account ----

type accountSettings struct {
	CloudwatchRoleArn string `json:"cloudwatchRoleArn,omitempty"`
}

func (s *Service) accountRoutes() {
	show := func(c *core.Ctx) map[string]any {
		out := map[string]any{"apiKeyVersion": "4", "features": []string{"UsagePlans"},
			"throttleSettings": map[string]any{"burstLimit": 5000, "rateLimit": 10000.0}}
		if a := s.st.Accounts[c.Account]; a != nil && a.CloudwatchRoleArn != "" {
			out["cloudwatchRoleArn"] = a.CloudwatchRoleArn
		}
		return out
	}
	s.route("GET /account", "GetAccount", func(r *http.Request, c *core.Ctx) (int, any, error) {
		return 200, show(c), nil
	})
	s.route("PATCH /account", "UpdateAccount", func(r *http.Request, c *core.Ctx) (int, any, error) {
		var in struct{ PatchOperations []patchOp }
		if err := decode(r, &in); err != nil {
			return 0, nil, err
		}
		if err := checkPatchPaths(c.Op, in.PatchOperations); err != nil {
			return 0, nil, err
		}
		for _, op := range in.PatchOperations {
			if op.Op == "add" || op.Op == "remove" {
				return 0, nil, badRequest("Invalid patch path  '%s' specified for op '%s'. Must be one of: [/cloudwatchRoleArn]", op.Path, op.Op)
			}
			if op.Op != "replace" {
				continue
			}
			if _, _, _, _, ok := core.ParseARN(op.Value); op.Value != "" && !ok {
				return 0, nil, badRequest("Invalid ARN specified in the request")
			}
			if op.Value != "" {
				if err := s.checkLogRole(c, op.Value); err != nil {
					return 0, nil, err
				}
			}
			if s.st.Accounts == nil {
				s.st.Accounts = map[string]*accountSettings{}
			}
			s.st.Accounts[c.Account] = &accountSettings{CloudwatchRoleArn: op.Value}
		}
		out := show(c)
		if a := s.st.Accounts[c.Account]; a != nil && a.CloudwatchRoleArn == "" {
			out["cloudwatchRoleArn"] = nil // AWS answers null after the role is cleared
		}
		return 200, out, nil
	})
}

// checkLogRole accepts a CloudWatch Logs role only when it exists and API Gateway may assume it.
func (s *Service) checkLogRole(c *core.Ctx, arn string) error {
	const msg = "The role ARN does not have required permissions configured. Please grant trust permission for API Gateway and add the required role policy."
	_, _, _, res, ok := core.ParseARN(arn)
	if !ok || !strings.HasPrefix(res, "role/") {
		return badRequest(msg)
	}
	var out json.RawMessage
	if s.hub == nil || s.hub.Call(c.Account, c.Region, "AWSIdentityManagementV20100508", "GetRole", map[string]string{"RoleName": res[strings.LastIndex(res, "/")+1:]}, &out) != nil ||
		!strings.Contains(string(out), "apigateway.amazonaws.com") {
		return badRequest(msg)
	}
	return nil
}

// ---- documentation ----

// DocLocation says what a documentation part describes.
type DocLocation struct {
	Type       string `json:"type"`
	Path       string `json:"path,omitempty"`
	Method     string `json:"method,omitempty"`
	StatusCode string `json:"statusCode,omitempty"`
	Name       string `json:"name,omitempty"`
}

type DocPart struct {
	ID         string      `json:"id"`
	Location   DocLocation `json:"location"`
	Properties string      `json:"properties"`
}

type DocVersion struct {
	Version     string `json:"version"`
	Description string `json:"description,omitempty"`
	CreatedDate Time   `json:"createdDate"`
}

// describe is the location as AWS words it in a conflict: type 'METHOD', path '/toys', method 'POST'.
func (l DocLocation) describe() string {
	parts := []string{"type '" + l.Type + "'"}
	for _, f := range [][2]string{{"path", l.Path}, {"method", l.Method}, {"statusCode", l.StatusCode}, {"name", l.Name}} {
		if f[1] != "" {
			parts = append(parts, f[0]+" '"+f[1]+"'")
		}
	}
	return strings.Join(parts, ", ")
}

func (a *restAPI) docPartAt(l DocLocation) *DocPart {
	for _, p := range a.DocParts {
		if p.Location == l {
			return p
		}
	}
	return nil
}

func (s *Service) docRoutes() {
	const parts = "/restapis/{api}/documentation/parts"
	const versions = "/restapis/{api}/documentation/versions"
	s.route("POST "+parts, "CreateDocumentationPart", s.v1(func(a *restAPI, r *http.Request, c *core.Ctx) (int, any, error) {
		var in DocPart
		if err := decode(r, &in); err != nil {
			return 0, nil, err
		}
		if in.Location.Type == "" || in.Properties == "" {
			return 0, nil, badRequest("Invalid request input")
		}
		if a.docPartAt(in.Location) != nil {
			return 0, nil, conflict("Documentation part already exists for the specified location: %s.", in.Location.describe())
		}
		in.ID = core.RandString(6, "abcdefghijklmnopqrstuvwxyz0123456789")
		if a.DocParts == nil {
			a.DocParts = map[string]*DocPart{}
		}
		a.DocParts[in.ID] = &in
		return http.StatusCreated, &in, nil
	}))
	s.route("GET "+parts, "GetDocumentationParts", s.v1(func(a *restAPI, r *http.Request, c *core.Ctx) (int, any, error) {
		q := r.URL.Query()
		var list []*DocPart
		for _, id := range core.SortedKeys(a.DocParts) {
			p := a.DocParts[id]
			if t := q.Get("type"); t != "" && p.Location.Type != t || q.Get("path") != "" && p.Location.Path != q.Get("path") ||
				q.Get("name") != "" && p.Location.Name != q.Get("name") ||
				q.Get("nameQuery") != "" && !strings.HasPrefix(p.Location.Name, q.Get("nameQuery")) || q.Get("locationStatus") == "UNDOCUMENTED" {
				continue
			}
			list = append(list, p)
		}
		// AWS lists parts by type, then by where they sit
		slices.SortStableFunc(list, func(x, y *DocPart) int {
			return cmp.Or(strings.Compare(x.Location.Type, y.Location.Type), strings.Compare(x.Location.Path, y.Location.Path), strings.Compare(x.Location.Method, y.Location.Method),
				strings.Compare(x.Location.StatusCode, y.Location.StatusCode), strings.Compare(x.Location.Name, y.Location.Name))
		})
		out, err := pageOf(r, list)
		return 200, out, err
	}))
	part := func(a *restAPI, r *http.Request) (*DocPart, error) {
		return find(a.DocParts, r.PathValue("id"), "Documentation part")
	}
	s.route("GET "+parts+"/{id}", "GetDocumentationPart", s.v1(func(a *restAPI, r *http.Request, c *core.Ctx) (int, any, error) {
		p, err := part(a, r)
		return 200, p, err
	}))
	s.route("PATCH "+parts+"/{id}", "UpdateDocumentationPart", s.v1(func(a *restAPI, r *http.Request, c *core.Ctx) (int, any, error) {
		p, err := part(a, r)
		if err != nil {
			return 0, nil, err
		}
		return 200, p, patch(r, p)
	}))
	s.route("DELETE "+parts+"/{id}", "DeleteDocumentationPart", s.v1(func(a *restAPI, r *http.Request, c *core.Ctx) (int, any, error) {
		p, err := part(a, r)
		if err != nil {
			return 0, nil, err
		}
		delete(a.DocParts, p.ID)
		return http.StatusAccepted, map[string]any{}, nil
	}))
	// ImportDocumentationParts reads the x-amazon-apigateway-documentation extension of a Swagger or OpenAPI document.
	s.route("PUT "+parts, "ImportDocumentationParts", s.v1(func(a *restAPI, r *http.Request, c *core.Ctx) (int, any, error) {
		mode := cmp.Or(r.URL.Query().Get("mode"), "merge")
		var doc struct {
			Docs struct {
				Parts []struct {
					Location   DocLocation     `json:"location"`
					Properties json.RawMessage `json:"properties"`
				} `json:"documentationParts"`
			} `json:"x-amazon-apigateway-documentation"`
		}
		if json.Unmarshal(core.Body(r), &doc) != nil {
			return 0, nil, badRequest("Unable to build importer with provided input.")
		}
		upd := clone(a)
		if mode == "overwrite" {
			upd.DocParts = map[string]*DocPart{}
		}
		if upd.DocParts == nil {
			upd.DocParts = map[string]*DocPart{}
		}
		ids := []string{}
		for _, in := range doc.Docs.Parts {
			props := string(in.Properties)
			if p := upd.docPartAt(in.Location); p != nil {
				p.Properties = props
				ids = append(ids, p.ID)
				continue
			}
			p := &DocPart{ID: core.RandString(6, "abcdefghijklmnopqrstuvwxyz0123456789"), Location: in.Location, Properties: props}
			upd.DocParts[p.ID] = p
			ids = append(ids, p.ID)
		}
		a.DocParts = upd.DocParts
		return 200, map[string]any{"ids": ids}, nil
	}))

	s.route("POST "+versions, "CreateDocumentationVersion", s.v1(func(a *restAPI, r *http.Request, c *core.Ctx) (int, any, error) {
		var in struct {
			DocumentationVersion, StageName, Description string
		}
		if err := decode(r, &in); err != nil {
			return 0, nil, err
		}
		if in.DocumentationVersion == "" {
			return 0, nil, badRequest("Invalid request input")
		}
		if a.DocVersions[in.DocumentationVersion] != nil {
			return 0, nil, conflict("Documentation version %s already exists.", in.DocumentationVersion)
		}
		if in.StageName != "" && a.Stages[in.StageName] == nil {
			return 0, nil, badRequest("Invalid stage identifier specified")
		}
		v := &DocVersion{Version: in.DocumentationVersion, Description: in.Description, CreatedDate: Time(time.Now())}
		if a.DocVersions == nil {
			a.DocVersions = map[string]*DocVersion{}
		}
		a.DocVersions[v.Version] = v
		if in.StageName != "" {
			a.Stages[in.StageName].DocumentationVersion = v.Version
		}
		return http.StatusCreated, v, nil
	}))
	s.route("GET "+versions, "GetDocumentationVersions", s.v1(func(a *restAPI, r *http.Request, c *core.Ctx) (int, any, error) {
		var list []*DocVersion
		for _, k := range core.SortedKeys(a.DocVersions) {
			list = append(list, a.DocVersions[k])
		}
		out, err := pageOf(r, list)
		return 200, out, err
	}))
	version := func(a *restAPI, r *http.Request) (*DocVersion, error) {
		if v := a.DocVersions[r.PathValue("version")]; v != nil {
			return v, nil
		}
		return nil, notFound("Invalid Documentation version specified")
	}
	s.route("GET "+versions+"/{version}", "GetDocumentationVersion", s.v1(func(a *restAPI, r *http.Request, c *core.Ctx) (int, any, error) {
		v, err := version(a, r)
		return 200, v, err
	}))
	s.route("PATCH "+versions+"/{version}", "UpdateDocumentationVersion", s.v1(func(a *restAPI, r *http.Request, c *core.Ctx) (int, any, error) {
		v, err := version(a, r)
		if err != nil {
			return 0, nil, err
		}
		return 200, v, patch(r, v)
	}))
	s.route("DELETE "+versions+"/{version}", "DeleteDocumentationVersion", s.v1(func(a *restAPI, r *http.Request, c *core.Ctx) (int, any, error) {
		v, err := version(a, r)
		if err != nil {
			return 0, nil, err
		}
		delete(a.DocVersions, v.Version)
		return http.StatusAccepted, map[string]any{}, nil
	}))
}

// ---- client certificates ----

type ClientCert struct {
	ID          string            `json:"clientCertificateId"`
	Description string            `json:"description,omitempty"`
	PEM         string            `json:"pemEncodedCertificate"`
	CreatedDate Time              `json:"createdDate"`
	Expiration  Time              `json:"expirationDate"`
	Tags        map[string]string `json:"tags"`
}

// certEntry is a certificate with the account that owns it.
type certEntry struct {
	ClientCert
	Account string `json:"account"`
}

func (s *Service) certRoutes() {
	get := func(c *core.Ctx, id string) (*certEntry, error) {
		if e := s.st.Certs[id]; e != nil && e.Account == c.Account {
			return e, nil
		}
		return nil, notFound("Invalid client certificate id specified")
	}
	s.route("POST /clientcertificates", "GenerateClientCertificate", func(r *http.Request, c *core.Ctx) (int, any, error) {
		var in struct {
			Description string
			Tags        map[string]string
		}
		if err := decode(r, &in); err != nil {
			return 0, nil, err
		}
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
		now := time.Now()
		tmpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "ApiGateway", Country: []string{"US"}, Locality: []string{"Seattle"}},
			NotBefore: now.Add(-time.Minute), NotAfter: now.AddDate(1, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			return 0, nil, core.Errorf(500, "InternalFailure", "could not make a certificate: %v", err)
		}
		e := &certEntry{ClientCert: ClientCert{ID: newID()[:6], Description: in.Description, PEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
			CreatedDate: Time(now), Expiration: Time(tmpl.NotAfter), Tags: in.Tags}, Account: c.Account}
		if e.Tags == nil {
			e.Tags = map[string]string{}
		}
		s.st.Certs[e.ID] = e
		return http.StatusCreated, &e.ClientCert, nil
	})
	s.route("GET /clientcertificates", "GetClientCertificates", func(r *http.Request, c *core.Ctx) (int, any, error) {
		var list []*ClientCert
		for _, id := range core.SortedKeys(s.st.Certs) {
			if e, err := get(c, id); err == nil {
				list = append(list, &e.ClientCert)
			}
		}
		out, err := pageOf(r, list)
		return 200, out, err
	})
	s.route("GET /clientcertificates/{id}", "GetClientCertificate", func(r *http.Request, c *core.Ctx) (int, any, error) {
		e, err := get(c, r.PathValue("id"))
		if err != nil {
			return 0, nil, err
		}
		return 200, &e.ClientCert, nil
	})
	s.route("PATCH /clientcertificates/{id}", "UpdateClientCertificate", func(r *http.Request, c *core.Ctx) (int, any, error) {
		e, err := get(c, r.PathValue("id"))
		if err != nil {
			return 0, nil, err
		}
		return 200, &e.ClientCert, patch(r, &e.ClientCert)
	})
	s.route("DELETE /clientcertificates/{id}", "DeleteClientCertificate", func(r *http.Request, c *core.Ctx) (int, any, error) {
		e, err := get(c, r.PathValue("id"))
		if err != nil {
			return 0, nil, err
		}
		delete(s.st.Certs, e.ID)
		return http.StatusAccepted, map[string]any{}, nil
	})
}

// ---- VPC links ----

type VpcLink struct {
	ID            string            `json:"id"`
	Name          string            `json:"name"`
	Description   string            `json:"description,omitempty"`
	TargetArns    []string          `json:"targetArns"`
	Status        string            `json:"status"`
	StatusMessage string            `json:"statusMessage,omitempty"`
	Tags          map[string]string `json:"tags,omitempty"`
}

type vpcEntry struct {
	VpcLink
	Account string `json:"account"`
}

func (s *Service) vpcLinkRoutes() {
	get := func(c *core.Ctx, id string) (*vpcEntry, error) {
		if e := s.st.VpcLinks[id]; e != nil && e.Account == c.Account {
			return e, nil
		}
		return nil, notFound("Invalid Vpc Link identifier specified")
	}
	s.route("POST /vpclinks", "CreateVpcLink", func(r *http.Request, c *core.Ctx) (int, any, error) {
		var in VpcLink
		if err := decode(r, &in); err != nil {
			return 0, nil, err
		}
		if len(in.TargetArns) == 0 {
			return 0, nil, badRequest("Need at least one target arn to create a vpc link")
		}
		if in.Name == "" {
			return 0, nil, badRequest("Invalid request input")
		}
		for _, arn := range in.TargetArns {
			if _, _, _, _, ok := core.ParseARN(arn); !ok {
				return 0, nil, badRequest("Invalid ARN. ARN is not well formed %s", arn)
			}
		}
		in.ID, in.Status = newID()[:6], "AVAILABLE"
		s.st.VpcLinks[in.ID] = &vpcEntry{VpcLink: in, Account: c.Account}
		out := in
		out.Status = "PENDING" // AWS answers before the link is ready; later reads say AVAILABLE
		return http.StatusAccepted, &out, nil
	})
	s.route("GET /vpclinks", "GetVpcLinks", func(r *http.Request, c *core.Ctx) (int, any, error) {
		var list []*VpcLink
		for _, id := range core.SortedKeys(s.st.VpcLinks) {
			if e, err := get(c, id); err == nil {
				list = append(list, &e.VpcLink)
			}
		}
		out, err := pageOf(r, list)
		return 200, out, err
	})
	s.route("GET /vpclinks/{id}", "GetVpcLink", func(r *http.Request, c *core.Ctx) (int, any, error) {
		e, err := get(c, r.PathValue("id"))
		if err != nil {
			return 0, nil, err
		}
		return 200, &e.VpcLink, nil
	})
	s.route("PATCH /vpclinks/{id}", "UpdateVpcLink", func(r *http.Request, c *core.Ctx) (int, any, error) {
		e, err := get(c, r.PathValue("id"))
		if err != nil {
			return 0, nil, err
		}
		return 200, &e.VpcLink, patch(r, &e.VpcLink)
	})
	s.route("DELETE /vpclinks/{id}", "DeleteVpcLink", func(r *http.Request, c *core.Ctx) (int, any, error) {
		e, err := get(c, r.PathValue("id"))
		if err != nil {
			return 0, nil, err
		}
		delete(s.st.VpcLinks, e.ID)
		return http.StatusAccepted, map[string]any{}, nil
	})
}

// ---- stage caches ----

func (s *Service) cacheRoutes() {
	for _, f := range []struct{ op, tail string }{{"FlushStageCache", "data"}, {"FlushStageAuthorizersCache", "authorizers"}} {
		s.route("DELETE /restapis/{api}/stages/{stage}/cache/"+f.tail, f.op, s.v1(func(a *restAPI, r *http.Request, c *core.Ctx) (int, any, error) {
			if a.Stages[r.PathValue("stage")] == nil {
				return 0, nil, notFound("Invalid stage identifier specified")
			}
			if f.tail == "data" {
				s.flushCache(a.ID, r.PathValue("stage"))
			}
			return http.StatusAccepted, map[string]any{}, nil
		}))
	}
}

// ---- usage ----

// periodEnd is the last day of a quota period that starts on start.
func periodEnd(start time.Time, period string) time.Time {
	switch period {
	case "WEEK":
		return start.AddDate(0, 0, 6)
	case "MONTH":
		return start.AddDate(0, 1, -1)
	}
	return start
}

func (s *Service) usageRoutes() {
	const date = "2006-01-02"
	s.route("GET /usageplans/{id}/usage", "GetUsage", func(r *http.Request, c *core.Ctx) (int, any, error) {
		p, err := s.plan(c.Account, r.PathValue("id"))
		if err != nil {
			return 0, nil, err
		}
		q := r.URL.Query()
		start, err1 := time.Parse(date, q.Get("startDate"))
		end, err2 := time.Parse(date, q.Get("endDate"))
		if err1 != nil || err2 != nil {
			return 0, nil, badRequest("Invalid date: startDate and endDate are YYYY-MM-DD")
		}
		if end.Before(start) {
			return 0, nil, badRequest("Usage end date must be after start date")
		}
		if end.Sub(start) > 90*24*time.Hour {
			return 0, nil, badRequest("Usage date range cannot exceed 90 days")
		}
		values := map[string]any{}
		for key, remaining := range s.st.Remaining[p.ID] {
			if q.Get("keyId") != "" && q.Get("keyId") != key {
				continue
			}
			var rows [][2]int
			for d := start; !d.After(end); d = d.AddDate(0, 0, 1) {
				rows = append(rows, [2]int{0, remaining})
			}
			values[key] = rows
		}
		return 200, map[string]any{"usagePlanId": p.ID, "startDate": q.Get("startDate"), "endDate": q.Get("endDate"), "values": values}, nil
	})
	s.route("PATCH /usageplans/{id}/keys/{key}/usage", "UpdateUsage", func(r *http.Request, c *core.Ctx) (int, any, error) {
		p, err := s.plan(c.Account, r.PathValue("id"))
		if err != nil {
			return 0, nil, err
		}
		if !slices.Contains(s.st.PlanKeys[p.ID], r.PathValue("key")) {
			return 0, nil, notFound("Invalid API Key identifier specified")
		}
		var in struct{ PatchOperations []patchOp }
		if err := decode(r, &in); err != nil {
			return 0, nil, err
		}
		if err := checkPatchPaths(c.Op, in.PatchOperations); err != nil {
			return 0, nil, err
		}
		for _, op := range in.PatchOperations {
			var n int
			if _, err := fmt.Sscanf(op.Value, "%d", &n); err != nil {
				return 0, nil, badRequest("Invalid remaining value: %s", op.Value)
			}
			if s.st.Remaining == nil {
				s.st.Remaining = map[string]map[string]int{}
			}
			if s.st.Remaining[p.ID] == nil {
				s.st.Remaining[p.ID] = map[string]int{}
			}
			s.st.Remaining[p.ID][r.PathValue("key")] = n
		}
		period := ""
		if q, ok := p.Quota.(map[string]any); ok {
			period, _ = q["period"].(string)
		}
		start := time.Now().UTC()
		return 200, map[string]any{"usagePlanId": p.ID, "startDate": start.Format(date), "endDate": periodEnd(start, period).Format(date),
			"values": map[string]any{r.PathValue("key"): [][2]int{{0, s.st.Remaining[p.ID][r.PathValue("key")]}}}}, nil
	})
}

// ---- resources and models ----

func (s *Service) updateResource(a *restAPI, r *http.Request, c *core.Ctx) (int, any, error) {
	res, err := a.resource(r.PathValue("res"))
	if err != nil {
		return 0, nil, err
	}
	before := *res
	if err := patch(r, res); err != nil {
		*res = before
		return 0, nil, err
	}
	if res.ID == a.RootResourceID && (res.PathPart != before.PathPart || res.ParentID != before.ParentID) {
		*res = before
		return 0, nil, badRequest("Cannot update the root resource")
	}
	if res.PathPart != before.PathPart || res.ParentID != before.ParentID {
		parent, err := a.resource(res.ParentID)
		if err != nil {
			*res = before
			return 0, nil, badRequest("Invalid Resource identifier specified")
		}
		for _, x := range a.Resources {
			if x != res && x.ParentID == res.ParentID && x.PathPart == res.PathPart {
				*res = before
				return 0, nil, conflict("Another resource with the same parent already has this name: %s", res.PathPart)
			}
		}
		old := before.Path
		res.Path = strings.TrimSuffix(parent.Path, "/") + "/" + res.PathPart
		for _, x := range a.Resources { // the path of every resource below follows
			if x != res && strings.HasPrefix(x.Path, old+"/") {
				x.Path = res.Path + strings.TrimPrefix(x.Path, old)
			}
		}
	}
	return 200, res, nil
}

// rejectRoutes serves RejectDomainNameAccessAssociation.
// ponytail: pogi keeps no domain name access associations, so a well-formed request always finds none.
func (s *Service) rejectRoutes() {
	s.route("POST /rejectdomainnameaccessassociations", "RejectDomainNameAccessAssociation", func(r *http.Request, c *core.Ctx) (int, any, error) {
		arn := r.URL.Query().Get("domainNameArn")
		if svc, _, _, res, ok := core.ParseARN(arn); !ok || svc != "apigateway" || !strings.HasPrefix(res, "/domainnames/") {
			return 0, nil, badRequest("Invalid domain name ARN specified.")
		}
		return 0, nil, notFound("This private custom domain name doesn't have any domain name access associations.")
	})
}
