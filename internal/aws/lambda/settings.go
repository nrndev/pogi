package lambda

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// This file holds the per-function settings (resource policy, recursion loop, runtime management, scaling),
// code signing configs and capacity providers.

// statementOrder is the order AWS writes the members of a policy statement in.
var statementOrder = []string{"Sid", "Effect", "Principal", "NotPrincipal", "Action", "NotAction", "Resource", "NotResource", "Condition"}

// policyJSON writes a policy document the way AWS does: Version, Id, Statement, and each statement's members
// in the usual order (the answers carry the document as a string, so the order shows).
func policyJSON(id string, stmts []map[string]any) string {
	var b bytes.Buffer
	b.WriteString(`{"Version":"2012-10-17"`)
	if id != "" {
		b.WriteString(`,"Id":` + strconv.Quote(id))
	}
	b.WriteString(`,"Statement":[`)
	for i, st := range stmts {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(statementJSON(st))
	}
	b.WriteString("]}")
	return b.String()
}

func statementJSON(st map[string]any) string {
	keys := slices.Clone(statementOrder)
	rest := []string{}
	for k := range st {
		if !slices.Contains(keys, k) {
			rest = append(rest, k)
		}
	}
	sort.Strings(rest)
	var b bytes.Buffer
	b.WriteByte('{')
	first := true
	for _, k := range append(keys, rest...) {
		v, ok := st[k]
		if !ok {
			continue
		}
		if !first {
			b.WriteByte(',')
		}
		first = false
		vb, _ := json.Marshal(v)
		b.WriteString(strconv.Quote(k) + ":" + string(vb))
	}
	b.WriteByte('}')
	return b.String()
}

const stalePolicyRevision = "The value of RevisionId provided doesn't match the policy's latest revision ID. Use the GetResourcePolicy API action to retrieve the current revision ID and try again."

// resourcePolicyScope finds the function (and the Resource its statements sit under) named by the ARN in the path.
func (s *Service) resourcePolicyScope(c *core.Ctx, ref string) (*Function, string, error) {
	f, q, err := s.function(c, ref)
	if err != nil {
		return nil, "", errNoFunction(ref)
	}
	if q == "" {
		return f, f.arn(), nil
	}
	if _, _, err := f.resolve(q); err != nil {
		return nil, "", errNoFunction(ref)
	}
	return f, f.arn() + ":" + q, nil
}

func (s *Service) putResourcePolicy(w http.ResponseWriter, r *http.Request, c *core.Ctx) error {
	var in struct{ Policy, RevisionId string }
	if err := decode(r, &in); err != nil {
		return err
	}
	var doc struct {
		Id        string
		Statement json.RawMessage
	}
	if json.Unmarshal([]byte(in.Policy), &doc) != nil {
		return invalid("Policy has syntax errors.")
	}
	var stmts []map[string]any
	if json.Unmarshal(doc.Statement, &stmts) != nil { // a single statement may be an object
		var one map[string]any
		if json.Unmarshal(doc.Statement, &one) != nil {
			return invalid("Policy has syntax errors.")
		}
		stmts = []map[string]any{one}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	f, resource, err := s.resourcePolicyScope(c, r.PathValue("arn"))
	if err != nil {
		return err
	}
	if in.RevisionId != "" && (len(scoped(f, resource)) == 0 || in.RevisionId != f.Latest.RevisionID) {
		return core.Errorf(412, "PreconditionFailedException", "%s", stalePolicyRevision)
	}
	f.Policy = slices.DeleteFunc(f.Policy, func(st map[string]any) bool { return st["Resource"] == resource })
	for _, st := range stmts {
		if _, ok := st["Resource"]; !ok {
			st["Resource"] = resource
		}
		f.Policy = append(f.Policy, st)
	}
	f.PolicyID = doc.Id
	f.Latest.RevisionID = core.UUID()
	core.RESTJSON(w, c, 200, map[string]string{"Policy": policyJSON(f.PolicyID, scoped(f, resource)), "RevisionId": f.Latest.RevisionID})
	return nil
}

func (s *Service) getResourcePolicy(w http.ResponseWriter, r *http.Request, c *core.Ctx) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, resource, err := s.resourcePolicyScope(c, r.PathValue("arn"))
	if err != nil {
		return err
	}
	list := scoped(f, resource)
	if len(list) == 0 {
		return core.Errorf(404, "ResourceNotFoundException", "The resource you requested does not exist.")
	}
	core.RESTJSON(w, c, 200, map[string]string{"Policy": policyJSON(f.PolicyID, list), "RevisionId": f.Latest.RevisionID})
	return nil
}

func (s *Service) deleteResourcePolicy(w http.ResponseWriter, r *http.Request, c *core.Ctx) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, resource, err := s.resourcePolicyScope(c, r.PathValue("arn"))
	if err != nil {
		return err
	}
	if rev := r.URL.Query().Get("RevisionId"); rev != "" && (len(scoped(f, resource)) == 0 || rev != f.Latest.RevisionID) {
		return core.Errorf(412, "PreconditionFailedException", "%s", stalePolicyRevision)
	}
	if len(scoped(f, resource)) > 0 {
		f.Policy = slices.DeleteFunc(f.Policy, func(st map[string]any) bool { return st["Resource"] == resource })
		f.Latest.RevisionID = core.UUID()
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// ---- recursion loop and runtime management ----

// recursionTarget says "does not exist" without the function ARN when the function is missing, as AWS does for these calls.
func (s *Service) recursionTarget(r *http.Request, c *core.Ctx) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, _, err := s.function(c, r.PathValue("name")); err != nil {
		return core.Errorf(404, "ResourceNotFoundException", "The resource you requested does not exist.")
	}
	return nil
}

func (s *Service) putRecursionConfig(w http.ResponseWriter, r *http.Request, c *core.Ctx) error {
	var in struct{ RecursiveLoop string }
	if err := decode(r, &in); err != nil {
		return err
	}
	if err := s.recursionTarget(r, c); err != nil {
		return err
	}
	return s.withFunction(w, r, c, 200, func(f *Function) (any, error) {
		f.RecursiveLoop = in.RecursiveLoop
		return map[string]string{"RecursiveLoop": in.RecursiveLoop}, nil
	})
}

func (s *Service) getRecursionConfig(w http.ResponseWriter, r *http.Request, c *core.Ctx) error {
	if err := s.recursionTarget(r, c); err != nil {
		return err
	}
	return s.withFunction(w, r, c, 200, func(f *Function) (any, error) {
		return map[string]string{"RecursiveLoop": cmpOr(f.RecursiveLoop, "Terminate")}, nil
	})
}

func cmpOr(s, def string) string { return or(s, def) }

// runtimeVersionArn is the one runtime build pogi hands out for a runtime name (see configJSON).
func runtimeVersionArn(region, runtime string) string {
	sum := sha256.Sum256([]byte(runtime))
	return "arn:aws:lambda:" + region + "::runtime:" + hex.EncodeToString(sum[:])
}

func (s *Service) runtimeConfigJSON(f *Function) map[string]string {
	out := map[string]string{"FunctionArn": f.arn(), "UpdateRuntimeOn": cmpOr(f.RuntimeUpdateOn, "Auto"), "RuntimeVersionArn": f.RuntimeVersionArn}
	if out["RuntimeVersionArn"] == "" {
		out["RuntimeVersionArn"] = runtimeVersionArn(f.Region, f.Latest.Runtime)
	}
	return out
}

func (s *Service) putRuntimeManagement(w http.ResponseWriter, r *http.Request, c *core.Ctx) error {
	var in struct{ UpdateRuntimeOn, RuntimeVersionArn string }
	if err := decode(r, &in); err != nil {
		return err
	}
	return s.withFunction(w, r, c, 200, func(f *Function) (any, error) {
		if in.UpdateRuntimeOn == "Manual" && in.RuntimeVersionArn == "" {
			return nil, invalid("RuntimeVersionArn is required when UpdateRuntimeOn is Manual.")
		}
		if in.RuntimeVersionArn != "" && in.RuntimeVersionArn != runtimeVersionArn(f.Region, f.Latest.Runtime) {
			return nil, invalid("Invalid runtime version ARN (%s). Check the runtime version ARN and retry the request.", in.RuntimeVersionArn)
		}
		f.RuntimeUpdateOn, f.RuntimeVersionArn = in.UpdateRuntimeOn, in.RuntimeVersionArn
		return s.runtimeConfigJSON(f), nil
	})
}

func (s *Service) getRuntimeManagement(w http.ResponseWriter, r *http.Request, c *core.Ctx) error {
	return s.withFunction(w, r, c, 200, func(f *Function) (any, error) { return s.runtimeConfigJSON(f), nil })
}

// ---- scaling config ----

// scalingConfig answers the scaling calls: only a function on a capacity provider has a scaling config, and pogi
// has no such function.
func (s *Service) scalingConfig(w http.ResponseWriter, r *http.Request, c *core.Ctx) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, q, err := s.function(c, r.PathValue("name"))
	if err != nil {
		return core.Errorf(404, "ResourceNotFoundException", "The resource you requested does not exist.")
	}
	if q, err = qualify(q, r.URL.Query().Get("Qualifier")); err != nil {
		return err
	}
	if q != "" {
		if _, _, err := f.resolve(q); err != nil {
			return core.Errorf(404, "ResourceNotFoundException", "The resource you requested does not exist.")
		}
	}
	return core.Errorf(403, "AccessDeniedException", "The function provided by the arn does not contain a capacity provider configuration")
}

// ---- code signing configs ----

// CodeSigning is a code signing config. pogi stores it and ties it to functions; it does not check signatures.
type CodeSigning struct {
	ID          string    `json:"id"`
	Account     string    `json:"account"`
	Region      string    `json:"region"`
	Description string    `json:"description,omitempty"`
	Profiles    []string  `json:"profiles"`
	Policy      string    `json:"policy"`
	Modified    time.Time `json:"modified"`
}

func (cs *CodeSigning) arn() string {
	return core.ARN("lambda", cs.Region, cs.Account, "code-signing-config:"+cs.ID)
}

func (cs *CodeSigning) json() map[string]any {
	out := map[string]any{"CodeSigningConfigArn": cs.arn(), "CodeSigningConfigId": cs.ID,
		"AllowedPublishers":   map[string]any{"SigningProfileVersionArns": cs.Profiles},
		"CodeSigningPolicies": map[string]string{"UntrustedArtifactOnDeployment": cs.Policy},
		"LastModified":        cs.Modified.Format("2006-01-02T15:04:05.000-0700")}
	if cs.Description != "" {
		out["Description"] = cs.Description
	} else {
		out["Description"] = ""
	}
	return out
}

func errNoSigning(ref string) error {
	return core.Errorf(404, "ResourceNotFoundException", "The Lambda code signing configuration %s can not be found.", ref)
}

// signing finds a code signing config by ARN (the lock must be held).
func (s *Service) signing(c *core.Ctx, ref string) *CodeSigning {
	cs := s.st.CodeSigning[ref[strings.LastIndex(ref, ":")+1:]]
	if cs == nil || cs.Account != c.Account || cs.Region != c.Region {
		return nil
	}
	return cs
}

func (s *Service) createSigning(w http.ResponseWriter, r *http.Request, c *core.Ctx) error {
	var in struct {
		Description         string
		AllowedPublishers   struct{ SigningProfileVersionArns []string }
		CodeSigningPolicies struct{ UntrustedArtifactOnDeployment string }
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.st.CodeSigning == nil {
		s.st.CodeSigning = map[string]*CodeSigning{}
	}
	cs := &CodeSigning{ID: "csc-" + core.RandString(17, "0123456789abcdef"), Account: c.Account, Region: c.Region, Description: in.Description,
		Profiles: in.AllowedPublishers.SigningProfileVersionArns, Policy: cmpOr(in.CodeSigningPolicies.UntrustedArtifactOnDeployment, "Warn"), Modified: time.Now().UTC()}
	s.st.CodeSigning[cs.ID] = cs
	out := cs.json()
	if cs.Description == "" { // Create leaves an unset description out; Get and List say ""
		delete(out, "Description")
	}
	core.RESTJSON(w, c, 201, map[string]any{"CodeSigningConfig": out})
	return nil
}

func (s *Service) getSigning(w http.ResponseWriter, r *http.Request, c *core.Ctx) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cs := s.signing(c, r.PathValue("arn"))
	if cs == nil {
		return errNoSigning(r.PathValue("arn"))
	}
	core.RESTJSON(w, c, 200, map[string]any{"CodeSigningConfig": cs.json()})
	return nil
}

func (s *Service) updateSigning(w http.ResponseWriter, r *http.Request, c *core.Ctx) error {
	var in struct {
		Description         *string
		AllowedPublishers   *struct{ SigningProfileVersionArns []string }
		CodeSigningPolicies *struct{ UntrustedArtifactOnDeployment string }
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cs := s.signing(c, r.PathValue("arn"))
	if cs == nil {
		return errNoSigning(r.PathValue("arn"))
	}
	if in.Description != nil {
		cs.Description = *in.Description
	}
	if in.AllowedPublishers != nil {
		cs.Profiles = in.AllowedPublishers.SigningProfileVersionArns
	}
	if in.CodeSigningPolicies != nil && in.CodeSigningPolicies.UntrustedArtifactOnDeployment != "" {
		cs.Policy = in.CodeSigningPolicies.UntrustedArtifactOnDeployment
	}
	cs.Modified = time.Now().UTC()
	core.RESTJSON(w, c, 200, map[string]any{"CodeSigningConfig": cs.json()})
	return nil
}

func (s *Service) deleteSigning(w http.ResponseWriter, r *http.Request, c *core.Ctx) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cs := s.signing(c, r.PathValue("arn"))
	if cs == nil {
		return errNoSigning(r.PathValue("arn"))
	}
	for _, f := range s.st.Functions {
		if f.SigningArn == cs.arn() {
			return core.Errorf(409, "ResourceConflictException", "Lambda cannot delete the code signing configuration at this time — another operation is in progress. Try again later.")
		}
	}
	delete(s.st.CodeSigning, cs.ID)
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Service) listSigning(w http.ResponseWriter, r *http.Request, c *core.Ctx) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var ids []string
	for id, cs := range s.st.CodeSigning {
		if cs.Account == c.Account && cs.Region == c.Region {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	page, next, err := pageOf(r, ids, 10000)
	if err != nil {
		return err
	}
	list := []any{}
	for _, id := range page {
		list = append(list, s.st.CodeSigning[id].json())
	}
	out := map[string]any{"CodeSigningConfigs": list}
	if next != "" {
		out["NextMarker"] = next
	}
	core.RESTJSON(w, c, 200, out)
	return nil
}

func (s *Service) listFunctionsBySigning(w http.ResponseWriter, r *http.Request, c *core.Ctx) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cs := s.signing(c, r.PathValue("arn"))
	if cs == nil {
		return errNoSigning(r.PathValue("arn"))
	}
	var arns []string
	for _, f := range s.st.Functions {
		if f.SigningArn == cs.arn() {
			arns = append(arns, f.arn())
		}
	}
	sort.Strings(arns)
	page, next, err := pageOf(r, arns, 50)
	if err != nil {
		return err
	}
	out := map[string]any{"FunctionArns": append([]string{}, page...)}
	if next != "" {
		out["NextMarker"] = next
	}
	core.RESTJSON(w, c, 200, out)
	return nil
}

func (s *Service) putFunctionSigning(w http.ResponseWriter, r *http.Request, c *core.Ctx) error {
	var in struct{ CodeSigningConfigArn string }
	if err := decode(r, &in); err != nil {
		return err
	}
	return s.withFunction(w, r, c, 200, func(f *Function) (any, error) {
		cs := s.signing(c, in.CodeSigningConfigArn)
		if cs == nil {
			return nil, core.Errorf(404, "CodeSigningConfigNotFoundException", "The code signing configuration cannot be found. Check that the provided configuration is not deleted: %s.", in.CodeSigningConfigArn)
		}
		f.SigningArn = cs.arn()
		return map[string]string{"CodeSigningConfigArn": f.SigningArn, "FunctionName": f.Name}, nil
	})
}

func (s *Service) getFunctionSigning(w http.ResponseWriter, r *http.Request, c *core.Ctx) error {
	return s.withFunction(w, r, c, 200, func(f *Function) (any, error) {
		return map[string]string{"CodeSigningConfigArn": f.SigningArn, "FunctionName": f.Name}, nil
	})
}

func (s *Service) deleteFunctionSigning(w http.ResponseWriter, r *http.Request, c *core.Ctx) error {
	return s.withFunction(w, r, c, http.StatusNoContent, func(f *Function) (any, error) { f.SigningArn = ""; return nil, nil })
}

// pageOf cuts one page out of a sorted list by the MaxItems and Marker query values; the marker is the first
// item of the next page.
func pageOf(r *http.Request, items []string, limit int) ([]string, string, error) {
	if m := r.URL.Query().Get("Marker"); m != "" {
		i := slices.Index(items, m)
		if i < 0 {
			return nil, "", invalid("Invalid marker value from user.")
		}
		items = items[i:]
	}
	max, _ := strconv.Atoi(r.URL.Query().Get("MaxItems"))
	if max <= 0 {
		max = limit
	}
	if len(items) > max {
		return items[:max], items[max], nil
	}
	return items, "", nil
}

// ---- capacity providers ----

// CapacityProvider is a Lambda capacity provider. pogi keeps the settings and answers Pending on create and
// Deleting on delete; there are no managed instances behind it.
type CapacityProvider struct {
	Name     string         `json:"name"`
	Account  string         `json:"account"`
	Region   string         `json:"region"`
	Doc      map[string]any `json:"doc"`
	Modified time.Time      `json:"modified"`
}

func (cp *CapacityProvider) arn() string {
	return core.ARN("lambda", cp.Region, cp.Account, "capacity-provider:"+cp.Name)
}

func (cp *CapacityProvider) json(state string) map[string]any {
	out := map[string]any{"CapacityProviderArn": cp.arn(), "State": state, "LastModified": cp.Modified.Format("2006-01-02T15:04:05.000-0700")}
	for k, v := range cp.Doc {
		out[k] = v
	}
	if _, ok := out["CapacityProviderScalingConfig"]; !ok {
		out["CapacityProviderScalingConfig"] = map[string]any{"ScalingMode": "Auto"}
	}
	if _, ok := out["TelemetryConfig"]; !ok {
		out["TelemetryConfig"] = map[string]any{"LoggingConfig": map[string]any{"LogGroup": "/aws/lambda/capacity-provider/" + cp.Name, "SystemLogLevel": "INFO"}}
	}
	return out
}

func errNoProvider(ref string) error {
	return core.Errorf(404, "ResourceNotFoundException", "Capacity provider not found: %s. Check that the ARN is correct and the capacity provider exists in this Region.", ref)
}

// provider finds a capacity provider by name or ARN (the lock must be held).
func (s *Service) provider(c *core.Ctx, ref string) *CapacityProvider {
	name := ref[strings.LastIndex(ref, ":")+1:]
	cp := s.st.CapacityProviders[c.Account+"/"+c.Region+"/"+name]
	return cp
}

func (s *Service) createProvider(w http.ResponseWriter, r *http.Request, c *core.Ctx) error {
	var in map[string]any
	if err := decode(r, &in); err != nil {
		return err
	}
	name, _ := in["CapacityProviderName"].(string)
	delete(in, "CapacityProviderName")
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.st.CapacityProviders == nil {
		s.st.CapacityProviders = map[string]*CapacityProvider{}
	}
	cp := &CapacityProvider{Name: name, Account: c.Account, Region: c.Region, Doc: in, Modified: time.Now().UTC()}
	if s.provider(c, name) != nil {
		return core.Errorf(409, "ResourceConflictException", "A capacity provider with ARN %s already exists. Capacity provider names must be unique within your account.", cp.arn())
	}
	s.st.CapacityProviders[c.Account+"/"+c.Region+"/"+name] = cp
	core.RESTJSON(w, c, 202, map[string]any{"CapacityProvider": cp.json("Pending")})
	return nil
}

func (s *Service) getProvider(w http.ResponseWriter, r *http.Request, c *core.Ctx) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := s.provider(c, r.PathValue("name"))
	if cp == nil {
		return errNoProvider(core.ARN("lambda", c.Region, c.Account, "capacity-provider:"+r.PathValue("name")))
	}
	core.RESTJSON(w, c, 200, map[string]any{"CapacityProvider": cp.json("Active")})
	return nil
}

func (s *Service) updateProvider(w http.ResponseWriter, r *http.Request, c *core.Ctx) error {
	var in map[string]any
	if err := decode(r, &in); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := s.provider(c, r.PathValue("name"))
	if cp == nil {
		return errNoProvider(core.ARN("lambda", c.Region, c.Account, "capacity-provider:"+r.PathValue("name")))
	}
	for k, v := range in {
		cp.Doc[k] = v
	}
	cp.Modified = time.Now().UTC()
	core.RESTJSON(w, c, 202, map[string]any{"CapacityProvider": cp.json("Active")})
	return nil
}

func (s *Service) deleteProvider(w http.ResponseWriter, r *http.Request, c *core.Ctx) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := s.provider(c, r.PathValue("name"))
	if cp == nil {
		return errNoProvider(core.ARN("lambda", c.Region, c.Account, "capacity-provider:"+r.PathValue("name")))
	}
	delete(s.st.CapacityProviders, c.Account+"/"+c.Region+"/"+cp.Name)
	core.RESTJSON(w, c, 202, map[string]any{"CapacityProvider": cp.json("Deleting")})
	return nil
}

func (s *Service) listProviders(w http.ResponseWriter, r *http.Request, c *core.Ctx) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var names []string
	for _, cp := range s.st.CapacityProviders {
		if cp.Account == c.Account && cp.Region == c.Region {
			names = append(names, cp.Name)
		}
	}
	sort.Strings(names)
	if st := r.URL.Query().Get("State"); st != "" && st != "Active" {
		names = nil
	}
	page, next, err := pageOf(r, names, 50)
	if err != nil {
		return err
	}
	list := []any{}
	for _, n := range page {
		list = append(list, s.st.CapacityProviders[c.Account+"/"+c.Region+"/"+n].json("Active"))
	}
	out := map[string]any{"CapacityProviders": list}
	if next != "" {
		out["NextMarker"] = next
	}
	core.RESTJSON(w, c, 200, out)
	return nil
}

func (s *Service) providerVersions(w http.ResponseWriter, r *http.Request, c *core.Ctx) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := s.provider(c, r.PathValue("name"))
	if cp == nil {
		return errNoProvider(r.PathValue("name"))
	}
	core.RESTJSON(w, c, 200, map[string]any{"CapacityProviderArn": cp.arn(), "FunctionVersions": []any{}})
	return nil
}
