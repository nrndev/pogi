// Package apigateway emulates Amazon API Gateway: the v1 (REST APIs) and v2
// (HTTP and WebSocket APIs) management APIs over REST-JSON, and the
// execute-api data plane that serves deployed APIs from Lambda functions,
// HTTP backends and mocks.
package apigateway

import (
	"encoding/json"
	"maps"
	"net/http"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/nrndev/pogi/internal/core"
)

// Service is the API Gateway emulator.
type Service struct {
	hub   *core.Hub
	mux   *http.ServeMux
	mu    sync.Mutex
	st    state
	conns map[string]*wsConn // open WebSocket connections by id

	cacheMu sync.Mutex
	cache   map[string]*cacheEntry // stage cache entries (not saved)
	authc   map[string]*authEntry  // authorizer results by stage, authorizer and identity (not saved)
	buckets map[string]*bucket     // throttle buckets (not saved; guarded by mu)
	usage   map[string]*usage      // quota counters by plan and key (not saved; guarded by mu)
}

type state struct {
	Rest      map[string]*restAPI   `json:"rest"`      // v1 REST APIs by id
	HTTP      map[string]*httpAPI   `json:"http"`      // v2 HTTP and WebSocket APIs by id
	Keys      map[string]*ApiKey    `json:"keys"`      // API keys by id
	Plans     map[string]*UsagePlan `json:"plans"`     // usage plans by id
	PlanKeys  map[string][]string   `json:"planKeys"`  // usage plan id → API key ids
	KeyOwner  map[string]string     `json:"keyOwner"`  // API key id → account
	PlanOwner map[string]string     `json:"planOwner"` // usage plan id → account

	Accounts  map[string]*accountSettings `json:"accounts,omitempty"`  // v1 account settings by account
	Certs     map[string]*certEntry       `json:"certs"`               // client certificates by id
	VpcLinks  map[string]*vpcEntry        `json:"vpcLinks"`            // VPC links by id
	Remaining map[string]map[string]int   `json:"remaining,omitempty"` // usage plan id → API key id → remaining quota

	Domains     map[string]*domain      `json:"domains"`          // v1 custom domain names by name
	HTTPDomains map[string]*httpDomain  `json:"httpDomains"`      // v2 custom domain names by name
	Assocs      map[string]*DomainAssoc `json:"assocs,omitempty"` // domain name access associations by ARN
}

func newState() state {
	return state{Rest: map[string]*restAPI{}, HTTP: map[string]*httpAPI{}, Keys: map[string]*ApiKey{},
		Plans: map[string]*UsagePlan{}, PlanKeys: map[string][]string{}, KeyOwner: map[string]string{}, PlanOwner: map[string]string{},
		Certs: map[string]*certEntry{}, VpcLinks: map[string]*vpcEntry{},
		Domains: map[string]*domain{}, HTTPDomains: map[string]*httpDomain{}}
}

// New creates the API Gateway service.
func New(hub *core.Hub) *Service {
	s := &Service{hub: hub, mux: http.NewServeMux(), st: newState(), conns: map[string]*wsConn{}}
	s.restRoutes()
	s.accountRoutes()
	s.docRoutes()
	s.exportRoutes()
	s.sdkRoutes()
	s.rejectRoutes()
	s.certRoutes()
	s.vpcLinkRoutes()
	s.cacheRoutes()
	s.testInvokeRoutes()
	s.modelTemplateRoute()
	s.usageRoutes()
	s.httpRoutes()
	s.domainRoutes()
	s.httpDomainRoutes()
	s.route("/", "Unknown", func(r *http.Request, c *core.Ctx) (int, any, error) {
		return 0, nil, core.Errorf(501, "NotImplemented", "pogi does not implement API Gateway %s %s", r.Method, r.URL.Path)
	})
	return s
}

func (s *Service) Info() core.Info {
	return core.Info{Name: "apigateway", Cloud: core.AWS, Title: "API Gateway", Signing: []string{"apigateway"},
		Protocol: "rest-json", Match: s.isInvoke}
}

// isInvoke recognises execute-api traffic: the <id>.execute-api.<host> invoke
// URLs and LocalStack's path-style /_aws/execute-api/<id>/… and legacy
// /restapis/<id>/<stage>/_user_request_/… URLs, plus the @connections API
// on pogi's own endpoint. Management calls also use /restapis/… but never
// contain _user_request_.
func isInvoke(r *http.Request) bool {
	p := r.URL.Path
	_, base := core.SplitHost(r.Host, "")
	return strings.HasPrefix(base, "execute-api.") || strings.HasPrefix(p, "/_aws/execute-api/") ||
		strings.HasPrefix(p, "/restapis/") && strings.Contains(p, "/_user_request_") || strings.HasPrefix(p, "/@connections/")
}

// isInvoke is isInvoke(r) or a request to a custom domain name.
func (s *Service) isInvoke(r *http.Request) bool { return isInvoke(r) || s.customHost(r.Host) }

func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if s.isInvoke(r) {
		s.invoke(w, r)
		return
	}
	s.mux.ServeHTTP(w, r)
}

func (s *Service) Reset() {
	s.cacheMu.Lock()
	s.cache, s.authc = nil, nil
	s.cacheMu.Unlock()
	s.mu.Lock()
	s.st = newState()
	s.buckets, s.usage = nil, nil
	s.mu.Unlock()
}

func (s *Service) Save() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return json.Marshal(s.st)
}

func (s *Service) Load(b []byte) error {
	st := newState()
	if err := json.Unmarshal(b, &st); err != nil {
		return err
	}
	s.mu.Lock()
	s.st = st
	s.mu.Unlock()
	return nil
}

// handler is one management operation. It runs under the service lock and
// returns the status and the output to encode.
type handler func(r *http.Request, c *core.Ctx) (int, any, error)

func (s *Service) route(pattern, op string, h handler) {
	s.mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		c := core.C(r)
		c.Op = op
		if err := c.Intercept(); err != nil {
			core.RESTJSONError(w, c, err)
			return
		}
		core.Body(r) // read the body before taking the lock
		s.mu.Lock()
		status, out, err := h(r, c)
		var b []byte
		raw, isRaw := out.(*rawOut)
		if err == nil && out != nil && !isRaw {
			b, err = json.Marshal(out) // outputs alias the state: encode under the lock
		}
		s.mu.Unlock()
		switch {
		case err == nil && isRaw:
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("x-amzn-RequestId", c.RequestID)
			for k, v := range raw.header {
				w.Header().Set(k, v)
			}
			w.WriteHeader(status)
			w.Write(raw.body)
		case err != nil:
			core.RESTJSONError(w, c, err)
		case b == nil:
			core.RESTJSON(w, c, status, nil)
		default:
			core.RESTJSON(w, c, status, json.RawMessage(b))
		}
	})
}

// rawOut is an answer that is not JSON-encoded: the bytes are sent as they are, as application/octet-stream unless header says otherwise.
type rawOut struct {
	header map[string]string
	body   []byte
}

func decode(r *http.Request, v any) error {
	if b := core.Body(r); len(b) > 0 {
		if err := json.Unmarshal(b, v); err != nil {
			return badRequest("Invalid request body: %v", err)
		}
	}
	return nil
}

func notFound(format string, a ...any) error {
	return core.Errorf(404, "NotFoundException", format, a...)
}
func conflict(format string, a ...any) error {
	return core.Errorf(409, "ConflictException", format, a...)
}
func badRequest(format string, a ...any) error {
	return core.Errorf(400, "BadRequestException", format, a...)
}

// newID returns an API Gateway style id: 10 lowercase alphanumerics.
func newID() string { return core.RandString(10, "abcdefghijklmnopqrstuvwxyz0123456789") }

// newID6 is the id of a resource, deployment, model, validator or authorizer: six characters.
func newID6() string { return newID()[:6] }

// find returns m[id] or a NotFoundException naming what.
// owned finds id in m when it belongs to account. State saved before 0.3.0 has no owner: those entries belong to the
// default account.
func owned[T any](m map[string]*T, owner map[string]string, account, id, what string) (*T, error) {
	if a, ok := owner[id]; !ok && account != core.DefaultAccount || ok && a != account {
		return nil, notFound("Invalid %s identifier specified", what)
	}
	return find(m, id, what)
}

// plan finds a usage plan of the account; AWS words a missing one "Invalid Usage Plan ID specified".
func (s *Service) plan(account, id string) (*UsagePlan, error) {
	p, err := owned(s.st.Plans, s.st.PlanOwner, account, id, "Usage Plan")
	if err != nil {
		return nil, notFound("Invalid Usage Plan ID specified")
	}
	return p, nil
}

func find[T any](m map[string]*T, id, what string) (*T, error) {
	if v := m[id]; v != nil {
		return v, nil
	}
	return nil, notFound("Invalid %s identifier specified", what)
}

// items lists m in key order under key ("item" in v1, "items" in v2).
func items[T any](m map[string]*T, key string) map[string]any {
	list := make([]*T, 0, len(m))
	for _, k := range core.SortedKeys(m) {
		list = append(list, m[k])
	}
	return map[string]any{key: list}
}

// nest stores v as m[outer][id], making the maps it needs.
func nest[T any](m map[string]map[string]*T, outer, id string, v *T) map[string]map[string]*T {
	if m == nil {
		m = map[string]map[string]*T{}
	}
	if m[outer] == nil {
		m[outer] = map[string]*T{}
	}
	m[outer][id] = v
	return m
}

// clone deep-copies v so the data plane can use it without the lock.
func clone[T any](v *T) *T {
	if v == nil {
		return nil
	}
	b, _ := json.Marshal(v)
	out := new(T)
	json.Unmarshal(b, out)
	return out
}

// patchOp is one v1 patch operation; values are always strings on the wire.
type patchOp struct {
	Op    string `json:"op"`
	Path  string `json:"path"`
	From  string `json:"from"`
	Value string `json:"value"`
}

// patch applies the request's v1 patchOperations to v, a pointer to a wire
// shape, on its JSON form. Values are converted to the type of the field the
// path names; a path into a string list (/binaryMediaTypes/image~1png) adds,
// removes or replaces that element.
func patch(r *http.Request, v any) error {
	var in struct {
		PatchOperations []patchOp `json:"patchOperations"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	if err := checkPatchPaths(core.C(r).Op, in.PatchOperations); err != nil {
		return err
	}
	if _, ok := v.(*ApiKey); ok {
		in.PatchOperations = slices.DeleteFunc(in.PatchOperations, func(op patchOp) bool { return op.Path == "/stages" })
	}
	if _, ok := v.(*UsagePlan); ok { // patchPlan has done these
		in.PatchOperations = slices.DeleteFunc(in.PatchOperations, func(op patchOp) bool {
			return op.Path == "/apiStages" && (op.Op == "add" || op.Op == "remove")
		})
	}
	t := reflect.TypeOf(v)
	if st, ok := v.(*Stage); ok {
		if err := checkStageOps(in.PatchOperations); err != nil {
			return err
		}
		in.PatchOperations = stageOps(st, in.PatchOperations)
	}
	b, _ := json.Marshal(v)
	var doc map[string]any
	json.Unmarshal(b, &doc)
	unescape := strings.NewReplacer("~1", "/", "~0", "~")
	for _, op := range in.PatchOperations {
		keys := strings.Split(strings.TrimPrefix(op.Path, "/"), "/")
		for i, k := range keys {
			keys[i] = unescape.Replace(k)
		}
		last := len(keys) - 1
		inList := false
		if pt := typeAt(t, keys[:last]); last > 0 && pt != nil && pt.Kind() == reflect.Slice {
			inList, last = true, last-1
		}
		node := doc
		for _, k := range keys[:last] {
			next, ok := node[k].(map[string]any)
			if !ok {
				next = map[string]any{}
				node[k] = next
			}
			node = next
		}
		k := keys[last]
		if inList {
			elem := keys[last+1]
			out := slices.DeleteFunc(slices.Clone(list(node[k])), func(e any) bool { return e == elem })
			switch op.Op {
			case "add":
				node[k] = append(out, elem)
			case "replace":
				node[k] = append(out, op.Value)
			case "remove":
				node[k] = out
			}
			continue
		}
		switch op.Op {
		case "add", "replace":
			node[k] = coerce(typeAt(t, keys), op.Value)
		case "remove":
			delete(node, k)
		}
	}
	b, _ = json.Marshal(doc)
	fresh := reflect.New(t.Elem())
	if err := json.Unmarshal(b, fresh.Interface()); err != nil {
		return badRequest("Invalid patch operation: %v", err)
	}
	reflect.ValueOf(v).Elem().Set(fresh.Elem())
	return nil
}

// methodSettingFields maps the "<group>/<name>" end of a stage patch path to
// the field of a method setting.
var methodSettingFields = map[string]string{
	"metrics/enabled": "metricsEnabled", "logging/loglevel": "loggingLevel", "logging/dataTrace": "dataTraceEnabled",
	"throttling/burstLimit": "throttlingBurstLimit", "throttling/rateLimit": "throttlingRateLimit",
	"caching/enabled": "cachingEnabled", "caching/ttlInSeconds": "cacheTtlInSeconds", "caching/dataEncrypted": "cacheDataEncrypted",
	"caching/requireAuthorizationForCacheControl":    "requireAuthorizationForCacheControl",
	"caching/unauthorizedCacheControlHeaderStrategy": "unauthorizedCacheControlHeaderStrategy",
}

// methodSettingDefaults is what GetStage shows for a method setting nobody has set.
const methodSettingDefaults = `{"metricsEnabled":false,"loggingLevel":"OFF","dataTraceEnabled":false,"throttlingBurstLimit":-1,
"throttlingRateLimit":-1,"cachingEnabled":false,"cacheTtlInSeconds":300,"cacheDataEncrypted":false,
"requireAuthorizationForCacheControl":true,"unauthorizedCacheControlHeaderStrategy":"SUCCEED_WITH_RESPONSE_HEADER"}`

// stageOps rewrites stage patch paths that name a method, like
// /~1pets/GET/metrics/enabled or /*/*/metrics/enabled, into paths under
// /methodSettings. The method key is the resource path (~1 is a slash, ~0 a
// tilde) and the verb: "~1pets/GET", or "*/*" for all.
// A setting nobody has set starts from AWS's defaults. A "remove" of a path
// that is not a stage field removes that method's settings.
func stageOps(st *Stage, ops []patchOp) []patchOp {
	unescape := strings.NewReplacer("~1", "/", "~0", "~")
	escape := strings.NewReplacer("~", "~0", "/", "~1")
	var out []patchOp
	seeded := map[string]bool{}
	canary, _ := st.CanarySettings.(map[string]any)
	for _, op := range ops {
		segs := strings.Split(strings.TrimPrefix(op.Path, "/"), "/")
		switch {
		case op.Op == "copy" && op.Path == "/deploymentId":
			id, _ := canary["deploymentId"].(string)
			out = append(out, patchOp{Op: "replace", Path: op.Path, Value: id})
			continue
		case op.Op == "copy": // /variables: the canary's overrides are merged in
			over, _ := canary["stageVariableOverrides"].(map[string]any)
			for _, k := range core.SortedKeys(over) {
				v, _ := over[k].(string)
				out = append(out, patchOp{Op: "replace", Path: "/variables/" + escape.Replace(k), Value: v})
			}
			continue
		case op.Path == "/canarySettings/percentTraffic" && canary == nil && !seeded["canary"]:
			seeded["canary"] = true // a first percentTraffic makes a canary on the stage's deployment
			seed, _ := json.Marshal(map[string]any{"deploymentId": st.DeploymentID, "useStageCache": false})
			out = append(out, patchOp{Op: "add", Path: "/canarySettings", Value: string(seed)})
		}
		if typeAt(reflect.TypeOf(st), segs[:1]) != nil {
			out = append(out, op)
			continue
		}
		for i, k := range segs {
			segs[i] = unescape.Replace(k)
		}
		n := len(segs)
		field := ""
		if n >= 3 {
			field = methodSettingFields[segs[n-2]+"/"+segs[n-1]]
		}
		switch {
		case field != "":
			if boolSettings[field] {
				op.Value = strconv.FormatBool(strings.EqualFold(op.Value, "true"))
			}
			key := methodKey(strings.Join(segs[:n-2], "/"))
			if _, set := st.MethodSettings[key]; !set && !seeded[key] && op.Op != "remove" {
				seeded[key] = true
				out = append(out, patchOp{Op: "add", Path: "/methodSettings/" + escape.Replace(key), Value: methodSettingDefaults})
			}
			op.Path = "/methodSettings/" + escape.Replace(key) + "/" + field
		case op.Op == "remove":
			op.Path = "/methodSettings/" + escape.Replace(methodKey(strings.Join(segs, "/")))
		}
		out = append(out, op)
	}
	return out
}

var boolSettings = map[string]bool{"metricsEnabled": true, "dataTraceEnabled": true, "cachingEnabled": true, "cacheDataEncrypted": true, "requireAuthorizationForCacheControl": true}

const stagePathList = "/deploymentId, /description, /cacheClusterEnabled, /cacheClusterSize, /clientCertificateId, /accessLogSettings, /accessLogSettings/destinationArn, /accessLogSettings/format, " +
	"/{resourcePath}/{httpMethod}/metrics/enabled, /{resourcePath}/{httpMethod}/logging/dataTrace, /{resourcePath}/{httpMethod}/logging/loglevel, " +
	"/{resourcePath}/{httpMethod}/throttling/burstLimit/{resourcePath}/{httpMethod}/throttling/rateLimit/{resourcePath}/{httpMethod}/caching/ttlInSeconds, " +
	"/{resourcePath}/{httpMethod}/caching/enabled, /{resourcePath}/{httpMethod}/caching/dataEncrypted, /{resourcePath}/{httpMethod}/caching/requireAuthorizationForCacheControl, " +
	"/{resourcePath}/{httpMethod}/caching/unauthorizedCacheControlHeaderStrategy, /*/*/metrics/enabled, /*/*/logging/dataTrace, /*/*/logging/loglevel, " +
	"/*/*/throttling/burstLimit /*/*/throttling/rateLimit /*/*/caching/ttlInSeconds, /*/*/caching/enabled, /*/*/caching/dataEncrypted, " +
	"/*/*/caching/requireAuthorizationForCacheControl, /*/*/caching/unauthorizedCacheControlHeaderStrategy, /variables/{variable_name}, /tracingEnabled"

// stageFields are the stage paths a replace may name besides method settings.
var stageFields = []string{"/deploymentId", "/description", "/cacheClusterEnabled", "/cacheClusterSize", "/clientCertificateId", "/accessLogSettings",
	"/variables", "/tracingEnabled", "/canarySettings", "/documentationVersion", "/webAclArn"}

// checkStagePath refuses a replace or remove at a path that is neither a stage field nor a method setting.
func checkStagePath(op patchOp) error {
	segs := strings.Split(strings.TrimPrefix(op.Path, "/"), "/")
	field := slices.ContainsFunc(stageFields, func(f string) bool { return op.Path == f || strings.HasPrefix(op.Path, f+"/") })
	setting := len(segs) >= 4 && methodSettingFields[segs[len(segs)-2]+"/"+segs[len(segs)-1]] != ""
	switch {
	case op.Op == "replace" && op.Path == "/accessLogSettings":
		return badRequest("Invalid accessLogSettings path. Must be one of : [/accessLogSettings/destinationArn, /accessLogSettings/format]")
	case op.Op == "replace" && !field && !setting:
		return badRequest("Invalid method setting path: %s. Must be one of: [%s]", op.Path, stagePathList)
	case op.Op == "remove" && field && !slices.ContainsFunc([]string{"/canarySettings", "/variables", "/accessLogSettings"}, func(f string) bool { return strings.HasPrefix(op.Path, f) }):
		return badRequest("Invalid patch path  '%s' specified for op 'remove'. Must be one of: /{resourcePath}/{httpMethod}", op.Path)
	}
	return nil
}

// checkStageOps refuses stage patches AWS refuses before it applies any.
func checkStageOps(ops []patchOp) error {
	for _, op := range ops {
		switch op.Op {
		case "copy":
			if !(op.Path == "/deploymentId" && op.From == "/canarySettings/deploymentId" || op.Path == "/variables" && op.From == "/canarySettings/stageVariableOverrides") {
				return badRequest("Invalid copy operation with path: %s and from %s. Valid copy:path are [/deploymentId, /variables] and valid copy:from are [/canarySettings/deploymentId, /canarySettings/stageVariableOverrides]", op.Path, op.From)
			}
		}
		if err := checkStagePath(op); err != nil {
			return err
		}
		if op.Op != "replace" {
			continue
		}
		switch end := op.Path[strings.LastIndex(op.Path, "/")+1:]; {
		case op.Path == "/canarySettings/percentTraffic":
			if f, err := strconv.ParseFloat(op.Value, 64); err != nil || f < 0 || f > 100 {
				return badRequest("Invalid traffic settings for stage canary. Must be between 0 and 100")
			}
		case strings.HasSuffix(op.Path, "/throttling/"+end) && (end == "rateLimit" || end == "burstLimit"):
			if _, err := strconv.ParseFloat(op.Value, 64); err != nil {
				return badRequest("Invalid throttling setting")
			}
		case end == "loglevel":
			if !slices.Contains([]string{"OFF", "ERROR", "INFO"}, op.Value) {
				return badRequest("Invalid logging level specified: %s", op.Value)
			}
		case end == "unauthorizedCacheControlHeaderStrategy":
			if !slices.Contains([]string{"FAIL_WITH_403", "SUCCEED_WITH_RESPONSE_HEADER", "SUCCEED_WITHOUT_RESPONSE_HEADER"}, op.Value) {
				return badRequest("Invalid unauthorized cache control header strategy")
			}
		}
	}
	return nil
}

// methodKey is the key AWS stores a method's settings under: the resource path with its slashes written ~1, then the
// verb ("~1pets/GET"), or "*/*" for all methods. k is "<resource path>/<verb>".
func methodKey(k string) string {
	i := strings.LastIndex(k, "/")
	if i < 0 || k[:i] == "*" {
		return k
	}
	res := k[:i]
	if !strings.HasPrefix(res, "/") {
		res = "/" + res
	}
	return strings.NewReplacer("~", "~0", "/", "~1").Replace(res) + k[i:]
}

// typeAt returns the Go type found at a JSON path inside t, or nil.
func typeAt(t reflect.Type, keys []string) reflect.Type {
	for _, k := range keys {
		for t.Kind() == reflect.Pointer {
			t = t.Elem()
		}
		switch t.Kind() {
		case reflect.Map, reflect.Slice:
			t = t.Elem()
		case reflect.Struct:
			found := false
			for i := range t.NumField() {
				if name, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ","); strings.EqualFold(name, k) {
					t, found = t.Field(i).Type, true
					break
				}
			}
			if !found {
				return nil
			}
		default:
			return nil
		}
	}
	return t
}

// coerce converts a patch value to the JSON value a field of type t expects.
func coerce(t reflect.Type, s string) any {
	for t != nil && t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t != nil {
		switch t.Kind() {
		case reflect.String:
			return s
		case reflect.Bool:
			return strings.EqualFold(s, "true") // as Java's Boolean.parseBoolean: anything else is false
		case reflect.Int, reflect.Int32, reflect.Int64, reflect.Float32, reflect.Float64:
			if s == "" { // an empty value unsets the number
				return nil
			}
			if f, err := strconv.ParseFloat(s, 64); err == nil {
				return f
			}
		}
	}
	var v any
	if json.Unmarshal([]byte(s), &v) == nil {
		return v
	}
	return s
}

// tagged finds the tags of a v1 or v2 resource ARN; lock held.
func (s *Service) tagged(account, arn string) (*map[string]string, error) {
	_, _, _, res, ok := core.ParseARN(arn)
	p := strings.Split(strings.Trim(res, "/"), "/")
	if !ok || len(p) < 2 {
		return nil, badRequest("Invalid ARN specified in the request")
	}
	stage := notFound("Invalid stage identifier specified")
	switch p[0] {
	case "restapis":
		a := s.st.Rest[p[1]]
		if a == nil || a.Account != account {
			return nil, notFound("Invalid API identifier specified %s:%s", account, p[1])
		}
		if len(p) == 2 {
			return &a.Tags, nil
		}
		if len(p) == 4 && p[2] == "stages" {
			if st := a.Stages[p[3]]; st != nil {
				return &st.Tags, nil
			}
			return nil, stage
		}
	case "apis":
		if a := s.st.HTTP[p[1]]; a != nil && len(p) == 2 {
			return &a.Tags, nil
		} else if a != nil && len(p) == 4 && p[2] == "stages" && a.Stages[p[3]] != nil {
			return &a.Stages[p[3]].Tags, nil
		}
	case "domainnames":
		if d := s.st.Domains[p[1]]; d != nil {
			return &d.Tags, nil
		} else if d := s.st.HTTPDomains[p[1]]; d != nil {
			return &d.Tags, nil
		}
	case "apikeys":
		k, err := owned(s.st.Keys, s.st.KeyOwner, account, p[1], "API Key")
		if err != nil {
			return nil, err
		}
		return &k.Tags, nil
	case "usageplans":
		if u, _ := owned(s.st.Plans, s.st.PlanOwner, account, p[1], ""); u != nil {
			return &u.Tags, nil
		}
		return nil, notFound("UsagePlan %s was not found", p[1])
	case "clientcertificates":
		if e := s.st.Certs[p[1]]; e != nil && e.Account == account {
			return &e.Tags, nil
		}
		return nil, notFound("Invalid Client Certificate identifier specified")
	case "vpclinks":
		if e := s.st.VpcLinks[p[1]]; e != nil && e.Account == account {
			return &e.Tags, nil
		}
		return nil, notFound("Invalid Vpc Link identifier specified")
	}
	return nil, notFound("Invalid resource ARN specified: %s", arn)
}

var tagText = regexp.MustCompile(`^[\p{L}\p{N} _.:/=+@-]*$`)

// checkTags applies AWS's tag rules: no aws: prefix, 1-128 chars for a key, up to 256 for a value.
func checkTags(tags map[string]string) error {
	for k, v := range tags {
		if strings.HasPrefix(strings.ToLower(k), "aws:") {
			return badRequest("Invalid tag key. Tag keys cannot start with 'aws:' (case insensitive)")
		}
		if n := len([]rune(k)); n < 1 || n > 128 || len([]rune(v)) > 256 || !tagText.MatchString(k) || !tagText.MatchString(v) {
			return badRequest("Invalid tag key/value. Valid characters are letters, numbers, spaces, and the following: _ . : / = + - @. Tag key can be up to 128 characters. Tag value can be up to 256 characters.")
		}
	}
	return nil
}

// tagRoutes serves TagResource, UntagResource and GetTags under prefix
// (/tags in v1, /v2/tags in v2); tagged is TagResource's status code.
func (s *Service) tagRoutes(prefix, tagMethod string, tagged int) {
	s.route(tagMethod+" "+prefix+"/{arn...}", "TagResource", func(r *http.Request, c *core.Ctx) (int, any, error) {
		var in struct {
			Tags map[string]string `json:"tags"`
		}
		if err := decode(r, &in); err != nil {
			return 0, nil, err
		}
		tags, err := s.tagged(c.Account, r.PathValue("arn"))
		if err != nil {
			return 0, nil, err
		}
		if err := checkTags(in.Tags); err != nil {
			return 0, nil, err
		}
		if *tags == nil {
			*tags = map[string]string{}
		}
		fresh := 0
		for k := range in.Tags {
			if _, ok := (*tags)[k]; !ok {
				fresh++
			}
		}
		if len(*tags)+fresh > 50 {
			return 0, nil, badRequest("Up to 50 tags can be set per resource. No tags were set on this request.")
		}
		for k, v := range in.Tags {
			(*tags)[k] = v
		}
		if tagged == http.StatusNoContent {
			return tagged, nil, nil
		}
		return tagged, map[string]any{}, nil
	})
	s.route("DELETE "+prefix+"/{arn...}", "UntagResource", func(r *http.Request, c *core.Ctx) (int, any, error) {
		tags, err := s.tagged(c.Account, r.PathValue("arn"))
		if err != nil {
			return 0, nil, err
		}
		for _, k := range r.URL.Query()["tagKeys"] {
			delete(*tags, k)
		}
		return http.StatusNoContent, nil, nil
	})
	s.route("GET "+prefix+"/{arn...}", "GetTags", func(r *http.Request, c *core.Ctx) (int, any, error) {
		tags, err := s.tagged(c.Account, r.PathValue("arn"))
		if err != nil {
			return 0, nil, err
		}
		out := map[string]string{}
		for k, v := range *tags {
			out[k] = v
		}
		return 200, map[string]any{"tags": out}, nil
	})
}

// endpoint is an API's execute-api base URL for a client that reached pogi at host.
func endpoint(host, id string) string {
	port := ""
	if i := strings.LastIndex(host, ":"); i >= 0 && !strings.Contains(host[i:], "]") {
		port = host[i:]
	}
	return "http://" + id + ".execute-api.localhost" + port
}

func (s *Service) host() string {
	if s.hub != nil && s.hub.URL != "" {
		return core.Hostport(s.hub.URL)
	}
	return "localhost:7644"
}

// Resources lists REST APIs and HTTP/WebSocket APIs.
func (s *Service) Resources() []core.Table {
	s.mu.Lock()
	defer s.mu.Unlock()
	rest := core.Table{Name: "REST APIs", Columns: []string{"Id", "Name", "Region", "Account", "Stages", "Invoke URL"}}
	for _, id := range core.SortedKeys(s.st.Rest) {
		a := s.st.Rest[id]
		stages, url := core.SortedKeys(a.Stages), ""
		if len(stages) > 0 {
			url = endpoint(s.host(), id) + "/" + stages[0] + "/"
		}
		rest.Rows = append(rest.Rows, []string{id, a.Name, a.Region, a.Account, strings.Join(stages, ", "), url})
	}
	apis := core.Table{Name: "HTTP APIs", Columns: []string{"Id", "Name", "Protocol", "Routes", "Endpoint", "Account"}}
	for _, id := range core.SortedKeys(s.st.HTTP) {
		a := s.st.HTTP[id]
		apis.Rows = append(apis.Rows, []string{id, a.Name, a.ProtocolType, strconv.Itoa(len(a.Routes)), a.url(s.host()), a.Account})
	}
	return []core.Table{rest, apis}
}

// Inspect returns an API with its resources, routes, integrations and stages.
func (s *Service) Inspect(table, id string) any {
	s.mu.Lock()
	defer s.mu.Unlock()
	var b []byte
	switch {
	case table == "REST APIs" && s.st.Rest[id] != nil:
		b, _ = json.Marshal(s.st.Rest[id])
	case table == "HTTP APIs" && s.st.HTTP[id] != nil:
		b, _ = json.Marshal(s.st.HTTP[id])
	default:
		return nil
	}
	return json.RawMessage(b)
}

// TaggedResources lists API keys (ARN → tags) for the tagging API.
// ponytail: keys are kept without a region, so every region lists them; REST and HTTP APIs and usage plans are not listed yet.
func (s *Service) TaggedResources(account, region string) map[string]map[string]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]map[string]string{}
	for id, k := range s.st.Keys {
		if _, err := owned(s.st.Keys, s.st.KeyOwner, account, id, ""); err != nil {
			continue
		}
		out[core.ARN("apigateway", region, "", "/apikeys/"+id)] = maps.Clone(k.Tags)
	}
	return out
}
