package appconfig

import (
	"cmp"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"mime"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/nrndev/pogi/internal/core"
)

// tokenTTL is how long a poll token stays good, as on AWS.
const tokenTTL = 24 * time.Hour

// session is what an AppConfigData poll token stands for. A token can be used
// more than once; each poll hands out a new token and leaves the old one valid.
// ponytail: spent tokens are kept until their 24 hours end.
type session struct {
	Account   string    `json:"account"`
	Region    string    `json:"region"`
	App       string    `json:"app"`
	Env       string    `json:"env"`
	Profile   string    `json:"profile"`
	Interval  int       `json:"interval"`  // seconds a client must wait between polls; 0: none required (60 suggested)
	Seen      string    `json:"seen"`      // hash of the content the client had when it got this token
	Issued    time.Time `json:"issued"`    // of this token
	NotBefore time.Time `json:"notBefore"` // the earliest a poll with this token is allowed
	Bucket    float64   `json:"bucket"`    // 0 to 100: the share of clients a rollout must have reached to serve this one
}

const dataNS = "http://internal.amazon.com/coral/com.amazon.appconfigdata/"

// dataNotFound is AppConfigData's ResourceNotFoundException: a short message, the resource type and what named it.
func dataNotFound(kind, member, ident string) error {
	msg := kind + " not found"
	return &core.ErrorWith{E: core.Errorf(404, "ResourceNotFoundException", "%s", msg),
		Extra: map[string]any{"ResourceType": kind, "ReferencedBy": map[string]string{member: ident}}}
}

// dataBadToken is BadRequestException for a poll token, with the Problem AWS names.
func dataBadToken(msg, problem string) error {
	return &core.ErrorWith{E: core.Errorf(400, "BadRequestException", "%s", msg), Extra: map[string]any{"Reason": "InvalidParameters",
		"Details": map[string]any{"InvalidParameters": map[string]any{"ConfigurationToken": map[string]string{"Problem": problem}}}}}
}

// validation is the error of a request that breaks the API's rules on its members.
func validation(problems ...string) error {
	n := strconv.Itoa(len(problems)) + " validation error"
	if len(problems) > 1 {
		n += "s"
	}
	return badRequest("%s detected: %s", n, strings.Join(problems, "; "))
}

func (s *Service) startSession(c *core.Ctx, r *http.Request) (any, error) {
	var in struct {
		ApplicationIdentifier, EnvironmentIdentifier, ConfigurationProfileIdentifier string
		RequiredMinimumPollIntervalInSeconds                                         *int
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	var bad []string
	for _, m := range []struct{ name, v string }{{"applicationIdentifier", in.ApplicationIdentifier}, {"environmentIdentifier", in.EnvironmentIdentifier},
		{"configurationProfileIdentifier", in.ConfigurationProfileIdentifier}} {
		if m.v == "" {
			bad = append(bad, "Value null at '"+m.name+"' failed to satisfy constraint: Member must not be null")
		}
	}
	interval := 0 // none asked: AWS suggests 60 s and enforces nothing (checks poll every 3 s against AWS)
	if p := in.RequiredMinimumPollIntervalInSeconds; p != nil {
		switch {
		case *p < 15:
			bad = append(bad, fmt.Sprintf("Value '%d' at 'requiredMinimumPollIntervalInSeconds' failed to satisfy constraint: Member must have value greater than or equal to 15", *p))
		case *p > 86400:
			bad = append(bad, fmt.Sprintf("Value '%d' at 'requiredMinimumPollIntervalInSeconds' failed to satisfy constraint: Member must have value less than or equal to 86400", *p))
		}
		interval = *p
	}
	if len(bad) > 0 {
		return nil, validation(bad...)
	}
	for _, id := range []string{in.ApplicationIdentifier, in.EnvironmentIdentifier, in.ConfigurationProfileIdentifier} {
		if strings.HasPrefix(id, "arn:") {
			return nil, badRequest("Identifier %s is not an id or a name.", id)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a, err := s.app(c, in.ApplicationIdentifier)
	if err != nil {
		return nil, dataNotFound("Application", "ApplicationIdentifier", in.ApplicationIdentifier)
	}
	p := find(a.Profiles, "", in.ConfigurationProfileIdentifier, func(p *profile) string { return p.Name })
	if p == nil {
		return nil, dataNotFound("ConfigurationProfile", "ConfigurationProfileIdentifier", in.ConfigurationProfileIdentifier)
	}
	e := find(a.Envs, "", in.EnvironmentIdentifier, func(e *env) string { return e.Name })
	if e == nil {
		return nil, dataNotFound("Environment", "EnvironmentIdentifier", in.EnvironmentIdentifier)
	}
	if !e.deployed(p.Id) {
		return nil, dataNotFound("Deployment", "ConfigurationProfileIdentifier", in.ConfigurationProfileIdentifier)
	}
	tok, now := core.RandHex(32), time.Now().UTC()
	s.st.Sessions[tok] = &session{c.Account, c.Region, a.Id, e.Id, p.Id, interval, "", now, now, rand.Float64() * 100}
	return map[string]string{"InitialConfigurationToken": tok}, nil
}

// latest is GetLatestConfiguration: what is deployed, an empty body when the
// token's session has it already, and the next token.
func (s *Service) latest(c *core.Ctx, r *http.Request) (any, error) {
	tok := r.URL.Query().Get("configuration_token")
	if tok == "" {
		return nil, badRequest("ConfigurationToken must be provided. Use the StartConfigurationSession API to obtain an InitialConfigurationToken")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	ss := s.st.Sessions[tok]
	now := time.Now().UTC()
	switch {
	case ss == nil:
		return nil, dataBadToken("Token not valid", "Corrupted")
	case now.Sub(ss.Issued) > tokenTTL:
		return nil, dataBadToken("Token not valid", "Expired")
	case now.Before(ss.NotBefore):
		return nil, dataBadToken("Request too early", "PollIntervalNotSatisfied")
	}
	a, e, err := s.env(&core.Ctx{Account: ss.Account, Region: ss.Region}, ss.App, ss.Env)
	if err != nil {
		return nil, dataNotFound("Environment", "EnvironmentIdentifier", ss.Env)
	}
	if a.Profiles[ss.Profile] == nil {
		return nil, dataNotFound("ConfigurationProfile", "ConfigurationProfileIdentifier", ss.Profile)
	}
	next := core.RandHex(32)
	ns := *ss
	ns.Issued, ns.NotBefore = now, now.Add(time.Duration(ss.Interval)*time.Second)
	h := http.Header{}
	h.Set("Next-Poll-Configuration-Token", next)
	h.Set("Next-Poll-Interval-In-Seconds", strconv.Itoa(cmp.Or(ss.Interval, 60)))
	d := e.live(ss.Profile, ss.Bucket)
	if d == nil {
		s.st.Sessions[next] = &ns
		return raw{h, nil}, nil
	}
	sum := sha256.Sum256(append([]byte(d.ContentType+"\n"), d.Content...))
	ns.Seen = hex.EncodeToString(sum[:])
	s.st.Sessions[next] = &ns
	if ns.Seen != ss.Seen {
		h.Set("Content-Type", d.ContentType)
		if wantsIon(r.Header.Get("Accept")) && d.ContentType == "application/json" {
			// ponytail: Ion text, which reads JSON as it is, not Ion binary; any Ion reader accepts both.
			h.Set("Content-Type", "application/ion")
		}
		if d.VersionLabel != "" {
			h.Set("Version-Label", d.VersionLabel)
		}
		return raw{h, d.Content}, nil
	}
	return raw{h, nil}, nil
}

// wantsIon: the Accept header lists application/ion, with or without a type parameter, quoted or not.
func wantsIon(accept string) bool {
	for _, part := range strings.Split(accept, ",") {
		if mt, _, err := mime.ParseMediaType(strings.TrimSpace(part)); err == nil && mt == "application/ion" {
			return true
		}
	}
	return false
}

// getConfiguration is the deprecated GetConfiguration: what is deployed, or
// nothing when the client says it has that version. It answers a missing
// resource with BadRequestException.
func (s *Service) getConfiguration(c *core.Ctx, r *http.Request) (any, error) {
	q := r.URL.Query()
	if q.Get("client_id") == "" {
		return nil, validation("Value null at 'clientId' failed to satisfy constraint: Member must not be null")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	appID, envID, profID := r.PathValue("ApplicationId"), r.PathValue("EnvironmentId"), r.PathValue("Configuration")
	a, err := s.app(c, appID)
	var e *env
	var p *profile
	if err == nil {
		if p = find(a.Profiles, "", profID, func(p *profile) string { return p.Name }); p == nil {
			err = badRequest("Configuration Profile with Application Id %s and Configuration Profile Id %s could not be found for account %s.", a.Id, profID, c.Account)
		} else if e = find(a.Envs, "", envID, func(e *env) string { return e.Name }); e == nil {
			err = badRequest("No deployed version for configuration profile %s in environment %s and app %s", profID, envID, appID)
		}
	} else {
		err = badRequest("Configuration Profile with Application Id %s and Configuration Profile Id %s could not be found for account %s.", appID, profID, c.Account)
	}
	if err != nil {
		return nil, err
	}
	d := e.live(p.Id, 0)
	if d == nil {
		return nil, badRequest("No deployed version for configuration profile %s in environment %s and app %s", profID, envID, appID)
	}
	h := http.Header{}
	h.Set("Configuration-Version", d.ConfigurationVersion)
	h.Set("Content-Type", d.ContentType)
	if q.Get("client_configuration_version") == d.ConfigurationVersion {
		return raw{h, nil}, nil
	}
	return raw{h, d.Content}, nil
}

// validateConfiguration runs a profile's validators over one of its versions.
func (s *Service) validateConfiguration(c *core.Ctx, r *http.Request) (any, error) {
	version := r.URL.Query().Get("configuration_version")
	s.mu.Lock()
	_, p, err := s.profileOf(c, r)
	var prof ConfigurationProfile
	if err == nil {
		prof = p.ConfigurationProfile
	}
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	got, err := s.fetch(c, prof, version)
	if err != nil {
		return nil, err
	}
	return nil, s.check(c, prof, version, got.content)
}

// fetched is a configuration version as read from its store.
type fetched struct {
	content            []byte
	contentType, label string
}

// fetch reads a configuration version from where its profile says it lives:
// the hosted store, SSM Parameter Store, Secrets Manager or S3. Call it
// without the lock.
// ponytail: SSM documents are not emulated; ssm-document:// profiles deploy empty content.
func (s *Service) fetch(c *core.Ctx, p ConfigurationProfile, version string) (fetched, error) {
	kind, name, _ := strings.Cut(p.LocationUri, "://")
	failed := func(err error) (fetched, error) {
		return fetched{}, badRequest("Could not read version %s of %s: %v", version, p.LocationUri, err)
	}
	switch kind {
	case "hosted":
		s.mu.Lock()
		defer s.mu.Unlock()
		_, hp, err := s.profile(c, p.ApplicationId, p.Id)
		if err != nil {
			return fetched{}, err
		}
		v, err := hp.version(version)
		if err != nil {
			return fetched{}, err
		}
		return fetched{v.Content, v.ContentType, v.VersionLabel}, nil
	case "ssm-parameter":
		if version != "" {
			name += ":" + version
		}
		var out struct{ Parameter struct{ Value string } }
		if err := s.hub.Call(c.Account, c.Region, "AmazonSSM", "GetParameter", map[string]any{"Name": name, "WithDecryption": true}, &out); err != nil {
			return failed(err)
		}
		return fetched{[]byte(out.Parameter.Value), "text/plain", ""}, nil
	case "secretsmanager":
		in := map[string]string{"SecretId": name}
		if version != "" {
			in["VersionId"] = version
		}
		var out struct {
			SecretString string
			SecretBinary []byte
		}
		if err := s.hub.Call(c.Account, c.Region, "secretsmanager", "GetSecretValue", in, &out); err != nil {
			return failed(err)
		}
		if out.SecretBinary != nil {
			return fetched{out.SecretBinary, "application/octet-stream", ""}, nil
		}
		return fetched{[]byte(out.SecretString), "text/plain", ""}, nil
	case "s3":
		path := (&url.URL{Path: "/" + name}).EscapedPath()
		if version != "" && version != "null" {
			path += "?versionId=" + url.QueryEscape(version)
		}
		status, h, body := s.hub.Do(c.Account, c.Region, "s3", http.MethodGet, path, nil, nil)
		if status != http.StatusOK {
			return failed(fmt.Errorf("S3 answered %d: %s", status, body))
		}
		return fetched{body, cmp.Or(h.Get("Content-Type"), "application/octet-stream"), ""}, nil
	}
	return fetched{nil, "text/plain", ""}, nil
}

// check runs a profile's validators over content; call it without the lock.
func (s *Service) check(c *core.Ctx, p ConfigurationProfile, version string, content []byte) error {
	for _, v := range p.Validators {
		switch v.Type {
		case "JSON_SCHEMA":
			var schema, doc any
			json.Unmarshal([]byte(v.Content), &schema) // checked when the profile was saved
			// Content that is not JSON is read as one string, as AWS does.
			if json.Unmarshal(content, &doc) != nil {
				doc = string(content)
			}
			if f := conform(schema, doc, ""); f != nil {
				return badRequest("Could not build JSON schema from invalid input:\n %s.\n Original error message:\n[message: \"%s\" - parent node: %s]",
					v.Content, f.msg, cmp.Or(f.at, "/"))
			}
		case "LAMBDA":
			event, _ := json.Marshal(map[string]string{"applicationId": p.ApplicationId, "configurationProfileId": p.Id,
				"configurationVersion": version, "content": base64.StdEncoding.EncodeToString(content), "uri": p.LocationUri})
			if _, err := s.hub.Invoke(v.Content, event); err != nil {
				return badRequest("Version %s failed %s validation: %s", version, v.Type, err.Error())
			}
		}
	}
	return nil
}

// flagValues turns a feature flag document into what clients get: each flag
// with "enabled" and its attribute values, without the "_" metadata.
func flagValues(doc []byte) ([]byte, error) {
	var in struct {
		Flags  map[string]json.RawMessage
		Values map[string]map[string]any
	}
	if err := json.Unmarshal(doc, &in); err != nil {
		return nil, err
	}
	if in.Flags == nil {
		return nil, errors.New(`"flags" is missing`)
	}
	out := map[string]map[string]any{}
	for name := range in.Flags {
		v := map[string]any{"enabled": false}
		for k, x := range in.Values[name] {
			if !strings.HasPrefix(k, "_") {
				v[k] = x
			}
		}
		out[name] = v
	}
	return json.Marshal(out)
}

// failure is the first way a document breaks its schema: AWS's wording and the JSON pointer of the node.
type failure struct{ msg, at string }

// kind names a JSON value's type as AWS's schema checker does.
func kind(v any) string {
	switch v := v.(type) {
	case nil:
		return "null"
	case bool:
		return "boolean"
	case float64:
		if v == math.Trunc(v) {
			return "integer"
		}
		return "number"
	case string:
		return "string"
	case []any:
		return "array"
	}
	return "object"
}

// conform checks doc against a JSON schema and returns the first thing that does not match, or nil.
// ponytail: a subset: type, enum, required, properties, additionalProperties false, items and the
// minimum/maximum, minLength/maxLength and minItems/maxItems bounds; $ref, combinators, patterns
// and formats pass unchecked.
func conform(schema, doc any, at string) *failure {
	sc, _ := schema.(map[string]any)
	if t, ok := sc["type"]; ok && !typed(t, doc) {
		names, _ := t.([]any)
		if n, ok := t.(string); ok {
			names = []any{n}
		}
		quoted := make([]string, len(names))
		for i, n := range names {
			quoted[i] = fmt.Sprintf("\\\"%v\\\"", n)
		}
		return &failure{fmt.Sprintf("instance type (%s) does not match any allowed primitive type (allowed: [%s])", kind(doc), strings.Join(quoted, ",")), at}
	}
	if e, ok := sc["enum"].([]any); ok && !slices.ContainsFunc(e, func(x any) bool { return reflect.DeepEqual(x, doc) }) {
		return &failure{fmt.Sprintf("instance value (%v) not found in enum (possible values: %v)", doc, e), at}
	}
	bound := func(n float64, lo, hi, loMsg, hiMsg string) *failure {
		if m, ok := sc[lo].(float64); ok && n < m {
			return &failure{fmt.Sprintf(loMsg, m, n), at}
		}
		if m, ok := sc[hi].(float64); ok && n > m {
			return &failure{fmt.Sprintf(hiMsg, m, n), at}
		}
		return nil
	}
	switch v := doc.(type) {
	case float64:
		return bound(v, "minimum", "maximum", "numeric instance is lower than the required minimum (minimum: %v, found: %v)", "numeric instance is greater than the required maximum (maximum: %v, found: %v)")
	case string:
		return bound(float64(utf8.RuneCountInString(v)), "minLength", "maxLength", "string is too short (length: %[2]v, required minimum: %[1]v)", "string is too long (length: %[2]v, maximum allowed: %[1]v)")
	case []any:
		if f := bound(float64(len(v)), "minItems", "maxItems", "array is too short: must have at least %v elements but instance has %v elements", "array is too long: must have at most %v elements but instance has %v elements"); f != nil {
			return f
		}
		for i, x := range v {
			if f := conform(sc["items"], x, at+"/"+strconv.Itoa(i)); f != nil {
				return f
			}
		}
	case map[string]any:
		req, _ := sc["required"].([]any)
		var missing []string
		for _, k := range req {
			if name, _ := k.(string); !hasKey(v, name) {
				missing = append(missing, fmt.Sprintf("\\\"%s\\\"", name))
			}
		}
		if len(missing) > 0 {
			return &failure{fmt.Sprintf("object has missing required properties ([%s])", strings.Join(missing, ",")), at}
		}
		props, _ := sc["properties"].(map[string]any)
		for _, k := range core.SortedKeys(props) {
			if x, ok := v[k]; ok {
				if f := conform(props[k], x, at+"/"+k); f != nil {
					return f
				}
			}
		}
		if ap, ok := sc["additionalProperties"].(bool); ok && !ap {
			var extra []string
			for _, k := range core.SortedKeys(v) {
				if _, known := props[k]; !known {
					extra = append(extra, fmt.Sprintf("\\\"%s\\\"", k))
				}
			}
			if len(extra) > 0 {
				return &failure{fmt.Sprintf("object instance has properties which are not allowed by the schema: [%s]", strings.Join(extra, ",")), at}
			}
		}
	}
	return nil
}

func hasKey(m map[string]any, k string) bool {
	_, ok := m[k]
	return ok
}

// typed reports whether v has the JSON schema type t, a name or a list of names.
func typed(t, v any) bool {
	names, _ := t.([]any)
	if n, ok := t.(string); ok {
		names = []any{n}
	}
	for _, n := range names {
		switch v := v.(type) {
		case nil:
			if n == "null" {
				return true
			}
		case bool:
			if n == "boolean" {
				return true
			}
		case float64:
			if n == "number" || n == "integer" && v == math.Trunc(v) {
				return true
			}
		case string:
			if n == "string" {
				return true
			}
		case []any:
			if n == "array" {
				return true
			}
		case map[string]any:
			if n == "object" {
				return true
			}
		}
	}
	return false
}
