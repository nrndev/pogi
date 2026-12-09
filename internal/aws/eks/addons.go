package eks

import (
	"bytes"
	"compress/gzip"
	_ "embed"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/nrndev/pogi/internal/core"
	"go.yaml.in/yaml/v3"
)

// addons.json.gz is the add-on catalog: what the evaluation suite recorded
// from EKS (see gen_addons.py).
//
//go:embed addons.json.gz
var addonData []byte

var catalog = sync.OnceValue(func() (c struct {
	Addons  map[string]doc            `json:"addons"`
	Schemas map[string]map[string]doc `json:"schemas"`
}) {
	zr, err := gzip.NewReader(bytes.NewReader(addonData))
	if err == nil {
		err = json.NewDecoder(zr).Decode(&c)
	}
	if err != nil {
		panic("eks: bad add-on catalog: " + err.Error())
	}
	return c
})

// addonFor is the catalog entry of an add-on, cut to the versions that run on
// the Kubernetes version k ("" keeps all) and to that version's compatibility.
// It is nil when none does.
func addonFor(name, k string) doc {
	a := catalog().Addons[name]
	if a == nil {
		return nil
	}
	out := doc{}
	for key, v := range a {
		out[key] = v
	}
	versions := []any{}
	for _, v := range list(a["addonVersions"]) {
		vm := object(v)
		compat := []any{}
		for _, c := range list(vm["compatibilities"]) {
			if k == "" || object(c)["clusterVersion"] == k {
				compat = append(compat, c)
			}
		}
		if len(compat) > 0 {
			nv := doc{}
			for key, x := range vm {
				nv[key] = x
			}
			nv["compatibilities"] = compat
			versions = append(versions, nv)
		}
	}
	if len(versions) == 0 {
		return nil
	}
	out["addonVersions"] = versions
	return out
}

// defaultAddonVersion is the version EKS installs when none is asked for.
func defaultAddonVersion(a doc) string {
	for _, v := range list(a["addonVersions"]) {
		for _, c := range list(object(v)["compatibilities"]) {
			if object(c)["defaultVersion"] == true {
				return str(object(v)["addonVersion"])
			}
		}
	}
	return str(object(list(a["addonVersions"])[0])["addonVersion"])
}

func addonVersions(_ *core.Ctx, r *http.Request, _ *cluster, _ doc) (any, error) {
	q := r.URL.Query()
	k := q.Get("kubernetesVersion")
	var out []any
	names := make([]string, 0, len(catalog().Addons))
	for n := range catalog().Addons {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if q.Get("addonName") != "" && q.Get("addonName") != n {
			continue
		}
		a := addonFor(n, k)
		in := func(key, field string) bool { return len(q[key]) == 0 || slices.Contains(q[key], str(a[field])) }
		if a == nil || !in("types", "type") || !in("owners", "owner") || !in("publishers", "publisher") {
			continue
		}
		out = append(out, a)
	}
	// The recordings show EKS answering maxResults 0, 1 and 101 with the whole list and no token.
	return doc{"addons": append([]any{}, out...), "nextToken": nil}, nil
}

// addonSchema finds the configuration schema of an add-on version. Add-ons
// without a recorded schema take one that accepts any object.
func addonSchema(name, version string) doc {
	a := addonFor(name, "")
	if a == nil || !slices.ContainsFunc(list(a["addonVersions"]), func(v any) bool { return object(v)["addonVersion"] == version }) {
		return nil
	}
	s := catalog().Schemas[name]
	if d := cmpDoc(s[version], s["*"]); d != nil {
		return d
	}
	// A version without a recorded schema takes the newest recorded one.
	if len(s) > 0 {
		return s[slices.Max(slices.Collect(maps.Keys(s)))]
	}
	return doc{"configurationSchema": `{"$schema":"http://json-schema.org/draft-06/schema#","type":"object"}`}
}

func cmpDoc(a, b doc) doc {
	if a != nil {
		return a
	}
	return b
}

func describeAddonConfiguration(_ *core.Ctx, r *http.Request, _ *cluster, _ doc) (any, error) {
	q := r.URL.Query()
	name, version := q.Get("addonName"), q.Get("addonVersion")
	switch {
	case name == "":
		return nil, invalid("The addon name parameter is required.")
	case version == "":
		return nil, invalid("The addon version parameter is required.")
	}
	s := addonSchema(name, version)
	if s == nil {
		return nil, core.Errorf(404, "ResourceNotFoundException", "Schema not found for requested addonName=[%s] and addonVersion=[%s]", name, version)
	}
	out := doc{"addonName": name, "addonVersion": version, "podIdentityConfiguration": []any{}}
	for k, v := range s {
		out[k] = v
	}
	return out, nil
}

// createAddon checks an add-on request against the catalog and fills in what EKS does.
func (s *Service) createAddon(c *core.Ctx, cl *cluster, in doc) error {
	id, name, k := str(in["addonName"]), str(cl.Doc["name"]), str(cl.Doc["version"])
	if id == "" {
		return invalid("The addon name parameter is required.")
	}
	names := map[string]string{"clusterName": name, "addonName": id}
	if a := str(in["serviceAccountRoleArn"]); a != "" {
		if err := passRole(c, a); err != nil {
			return err
		}
	}
	for _, a := range list(in["podIdentityAssociations"]) {
		if r := str(object(a)["roleArn"]); !strings.HasPrefix(r, "arn:") {
			return invalid("The provided addonServiceAccountRoleArn is invalid.")
		}
	}
	a := addonFor(id, k)
	if a == nil {
		return fail(400, "InvalidParameterException", names, "Addon %s specified is not supported in %s kubernetes version", id, k)
	}
	v := str(in["addonVersion"])
	if v == "" {
		v = defaultAddonVersion(a)
	} else if !slices.ContainsFunc(list(a["addonVersions"]), func(x any) bool { return object(x)["addonVersion"] == v }) {
		// EKS swaps the two names in this answer.
		return fail(400, "InvalidParameterException", map[string]string{"clusterName": id, "addonName": name}, "Addon version specified is not supported")
	}
	if cv := str(in["configurationValues"]); cv != "" {
		if err := checkAddonConfig(names, id, v, cv); err != nil {
			return err
		}
	}
	if cl.Parts["addons"][id] != nil {
		return dupPart("addons", id, name)
	}
	in["addonVersion"] = v
	in["publisher"], in["owner"], in["marketplaceInformation"] = nil, nil, nil // EKS leaves these null on the cluster's add-on
	if in["serviceAccountRoleArn"] == nil {
		in["serviceAccountRoleArn"] = nil
	}
	in["namespaceConfig"] = doc{"namespace": a["defaultNamespace"]}
	delete(in, "resolveConflicts")
	in["podIdentityAssociations"] = nil // ponytail: add-ons make no pod identity associations
	return nil
}

// checkAddonConfig parses configurationValues (JSON or YAML) and checks it
// against the add-on's schema.
func checkAddonConfig(names map[string]string, addon, version, text string) error {
	var v any
	if err := yaml.Unmarshal([]byte(text), &v); err != nil {
		return invalid("The ConfigurationValues provided is not in valid YAML or JSON format.")
	}
	kind := "Yaml"
	if strings.HasPrefix(strings.TrimSpace(text), "{") {
		kind = "Json"
	}
	var schema map[string]any
	if s := addonSchema(addon, version); s != nil {
		json.Unmarshal([]byte(str(s["configurationSchema"])), &schema)
	}
	if problem := schemaProblem("$", v, schema, schema); problem != "" {
		return fail(400, "InvalidParameterException", names, "ConfigurationValue provided in request is not supported: %s schema validation failed with error: [%s]", kind, problem)
	}
	return nil
}

// schemaProblem is a small JSON schema check: type, properties and
// additionalProperties, which are what the add-on schemas use. It returns the
// first problem in EKS's words, or "".
func schemaProblem(path string, v any, schema, root map[string]any) string {
	if ref, ok := schema["$ref"].(string); ok {
		cur := any(root)
		for _, p := range strings.Split(strings.TrimPrefix(ref, "#/"), "/") {
			m, _ := cur.(map[string]any)
			cur = m[p]
		}
		if m, ok := cur.(map[string]any); ok {
			return schemaProblem(path, v, m, root)
		}
		return ""
	}
	if want := schema["type"]; want != nil {
		types := []string{}
		switch t := want.(type) {
		case string:
			types = append(types, t)
		case []any:
			for _, x := range t {
				types = append(types, str(x))
			}
		}
		got := jsonType(v)
		if len(types) > 0 && !slices.Contains(types, got) && !(got == "integer" && slices.Contains(types, "number")) {
			return fmt.Sprintf("%s: %s found, %s expected", path, got, types[0])
		}
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return ""
	}
	props, _ := schema["properties"].(map[string]any)
	for _, k := range sortedKeys(obj) {
		sub, known := props[k].(map[string]any)
		switch {
		case known:
			if p := schemaProblem(path+"."+k, obj[k], sub, root); p != "" {
				return p
			}
		case schema["additionalProperties"] == false:
			return fmt.Sprintf("%s.%s: is not defined in the schema and the schema does not allow additional properties", path, k)
		}
	}
	return ""
}

func sortedKeys(m map[string]any) []string {
	k := make([]string, 0, len(m))
	for x := range m {
		k = append(k, x)
	}
	sort.Strings(k)
	return k
}

func jsonType(v any) string {
	switch x := v.(type) {
	case nil:
		return "null"
	case bool:
		return "boolean"
	case int, int64:
		return "integer"
	case float64:
		if x == float64(int64(x)) {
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

// startAddon gives a new add-on its first state: CREATING for a few seconds,
// or CREATE_FAILED at once for a Marketplace add-on, which needs a subscription.
func (s *Service) startAddon(cl *cluster, id string, d doc) {
	if cl.Pend == nil {
		cl.Pend = map[string]pend{}
	}
	if a := addonFor(id, str(cl.Doc["version"])); a != nil && a["owner"] == "aws-marketplace" {
		d["status"] = "CREATE_FAILED"
		d["health"] = doc{"issues": []any{doc{"code": "AddonSubscriptionNeeded", "resourceIds": nil,
			"message": "You are currently not subscribed to this add-on. To subscribe, visit the AWS Marketplace console, agree to the seller EULA, select the pricing type if required, then re-install the add-on"}}}
		return
	}
	d["status"] = "CREATING"
	cl.Pend[id] = pend{At: time.Now().Add(updateWindow).UnixNano()}
}
