package apigateway

import (
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// exportRoutes serves GetExport: the stage's API as a Swagger 2 or OpenAPI 3 document.
// ponytail: paths, methods and response codes only; no schemas, parameters or integrations (the extensions parameter is ignored).
func (s *Service) exportRoutes() {
	s.route("GET /restapis/{api}/stages/{stage}/exports/{type}", "GetExport", s.v1Stage(func(a *restAPI, r *http.Request, c *core.Ctx) (int, any, error) {
		kind := r.PathValue("type")
		if kind != "swagger" && kind != "oas30" {
			return 0, nil, badRequest("No API exporter for type '%s'", kind)
		}
		stage := r.PathValue("stage")
		if a.Stages[stage] == nil {
			return 0, nil, notFound("Invalid stage identifier specified")
		}
		paths := map[string]map[string]any{}
		snap, pinned := a.Snaps[a.Stages[stage].DeploymentID] // a stage shows what its deployment captured
		for _, res := range a.Resources {
			for verb, m := range res.ResourceMethods {
				if _, in := snap[res.Path][verb]; pinned && !in {
					continue
				}
				op := map[string]any{}
				resp := map[string]map[string]any{}
				for _, code := range core.SortedKeys(m.MethodResponses) {
					resp[code] = map[string]any{"description": code + " response"}
					if kind == "oas30" {
						resp[code]["content"] = map[string]any{}
					}
				}
				if kind == "swagger" {
					op["consumes"] = []string{"application/json"}
				}
				op["responses"] = resp
				if paths[res.Path] == nil {
					paths[res.Path] = map[string]any{}
				}
				paths[res.Path][strings.ToLower(strings.Replace(verb, "ANY", "x-amazon-apigateway-any-method", 1))] = op
			}
		}
		version := a.Version
		if version == "" {
			version = time.Time(a.CreatedDate).UTC().Format("2006-01-02T15:04:05Z")
		}
		host := r.Host // the address the caller reached pogi at
		var doc any
		hdr := map[string]string{}
		if kind == "swagger" {
			doc = orderedDoc{{"swagger", "2.0"}, {"info", orderedDoc{{"version", version}, {"title", a.Name}}}, {"host", host},
				{"basePath", "/" + stage}, {"schemes", []string{"https"}}, {"paths", paths}, {"x-amazon-apigateway-security-policy", a.SecurityPolicy}}
		} else {
			info := orderedDoc{{"title", a.Name}}
			if a.Description != "" {
				info = append(info, kv{"description", a.Description})
			}
			info = append(info, kv{"version", version})
			doc = orderedDoc{{"openapi", "3.0.1"}, {"info", info},
				{"servers", []any{orderedDoc{{"url", "https://" + host + "/{basePath}"}, {"variables", map[string]any{"basePath": map[string]string{"default": stage}}}}}},
				{"paths", paths}, {"components", map[string]any{}}, {"x-amazon-apigateway-security-policy", a.SecurityPolicy}}
			hdr["Content-Disposition"] = fmt.Sprintf("attachment; filename=%q", "oas30_"+version+".json")
		}
		b, err := json.MarshalIndent(doc, "", "  ")
		if err != nil {
			return 0, nil, err
		}
		if strings.Contains(r.Header.Get("Accept"), "yaml") {
			if b, err = jsonToYAML(b); err != nil {
				return 0, nil, err
			}
			hdr["Content-Type"] = "application/yaml"
			delete(hdr, "Content-Disposition")
		}
		return 200, &rawOut{header: hdr, body: b}, nil
	}))
}

// kv and orderedDoc are a JSON object whose keys keep the order they were written in.
type kv struct {
	k string
	v any
}
type orderedDoc []kv

func (d orderedDoc) MarshalJSON() ([]byte, error) {
	var sb strings.Builder
	sb.WriteByte('{')
	for i, e := range d {
		if i > 0 {
			sb.WriteByte(',')
		}
		k, _ := json.Marshal(e.k)
		v, err := json.Marshal(e.v)
		if err != nil {
			return nil, err
		}
		sb.Write(k)
		sb.WriteByte(':')
		sb.Write(v)
	}
	sb.WriteByte('}')
	return []byte(sb.String()), nil
}

// jsonToYAML writes a JSON document as Jackson's YAML does: every string quoted, list items level with their key,
// {} and [] for empty ones. Keys keep the order of the JSON.
func jsonToYAML(in []byte) ([]byte, error) {
	dec := json.NewDecoder(strings.NewReader(string(in)))
	dec.UseNumber()
	root, err := yamlNode(dec)
	if err != nil {
		return nil, err
	}
	var b strings.Builder
	root.write(&b, 0)
	return []byte(b.String()), nil
}

type yamlVal struct {
	scalar string
	keys   []string // set for an object
	vals   []*yamlVal
	list   bool
}

func yamlNode(dec *json.Decoder) (*yamlVal, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	d, ok := tok.(json.Delim)
	if !ok {
		out, _ := json.Marshal(tok)
		return &yamlVal{scalar: string(out)}, nil
	}
	n := &yamlVal{list: d == '[', keys: []string{}}
	for dec.More() {
		if !n.list {
			k, err := dec.Token()
			if err != nil {
				return nil, err
			}
			n.keys = append(n.keys, k.(string))
		}
		v, err := yamlNode(dec)
		if err != nil {
			return nil, err
		}
		n.vals = append(n.vals, v)
	}
	_, err = dec.Token()
	return n, err
}

var plainKey = regexp.MustCompile(`^[A-Za-z/_.\-][^:#{}\[\],&*!|>'"%@` + "`" + `]*$`)

func (n *yamlVal) write(b *strings.Builder, indent int) {
	pad := strings.Repeat(" ", indent)
	for i, v := range n.vals {
		lead := pad
		if n.list {
			lead = pad + "- "
		} else {
			k := n.keys[i]
			if !plainKey.MatchString(k) {
				k = strconv.Quote(k)
			}
			lead += k + ":"
		}
		switch {
		case v.keys == nil && !v.list:
			b.WriteString(lead + " " + v.scalar + "\n")
		case len(v.vals) == 0 && v.list:
			b.WriteString(lead + " []\n")
		case len(v.vals) == 0:
			b.WriteString(lead + " {}\n")
		case n.list: // the item's first line follows the dash
			var sub strings.Builder
			v.write(&sub, indent+2)
			b.WriteString(pad + "- " + strings.TrimPrefix(sub.String(), pad+"  "))
		case v.list:
			b.WriteString(lead + "\n")
			v.write(b, indent)
		default:
			b.WriteString(lead + "\n")
			v.write(b, indent+2)
		}
	}
}
