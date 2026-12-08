package apigateway

import (
	"encoding/json"
	"net/http"
	"sort"
	"strings"

	"github.com/nrndev/pogi/internal/core"
)

// modelTemplate is GetModelTemplate: a mapping template whose body is an example made from the model's JSON schema.
func (s *Service) modelTemplateRoute() {
	s.route("GET /restapis/{api}/models/{name}/default_template", "GetModelTemplate", s.v1(func(a *restAPI, r *http.Request, c *core.Ctx) (int, any, error) {
		m := a.Models[r.PathValue("name")]
		if m == nil {
			return 0, nil, notFound("Invalid model name specified: %s", r.PathValue("name"))
		}
		var schema map[string]any
		if json.Unmarshal([]byte(m.Schema), &schema) != nil {
			return 0, nil, badRequest("Invalid model schema specified")
		}
		var b strings.Builder
		b.WriteString("#set($inputRoot = $input.path('$'))\n")
		if err := writeExample(&b, schema, schema, 0, true); err != nil {
			return 0, nil, err
		}
		return 200, map[string]string{"value": b.String()}, nil
	}))
}

// writeExample writes the example for a schema node. A property that refers to a primitive definition is not
// supported by AWS ("Unsupported data type for mapping template: string").
func writeExample(b *strings.Builder, root, node map[string]any, depth int, top bool) error {
	if ref, ok := node["$ref"].(string); ok {
		def, _ := root["definitions"].(map[string]any)[strings.TrimPrefix(ref, "#/definitions/")].(map[string]any)
		if t, _ := def["type"].(string); t != "object" && t != "array" && t != "" {
			return badRequest("Unsupported data type for mapping template: %s", t)
		}
		node = def
	}
	pad := strings.Repeat("  ", depth+1)
	switch t, _ := node["type"].(string); t {
	case "object", "":
		props, _ := node["properties"].(map[string]any)
		if len(props) == 0 {
			b.WriteString("{ }")
			return nil
		}
		names := make([]string, 0, len(props))
		for k := range props {
			names = append(names, k)
		}
		sort.Strings(names)
		b.WriteString("{\n")
		for i, k := range names {
			b.WriteString(pad + `"` + k + `" : `)
			child, _ := props[k].(map[string]any)
			if err := writeExample(b, root, child, depth+1, false); err != nil {
				return err
			}
			if i < len(names)-1 {
				b.WriteString(",")
			}
			b.WriteString("\n")
		}
		b.WriteString(strings.Repeat("  ", depth) + "}")
	case "array":
		items, _ := node["items"].(map[string]any)
		b.WriteString("[")
		if err := writeExample(b, root, items, depth, false); err != nil {
			return err
		}
		b.WriteString("]")
	case "string":
		b.WriteString(`"foo"`)
	case "integer", "number":
		b.WriteString("42")
	case "boolean":
		b.WriteString("true")
	default:
		b.WriteString("null")
	}
	return nil
}
