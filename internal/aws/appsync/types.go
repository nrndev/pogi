package appsync

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"

	"github.com/nrndev/pogi/internal/core"
	"github.com/vektah/gqlparser/v2/ast"
	"github.com/vektah/gqlparser/v2/parser"
)

// The type calls work on the schema text, not on a linked schema: AppSync takes
// a type that names types not made yet.

// defs are the types the API's schema text declares, in the order they were written.
func (a *API) defs() ast.DefinitionList {
	doc, err := parser.ParseSchema(&ast.Source{Name: "schema.graphql", Input: a.SDL})
	if err != nil {
		return nil
	}
	return doc.Definitions
}

func (a *API) typeDef(name string) *ast.Definition { return a.defs().ForName(name) }

// printType prints a type's SDL the way AppSync does.
func printType(d *ast.Definition) string {
	var b strings.Builder
	field := func(f *ast.FieldDefinition) string {
		s := f.Name
		if len(f.Arguments) > 0 {
			var as []string
			for _, a := range f.Arguments {
				as = append(as, a.Name+": "+a.Type.String())
			}
			s += "(" + strings.Join(as, ", ") + ")"
		}
		return s + ": " + f.Type.String()
	}
	switch d.Kind {
	case ast.Object, ast.Interface:
		kw := "type"
		if d.Kind == ast.Interface {
			kw = "interface"
		}
		b.WriteString(kw + " " + d.Name)
		if len(d.Interfaces) > 0 {
			b.WriteString(" implements " + strings.Join(d.Interfaces, " & "))
		}
		b.WriteString("\n\n{\n")
		var fs []string
		for _, f := range d.Fields {
			fs = append(fs, field(f))
		}
		if d.Kind == ast.Interface {
			for _, f := range fs {
				b.WriteString(f + "\n\n\n")
			}
			b.WriteString("}\n")
		} else {
			b.WriteString(strings.Join(fs, "\n\n\n") + "\n\n}\n")
		}
	case ast.InputObject:
		var fs []string
		for _, f := range d.Fields {
			fs = append(fs, field(f))
		}
		b.WriteString("input " + d.Name + "\n\n{\n" + strings.Join(fs, "\n") + "}\n")
	case ast.Enum:
		var vs []string
		for _, v := range d.EnumValues {
			vs = append(vs, v.Name)
		}
		b.WriteString("enum " + d.Name + "\n\n{\n" + strings.Join(vs, "\n\n") + "\n}\n")
	case ast.Union:
		b.WriteString("union " + d.Name + "\n\n = \n" + strings.Join(d.Types, " | ") + "\n")
	default:
		b.WriteString("scalar " + d.Name + "\n")
	}
	return b.String()
}

// o is a JSON object that keeps the order its keys were added in, as AppSync prints them.
type o [][2]any

func (m o) MarshalJSON() ([]byte, error) {
	var b strings.Builder
	b.WriteByte('{')
	for i, kv := range m {
		if i > 0 {
			b.WriteByte(',')
		}
		k, _ := json.Marshal(kv[0])
		v, err := json.Marshal(kv[1])
		if err != nil {
			return nil, err
		}
		b.Write(k)
		b.WriteByte(':')
		b.Write(v)
	}
	b.WriteByte('}')
	return []byte(b.String()), nil
}

func typeRefJSON(t *ast.Type) any {
	switch {
	case t.NonNull:
		in := *t
		in.NonNull = false
		return o{{"kind", "NON_NULL"}, {"ofType", typeRefJSON(&in)}}
	case t.Elem != nil:
		return o{{"kind", "LIST"}, {"ofType", typeRefJSON(t.Elem)}}
	}
	return o{{"name", t.NamedType}}
}

func typeJSON(d *ast.Definition) string {
	names := func(l []string) []any {
		out := []any{}
		for _, n := range l {
			out = append(out, o{{"name", n}})
		}
		return out
	}
	m := o{{"name", d.Name}, {"kind", string(d.Kind)}}
	switch d.Kind {
	case ast.Object, ast.Interface:
		fs := []any{}
		for _, f := range d.Fields {
			args := []any{}
			for _, a := range f.Arguments {
				args = append(args, o{{"name", a.Name}, {"type", typeRefJSON(a.Type)}, {"isDeprecated", false}})
			}
			fs = append(fs, o{{"name", f.Name}, {"type", typeRefJSON(f.Type)}, {"args", args}, {"directives", []any{}}, {"isDeprecated", false}})
		}
		m = append(m, [2]any{"fields", fs})
		if d.Kind == ast.Object {
			m = append(m, [2]any{"interfaces", names(d.Interfaces)})
		}
		m = append(m, [2]any{"directives", []any{}})
	case ast.InputObject:
		fs := []any{}
		for _, f := range d.Fields {
			fs = append(fs, o{{"name", f.Name}, {"type", typeRefJSON(f.Type)}, {"isDeprecated", false}})
		}
		m = append(m, [2]any{"inputFields", fs}, [2]any{"directives", []any{}})
	case ast.Enum:
		vs := []any{}
		for _, v := range d.EnumValues {
			vs = append(vs, o{{"name", v.Name}, {"isDeprecated", false}})
		}
		m = append(m, [2]any{"directives", []any{}}, [2]any{"enumValues", vs})
	case ast.Union:
		m = append(m, [2]any{"directives", []any{}}, [2]any{"possibleTypes", names(d.Types)})
	default:
		m = append(m, [2]any{"directives", []any{}})
	}
	return toJSON(m)
}

// typeView renders a type for a call that asks for format (SDL, or JSON; any other word gets SDL).
func (a *API) typeView(d *ast.Definition, format string) map[string]any {
	def := printType(d)
	if format == "JSON" {
		def = typeJSON(d)
	}
	return map[string]any{"name": d.Name, "description": nilIfEmpty(d.Description), "arn": a.arn("/types/" + d.Name), "definition": def, "format": format}
}

func nilIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func typeFormat(r *http.Request) (string, error) {
	f := r.URL.Query().Get("format")
	if f == "" {
		return "", validation("Value null at 'format' failed to satisfy constraint: Member must not be null")
	}
	return f, nil
}

func (s *Service) listTypes(r *http.Request, c *core.Ctx) (any, error) {
	a, err := s.api(r, c)
	if err != nil {
		return nil, err
	}
	format, err := typeFormat(r)
	if err != nil {
		return nil, err
	}
	byName := map[string]*ast.Definition{}
	for _, d := range a.defs() {
		byName[d.Name] = d
	}
	names, next, err := listPage(r, "ListTypes", core.SortedKeys(byName))
	if err != nil {
		return nil, err
	}
	out := []any{}
	for _, n := range names {
		out = append(out, a.typeView(byName[n], format))
	}
	res := listOut("types", out, next)
	if next == "" {
		res["nextToken"] = nil
	}
	return res, nil
}

func (s *Service) getType(r *http.Request, c *core.Ctx) (any, error) {
	a, err := s.api(r, c)
	if err != nil {
		return nil, err
	}
	format, err := typeFormat(r)
	if err != nil {
		return nil, err
	}
	d := a.typeDef(r.PathValue("typeName"))
	if d == nil {
		return nil, notFound("Type not found.")
	}
	return map[string]any{"type": a.typeView(d, format)}, nil
}

// oneType parses a type definition that must declare exactly one type.
func oneType(def string) (*ast.Definition, error) {
	doc, err := parser.ParseSchema(&ast.Source{Name: "type.graphql", Input: def})
	if err != nil || len(doc.Definitions) != 1 {
		return nil, badRequest("Unable to parse provided type definition.")
	}
	return doc.Definitions[0], nil
}

type typeIn struct {
	Definition string `json:"definition"`
	Format     string `json:"format"`
}

// setSDL keeps the schema text and drops the linked copy, which is built again when a request needs it.
func (a *API) setSDL(sdl string) {
	a.SDL, a.parsed = sdl, nil
}

func (s *Service) createType(r *http.Request, c *core.Ctx) (any, error) {
	a, err := s.api(r, c)
	if err != nil {
		return nil, err
	}
	var in typeIn
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	d, err := oneType(in.Definition)
	if err != nil {
		return nil, err
	}
	if a.typeDef(d.Name) != nil {
		return nil, badRequest("Type with name %s already exists.", d.Name)
	}
	a.setSDL(strings.TrimSpace(a.SDL + "\n" + in.Definition))
	return map[string]any{"type": map[string]any{"name": d.Name, "description": nil, "arn": a.arn("/types/" + d.Name), "definition": in.Definition, "format": in.Format}}, nil
}

func (s *Service) updateType(r *http.Request, c *core.Ctx) (any, error) {
	a, err := s.api(r, c)
	if err != nil {
		return nil, err
	}
	var in typeIn
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	name := r.PathValue("typeName")
	if a.typeDef(name) == nil {
		return nil, notFound("Type not found.")
	}
	if _, err := oneType(in.Definition); err != nil {
		return nil, err
	}
	a.setSDL(a.replaceType(name, in.Definition))
	return map[string]any{"type": map[string]any{"name": nil, "description": nil, "arn": a.arn("/types/" + name), "definition": in.Definition, "format": in.Format}}, nil
}

func (s *Service) deleteType(r *http.Request, c *core.Ctx) (any, error) {
	a, err := s.api(r, c)
	if err != nil {
		return nil, err
	}
	name := r.PathValue("typeName")
	if a.typeDef(name) == nil {
		return nil, notFound("Type not found.")
	}
	a.setSDL(a.replaceType(name, ""))
	return nil, nil
}

// kwStart is where the definition whose name starts at name begins: the keyword (type, enum...) before it.
func kwStart(sdl string, name int) int {
	i := name
	for i > 0 && (sdl[i-1] == ' ' || sdl[i-1] == '\t' || sdl[i-1] == '\n' || sdl[i-1] == '\r') {
		i--
	}
	for i > 0 && sdl[i-1] >= 'a' && sdl[i-1] <= 'z' {
		i--
	}
	return i
}

// replaceType rewrites the schema text with one type replaced by def, or removed when def is empty.
// Each type's text runs from its keyword to the next type's keyword; the other types stay as written.
// ponytail: a schema with descriptions is rewritten whole from the printed types, which drops directives.
func (a *API) replaceType(name, def string) string {
	defs := a.defs()
	for _, d := range defs {
		if d.Description != "" {
			var rest []string
			for _, o := range defs {
				if o.Name != name {
					rest = append(rest, printType(o))
				}
			}
			return strings.Join(slices.Insert(rest, 0, def), "\n")
		}
	}
	i := slices.IndexFunc(defs, func(d *ast.Definition) bool { return d.Name == name })
	start, end := kwStart(a.SDL, defs[i].Position.Start), len(a.SDL)
	if i+1 < len(defs) {
		end = kwStart(a.SDL, defs[i+1].Position.Start)
	}
	if def != "" && end < len(a.SDL) {
		def += "\n"
	}
	return strings.TrimSpace(a.SDL[:start] + def + a.SDL[end:])
}
