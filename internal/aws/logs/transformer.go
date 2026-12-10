package logs

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// Log transformers: a list of processors a log group applies to its events. TestTransformer runs a list
// on sample messages. A parser must come first. pogi runs parseJSON, csv, parseKeyValue and the string
// processors; the vendor parsers (parseToOCSF and the like) are accepted by PutTransformer only.

var parsers = strings.Fields("parsePostgres parseWAF parseCloudfront parseCloudfrontOCSF parseRoute53 parseLambda parseVPC parseSyslog parseRDS parseCiscoFTD parseF5BigIP parseCiscoISE parseForescoutNac parseInfobloxDDI parseToOCSF parseJSON grok csv parseKeyValue")

// kind is the name of a processor: the one key of its object.
func kind(p any) string {
	m, _ := p.(map[string]any)
	for k := range m {
		return k
	}
	return ""
}

// vendedParsers read one AWS service's log format, so they can only start a chain.
var vendedParsers = func() map[string]bool {
	m := map[string]bool{}
	for _, p := range parsers {
		m[p] = !slices.Contains([]string{"parseJSON", "grok", "csv", "parseKeyValue"}, p)
	}
	return m
}()

func checkParserFirst(cfg []any) error {
	if len(cfg) > 0 && !slices.Contains(parsers, kind(cfg[0])) {
		return invalidParam("Transformer config should begin with parser. Allowed parsers are %s", strings.Join(parsers, ", "))
	}
	for i, p := range cfg {
		if i > 0 && vendedParsers[kind(p)] {
			return invalidParam("Log processor %s must be in the first position of the processor list", kind(p))
		}
	}
	for _, p := range cfg { // a grok match is checked when the transformer is stored or tried
		if kind(p) == "grok" {
			pc, _ := p.(map[string]any)["grok"].(map[string]any)
			if _, err := grokCompile(sval(pc, "match", "")); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *Service) putTransformer(c *core.Ctx, in *struct {
	LogGroupIdentifier string
	TransformerConfig  []any
}) (any, error) {
	if err := checkParserFirst(in.TransformerConfig); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	g, err := s.group(c, in.LogGroupIdentifier, "")
	if err != nil {
		return nil, err
	}
	now := time.Now().UnixMilli()
	if g.Transformer == nil {
		g.TransformerAt[0] = now
	}
	g.TransformerAt[1] = now
	g.Transformer = withDefaults(in.TransformerConfig)
	return map[string]any{}, nil
}

func (s *Service) getTransformer(c *core.Ctx, in *struct{ LogGroupIdentifier string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g, err := s.group(c, in.LogGroupIdentifier, "")
	if err != nil {
		return nil, err
	}
	if g.Transformer == nil { // a group with no transformer answers with an empty list
		return map[string]any{"transformerConfig": []any{}}, nil
	}
	return map[string]any{"transformerConfig": g.Transformer, "logGroupIdentifier": in.LogGroupIdentifier,
		"creationTime": g.TransformerAt[0], "lastModifiedTime": g.TransformerAt[1]}, nil
}

// withDefaults fills in the values AWS shows for a processor the caller left out.
func withDefaults(cfg []any) []any {
	out := make([]any, len(cfg))
	for i, p := range cfg {
		out[i] = p
		name := kind(p)
		pc, ok := p.(map[string]any)[name].(map[string]any)
		if !ok {
			continue
		}
		set := func(m map[string]any, k string, v any) {
			if _, has := m[k]; !has {
				m[k] = v
			}
		}
		switch name {
		case "csv":
			set(pc, "delimiter", ",")
			set(pc, "quoteCharacter", `"`)
		case "dateTimeConverter":
			set(pc, "overwriteIfExists", false)
		case "moveKeys":
			for _, e := range entries(pc) {
				set(e, "overwriteIfExists", false)
			}
		case "parseToOCSF":
			if v, _ := pc["ocsfVersion"].(string); v != "" {
				set(pc, "mappingVersion", strings.ToLower(v)+".0")
			}
		}
	}
	return out
}

func (s *Service) deleteTransformer(c *core.Ctx, in *struct{ LogGroupIdentifier string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g, err := s.group(c, in.LogGroupIdentifier, "")
	if err != nil {
		return nil, err
	}
	if g.Transformer == nil {
		return nil, core.Errorf(400, "ResourceNotFoundException", "Transformer does not exist on log group '%s'", g.Name)
	}
	g.Transformer = nil
	return map[string]any{}, nil
}

// ---- running processors ----

// doc is a JSON object that keeps the order of its keys, as AWS's transformed messages do.
type doc struct {
	keys []string
	vals map[string]any
}

func newDoc() *doc { return &doc{vals: map[string]any{}} }

func (d *doc) set(k string, v any) {
	if _, ok := d.vals[k]; !ok {
		d.keys = append(d.keys, k)
	}
	d.vals[k] = v
}

func (d *doc) del(k string) {
	if _, ok := d.vals[k]; ok {
		delete(d.vals, k)
		d.keys = slices.DeleteFunc(d.keys, func(x string) bool { return x == k })
	}
}

func (d *doc) MarshalJSON() ([]byte, error) {
	var b bytes.Buffer
	b.WriteByte('{')
	for i, k := range d.keys {
		if i > 0 {
			b.WriteByte(',')
		}
		kb, _ := json.Marshal(k)
		b.Write(kb)
		b.WriteByte(':')
		vb, err := json.Marshal(d.vals[k])
		if err != nil {
			return nil, err
		}
		b.Write(vb)
	}
	b.WriteByte('}')
	return b.Bytes(), nil
}

// parseDoc reads a JSON object, keeping key order. Nested objects become docs.
func parseDoc(dec *json.Decoder) (*doc, error) {
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, fmt.Errorf("not an object")
	}
	d := newDoc()
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return nil, err
		}
		v, err := parseValue(dec)
		if err != nil {
			return nil, err
		}
		d.set(kt.(string), v)
	}
	_, err := dec.Token()
	return d, err
}

func parseValue(dec *json.Decoder) (any, error) {
	t, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch t {
	case json.Delim('{'):
		d := newDoc()
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return nil, err
			}
			v, err := parseValue(dec)
			if err != nil {
				return nil, err
			}
			d.set(kt.(string), v)
		}
		_, err := dec.Token()
		return d, err
	case json.Delim('['):
		l := []any{}
		for dec.More() {
			v, err := parseValue(dec)
			if err != nil {
				return nil, err
			}
			l = append(l, v)
		}
		_, err := dec.Token()
		return l, err
	}
	return t, nil
}

func strs(m map[string]any, k string) []string {
	var out []string
	l, _ := m[k].([]any)
	for _, x := range l {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func sval(m map[string]any, k, def string) string {
	if s, ok := m[k].(string); ok && s != "" {
		return s
	}
	return def
}

func entries(m map[string]any) []map[string]any {
	var out []map[string]any
	l, _ := m["entries"].([]any)
	for _, x := range l {
		if e, ok := x.(map[string]any); ok {
			out = append(out, e)
		}
	}
	return out
}

// source is the text a parser reads: the whole message, or a string key of the document.
func source(d *doc, msg string, cfg map[string]any) (string, bool) {
	src := sval(cfg, "source", "@message")
	if src == "@message" {
		return msg, true
	}
	s, ok := d.vals[src].(string)
	return s, ok
}

// transform runs the processors on one message.
func transform(cfg []any, msg string) (string, error) {
	d := newDoc()
	for _, p := range cfg {
		name := kind(p)
		pc, _ := p.(map[string]any)[name].(map[string]any)
		switch name {
		case "parseJSON":
			text, _ := source(d, msg, pc)
			dec := json.NewDecoder(strings.NewReader(text))
			dec.UseNumber()
			parsed, err := parseDoc(dec)
			if err != nil {
				return "", invalidParam("Failed to parse the log event for Processor: JsonParserProcessor. Error occurred while parsing source value: null")
			}
			if dst := sval(pc, "destination", ""); dst != "" {
				d.set(dst, parsed)
			} else {
				for _, k := range parsed.keys {
					d.set(k, parsed.vals[k])
				}
			}
		case "csv":
			text, _ := source(d, msg, pc)
			sep := sval(pc, "delimiter", ",")
			cols := strs(pc, "columns")
			fieldsOf := strings.Split(text, sep)
			if r := []rune(sep); len(r) == 1 && sval(pc, "quoteCharacter", `"`) == `"` { // quoted values may hold the delimiter
				cr := csv.NewReader(strings.NewReader(text))
				cr.Comma, cr.LazyQuotes, cr.FieldsPerRecord = r[0], true, -1
				if rec, err := cr.Read(); err == nil {
					fieldsOf = rec
				}
			}
			for i, v := range fieldsOf {
				k := "column_" + strconv.Itoa(i+1)
				if i < len(cols) {
					k = cols[i]
				}
				d.set(k, v)
			}
		case "parseKeyValue":
			text, _ := source(d, msg, pc)
			kv := newDoc()
			for _, f := range strings.Split(text, sval(pc, "fieldDelimiter", "&")) {
				if k, v, ok := strings.Cut(f, sval(pc, "keyValueDelimiter", "=")); ok {
					kv.set(k, v)
				}
			}
			if dst := sval(pc, "destination", ""); dst != "" {
				d.set(dst, kv)
			} else {
				for _, k := range kv.keys {
					d.set(k, kv.vals[k])
				}
			}
		case "grok":
			text, _ := source(d, msg, pc)
			prog, err := grokCompile(sval(pc, "match", ""))
			if err != nil {
				return "", err
			}
			names, vals, ok := prog.run(text)
			if !ok {
				return "", invalidParam("Grok pattern was unable to capture any fields")
			}
			seen := map[string][]any{}
			for i, n := range names { // a field captured more than once holds a list
				if seen[n] = append(seen[n], vals[i]); len(seen[n]) == 1 {
					d.set(n, vals[i])
				} else {
					d.set(n, seen[n])
				}
			}
		case "moveKeys":
			if err := moveKeys(d, pc); err != nil {
				return "", err
			}
		case "listToMap":
			listToMap(d, pc)
		case "dateTimeConverter":
			dateTimeConverter(d, pc)
		case "addKeys":
			for _, e := range entries(pc) {
				if _, has := d.vals[sval(e, "key", "")]; !has || e["overwriteIfExists"] == true {
					d.set(sval(e, "key", ""), e["value"])
				}
			}
		case "copyValue":
			for _, e := range entries(pc) {
				if v, ok := d.vals[sval(e, "source", "")]; ok {
					if _, has := d.vals[sval(e, "target", "")]; !has || e["overwriteIfExists"] == true {
						d.set(sval(e, "target", ""), v)
					}
				}
			}
		case "deleteKeys":
			for _, k := range strs(pc, "withKeys") {
				d.del(k)
			}
		case "renameKeys":
			for _, e := range entries(pc) {
				k, to := sval(e, "key", ""), sval(e, "renameTo", "")
				if v, ok := d.vals[k]; ok {
					if _, has := d.vals[to]; !has || e["overwriteIfExists"] == true {
						d.del(k)
						d.del(to)
						d.set(to, v)
					}
				}
			}
		case "lowerCaseString", "upperCaseString", "trimString":
			for _, k := range strs(pc, "withKeys") {
				if v, ok := d.vals[k].(string); ok {
					d.vals[k] = map[string]func(string) string{"lowerCaseString": strings.ToLower, "upperCaseString": strings.ToUpper, "trimString": strings.TrimSpace}[name](v)
				}
			}
		case "splitString":
			for _, e := range entries(pc) {
				if v, ok := d.vals[sval(e, "source", "")].(string); ok {
					parts := []any{}
					for _, x := range strings.Split(v, sval(e, "delimiter", "")) {
						parts = append(parts, x)
					}
					d.vals[sval(e, "source", "")] = parts
				}
			}
		case "substituteString":
			for _, e := range entries(pc) {
				re, err := regexp.Compile(sval(e, "from", ""))
				if err != nil {
					return "", invalidParam("Invalid regular expression in substituteString: %s", sval(e, "from", ""))
				}
				if v, ok := d.vals[sval(e, "source", "")].(string); ok {
					d.vals[sval(e, "source", "")] = re.ReplaceAllLiteralString(v, sval(e, "to", ""))
				}
			}
		case "typeConverter":
			for _, e := range entries(pc) {
				k := sval(e, "key", "")
				v, ok := d.vals[k]
				if !ok {
					continue
				}
				text := fmt.Sprint(v)
				switch e["type"] {
				case "integer":
					if n, err := strconv.ParseInt(text, 10, 64); err == nil {
						d.vals[k] = n
					}
				case "double":
					if f, err := strconv.ParseFloat(text, 64); err == nil {
						d.vals[k] = f
					}
				case "boolean":
					if b, err := strconv.ParseBool(text); err == nil {
						d.vals[k] = b
					}
				case "string":
					d.vals[k] = text
				}
			}
		default:
			return "", invalidParam("pogi does not run the %s processor", name)
		}
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(d); err != nil {
		return "", err
	}
	return strings.TrimSuffix(b.String(), "\n"), nil
}

func (s *Service) testTransformer(c *core.Ctx, in *struct {
	TransformerConfig []any
	LogEventMessages  []string
}) (any, error) {
	if err := checkParserFirst(in.TransformerConfig); err != nil {
		return nil, err
	}
	out := []map[string]any{}
	for i, m := range in.LogEventMessages {
		t, err := transform(in.TransformerConfig, m)
		if err != nil {
			return nil, err
		}
		out = append(out, map[string]any{"eventNumber": i + 1, "eventMessage": m, "transformedEventMessage": t})
	}
	return map[string]any{"transformedLogs": out}, nil
}
