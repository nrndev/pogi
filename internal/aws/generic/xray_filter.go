package generic

import (
	"fmt"
	"strconv"
	"strings"
)

// X-Ray filter expressions: service("a") AND responsetime > 5 AND annotation.k = "v" ...
// xrayParse checks the text the way X-Ray does and words its failures the same way (the error location and
// the offending symbol). xrayEval runs a parsed expression on one trace.

// Words the lexer knows. A word that is none of them is a lexer error, shown with the letters that still
// matched the start of a known word plus the one that did not.
// "message" and "lambda" are not filter keywords pogi knows a use for: they are here because AWS's own errors
// show that its lexer reads their first letters ('met', 'lat' in its recorded errors).
var xrayWords = []string{"service", "edge", "id", "name", "type", "ok", "error", "fault", "throttle", "partial",
	"responsetime", "duration", "http.status", "http.url", "http.method", "http.useragent", "http.clientip", "user",
	"group.name", "group.arn", "account.id", "coverage", "remote", "annotation.",
	"rootcause.fault.service", "rootcause.fault.exception", "rootcause.fault.message",
	"rootcause.error.service", "rootcause.error.exception", "rootcause.error.message",
	"rootcause.responsetime.service", "rootcause.responsetime.entity",
	"and", "or", "not", "contains", "beginswith", "endswith", "true", "false", "message", "lambda"}

var xrayNumeric = map[string]bool{"responsetime": true, "duration": true, "http.status": true, "coverage": true}
var xrayBare = map[string]bool{"ok": true, "error": true, "fault": true, "throttle": true, "partial": true, "remote": true}

type xtok struct {
	kind string // word, annot, str, num, punct, eof
	text string
	pos  int // 0-based offset
}

type xexpr struct {
	op       string // and, or, not, bare, cmp, service, edge, root, group
	kids     []*xexpr
	field    string // keyword, or the annotation name
	annot    bool
	cmp      string // = != < > <= >= contains beginswith endswith
	str      string // string operand (a quoted value)
	num      float64
	isNum    bool
	isBool   bool
	names    []string // service/edge: names; the id(name:, type:) form puts the type in types
	types    []string
	sub      *xexpr // the { ... } part
	nameOnly bool
}

type xerr struct{ msg string }

func xrayLex(s string) ([]xtok, *xerr) {
	var out []xtok
	loc := func(pos int, sym string) *xerr {
		return &xerr{fmt.Sprintf("Error Location: line 1, position %d : Invalid input symbol: '%s'", pos+1, sym)}
	}
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++
		case c == '"':
			j := i + 1
			for j < len(s) && s[j] != '"' {
				if s[j] == '\\' && j+1 < len(s) {
					j++
				}
				j++
			}
			if j >= len(s) {
				return nil, loc(i, s[i:])
			}
			out = append(out, xtok{"str", strings.NewReplacer(`\"`, `"`, `\\`, `\`).Replace(s[i+1 : j]), i})
			i = j + 1
		case c >= '0' && c <= '9' || c == '-' && i+1 < len(s) && s[i+1] >= '0' && s[i+1] <= '9':
			j := i + 1
			for j < len(s) && (s[j] >= '0' && s[j] <= '9' || s[j] == '.') {
				j++
			}
			out = append(out, xtok{"num", s[i:j], i})
			i = j
		case c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_':
			j := i + 1
			for j < len(s) && (s[j] >= 'a' && s[j] <= 'z' || s[j] >= 'A' && s[j] <= 'Z' || s[j] >= '0' && s[j] <= '9' || s[j] == '_' || s[j] == '.' || s[j] == '-') {
				j++
			}
			w, lw := s[i:j], strings.ToLower(s[i:j])
			if lw == "annotation" && j < len(s) && s[j] == '[' {
				if e := strings.IndexByte(s[j:], ']'); e > 1 {
					out = append(out, xtok{"annotb", strings.Trim(s[j+1:j+e], `"' `), i})
					i = j + e + 1
					continue
				}
			}
			switch {
			case slicesHas(xrayWords, lw) && lw != "annotation.":
				out = append(out, xtok{"word", lw, i})
			case strings.HasPrefix(lw, "annotation.") && len(lw) > len("annotation."):
				out = append(out, xtok{"annot", w[len("annotation."):], i})
			default:
				k := 0 // the longest start of w that starts some known word
				for n := 1; n <= len(lw); n++ {
					ok := false
					for _, kw := range xrayWords {
						if strings.HasPrefix(kw, lw[:n]) {
							ok = true
							break
						}
					}
					if !ok {
						break
					}
					k = n
				}
				return nil, loc(i, s[i:min(i+k+1, len(s))])
			}
			i = j
		case c == '&' && i+1 < len(s) && s[i+1] == '&' || c == '|' && i+1 < len(s) && s[i+1] == '|': // AWS reads && and || as AND and OR
			out = append(out, xtok{"word", map[byte]string{'&': "and", '|': "or"}[c], i})
			i += 2
		case strings.ContainsRune("(){},:", rune(c)):
			out = append(out, xtok{"punct", string(c), i})
			i++
		case c == '=' || c == '<' || c == '>' || c == '!':
			j := i + 1
			if (c == '<' || c == '>' || c == '!') && j < len(s) && s[j] == '=' {
				j++
			} else if c == '!' {
				out = append(out, xtok{"word", "not", i})
				i = j
				continue
			}
			out = append(out, xtok{"punct", s[i:j], i})
			i = j
		default:
			return nil, loc(i, string(c))
		}
	}
	return out, nil
}

func slicesHas(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

type xparser struct {
	src  string
	toks []xtok
	i    int
	err  *xerr
}

func (p *xparser) peek() xtok {
	if p.i < len(p.toks) {
		return p.toks[p.i]
	}
	return xtok{kind: "eof", pos: len(p.src)}
}

// bad is the error for an unexpected token; at the end of the text X-Ray shows the whole text.
func (p *xparser) bad(t xtok) *xexpr {
	if p.err == nil {
		sym := t.text
		if t.kind == "eof" {
			sym = p.src
		} else if t.kind == "str" {
			sym = `"` + t.text + `"`
		}
		p.err = &xerr{fmt.Sprintf("Error Location: line 1, position %d : Invalid input symbol: '%s'", t.pos+1, sym)}
	}
	return nil
}

func (p *xparser) is(kind, text string) bool {
	t := p.peek()
	return t.kind == kind && t.text == text
}

func (p *xparser) take(kind, text string) bool {
	if p.is(kind, text) {
		p.i++
		return true
	}
	return false
}

func (p *xparser) expect(kind, text string) bool {
	if p.take(kind, text) {
		return true
	}
	p.bad(p.peek())
	return false
}

// xrayParse returns the parsed expression, or the message of the error.
func xrayParse(src string) (*xexpr, string) {
	toks, e := xrayLex(src)
	if e != nil {
		return nil, e.msg
	}
	p := &xparser{src: src, toks: toks}
	x := p.or(false)
	if p.err == nil && p.peek().kind != "eof" {
		p.bad(p.peek())
	}
	if p.err != nil {
		return nil, p.err.msg
	}
	if e := xrayTypes(x); e != "" {
		return nil, e
	}
	return x, ""
}

func (p *xparser) or(inBlock bool) *xexpr {
	l := p.and(inBlock)
	for p.err == nil && p.take("word", "or") {
		r := p.and(inBlock)
		if p.err != nil {
			return nil
		}
		l = &xexpr{op: "or", kids: []*xexpr{l, r}}
	}
	return l
}

func (p *xparser) and(inBlock bool) *xexpr {
	l := p.not(inBlock)
	for p.err == nil && p.take("word", "and") {
		r := p.not(inBlock)
		if p.err != nil {
			return nil
		}
		l = &xexpr{op: "and", kids: []*xexpr{l, r}}
	}
	return l
}

func (p *xparser) not(inBlock bool) *xexpr {
	if p.take("word", "not") {
		k := p.not(inBlock)
		if p.err != nil {
			return nil
		}
		return &xexpr{op: "not", kids: []*xexpr{k}}
	}
	return p.primary(inBlock)
}

func (p *xparser) str() (string, bool) {
	t := p.peek()
	if t.kind != "str" {
		p.bad(t)
		return "", false
	}
	p.i++
	return t.text, true
}

func (p *xparser) primary(inBlock bool) *xexpr {
	t := p.peek()
	switch {
	case p.take("punct", "("):
		x := p.or(inBlock)
		if p.err != nil || !p.expect("punct", ")") {
			return nil
		}
		return x
	case t.kind == "word" && (t.text == "service" || t.text == "edge"):
		p.i++
		return p.service(t.text)
	case t.kind == "word" && xrayBare[t.text]:
		p.i++
		x := &xexpr{op: "bare", field: t.text}
		if n := p.peek(); n.kind == "punct" && (n.text == "=" || n.text == "!=") { // fault = true, error != false
			p.i++
			v := p.peek()
			if v.kind != "word" || v.text != "true" && v.text != "false" {
				return p.bad(v)
			}
			p.i++
			if (v.text == "false") != (n.text == "!=") {
				return &xexpr{op: "not", kids: []*xexpr{x}}
			}
		}
		return x
	case t.kind == "word" && strings.HasPrefix(t.text, "rootcause."):
		p.i++
		x := &xexpr{op: "root", field: t.text}
		if p.take("punct", "{") {
			x.sub = p.or(true)
			if p.err != nil || !p.expect("punct", "}") {
				return nil
			}
			return x
		}
		return p.compare(x, t.text, false)
	case t.kind == "word" && t.text != "and" && t.text != "or" && t.text != "not" && t.text != "contains" && t.text != "beginswith" && t.text != "endswith" && t.text != "true" && t.text != "false" && t.text != "message" && t.text != "lambda" && t.text != "id":
		p.i++
		return p.compare(&xexpr{op: "cmp", field: t.text}, t.text, false)
	case t.kind == "annotb":
		p.i++
		if n := p.peek(); !(n.kind == "punct" && strings.ContainsAny(n.text[:1], "=!<>")) && !(n.kind == "word" && (n.text == "contains" || n.text == "beginswith" || n.text == "endswith")) {
			return &xexpr{op: "cmp", field: t.text, annot: true, cmp: "set"} // annotation[k]: the annotation is set
		}
		return p.compare(&xexpr{op: "cmp", field: t.text, annot: true}, "annotation["+t.text+"]", true)
	case t.kind == "annot":
		p.i++
		return p.compare(&xexpr{op: "cmp", field: t.text, annot: true}, "annotation."+t.text, true)
	}
	return p.bad(t)
}

// compare reads the operator and the value of a comparison.
func (p *xparser) compare(x *xexpr, name string, annot bool) *xexpr {
	t := p.peek()
	switch {
	case t.kind == "punct" && strings.ContainsAny(t.text[:1], "=!<>") && t.text != "":
		x.cmp = t.text
	case t.kind == "word" && (t.text == "contains" || t.text == "beginswith" || t.text == "endswith"):
		x.cmp = t.text
	default:
		return p.bad(t)
	}
	p.i++
	v := p.peek()
	switch v.kind {
	case "str":
		x.str = v.text
	case "num":
		n, err := strconv.ParseFloat(v.text, 64)
		if err != nil {
			return p.bad(v)
		}
		x.num, x.isNum = n, true
	case "word":
		if v.text != "true" && v.text != "false" {
			return p.bad(v)
		}
		x.isBool, x.str = true, v.text
	default:
		return p.bad(v)
	}
	p.i++
	if x.op == "root" {
		x.op = "cmp"
	}
	return x
}

// service("a") { ... }, service(id(name: "a", type: "t")), edge("a", "b") { ... }
func (p *xparser) service(kind string) *xexpr {
	x := &xexpr{op: kind}
	if !p.expect("punct", "(") {
		return nil
	}
	for i := 0; i < map[string]int{"service": 1, "edge": 2}[kind]; i++ {
		if i > 0 && !p.expect("punct", ",") {
			return nil
		}
		if p.take("word", "id") {
			if !p.expect("punct", "(") || !p.expect("word", "name") || !p.expect("punct", ":") {
				return nil
			}
			n, ok := p.str()
			if !ok {
				return nil
			}
			ty := ""
			if p.take("punct", ",") {
				if !p.expect("word", "type") || !p.expect("punct", ":") {
					return nil
				}
				if ty, ok = p.str(); !ok {
					return nil
				}
			}
			if !p.expect("punct", ")") {
				return nil
			}
			x.names, x.types = append(x.names, n), append(x.types, ty)
			continue
		}
		n, ok := p.str()
		if !ok {
			return nil
		}
		x.names, x.types = append(x.names, n), append(x.types, "")
	}
	if !p.expect("punct", ")") {
		return nil
	}
	if p.take("punct", "{") {
		x.sub = p.or(false)
		if p.err != nil || !p.expect("punct", "}") {
			return nil
		}
	}
	return x
}

// xrayTypes checks that each comparison's value fits its keyword, with X-Ray's wording.
func xrayTypes(x *xexpr) string {
	if x == nil {
		return ""
	}
	for _, k := range x.kids {
		if e := xrayTypes(k); e != "" {
			return e
		}
	}
	if x.sub != nil {
		if e := xrayTypes(x.sub); e != "" {
			return e
		}
	}
	if x.op != "cmp" || x.annot {
		return ""
	}
	ordered := x.cmp == "<" || x.cmp == ">" || x.cmp == "<=" || x.cmp == ">="
	switch {
	case xrayNumeric[x.field] && !x.isNum:
		ty := "String"
		if x.isBool {
			ty = "Boolean"
		}
		switch x.cmp {
		case "contains", "beginswith", "endswith":
			return fmt.Sprintf("You can't compare a numeric property [%s] for the %s operator.", x.field, strings.ToUpper(x.cmp))
		}
		return fmt.Sprintf("You can't compare a non-numeric value of type [%s] against property [%s] for the %s operator.", ty, x.field, x.cmp)
	case !xrayNumeric[x.field] && ordered:
		return fmt.Sprintf("You can't compare a non-numeric property [%s] for the %s operator.", x.field, x.cmp)
	case !xrayNumeric[x.field] && x.isNum:
		return fmt.Sprintf("You can't compare property [%s] against the Number data type.", x.field)
	}
	return ""
}

// xview is the part of a trace an expression is judged on: all of it, or one service's share.
type xview struct {
	docs []map[string]any // the segments (each holds its subsegments)
}

func xrayDocFlags(m map[string]any) (errF, faultF, throttleF bool, status float64, hasStatus bool) {
	errF, faultF, throttleF = m["error"] == true, m["fault"] == true, m["throttle"] == true
	if r := asMap(asMap(m["http"])["response"]); r != nil {
		if s, ok := number(r["status"]); ok {
			status, hasStatus = s, true
			if s == 429 {
				throttleF = true // X-Ray derives only throttle from the status; fault and error come from the flags
			}
		}
	}
	return
}

// walk calls f on a document and every subsegment under it.
func xrayWalk(m map[string]any, f func(map[string]any)) {
	f(m)
	for _, s := range asList(m["subsegments"]) {
		if sm := asMap(s); sm != nil {
			xrayWalk(sm, f)
		}
	}
}

func (v *xview) flags() (errF, faultF, throttleF, ok bool) {
	for _, d := range v.docs {
		xrayWalk(d, func(m map[string]any) {
			e, f, t, st, has := xrayDocFlags(m)
			errF, faultF, throttleF = errF || e, faultF || f, throttleF || t
			ok = ok || has && st >= 200 && st < 300
		})
	}
	return
}

func xrayStr(m map[string]any, path ...string) (string, bool) {
	var cur any = m
	for _, p := range path {
		cur = asMap(cur)[p]
	}
	if s, ok := cur.(string); ok {
		return s, true
	}
	if n, ok := number(cur); ok {
		return strconv.FormatFloat(n, 'f', -1, 64), true
	}
	return "", false
}

func xrayCmpStr(op, have, want string) bool {
	switch op {
	case "=":
		return have == want
	case "!=":
		return have != want
	case "contains":
		return strings.Contains(have, want)
	case "beginswith":
		return strings.HasPrefix(have, want)
	case "endswith":
		return strings.HasSuffix(have, want)
	}
	return false
}

func xrayCmpNum(op string, have, want float64) bool {
	switch op {
	case "=":
		return have == want
	case "!=":
		return have != want
	case "<":
		return have < want
	case ">":
		return have > want
	case "<=":
		return have <= want
	case ">=":
		return have >= want
	}
	return false
}

// xrayCtx is what the evaluator needs from the trace and the account.
type xrayCtx struct {
	t      *xrayTrace
	groups func(name string) (*xexpr, bool) // the parsed filter of a group, and whether it exists
}

func (c *xrayCtx) eval(x *xexpr, v *xview) bool {
	if x == nil {
		return true
	}
	switch x.op {
	case "and":
		return c.eval(x.kids[0], v) && c.eval(x.kids[1], v)
	case "or":
		return c.eval(x.kids[0], v) || c.eval(x.kids[1], v)
	case "not":
		return !c.eval(x.kids[0], v)
	case "bare":
		e, f, t, ok := v.flags()
		switch x.field {
		case "error":
			return e
		case "fault":
			return f
		case "throttle":
			return t
		case "ok":
			return ok
		case "partial":
			return c.t.partial
		}
		return false
	case "service":
		for _, n := range c.t.nodes() {
			if n.name == x.names[0] && (x.types[0] == "" || n.typ == x.types[0]) {
				if x.sub == nil || c.eval(x.sub, &xview{docs: n.docs}) {
					return true
				}
			}
		}
		return false
	case "edge":
		for _, e := range c.t.edges() {
			if e.from.name == x.names[0] && e.to.name == x.names[1] &&
				(x.types[0] == "" || e.from.typ == x.types[0]) && (x.types[1] == "" || e.to.typ == x.types[1]) {
				if x.sub == nil || c.eval(x.sub, &xview{docs: e.docs}) {
					return true
				}
			}
		}
		return false
	case "root":
		return c.t.rootCause(x.field, x.sub, c)
	}
	return c.cmp(x, v)
}

func (c *xrayCtx) cmp(x *xexpr, v *xview) bool {
	switch x.field {
	case "responsetime":
		return xrayCmpNum(x.cmp, c.t.responseOf(v), x.num)
	case "duration":
		return xrayCmpNum(x.cmp, c.t.durationOf(v), x.num)
	case "http.status":
		for _, d := range v.docs {
			if s, ok := number(asMap(asMap(d["http"])["response"])["status"]); ok && xrayCmpNum(x.cmp, s, x.num) {
				return true
			}
		}
		return false
	case "group.name":
		g, ok := c.groups(x.str)
		return ok && c.eval(g, v)
	}
	path := map[string][]string{"http.url": {"http", "request", "url"}, "http.method": {"http", "request", "method"},
		"http.useragent": {"http", "request", "user_agent"}, "http.clientip": {"http", "request", "client_ip"}, "user": {"user"},
		"account.id": {"aws", "account_id"}}[x.field]
	if x.annot {
		for _, d := range v.docs {
			found := false
			xrayWalk(d, func(m map[string]any) {
				if found {
					return
				}
				val, ok := asMap(m["annotations"])[x.field]
				if !ok {
					return
				}
				if x.cmp == "set" {
					found = true
					return
				}
				switch a := val.(type) {
				case string:
					found = !x.isNum && !x.isBool && xrayCmpStr(x.cmp, a, x.str)
				case bool:
					found = x.isBool && xrayCmpStr(x.cmp, strconv.FormatBool(a), x.str)
				default:
					if n, ok := number(val); ok && x.isNum {
						found = xrayCmpNum(x.cmp, n, x.num)
					}
				}
			})
			if found {
				return true
			}
		}
		return false
	}
	if path == nil {
		return false
	}
	for _, d := range v.docs {
		if s, ok := xrayStr(d, path...); ok && xrayCmpStr(x.cmp, s, x.str) {
			return true
		}
	}
	return false
}
