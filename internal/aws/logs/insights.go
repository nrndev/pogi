package logs

import (
	"cmp"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/nrndev/pogi/internal/core"
)

// Logs Insights: a query is a pipe of commands run over rows. A row starts as one event; fields and
// parse add values to it; stats replaces the rows by one row per group.

// qerr is a query error. A span, when set, is shown as ([begin,end]) counted over the stored query
// text, which starts with the SOURCE lines AWS puts in front of the caller's text.
type qerr struct {
	msg        string
	begin, end int // offsets in the caller's text; end is inclusive
	span       bool
	whole      bool // an arity error whose span is the whole command (see inCommand)
	line, col  int  // for a token that cannot stand: where it is; line 0 means no token
}

func (e *qerr) Error() string { return e.msg }

// format is the message with the span shifted by lead, the length of the text AWS puts in front.
func (e *qerr) format(lead int) string {
	if e.line > 0 {
		col := e.col
		if e.line == 1 {
			col += lead
		}
		return e.msg + fmt.Sprintf(" at line %d and position %d", e.line, col)
	}
	if !e.span {
		return e.msg
	}
	return fmt.Sprintf("%s ([%d,%d])", e.msg, e.begin+lead, e.end+lead)
}

func compileErr(format string, a ...any) error {
	return &qerr{msg: "Compile Error - " + fmt.Sprintf(format, a...)}
}

var errCannotCompile = &qerr{msg: "Query cannot be compiled"}

// tsval is a time (epoch millis) that results show as a timestamp.
type tsval int64

func show(v any) string {
	switch x := v.(type) {
	case tsval:
		return time.UnixMilli(int64(x)).UTC().Format("2006-01-02 15:04:05.000")
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case bool:
		if x {
			return "1"
		}
		return "0"
	}
	return str(v)
}

func numOf(v any) (float64, bool) {
	switch x := v.(type) {
	case tsval:
		return float64(x), true
	case bool:
		if x {
			return 1, true
		}
		return 0, true
	}
	return num(v)
}

// ---- expressions ----

type ex struct {
	kind  byte // n number, s string, f field, c call, b binary operator
	text  string
	num   float64
	op    byte
	args  []*ex
	begin int // offset of the expression in the query text
	end   int // inclusive
}

type exParser struct {
	src  string
	base int // offset of src in the query text
	i    int
}

func (p *exParser) ws() {
	for p.i < len(p.src) && unicode.IsSpace(rune(p.src[p.i])) {
		p.i++
	}
}

func parseEx(src string, base int) (*ex, error) {
	p := &exParser{src: src, base: base}
	e, err := p.cmp()
	if err != nil {
		return nil, err
	}
	p.ws()
	if p.i < len(p.src) {
		return nil, errCannotCompile
	}
	return e, nil
}

// cmp reads a comparison of two sums; it yields true or false.
func (p *exParser) cmp() (*ex, error) {
	l, err := p.add()
	if err != nil {
		return nil, err
	}
	p.ws()
	for _, op := range []string{"<=", ">=", "!=", "==", "<", ">", "="} {
		if strings.HasPrefix(p.src[p.i:], op) {
			p.i += len(op)
			r, err := p.add()
			if err != nil {
				return nil, err
			}
			return &ex{kind: 'k', text: op, args: []*ex{l, r}, begin: l.begin, end: r.end}, nil
		}
	}
	return l, nil
}

func (p *exParser) add() (*ex, error) {
	l, err := p.mul()
	for err == nil {
		p.ws()
		if p.i >= len(p.src) || (p.src[p.i] != '+' && p.src[p.i] != '-') {
			return l, nil
		}
		op := p.src[p.i]
		p.i++
		var r *ex
		if r, err = p.mul(); err == nil {
			l = &ex{kind: 'b', op: op, args: []*ex{l, r}, begin: l.begin, end: r.end}
		}
	}
	return nil, err
}

func (p *exParser) mul() (*ex, error) {
	l, err := p.atom()
	for err == nil {
		p.ws()
		if p.i >= len(p.src) || !strings.ContainsRune("*/%", rune(p.src[p.i])) {
			return l, nil
		}
		op := p.src[p.i]
		p.i++
		var r *ex
		if r, err = p.atom(); err == nil {
			l = &ex{kind: 'b', op: op, args: []*ex{l, r}, begin: l.begin, end: r.end}
		}
	}
	return nil, err
}

func (p *exParser) atom() (*ex, error) {
	p.ws()
	if p.i >= len(p.src) {
		return nil, errCannotCompile
	}
	start := p.i
	mk := func(e *ex) *ex { e.begin, e.end = p.base+start, p.base+p.i-1; return e }
	switch c := p.src[p.i]; {
	case c == '(':
		p.i++
		e, err := p.cmp()
		if err != nil {
			return nil, err
		}
		p.ws()
		if p.i >= len(p.src) || p.src[p.i] != ')' {
			return nil, errCannotCompile
		}
		p.i++
		return e, nil
	case c == '-' && p.i+1 < len(p.src) && unicode.IsDigit(rune(p.src[p.i+1])), unicode.IsDigit(rune(c)):
		if c == '-' {
			p.i++
		}
		for p.i < len(p.src) && (unicode.IsDigit(rune(p.src[p.i])) || p.src[p.i] == '.') {
			p.i++
		}
		f, err := strconv.ParseFloat(p.src[start:p.i], 64)
		if err != nil {
			return nil, errCannotCompile
		}
		return mk(&ex{kind: 'n', num: f, text: p.src[start:p.i]}), nil
	case c == '\'' || c == '"':
		p.i++
		j := strings.IndexByte(p.src[p.i:], c)
		if j < 0 {
			return nil, errCannotCompile
		}
		s := p.src[p.i : p.i+j]
		p.i += j + 1
		return mk(&ex{kind: 's', text: s}), nil
	case c == '`':
		j := strings.IndexByte(p.src[p.i+1:], '`')
		if j < 0 {
			return nil, errCannotCompile
		}
		name := p.src[p.i+1 : p.i+1+j]
		p.i += j + 2
		return mk(&ex{kind: 'f', text: name}), nil
	}
scan:
	for p.i < len(p.src) {
		switch c := p.src[p.i]; {
		case unicode.IsLetter(rune(c)) || unicode.IsDigit(rune(c)) || c == '_' || c == '@' || c == '.':
			p.i++
		case c == '[' && p.i > start: // a list index such as lines[1]
			j := strings.IndexByte(p.src[p.i:], ']')
			if j < 2 || strings.Trim(p.src[p.i+1:p.i+j], "0123456789") != "" {
				break scan
			}
			p.i += j + 1
		case c == '`' && p.i > start && p.src[p.i-1] == '.': // a key with dots, such as doc.`user.id`
			j := strings.IndexByte(p.src[p.i+1:], '`')
			if j < 0 {
				break scan
			}
			p.i += j + 2
		default:
			break scan
		}
	}
	if p.i == start {
		return nil, errCannotCompile
	}
	name := p.src[start:p.i]
	if p.i < len(p.src) && p.src[p.i] == '(' {
		p.i++
		call := &ex{kind: 'c', text: name}
		p.ws()
		if p.i < len(p.src) && p.src[p.i] == ')' {
			p.i++
			return mk(call), nil
		}
		for {
			if lc := strings.ToLower(name); (lc == "bin" && len(call.args) == 0) || (lc == "datefloor" && len(call.args) == 1) { // a period such as 5m or 10 seconds
				j := p.i
				for j < len(p.src) && p.src[j] != ',' && p.src[j] != ')' {
					j++
				}
				call.args = append(call.args, &ex{kind: 's', text: strings.TrimSpace(p.src[p.i:j]), begin: p.base + p.i, end: p.base + j - 1})
				p.i = j
			} else if p.i < len(p.src) && p.src[p.i] == '*' { // count(*)
				p.i++
				call.args = append(call.args, &ex{kind: 'f', text: "*"})
			} else {
				a, err := p.cmp()
				if err != nil {
					return nil, err
				}
				call.args = append(call.args, a)
			}
			p.ws()
			if p.i < len(p.src) && p.src[p.i] == ',' {
				p.i++
				continue
			}
			if p.i < len(p.src) && p.src[p.i] == ')' {
				p.i++
				return mk(call), nil
			}
			return nil, errCannotCompile
		}
	}
	return mk(&ex{kind: 'f', text: name}), nil
}

// ---- rows ----

type rrow struct {
	base  func(string) (any, bool) // the event
	set   map[string]any           // what fields, parse, stats and the like added
	order map[string]int           // stats rows: the position of each value
	id    int64
	ts    int64
}

func (r *rrow) get(name string) (any, bool) {
	if v, ok := r.set[name]; ok {
		return v, v != nil
	}
	var v any
	var ok bool
	if r.base != nil {
		if v, ok = r.base(name); ok {
			return v, true
		}
	}
	// a key or index inside a map or list a field holds, such as doc.items after jsonParse(...) as doc
	segs := pathSegs(name)
	if len(segs) < 2 || segs[0].idx >= 0 {
		return nil, false
	}
	cur, ok := r.set[segs[0].key]
	if !ok && r.base != nil {
		cur, ok = r.base(segs[0].key)
	}
	for _, sg := range segs[1:] {
		if !ok {
			return nil, false
		}
		switch x := cur.(type) {
		case map[string]any:
			if sg.idx >= 0 {
				return nil, false
			}
			cur, ok = x[sg.key]
		case []any:
			if sg.idx < 0 || sg.idx >= len(x) {
				return nil, false
			}
			cur = x[sg.idx]
		default:
			return nil, false
		}
	}
	return cur, ok
}

// pathSeg is one step of a field path: a key, or a list index (idx 0 or more).
type pathSeg struct {
	key string
	idx int
}

// pathSegs splits a path such as doc.order.lines[1].sku or doc.`user.id`.
func pathSegs(name string) []pathSeg {
	var out []pathSeg
	for i := 0; i < len(name); {
		switch {
		case name[i] == '.':
			i++
		case name[i] == '[':
			j := strings.IndexByte(name[i:], ']')
			n, err := strconv.Atoi(name[i+1 : i+max(j, 1)])
			if j < 0 || err != nil {
				return nil
			}
			out = append(out, pathSeg{idx: n})
			i += j + 1
		case name[i] == '`':
			j := strings.IndexByte(name[i+1:], '`')
			if j < 0 {
				return nil
			}
			out = append(out, pathSeg{key: name[i+1 : i+1+j], idx: -1})
			i += j + 2
		default:
			j := strings.IndexAny(name[i:], ".[`")
			if j < 0 {
				j = len(name) - i
			}
			out = append(out, pathSeg{key: name[i : i+j], idx: -1})
			i += j
		}
	}
	return out
}

var aggregates = map[string]bool{"count": true, "sum": true, "avg": true, "min": true, "max": true, "stddev": true, "earliest": true,
	"latest": true, "sortsfirst": true, "sortslast": true, "count_distinct": true, "countdistinct": true, "pct": true}

// eval computes an expression for a row. grp is the group's rows inside stats, nil elsewhere.
func (e *ex) eval(r *rrow, grp []*rrow) (any, bool) {
	switch e.kind {
	case 'n':
		return e.num, true
	case 's':
		return e.text, true
	case 'f':
		return r.get(e.text)
	case 'k':
		l, lok := e.args[0].eval(r, grp)
		rv, rok := e.args[1].eval(r, grp)
		if !lok || !rok {
			return nil, false
		}
		x, xok := numOf(l)
		y, yok := numOf(rv)
		if !xok || !yok {
			ls, rs := fmt.Sprint(l), fmt.Sprint(rv)
			return map[string]bool{"=": ls == rs, "==": ls == rs, "!=": ls != rs}[e.text], e.text == "=" || e.text == "==" || e.text == "!="
		}
		return map[string]bool{"=": x == y, "==": x == y, "!=": x != y, "<": x < y, "<=": x <= y, ">": x > y, ">=": x >= y}[e.text], true
	case 'b':
		l, lok := e.args[0].eval(r, grp)
		rv, rok := e.args[1].eval(r, grp)
		x, xok := numOf(l)
		y, yok := numOf(rv)
		if !lok || !rok || !xok || !yok {
			return nil, false
		}
		switch e.op {
		case '+':
			return x + y, true
		case '-':
			return x - y, true
		case '*':
			return x * y, true
		case '/':
			if y == 0 {
				return nil, false
			}
			return x / y, true
		}
		if y == 0 {
			return nil, false
		}
		return math.Mod(x, y), true
	}
	name := strings.ToLower(e.text)
	if aggregates[name] && grp != nil {
		return aggregate(name, e, grp)
	}
	arg := func(i int) (any, bool) {
		if i >= len(e.args) {
			return nil, false
		}
		return e.args[i].eval(r, grp)
	}
	n := func(i int) (float64, bool) { v, ok := arg(i); f, fok := numOf(v); return f, ok && fok }
	if v, present, known := evalMore(name, e, arg); known {
		return v, present
	}
	switch name {
	case "frommillis":
		f, ok := n(0)
		return tsval(f), ok
	case "tomillis":
		v, ok := arg(0)
		f, fok := numOf(v)
		return f, ok && fok
	case "ispresent":
		_, ok := arg(0)
		return ok, true
	case "abs":
		f, ok := n(0)
		return math.Abs(f), ok
	case "ceil":
		f, ok := n(0)
		return math.Ceil(f), ok
	case "floor":
		f, ok := n(0)
		return math.Floor(f), ok
	case "sqrt":
		f, ok := n(0)
		return math.Sqrt(f), ok
	case "strlen":
		v, ok := arg(0)
		return float64(len([]rune(show(v)))), ok
	case "toupper", "tolower", "trim":
		v, ok := arg(0)
		s := show(v)
		return map[string]string{"toupper": strings.ToUpper(s), "tolower": strings.ToLower(s), "trim": strings.TrimSpace(s)}[name], ok
	case "concat":
		var b strings.Builder
		for i := range e.args {
			v, ok := arg(i)
			if !ok {
				return nil, false
			}
			b.WriteString(show(v))
		}
		return b.String(), true
	case "coalesce":
		for i := range e.args {
			if v, ok := arg(i); ok {
				return v, true
			}
		}
		return nil, false
	case "bin", "datefloor":
		ms, ok := periodMillis(e, r, arg)
		if !ok {
			return nil, false
		}
		at := r.ts
		if name == "datefloor" && len(e.args) == 2 { // a value other than @timestamp
			if v, ok := arg(0); ok {
				if f, ok := numOf(v); ok {
					at = int64(f)
				}
			}
		}
		return tsval(at - ((at%ms)+ms)%ms), true
	}
	return nil, false
}

var periodRe = regexp.MustCompile(`^(\d+)\s*(ms|millisecond|milliseconds|s|m|h|d|w|mo|y|sec|secs|second|seconds|min|mins|minute|minutes|hr|hrs|hour|hours|day|days|week|weeks|month|months|year|years)?$`)

var periodUnits = map[string]int64{"ms": 1, "s": 1000, "sec": 1000, "second": 1000, "seconds": 1000, "m": 60000, "min": 60000, "minute": 60000, "minutes": 60000,
	"h": 3600000, "hour": 3600000, "hours": 3600000, "d": 86400000, "day": 86400000, "days": 86400000, "w": 604800000,
	"millisecond": 1, "milliseconds": 1, "secs": 1000, "mins": 60000, "hr": 3600000, "hrs": 3600000, "week": 604800000, "weeks": 604800000}

// periodMillis reads the period of bin(period) or datefloor(@timestamp, period).
func periodMillis(e *ex, r *rrow, arg func(int) (any, bool)) (int64, bool) {
	i := len(e.args) - 1
	if i < 0 {
		return 0, false
	}
	text := e.args[i].text
	if e.args[i].kind == 'n' {
		text = strconv.FormatFloat(e.args[i].num, 'f', -1, 64) + "s"
	}
	m := periodRe.FindStringSubmatch(strings.ToLower(text))
	if m == nil {
		return 0, false
	}
	n, _ := strconv.ParseInt(m[1], 10, 64)
	unit := periodUnits[cmp.Or(m[2], "s")]
	if unit == 0 || n == 0 {
		return 0, false
	}
	return n * unit, true
}

func aggregate(name string, e *ex, grp []*rrow) (any, bool) {
	if name == "count" && (len(e.args) == 0 || e.args[0].kind == 'f' && e.args[0].text == "*") {
		return float64(len(grp)), true
	}
	type val struct {
		v  any
		ts int64
	}
	var vals []val
	for _, r := range grp {
		if v, ok := e.args[0].eval(r, nil); ok {
			vals = append(vals, val{v, r.ts})
		}
	}
	nums := func() []float64 {
		var out []float64
		for _, x := range vals {
			if f, ok := numOf(x.v); ok {
				out = append(out, f)
			}
		}
		return out
	}
	switch name {
	case "count":
		return float64(len(vals)), true
	case "count_distinct", "countdistinct":
		seen := map[string]bool{}
		for _, x := range vals {
			seen[show(x.v)] = true
		}
		return float64(len(seen)), true
	case "sum", "avg", "stddev", "min", "max", "pct":
		ns := nums()
		if len(ns) == 0 {
			return nil, false
		}
		sum := 0.0
		for _, f := range ns {
			sum += f
		}
		mean := sum / float64(len(ns))
		switch name {
		case "sum":
			return sum, true
		case "avg":
			return mean, true
		case "min":
			return slices.Min(ns), true
		case "max":
			return slices.Max(ns), true
		case "stddev":
			ss := 0.0
			for _, f := range ns {
				ss += (f - mean) * (f - mean)
			}
			return math.Sqrt(ss / float64(len(ns))), true
		}
		p, _ := numOf(e.args[1].text) // pct: nearest rank, as the percent of the sorted values
		slices.Sort(ns)
		return ns[max(0, int(math.Ceil(p/100*float64(len(ns))))-1)], true
	case "earliest", "latest":
		if len(vals) == 0 {
			return nil, false
		}
		best := vals[0]
		for _, x := range vals[1:] {
			if name == "earliest" && x.ts < best.ts || name == "latest" && x.ts >= best.ts {
				best = x
			}
		}
		return best.v, true
	case "sortsfirst", "sortslast":
		if len(vals) == 0 {
			return nil, false
		}
		best := vals[0].v
		for _, x := range vals[1:] {
			c := naturalCmp(show(x.v), show(best))
			if name == "sortsfirst" && c < 0 || name == "sortslast" && c > 0 {
				best = x.v
			}
		}
		return best, true
	}
	return nil, false
}

// naturalCmp is the order of sortsFirst and sortsLast: text before all-digit strings, and inside a
// string digit runs compare by length, then value, and other runs by characters.
func naturalCmp(a, b string) int {
	allDigits := func(s string) bool { return s != "" && strings.Trim(s, "0123456789") == "" }
	if da, db := allDigits(a), allDigits(b); da != db {
		if da {
			return 1
		}
		return -1
	}
	chunks := regexp.MustCompile(`\d+|\D+`)
	ca, cb := chunks.FindAllString(a, -1), chunks.FindAllString(b, -1)
	for i := 0; i < len(ca) && i < len(cb); i++ {
		x, y := ca[i], cb[i]
		xd, yd := allDigits(x), allDigits(y)
		var c int
		switch {
		case xd && yd:
			x, y = strings.TrimLeft(x, "0"), strings.TrimLeft(y, "0")
			c = cmp.Or(cmp.Compare(len(x), len(y)), strings.Compare(x, y))
		case xd != yd:
			c = 1 // digit runs sort before text runs
			if xd {
				c = -1
			}
		default:
			c = strings.Compare(x, y)
		}
		if c != 0 {
			return c
		}
	}
	return cmp.Compare(len(ca), len(cb))
}

// compareVals orders values as Insights sorts them: numbers by value, text in natural order (see naturalCmp).
func compareVals(a, b any) int {
	if x, ok := numOf(a); ok {
		if y, ok := numOf(b); ok {
			return cmp.Compare(x, y)
		}
	}
	return naturalCmp(show(a), show(b))
}

// ---- the query ----

type stage struct {
	verb   string
	exprs  []*ex // fields, stats aggregates
	names  []string
	by     []*ex // stats grouping
	byName []string
	filter *node
	keys   []sortKey
	limit  int
	parse  *parseSpec
	list   []string // dedup fields, display names, unnest
	into   string
	lookup *lookupSpec
}

type sortKey struct {
	name string
	desc bool
}

type parseSpec struct {
	src   string
	re    *regexp.Regexp
	names []string // for a glob: the field of each *
	glob  bool
}

type lookupSpec struct {
	table, match, field string
	out                 []string
}

type insights struct {
	stages []*stage
	shown  []string // fields the result lists; nil means the defaults
	limit  int
}

// splitTop splits text at sep outside quotes, regexes and brackets.
// startsRegex tells a /regex/ from a division: before is the command text up to the slash.
func startsRegex(before string) bool {
	b := strings.ToLower(strings.TrimSpace(before))
	return strings.HasPrefix(b, "parse") || strings.HasSuffix(b, "like") || strings.HasSuffix(b, "=~") || strings.HasSuffix(b, "(") || strings.HasSuffix(b, ",") || strings.HasSuffix(b, "[")
}

func splitTop(q string, sep byte) []string {
	var parts []string
	var quote byte
	depth, start := 0, 0
	for i := 0; i < len(q); i++ {
		switch c := q[i]; {
		case quote != 0 && c == '\\':
			i++
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'' || c == '`' || c == '/' && sep == '|' && startsRegex(q[start:i]):
			quote = c
		case c == '(' || c == '[':
			depth++
		case c == ')' || c == ']':
			depth--
		case c == sep && depth == 0:
			parts = append(parts, q[start:i])
			start = i + 1
		}
	}
	return append(parts, q[start:])
}

// splitBy cuts a stats command at its top-level "by".
func splitBy(rest string) (aggs, by string, hasBy bool) {
	var quote byte
	depth := 0
	for i := 0; i < len(rest); i++ {
		switch c := rest[i]; {
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case c == '(':
			depth++
		case c == ')':
			depth--
		case depth == 0 && i > 0 && unicode.IsSpace(rune(rest[i-1])) && len(rest) >= i+3 && strings.EqualFold(rest[i:i+2], "by") && unicode.IsSpace(rune(rest[i+2])):
			return rest[:i], rest[i+2:], true
		}
	}
	return rest, "", false
}

// exprList parses "expr [as alias], ..." into expressions and their column names. at is the offset
// of text in the query.
// hasAggregate tells whether an expression calls an aggregate function such as latest or count.
// leaves lists the comparisons of a parsed filter.
func leaves(n *node) []*node {
	if len(n.kids) == 0 {
		return []*node{n}
	}
	return slices.Concat(leaves(n.kids[0]), leaves(n.kids[len(n.kids)-1]))
}

func hasAggregate(e *ex) bool {
	if e.kind == 'c' && aggregates[strings.ToLower(e.text)] {
		return true
	}
	return slices.ContainsFunc(e.args, hasAggregate)
}

func exprList(text string, at int) ([]*ex, []string, error) {
	var es []*ex
	var names []string
	off := 0
	for _, part := range splitTop(text, ',') {
		src, alias := part, ""
		if m := regexp.MustCompile(`(?is)^(.*\S)\s+as\s+(\S+)\s*$`).FindStringSubmatch(part); m != nil {
			src, alias = m[1], m[2]
		}
		lead := len(src) - len(strings.TrimLeft(src, " \t\r\n"))
		e, err := parseEx(strings.TrimSpace(src), at+off+lead)
		if err != nil {
			return nil, nil, err
		}
		if err := checkCalls(e); err != nil {
			return nil, nil, err
		}
		if alias != "" {
			e.end = at + off + len(strings.TrimRight(part, " \t\r\n")) - 1 // the span runs on through "as alias"
		}
		es = append(es, e)
		shown := strings.TrimSpace(src)
		if e.kind == 'f' && strings.HasPrefix(shown, "`") { // `odd name` is shown without its backticks
			shown = e.text
		}
		names = append(names, cmp.Or(alias, shown))
		off += len(part) + 1
	}
	return es, names, nil
}

func parseQuery(q string) (*insights, error) {
	if err := checkSyntax(q); err != nil {
		return nil, err
	}
	out := &insights{}
	pos := 0
	var stats, statsCount int
	for _, cmd := range splitTop(q, '|') {
		at := pos
		pos += len(cmd) + 1
		trim := strings.TrimLeft(cmd, " \t\r\n")
		at += len(cmd) - len(trim)
		cmd = strings.TrimSpace(trim)
		i := strings.IndexAny(cmd, " \t\r\n")
		if i < 0 {
			i = len(cmd)
		}
		verb, rest := strings.ToLower(cmd[:i]), strings.TrimSpace(cmd[i:])
		restAt := at + i + (len(cmd[i:]) - len(strings.TrimLeft(cmd[i:], " \t\r\n")))
		st := &stage{verb: verb}
		switch verb {
		case "":
			continue
		case "fields", "display":
			if rest == "" {
				return nil, &qerr{msg: "Expression is invalid", span: true, begin: at, end: at + len(cmd) - 1}
			}
			es, names, err := exprList(rest, restAt)
			if err != nil {
				return nil, inCommand(err, at, cmd)
			}
			for _, e := range es {
				if hasAggregate(e) {
					return nil, &qerr{msg: "No aggregation function expression allowed: " + strings.Join(strings.Fields(cmd), ""), span: true, begin: at, end: at + len(cmd) - 1}
				}
			}
			st.exprs, st.names = es, names
			if verb == "display" {
				out.shown = names
			} else {
				out.shown = append(out.shown, names...)
			}
		case "filter", "filterindex":
			n, err := parseExpr(rest, false)
			if err != nil {
				return nil, err
			}
			for _, f := range leaves(n) { // a call in a condition
				if strings.Contains(f.field, "(") {
					if e, err := parseEx(f.field, 0); err == nil {
						if err := checkCalls(e); err != nil {
							return nil, inCommand(err, at, cmd)
						}
					}
				}
			}
			if verb == "filterindex" { // only a plain field compared with = or in, joined by and
				for _, f := range leaves(n) {
					if strings.Contains(f.field, "(") || !slices.Contains([]string{"=", "in"}, f.op) {
						return nil, errCannotCompile
					}
				}
				st.verb = "filter"
			}
			st.filter = n
		case "sort":
			for _, k := range splitTop(rest, ',') {
				f := strings.Fields(k)
				if len(f) == 0 {
					return nil, errors.New("sort needs a field")
				}
				st.keys = append(st.keys, sortKey{f[0], len(f) > 1 && strings.EqualFold(f[1], "desc")})
			}
		case "limit":
			n, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(strings.ToLower(rest), "any"))) // limit any N: any N matches
			if err != nil || n < 1 {
				return nil, fmt.Errorf("invalid limit %q", rest)
			}
			if n > 100000 {
				return nil, &qerr{msg: fmt.Sprintf("Row limit exceeded. Specified: %d. Maximum: 100000", n), span: true, begin: at, end: at + len(cmd) - 1}
			}
			st.limit = n
		case "dedup":
			for _, f := range strings.Split(rest, ",") {
				if f = strings.TrimSpace(f); f != "" {
					st.list = append(st.list, f)
				}
			}
			if len(st.list) == 0 {
				return nil, errCannotCompile
			}
		case "stats":
			stats++
			statsCount = len(out.stages) + 1
			aggs, by, hasBy := splitBy(rest)
			es, names, err := exprList(aggs, restAt)
			if err != nil {
				return nil, inCommand(err, at, cmd)
			}
			for _, e := range es {
				if err := checkAggregates(e); err != nil {
					return nil, err
				}
			}
			st.exprs, st.names = es, names
			if hasBy {
				byAt := restAt + len(aggs) + 2
				if st.by, st.byName, err = exprList(by, byAt); err != nil {
					return nil, inCommand(err, at, cmd)
				}
				for _, b := range st.by {
					if b.kind == 'c' && strings.EqualFold(b.text, "bin") && len(b.args) == 1 {
						if err := checkBin(b.args[0].text); err != nil {
							return nil, err
						}
					}
				}
			}
			out.shown = nil
		case "parse":
			ps, err := parseParse(rest)
			if err != nil {
				return nil, err
			}
			st.parse = ps
			out.shown = append(out.shown, ps.names...) // without fields, only what parse made is listed
		case "unnest":
			f := strings.Fields(rest)
			if len(f) != 3 || !strings.EqualFold(f[1], "into") {
				return nil, &qerr{msg: "unexpected symbol found <EOF>", line: 1, col: len(q)}
			}
			st.list, st.into = []string{f[0]}, f[2]
			out.shown = append(out.shown, f[2])
		case "lookup":
			m := regexp.MustCompile(`(?is)^(\S+)\s+(\S+)(?:\s+as\s+(\S+))?\s+output\s+(.+)$`).FindStringSubmatch(rest)
			if m == nil {
				return nil, errCannotCompile
			}
			st.lookup = &lookupSpec{table: m[1], match: m[2], field: cmp.Or(m[3], m[2])}
			for _, o := range strings.Split(m[4], ",") {
				st.lookup.out = append(st.lookup.out, strings.TrimSpace(o))
			}
		case "diff", "anomaly": // both read the output of pattern, which pogi does not run
			if !slices.ContainsFunc(out.stages, func(o *stage) bool { return o.verb == "pattern" }) {
				return nil, compileErr("%s compilation Failed : %s operation has to be used after Pattern", strings.ToUpper(verb[:1])+verb[1:], strings.ToUpper(verb[:1])+verb[1:])
			}
			return nil, fmt.Errorf("pogi runs the fields, filter, sort, limit, dedup, display, parse, stats, unnest and lookup commands, not %q", verb)
		default:
			return nil, fmt.Errorf("pogi runs the fields, filter, sort, limit, dedup, display, parse, stats, unnest and lookup commands, not %q", verb)
		}
		out.stages = append(out.stages, st)
	}
	if stats > 10 {
		return nil, compileErr("Maximum 10 stats commands are allowed")
	}
	if stats > 0 {
		for _, st := range out.stages[:statsCount] { // dedup is reported before a misplaced sort or limit
			if st.verb == "dedup" {
				return nil, compileErr("Dedup cannot be used before stats")
			}
		}
		for i, st := range out.stages[:statsCount] {
			switch st.verb {
			case "sort", "limit":
				return nil, compileErr("sort or limit must be used after last stats command")
			case "dedup":
				return nil, compileErr("Dedup cannot be used before stats")
			}
			_ = i
		}
	}
	return out, nil
}

// checkAggregates refuses the argument counts and values AWS refuses.
func checkAggregates(e *ex) error {
	if e.kind == 'b' {
		for _, a := range e.args {
			if err := checkAggregates(a); err != nil {
				return err
			}
		}
		return nil
	}
	if e.kind != 'c' {
		return nil
	}
	switch name := strings.ToLower(e.text); {
	case name == "stddev" && len(e.args) > 1:
		return &qerr{msg: "Too Many Arguments", span: true, begin: e.begin, end: e.end}
	case (name == "earliest" || name == "latest" || name == "sortsfirst" || name == "sortslast" || name == "stddev") && len(e.args) == 0:
		return errCannotCompile
	case name == "pct":
		if len(e.args) != 2 {
			return errCannotCompile
		}
		if p, ok := numOf(e.args[1].text); !ok || p < 0 || p > 100 {
			return &qerr{msg: fmt.Sprintf("Expression is invalid: %sL", e.args[1].text), span: true, begin: e.args[1].begin, end: e.args[1].end}
		}
	}
	for _, a := range e.args {
		if err := checkAggregates(a); err != nil {
			return err
		}
	}
	return nil
}

func checkBin(text string) error {
	m := periodRe.FindStringSubmatch(strings.ToLower(text))
	if m == nil {
		return errCannotCompile
	}
	n, _ := strconv.ParseInt(m[1], 10, 64)
	if m[2] == "ms" && n > 1000 {
		return compileErr("Invalid bin(%s): value exceeds the maximum for ms (1000). Use bin(%ds) instead.", text, n/1000)
	}
	return nil
}

// parseParse reads: parse [field] "glob with *" as a, b   or   parse [field] /regex with (?<name>..)/
func parseParse(rest string) (*parseSpec, error) {
	ps := &parseSpec{src: "@message"}
	if rest != "" && rest[0] != '"' && rest[0] != '\'' && rest[0] != '/' {
		i := strings.IndexAny(rest, " \t")
		if i < 0 {
			return nil, errCannotCompile
		}
		ps.src, rest = rest[:i], strings.TrimSpace(rest[i:])
	}
	if rest == "" {
		return nil, errCannotCompile
	}
	q := rest[0]
	end := strings.LastIndexByte(rest, q)
	if (q != '"' && q != '\'' && q != '/') || end < 1 {
		return nil, errCannotCompile
	}
	pat, tail := rest[1:end], strings.TrimSpace(rest[end+1:])
	if q == '/' {
		re, err := regexp.Compile(strings.ReplaceAll(pat, "(?<", "(?P<"))
		if err != nil {
			return nil, errCannotCompile
		}
		for _, n := range re.SubexpNames() {
			if n != "" {
				ps.names = append(ps.names, n)
			}
		}
		if len(ps.names) == 0 {
			return nil, errCannotCompile
		}
		ps.re = re
		return ps, nil
	}
	m := regexp.MustCompile(`(?is)^as\s+(.+)$`).FindStringSubmatch(tail)
	if m == nil {
		return nil, errCannotCompile
	}
	for _, n := range strings.Split(m[1], ",") {
		ps.names = append(ps.names, strings.TrimSpace(n))
	}
	if strings.Count(pat, "*") != len(ps.names) {
		return nil, errCannotCompile
	}
	parts := strings.Split(pat, "*")
	for i, p := range parts {
		parts[i] = regexp.QuoteMeta(p)
	}
	ps.glob = true
	re := strings.Join(parts, "(.*?)")
	if strings.HasSuffix(pat, "*") {
		re = strings.TrimSuffix(re, "(.*?)") + "(.*)" // a final * takes the rest of the line
	}
	ps.re = regexp.MustCompile("(?s)" + re)
	return ps, nil
}

// extract runs a parse over one row, adding the named values that matched.
func (ps *parseSpec) extract(r *rrow) {
	v, ok := r.get(ps.src)
	if !ok {
		return
	}
	m := ps.re.FindStringSubmatch(show(v))
	if m == nil {
		return
	}
	if ps.glob {
		for i, n := range ps.names {
			r.set[n] = m[i+1]
		}
		return
	}
	for i, n := range ps.re.SubexpNames() {
		if n != "" && m[i] != "" {
			r.set[n] = m[i]
		}
	}
}

// fields resolves Insights fields of one event: @-fields, then JSON keys of the message.
func fields(g *Group, stream string, e event) func(string) (any, bool) {
	var doc, made any
	parsed := false
	return func(name string) (any, bool) {
		switch name {
		case "@timestamp":
			return float64(e.T), true
		case "@ingestionTime":
			return float64(e.In), true
		case "@message":
			return e.M, true
		case "@logStream":
			return stream, true
		case "@log":
			return g.Account + ":" + g.Name, true
		}
		if !parsed {
			parsed = true
			_ = json.Unmarshal([]byte(e.M), &doc)
			if e.X != "" {
				_ = json.Unmarshal([]byte(e.X), &made)
			}
		}
		if made != nil { // a transformed event is read from what the transformer made, not from the raw message
			return lookup(made, name)
		}
		return lookup(doc, name)
	}
}

type resultField struct {
	Field string `json:"field"`
	Value string `json:"value"`
}

type queryStats struct {
	RecordsMatched float64 `json:"recordsMatched"`
	RecordsScanned float64 `json:"recordsScanned"`
	BytesScanned   float64 `json:"bytesScanned"`
}

// run executes the query over events in [start, end] (epoch millis). Lock held.
func (q *insights) run(groups []*Group, start, end int64, limit int, tables map[string]*Lookup) ([][]resultField, queryStats) {
	var rows []*rrow
	var st queryStats
	for _, g := range groups {
		for _, name := range core.SortedKeys(g.Streams) {
			for _, e := range g.Streams[name].Events {
				if e.T < start || e.T > end {
					continue
				}
				st.RecordsScanned++
				st.BytesScanned += float64(len(e.M))
				rows = append(rows, &rrow{base: fields(g, name, e), set: map[string]any{}, id: e.ID, ts: e.T})
			}
		}
	}
	st.RecordsMatched = st.RecordsScanned
	slices.SortStableFunc(rows, func(a, b *rrow) int { return cmp.Compare(b.ts, a.ts) }) // newest first
	aggregated := false
	for _, s := range q.stages {
		rows = s.apply(rows, tables, &aggregated)
		if s.verb == "filter" {
			st.RecordsMatched = float64(len(rows))
		}
	}
	if q.limit > 0 {
		limit = min(limit, q.limit)
	}
	rows = rows[:min(len(rows), limit)]
	shown := q.shown
	if shown == nil {
		shown = []string{"@timestamp", "@message", "@logStream", "@log"}
	}
	out := make([][]resultField, len(rows))
	for i, r := range rows {
		if aggregated {
			for _, k := range r.keys() {
				out[i] = append(out[i], resultField{k, show(r.set[k])})
			}
			continue
		}
		for _, f := range shown {
			if v, ok := r.get(f); ok {
				if x, isNum := v.(float64); isNum && (f == "@timestamp" || f == "@ingestionTime") {
					v = tsval(int64(x))
				}
				out[i] = append(out[i], resultField{f, show(v)})
			}
		}
		out[i] = append(out[i], resultField{"@ptr", strconv.FormatInt(r.id, 10)})
	}
	return out, st
}

// keys lists the values of a stats row in the order they were set.
func (r *rrow) keys() []string {
	ks := make([]string, 0, len(r.set))
	for k := range r.set {
		ks = append(ks, k)
	}
	slices.SortFunc(ks, func(a, b string) int { return cmp.Compare(r.order[a], r.order[b]) })
	return ks
}

// apply runs one command over the rows.
func (s *stage) apply(rows []*rrow, tables map[string]*Lookup, aggregated *bool) []*rrow {
	switch s.verb {
	case "fields", "display":
		for _, r := range rows {
			for i, e := range s.exprs {
				if e.kind == 'f' && e.text == s.names[i] {
					continue
				}
				if v, ok := e.eval(r, nil); ok {
					r.set[s.names[i]] = v
				}
			}
		}
	case "filter":
		rows = slices.DeleteFunc(rows, func(r *rrow) bool {
			return !s.filter.eval(func(name string) (any, bool) {
				if strings.Contains(name, "(") { // a function call in the filter
					if e, err := parseEx(name, 0); err == nil {
						return e.eval(r, nil)
					}
					return nil, false
				}
				return r.get(name)
			})
		})
	case "sort":
		slices.SortStableFunc(rows, func(a, b *rrow) int {
			for _, k := range s.keys {
				x, xok := a.get(k.name)
				y, yok := b.get(k.name)
				c := 0
				switch {
				case !xok && !yok:
				case !xok:
					c = 1 // rows without the field go last either way
					if k.desc {
						c = -1
					}
				case !yok:
					c = -1
					if k.desc {
						c = 1
					}
				default:
					c = compareVals(x, y)
				}
				if c != 0 {
					if k.desc {
						return -c
					}
					return c
				}
			}
			return 0
		})
	case "limit":
		rows = rows[:min(len(rows), s.limit)]
	case "dedup":
		seen := map[string]bool{}
		rows = slices.DeleteFunc(rows, func(r *rrow) bool {
			var key strings.Builder
			for _, f := range s.list {
				v, ok := r.get(f)
				if !ok {
					return false // an event without the key is always kept
				}
				key.WriteString(show(v) + "\x00")
			}
			if seen[key.String()] {
				return true
			}
			seen[key.String()] = true
			return false
		})
	case "parse":
		for _, r := range rows {
			s.parse.extract(r)
		}
	case "unnest":
		var out []*rrow
		for _, r := range rows {
			v, ok := r.get(s.list[0])
			l, isList := v.([]any)
			if ok && !isList { // a map or a string counts as a list of one
				l = []any{v}
			} else if len(l) == 0 {
				out = append(out, r)
				continue
			}
			for _, el := range l {
				c := &rrow{base: r.base, set: maps.Clone(r.set), id: r.id, ts: r.ts}
				c.set[s.into] = el
				out = append(out, c)
			}
		}
		rows = out
	case "lookup":
		if l := tables[s.lookup.table]; l != nil {
			recs, _ := csv.NewReader(strings.NewReader(l.Body)).ReadAll()
			if len(recs) > 0 {
				col := slices.Index(recs[0], s.lookup.match)
				for _, r := range rows {
					v, ok := r.get(s.lookup.field)
					if !ok || col < 0 {
						continue
					}
					for _, rec := range recs[1:] {
						if col < len(rec) && rec[col] == show(v) {
							for _, o := range s.lookup.out {
								if i := slices.Index(recs[0], o); i >= 0 && i < len(rec) {
									r.set[o] = rec[i]
								}
							}
							break
						}
					}
				}
			}
		}
	case "stats":
		rows = s.stats(rows)
		*aggregated = true
	}
	return rows
}

// stats makes one row per group of rows with the same values of the by expressions. A row without a
// value for one of them groups with the rows that lack it and carries no such key.
func (s *stage) stats(rows []*rrow) []*rrow {
	type group struct {
		rows []*rrow
		keys []any
		ok   []bool
	}
	var order []string
	groups := map[string]*group{}
	for _, r := range rows {
		var key strings.Builder
		g := &group{}
		for _, b := range s.by {
			v, ok := b.eval(r, nil)
			g.keys, g.ok = append(g.keys, v), append(g.ok, ok)
			if ok {
				key.WriteString("v" + show(v))
			} else {
				key.WriteString("-")
			}
			key.WriteByte(0)
		}
		if old := groups[key.String()]; old != nil {
			old.rows = append(old.rows, r)
			continue
		}
		g.rows = []*rrow{r}
		groups[key.String()] = g
		order = append(order, key.String())
	}
	var out []*rrow
	for _, k := range order {
		g := groups[k]
		row := &rrow{set: map[string]any{}, order: map[string]int{}, ts: g.rows[0].ts, id: g.rows[0].id}
		add := func(name string, v any) {
			row.set[name] = v
			row.order[name] = len(row.order)
		}
		for i, name := range s.byName {
			if g.ok[i] {
				add(name, g.keys[i])
			}
		}
		for i, e := range s.exprs {
			if v, ok := e.eval(g.rows[0], g.rows); ok {
				add(s.names[i], v)
			}
		}
		out = append(out, row)
	}
	return out
}
