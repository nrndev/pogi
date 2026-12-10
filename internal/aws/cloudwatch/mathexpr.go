package cloudwatch

import (
	"fmt"
	"math"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// Metric math: a small parser and evaluator for the expressions GetMetricData and math alarms take. It
// evaluates as it parses. A value is a number, one series, or a list of series (an array, METRICS() or SEARCH()).

// mser is one time series: points keyed by bucket start (epoch seconds, or the window index in an alarm).
type mser struct {
	label  string
	pts    map[int64]float64
	period int64
	prop   map[string]string // what ${PROP('...')} reads: Dim.<name>, MetricName, Namespace, Stat, Period, Region, AccountId
}

type mval struct {
	num    float64
	isNum  bool
	list   []*mser
	isList bool // the series are separate results, not one series
	fill0  bool // an explicit [a, b] array: a missing point counts as 0 when the series are combined
}

type mathErr string

func (e mathErr) Error() string { return string(e) }

// menv is what an expression can see.
type menv struct {
	vals    map[string]mval // id → result, filled as queries are evaluated
	order   []string        // ids of the MetricStat queries, in request order
	exprs   map[string]string
	busy    map[string]bool
	stack   []string
	grid    func(period int64) []int64 // the bucket keys of the window; nil when there is none
	search  func(schema, stat string, period int64) []*mser
	dropped bool // a non-finite result was dropped
}

type mtok struct {
	kind byte // 'n' number, 'i' identifier, 's' string, 'o' operator, 0 end
	s    string
	n    float64
}

type mparser struct {
	env  *menv
	toks []mtok
	pos  int
}

func mathScan(src string) ([]mtok, error) {
	var out []mtok
	for i := 0; i < len(src); {
		c := rune(src[i])
		switch {
		case unicode.IsSpace(c):
			i++
		case unicode.IsDigit(c) || c == '.' && i+1 < len(src) && unicode.IsDigit(rune(src[i+1])):
			j := i
			for j < len(src) && (unicode.IsDigit(rune(src[j])) || src[j] == '.' || (src[j] == 'e' || src[j] == 'E') && j+1 < len(src) && (unicode.IsDigit(rune(src[j+1])) || src[j+1] == '-' || src[j+1] == '+')) {
				if src[j] == 'e' || src[j] == 'E' {
					j++
				}
				j++
			}
			n, err := strconv.ParseFloat(src[i:j], 64)
			if err != nil {
				return nil, mathErr("Invalid syntax")
			}
			out = append(out, mtok{'n', src[i:j], n})
			i = j
		case unicode.IsLetter(c) || c == '_':
			j := i
			for j < len(src) && (unicode.IsLetter(rune(src[j])) || unicode.IsDigit(rune(src[j])) || src[j] == '_') {
				j++
			}
			out = append(out, mtok{'i', src[i:j], 0})
			i = j
		case c == '\'' || c == '"':
			j := strings.IndexByte(src[i+1:], byte(c))
			if j < 0 {
				return nil, mathErr("Invalid syntax")
			}
			out = append(out, mtok{'s', src[i+1 : i+1+j], 0})
			i += j + 2
		default:
			two := ""
			if i+1 < len(src) {
				two = src[i : i+2]
			}
			switch {
			case two == "<=" || two == ">=" || two == "==" || two == "!=" || two == "&&" || two == "||":
				out = append(out, mtok{'o', two, 0})
				i += 2
			case strings.ContainsRune("+-*/^()[],<>!", c):
				out = append(out, mtok{'o', string(c), 0})
				i++
			default:
				return nil, mathErr("Invalid syntax")
			}
		}
	}
	return append(out, mtok{}), nil
}

func (p *mparser) peek() mtok { return p.toks[p.pos] }
func (p *mparser) next() mtok { t := p.toks[p.pos]; p.pos++; return t }
func (p *mparser) op(s string) bool {
	if t := p.peek(); t.kind == 'o' && t.s == s {
		p.pos++
		return true
	}
	return false
}
func (p *mparser) word(s string) bool {
	if t := p.peek(); t.kind == 'i' && strings.EqualFold(t.s, s) {
		p.pos++
		return true
	}
	return false
}

// evalMath evaluates one expression; the whole text must parse.
func (e *menv) evalMath(src string) (mval, error) {
	toks, err := mathScan(src)
	if err != nil {
		return mval{}, err
	}
	p := &mparser{env: e, toks: toks}
	v, err := p.or()
	if err != nil {
		return v, err
	}
	if p.peek().kind != 0 {
		return v, mathErr("Invalid syntax")
	}
	return v, nil
}

func (p *mparser) or() (mval, error) {
	l, err := p.and()
	for err == nil && (p.op("||") || p.word("OR")) {
		var r mval
		if r, err = p.and(); err == nil {
			l, err = p.env.binop("||", l, r)
		}
	}
	return l, err
}

func (p *mparser) and() (mval, error) {
	l, err := p.cmp()
	for err == nil && (p.op("&&") || p.word("AND")) {
		var r mval
		if r, err = p.cmp(); err == nil {
			l, err = p.env.binop("&&", l, r)
		}
	}
	return l, err
}

func (p *mparser) cmp() (mval, error) {
	l, err := p.sum()
	for err == nil {
		op := ""
		for _, o := range []string{"<=", ">=", "==", "!=", "<", ">"} {
			if p.op(o) {
				op = o
				break
			}
		}
		if op == "" {
			break
		}
		var r mval
		if r, err = p.sum(); err == nil {
			l, err = p.env.binop(op, l, r)
		}
	}
	return l, err
}

func (p *mparser) sum() (mval, error) {
	l, err := p.prod()
	for err == nil {
		op := ""
		for _, o := range []string{"+", "-"} {
			if p.op(o) {
				op = o
				break
			}
		}
		if op == "" {
			break
		}
		var r mval
		if r, err = p.prod(); err == nil {
			l, err = p.env.binop(op, l, r)
		}
	}
	return l, err
}

func (p *mparser) prod() (mval, error) {
	l, err := p.unary()
	for err == nil {
		op := ""
		for _, o := range []string{"*", "/"} {
			if p.op(o) {
				op = o
				break
			}
		}
		if op == "" {
			break
		}
		var r mval
		if r, err = p.unary(); err == nil {
			l, err = p.env.binop(op, l, r)
		}
	}
	return l, err
}

func (p *mparser) unary() (mval, error) {
	switch {
	case p.op("-"):
		v, err := p.unary()
		if err != nil {
			return v, err
		}
		return p.env.binop("-", mval{isNum: true}, v)
	case p.op("!") || p.word("NOT"):
		v, err := p.unary()
		if err != nil {
			return v, err
		}
		return p.env.binop("==", v, mval{isNum: true})
	}
	return p.power()
}

func (p *mparser) power() (mval, error) {
	l, err := p.primary()
	if err == nil && p.op("^") {
		var r mval
		if r, err = p.unary(); err == nil {
			l, err = p.env.binop("^", l, r)
		}
	}
	return l, err
}

// keywords are the bare words a function may take as an argument.
var keywords = map[string]bool{"REPEAT": true, "LINEAR": true, "ASC": true, "DESC": true, "SUM": true, "AVG": true, "MIN": true, "MAX": true, "STDDEV": true}

func (p *mparser) primary() (mval, error) {
	t := p.next()
	switch {
	case t.kind == 'n':
		return mval{num: t.n, isNum: true}, nil
	case t.kind == 's':
		return mval{}, mathErr("Invalid syntax")
	case t.kind == 'o' && t.s == "(":
		v, err := p.or()
		if err != nil || !p.op(")") {
			return v, orSyntax(err)
		}
		return v, nil
	case t.kind == 'o' && t.s == "[":
		var all []*mser
		for {
			v, err := p.or()
			if err != nil {
				return v, err
			}
			if v.isNum {
				return v, mathErr("Invalid syntax")
			}
			all = append(all, v.list...)
			if p.op("]") {
				return mval{list: all, isList: true, fill0: true}, nil
			}
			if !p.op(",") {
				return v, mathErr("Invalid syntax")
			}
		}
	case t.kind == 'i' && p.peek().kind == 'o' && p.peek().s == "(":
		p.pos++
		return p.call(strings.ToUpper(t.s))
	case t.kind == 'i':
		return p.env.ref(t.s)
	}
	return mval{}, mathErr("Invalid syntax")
}

func orSyntax(err error) error {
	if err != nil {
		return err
	}
	return mathErr("Invalid syntax")
}

// ref reads the result of another query, evaluating it first when it is an expression.
func (e *menv) ref(id string) (mval, error) {
	if v, ok := e.vals[id]; ok {
		return v, nil
	}
	if src, ok := e.exprs[id]; ok {
		if e.busy[id] {
			cycle := append(slices.Clone(e.stack[slices.Index(e.stack, id):]), id)
			return mval{}, mathErr("Circular dependency between expressions: " + strings.Join(cycle, " -> "))
		}
		e.busy[id] = true
		e.stack = append(e.stack, id)
		v, err := e.evalMath(src)
		e.stack = e.stack[:len(e.stack)-1]
		delete(e.busy, id)
		if err != nil {
			return v, err
		}
		if v.isNum {
			return v, nil
		}
		e.vals[id] = v
		return v, nil
	}
	if keywords[id] {
		return mval{}, mathErr("Invalid syntax")
	}
	return mval{}, mathErr(fmt.Sprintf("ID '%s' not found", id))
}

// args parses the arguments of a call up to ")". A bare keyword (DESC, REPEAT...) comes back as its text.
func (p *mparser) args() ([]mval, []string, error) {
	var vs []mval
	var words []string
	if p.op(")") {
		return vs, words, nil
	}
	for {
		w := ""
		if t := p.peek(); t.kind == 'i' && keywords[strings.ToUpper(t.s)] && p.toks[p.pos+1].kind == 'o' && (p.toks[p.pos+1].s == "," || p.toks[p.pos+1].s == ")") {
			if _, isID := p.env.vals[t.s]; !isID && p.env.exprs[t.s] == "" {
				w = strings.ToUpper(t.s)
				p.pos++
			}
		}
		if w == "" {
			if t := p.peek(); t.kind == 's' {
				w = "'" + t.s
				p.pos++
			}
		}
		if w != "" {
			vs, words = append(vs, mval{}), append(words, w)
		} else {
			v, err := p.or()
			if err != nil {
				return nil, nil, err
			}
			vs, words = append(vs, v), append(words, "")
		}
		if p.op(")") {
			return vs, words, nil
		}
		if !p.op(",") {
			return nil, nil, mathErr("Invalid syntax")
		}
	}
}

func scalar(f float64) mval { return mval{num: f, isNum: true} }

func one(label string, period int64, pts map[int64]float64) mval {
	return mval{list: []*mser{{label: label, pts: pts, period: period}}}
}

// span is the bucket size of the first series in v, or 60.
func span(vs ...mval) int64 {
	for _, v := range vs {
		for _, s := range v.list {
			if s.period > 0 {
				return s.period
			}
		}
	}
	return 60
}

func (p *mparser) call(fn string) (mval, error) {
	e := p.env
	if fn == "SEARCH" {
		return p.search()
	}
	vs, words, err := p.args()
	if err != nil {
		return mval{}, err
	}
	bad := func() (mval, error) { return mval{}, mathErr("Invalid syntax") }
	need := func(n int) bool { return len(vs) >= n }
	series := func(i int) (*mser, bool) {
		if i >= len(vs) || vs[i].isNum || len(vs[i].list) != 1 {
			return nil, false
		}
		return vs[i].list[0], true
	}
	switch fn {
	case "METRICS":
		filter := ""
		if len(words) > 0 && strings.HasPrefix(words[0], "'") {
			filter = words[0][1:]
		}
		out := mval{isList: true}
		for _, id := range e.order {
			if strings.Contains(id, filter) {
				out.list = append(out.list, e.vals[id].list...)
			}
		}
		return out, nil
	case "ABS", "CEIL", "FLOOR", "SQRT", "LOG", "LOG10", "MINUTE", "HOUR", "DAY", "DATE", "DAYOFMONTH", "DAYOFWEEK", "MONTH", "YEAR", "EPOCH", "TIMESTAMP":
		if !need(1) {
			return bad()
		}
		return e.mapEach(fn, vs[0]), nil
	case "SUM", "AVG", "MIN", "MAX", "STDDEV", "VARIANCE", "SAMPLE_COUNT":
		if !need(1) || vs[0].isNum {
			return bad()
		}
		if s, ok := series(0); ok && !vs[0].isList {
			var xs []float64
			for _, k := range slices.Sorted(mapKeys(s.pts)) {
				xs = append(xs, s.pts[k])
			}
			if len(xs) == 0 {
				return mval{isList: false, list: []*mser{{pts: map[int64]float64{}}}}, nil
			}
			return scalar(aggregate(fn, xs)), nil
		}
		return e.across(fn, vs[0]), nil
	case "RATE", "DIFF", "DIFF_TIME", "RUNNING_SUM":
		s, ok := series(0)
		if !ok {
			return bad()
		}
		out, prev, pk, have := map[int64]float64{}, 0.0, int64(0), false
		for _, k := range slices.Sorted(mapKeys(s.pts)) {
			v := s.pts[k]
			switch fn {
			case "RUNNING_SUM":
				prev += v
				out[k] = prev
			case "RATE", "DIFF", "DIFF_TIME":
				if have {
					dt := float64(k - pk)
					out[k] = map[string]float64{"DIFF": v - prev, "DIFF_TIME": dt, "RATE": (v - prev) / dt}[fn]
				}
				prev, pk, have = v, k, true
			}
		}
		return mval{list: []*mser{{label: s.label, pts: out, period: s.period, prop: s.prop}}}, nil
	case "PERIOD":
		return scalar(float64(span(vs...))), nil
	case "FILL":
		s, ok := series(0)
		if !ok || !need(2) {
			return bad()
		}
		return e.fill(s, vs[1], words[1])
	case "TIME_SERIES":
		if !need(1) || !vs[0].isNum || e.grid == nil {
			return bad()
		}
		out := map[int64]float64{}
		for _, k := range e.grid(60) {
			out[k] = vs[0].num
		}
		return one("", 60, out), nil
	case "IF":
		if !need(2) {
			return bad()
		}
		return e.ifThen(vs)
	case "FIRST", "LAST":
		if !need(1) || vs[0].isNum || len(vs[0].list) == 0 {
			return bad()
		}
		l := vs[0].list
		return mval{list: []*mser{l[map[string]int{"FIRST": 0, "LAST": len(l) - 1}[fn]]}}, nil
	case "SORT":
		if !need(3) || vs[0].isNum || words[2] != "ASC" && words[2] != "DESC" {
			return bad()
		}
		stat := words[1]
		l := slices.Clone(vs[0].list)
		key := func(s *mser) float64 {
			var xs []float64
			for _, k := range slices.Sorted(mapKeys(s.pts)) {
				xs = append(xs, s.pts[k])
			}
			if len(xs) == 0 {
				return 0
			}
			return aggregate(stat, xs)
		}
		sort.SliceStable(l, func(i, j int) bool {
			if words[2] == "DESC" {
				return key(l[i]) > key(l[j])
			}
			return key(l[i]) < key(l[j])
		})
		if len(vs) > 3 && vs[3].isNum && int(vs[3].num) < len(l) {
			l = l[:int(vs[3].num)]
		}
		return mval{list: l, isList: true}, nil
	case "REMOVE_EMPTY":
		if !need(1) || vs[0].isNum {
			return bad()
		}
		out := mval{isList: true}
		for _, s := range vs[0].list {
			if len(s.pts) > 0 {
				out.list = append(out.list, s)
			}
		}
		return out, nil
	case "METRIC_COUNT":
		if !need(1) || vs[0].isNum {
			return bad()
		}
		return scalar(float64(len(vs[0].list))), nil
	}
	return mval{}, mathErr(fmt.Sprintf("Function '%s' is not supported", strings.ToLower(fn)))
}

func mapKeys(m map[int64]float64) func(func(int64) bool) {
	return func(yield func(int64) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}

func aggregate(fn string, xs []float64) float64 {
	sum := 0.0
	lo, hi := math.Inf(1), math.Inf(-1)
	for _, x := range xs {
		sum += x
		lo, hi = min(lo, x), max(hi, x)
	}
	n := float64(len(xs))
	switch fn {
	case "SUM":
		return sum
	case "AVG":
		return sum / n
	case "MIN":
		return lo
	case "MAX":
		return hi
	case "SAMPLE_COUNT":
		return n
	}
	v := 0.0
	for _, x := range xs {
		v += (x - sum/n) * (x - sum/n)
	}
	if fn == "VARIANCE" {
		return v / n
	}
	return math.Sqrt(v / n)
}

// across folds a list of series into one, point by point.
func (e *menv) across(fn string, v mval) mval {
	keys := map[int64]bool{}
	for _, s := range v.list {
		for k := range s.pts {
			keys[k] = true
		}
	}
	out := map[int64]float64{}
	for k := range keys {
		var xs []float64
		for _, s := range v.list {
			if x, ok := s.pts[k]; ok || v.fill0 {
				xs = append(xs, x)
			}
		}
		out[k] = aggregate(fn, xs)
	}
	return one("", span(v), out)
}

func (e *menv) mapEach(fn string, v mval) mval {
	f := func(x float64, k int64) float64 {
		t := time.Unix(k, 0).UTC()
		switch fn {
		case "ABS":
			return math.Abs(x)
		case "CEIL":
			return math.Ceil(x)
		case "FLOOR":
			return math.Floor(x)
		case "SQRT":
			return math.Sqrt(x)
		case "LOG":
			return math.Log(x)
		case "LOG10":
			return math.Log10(x)
		case "MINUTE":
			return float64(t.Minute())
		case "HOUR":
			return float64(t.Hour())
		case "DAY", "DATE", "DAYOFMONTH":
			return float64(t.Day())
		case "DAYOFWEEK":
			return float64(t.Weekday())
		case "MONTH":
			return float64(t.Month())
		case "YEAR":
			return float64(t.Year())
		}
		return float64(k) // EPOCH, TIMESTAMP
	}
	if v.isNum {
		return scalar(f(v.num, 0))
	}
	out := mval{isList: v.isList}
	for _, s := range v.list {
		n := &mser{label: s.label, period: s.period, prop: s.prop, pts: map[int64]float64{}}
		for k, x := range s.pts {
			if y := f(x, k); !math.IsNaN(y) && !math.IsInf(y, 0) {
				n.pts[k] = y
			} else {
				e.dropped = true
			}
		}
		out.list = append(out.list, n)
	}
	return out
}

// fill gives every bucket of the window a value: the series' own, else the filler (a number, REPEAT, LINEAR or another series).
func (e *menv) fill(s *mser, with mval, word string) (mval, error) {
	if e.grid == nil {
		return mval{}, mathErr("FILL needs a time window")
	}
	keys := e.grid(max(s.period, 60))
	out := map[int64]float64{}
	for i, k := range keys {
		if x, ok := s.pts[k]; ok {
			out[k] = x
			continue
		}
		switch {
		case word == "REPEAT":
			if i > 0 {
				if x, ok := out[keys[i-1]]; ok {
					out[k] = x
				}
			}
		case word == "LINEAR":
			lo, hi := -1, -1
			for j := i - 1; j >= 0 && lo < 0; j-- {
				if _, ok := s.pts[keys[j]]; ok {
					lo = j
				}
			}
			for j := i + 1; j < len(keys) && hi < 0; j++ {
				if _, ok := s.pts[keys[j]]; ok {
					hi = j
				}
			}
			if lo >= 0 && hi >= 0 {
				a, b := s.pts[keys[lo]], s.pts[keys[hi]]
				out[k] = a + (b-a)*float64(i-lo)/float64(hi-lo)
			}
		case with.isNum:
			out[k] = with.num
		case len(with.list) == 1:
			if x, ok := with.list[0].pts[k]; ok {
				out[k] = x
			}
		}
	}
	return mval{list: []*mser{{label: s.label, pts: out, period: s.period, prop: s.prop}}}, nil
}

// ifThen is IF(condition, then[, else]). A point whose chosen branch has no value counts as 0; with no else
// branch the points where the condition is false are left out.
func (e *menv) ifThen(vs []mval) (mval, error) {
	cond := vs[0]
	pick := func(b mval, k int64) (float64, bool) {
		if b.isNum {
			return b.num, true
		}
		if len(b.list) == 1 {
			return b.list[0].pts[k], true
		}
		return 0, false
	}
	if cond.isNum {
		if cond.num != 0 {
			return vs[1], nil
		}
		if len(vs) > 2 {
			return vs[2], nil
		}
		return one("", 60, map[int64]float64{}), nil
	}
	if len(cond.list) != 1 {
		return mval{}, mathErr("Invalid syntax")
	}
	c := cond.list[0]
	out := map[int64]float64{}
	for k, x := range c.pts {
		switch {
		case x != 0:
			if v, ok := pick(vs[1], k); ok {
				out[k] = v
			}
		case len(vs) > 2:
			if v, ok := pick(vs[2], k); ok {
				out[k] = v
			}
		}
	}
	return mval{list: []*mser{{label: c.label, pts: out, period: c.period, prop: c.prop}}}, nil
}

// binop applies an operator to numbers and series. Where only one of two series has a point, the other counts
// as 0; a result that is not finite is dropped.
func (e *menv) binop(op string, a, b mval) (mval, error) {
	f := func(x, y float64) float64 {
		bv := func(c bool) float64 {
			if c {
				return 1
			}
			return 0
		}
		switch op {
		case "+":
			return x + y
		case "-":
			return x - y
		case "*":
			return x * y
		case "/":
			return x / y
		case "^":
			return math.Pow(x, y)
		case "<":
			return bv(x < y)
		case "<=":
			return bv(x <= y)
		case ">":
			return bv(x > y)
		case ">=":
			return bv(x >= y)
		case "==":
			return bv(x == y)
		case "!=":
			return bv(x != y)
		case "&&":
			return bv(x != 0 && y != 0)
		}
		return bv(x != 0 || y != 0) // ||
	}
	if a.isNum && b.isNum {
		return scalar(f(a.num, b.num)), nil
	}
	if len(a.list) > 1 || len(b.list) > 1 {
		return mval{}, mathErr("Invalid operand: an array cannot be used in arithmetic")
	}
	out := map[int64]float64{}
	keep := func(k int64, v float64) {
		if math.IsNaN(v) || math.IsInf(v, 0) {
			e.dropped = true
			return
		}
		out[k] = v
	}
	var sa, sb *mser
	if !a.isNum && len(a.list) == 1 {
		sa = a.list[0]
	}
	if !b.isNum && len(b.list) == 1 {
		sb = b.list[0]
	}
	switch {
	case sa != nil && sb != nil:
		for k, x := range sa.pts {
			keep(k, f(x, sb.pts[k]))
		}
		for k, y := range sb.pts {
			if _, ok := sa.pts[k]; !ok {
				keep(k, f(0, y))
			}
		}
	case sa != nil:
		for k, x := range sa.pts {
			keep(k, f(x, b.num))
		}
	case sb != nil:
		for k, y := range sb.pts {
			keep(k, f(a.num, y))
		}
	default: // an empty list on one side
		return one("", 60, out), nil
	}
	per := span(a, b)
	return one("", per, out), nil
}

// ---- SEARCH ----

func (p *mparser) search() (mval, error) {
	var q, stat string
	var period int64 = 60
	t := p.next()
	if t.kind != 's' {
		return mval{}, mathErr("Invalid syntax")
	}
	q = t.s
	if p.op(",") {
		t = p.next()
		if t.kind != 's' {
			return mval{}, mathErr("Invalid syntax")
		}
		stat = t.s
		if p.op(",") {
			n := p.next()
			if n.kind != 'n' {
				return mval{}, mathErr("Invalid syntax")
			}
			period = int64(n.n)
		}
	}
	if !p.op(")") {
		return mval{}, mathErr("Invalid syntax")
	}
	if p.env.search == nil {
		return mval{}, mathErr("SEARCH is not supported here")
	}
	return mval{list: p.env.search(q, stat, period), isList: true}, nil
}

// searchTokens splits text into the words a search term may match: letter and digit runs, split again where
// the case or the kind of character changes (CustomCount1 gives Custom, Count, 1), all lower case.
func searchTokens(s string) []string {
	var out []string
	var cur []rune
	flush := func() {
		if len(cur) > 0 {
			out = append(out, strings.ToLower(string(cur)))
			cur = nil
		}
	}
	rs := []rune(s)
	for i, r := range rs {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			flush()
			continue
		}
		if len(cur) > 0 {
			prev := cur[len(cur)-1]
			switch {
			case unicode.IsDigit(prev) != unicode.IsDigit(r),
				unicode.IsLower(prev) && unicode.IsUpper(r),
				unicode.IsUpper(prev) && unicode.IsUpper(r) && i+1 < len(rs) && unicode.IsLower(rs[i+1]):
				flush()
			}
		}
		cur = append(cur, r)
	}
	flush()
	return out
}

// hasRun reports whether run occurs as consecutive items of toks.
func hasRun(toks, run []string) bool {
	if len(run) == 1 { // a one-word term also matches neighbouring tokens run together: customcount in CustomCount1
		for i := range toks {
			for j, joined := i, ""; j < len(toks); j++ {
				if joined += toks[j]; joined == run[0] {
					return true
				}
			}
		}
	}
	for i := 0; i+len(run) <= len(toks); i++ {
		if slices.Equal(toks[i:i+len(run)], run) {
			return true
		}
	}
	return len(run) == 0
}

// searchSpec is a parsed SEARCH argument: the schema and a boolean tree of terms.
type searchSpec struct {
	ns     string
	dims   []string
	schema bool
	match  func(m *Metric) bool
}

type sparser struct {
	toks []string // words, quoted strings (kept with their quotes), parentheses, = signs
	pos  int
}

func parseSearch(q string) (searchSpec, error) {
	var sp searchSpec
	q = strings.TrimSpace(q)
	if strings.HasPrefix(q, "{") {
		end := strings.IndexByte(q, '}')
		if end < 0 {
			return sp, mathErr("Invalid syntax")
		}
		parts := strings.Split(q[1:end], ",")
		for i := range parts {
			parts[i] = strings.Trim(strings.TrimSpace(parts[i]), `"`)
		}
		sp.schema, sp.ns, sp.dims = true, parts[0], parts[1:]
		q = q[end+1:]
	}
	var toks []string
	for i := 0; i < len(q); {
		c := q[i]
		switch {
		case c == ' ' || c == '\t':
			i++
		case c == '(' || c == ')' || c == '=':
			toks = append(toks, string(c))
			i++
		case c == '"':
			j := strings.IndexByte(q[i+1:], '"')
			if j < 0 {
				return sp, mathErr("Invalid syntax")
			}
			toks = append(toks, q[i:i+j+2])
			i += j + 2
		default:
			j := i
			for j < len(q) && !strings.ContainsRune(" \t()=\"", rune(q[j])) {
				j++
			}
			toks = append(toks, q[i:j])
			i = j
		}
	}
	p := &sparser{toks: toks}
	m, err := p.or()
	if err != nil || p.pos < len(p.toks) {
		return sp, orSyntax(err)
	}
	sp.match = m
	return sp, nil
}

func (p *sparser) at(s string) bool {
	return p.pos < len(p.toks) && strings.EqualFold(p.toks[p.pos], s)
}

func (p *sparser) or() (func(*Metric) bool, error) {
	l, err := p.and()
	for err == nil && p.at("OR") {
		p.pos++
		var r func(*Metric) bool
		if r, err = p.and(); err == nil {
			a, b := l, r
			l = func(m *Metric) bool { return a(m) || b(m) }
		}
	}
	return l, err
}

func (p *sparser) and() (func(*Metric) bool, error) {
	l, err := p.not()
	for err == nil && p.pos < len(p.toks) && p.toks[p.pos] != ")" && !p.at("OR") {
		if p.at("AND") {
			p.pos++
		}
		var r func(*Metric) bool
		if r, err = p.not(); err == nil {
			a, b := l, r
			l = func(m *Metric) bool { return a(m) && b(m) }
		}
	}
	return l, err
}

func (p *sparser) not() (func(*Metric) bool, error) {
	if p.at("NOT") {
		p.pos++
		f, err := p.not()
		return func(m *Metric) bool { return !f(m) }, err
	}
	if p.pos >= len(p.toks) {
		return nil, mathErr("Invalid syntax")
	}
	t := p.toks[p.pos]
	p.pos++
	if t == "(" {
		f, err := p.or()
		if err != nil || p.pos >= len(p.toks) || p.toks[p.pos] != ")" {
			return nil, orSyntax(err)
		}
		p.pos++
		return f, nil
	}
	if t == ")" || t == "=" {
		return nil, mathErr("Invalid syntax")
	}
	if p.pos < len(p.toks) && p.toks[p.pos] == "=" { // Name=value
		p.pos++
		if p.pos >= len(p.toks) {
			return nil, mathErr("Invalid syntax")
		}
		v := p.toks[p.pos]
		p.pos++
		return func(m *Metric) bool { return fieldMatch(m, t, v) }, nil
	}
	return func(m *Metric) bool { return fieldMatch(m, "", t) }, nil
}

// fieldMatch tests a term against the fields of a metric: name "" is any field. A quoted value must equal the
// field; an unquoted one must match its words.
func fieldMatch(m *Metric, name, val string) bool {
	exact := strings.HasPrefix(val, `"`)
	val = strings.Trim(val, `"`)
	test := func(field string) bool {
		if exact {
			return field == val
		}
		return hasRun(searchTokens(field), searchTokens(val))
	}
	if name == "" || name == "MetricName" {
		if test(m.Name) {
			return true
		}
	}
	if name == "" || name == "Namespace" {
		if test(m.Namespace) {
			return true
		}
	}
	for _, d := range m.Dimensions {
		if (name == "" && (test(d.Value) || test(d.Name))) || name == d.Name && test(d.Value) {
			return true
		}
	}
	return false
}
