package generic

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/nrndev/pogi/internal/core"
)

// This file checks the limits of the AWS API models (min, max, enum) on the input of a request, the way
// AWS does. The generic engine calls validate itself. CheckInput runs it for the hand-written services,
// from models/limits (only the input members that carry limits, see scripts/models.sh).

// checker collects the failures of one input. skip names members (by model name, at any depth) that a
// service checks itself, with its own error.
type checker struct {
	required    bool
	skip        map[string]bool
	omit        bool            // the service leaves the value out of its messages
	patterns    map[string]bool // shapes whose pattern AWS enforces
	bare        map[string]bool // "Op.member" pairs worded "Value at 'Name'", the model's own spelling
	reverse     map[string]bool // structures whose members AWS checks last to first
	op          string
	raw         []byte // the request body
	enums       map[string][]string
	reveal      map[string]bool     // sensitive shapes whose value AWS shows in its messages anyway
	input       bool                // API Gateway's spelling: a body member is "<op>Input.name", a path or query member just "name"
	coll        bool                // CloudWatch Logs' spelling for the members of a list or map (see collection)
	halt        bool                // an error that AWS reports alone: stop checking
	java        bool                // print a structure in a message as Java does: Name(member=v, other=null)
	unsized     map[string]bool     // string shapes whose own length AWS leaves to the service (a list of them is still checked)
	exempt      map[string]bool     // "Op.Shape" pairs AWS does not check by the model: the service answers them itself
	ellipsis    bool                // a value longer than 64 characters is shown as its first 64 and " ..."
	patFirst    map[string]bool     // shapes whose pattern failure comes before their length failure
	patFirstAll bool                // every string that breaks its pattern and its length fails the pattern first
	lenFirst    bool                // ... except that in this operation a string that is too long fails the length first
	zeroMin     map[string]bool     // string shapes that AWS lists with "length greater than or equal to 0" (the model leaves a 0 out)
	unchecked   map[string]bool     // shapes whose rules AWS does not enforce
	order       map[string][]string // structures printed in a message in this member order, not the model's sorted one
	anchorless  bool                // patterns are printed without their ^ and $
	plainPat    bool                // patterns are printed without ^ and $, and "(-[a-z]+)?" of an ARN as "[a-z-]*" (Scheduler)
	emptyBare   bool                // an empty string in a list is worded "Value at", without the value
	floatDot    bool                // a float or double in a message keeps its ".0" (Java prints 150.0)
	hashOrder   bool                // a map in a message is in Java HashMap order (see hashMap)
	memberMap   bool                // a structure in a map is at "<map>.<key>.member"
	bareLen     map[string]bool     // "Op.member" pairs worded "Value at 'Name'" for a length or range failure, not a pattern failure
	nullBare    bool                // every "must not be null" message says "Value at", not "Value null at" (Transfer)
	memberNull  map[string]bool     // string shapes whose list message also says "Member must not be null" (Systems Manager's InstanceId)
	errs        []string
}

// rules are the model rules AWS was seen to enforce for one service, and how it words them (limitrules.go).
type rules struct {
	null        bool                // a missing required member is rejected
	omit        bool                // "Value at 'x'" instead of "Value 'v' at 'x'"
	omitOps     map[string]bool     // operations that differ from omit
	nullSkip    map[string]bool     // operations that answer a missing required member in another way
	patterns    map[string]bool     // shapes whose pattern is enforced
	bare        map[string]bool     // "Op.member" pairs worded "Value at 'Name'", the model's own spelling
	reverse     map[string]bool     // structures whose members AWS checks last to first
	input       bool                // API Gateway's spelling of member paths (see checker.input)
	coll        bool                // CloudWatch Logs' spelling for the members of a list or map (see checker.collection)
	enums       map[string][]string // enum shape → the order AWS lists its values in, when that is not the model's
	reveal      map[string]bool     // sensitive shapes whose value AWS shows in its messages anyway
	java        bool                // EventBridge prints a structure in a message as Java does (see checker.java)
	unsized     map[string]bool     // string shapes whose own length the service checks itself (a list of them is still checked)
	exempt      map[string]bool     // "Op.Shape" pairs the service checks itself
	ellipsis    bool                // Secrets Manager cuts a long value in a message to 64 characters and " ..." (see checker.cut)
	patFirst    map[string]bool     // shapes whose pattern failure comes before their length failure
	patFirstAll bool                // EventBridge words every string's pattern error before its length error
	lenFirst    map[string]bool     // ... except, for a string that is too long, in these operations
	zeroMin     map[string]bool     // see checker.zeroMin
	unchecked   map[string]bool     // see checker.unchecked
	order       map[string][]string // see checker.order
	anchorless  bool                // see checker.anchorless
	plainPat    bool                // see checker.plainPat
	emptyBare   bool                // see checker.emptyBare
	floatDot    bool                // see checker.floatDot
	hashOrder   bool                // see checker.hashOrder
	memberMap   bool                // see checker.memberMap
	bareLen     map[string]bool     // see checker.bareLen
	nullBare    bool                // see checker.nullBare
	memberNull  map[string]bool     // see checker.memberNull
	raw         []byte              // the request body, for messages that print it (set per request)
}

// bareNull are the "Op.member" pairs whose "must not be null" message does not say "null".
var bareNull = map[string]bool{"GetMetricData.Period": true, "PutStorageTierPolicy.storageTier": true, "GetLogFields.dataSourceType": true, "CancelExportTask.taskId": true, "DescribeSessions.State": true, "DescribeInstanceInformation.Key": true, "DescribeInstanceInformation.Values": true}

func set(names ...string) map[string]bool {
	m := make(map[string]bool, len(names))
	for _, n := range names {
		m[n] = true
	}
	return m
}

// omits reports whether the service leaves the value out of the messages of an operation.
func (r rules) omits(op string) bool {
	if o, ok := r.omitOps[op]; ok {
		return o
	}
	return r.omit
}

var (
	reMu    sync.Mutex
	reCache = map[string]*regexp.Regexp{}
)

// matches reports whether s fits a model pattern. AWS reads the pattern as Java does, whole string. A
// pattern that Go cannot read is not checked.
// javaUnicode finds Java's \uXXXX escapes, which Go writes \x{XXXX}.
var javaUnicode = regexp.MustCompile(`\\u([0-9a-fA-F]{4})`)

var notWhole = regexp.MustCompile(`\(\?!\^([^()]*)\$\)`)

func matches(pat, s string) bool {
	if pat == `^(?!\s*$).+` { // Java's "not blank"; Go has no lookahead
		return strings.TrimSpace(s) != ""
	}
	if strings.HasPrefix(pat, `^(?=[/\.\-_A-Za-z0-9]+)((?!aws\.).*)|`) { // the EventBridge source: Go has no lookahead
		return s != "" && strings.ContainsRune(`/.-_`+"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", rune(s[0])) && !strings.HasPrefix(s, "aws.") ||
			matches(`^\$(\.[\w_-]+(\[(\d+|\*)\])*)*$`, s)
	}
	if m := notWhole.FindStringSubmatch(pat); m != nil { // "(?!^X$)rest": s must not be all X (Go has no lookahead)
		return !matches(m[1], s) && matches(notWhole.ReplaceAllString(pat, ""), s)
	}
	reMu.Lock()
	re, ok := reCache[pat]
	if !ok {
		re, _ = regexp.Compile(`^(?:` + javaUnicode.ReplaceAllString(pat, `\x{$1}`) + `)$`) // nil when Go cannot read it
		reCache[pat] = re
	}
	reMu.Unlock()
	return re == nil || re.MatchString(s)
}

// validate checks the limits of an input, and its required members when required is set. It returns
// AWS's message ("2 validation errors detected: Value ..."), or "" when the input is fine. rl says which
// patterns to check and how to word the failures.
func validate(sh *shape, in map[string]any, required bool, skip map[string]bool, rl rules, op string) string {
	ck := &checker{required: required, skip: skip, omit: rl.omits(op), patterns: rl.patterns, bare: rl.bare, reverse: rl.reverse, op: op, raw: rl.raw, input: rl.input, coll: rl.coll, enums: rl.enums, reveal: rl.reveal, java: rl.java, ellipsis: rl.ellipsis, unsized: rl.unsized, exempt: rl.exempt, patFirst: rl.patFirst, patFirstAll: rl.patFirstAll, lenFirst: rl.lenFirst[op], zeroMin: rl.zeroMin, unchecked: rl.unchecked, order: rl.order, anchorless: rl.anchorless, plainPat: rl.plainPat, emptyBare: rl.emptyBare, floatDot: rl.floatDot, hashOrder: rl.hashOrder, memberMap: rl.memberMap, bareLen: rl.bareLen, nullBare: rl.nullBare, memberNull: rl.memberNull}
	ck.structure(sh, in, "")
	switch len(ck.errs) {
	case 0:
		return ""
	case 1:
		return "1 validation error detected: " + ck.errs[0]
	}
	return fmt.Sprint(len(ck.errs), " validation errors detected: ", strings.Join(ck.errs, "; "))
}

// structure checks the members of a structure. path is the member path so far, in AWS's
// "list.1.member.name" style.
func (ck *checker) structure(sh *shape, v map[string]any, path string) {
	req, names := sh.Required, sh.names
	at := func(n string) string { return path + lowerFirst(n) }
	if ck.input && path == "" {
		at = func(n string) string {
			if m := sh.Members[n]; m != nil && m.Location != "" {
				return lowerFirst(n)
			}
			return lowerFirst(ck.op) + "Input." + lowerFirst(n)
		}
	}
	if ck.reverse[sh.Name] {
		req, names = slices.Clone(req), slices.Clone(names)
		slices.Reverse(req)
		slices.Reverse(names)
	}
	if ck.required {
		for _, n := range req {
			if v[n] == nil {
				null := "Value null at"
				if ck.nullBare || bareNull[ck.op+"."+n] {
					null = "Value at" // AWS leaves the word out for these members
				}
				ck.errs = append(ck.errs, fmt.Sprintf("%s '%s' failed to satisfy constraint: Member must not be null", null, at(n)))
			}
		}
	}
	for _, n := range names {
		if ck.halt {
			break
		}
		if x, ok := v[n]; ok && !ck.skip[n] && !ck.skip[ck.op+"."+n] {
			mr := sh.Members[n]
			if ck.batch() && strings.HasPrefix(path, "RequestItems.") { // a table's list of keys or attributes
				ck.value(mr.sh, x, path+"member."+n)
				continue
			}
			if ck.input && path == "" {
				ck.value(mr.sh, x, at(n))
				continue
			}
			ck.value(mr.sh, x, path+lowerFirst(locName(n, mr)))
		}
	}
}

// pattern is a model pattern as the service words it in a message.
func (ck *checker) pattern(p string) string {
	if ck.plainPat {
		return strings.ReplaceAll(strings.TrimSuffix(strings.TrimPrefix(p, "^"), "$"), "(-[a-z]+)?", "[a-z-]*")
	}
	if !ck.anchorless {
		return p
	}
	p = strings.TrimSuffix(strings.TrimPrefix(p, "^"), "$")
	if strings.Contains(p, "$|^") { // two anchored alternatives: AWS shows the pattern as it is
		return p
	}
	depth := 0
	for _, r := range p { // an alternation of the whole pattern is shown in parentheses
		switch r {
		case '(':
			depth++
		case ')':
			depth--
		case '|':
			if depth == 0 {
				return "(" + p + ")"
			}
		}
	}
	return p
}

// value checks one value against its shape. A value of another type than the shape says (a query
// parameter that is not a number) is left to the service.
func (ck *checker) value(sh *shape, x any, path string) {
	fail := func(what string) {
		v := "'" + ck.show(x) + "' "
		if f, ok := x.(float64); ok && ck.floatDot && (sh.Type == "float" || sh.Type == "double") {
			v = "'" + dot(f) + "' "
		}
		if ck.java {
			v = "'" + ck.javaShow(sh, x) + "' "
		}
		if ck.ellipsis {
			v = "'" + ck.cut(strings.TrimSuffix(strings.TrimPrefix(v, "'"), "' ")) + "' "
		}
		if ck.omit || sh.Sensitive && !ck.reveal[sh.Name] || ck.batch() && strings.HasPrefix(path, "RequestItems.") {
			v = ""
		}
		if ck.emptyBare && show(x) == "" && strings.Contains(path, ".member.") {
			v = ""
		}
		if ck.bare[ck.op+"."+path] || ck.bareLen[ck.op+"."+path] && !strings.HasPrefix(what, "satisfy regular expression") {
			v, path = "", strings.ToUpper(path[:1])+path[1:]
		}
		ck.errs = append(ck.errs, fmt.Sprintf("Value %sat '%s' failed to satisfy constraint: Member must %s", v, path, what))
	}
	if ck.unchecked[sh.Name] || ck.exempt[ck.op+"."+sh.Name] {
		return
	}
	switch sh.Type {
	case "structure":
		if m, ok := x.(map[string]any); ok {
			ck.structure(sh, m, path+".")
		}
	case "list":
		l, ok := x.([]any)
		if !ok {
			return
		}
		if !ck.unsized[sh.Name] {
			checkSize(sh, float64(len(l)), fail)
		}
		if ck.coll && ck.collection(sh.Member.sh, path, "Member", x, fail, func(i int) (string, bool) { s, ok := l[i].(string); return s, ok }, len(l)) {
			return
		}
		if m := sh.Member.sh; ck.input && m.Type == "string" && len(m.Enum) > 0 { // AWS reports the whole list
			for _, e := range l {
				if s, ok := e.(string); ok && !slices.Contains(m.Enum, s) {
					fail("satisfy constraint: [Member must satisfy enum value set: [" + strings.Join(m.Enum, ", ") + "]]")
					return
				}
			}
		}
		for i, e := range l {
			ck.value(sh.Member.sh, e, fmt.Sprintf("%s.%d.member", path, i+1))
		}
	case "map":
		m, ok := x.(map[string]any)
		if !ok {
			return
		}
		checkSize(sh, float64(len(m)), fail)
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		if ck.coll {
			if ck.collection(sh.Key.sh, path, "Map keys", x, fail, func(i int) (string, bool) { return keys[i], true }, len(keys)) ||
				ck.collection(sh.Value.sh, path, "Map value", x, fail, func(i int) (string, bool) { s, ok := m[keys[i]].(string); return s, ok }, len(keys)) {
				return
			}
		}
		if ck.batch() && path == "requestItems" {
			ck.batchItems(sh, m, keys, x)
			return
		}
		for _, k := range keys {
			p := path + "." + k
			if ck.memberMap && sh.Value.sh.Type == "structure" {
				p += ".member"
			}
			ck.value(sh.Value.sh, m[k], p)
		}
	case "string":
		s, ok := x.(string)
		if !ok {
			return
		}
		n := float64(utf8.RuneCountInString(s))
		badPat := sh.Pattern != "" && ck.patterns[sh.Name] && !matches(sh.Pattern, s)
		tooLong := sh.Max != nil && n > *sh.Max
		first := badPat && (ck.patFirst[sh.Name] || ck.patFirst[ck.op+"."+sh.Name] || ck.patFirstAll && !(ck.lenFirst && tooLong))
		if first {
			fail("satisfy regular expression pattern: " + ck.pattern(sh.Pattern))
		}
		if !ck.unsized[sh.Name] {
			checkSize(sh, n, fail)
		}
		if badPat && !first {
			fail("satisfy regular expression pattern: " + ck.pattern(sh.Pattern))
		}
		set, listed := ck.enums[sh.Name]
		if set = cmpOr(set, sh.Enum); len(set) > 0 && !slices.Contains(set, s) && !(listed && ck.enums[sh.Name] == nil) { // a nil entry: the service words this one itself
			fail("satisfy enum value set: [" + strings.Join(set, ", ") + "]")
		}
	case "integer", "long", "float", "double":
		f, ok := number(x)
		if !ok {
			return
		}
		if sh.Min != nil && f < *sh.Min {
			fail("have value greater than or equal to " + ck.numShape(sh, *sh.Min))
		}
		if sh.Max != nil && f > *sh.Max {
			fail("have value less than or equal to " + ck.numShape(sh, *sh.Max))
		}
	}
}

// collection is CloudWatch Logs' way of failing a list or map whose members break a rule: one error at the
// collection's own path that lists every rule of the member shape ("Member must satisfy constraint: [length
// at most 128, length at least 1, pattern]"), not the member that broke it. It reports whether it failed.
// at gives the i-th string; what names the part ("Member", "Map keys", "Map value").
func (ck *checker) collection(m *shape, path, what string, whole any, fail func(string), at func(int) (string, bool), n int) bool {
	if m.Type != "string" || ck.unchecked[m.Name] {
		return false
	}
	enum := cmpOr(ck.enums[m.Name], m.Enum)
	bad := false
	for i := 0; i < n && !bad; i++ {
		s, ok := at(i)
		if !ok {
			continue
		}
		size := float64(utf8.RuneCountInString(s))
		bad = m.Min != nil && size < *m.Min || m.Max != nil && size > *m.Max ||
			m.Pattern != "" && !matches(m.Pattern, s) || len(enum) > 0 && !slices.Contains(enum, s)
	}
	if !bad {
		return false
	}
	var rules []string
	if m.Max != nil {
		rules = append(rules, "Member must have length less than or equal to "+num(*m.Max))
	}
	if m.Min != nil {
		rules = append(rules, "Member must have length greater than or equal to "+num(*m.Min))
	} else if ck.zeroMin[m.Name] {
		rules = append(rules, "Member must have length greater than or equal to 0")
	}
	if m.Pattern != "" {
		rules = append(rules, "Member must satisfy regular expression pattern: "+ck.pattern(m.Pattern))
	}
	if len(enum) > 0 {
		rules = append(rules, "Member must satisfy enum value set: ["+strings.Join(enum, ", ")+"]")
	}
	if ck.memberNull[m.Name] {
		rules = append(rules, "Member must not be null")
	}
	v := "Value at"
	if !ck.omit { // a service that shows values shows the whole list or map here
		v = "Value '" + ck.cut(ck.show(whole)) + "' at"
	}
	ck.errs = append(ck.errs, fmt.Sprintf("%s '%s' failed to satisfy constraint: %s must satisfy constraint: [%s]", v, path, what, strings.Join(rules, ", ")))
	return true
}

func (ck *checker) batch() bool { return ck.op == "BatchGetItem" || ck.op == "BatchWriteItem" }

// batchItems checks RequestItems of a batch call. AWS words a bad per-table list as "Value at
// 'RequestItems.<table>.member...'" and reports a bad table name only when the lists are fine.
func (ck *checker) batchItems(sh *shape, m map[string]any, keys []string, whole any) {
	before := len(ck.errs)
	for _, k := range keys {
		p := "RequestItems." + k
		if _, isList := m[k].([]any); isList {
			p += ".member"
		}
		ck.value(sh.Value.sh, m[k], p)
	}
	if len(ck.errs) > before {
		ck.halt = true
		return
	}
	for _, k := range keys {
		if n := utf8.RuneCountInString(k); n < 3 || n > 255 || !matches("[a-zA-Z0-9_.-]+", k) { // the table name rules
			var req struct{ RequestItems json.RawMessage }
			var j bytes.Buffer
			if json.Unmarshal(ck.raw, &req) != nil || json.Compact(&j, req.RequestItems) != nil {
				j.Reset()
				b, _ := json.Marshal(whole)
				j.Write(b)
			}
			ck.errs = append(ck.errs, fmt.Sprintf("Value '%s' at 'requestItems' failed to satisfy constraint: Map keys must satisfy constraint: [Member must have length less than or equal to 255, Member must have length greater than or equal to 3, Member must satisfy regular expression pattern: [a-zA-Z0-9_.-]+]", j.String()))
			return
		}
	}
}

// checkSize checks the length of a string or the size of a list or map.
func checkSize(sh *shape, n float64, fail func(string)) {
	if sh.Min != nil && n < *sh.Min {
		fail("have length greater than or equal to " + num(*sh.Min))
	}
	if sh.Max != nil && n > *sh.Max {
		fail("have length less than or equal to " + num(*sh.Max))
	}
}

func number(x any) (float64, bool) {
	switch n := x.(type) {
	case float64:
		return n, true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case json.Number:
		f, err := n.Float64()
		return f, err == nil
	}
	return 0, false
}

// dot prints a float as Java does: a whole number keeps its ".0".
func dot(f float64) string {
	if s := num(f); !strings.ContainsAny(s, ".eE") {
		return s + ".0"
	} else {
		return s
	}
}

// numShape prints a bound of a shape: a float or double in Java's spelling when the service's messages use it.
func (ck *checker) numShape(sh *shape, f float64) string {
	if ck.floatDot && (sh.Type == "float" || sh.Type == "double") {
		return dot(f)
	}
	return num(f)
}

func num(f float64) string { return strconv.FormatFloat(f, 'f', -1, 64) }

// javaShow prints a value as Java's toString does for the shapes of a model: a structure as
// Name(member=value, other=null), its members in the model's order.
func (ck *checker) javaShow(sh *shape, x any) string {
	switch v := x.(type) {
	case map[string]any:
		switch sh.Type {
		case "structure":
			names := cmpOr(ck.order[sh.Name], sh.names)
			parts := make([]string, 0, len(names))
			for _, n := range names {
				s := "null"
				if e, ok := v[n]; ok {
					s = ck.javaShow(sh.Members[n].sh, e)
					if msh := sh.Members[n].sh; msh.Sensitive && !ck.reveal[msh.Name] {
						s = "*** REDACTED ***" // Java's toString hides a sensitive member
					}
				} else if t := sh.Members[n].sh.Type; t == "integer" || t == "long" { // Java's number defaults
					s = "0"
				}
				parts = append(parts, lowerFirst(n)+"="+s)
			}
			return sh.Name + "(" + strings.Join(parts, ", ") + ")"
		case "map":
			keys := make([]string, 0, len(v))
			for k := range v {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			parts := make([]string, len(keys))
			for i, k := range keys {
				parts[i] = k + "=" + ck.javaShow(sh.Value.sh, v[k])
			}
			return "{" + strings.Join(parts, ", ") + "}"
		}
	case []any:
		if sh.Type == "list" {
			parts := make([]string, len(v))
			for i, e := range v {
				parts[i] = ck.javaShow(sh.Member.sh, e)
			}
			return "[" + strings.Join(parts, ", ") + "]"
		}
	}
	return show(x)
}

// show prints a value the way AWS does in its message: a list as [a, b], a map as {k=v}.
func show(x any) string {
	switch v := x.(type) {
	case float64:
		return num(v)
	case []any:
		parts := make([]string, len(v))
		for i, e := range v {
			parts[i] = show(e)
		}
		return "[" + strings.Join(parts, ", ") + "]"
	case map[string]any:
		parts := make([]string, 0, len(v))
		for k, e := range v {
			parts = append(parts, k+"="+show(e))
		}
		sort.Strings(parts)
		return "{" + strings.Join(parts, ", ") + "}"
	}
	return fmt.Sprint(x)
}

// cut shortens a value to 64 characters and " ..." when the service does so (ellipsis).
func (ck *checker) cut(s string) string {
	if r := []rune(s); ck.ellipsis && len(r) > 64 {
		return string(r[:64]) + " ..."
	}
	return s
}

// show is the package's show, with a map in Java HashMap order when the service prints it so.
func (ck *checker) show(x any) string {
	if m, ok := x.(map[string]any); ok && ck.hashOrder {
		return hashMap(m)
	}
	return show(x)
}

// hashMap prints a map as Java's HashMap does: by bucket, the table doubled while over three quarters full.
// ponytail: keys that share a bucket come out in key order; AWS has them in request order.
func hashMap(m map[string]any) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	n := 16
	for len(keys)*4 > n*3 {
		n *= 2
	}
	bucket := func(k string) int {
		var h int32
		for _, u := range utf16.Encode([]rune(k)) {
			h = 31*h + int32(u)
		}
		return int(uint32(h^int32(uint32(h)>>16))) & (n - 1)
	}
	sort.SliceStable(keys, func(i, j int) bool { return bucket(keys[i]) < bucket(keys[j]) })
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = k + "=" + show(m[k])
	}
	return "{" + strings.Join(parts, ", ") + "}"
}

// lowerFirst lower-cases the first letter of a member name: AWS prints 'maxResults' for MaxResults.
func lowerFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToLower(s[:1]) + s[1:]
}

// ---- the check for hand-written services

var (
	limitMu    sync.Mutex
	limitIndex map[string][]string // service name -> botocore directories
	limitCache = map[string][]*model{}
)

// limitModels returns the models that check the input of a hand-written service (none for others).
func limitModels(name string) []*model {
	limitMu.Lock()
	defer limitMu.Unlock()
	if limitIndex == nil {
		b, err := modelFS.ReadFile("models/limits/index.json")
		if err != nil {
			panic(err)
		}
		if err := json.Unmarshal(b, &limitIndex); err != nil {
			panic(err)
		}
	}
	if ms, ok := limitCache[name]; ok {
		return ms
	}
	var ms []*model
	for _, dir := range limitIndex[name] {
		if md := loadIndex()[dir]; md != nil { // a generic service has its full model
			if m, err := loadModel(md); err == nil {
				ms = append(ms, m)
			}
		} else if m, err := loadLimits(dir); err == nil {
			ms = append(ms, m)
		}
	}
	limitCache[name] = ms
	return ms
}

func loadLimits(dir string) (*model, error) {
	f, err := modelFS.Open("models/limits/" + dir + ".json.gz")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		return nil, err
	}
	b, err := io.ReadAll(zr)
	if err != nil {
		return nil, err
	}
	var doc struct {
		M struct {
			Metadata   meta                  `json:"metadata"`
			Operations map[string]*operation `json:"operations"`
			Shapes     map[string]*shape     `json:"shapes"`
		} `json:"m"`
	}
	if err := json.NewDecoder(bytes.NewReader(b)).Decode(&doc); err != nil {
		return nil, fmt.Errorf("%s: %w", dir, err)
	}
	md := &doc.M.Metadata
	md.Name = dir
	if md.Protocol == "smithy-rpc-v2-cbor" {
		md.Protocol = "json"
	}
	m := link(md, doc.M.Operations, doc.M.Shapes)
	if f := modelPatches[dir]; f != nil { // rules the SDK model lacks (ssm_limits.go)
		f(m)
	}
	return m, nil
}

// restXMLCode is the code a rest-xml service answers a bad input with.
var restXMLCode = map[string]string{"route53": "InvalidInput", "cloudfront": "MalformedXML"}

// limitCode is the code of the validation error of the json and rest-json services that do not use
// ValidationException (Lambda does).
var limitCode = map[string]string{"codebuild": "InvalidInputException", "cognito-idp": "InvalidParameterException", "logs": "InvalidParameterException", "ecs": "InvalidParameterException", "ecr": "InvalidParameterException", "appsync": "BadRequestException", "appconfig": "BadRequestException",
	// IoT answers a bad input with InvalidRequestException, and names it with its XML namespace as the rest of its errors.
	"iot": "InvalidRequestException:http://iot.amazonaws.com/doc/2015-10-02/",
	// Athena answers a bad input InvalidRequestException (see limitExtra).
	"athena": "InvalidRequestException"}

// limitExtra are the members a service adds to the body of its validation error: Athena's InvalidRequestException
// carries the AthenaErrorCode and ErrorCode of its cause.
var limitExtra = map[string]map[string]any{"athena": {"AthenaErrorCode": "INVALID_INPUT", "ErrorCode": "INVALID_INPUT"}}

// queryLimitCode is the code of the validation error of the Query services that do not use ValidationError (RDS).
var queryLimitCode = map[string]string{"rds": "InvalidParameterValue"}

// limitOpCode are the operations that answer with another code than their service's: CloudWatch Logs
// uses ValidationException for the delivery, scheduled query, S3 table and configuration template calls.
var limitOpCode = map[string]string{}

func init() {
	for _, op := range []string{"CreateDelivery", "DeleteDelivery", "GetDelivery", "DescribeDeliveries", "PutDeliveryDestination", "PutDeliveryDestinationPolicy",
		"DeleteDeliveryDestinationPolicy", "DeleteDeliverySource", "PutDeliverySource", "DescribeDeliverySources", "DescribeDeliveryDestinations",
		"UpdateDeliveryConfiguration", "CreateScheduledQuery", "DeleteScheduledQuery", "ListScheduledQueries", "GetScheduledQueryHistory",
		"AssociateSourceToS3TableIntegration", "DisassociateSourceFromS3TableIntegration", "ListSourcesForS3TableIntegration", "DescribeConfigurationTemplates"} {
		limitOpCode["logs/"+op] = "ValidationException"
	}
	// ECS refuses a bad capacity provider with a ClientException.
	// AppSync's GraphQL calls answer a bad input BadRequestException; its Event API calls ValidationException.
	for _, op := range []string{"CreateApi", "UpdateApi", "GetApi", "DeleteApi", "ListApis", "CreateChannelNamespace", "UpdateChannelNamespace",
		"GetChannelNamespace", "DeleteChannelNamespace", "ListChannelNamespaces"} {
		limitOpCode["appsync/"+op] = "ValidationException"
	}
	limitOpCode["ecs/CreateCapacityProvider"] = "ClientException"
	limitOpCode["ecs/UpdateCapacityProvider"] = "ClientException"
}

// limitSkip are the members a hand-written service checks itself and answers with its own AWS error
// (IAM's LimitExceeded for tags, Cognito's NotAuthorizedException for an unknown session), and the
// enums AWS reads without case (Amazon MQ takes ActiveMQ and ACTIVEMQ).
var limitSkip = map[string]map[string]bool{
	// CloudWatch's older operations answer these with their own InvalidParameterValue errors.
	"cloudwatch": {"GetMetricStatistics.Statistics": true, "GetMetricStatistics.Unit": true, "GetMetricStatistics.Period": true,
		"GetMetricStatistics.Dimensions": true, "PutMetricData.MetricData": true, "ListMetrics.RecentlyActive": true, "ListMetrics.Dimensions": true,
		"DescribeAlarms.StateValue": true, "DescribeAlarms.AlarmTypes": true, "SetAlarmState.StateValue": true, "DescribeAlarmHistory.HistoryItemType": true,
		"DescribeAlarmHistory.ScanBy": true, "DescribeAlarmsForMetric.Statistic": true, "PutMetricAlarm.ComparisonOperator": true, "DescribeAlarms.AlarmNames": true, "PutMetricStream.OutputFormat": true, "DescribeInsightRules.MaxResults": true,
		"EnableInsightRules.RuleNames": true, "DisableInsightRules.RuleNames": true, "DeleteInsightRules.RuleNames": true},
	// CodeBuild words a bad sort order, sort field and queued timeout override its own way.
	"codebuild":   {"sortOrder": true, "ListProjects.sortBy": true, "BatchGetBuilds.ids": true, "BatchDeleteBuilds.ids": true, "CreateProject.timeoutInMinutes": true, "UpdateProject.timeoutInMinutes": true, "BatchGetProjects.names": true, "RetryBuildBatch.retryType": true, "DescribeCodeCoverages.minLineCoveragePercentage": true, "DescribeCodeCoverages.maxLineCoveragePercentage": true, "StartBuild.queuedTimeoutInMinutesOverride": true},
	"cognito-idp": {"Session": true, "GetClientToken.Scopes": true, "GetClientToken.Secret": true},
	// SNS words an empty or malformed ARN, and a bad tag key list, its own way.
	"sns": {"CreateSMSSandboxPhoneNumber.PhoneNumber": true, "ListTagsForResource.ResourceArn": true, "UntagResource.TagKeys": true},
	// Athena checks the size of a capacity reservation itself ("Capacity must be requested in increments of 4.").
	"athena": {"CreateCapacityReservation.TargetDpus": true, "UpdateCapacityReservation.TargetDpus": true},
	// AWS does not enforce the 50-character bound on the keys of a TargetMaps map.
	"ssm": {"TargetMaps": true, "CreateAssociationBatch.Name": true, "AddTagsToResource.ResourceType": true, "AddTagsToResource.Tags": true},
	// CloudWatch Logs checks these members itself and words their errors its own way (an empty or malformed ARN, say).
	"logs": {"GetQueryResults.queryId": true, "GetQueryResults.nextToken": true, "StopQuery.queryId": true, "StartLiveTail.logGroupIdentifiers": true, "StartLiveTail.logStreamNames": true, "StartLiveTail.logStreamNamePrefixes": true, "AssociateKmsKey.logGroupName": true, "DeleteIndexPolicy.logGroupIdentifier": true, "DescribeIndexPolicies.logGroupIdentifiers": true, "PutSubscriptionFilter.destinationArn": true, "CreateScheduledQuery.lookupTableName": true, "UpdateScheduledQuery.lookupTableName": true, "ListTagsForResource.resourceArn": true,
		"DeleteDelivery.id": true, "PutIntegration.retentionDays": true, "PutIntegration.dataSourceRoleArn": true, "PutSyslogConfiguration.vpcEndpointId": true, "DeleteSyslogConfiguration.vpcEndpointId": true, "ListAggregateLogGroupSummaries.limit": true, "ListAggregateLogGroupSummaries.dataSources": true, "ListAggregateLogGroupSummaries.logGroupNamePattern": true, "GetLogAnomalyDetector.anomalyDetectorArn": true, "DeleteLogAnomalyDetector.anomalyDetectorArn": true, "UpdateLogAnomalyDetector.anomalyDetectorArn": true,
		"UpdateAnomaly.anomalyDetectorArn": true, "ListAnomalies.anomalyDetectorArn": true, "ListAnomalies.limit": true, "ListLogAnomalyDetectors.filterLogGroupArn": true, "DeleteScheduledQuery.identifier": true, "CreateDelivery.suffixPath": true, "UpdateDeliveryConfiguration.suffixPath": true, "GetDelivery.id": true, "UpdateDeliveryConfiguration.id": true, "DeleteDeliverySource.name": true, "DeleteDeliveryDestination.name": true, "DeleteDeliveryDestinationPolicy.deliveryDestinationName": true,
		"DescribeDeliveries.deliverySourceNames": true, "DescribeDeliveryDestinations.names": true, "DescribeDeliverySources.names": true, "DescribeDeliverySources.resourceArns": true},
	// EventBridge answers an empty dead-letter ARN with its own "not in correct format" error.
	"events": {"CreateEventBus.Arn": true, "UpdateEventBus.Arn": true},
	// EKS words an out-of-range page size itself (InvalidParameterException).
	"eks": {"maxResults": true, "DescribeClusterVersions.status": true, "DescribeClusterVersions.versionStatus": true, "CreateCapability.type": true, "CreateCapability.deletePropagationPolicy": true, "CreateAddon.resolveConflicts": true, "UpdateAddon.resolveConflicts": true, "DescribeAddonVersions.maxResults": true, "RegisterCluster.provider": true, "RegisterCluster.name": true, "CreateCluster.name": true, "CreateCluster.ipFamily": true, "CreateCluster.authenticationMode": true, "CreateCluster.types": true, "UpdateClusterConfig.types": true},
	"iam": {"Tags": true, "RoleName": true, "AccountAlias": true},
	"mq":  {"EngineType": true},
	// AppSync words these rules itself (its own BadRequestException messages), not as a model validation error.
	"appsync": {"CreateGraphqlApi.queryDepthLimit": true, "CreateGraphqlApi.resolverCountLimit": true, "CreateGraphqlApi.enhancedMetricsConfig": true,
		"CreateGraphqlApi.lambdaAuthorizerConfig": true, "CreateGraphqlApi.additionalAuthenticationProviders": true, "CreateGraphqlApi.openIDConnectConfig": true,
		"UpdateGraphqlApi.queryDepthLimit": true, "UpdateGraphqlApi.resolverCountLimit": true, "UpdateGraphqlApi.enhancedMetricsConfig": true,
		"UpdateGraphqlApi.lambdaAuthorizerConfig": true, "UpdateGraphqlApi.additionalAuthenticationProviders": true, "UpdateGraphqlApi.openIDConnectConfig": true,
		"ListGraphqlApis.apiType": true, "ListGraphqlApis.owner": true, "ListGraphqlApis.maxResults": true, "ListDataSources.maxResults": true,
		"CreateDataSource.type": true, "UpdateDataSource.type": true, "CreateDataSource.metricsConfig": true, "UpdateDataSource.metricsConfig": true,
		"CreateDataSource.relationalDatabaseConfig": true, "UpdateDataSource.relationalDatabaseConfig": true, "CreateDataSource.httpConfig": true, "UpdateDataSource.httpConfig": true,
		"CreateResolver.maxBatchSize": true, "UpdateResolver.maxBatchSize": true, "CreateResolver.metricsConfig": true, "UpdateResolver.metricsConfig": true,
		"CreateResolver.kind": true, "UpdateResolver.kind": true, "CreateResolver.syncConfig": true, "UpdateResolver.syncConfig": true,
		"CreateResolver.cachingConfig": true, "UpdateResolver.cachingConfig": true, "CreateResolver.runtime": true, "UpdateResolver.runtime": true,
		"CreateFunction.maxBatchSize": true, "UpdateFunction.maxBatchSize": true, "CreateFunction.syncConfig": true, "UpdateFunction.syncConfig": true,
		"CreateFunction.runtime": true, "UpdateFunction.runtime": true, "PutGraphqlApiEnvironmentVariables.environmentVariables": true,
		"AssociateSourceGraphqlApi.sourceApiAssociationConfig": true, "AssociateMergedGraphqlApi.sourceApiAssociationConfig": true, "UpdateSourceApiAssociation.sourceApiAssociationConfig": true,
		"TagResource.resourceArn": true, "UntagResource.resourceArn": true, "ListTagsForResource.resourceArn": true,
		"CreateApiCache.ttl": true, "UpdateApiCache.ttl": true, "CreateApiCache.type": true, "UpdateApiCache.type": true,
		"GetDataSourceIntrospection.maxResults": true, "GetType.format": true, "ListTypes.format": true, "ListTypesByAssociation.format": true, "CreateApi.tags": true, "CreateApi.eventConfig": true, "UpdateApi.eventConfig": true, "CreateChannelNamespace.handlerConfigs": true, "UpdateChannelNamespace.handlerConfigs": true},
	"resourcegroupstaggingapi": {"Tags": true},
}

// CheckInput is core.Hub.CheckInput: it checks the limits of the input of a request to a hand-written
// AWS service before the service sees it, and answers a bad one with AWS's validation error. It reports
// whether it answered. A request it cannot parse is left to the service.
func CheckInput(svc core.Service, c *core.Ctx, w http.ResponseWriter, r *http.Request) bool {
	if _, own := svc.(*Service); own || r.Header.Get("Content-Encoding") != "" {
		return false // the generic engine checks its own input
	}
	if svc.Info().Name == "kafka" {
		return false // MSK has no ValidationException: it answers BadRequestException, and its service checks its own input
	}
	body := c.Payload()
	for _, m := range limitModels(svc.Info().Name) {
		op, in, wire, err := m.parse(r, body)
		if err != nil || op == nil || op.in == nil {
			continue
		}
		if sh, ok := svc.(interface {
			ShapeError(op string, body []byte) error
		}); ok {
			if err := sh.ShapeError(op.Name, body); err != nil { // the service decodes the body before any limit is checked
				c.Op = op.Name
				m.writeErr(w, c, wire, err)
				return true
			}
		}
		rl := limitRules[m.meta.Name]

		rl.raw = body
		msg := validate(op.in, in, rl.null && !rl.nullSkip[op.Name] && (wire == wJSON || wire == wQuery), limitSkip[svc.Info().Name], rl, op.Name)
		if msg == "" {
			return false
		}
		if svc.Info().Name == "ecr" {
			msg = ecrStyle(msg)
		}
		code := "ValidationException"
		if c := limitCode[svc.Info().Name]; c != "" {
			code = c
		}
		if c := limitOpCode[svc.Info().Name+"/"+op.Name]; c != "" {
			code = c
		}
		switch wire {
		case wQuery:
			if code = queryLimitCode[svc.Info().Name]; code == "" {
				code = "ValidationError"
			}
		case wRestXML:
			if code = restXMLCode[svc.Info().Name]; code == "" {
				code = "ValidationError"
			}
		}
		c.Op = op.Name
		if wire == wJSON && r.Header.Get("x-amzn-query-mode") == "true" {
			// A service that is awsQueryCompatible also names the legacy Query code (SQS, SNS, CloudWatch).
			legacy := code
			if legacy == "ValidationException" {
				legacy = "ValidationError"
			}
			w.Header().Set("x-amzn-query-error", legacy+";Sender")
		}
		if x := limitExtra[svc.Info().Name]; x != nil && wire == wJSON {
			core.WriteJSONErrorExtra(w, c, m.jsonVersion(), core.Errorf(http.StatusBadRequest, code, "%s", msg), core.JSONMessageKey(svc.Info().Name, code), x)
			return true
		}
		m.writeErr(w, c, wire, core.Errorf(http.StatusBadRequest, code, "%s", msg))
		return true
	}
	return false
}

// cmpOr is a, or b when a is empty.
func cmpOr(a, b []string) []string {
	if len(a) > 0 {
		return a
	}
	return b
}
