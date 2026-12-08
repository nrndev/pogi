package stepfunctions

// Checks of a state machine definition, worded and ordered as AWS words its diagnostics:
// ValidateStateMachineDefinition returns them, and CreateStateMachine and UpdateStateMachine put them
// in the "Invalid State Machine Definition" message. The checks read the JSON itself (keeping the order
// of its keys), so they do not depend on what the interpreter would make of it.

import (
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// ---- JSON with key order ----

// obj is a JSON object that remembers the order of its keys.
type obj struct {
	keys []string
	vals map[string]any
}

func (o *obj) get(k string) (any, bool) { v, ok := o.vals[k]; return v, ok }
func (o *obj) has(k string) bool        { _, ok := o.vals[k]; return ok }

// readOrdered decodes valid JSON into obj, []any, string, json.Number, bool and nil.
func readOrdered(src string) (any, error) {
	dec := json.NewDecoder(strings.NewReader(src))
	dec.UseNumber()
	return readValue(dec)
}

func readValue(dec *json.Decoder) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	d, ok := tok.(json.Delim)
	if !ok {
		return tok, nil
	}
	if d == '[' {
		out := []any{}
		for dec.More() {
			v, err := readValue(dec)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		_, err := dec.Token()
		return out, err
	}
	o := &obj{vals: map[string]any{}}
	for dec.More() {
		k, err := dec.Token()
		if err != nil {
			return nil, err
		}
		v, err := readValue(dec)
		if err != nil {
			return nil, err
		}
		key := k.(string)
		if _, dup := o.vals[key]; !dup {
			o.keys = append(o.keys, key)
		}
		o.vals[key] = v
	}
	_, err = dec.Token()
	return o, err
}

// ---- Jackson's wording of a JSON syntax error ----

// jsonSyntax finds the first syntax error of src and words it as Jackson (AWS's parser) does. loc is where the
// parser stopped; with redact, the source text is left out of the places, as AWS does for execution input.
func jsonSyntax(src string, redact bool) (msg, loc string) {
	rs := []rune(src)
	pos := func(i int) string { // the 1-based line and column of rune i
		line, col := 1, 1
		for _, r := range rs[:min(i, len(rs))] {
			if r == '\n' {
				line, col = line+1, 1
			} else {
				col++
			}
		}
		s := `(String)"` + src + `"`
		if redact {
			s = "REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled)"
		}
		return fmt.Sprintf("[Source: %s; line: %d, column: %d]", s, line, col)
	}
	i := 0
	var fail struct {
		msg string
		at  int
	}
	failed := func(at int, format string, a ...any) bool {
		if fail.msg == "" {
			fail.msg, fail.at = fmt.Sprintf(format, a...), at
		}
		return false
	}
	ws := func() {
		for i < len(rs) && (rs[i] == ' ' || rs[i] == '\t' || rs[i] == '\n' || rs[i] == '\r') {
			i++
		}
	}
	unexpected := func(format string, a ...any) bool {
		return failed(i, "Unexpected character ('%c' (code %d)): "+format, append([]any{rs[i], rs[i]}, a...)...)
	}
	var value func() bool
	closing := func(kind string, start int, endCh rune, sep, entries string) bool {
		for {
			ws()
			if i >= len(rs) {
				return failed(len(rs), "Unexpected end-of-input: expected close marker for %s (start marker at %s)", kind, pos(start))
			}
			if rs[i] == endCh {
				i++
				return true
			}
			if rs[i] != ',' {
				return unexpected("was expecting comma to separate %s entries", entries)
			}
			i++
			return false
		}
	}
	value = func() bool {
		ws()
		if i >= len(rs) {
			return failed(len(rs), "Unexpected end-of-input")
		}
		switch c := rs[i]; {
		case c == '{':
			start := i
			i++
			ws()
			if i < len(rs) && rs[i] == '}' {
				i++
				return true
			}
			for {
				ws()
				if i >= len(rs) {
					return failed(len(rs), "Unexpected end-of-input: expected close marker for Object (start marker at %s)", pos(start))
				}
				if rs[i] != '"' {
					return unexpected("was expecting double-quote to start field name")
				}
				if !value() {
					return false
				}
				ws()
				if i >= len(rs) {
					return failed(len(rs), "Unexpected end-of-input: expected close marker for Object (start marker at %s)", pos(start))
				}
				if rs[i] != ':' {
					return unexpected("was expecting a colon to separate field name and value")
				}
				i++
				if !value() {
					return false
				}
				if closing("Object", start, '}', ",", "Object") {
					return true
				} else if fail.msg != "" {
					return false
				}
			}
		case c == '[':
			start := i
			i++
			ws()
			if i < len(rs) && rs[i] == ']' {
				i++
				return true
			}
			for {
				if !value() {
					return false
				}
				if closing("Array", start, ']', ",", "Array") {
					return true
				} else if fail.msg != "" {
					return false
				}
			}
		case c == '"':
			i++
			for i < len(rs) && rs[i] != '"' {
				if rs[i] == '\\' {
					i++
				}
				i++
			}
			if i >= len(rs) {
				return failed(len(rs), "Unexpected end-of-input in VALUE_STRING")
			}
			i++
			return true
		default:
			j := i
			for j < len(rs) && (rs[j] == '-' || rs[j] == '+' || rs[j] == '.' || rs[j] >= '0' && rs[j] <= '9' || rs[j] >= 'a' && rs[j] <= 'z' || rs[j] >= 'A' && rs[j] <= 'Z') {
				j++
			}
			if j == i {
				return unexpected("expected a valid value (JSON String, Number, Array, Object or token 'null', 'true' or 'false')")
			}
			if tok := string(rs[i:j]); !json.Valid([]byte(tok)) {
				return failed(i, "Unrecognized token '%s': was expecting (JSON String, Number, Array, Object or token 'null', 'true' or 'false')", tok)
			}
			i = j
			return true
		}
	}
	if value() {
		ws()
		if i < len(rs) {
			unexpected("Expected space separating root-level values")
		}
	}
	if fail.msg == "" {
		return "Unexpected JSON", pos(0)
	}
	loc = pos(fail.at)
	if redact {
		return fail.msg, loc
	}
	return fail.msg + "\n at " + loc, loc
}

// ---- the schema ----

const eachType = "Task, Wait, Pass, Succeed, Fail, Choice, Parallel, Map"

// stateFields lists the fields each type of state may have.
var stateFields = func() map[string][]string {
	common := []string{"Type", "Comment", "QueryLanguage", "InputPath", "OutputPath", "Assign", "Output"}
	flow := []string{"Next", "End"}
	call := []string{"Parameters", "Arguments", "ResultSelector", "ResultPath", "Retry", "Catch"}
	cat := func(parts ...[]string) []string { return slices.Concat(parts...) }
	return map[string][]string{
		"Pass":     cat(common, flow, []string{"Result", "ResultPath", "Parameters"}),
		"Task":     cat(common, flow, call, []string{"Resource", "Credentials", "TimeoutSeconds", "TimeoutSecondsPath", "HeartbeatSeconds", "HeartbeatSecondsPath"}),
		"Wait":     cat(common, flow, []string{"Seconds", "SecondsPath", "Timestamp", "TimestampPath"}),
		"Choice":   cat(common, []string{"Choices", "Default"}),
		"Succeed":  common,
		"Fail":     cat(common, []string{"Error", "ErrorPath", "Cause", "CausePath"}),
		"Parallel": cat(common, flow, call, []string{"Branches"}),
		"Map": cat(common, flow, call, []string{"ItemProcessor", "Iterator", "ItemsPath", "Items", "ItemSelector", "ItemReader", "ItemBatcher", "ResultWriter",
			"MaxConcurrency", "MaxConcurrencyPath", "ToleratedFailureCount", "ToleratedFailureCountPath", "ToleratedFailurePercentage", "ToleratedFailurePercentagePath", "Label"}),
	}
}()

// choiceOps is how AWS lists the comparison operators of a Choice rule.
var choiceOps = strings.Split("StringEquals, IsBoolean, StringLessThan, IsNumeric, BooleanEquals, StringLessThanEqualsPath, NumericLessThan, NumericGreaterThan, "+
	"NumericLessThanPath, StringMatches, TimestampLessThanEqualsPath, NumericEquals, TimestampGreaterThan, StringGreaterThanEqualsPath, TimestampGreaterThanEqualsPath, "+
	"TimestampLessThanEquals, NumericLessThanEqualsPath, TimestampEquals, BooleanEqualsPath, IsTimestamp, StringLessThanEquals, NumericLessThanEquals, StringLessThanPath, "+
	"TimestampGreaterThanPath, StringGreaterThan, StringGreaterThanPath, IsString, StringEqualsPath, TimestampEqualsPath, TimestampLessThan, StringGreaterThanEquals, "+
	"NumericGreaterThanPath, NumericGreaterThanEquals, NumericEqualsPath, TimestampLessThanPath, IsNull, IsPresent, TimestampGreaterThanEquals, NumericGreaterThanEqualsPath", ", ")

// bounds are the number limits AWS checks, with its wording of each.
type bound struct {
	min, max       float64
	minMsg, maxMsg string
}

var bounds = map[string]bound{
	"TimeoutSeconds":             {1, 99999999, "Minimum value is 1", "Maximum value is 99999999"},
	"HeartbeatSeconds":           {1, 99999999, "Minimum value is 1", "Maximum value is 99999999"},
	"Seconds":                    {0, 99999999, "Minimum value is 0", "Maximum value is 99999999"},
	"IntervalSeconds":            {0, 99999999, "Minimum value is 0", "Maximum value is 99999999"},
	"MaxAttempts":                {0, 99999999, "Minimum value is 0", "Maximum value is 99999999"},
	"BackoffRate":                {1, 99999999, "Minimum value is 1.0", "Maximum value is 99999999.0"},
	"MaxDelaySeconds":            {1, 31622400, "Minimum value is 1", "Maximum value is 31622400"},
	"ToleratedFailurePercentage": {0, 100, "Minimum value is 0.0", "Maximum value is 100.0"},
	"ToleratedFailureCount":      {0, 99999999, "Minimum value is 0", "Maximum value is 99999999"},
	"MaxConcurrency":             {0, 1e300, "Minimum value is 0", "Maximum value is 99999999"},
}

var rfc3339 = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$`)

type checker struct {
	out   []diag
	names map[string]bool // every state name seen so far, nested ones too
}

func (c *checker) bad(code, loc, format string, a ...any) {
	c.out = append(c.out, diag{"ERROR", code, fmt.Sprintf(format, a...), loc})
}

func (c *checker) schema(loc, format string, a ...any) {
	c.bad("SCHEMA_VALIDATION_FAILED", loc, format, a...)
}

// validateDefinition returns every diagnostic of a definition that is valid JSON.
func validateDefinition(root any) []diag {
	c := &checker{names: map[string]bool{}}
	top, ok := root.(*obj)
	if !ok {
		c.schema("/", "The definition must be a JSON object")
		return c.out
	}
	c.machine(top, "", true)
	return append(c.out, flow(top, "")...)
}

func at(loc string) string {
	if loc == "" {
		return "/"
	}
	return loc
}

// onlyOne checks a group of fields of which exactly one (or, when optional, at most one) must be set.
func (c *checker) onlyOne(o *obj, loc string, optional bool, fields ...string) {
	n := 0
	for _, f := range fields {
		if o.has(f) {
			n++
		}
	}
	switch {
	case n == 0 && !optional:
		c.schema(at(loc), "This object should have only one of the following fields: [%s]", strings.Join(fields, ", "))
	case n > 1:
		c.schema(at(loc), "There should only be one of the following fields: [%s]", strings.Join(fields, ", "))
	}
}

func (c *checker) machine(o *obj, loc string, top bool) {
	allowed := []string{"Comment", "StartAt", "States"}
	if !top {
		allowed = append(allowed, "ProcessorConfig") // a Map item processor
	}
	if top {
		allowed = append(allowed, "Version", "TimeoutSeconds", "QueryLanguage")
	}
	for _, k := range o.keys {
		if !slices.Contains(allowed, k) {
			c.schema(at(loc), "Field '%s' is not supported", k)
		}
	}
	var missing []string
	for _, f := range []string{"States", "StartAt"} {
		if !o.has(f) {
			missing = append(missing, f)
		}
	}
	if len(missing) > 0 {
		c.schema(at(loc), "These fields are required: [%s]", strings.Join(missing, ", "))
	}
	if v, ok := o.get("QueryLanguage"); ok && v != "JSONPath" && v != "JSONata" {
		c.schema(loc+"/QueryLanguage", "The field 'QueryLanguage' should be JSONPath or JSONata")
	}
	if v, ok := o.get("Version"); ok && v != "1.0" {
		c.schema(loc+"/Version", "Value should be one of the following: [1.0]")
	}
	if v, ok := o.get("TimeoutSeconds"); ok {
		c.number(v, loc+"/TimeoutSeconds", "TimeoutSeconds", bound{0, 99999999, "Minimum value is 0", "Maximum value is 99999999"})
	}
	states, ok := o.get("States")
	if !ok {
		return
	}
	m, isObj := states.(*obj)
	if !isObj {
		c.schema(loc+"/States", "The field 'States' must be an object")
		return
	}
	if len(m.keys) == 0 {
		c.schema(loc+"/States", "Value cannot be empty")
	}
	for _, name := range m.keys {
		sloc := loc + "/States/" + name
		if utf8.RuneCountInString(name) > 80 {
			c.bad("INVALID_STATE_NAME", sloc, "Invalid State name: State '%s' exceeds the 80-character limit allowed by the service", name)
		}
		if c.names[name] {
			c.bad("DUPLICATE_STATE_NAME", sloc, "Duplicate State name: %s", name)
		}
		c.names[name] = true
		if st, ok := m.vals[name].(*obj); ok {
			c.state(st, sloc)
		} else {
			c.schema(sloc, "The state must be an object")
		}
	}
}

func (c *checker) number(v any, loc, field string, b bound) {
	n, ok := v.(json.Number)
	if !ok {
		return // a JSONata expression, or a type mistake the interpreter reports
	}
	f, err := n.Float64()
	switch {
	case err != nil:
	case f < b.min:
		c.schema(loc, "%s", b.minMsg)
	case f > b.max:
		c.schema(loc, "%s", b.maxMsg)
	}
}

func (c *checker) state(st *obj, loc string) {
	typ, hasType := st.get("Type")
	t, _ := typ.(string)
	fields, known := stateFields[t]
	if !hasType {
		c.schema(loc, "These fields are required: [Type]")
		return
	}
	if !known {
		c.schema(loc+"/Type", "The field 'Type' should have one of these values: [%s]", eachType)
		return
	}
	for _, k := range st.keys {
		if l, isList := st.vals[k].([]any); !slices.Contains(fields, k) && !(isList && len(l) == 0 && (k == "Retry" || k == "Catch")) {
			c.schema(loc, "Field '%s' is not supported", k)
		}
	}
	if slices.Contains(fields, "Next") {
		c.onlyOne(st, loc, false, "Next", "End")
	}
	for _, g := range [][]string{{"TimeoutSeconds", "TimeoutSecondsPath"}, {"HeartbeatSeconds", "HeartbeatSecondsPath"}, {"Error", "ErrorPath"}, {"Cause", "CausePath"},
		{"MaxConcurrency", "MaxConcurrencyPath"}, {"ToleratedFailureCount", "ToleratedFailureCountPath"}, {"ToleratedFailurePercentage", "ToleratedFailurePercentagePath"}} {
		c.onlyOne(st, loc, true, g...)
	}
	for _, f := range []string{"TimeoutSeconds", "HeartbeatSeconds", "Seconds", "MaxConcurrency", "ToleratedFailureCount", "ToleratedFailurePercentage"} {
		if v, ok := st.get(f); ok {
			c.number(v, loc+"/"+f, f, bounds[f])
		}
	}
	switch t {
	case "Task":
		if !st.has("Resource") {
			c.schema(loc, "These fields are required: [Resource]")
		} else if r, _ := st.vals["Resource"].(string); r != "" {
			if _, _, _, ok := parseResource(r); !ok {
				c.schema(loc+"/Resource", "The resource provided %s is not recognized. The value is not a valid resource ARN, or the resource is not available in this region.", r)
			}
		}
	case "Wait":
		c.onlyOne(st, loc, false, "SecondsPath", "Seconds", "TimestampPath", "Timestamp")
		if ts, ok := st.vals["Timestamp"].(string); ok && !strings.HasPrefix(strings.TrimSpace(ts), "{%") {
			if _, err := time.Parse(time.RFC3339, ts); err != nil || !rfc3339.MatchString(ts) {
				c.schema(loc+"/Timestamp", "String does not match RFC3339 timestamp")
			}
		}
	case "Choice":
		c.choices(st, loc)
	case "Parallel":
		if !st.has("Branches") {
			c.schema(loc, "These fields are required: [Branches]")
		} else if bs, ok := st.vals["Branches"].([]any); ok {
			if len(bs) == 0 {
				c.schema(loc+"/Branches", "Value cannot be empty")
			}
			for i, b := range bs {
				if bo, ok := b.(*obj); ok {
					c.machine(bo, fmt.Sprintf("%s/Branches[%d]", loc, i), false)
				}
			}
		}
	case "Map":
		c.onlyOne(st, loc, false, "ItemProcessor", "Iterator")
		for _, k := range []string{"ItemProcessor", "Iterator"} {
			if po, ok := st.vals[k].(*obj); ok && !(k == "Iterator" && st.has("ItemProcessor")) { // the clash is already reported
				c.machine(po, loc+"/"+k, false)
			}
		}
	}
	if v, ok := st.get("Retry"); ok && slices.Contains(fields, "Retry") {
		c.retriers(v, loc)
	}
	if v, ok := st.get("Catch"); ok && slices.Contains(fields, "Catch") {
		c.catchers(v, loc)
	}
}

func (c *checker) choices(st *obj, loc string) {
	if !st.has("Choices") {
		c.schema(loc, "These fields are required: [Choices]")
		return
	}
	rules, ok := st.vals["Choices"].([]any)
	if !ok {
		return
	}
	if len(rules) == 0 {
		c.schema(loc+"/Choices", "Value cannot be empty")
	}
	for i, r := range rules {
		ro, ok := r.(*obj)
		if !ok {
			continue
		}
		rloc := fmt.Sprintf("%s/Choices[%d]", loc, i)
		if !ro.has("Next") {
			c.schema(rloc, "These fields are required: [Next]")
		}
		if ro.has("Variable") {
			c.onlyOne(ro, rloc, false, choiceOps...)
		}
	}
}

func (c *checker) errorEquals(r *obj, loc string, last bool) {
	v, ok := r.get("ErrorEquals")
	if !ok {
		c.schema(loc, "These fields are required: [ErrorEquals]")
		return
	}
	names, _ := v.([]any)
	if len(names) == 0 {
		c.schema(loc+"/ErrorEquals", "Value cannot be empty")
	}
	for i, n := range names {
		if n == "States.ALL" && (len(names) > 1 || !last) {
			c.schema(fmt.Sprintf("%s/ErrorEquals[%d]", loc, i), "States.ALL must appear alone and at end of list")
		}
	}
}

func (c *checker) retriers(v any, loc string) {
	list, _ := v.([]any)
	for i, r := range list {
		ro, ok := r.(*obj)
		if !ok {
			continue
		}
		rloc := fmt.Sprintf("%s/Retry[%d]", loc, i)
		c.errorEquals(ro, rloc, i == len(list)-1)
		for _, f := range []string{"IntervalSeconds", "MaxAttempts", "BackoffRate", "MaxDelaySeconds"} {
			if n, ok := ro.get(f); ok {
				c.number(n, rloc+"/"+f, f, bounds[f])
			}
		}
		if j, ok := ro.get("JitterStrategy"); ok && j != "NONE" && j != "FULL" {
			c.schema(rloc+"/JitterStrategy", "Value should be one of the following: [NONE, FULL]")
		}
	}
}

func (c *checker) catchers(v any, loc string) {
	list, _ := v.([]any)
	for i, r := range list {
		if ro, ok := r.(*obj); ok {
			rloc := fmt.Sprintf("%s/Catch[%d]", loc, i)
			c.errorEquals(ro, rloc, i == len(list)-1)
			if !ro.has("Next") {
				c.schema(rloc, "These fields are required: [Next]")
			}
		}
	}
}

// flow checks where the transitions of a definition lead: missing targets, states nothing leads to, and a
// workflow with no terminal state. It runs after the field checks and reports even when they found errors.
func flow(o *obj, loc string) (out []diag) {
	bad := func(code, l, format string, a ...any) {
		out = append(out, diag{"ERROR", code, fmt.Sprintf(format, a...), l})
	}
	states, _ := o.vals["States"].(*obj)
	if states == nil {
		return nil
	}
	target := func(l string, next any) (string, bool) {
		n, ok := next.(string)
		if !ok {
			return "", false
		}
		if _, found := states.vals[n]; !found {
			bad("MISSING_TRANSITION_TARGET", l, "Missing 'Next' target: %s", n)
		}
		return n, true
	}
	incoming, terminal := map[string]bool{}, false
	if s, ok := o.vals["StartAt"].(string); ok {
		target(loc+"/StartAt", s)
		incoming[s] = true
	}
	var nested []diag
	for _, name := range states.keys {
		st, _ := states.vals[name].(*obj)
		if st == nil {
			continue
		}
		sloc := loc + "/States/" + name
		if t, _ := st.vals["Type"].(string); t == "Succeed" || t == "Fail" || st.vals["End"] == true {
			terminal = true
		}
		if v, ok := st.get("Next"); ok {
			if n, ok := target(sloc+"/Next", v); ok {
				incoming[n] = true
			}
		}
		if v, ok := st.get("Default"); ok {
			if n, ok := target(sloc+"/Default", v); ok {
				incoming[n] = true
			}
		}
		rules, _ := st.vals["Choices"].([]any)
		for i, r := range rules {
			ro, _ := r.(*obj)
			if ro == nil {
				continue
			}
			rl := fmt.Sprintf("%s/Choices[%d]/Next", sloc, i)
			if v, ok := ro.get("Next"); !ok {
				bad("MISSING_TRANSITION_TARGET", rl, "Missing transition pointer")
			} else if n, ok := target(rl, v); ok {
				incoming[n] = true
			}
		}
		catchers, _ := st.vals["Catch"].([]any)
		for i, r := range catchers {
			if ro, _ := r.(*obj); ro != nil {
				if v, ok := ro.get("Next"); ok {
					if n, ok := target(fmt.Sprintf("%s/Catch[%d]/Next", sloc, i), v); ok {
						incoming[n] = true
					}
				}
			}
		}
		branches, _ := st.vals["Branches"].([]any)
		for i, b := range branches {
			if bo, _ := b.(*obj); bo != nil {
				nested = append(nested, flow(bo, fmt.Sprintf("%s/Branches[%d]", sloc, i))...)
			}
		}
		for _, k := range []string{"ItemProcessor", "Iterator"} {
			if po, _ := st.vals[k].(*obj); po != nil && !(k == "Iterator" && st.has("ItemProcessor")) {
				nested = append(nested, flow(po, sloc+"/"+k)...)
			}
		}
	}
	_, hasStart := o.vals["StartAt"].(string)
	for _, name := range states.keys {
		if hasStart && !incoming[name] {
			bad("MISSING_TRANSITION_TARGET", loc+"/States/"+name, "State %q is not reachable.", name)
		}
	}
	if !terminal {
		out = append(out, diag{Severity: "ERROR", Code: "MISSING_END_STATE", Message: "Workflow has no terminal state"})
	}
	return append(out, nested...)
}

// checkDefinition parses src and returns its diagnostics: a syntax error, or the schema and flow checks.
func checkDefinition(src string) (any, []diag) {
	if !json.Valid([]byte(src)) {
		msg, loc := jsonSyntax(src, false)
		return nil, []diag{{"ERROR", "INVALID_JSON_DESCRIPTION", msg, loc}}
	}
	root, err := readOrdered(src)
	if err != nil && err != io.EOF {
		return nil, []diag{{"ERROR", "INVALID_JSON_DESCRIPTION", err.Error(), ""}}
	}
	return root, validateDefinition(root)
}
