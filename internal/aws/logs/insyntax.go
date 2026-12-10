package logs

import (
	"encoding/json"
	"net"
	"strings"
	"unicode"
)

// Syntax checks for a Logs Insights query. They run before the command parsers and word what is wrong
// as AWS does: where a token cannot stand, "unexpected symbol found X at line L and position P" (the
// position is the column on that line; on line 1 it also counts the text AWS puts in front).

// symbolErr is the error for the token at offset i of the caller's text.
func symbolErr(q string, i int, tok string) *qerr {
	line := 1 + strings.Count(q[:i], "\n")
	col := i - (strings.LastIndex(q[:i], "\n") + 1)
	return &qerr{msg: "unexpected symbol found " + tok, line: line, col: col}
}

var commandWords = map[string]bool{"fields": true, "display": true, "filter": true, "filterindex": true, "sort": true, "limit": true,
	"dedup": true, "stats": true, "parse": true, "unnest": true, "lookup": true, "pattern": true, "diff": true, "anomaly": true, "source": true}

// dangling says whether a command's text stops where more is needed: nothing at all, a comma, an "as",
// or an operator with no right-hand side.
func dangling(verb, rest string) bool {
	rest = strings.TrimSpace(rest)
	if rest == "" {
		return verb != "pattern" && verb != "diff" && verb != "anomaly"
	}
	low := strings.ToLower(rest)
	for _, end := range []string{",", "=", ">", "<", "!=", "+", " as", " like", " in", " and", " or", " not", "=~"} {
		if strings.HasSuffix(low, end) {
			return verb == "fields" || verb == "display" || verb == "filter" || verb == "stats" || verb == "sort"
		}
	}
	return false
}

// checkSyntax finds the first command that cannot be where it is.
func checkSyntax(q string) error {
	cmds := splitTop(q, '|')
	pos := 0
	prev := ""
	for n, cmd := range cmds {
		at := pos
		pos += len(cmd) + 1
		trim := strings.TrimLeft(cmd, " \t\r\n")
		at += len(cmd) - len(trim)
		cmd = strings.TrimSpace(trim)
		next := "<EOF>"
		if n+1 < len(cmds) {
			next = "|"
		}
		end := at + len(cmd) // where the command's text stops, or the pipe that follows it
		if next == "|" {
			end = pos - 1
		}
		if cmd == "" {
			if n == 0 && len(cmds) == 1 {
				return symbolErr(q, len(q), "<EOF>")
			}
			return symbolErr(q, min(at, len(q)), map[bool]string{true: "|", false: "<EOF>"}[next == "|" || n+1 < len(cmds)])
		}
		i := strings.IndexAny(cmd, " \t\r\n")
		if i < 0 {
			i = len(cmd)
		}
		verb, rest := strings.ToLower(cmd[:i]), cmd[i:]
		if !commandWords[verb] {
			if n == 0 { // a first word that is no command reads as the start of an expression, which a pipe cuts short
				return symbolErr(q, end, next)
			}
			return symbolErr(q, at, cmd[:i])
		}
		if prev == "dedup" && verb != "limit" && verb != "stats" {
			return symbolErr(q, at, cmd[:i])
		}
		if dangling(verb, rest) {
			return symbolErr(q, end, next)
		}
		prev = verb
	}
	return nil
}

// ---- functions ----

// funcArity is the argument count each scalar function takes: min and max, max -1 for any number.
var funcArity = map[string][2]int{
	"abs": {1, 1}, "ceil": {1, 1}, "floor": {1, 1}, "sqrt": {1, 1}, "strlen": {1, 1}, "toupper": {1, 1}, "tolower": {1, 1},
	"trim": {1, 1}, "ltrim": {1, 1}, "rtrim": {1, 1}, "concat": {1, -1}, "coalesce": {1, -1}, "greatest": {1, -1}, "least": {1, -1},
	"frommillis": {1, 1}, "tomillis": {1, 1}, "strcontains": {2, 3}, "replace": {3, 3}, "substr": {2, 3}, "isempty": {1, 1},
	"isblank": {1, 1}, "isvalidip": {1, 1}, "isvalidipv4": {1, 1}, "isvalidipv6": {1, 1}, "ispresent": {1, 1}, "jsonparse": {1, 1},
	"unmask": {1, 1}, "bin": {1, 2}, "datefloor": {2, 2}, "dateceil": {2, 2},
	"count": {0, 1}, "sum": {1, 1}, "avg": {1, 1}, "min": {1, 1}, "max": {1, 1}, "stddev": {1, 1}, "earliest": {1, 1}, "latest": {1, 1},
	"sortsfirst": {1, 1}, "sortslast": {1, 1}, "count_distinct": {1, 1}, "countdistinct": {1, 1}, "pct": {2, 2},
	"isipinsubnet": {2, 2}, "isipv4insubnet": {2, 2}, "isipv6insubnet": {2, 2}, "urldecode": {1, 1}, "urlencode": {1, 1},
	"log": {1, 1}, "exp": {1, 1}, "ln": {1, 1},
}

// checkCalls finds a call to a function that does not exist or has the wrong number of arguments.
func checkCalls(e *ex) error {
	for _, a := range e.args {
		if err := checkCalls(a); err != nil {
			return err
		}
	}
	if e.kind != 'c' {
		return nil
	}
	name := strings.ToLower(e.text)
	ar, ok := funcArity[name]
	if !ok {
		return &qerr{msg: "Unrecognized function name: " + e.text, span: true, begin: e.begin, end: e.end}
	}
	n := len(e.args)
	// bin(5) has a number where the period needs a unit
	if name == "bin" && n == 1 && e.args[0].kind == 'n' || name == "bin" && n == 1 && unicode.IsDigit(rune(e.args[0].text[0])) && !strings.ContainsFunc(e.args[0].text, unicode.IsLetter) {
		return &qerr{msg: "Too Few Arguments", span: true, begin: e.begin, end: e.end}
	}
	switch {
	case name == "abs" && n != 1:
		return errCannotCompile
	case name == "datefloor" && n == 2 && !periodRe.MatchString(strings.ToLower(e.args[1].text)):
		return &qerr{msg: "Too Few Arguments", span: true, begin: e.begin, end: e.end, whole: true}
	case n < ar[0]:
		return &qerr{msg: "Too Few Arguments", span: true, begin: e.begin, end: e.end, whole: name != "bin" && !aggregates[name]}
	case ar[1] >= 0 && n > ar[1]:
		return &qerr{msg: "Too Many Arguments", span: true, begin: e.begin, end: e.end, whole: name != "bin" && !aggregates[name]}
	}
	return nil
}

// inCommand widens an arity error to the whole command, as AWS reports it (bin alone keeps the call's span).
func inCommand(err error, at int, cmd string) error {
	if qe, ok := err.(*qerr); ok && qe.whole {
		qe.begin, qe.end, qe.whole = at, at+len(cmd)-1, false
	}
	return err
}

// ---- more scalar functions ----

// evalMore runs the string, test and number functions that need no state. ok is false for a name it does not know.
func evalMore(name string, e *ex, arg func(int) (any, bool)) (v any, present, known bool) {
	switch name {
	case "substr":
		s, ok := arg(0)
		start, sok := argNum(arg, 1)
		if !ok || !sok {
			return nil, false, true
		}
		r := []rune(show(s))
		if start < 0 || int(start) > len(r) {
			return nil, false, true
		}
		end := len(r)
		if len(e.args) == 3 {
			l, lok := argNum(arg, 2)
			if !lok || l < 0 {
				return nil, false, true
			}
			end = min(len(r), int(start)+int(l))
		}
		return string(r[int(start):end]), true, true
	case "replace":
		s, ok1 := arg(0)
		old, ok2 := arg(1)
		repl, ok3 := arg(2)
		if !ok1 || !ok2 || !ok3 {
			return nil, false, true
		}
		return strings.ReplaceAll(show(s), show(old), show(repl)), true, true
	case "strcontains":
		s, ok1 := arg(0)
		sub, ok2 := arg(1)
		if len(e.args) == 3 { // a third argument true ignores case
			if t := strings.ToLower(e.args[2].text); t == "true" || t == "1" {
				return ok1 && ok2 && strings.Contains(strings.ToLower(show(s)), strings.ToLower(show(sub))), true, true
			}
		}
		return ok1 && ok2 && strings.Contains(show(s), show(sub)), true, true
	case "jsonparse":
		s, ok := arg(0)
		var doc any
		if !ok || json.Unmarshal([]byte(show(s)), &doc) != nil {
			return nil, false, true
		}
		switch doc.(type) {
		case map[string]any, []any:
			return doc, true, true
		}
		return nil, false, true
	case "isempty":
		s, ok := arg(0)
		return !ok || show(s) == "", true, true
	case "isblank":
		s, ok := arg(0)
		return !ok || strings.TrimSpace(show(s)) == "", true, true
	case "isvalidip", "isvalidipv4", "isvalidipv6":
		s, ok := arg(0)
		ip := net.ParseIP(show(s))
		v4 := ip != nil && !strings.Contains(show(s), ":")
		good := ok && ip != nil && (name == "isvalidip" || name == "isvalidipv4" && v4 || name == "isvalidipv6" && !v4)
		return good, true, true
	case "ltrim":
		s, ok := arg(0)
		return strings.TrimLeftFunc(show(s), unicode.IsSpace), ok, true
	case "rtrim":
		s, ok := arg(0)
		return strings.TrimRightFunc(show(s), unicode.IsSpace), ok, true
	case "greatest", "least":
		var best float64
		found := false
		for i := range e.args {
			f, ok := argNum(arg, i)
			if ok && (!found || name == "greatest" && f > best || name == "least" && f < best) {
				best, found = f, true
			}
		}
		return best, found, true
	}
	return nil, false, false
}

func argNum(arg func(int) (any, bool), i int) (float64, bool) {
	v, ok := arg(i)
	f, fok := numOf(v)
	return f, ok && fok
}
