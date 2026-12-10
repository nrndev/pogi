package pattern

import (
	"fmt"
	"math/big"
	"strconv"
	"strings"
	"unicode"
)

// Check reads an event pattern the way EventBridge's own parser does and returns the reason it refuses
// one, worded as AWS words it (Jackson's messages, and the position of the parser when it stopped). It
// returns nil for a pattern it has no complaint about; Compile still has the last word. Only EventBridge
// uses it: SNS and Lambda filters keep Compile's short messages.
func Check(src string) error { return check(src, false) }

// CheckRule is Check as PutRule's validator words it: it differs from TestEventPattern's on a $or with one branch.
func CheckRule(src string) error { return check(src, true) }

func check(src string, rule bool) error {
	p := &jp{src: []rune(src), text: src, rule: rule}
	defer func() { p.src = nil }()
	t, err := p.next()
	if err != nil {
		return err
	}
	if t != tStartObj {
		if t == tEOF {
			return nil // left to Compile
		}
		return p.failAt(1, "Filter is not an object", false)
	}
	return p.object()
}

type jtok int

const (
	tEOF jtok = iota
	tStartObj
	tEndObj
	tStartArr
	tEndArr
	tField
	tString
	tNumber
	tTrue
	tFalse
	tNull
)

// jp is a pull parser that stops where Jackson's stops: it reads a field name's value start along with the
// name, a string's text only when asked, and an integer in one piece.
type jp struct {
	src    []rune
	text   string // the pattern, for the message
	pos    int    // the next rune to read
	stack  []int  // open containers: 'o' or 'a' (the count of members read, in the high bits)
	pend   *jtok  // the value that a field name has already started
	open   bool   // a string whose rest is unread
	str    string // the last field name or string
	rule   bool   // worded as PutRule's validator does
	orKey  string // the first field of the first branch of the $or being read
	num    string // the last number, as written
	numEnd int
}

type reason struct{ msg string }

func (r *reason) Error() string { return r.msg }

func (p *jp) where(pos int) string {
	line, col := 1, 1
	for _, r := range p.src[:min(pos, len(p.src))] {
		if r == '\n' {
			line, col = line+1, 1
		} else {
			col++
		}
	}
	return fmt.Sprintf("\n at [Source: (String)\"%s\"; line: %d, column: %d]", p.text, line, col)
}

// fail is an error at the parser's position. twice repeats the position line, as AWS does for some errors.
func (p *jp) failAt(pos int, msg string, twice bool) error {
	w := p.where(pos)
	if twice {
		w += w
	}
	return &reason{msg + w}
}

func (p *jp) fail(msg string) error { return p.failAt(p.pos, msg, false) }

// unexpected is Jackson's error for a character that cannot be here; it reports the character's column.
func (p *jp) unexpected(at int, why string) error {
	if at >= len(p.src) {
		return &reason{"Unexpected end-of-input: " + why + p.where(len(p.src))}
	}
	return p.failAt(at, fmt.Sprintf("Unexpected character ('%c' (code %d)): %s", p.src[at], p.src[at], why), false)
}

func (p *jp) skipWS() {
	for p.pos < len(p.src) && unicode.IsSpace(p.src[p.pos]) {
		p.pos++
	}
}

func (p *jp) next() (jtok, error) {
	if p.pend != nil {
		t := *p.pend
		p.pend = nil
		return t, nil
	}
	if p.open {
		p.text2()
	}
	p.skipWS()
	if p.pos >= len(p.src) {
		return tEOF, nil
	}
	c := p.src[p.pos]
	if len(p.stack) == 0 {
		p.pos++
		return p.start(c)
	}
	top := &p.stack[len(p.stack)-1]
	n := *top >> 8
	if *top&0xff == 'a' {
		p.pos++
		if c == ']' {
			p.stack = p.stack[:len(p.stack)-1]
			return tEndArr, nil
		}
		if n > 0 {
			if c != ',' {
				return 0, p.unexpected(p.pos-1, "was expecting comma to separate Array entries")
			}
			p.skipWS()
			if p.pos >= len(p.src) {
				return 0, p.unexpected(p.pos, "expected a value")
			}
			c = p.src[p.pos]
			p.pos++
		}
		*top += 1 << 8
		return p.start(c)
	}
	p.pos++
	if c == '}' && n == 0 || c == '}' && n > 0 {
		p.stack = p.stack[:len(p.stack)-1]
		return tEndObj, nil
	}
	if n > 0 {
		if c != ',' {
			return 0, p.unexpected(p.pos-1, "was expecting comma to separate Object entries")
		}
		p.skipWS()
		if p.pos >= len(p.src) {
			return 0, p.unexpected(p.pos, "was expecting double-quote to start field name")
		}
		c = p.src[p.pos]
		p.pos++
	}
	if c != '"' {
		return 0, p.unexpected(p.pos-1, "was expecting double-quote to start field name")
	}
	*top += 1 << 8
	p.str = p.readString()
	p.skipWS()
	if p.pos >= len(p.src) || p.src[p.pos] != ':' {
		return 0, p.unexpected(p.pos, "was expecting a colon to separate field name and value")
	}
	p.pos++
	p.skipWS()
	if p.pos >= len(p.src) {
		return 0, p.unexpected(p.pos, "expected a value")
	}
	name := p.str
	c = p.src[p.pos]
	p.pos++
	t, err := p.start(c)
	if err != nil {
		return 0, err
	}
	p.pend = &t
	p.str = name
	return tField, nil
}

// start reads the value that begins with c, which is consumed.
func (p *jp) start(c rune) (jtok, error) {
	switch {
	case c == '"':
		p.open = true
		return tString, nil
	case c == '{':
		p.stack = append(p.stack, 'o')
		return tStartObj, nil
	case c == '[':
		p.stack = append(p.stack, 'a')
		return tStartArr, nil
	case c == '-' || c >= '0' && c <= '9' || c == 'N' || c == 'I' || c == 't' || c == 'f' || c == 'n':
		begin := p.pos - 1
		for p.pos < len(p.src) && (p.src[p.pos] == '-' || p.src[p.pos] == '+' || p.src[p.pos] == '.' || unicode.IsLetter(p.src[p.pos]) || unicode.IsDigit(p.src[p.pos])) {
			p.pos++
		}
		w := string(p.src[begin:p.pos])
		switch w {
		case "true":
			return tTrue, nil
		case "false":
			return tFalse, nil
		case "null":
			return tNull, nil
		case "NaN", "Infinity", "-Infinity":
			return 0, p.fail(fmt.Sprintf("Non-standard token '%s': enable `JsonReadFeature.ALLOW_NON_NUMERIC_NUMBERS` to allow", w))
		}
		if c == '-' || c >= '0' && c <= '9' {
			p.num, p.numEnd = w, p.pos
			return tNumber, nil
		}
		return 0, p.fail(fmt.Sprintf("Unrecognized token '%s': was expecting (JSON String, Number, Array, Object or token 'null', 'true' or 'false')", w))
	}
	return 0, p.unexpected(p.pos-1, "expected a value")
}

// readString reads a string whose opening quote is consumed, and leaves the position after its closing quote.
func (p *jp) readString() string {
	var b strings.Builder
	for p.pos < len(p.src) {
		c := p.src[p.pos]
		p.pos++
		switch {
		case c == '"':
			return b.String()
		case c == '\\' && p.pos < len(p.src):
			e := p.src[p.pos]
			p.pos++
			switch e {
			case 'n':
				b.WriteRune('\n')
			case 't':
				b.WriteRune('\t')
			case 'r':
				b.WriteRune('\r')
			case 'b':
				b.WriteRune('\b')
			case 'f':
				b.WriteRune('\f')
			case 'u':
				var r rune
				if p.pos+4 <= len(p.src) {
					fmt.Sscanf(string(p.src[p.pos:p.pos+4]), "%x", &r)
					p.pos += 4
				}
				b.WriteRune(r)
			default:
				b.WriteRune(e)
			}
		default:
			b.WriteRune(c)
		}
	}
	return b.String()
}

// text2 reads the rest of a string that a token left open.
func (p *jp) text2() {
	p.str = p.readString()
	p.open = false
}

// getText is the text of the string token just read; it moves the position past the closing quote.
func (p *jp) getText() string {
	if p.open {
		p.text2()
	}
	return p.str
}

func (p *jp) object() error {
	for {
		t, err := p.next()
		if err != nil || t == tEndObj || t == tEOF {
			return err
		}
		name := p.str
		if p.orKey == "\x00" {
			p.orKey = name
		}
		if name == "$or" {
			if err := p.or(); err != nil {
				return err
			}
			continue
		}
		v, err := p.next()
		if err != nil {
			return err
		}
		switch v {
		case tStartObj:
			err = p.object()
		case tStartArr:
			err = p.array()
		default:
			err = p.fail(fmt.Sprintf("\"%s\" must be an object or an array", name))
		}
		if err != nil {
			return err
		}
	}
}

func (p *jp) or() error {
	if t, err := p.next(); err != nil || t != tStartArr {
		return err
	}
	n := 0
	p.orKey = ""
	for {
		t, err := p.next()
		if err != nil || t == tEOF {
			return err
		}
		if t == tEndArr {
			break
		}
		if t == tStartObj {
			if n == 0 {
				p.orKey = "\x00"
			}
			if err := p.object(); err != nil {
				return err
			}
			n++
		}
	}
	if n < 2 {
		if p.rule && n == 1 && p.orKey != "" && p.orKey != "\x00" {
			return p.fail("Unrecognized match type " + p.orKey)
		}
		return p.fail("There must have at least 2 Objects in $or relationship.")
	}
	return nil
}

func (p *jp) array() error {
	n := 0
	for {
		t, err := p.next()
		if err != nil || t == tEOF {
			return err
		}
		switch t {
		case tEndArr:
			if n == 0 {
				return p.fail("Empty arrays are not allowed")
			}
			return nil
		case tString:
			p.getText()
		case tStartObj:
			if err := p.match(); err != nil {
				return err
			}
		case tStartArr:
			return p.fail("Match value must be String, number, true, false, or null")
		}
		n++
	}
}

// match reads one {"type": value} object of an array.
func (p *jp) match() error {
	t, err := p.next()
	if err != nil || t != tField {
		return err
	}
	kind := p.str
	var v jtok
	if kind != "anything-but" && kind != "numeric" {
		if v, err = p.next(); err != nil {
			return err
		}
	}
	switch kind {
	case "prefix", "suffix":
		switch v {
		case tString:
			p.getText()
		case tStartObj:
			if err := p.ignoreCase(); err != nil {
				return err
			}
		default:
			return p.fail(kind + " match pattern must be a string")
		}
	case "equals-ignore-case":
		if v != tString {
			return p.fail("equals-ignore-case match pattern must be a string")
		}
		p.getText()
	case "wildcard":
		if v != tString {
			return p.fail("wildcard match pattern must be a string")
		}
		if msg := wildcardError(p.getText()); msg != "" {
			return p.fail(msg)
		}
	case "exists":
		if v != tTrue && v != tFalse {
			return p.fail("exists match pattern must be either true or false.")
		}
	case "cidr":
		if v != tString {
			return p.fail("prefix match pattern must be a string")
		}
		c := p.getText()
		if !strings.Contains(c, "/") {
			return &reason{"Malformed CIDR, one '/' required"}
		}
		if msg := cidrMaskError(c); msg != "" {
			return &reason{msg}
		}
	case "numeric":
		return p.numeric()
	case "anything-but":
		return p.anythingBut()
	default:
		return p.fail("Unrecognized match type " + kind)
	}
	return p.closeObject()
}

// cidrMaskError refuses a mask as wide as the address (/32, /128), as AWS does.
func cidrMaskError(c string) string {
	addr, mask, _ := strings.Cut(c, "/")
	bits, err := strconv.Atoi(mask)
	if err != nil {
		return ""
	}
	if strings.Contains(addr, ":") {
		if bits >= 128 {
			return "IPv6 mask bits must be < 128"
		}
	} else if bits >= 32 {
		return "IPv4 mask bits must be < 32"
	}
	return ""
}

// closeObject reads up to the end of the object that holds the match.
func (p *jp) closeObject() error {
	for {
		t, err := p.next()
		if err != nil || t == tEndObj || t == tEOF {
			return err
		}
		if t == tField {
			return p.fail("Only one key allowed in match expression")
		}
	}
}

// ignoreCase reads {"equals-ignore-case": "x"}, the value of a prefix or suffix.
func (p *jp) ignoreCase() error {
	if t, err := p.next(); err != nil || t != tField {
		return err
	}
	v, err := p.next()
	if err != nil {
		return err
	}
	if v != tString {
		return p.fail("equals-ignore-case match pattern must be a string")
	}
	p.getText()
	_, err = p.next() // the end of the inner object
	return err
}

// exact reports whether an integer, as written, is a double: AWS compares numbers as doubles and refuses one
// that a double cannot hold exactly.
func exact(lit string) bool {
	if strings.ContainsAny(lit, ".eE") {
		return true
	}
	n, ok := new(big.Int).SetString(lit, 10)
	if !ok {
		return true
	}
	f, _ := new(big.Float).SetInt(n).Float64()
	back, _ := new(big.Float).SetFloat64(f).Int(nil)
	return back.Cmp(n) == 0
}

func (p *jp) cannotCompare() error {
	return p.failAt(p.numEnd+1, "Cannot compare number : "+p.num, false)
}

func (p *jp) numeric() error {
	if t, err := p.next(); err != nil || t != tStartArr {
		return err
	}
	t, err := p.next()
	var bottom, top *float64
	for err == nil && t == tString {
		op := p.getText()
		v, err := p.next()
		if err != nil {
			return err
		}
		if v != tNumber {
			return p.fail(fmt.Sprintf("Value of %s must be numeric", op))
		}
		switch op {
		case "=", "<", "<=", ">", ">=":
		default:
			return p.fail("Unrecognized numeric range operator: " + op)
		}
		if !exact(p.num) {
			return p.cannotCompare()
		}
		if f, perr := strconv.ParseFloat(p.num, 64); perr == nil {
			switch op {
			case ">", ">=":
				bottom = &f
			case "<", "<=":
				top = &f
			}
		}
		if t, err = p.next(); err != nil {
			return err
		}
	}
	if err != nil {
		return err
	}
	if bottom != nil && top != nil && *bottom >= *top {
		return p.fail("Bottom must be less than top")
	}
	return p.closeObject()
}

func (p *jp) anythingBut() error {
	v, err := p.next()
	if err != nil {
		return err
	}
	switch v {
	case tNumber:
		if !exact(p.num) {
			return &reason{"Cannot compare number : " + p.num}
		}
	case tString:
		p.getText()
	case tStartArr:
		strs, nums := false, false
		for {
			t, err := p.next()
			if err != nil || t == tEndArr || t == tEOF {
				if err == nil && strs && nums {
					return p.fail("Inside anything but list, either all values are number or string, mixed type is not supported")
				}
				return p.afterList(err)
			}
			switch t {
			case tString:
				p.getText()
				strs = true
			case tNumber:
				nums = true
				if !exact(p.num) {
					return p.failAt(p.numEnd, "Cannot compare number : "+p.num, false)
				}
			default:
				return p.fail("Inside anything-but list, start|null|boolean is not supported.")
			}
		}
	case tStartObj:
		return p.anythingButObject()
	default:
		return p.fail("Value of anything-but must be an array or single string/number value.")
	}
	return p.closeObject()
}

func (p *jp) afterList(err error) error {
	if err != nil {
		return err
	}
	return p.closeObject()
}

// anythingButObject reads {"prefix"|"suffix"|"wildcard"|"equals-ignore-case": string or list of strings}.
func (p *jp) anythingButObject() error {
	t, err := p.next()
	if err != nil || t != tField {
		return err
	}
	kind := p.str
	mark := p.pos
	v, err := p.next()
	if err != nil {
		return err
	}
	if kind == "numeric" {
		return p.fail("Unsupported anything-but pattern: numeric")
	}
	if kind != "prefix" && kind != "suffix" && kind != "wildcard" && kind != "equals-ignore-case" {
		return p.fail("Unrecognized match type " + kind)
	}
	var words []string
	switch v {
	case tString:
		words = append(words, p.getText())
	case tNumber:
		if kind == "prefix" || kind == "suffix" {
			return p.fail("prefix/suffix match pattern must be a string")
		}
		return p.fail("Value of anything-but must be an array or single string/number value.")
	case tStartArr:
		for {
			t, err := p.next()
			if err != nil || t == tEOF {
				return err
			}
			if t == tEndArr {
				break
			}
			switch t {
			case tString:
				words = append(words, p.getText())
			case tStartObj, tStartArr:
				return p.fail("Value of anything-but must be an array or single string/number value.")
			default:
				msg := "prefix/suffix match pattern must be a string"
				if kind == "equals-ignore-case" {
					msg = "Inside anything-but/equals-ignore-case list, number|start|null|boolean is not supported."
				}
				return p.failAt(p.pos, msg, true)
			}
		}
	default:
		return p.failAt(mark, "Value of anything-but must be an array or single string/number value.", false)
	}
	if kind == "wildcard" {
		for _, w := range words {
			if msg := wildcardError(w); msg != "" {
				return p.fail(msg)
			}
		}
	}
	return p.closeObject()
}

// wildcardError is AWS's complaint about a wildcard string: only \\ and \* are escapes, and two * may not touch.
func wildcardError(w string) string {
	r := []rune(w)
	for i := 0; i < len(r); i++ {
		switch {
		case r[i] == '\\':
			i++
			if i >= len(r) || r[i] != '\\' && r[i] != '*' {
				return fmt.Sprintf("Invalid escape character at pos %d", i)
			}
		case r[i] == '*' && i+1 < len(r) && r[i+1] == '*':
			return fmt.Sprintf("Consecutive wildcard characters at pos %d", i+1)
		}
	}
	return ""
}
