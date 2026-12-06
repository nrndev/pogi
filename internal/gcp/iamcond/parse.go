package iamcond

import (
	"fmt"
	"strings"
	"time"
	"unicode"
)

type token struct {
	text string
	str  bool // a string literal: text is its value
}

type parser struct {
	src  string
	toks []token
	i    int
}

func (p *parser) unsupported(what string) error {
	return fmt.Errorf("pogi does not support %s in %q", what, p.src)
}

// lex splits the source into names, string literals, operators and brackets.
func (p *parser) lex() error {
	s := p.src
	for i := 0; i < len(s); {
		c := rune(s[i])
		switch {
		case unicode.IsSpace(c):
			i++
		case c == '"' || c == '\'':
			j := strings.IndexByte(s[i+1:], byte(c))
			if j < 0 || strings.ContainsRune(s[i+1:i+1+j], '\\') {
				return p.unsupported("this string (it is not closed, or it has an escape)")
			}
			p.toks = append(p.toks, token{s[i+1 : i+1+j], true})
			i += j + 2
		case unicode.IsLetter(c) || c == '_':
			j := i
			for j < len(s) && (unicode.IsLetter(rune(s[j])) || unicode.IsDigit(rune(s[j])) || s[j] == '_' || s[j] == '.') {
				j++
			}
			p.toks = append(p.toks, token{text: s[i:j]})
			i = j
		case strings.ContainsRune("()", c):
			p.toks = append(p.toks, token{text: string(c)})
			i++
		default:
			two := ""
			if i+1 < len(s) {
				two = s[i : i+2]
			}
			switch {
			case two == "&&" || two == "||" || two == "==" || two == "!=" || two == "<=" || two == ">=":
				p.toks = append(p.toks, token{text: two})
				i += 2
			case c == '<' || c == '>' || c == '!':
				p.toks = append(p.toks, token{text: string(c)})
				i++
			default:
				return p.unsupported("the character " + fmt.Sprintf("%q", c))
			}
		}
	}
	return nil
}

func (p *parser) peek() string {
	if p.i < len(p.toks) && !p.toks[p.i].str {
		return p.toks[p.i].text
	}
	return ""
}

func (p *parser) or() (node, error)  { return p.binary("||", p.and) }
func (p *parser) and() (node, error) { return p.binary("&&", p.unary) }

func (p *parser) binary(op string, next func() (node, error)) (node, error) {
	l, err := next()
	for err == nil && p.peek() == op {
		p.i++
		var r node
		if r, err = next(); err == nil {
			if l.kind != tBool || r.kind != tBool {
				return l, fmt.Errorf("%s needs true or false on both sides, in %q", op, p.src)
			}
			l = node{kind: tBool, op: op, args: []node{l, r}}
		}
	}
	return l, err
}

func (p *parser) unary() (node, error) {
	if p.peek() == "!" {
		p.i++
		n, err := p.unary()
		if err == nil && n.kind != tBool {
			err = fmt.Errorf("! needs true or false, in %q", p.src)
		}
		return node{kind: tBool, op: "!", args: []node{n}}, err
	}
	l, err := p.primary()
	if err != nil {
		return l, err
	}
	switch op := p.peek(); op {
	case "==", "!=", "<", ">", "<=", ">=":
		p.i++
		r, err := p.primary()
		if err != nil {
			return r, err
		}
		if l.kind != r.kind {
			return l, fmt.Errorf("%s cannot compare a %s with a %s, in %q", op, kindName[l.kind], kindName[r.kind], p.src)
		}
		return node{kind: tBool, op: op, args: []node{l, r}}, nil
	}
	return l, nil
}

var keys = map[string]kind{"request.time": tTime, "resource.name": tString, "resource.type": tString, "resource.service": tString}

func (p *parser) primary() (node, error) {
	if p.i >= len(p.toks) {
		return node{}, p.unsupported("an expression that ends early")
	}
	t := p.toks[p.i]
	p.i++
	switch {
	case t.str:
		return node{kind: tString, op: "literal", str: t.text}, nil
	case t.text == "(":
		n, err := p.or()
		if err == nil && p.peek() != ")" {
			err = p.unsupported("a bracket that is not closed")
		}
		p.i++
		return n, err
	case t.text == "true" || t.text == "false":
		return node{kind: tBool, op: "literal", b: t.text == "true"}, nil
	case t.text == "timestamp":
		return p.timestamp()
	}
	if k, ok := keys[t.text]; ok {
		return node{kind: k, op: "key", str: t.text}, nil
	}
	// resource.name.startsWith("x"): a key, a dot and a function
	if i := strings.LastIndexByte(t.text, '.'); i > 0 {
		recv, fn := t.text[:i], t.text[i+1:]
		if k, ok := keys[recv]; ok && (fn == "startsWith" || fn == "endsWith") {
			if k != tString {
				return node{}, fmt.Errorf("%s needs a string, but %s is a %s, in %q", fn, recv, kindName[k], p.src)
			}
			arg, err := p.call(fn)
			return node{kind: tBool, op: fn, args: []node{{kind: tString, op: "key", str: recv}, arg}}, err
		}
		if _, ok := keys[recv]; ok {
			return node{}, p.unsupported("the function " + fn)
		}
	}
	return node{}, p.unsupported("the name " + t.text)
}

// call reads ("text") after a function name.
func (p *parser) call(fn string) (node, error) {
	if p.peek() != "(" || p.i+2 >= len(p.toks) || !p.toks[p.i+1].str || p.toks[p.i+2].text != ")" {
		return node{}, fmt.Errorf("%s takes one string in quotes, in %q", fn, p.src)
	}
	s := p.toks[p.i+1].text
	p.i += 3
	return node{kind: tString, op: "literal", str: s}, nil
}

func (p *parser) timestamp() (node, error) {
	arg, err := p.call("timestamp")
	if err != nil {
		return arg, err
	}
	t, err := time.Parse(time.RFC3339, arg.str)
	if err != nil {
		return arg, fmt.Errorf("timestamp(%q) is not an RFC 3339 time such as 2030-01-01T00:00:00Z, in %q", arg.str, p.src)
	}
	return node{kind: tTime, op: "literal", t: t}, nil
}
