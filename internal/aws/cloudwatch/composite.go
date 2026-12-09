package cloudwatch

import (
	"fmt"
	"strings"
	"unicode"
)

// evalComposite evaluates a composite alarm's rule against its children's
// current states. A bad rule or a missing child leaves it in INSUFFICIENT_DATA.
// Lock held.
func (s *Service) evalComposite(a *stored) (state, reason, data string) {
	v, _, err := s.parseRule(a.Account, a.Region, a.AlarmRule)
	if err != nil {
		return "INSUFFICIENT_DATA", "Insufficient Data: " + err.Error(), ""
	}
	if v {
		return "ALARM", "Composite alarm rule evaluated to true: " + a.AlarmRule, ""
	}
	return "OK", "Composite alarm rule evaluated to false: " + a.AlarmRule, ""
}

// parseRule evaluates a rule and lists the alarms it names (by name) that do
// not exist. A rule that does not parse is an error. Lock held.
func (s *Service) parseRule(account, region, rule string) (v bool, missingNames []string, err error) {
	p := &ruleParser{s: s, account: account, region: region, in: rule}
	v, err = p.or()
	if err == nil {
		if p.skip(); p.pos < len(p.in) {
			err = p.bad(false)
		}
	}
	if err == nil && len(p.missing) > 0 {
		err = fmt.Errorf("alarms %v in the alarm rule do not exist", p.missing)
	}
	return v, p.missing, err
}

// ruleRefs lists the alarms a rule names, existing or not. Lock held.
func (s *Service) ruleRefs(account, region, rule string) []string {
	p := &ruleParser{s: s, account: account, region: region, in: rule}
	p.or()
	return p.refs
}

// ruleParser evaluates a rule such as ALARM("a") AND NOT OK("b") as it reads
// it. Grammar: or := and {OR and}; and := not {AND not}; not := NOT not |
// ( or ) | TRUE | FALSE | STATE(name-or-arn).
type ruleParser struct {
	s               *Service
	account, region string
	in              string
	pos             int
	refs, missing   []string // alarm names the rule names, and those of them that do not exist
}

// bad is the parse error AWS gives for the next token; expectTerm adds the list of what may start a term.
func (p *ruleParser) bad(expectTerm bool) error {
	p.skip()
	tok := "<EOF>"
	if p.pos < len(p.in) {
		tok = string(p.in[p.pos])
		if w := p.peek(); w != "" {
			tok = p.in[p.pos : p.pos+len(w)]
		}
	}
	msg := fmt.Sprintf("Error in AlarmRule [Unsupported token '%s' at char %d", tok, p.pos)
	if expectTerm {
		msg += ", must be: '(', 'NOT', AT_LEAST, TRUE or FALSE, ALARM, OK, or INSUFFICIENT_DATA"
	}
	return fmt.Errorf("%s]", msg)
}

func (p *ruleParser) skip() {
	for p.pos < len(p.in) && unicode.IsSpace(rune(p.in[p.pos])) {
		p.pos++
	}
}

// word reads the next identifier in upper case, or "" at an operator or the end.
func (p *ruleParser) word() string {
	p.skip()
	i := p.pos
	for p.pos < len(p.in) && (unicode.IsLetter(rune(p.in[p.pos])) || p.in[p.pos] == '_') {
		p.pos++
	}
	return strings.ToUpper(p.in[i:p.pos])
}

func (p *ruleParser) peek() string {
	save := p.pos
	w := p.word()
	p.pos = save
	return w
}

func (p *ruleParser) or() (bool, error) {
	v, err := p.and()
	for err == nil && p.peek() == "OR" {
		p.word()
		var r bool
		r, err = p.and()
		v = v || r
	}
	return v, err
}

func (p *ruleParser) and() (bool, error) {
	v, err := p.not()
	for err == nil && p.peek() == "AND" {
		p.word()
		var r bool
		r, err = p.not()
		v = v && r
	}
	return v, err
}

func (p *ruleParser) not() (bool, error) {
	p.skip()
	if p.pos < len(p.in) && p.in[p.pos] == '(' {
		p.pos++
		v, err := p.or()
		if err != nil {
			return false, err
		}
		if p.skip(); p.pos >= len(p.in) || p.in[p.pos] != ')' {
			return false, p.bad(false)
		}
		p.pos++
		return v, nil
	}
	save := p.pos
	switch w := p.word(); w {
	case "NOT":
		v, err := p.not()
		return !v, err
	case "TRUE":
		return true, nil
	case "FALSE":
		return false, nil
	case "ALARM", "OK", "INSUFFICIENT_DATA":
		return p.child(w)
	default:
		p.pos = save
		return false, p.bad(true)
	}
}

// child reads ("name") and reports whether that alarm is in state want.
func (p *ruleParser) child(want string) (bool, error) {
	p.skip()
	if p.pos >= len(p.in) || p.in[p.pos] != '(' {
		return false, p.bad(false)
	}
	end := strings.IndexByte(p.in[p.pos:], ')')
	if end < 0 {
		p.pos = len(p.in)
		return false, p.bad(false)
	}
	name := strings.Trim(strings.TrimSpace(p.in[p.pos+1:p.pos+end]), `"`)
	p.pos += end + 1
	if i := strings.LastIndex(name, ":alarm:"); strings.HasPrefix(name, "arn:") && i >= 0 {
		name = name[i+len(":alarm:"):]
	}
	p.refs = append(p.refs, name)
	c := p.s.st.Alarms[p.account+"/"+p.region+"/"+name]
	if c == nil {
		p.missing = append(p.missing, "arn:aws:cloudwatch:"+p.region+":"+p.account+":alarm:"+name)
		return false, nil
	}
	return c.StateValue == want, nil
}
