package logs

import (
	"regexp"
	"strings"
	"sync"
)

// The grok processor reads a message with a pattern such as "%{IP:client} %{WORD:verb}". Each %{NAME:field}
// stands for a regular expression from the catalog below and captures into the field. The match must cover
// the whole message. AWS allows 20 patterns in one match, and 5 uses of the costly ones.
const (
	grokMax      = 20
	grokMaxCosty = 5
)

var grokCosty = map[string]bool{"DATA": true, "HOST": true, "HOSTPORT": true, "IPORHOST": true, "PATH": true, "WINPATH": true,
	"SPACE": true, "SYSLOGHOST": true, "URIPARAM": true}

// grokCatalog holds the named patterns. They are the common grok patterns, written for Go's regexp (so
// without look-around, which only trims what a number may touch).
var grokCatalog = map[string]string{
	"USERNAME":           `[a-zA-Z0-9._-]+`,
	"USER":               `%{USERNAME}`,
	"INT":                `[+-]?[0-9]+`,
	"BASE10NUM":          `[+-]?(?:(?:[0-9]+(?:\.[0-9]+)?)|(?:\.[0-9]+))`,
	"NUMBER":             `%{BASE10NUM}`,
	"BASE16NUM":          `[+-]?(?:0x)?[0-9A-Fa-f]+`,
	"BASE16FLOAT":        `[+-]?(?:0x)?(?:(?:[0-9A-Fa-f]+(?:\.[0-9A-Fa-f]*)?)|(?:\.[0-9A-Fa-f]+))`,
	"POSINT":             `\b[1-9][0-9]*\b`,
	"NONNEGINT":          `\b[0-9]+\b`,
	"WORD":               `\b\w+\b`,
	"NOTSPACE":           `\S+`,
	"SPACE":              `\s*`,
	"DATA":               `.*?`,
	"GREEDYDATA":         `.*`,
	"QUOTEDSTRING":       `"(?:\\.|[^\\"])*"|'(?:\\.|[^\\'])*'|` + "`(?:\\\\.|[^\\\\`])*`",
	"UUID":               `[A-Fa-f0-9]{8}-(?:[A-Fa-f0-9]{4}-){3}[A-Fa-f0-9]{12}`,
	"MAC":                `%{CISCOMAC}|%{WINDOWSMAC}|%{COMMONMAC}`,
	"CISCOMAC":           `(?:[A-Fa-f0-9]{4}\.){2}[A-Fa-f0-9]{4}`,
	"WINDOWSMAC":         `(?:[A-Fa-f0-9]{2}-){5}[A-Fa-f0-9]{2}`,
	"COMMONMAC":          `(?:[A-Fa-f0-9]{2}:){5}[A-Fa-f0-9]{2}`,
	"IPV6":               `(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}|(?:[0-9A-Fa-f]{1,4}:){1,7}:|(?:[0-9A-Fa-f]{1,4}:){1,6}:[0-9A-Fa-f]{1,4}|(?:[0-9A-Fa-f]{1,4}:){1,5}(?::[0-9A-Fa-f]{1,4}){1,2}|(?:[0-9A-Fa-f]{1,4}:){1,4}(?::[0-9A-Fa-f]{1,4}){1,3}|(?:[0-9A-Fa-f]{1,4}:){1,3}(?::[0-9A-Fa-f]{1,4}){1,4}|(?:[0-9A-Fa-f]{1,4}:){1,2}(?::[0-9A-Fa-f]{1,4}){1,5}|[0-9A-Fa-f]{1,4}:(?::[0-9A-Fa-f]{1,4}){1,6}|:(?:(?::[0-9A-Fa-f]{1,4}){1,7}|:)`,
	"IPV4":               `(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3}`,
	"IP":                 `%{IPV6}|%{IPV4}`,
	"HOSTNAME":           `\b[0-9A-Za-z][0-9A-Za-z-]{0,62}(?:\.[0-9A-Za-z][0-9A-Za-z-]{0,62})*\.?`,
	"IPORHOST":           `%{IP}|%{HOSTNAME}`,
	"HOSTPORT":           `%{IPORHOST}:%{POSINT:PORT}`,
	"HOST":               `%{HOSTNAME}`,
	"SYSLOGHOST":         `%{IPORHOST}`,
	"PROG":               `[\x21-\x5a\x5c\x5e-\x7e]+`,
	"UNIXPATH":           `(?:/[\w_%!$@:.,+~?=&-]*)+`,
	"WINPATH":            `(?:[A-Za-z]+:|\\)(?:\\[^\\?*]*)+`,
	"PATH":               `%{UNIXPATH}|%{WINPATH}`,
	"URIPROTO":           `[A-Za-z][A-Za-z0-9+\-.]+`,
	"URIHOST":            `%{IPORHOST}(?::%{POSINT:port})?`,
	"URIPATH":            `(?:/[A-Za-z0-9$.+!*'(){},~:;=@#%&_\-]*)+`,
	"URIPARAM":           `\?[A-Za-z0-9$.+!*'|(){},~@#%&/=:;_?\-\[\]<>]*`,
	"URIPATHPARAM":       `%{URIPATH}(?:%{URIPARAM})?`,
	"URI":                `%{URIPROTO}://(?:%{USER}(?::[^@]*)?@)?(?:%{URIHOST})?(?:%{URIPATHPARAM})?`,
	"MONTH":              `\b(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|Sep(?:tember)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\b`,
	"MONTHNUM":           `0?[1-9]|1[0-2]`,
	"MONTHNUM2":          `0[1-9]|1[0-2]`,
	"MONTHDAY":           `0[1-9]|[12][0-9]|3[01]|[1-9]`,
	"DAY":                `Mon(?:day)?|Tue(?:sday)?|Wed(?:nesday)?|Thu(?:rsday)?|Fri(?:day)?|Sat(?:urday)?|Sun(?:day)?`,
	"YEAR":               `(?:\d\d){1,2}`,
	"HOUR":               `2[0123]|[01]?[0-9]`,
	"MINUTE":             `[0-5][0-9]`,
	"SECOND":             `(?:[0-5]?[0-9]|60)(?:[:.,][0-9]+)?`,
	"TIME":               `%{HOUR}:%{MINUTE}(?::%{SECOND})`,
	"DATE_US":            `%{MONTHNUM}[/-]%{MONTHDAY}[/-]%{YEAR}`,
	"DATE_EU":            `%{MONTHDAY}[./-]%{MONTHNUM}[./-]%{YEAR}`,
	"ISO8601_TIMEZONE":   `Z|[+-]%{HOUR}(?::?%{MINUTE})`,
	"ISO8601_SECOND":     `%{SECOND}|60`,
	"TIMESTAMP_ISO8601":  `%{YEAR}-%{MONTHNUM}-%{MONTHDAY}[T ]%{HOUR}:?%{MINUTE}(?::?%{SECOND})?(?:%{ISO8601_TIMEZONE})?`,
	"DATE":               `%{DATE_US}|%{DATE_EU}`,
	"DATESTAMP":          `(?:%{DATE})[- ]%{TIME}`,
	"TZ":                 `[PMCE][SD]T|UTC`,
	"DATESTAMP_RFC822":   `%{DAY} %{MONTH} %{MONTHDAY} %{YEAR} %{TIME} %{TZ}`,
	"DATESTAMP_RFC2822":  `%{DAY}, %{MONTHDAY} %{MONTH} %{YEAR} %{TIME} (?:%{ISO8601_TIMEZONE})`,
	"DATESTAMP_OTHER":    `%{DAY} %{MONTH} %{MONTHDAY} %{TIME} %{TZ} %{YEAR}`,
	"DATESTAMP_EVENTLOG": `%{YEAR}%{MONTHNUM2}%{MONTHDAY}%{HOUR}%{MINUTE}%{SECOND}`,
	"HTTPDATE":           `%{MONTHDAY}/%{MONTH}/%{YEAR}:%{TIME} %{INT}`,
	"SYSLOGTIMESTAMP":    `%{MONTH} +%{MONTHDAY} %{TIME}`,
	"LOGLEVEL":           `[Aa]lert|ALERT|[Tt]race|TRACE|[Dd]ebug|DEBUG|[Nn]otice|NOTICE|[Ii]nfo|INFO|[Ww]arn?(?:ing)?|WARN?(?:ING)?|[Ee]rr?(?:or)?|ERR?(?:OR)?|[Cc]rit?(?:ical)?|CRIT?(?:ICAL)?|[Ff]atal|FATAL|[Ss]evere|SEVERE|EMERG(?:ENCY)?|[Ee]merg(?:ency)?`,
}

var grokRef = regexp.MustCompile(`%\{(\w+)(?::([\w.@-]+))?(?::\w+)?\}`)

type grokProg struct {
	re     *regexp.Regexp
	fields []string // field name of each capture group, in order
	quoted []bool   // whether the group is a QUOTEDSTRING, whose quotes are not part of the value
}

var grokCache sync.Map // match string -> *grokProg

// grokCompile checks a match string against the limits and builds its regular expression.
func grokCompile(match string) (*grokProg, error) {
	if p, ok := grokCache.Load(match); ok {
		return p.(*grokProg), nil
	}
	refs := grokRef.FindAllStringSubmatch(match, -1)
	if len(refs) > grokMax {
		return nil, invalidParam("Grok parser supports a maximum of %d patterns", grokMax)
	}
	used := map[string]int{}
	for _, m := range refs {
		if _, ok := grokCatalog[m[1]]; !ok {
			return nil, invalidParam("No definition for key '%s' found", m[1])
		}
		used[m[1]]++
		if grokCosty[m[1]] && used[m[1]] > grokMaxCosty {
			return nil, invalidParam("Pattern '%s' is used more than the allowed limit of %d times", m[1], grokMaxCosty)
		}
	}
	p := &grokProg{}
	text, err := p.expand(match, 0)
	if err != nil {
		return nil, err
	}
	if p.re, err = regexp.Compile(`(?s)^(?:` + text + `)$`); err != nil {
		return nil, invalidParam("Invalid grok pattern: %s", match)
	}
	grokCache.Store(match, p)
	return p, nil
}

// expand turns the %{...} references in text into regular expressions; a reference with a field becomes a capture group.
func (p *grokProg) expand(text string, depth int) (string, error) {
	if depth > 10 {
		return "", invalidParam("Grok pattern is nested too deeply")
	}
	var b strings.Builder
	last := 0
	for _, loc := range grokRef.FindAllStringSubmatchIndex(text, -1) {
		b.WriteString(quote(text[last:loc[0]], depth))
		last = loc[1]
		name := text[loc[2]:loc[3]]
		slot := -1
		if loc[4] >= 0 { // groups are numbered by their opening bracket, so the field takes its place first
			slot = len(p.fields)
			p.fields = append(p.fields, text[loc[4]:loc[5]])
			p.quoted = append(p.quoted, name == "QUOTEDSTRING")
		}
		body, err := p.expand(grokCatalog[name], depth+1)
		if err != nil {
			return "", err
		}
		if slot >= 0 {
			b.WriteString("(" + body + ")")
		} else {
			b.WriteString("(?:" + body + ")")
		}
	}
	b.WriteString(quote(text[last:], depth))
	return b.String(), nil
}

// run returns the captured fields of the message, in pattern order; ok is false when the pattern does not match.
// Capture groups that sit inside a field (such as the port of a URIHOST) are numbered in order too.
func (p *grokProg) run(msg string) (names, vals []string, ok bool) {
	m := p.re.FindStringSubmatchIndex(msg)
	if m == nil {
		return nil, nil, false
	}
	for i, f := range p.fields {
		if m[2*(i+1)] >= 0 {
			v := msg[m[2*(i+1)]:m[2*(i+1)+1]]
			if p.quoted[i] && len(v) >= 2 && !strings.Contains(v, `\`) { // a value with escapes keeps its quotes
				v = v[1 : len(v)-1]
			}
			names, vals = append(names, f), append(vals, v)
		}
	}
	return names, vals, true
}

// quote makes the text between a match's references literal; the catalog's own text is already a regular expression.
func quote(text string, depth int) string {
	if depth > 0 {
		return text
	}
	return regexp.QuoteMeta(text)
}
