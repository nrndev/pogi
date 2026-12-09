package ses

import (
	"encoding/json"
	"fmt"
	"mime/quotedprintable"
	"regexp"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// Account limits: a sandbox account sends 200 a day at 1 a second; a production account, 50000 at 14.
func (a Account) maxSend() float64 {
	if a.Production {
		return 50000
	}
	return 200
}

func (a Account) maxRate() float64 {
	if a.Production {
		return 14
	}
	return 1
}

var configSetName = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// ---- configuration set options, shared by v1 and v2 ----

func updateConflict(set string) error {
	return core.Errorf(400, "Throttling", "Update conflict when updating configuration set <%s>.", set)
}

// setOption stores a v2-shaped option of a set that exists; v1 calls on a missing set answer Throttling, as AWS does.
func (s *Service) setOption(c *core.Ctx, set, key string, v any) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.st.ConfigSets[scope(c)+set]; !ok {
		return updateConflict(set)
	}
	cs := s.details(c, set)
	if cs.Options == nil {
		cs.Options = map[string]json.RawMessage{}
	}
	cs.Options[key], _ = json.Marshal(v)
	return nil
}

func (s *Service) updateConfigSetSending(c *core.Ctx, in *struct {
	ConfigurationSetName string
	Enabled              bool
}) (any, error) {
	return nil, s.setOption(c, in.ConfigurationSetName, "SendingOptions", map[string]bool{"SendingEnabled": in.Enabled})
}

func (s *Service) updateConfigSetReputation(c *core.Ctx, in *struct {
	ConfigurationSetName string
	Enabled              bool
}) (any, error) {
	return nil, s.setOption(c, in.ConfigurationSetName, "ReputationOptions", map[string]bool{"ReputationMetricsEnabled": in.Enabled})
}

var domainName = regexp.MustCompile(`^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)

func invalidTracking(format string, a ...any) error {
	return core.Errorf(400, "InvalidTrackingOptions", format, a...)
}

// domainVerified: the domain, or a parent of it, is a verified identity; lock held.
func (s *Service) domainVerified(c *core.Ctx, d string) bool {
	for d != "" {
		if i := s.st.Identities[scope(c)+d]; i != nil && i.Domain && s.verified(c, i) {
			return true
		}
		_, d, _ = strings.Cut(d, ".")
	}
	return false
}

func (s *Service) trackingOf(c *core.Ctx, set string) string {
	var o struct{ CustomRedirectDomain string }
	if cs := s.st.ConfigDetails[scope(c)+set]; cs != nil {
		json.Unmarshal(cs.Options["TrackingOptions"], &o)
	}
	return o.CustomRedirectDomain
}

// putTracking creates (create) or replaces the tracking domain of a set.
func (s *Service) putTracking(create bool) func(*core.Ctx, *struct {
	ConfigurationSetName string
	TrackingOptions      struct{ CustomRedirectDomain string }
}) (any, error) {
	return func(c *core.Ctx, in *struct {
		ConfigurationSetName string
		TrackingOptions      struct{ CustomRedirectDomain string }
	}) (any, error) {
		d := in.TrackingOptions.CustomRedirectDomain
		if !domainName.MatchString(d) {
			return nil, invalidTracking("Domain <%s> is not a valid domain.", d)
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if !s.domainVerified(c, d) {
			return nil, invalidTracking("Domain <%s> is not verified under this account.", d)
		}
		set := in.ConfigurationSetName
		if _, ok := s.st.ConfigSets[scope(c)+set]; !ok {
			return nil, noConfigSet(set)
		}
		if create && s.trackingOf(c, set) != "" {
			return nil, core.Errorf(400, "TrackingOptionsAlreadyExists", "There is already a tracking options for configuration set <%s>", set)
		}
		if !create && s.trackingOf(c, set) == "" {
			return nil, core.Errorf(400, "TrackingOptionsDoesNotExist", "There are no tracking options for configuration set <%s>", set)
		}
		cs := s.details(c, set)
		if cs.Options == nil {
			cs.Options = map[string]json.RawMessage{}
		}
		cs.Options["TrackingOptions"], _ = json.Marshal(map[string]string{"CustomRedirectDomain": d})
		return empty, nil
	}
}

func (s *Service) deleteTracking(c *core.Ctx, in *struct{ ConfigurationSetName string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	set := in.ConfigurationSetName
	if _, ok := s.st.ConfigSets[scope(c)+set]; !ok {
		return nil, noConfigSet(set)
	}
	if s.trackingOf(c, set) == "" {
		return nil, core.Errorf(400, "TrackingOptionsDoesNotExist", "There are no tracking options for configuration set <%s>", set)
	}
	delete(s.details(c, set).Options, "TrackingOptions")
	return empty, nil
}

// ---- TestRenderTemplate and the template language ----

// Templates use Handlebars: {{name}}, {{a.b}}, {{#if x}}…{{else}}…{{/if}}, {{#unless x}} and {{#each xs}}
// ({{this}} and {{name}} inside). A name the data lacks is an error, as AWS's is.

type missingAttr string

func (m missingAttr) Error() string {
	return fmt.Sprintf("Attribute '%s' is not present in the rendering data.", string(m))
}

var tag = regexp.MustCompile(`\{\{\s*([#/]?)\s*([^{}\s]*)\s*([^{}]*?)\s*\}\}`)

type node struct {
	kind, name string // text | var | if | unless | each
	text       string
	yes, no    []node
}

func parseTpl(src string) ([]node, error) {
	nodes, rest, err := parseUntil(src, "")
	if err == nil && rest != "" {
		err = fmt.Errorf("unexpected %s", rest)
	}
	return nodes, err
}

// parseUntil parses src up to the closing tag of block (empty: the end), returning the nodes and the rest.
func parseUntil(src, block string) ([]node, string, error) {
	var out []node
	var cur *[]node = &out
	var ifNode *node
	for {
		loc := tag.FindStringSubmatchIndex(src)
		if loc == nil {
			if block != "" {
				return nil, "", fmt.Errorf("unclosed {{#%s}}", block)
			}
			return append(*cur, node{kind: "text", text: src}), "", nil
		}
		if loc[0] > 0 {
			*cur = append(*cur, node{kind: "text", text: src[:loc[0]]})
		}
		pre, name, arg := src[loc[2]:loc[3]], src[loc[4]:loc[5]], src[loc[6]:loc[7]]
		src = src[loc[1]:]
		switch {
		case pre == "#":
			body, rest, err := parseUntil(src, name)
			if err != nil {
				return nil, "", err
			}
			n := node{kind: name, name: arg, yes: body}
			if i := elseAt(body); i >= 0 {
				n.yes, n.no = body[:i], body[i+1:]
			}
			*cur = append(*cur, n)
			src = rest
		case pre == "/":
			if name != block {
				return nil, "", fmt.Errorf("unexpected {{/%s}}", name)
			}
			if ifNode != nil {
				_ = ifNode
			}
			return out, src, nil
		case name == "else":
			*cur = append(*cur, node{kind: "else"})
		default:
			*cur = append(*cur, node{kind: "var", name: name})
		}
	}
}

func elseAt(ns []node) int {
	for i, n := range ns {
		if n.kind == "else" {
			return i
		}
	}
	return -1
}

func lookup(scope []any, name string) (any, bool) {
	if name == "this" {
		return scope[len(scope)-1], true
	}
	for i := len(scope) - 1; i >= 0; i-- {
		v, ok := scope[i], true
		for _, k := range strings.Split(name, ".") {
			m, isMap := v.(map[string]any)
			if !isMap {
				ok = false
				break
			}
			if v, ok = m[k]; !ok {
				break
			}
		}
		if ok {
			return v, true
		}
	}
	return nil, false
}

func truthy(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case string:
		return x != ""
	case float64:
		return x != 0
	case []any:
		return len(x) > 0
	}
	return true
}

func renderNodes(b *strings.Builder, ns []node, scope []any) error {
	for _, n := range ns {
		switch n.kind {
		case "text":
			b.WriteString(n.text)
		case "var":
			v, ok := lookup(scope, n.name)
			if !ok {
				return missingAttr(n.name)
			}
			b.WriteString(fmt.Sprint(v))
		case "if", "unless":
			v, _ := lookup(scope, n.name)
			branch := n.yes
			if truthy(v) == (n.kind == "unless") {
				branch = n.no
			}
			if err := renderNodes(b, branch, scope); err != nil {
				return err
			}
		case "each":
			v, _ := lookup(scope, n.name)
			items, _ := v.([]any)
			for _, it := range items {
				if err := renderNodes(b, n.yes, append(scope[:len(scope):len(scope)], it)); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// renderText renders one template part with data (a JSON object).
func renderText(text string, data map[string]any) (string, error) {
	ns, err := parseTpl(text)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	err = renderNodes(&b, ns, []any{data})
	return b.String(), err
}

func (s *Service) testRenderTemplate(c *core.Ctx, in *struct{ TemplateName, TemplateData string }) (any, error) {
	t, ok := s.template(c, in.TemplateName)
	if !ok {
		return nil, core.Errorf(400, "TemplateDoesNotExist", "Unable to find <%s> for <%s>", in.TemplateName, c.Account)
	}
	var data map[string]any
	if json.Unmarshal([]byte(in.TemplateData), &data) != nil || data == nil {
		return nil, core.Errorf(400, "InvalidRenderingParameter", "Template rendering data is invalid")
	}
	var parts [3]string
	for i, p := range []string{t.Subject, t.Text, t.Html} {
		out, err := renderTextOrErr(p, data)
		if err != nil {
			return nil, err
		}
		parts[i] = out
	}
	const boundary = "----=_Part_0_pogi"
	var b strings.Builder
	b.WriteString("From: nobody@example.com\r\nSubject: " + parts[0] + "\r\nMIME-Version: 1.0\r\nDate: " + time.Now().UTC().Format(time.RFC1123Z) +
		"\r\nContent-Type: multipart/alternative;\r\n\tboundary=\"" + boundary + "\"\r\n")
	for _, p := range []struct{ typ, body string }{{"text/plain", parts[1]}, {"text/html", parts[2]}} {
		if p.body == "" {
			continue
		}
		var q strings.Builder
		w := quotedprintable.NewWriter(&q)
		w.Write([]byte(p.body))
		w.Close()
		b.WriteString("\r\n--" + boundary + "\r\nContent-Type: " + p.typ + "; charset=UTF-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n" + q.String())
	}
	b.WriteString("\r\n--" + boundary + "--\r\n")
	return map[string]string{"RenderedTemplate": b.String()}, nil
}

func renderTextOrErr(text string, data map[string]any) (string, error) {
	out, err := renderText(text, data)
	if m, ok := err.(missingAttr); ok {
		return "", core.Errorf(400, "MissingRenderingAttribute", "%s", m.Error())
	}
	if err != nil {
		return "", core.Errorf(400, "InvalidTemplate", "%s", err.Error())
	}
	return out, nil
}

// ---- custom verification email templates ----

// CustomTemplate is a custom verification email template.
type CustomTemplate struct {
	Name, From, Subject, Content, SuccessURL, FailureURL string
}

type customOut struct {
	TemplateName, FromEmailAddress, TemplateSubject, SuccessRedirectionURL, FailureRedirectionURL string
}

func noCustom() error {
	return core.Errorf(400, "CustomVerificationEmailTemplateDoesNotExist", "Provided custom verification email template name does not exist.")
}

type customIn struct {
	TemplateName, FromEmailAddress, TemplateSubject, TemplateContent, SuccessRedirectionURL, FailureRedirectionURL string
}

func (s *Service) createCustomTemplate(c *core.Ctx, in *customIn) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := scope(c) + in.TemplateName
	if s.st.Custom[k] != nil {
		return nil, core.Errorf(400, "CustomVerificationEmailTemplateAlreadyExists", "Custom verification email template %s already exists.", in.TemplateName)
	}
	if !s.senderVerified(c, in.FromEmailAddress) {
		return nil, core.Errorf(400, "FromEmailAddressNotVerified", "The from email address %s is not verified.", in.FromEmailAddress)
	}
	if s.st.Custom == nil {
		s.st.Custom = map[string]*CustomTemplate{}
	}
	s.st.Custom[k] = &CustomTemplate{in.TemplateName, in.FromEmailAddress, in.TemplateSubject, in.TemplateContent, in.SuccessRedirectionURL, in.FailureRedirectionURL}
	return nil, nil
}

func (s *Service) updateCustomTemplate(c *core.Ctx, in *customIn) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t := s.st.Custom[scope(c)+in.TemplateName]
	if t == nil {
		return nil, noCustom()
	}
	if in.FromEmailAddress != "" && !s.senderVerified(c, in.FromEmailAddress) {
		return nil, core.Errorf(400, "FromEmailAddressNotVerified", "The from email address %s is not verified.", in.FromEmailAddress)
	}
	for _, f := range []struct {
		dst *string
		v   string
	}{{&t.From, in.FromEmailAddress}, {&t.Subject, in.TemplateSubject}, {&t.Content, in.TemplateContent},
		{&t.SuccessURL, in.SuccessRedirectionURL}, {&t.FailureURL, in.FailureRedirectionURL}} {
		if f.v != "" {
			*f.dst = f.v
		}
	}
	return nil, nil
}

func (s *Service) getCustomTemplate(c *core.Ctx, in *struct{ TemplateName string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t := s.st.Custom[scope(c)+in.TemplateName]
	if t == nil {
		return nil, noCustom()
	}
	return struct {
		customOut
		TemplateContent string
	}{customOut{t.Name, t.From, t.Subject, t.SuccessURL, t.FailureURL}, t.Content}, nil
}

func (s *Service) deleteCustomTemplate(c *core.Ctx, in *struct{ TemplateName string }) (any, error) {
	s.mu.Lock()
	delete(s.st.Custom, scope(c)+in.TemplateName)
	s.mu.Unlock()
	return nil, nil
}

func (s *Service) listCustomTemplates(c *core.Ctx, in *struct {
	NextToken  string
	MaxResults int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var all []*CustomTemplate
	for _, k := range core.SortedKeys(s.st.Custom) {
		if strings.HasPrefix(k, scope(c)) {
			all = append(all, s.st.Custom[k])
		}
	}
	page, next, ok := paginate(all, func(t *CustomTemplate) string { return t.Name }, in.NextToken, cmpMax(in.MaxResults))
	if !ok {
		return nil, invalid("Invalid NextToken <%s>.", in.NextToken)
	}
	out := &struct {
		CustomVerificationEmailTemplates []customOut `query:",empty"`
		NextToken                        string
	}{[]customOut{}, next}
	for _, t := range page {
		out.CustomVerificationEmailTemplates = append(out.CustomVerificationEmailTemplates, customOut{t.Name, t.From, t.Subject, t.SuccessURL, t.FailureURL})
	}
	return out, nil
}

// sendCustomVerification puts the template's message in the outbox. The sandbox may not send it.
func (s *Service) sendCustomVerification(c *core.Ctx, in *struct {
	EmailAddress, TemplateName, ConfigurationSetName string
}) (any, error) {
	s.mu.Lock()
	if !s.account(c).Production {
		s.mu.Unlock()
		return nil, core.Errorf(400, "ProductionAccessNotGranted", "Production access not granted. Please request production access prior to sending custom verification emails")
	}
	t := s.st.Custom[scope(c)+in.TemplateName]
	s.mu.Unlock()
	if t == nil {
		return nil, noCustom()
	}
	if !s.hasConfigSet(c, in.ConfigurationSetName) {
		return nil, noConfigSet(in.ConfigurationSetName)
	}
	id, err := s.send(c, Email{Source: t.From, Destination: &Destination{ToAddresses: []string{in.EmailAddress}}, Subject: t.Subject, Body: &Body{HtmlPart: t.Content}}, in.ConfigurationSetName)
	return map[string]string{"MessageId": id}, err
}

// sendBounce: SES sends a bounce for a message it received; pogi checks the sender and stores the notice.
func (s *Service) sendBounce(c *core.Ctx, in *struct {
	OriginalMessageId, BounceSender, Explanation string
	BouncedRecipientInfoList                     []struct{ Recipient, BounceType string }
}) (any, error) {
	s.mu.Lock()
	ok := s.senderVerified(c, in.BounceSender)
	s.mu.Unlock()
	if !ok {
		failed := domainOf(bareAddr(in.BounceSender)) + ", " + in.BounceSender
		return nil, core.Errorf(400, "MessageRejected", "Failed to generate a bounce for <%s>. The following identities are not verified: %s", in.OriginalMessageId, failed)
	}
	var to []string
	for _, r := range in.BouncedRecipientInfoList {
		to = append(to, r.Recipient)
	}
	id, err := s.send(c, Email{Source: in.BounceSender, Destination: &Destination{ToAddresses: to}, Subject: "Delivery Status Notification (Failure)", Body: &Body{TextPart: in.Explanation}}, "")
	return map[string]string{"MessageId": id}, err
}
