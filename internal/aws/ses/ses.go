// Package ses emulates Amazon SES v1 (Query) and SES v2 (REST-JSON under
// /v2/email/) in one service. Every sent message lands in an outbox, served
// LocalStack-style at /_aws/ses.
//
// As on AWS, a new identity is Pending and the account starts in the sandbox: API
// sends need verified senders and recipients until production access is on
// (sendgate.go). SMTP sends are not checked.
package ses

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"mime"
	"net"
	"net/http"
	"net/mail"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

const maxOutbox = 1000

// Service is the SES emulator.
type Service struct {
	hub       *core.Hub
	rpc       *core.RPC
	mux       *http.ServeMux
	mu        sync.Mutex
	st        state
	listeners []net.Listener // SMTP
}

type state struct {
	Identities    map[string]*Identity       `json:"identities"`              // account/region/identity
	Templates     map[string]*Template       `json:"templates"`               // account/region/name
	ConfigSets    map[string]time.Time       `json:"configSets"`              // account/region/name → created
	ConfigDetails map[string]*ConfigSet      `json:"configDetails,omitempty"` // account/region/name → destinations and options
	Outbox        []Email                    `json:"outbox"`                  // the last maxOutbox messages
	RuleSets      map[string]*RuleSet        `json:"ruleSets,omitempty"`      // account/region/name
	ActiveRules   map[string]string          `json:"activeRules,omitempty"`   // account/region/ → active rule set
	Filters       map[string]*Filter         `json:"filters,omitempty"`       // account/region/name
	Accounts      map[string]*Account        `json:"accounts,omitempty"`      // account/region/ → settings
	Custom        map[string]*CustomTemplate `json:"custom,omitempty"`        // custom verification email templates
}

// Identity is an email address or domain; pogi verifies it at once.
type Identity struct {
	Name             string            `json:"name"`
	Domain           bool              `json:"domain"`
	Token            string            `json:"token,omitempty"` // domain verification TXT record
	DkimTokens       []string          `json:"dkimTokens,omitempty"`
	Topics           map[string]string `json:"topics,omitempty"` // Bounce|Complaint|Delivery → SNS topic
	Tags             map[string]string `json:"tags,omitempty"`
	Created          time.Time         `json:"created"`
	Pending          bool              `json:"pending,omitempty"` // not verified yet (state saved before this field existed reads as verified)
	DkimOff          bool              `json:"dkimOff,omitempty"`
	MailFrom         string            `json:"mailFrom,omitempty"`
	MailFromBehavior string            `json:"mailFromBehavior,omitempty"` // RejectMessage; empty is UseDefaultValue
	NoForwarding     bool              `json:"noForwarding,omitempty"`     // feedback forwarding is on unless set
	Headers          map[string]bool   `json:"headers,omitempty"`          // Bounce|Complaint|Delivery → original headers in notifications
	Policies         map[string]string `json:"policies,omitempty"`         // sending authorization policies
}

// Template is an email template, shared by SES v1 and v2.
type Template struct {
	Name    string    `json:"name"`
	Subject string    `json:"subject,omitempty"`
	Text    string    `json:"text,omitempty"`
	Html    string    `json:"html,omitempty"`
	Created time.Time `json:"created"`
}

// Email is one sent message, in the shape of LocalStack's /_aws/ses.
type Email struct {
	Id           string
	Region       string
	Account      string `json:",omitempty"`
	Source       string
	Destination  *Destination `json:",omitempty"`
	Subject      string       `json:",omitempty"`
	Body         *Body        `json:",omitempty"`
	RawData      string       `json:",omitempty"`
	Template     string       `json:",omitempty"`
	TemplateData string       `json:",omitempty"`
	Verification bool         `json:",omitempty"` // the verification message of an identity: not a send, not counted
	Timestamp    time.Time
}

// Destination holds the recipients of a message.
type Destination struct {
	ToAddresses  []string `json:",omitempty"`
	CcAddresses  []string `json:",omitempty"`
	BccAddresses []string `json:",omitempty"`
}

// Body holds the text and HTML parts of a message.
type Body struct {
	TextPart string `json:"text_part"`
	HtmlPart string `json:"html_part"`
}

// New creates the SES service.
func New(hub *core.Hub) *Service {
	s := &Service{hub: hub, mux: http.NewServeMux()}
	s.Reset()
	s.rpc = &core.RPC{XMLNS: "http://ses.amazonaws.com/doc/2010-12-01/", Ops: map[string]core.Handler{
		"SendEmail":                                      core.H(s.sendEmail),
		"SendRawEmail":                                   core.H(s.sendRawEmail),
		"SendTemplatedEmail":                             core.H(s.sendTemplatedEmail),
		"SendBulkTemplatedEmail":                         core.H(s.sendBulkTemplatedEmail),
		"VerifyEmailIdentity":                            core.H(s.verifyEmail),
		"VerifyEmailAddress":                             core.H(s.verifyEmail),
		"VerifyDomainIdentity":                           core.H(s.verifyDomain),
		"VerifyDomainDkim":                               core.H(s.verifyDomainDkim),
		"ListIdentities":                                 core.H(s.listIdentities),
		"ListVerifiedEmailAddresses":                     core.H(s.listVerifiedEmailAddresses),
		"GetIdentityVerificationAttributes":              core.H(s.getVerificationAttributes),
		"GetIdentityDkimAttributes":                      core.H(s.getDkimAttributes),
		"DeleteIdentity":                                 core.H(s.deleteIdentity),
		"DeleteVerifiedEmailAddress":                     core.H(s.deleteIdentity),
		"GetSendQuota":                                   core.H(s.getSendQuota),
		"GetSendStatistics":                              core.H(s.getSendStatistics),
		"GetAccountSendingEnabled":                       core.H(s.getAccountSendingEnabled),
		"UpdateAccountSendingEnabled":                    core.H(s.updateAccountSendingEnabled),
		"UpdateConfigurationSetSendingEnabled":           core.H(s.updateConfigSetSending),
		"UpdateConfigurationSetReputationMetricsEnabled": core.H(s.updateConfigSetReputation),
		"CreateConfigurationSetTrackingOptions":          core.H(s.putTracking(true)),
		"UpdateConfigurationSetTrackingOptions":          core.H(s.putTracking(false)),
		"DeleteConfigurationSetTrackingOptions":          core.H(s.deleteTracking),
		"TestRenderTemplate":                             core.H(s.testRenderTemplate),
		"CreateCustomVerificationEmailTemplate":          core.H(s.createCustomTemplate),
		"UpdateCustomVerificationEmailTemplate":          core.H(s.updateCustomTemplate),
		"GetCustomVerificationEmailTemplate":             core.H(s.getCustomTemplate),
		"DeleteCustomVerificationEmailTemplate":          core.H(s.deleteCustomTemplate),
		"ListCustomVerificationEmailTemplates":           core.H(s.listCustomTemplates),
		"SendCustomVerificationEmail":                    core.H(s.sendCustomVerification),
		"SendBounce":                                     core.H(s.sendBounce),
		"CreateTemplate":                                 core.H(s.createTemplate),
		"UpdateTemplate":                                 core.H(s.updateTemplate),
		"GetTemplate":                                    core.H(s.getTemplate),
		"DeleteTemplate":                                 core.H(s.deleteTemplate),
		"ListTemplates":                                  core.H(s.listTemplates),
		"CreateConfigurationSet":                         core.H(s.createConfigurationSet),
		"DeleteConfigurationSet":                         core.H(s.deleteConfigurationSet),
		"DescribeConfigurationSet":                       core.H(s.describeConfigurationSet),
		"ListConfigurationSets":                          core.H(s.listConfigurationSets),
		"CreateConfigurationSetEventDestination":         core.H(s.createEventDestination),
		"UpdateConfigurationSetEventDestination":         core.H(s.updateEventDestination),
		"DeleteConfigurationSetEventDestination":         core.H(s.deleteEventDestination),
		"PutConfigurationSetDeliveryOptions":             core.H(s.putDeliveryOptionsV1),
		"SetIdentityNotificationTopic":                   core.H(s.setNotificationTopic),
		"GetIdentityNotificationAttributes":              core.H(s.getNotificationAttributes),
		"SetIdentityDkimEnabled":                         core.H(s.setDkimEnabled),
		"SetIdentityMailFromDomain":                      core.H(s.setMailFromDomain),
		"GetIdentityMailFromDomainAttributes":            core.H(s.getMailFromAttributes),
		"SetIdentityFeedbackForwardingEnabled":           core.H(s.setFeedbackForwarding),
		"SetIdentityHeadersInNotificationsEnabled":       core.H(s.setHeadersInNotifications),
		"PutIdentityPolicy":                              core.H(s.putIdentityPolicy),
		"GetIdentityPolicies":                            core.H(s.getIdentityPolicies),
		"ListIdentityPolicies":                           core.H(s.listIdentityPolicies),
		"DeleteIdentityPolicy":                           core.H(s.deleteIdentityPolicy),
		"CreateReceiptRuleSet":                           core.H(s.createReceiptRuleSet),
		"CloneReceiptRuleSet":                            core.H(s.cloneReceiptRuleSet),
		"DeleteReceiptRuleSet":                           core.H(s.deleteReceiptRuleSet),
		"DescribeReceiptRuleSet":                         core.H(s.describeReceiptRuleSet),
		"DescribeActiveReceiptRuleSet":                   core.H(s.describeActiveReceiptRuleSet),
		"SetActiveReceiptRuleSet":                        core.H(s.setActiveReceiptRuleSet),
		"ListReceiptRuleSets":                            core.H(s.listReceiptRuleSets),
		"CreateReceiptRule":                              core.H(s.createReceiptRule),
		"UpdateReceiptRule":                              core.H(s.updateReceiptRule),
		"DescribeReceiptRule":                            core.H(s.describeReceiptRule),
		"DeleteReceiptRule":                              core.H(s.deleteReceiptRule),
		"SetReceiptRulePosition":                         core.H(s.setReceiptRulePosition),
		"ReorderReceiptRuleSet":                          core.H(s.reorderReceiptRuleSet),
		"CreateReceiptFilter":                            core.H(s.createReceiptFilter),
		"DeleteReceiptFilter":                            core.H(s.deleteReceiptFilter),
		"ListReceiptFilters":                             core.H(s.listReceiptFilters),
	}}
	s.routesV2()
	if hub != nil {
		hub.Mount("/_aws/ses/verify", http.HandlerFunc(s.verifyHandler))
		hub.Mount("/_aws/ses", http.HandlerFunc(s.outboxHandler))
	}
	return s
}

func (s *Service) Info() core.Info {
	return core.Info{Name: "ses", Cloud: core.AWS, Title: "SES", Signing: []string{"ses", "email"}, Protocol: "query"}
}

func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/v2/email/") {
		s.mux.ServeHTTP(w, r)
		return
	}
	if r.URL.Path != "/" { // v1 is only POST /; any other path is a v2 (rest-json) call pogi does not serve
		core.WriteJSONError(w, core.C(r), "1.0", core.Errorf(404, "UnknownOperationException", "pogi does not implement %s %s", r.Method, r.URL.Path))
		return
	}
	s.rpc.ServeHTTP(w, r)
}

func (s *Service) Reset() {
	s.mu.Lock()
	s.st = state{Identities: map[string]*Identity{}, Templates: map[string]*Template{}, ConfigSets: map[string]time.Time{}}
	s.mu.Unlock()
}

func (s *Service) Save() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return json.Marshal(s.st)
}

func (s *Service) Load(b []byte) error {
	st := state{Identities: map[string]*Identity{}, Templates: map[string]*Template{}, ConfigSets: map[string]time.Time{}}
	if err := json.Unmarshal(b, &st); err != nil {
		return err
	}
	s.mu.Lock()
	s.st = st
	s.mu.Unlock()
	return nil
}

func scope(c *core.Ctx) string { return c.Account + "/" + c.Region + "/" }

// empty is the output of operations that return nothing ("{}" in REST-JSON).
var empty = struct{}{}

func invalid(format string, a ...any) error {
	return core.Errorf(400, "InvalidParameterValue", format, a...)
}

// ---- sending (shared by v1 and v2) ----

// send stores a message in the outbox, relays it when Config.SMTPRelay is set
// and publishes a Delivery notification when the sender's identity has a
// topic for it.
func (s *Service) send(c *core.Ctx, e Email, configSet string) (string, error) {
	if err := e.refuseLineBreaks(); err != nil {
		return "", err
	}
	e.Id = core.RandHex(8) + "-" + core.UUID() + "-000000"
	e.Region, e.Account, e.Timestamp = c.Region, c.Account, time.Now().UTC()
	if e.Destination == nil {
		e.Destination = &Destination{}
	}
	s.mu.Lock()
	s.st.Outbox = append(s.st.Outbox, e)
	if n := len(s.st.Outbox) - maxOutbox; n > 0 {
		s.st.Outbox = s.st.Outbox[n:]
	}
	topic := s.topic(c, e.Source, "Delivery")
	s.mu.Unlock()
	if s.hub != nil && s.hub.Cfg.SMTPRelay != "" {
		core.Go("ses.relay", func() { s.relay(e) })
	}
	if configSet != "" {
		s.publish(c, e, configSet)
	}
	if topic != "" && s.hub != nil {
		to := slices.Concat(e.Destination.ToAddresses, e.Destination.CcAddresses, e.Destination.BccAddresses)
		ts := e.Timestamp.Format(core.ISO)
		b, _ := json.Marshal(map[string]any{"notificationType": "Delivery",
			"mail": map[string]any{"timestamp": ts, "source": e.Source, "sendingAccountId": c.Account, "messageId": e.Id, "destination": to},
			"delivery": map[string]any{"timestamp": ts, "processingTimeMillis": 0, "recipients": to, "smtpResponse": "250 2.0.0 OK",
				"reportingMTA": "pogi"}})
		if err := s.hub.Deliver(topic, &core.Message{Body: string(b)}); err != nil {
			s.hub.Log.Warn("ses notification failed", "topic", topic, "err", err)
		}
	}
	return e.Id, nil
}

// refuseLineBreaks stops header injection: a CR or LF in the sender, a recipient
// or the subject could add headers (a hidden Bcc) when the message is relayed.
func (e Email) refuseLineBreaks() error {
	d := cmp.Or(e.Destination, &Destination{})
	fields := slices.Concat([]string{e.Source, e.Subject}, d.ToAddresses, d.CcAddresses, d.BccAddresses)
	if slices.ContainsFunc(fields, func(f string) bool { return strings.ContainsAny(f, "\r\n") }) {
		return invalid("Source, recipients and Subject must not contain line breaks.")
	}
	return nil
}

// topic returns the notification topic of the sender's address or domain; lock held.
func (s *Service) topic(c *core.Ctx, source, kind string) string {
	addr := source
	if a, err := mail.ParseAddress(source); err == nil {
		addr = a.Address
	}
	for _, id := range []string{addr, addr[strings.LastIndex(addr, "@")+1:]} {
		if i := s.st.Identities[scope(c)+id]; i != nil && i.Topics[kind] != "" {
			return i.Topics[kind]
		}
	}
	return ""
}

// parseRaw fills subject, sender and recipients from a MIME message.
func parseRaw(data []byte, e *Email) bool {
	m, err := mail.ReadMessage(bytes.NewReader(data))
	if err != nil {
		return false
	}
	e.RawData, e.Subject = string(data), m.Header.Get("Subject")
	if dec, err := new(mime.WordDecoder).DecodeHeader(e.Subject); err == nil {
		e.Subject = dec
	}
	if e.Source == "" {
		e.Source = m.Header.Get("From")
	}
	if e.Destination == nil {
		e.Destination = &Destination{}
		for h, list := range map[string]*[]string{"To": &e.Destination.ToAddresses, "Cc": &e.Destination.CcAddresses, "Bcc": &e.Destination.BccAddresses} {
			addrs, _ := m.Header.AddressList(h)
			for _, a := range addrs {
				*list = append(*list, a.Address)
			}
		}
	}
	return e.Source != ""
}

var placeholder = regexp.MustCompile(`\{\{\s*([^{}\s]+)\s*\}\}`)

// render substitutes {{name}} and {{a.b}} placeholders.
// ponytail: plain substitution, no Handlebars blocks ({{#if}}, {{#each}}).
func render(text string, vars map[string]any) string {
	return placeholder.ReplaceAllStringFunc(text, func(m string) string {
		var v any = vars
		for _, k := range strings.Split(placeholder.FindStringSubmatch(m)[1], ".") {
			obj, _ := v.(map[string]any)
			v = obj[k]
		}
		if v == nil {
			return ""
		}
		return fmt.Sprint(v)
	})
}

// fill renders a template into e; false when the data is not a JSON object.
func fill(e *Email, t Template, data string) bool {
	var vars map[string]any
	if data != "" && json.Unmarshal([]byte(data), &vars) != nil {
		return false
	}
	e.Template, e.TemplateData = t.Name, data
	e.Subject, e.Body = render(t.Subject, vars), &Body{render(t.Text, vars), render(t.Html, vars)}
	return true
}

func (s *Service) template(c *core.Ctx, name string) (Template, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if t := s.st.Templates[scope(c)+name]; t != nil {
		return *t, true
	}
	return Template{}, false
}

func (s *Service) hasConfigSet(c *core.Ctx, name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.st.ConfigSets[scope(c)+name]
	return ok || name == ""
}

func (s *Service) sentLast24h(c *core.Ctx) float64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, e := range s.st.Outbox {
		if e.Account == c.Account && e.Region == c.Region && !e.Verification && time.Since(e.Timestamp) < 24*time.Hour {
			n++
		}
	}
	return float64(n)
}

// ---- SES v1 (Query) ----

type content struct{ Data, Charset string }

type message struct {
	Subject content
	Body    struct{ Text, Html *content }
}

func (m message) body() *Body {
	b := &Body{}
	if m.Body.Text != nil {
		b.TextPart = m.Body.Text.Data
	}
	if m.Body.Html != nil {
		b.HtmlPart = m.Body.Html.Data
	}
	return b
}

func noConfigSet(name string) error {
	return core.Errorf(400, "ConfigurationSetDoesNotExist", "Configuration set <%s> does not exist.", name)
}

func noTemplate(name string) error {
	return core.Errorf(400, "TemplateDoesNotExist", "Template %s does not exist.", name)
}

type tagIn struct{ Name, Value string }

func tagPairs(ts []tagIn) (out [][2]string) {
	for _, t := range ts {
		out = append(out, [2]string{t.Name, t.Value})
	}
	return out
}

func (d *Destination) lists() (to, cc, bcc []string) {
	if d == nil {
		return nil, nil, nil
	}
	return d.ToAddresses, d.CcAddresses, d.BccAddresses
}

// req1 is the sendReq of a v1 call with a Destination.
func req1(source string, d *Destination, set string) sendReq {
	r := sendReq{Source: source, ConfigSet: set, ArnKind: "From"}
	r.To, r.Cc, r.Bcc = d.lists()
	r.NoDestination = len(r.To)+len(r.Cc)+len(r.Bcc) == 0
	return r
}

func (s *Service) sendEmail(c *core.Ctx, in *struct {
	Source               string
	Destination          *Destination
	Message              message
	ReplyToAddresses     []string
	ReturnPath           string
	SourceArn            string
	ReturnPathArn        string
	Tags                 []tagIn
	ConfigurationSetName string
}) (any, error) {
	r := req1(in.Source, in.Destination, in.ConfigurationSetName)
	r.ReplyTo, r.ReturnPath, r.SourceArn, r.ReturnPathArn, r.Tags = in.ReplyToAddresses, in.ReturnPath, in.SourceArn, in.ReturnPathArn, tagPairs(in.Tags)
	if err := s.gate(c, r, false, nil); err != nil {
		return nil, err
	}
	id, err := s.send(c, Email{Source: in.Source, Destination: in.Destination, Subject: in.Message.Subject.Data, Body: in.Message.body()}, in.ConfigurationSetName)
	if err != nil {
		return nil, err
	}
	return map[string]string{"MessageId": id}, nil
}

func (s *Service) sendRawEmail(c *core.Ctx, in *struct {
	Source               string
	Destinations         []string
	RawMessage           struct{ Data []byte }
	FromArn              string
	SourceArn            string
	ReturnPathArn        string
	Tags                 []tagIn
	ConfigurationSetName string
}) (any, error) {
	e := Email{Source: in.Source}
	if len(in.Destinations) > 0 {
		e.Destination = &Destination{ToAddresses: in.Destinations}
	}
	if !parseRaw(in.RawMessage.Data, &e) {
		return nil, invalid("Missing required header 'From'.")
	}
	if in.ConfigurationSetName == "" { // the header names a set when the call does not
		if m, err := mail.ReadMessage(bytes.NewReader(in.RawMessage.Data)); err == nil {
			in.ConfigurationSetName = m.Header.Get("X-SES-CONFIGURATION-SET")
		}
	}
	to, cc, bcc := e.Destination.lists()
	if len(to)+len(cc)+len(bcc) == 0 {
		return nil, invalid("Missing required header 'To'.")
	}
	r := sendReq{Source: e.Source, ConfigSet: in.ConfigurationSetName, To: to, Cc: cc, Bcc: bcc, Tags: tagPairs(in.Tags), ReturnPathArn: in.ReturnPathArn}
	r.SourceArn, r.ArnKind = in.SourceArn, "Source"
	if in.FromArn != "" {
		r.SourceArn, r.ArnKind = in.FromArn, "From"
	}
	if err := s.gate(c, r, false, nil); err != nil {
		return nil, err
	}
	id, err := s.send(c, e, in.ConfigurationSetName)
	if err != nil {
		return nil, err
	}
	return map[string]string{"MessageId": id}, nil
}

func (s *Service) sendTemplatedEmail(c *core.Ctx, in *struct {
	Source               string
	Destination          *Destination
	ReplyToAddresses     []string
	ReturnPath           string
	SourceArn            string
	ReturnPathArn        string
	Tags                 []tagIn
	Template             string
	TemplateArn          string
	TemplateData         string
	ConfigurationSetName string
}) (any, error) {
	r := req1(in.Source, in.Destination, in.ConfigurationSetName)
	r.ReplyTo, r.ReturnPath, r.SourceArn, r.ReturnPathArn, r.Tags = in.ReplyToAddresses, in.ReturnPath, in.SourceArn, in.ReturnPathArn, tagPairs(in.Tags)
	if err := s.gate(c, r, false, nil); err != nil {
		return nil, err
	}
	t, ok := s.template(c, in.Template)
	if !ok {
		return nil, noTemplate(in.Template)
	}
	e := Email{Source: in.Source, Destination: in.Destination}
	if !fill(&e, t, in.TemplateData) {
		return nil, core.Errorf(400, "InvalidTemplate", "Template rendering failed: TemplateData must be valid JSON.")
	}
	id, err := s.send(c, e, in.ConfigurationSetName)
	if err != nil {
		return nil, err
	}
	return map[string]string{"MessageId": id}, nil
}

type bulkStatus struct {
	Status    string
	Error     string `json:",omitempty"`
	MessageId string `json:",omitempty"`
}

func (s *Service) sendBulkTemplatedEmail(c *core.Ctx, in *struct {
	Source               string
	Template             string
	DefaultTemplateData  string
	ReplyToAddresses     []string
	ReturnPath           string
	SourceArn            string
	ReturnPathArn        string
	Tags                 []tagIn
	ConfigurationSetName string
	Destinations         []struct {
		Destination             Destination
		ReplacementTemplateData string
	}
}) (any, error) {
	r := req1(in.Source, &Destination{}, in.ConfigurationSetName)
	r.NoDestination = len(in.Destinations) == 0
	r.ReplyTo, r.ReturnPath, r.SourceArn, r.ReturnPathArn, r.Tags = in.ReplyToAddresses, in.ReturnPath, in.SourceArn, in.ReturnPathArn, tagPairs(in.Tags)
	for _, d := range in.Destinations {
		r.To, r.Cc, r.Bcc = append(r.To, d.Destination.ToAddresses...), append(r.Cc, d.Destination.CcAddresses...), append(r.Bcc, d.Destination.BccAddresses...)
	}
	if err := s.gate(c, r, false, nil); err != nil {
		return nil, err
	}
	t, ok := s.template(c, in.Template)
	if !ok {
		return nil, noTemplate(in.Template)
	}
	out := &struct{ Status []bulkStatus }{}
	for _, d := range in.Destinations {
		vars := map[string]any{}
		json.Unmarshal([]byte(in.DefaultTemplateData), &vars)
		repl := map[string]any{}
		json.Unmarshal([]byte(d.ReplacementTemplateData), &repl)
		maps.Copy(vars, repl)
		data, _ := json.Marshal(vars)
		e := Email{Source: in.Source, Destination: &d.Destination}
		if !fill(&e, t, string(data)) {
			out.Status = append(out.Status, bulkStatus{Status: "InvalidParameterValue", Error: "invalid template data"})
			continue
		}
		id, err := s.send(c, e, in.ConfigurationSetName)
		if err != nil {
			out.Status = append(out.Status, bulkStatus{Status: "InvalidParameterValue", Error: err.Error()})
			continue
		}
		out.Status = append(out.Status, bulkStatus{Status: "Success", MessageId: id})
	}
	return out, nil
}

func (s *Service) getSendQuota(c *core.Ctx, _ *struct{}) (any, error) {
	s.mu.Lock()
	a := s.account(c)
	s.mu.Unlock()
	return map[string]float64{"Max24HourSend": a.maxSend(), "MaxSendRate": a.maxRate(), "SentLast24Hours": s.sentLast24h(c)}, nil
}

type sendDataPoint struct {
	Timestamp                                      core.Time
	DeliveryAttempts, Bounces, Complaints, Rejects int
}

// getSendStatistics counts sent messages in 15-minute buckets over two weeks.
func (s *Service) getSendStatistics(c *core.Ctx, _ *struct{}) (any, error) {
	counts := map[int64]int{}
	s.mu.Lock()
	for _, e := range s.st.Outbox {
		if e.Account == c.Account && e.Region == c.Region && !e.Verification && time.Since(e.Timestamp) < 14*24*time.Hour {
			counts[e.Timestamp.Unix()/900*900]++
		}
	}
	s.mu.Unlock()
	out := &struct {
		SendDataPoints []sendDataPoint `query:",empty"`
	}{[]sendDataPoint{}}
	for _, t := range slices.Sorted(maps.Keys(counts)) {
		out.SendDataPoints = append(out.SendDataPoints, sendDataPoint{Timestamp: core.Time(time.Unix(t, 0).UTC()), DeliveryAttempts: counts[t]})
	}
	return out, nil
}

func (s *Service) getAccountSendingEnabled(c *core.Ctx, _ *struct{}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return map[string]bool{"Enabled": !s.account(c).SendingOff}, nil
}

func (s *Service) updateAccountSendingEnabled(c *core.Ctx, in *struct{ Enabled bool }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.setAccount(c, func(a *Account) { a.SendingOff = !in.Enabled })
	return nil, nil
}

type templateV1 struct {
	TemplateName string
	SubjectPart  string `json:",omitempty"`
	TextPart     string `json:",omitempty"`
	HtmlPart     string `json:",omitempty"`
}

func (s *Service) createTemplate(c *core.Ctx, in *struct{ Template templateV1 }) (any, error) {
	t := in.Template
	if t.TemplateName == "" {
		return nil, core.Errorf(400, "InvalidTemplate", "Template name is required.")
	}
	if t.SubjectPart == "" {
		return nil, invalid("The subject must be specified.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	k := scope(c) + t.TemplateName
	if s.st.Templates[k] != nil {
		return nil, core.Errorf(400, "AlreadyExists", "Template %s already exists for account id %s", t.TemplateName, c.Account)
	}
	s.st.Templates[k] = &Template{t.TemplateName, t.SubjectPart, t.TextPart, t.HtmlPart, time.Now().UTC()}
	return empty, nil
}

func (s *Service) updateTemplate(c *core.Ctx, in *struct{ Template templateV1 }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t := s.st.Templates[scope(c)+in.Template.TemplateName]
	if t == nil {
		return nil, noTemplate(in.Template.TemplateName)
	}
	t.Subject, t.Text, t.Html = in.Template.SubjectPart, in.Template.TextPart, in.Template.HtmlPart
	return empty, nil
}

func (s *Service) getTemplate(c *core.Ctx, in *struct{ TemplateName string }) (any, error) {
	t, ok := s.template(c, in.TemplateName)
	if !ok {
		return nil, noTemplate(in.TemplateName)
	}
	return map[string]templateV1{"Template": {t.Name, t.Subject, t.Text, t.Html}}, nil
}

func (s *Service) deleteTemplate(c *core.Ctx, in *struct{ TemplateName string }) (any, error) {
	s.mu.Lock()
	delete(s.st.Templates, scope(c)+in.TemplateName)
	s.mu.Unlock()
	return empty, nil
}

type templateMeta struct {
	Name             string
	CreatedTimestamp core.Time
}

func (s *Service) listTemplates(c *core.Ctx, in *struct {
	NextToken string
	MaxItems  int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var all []*Template
	for _, k := range core.SortedKeys(s.st.Templates) {
		if strings.HasPrefix(k, scope(c)) {
			all = append(all, s.st.Templates[k])
		}
	}
	page, next, ok := paginate(all, func(t *Template) string { return t.Name }, in.NextToken, cmpMax(in.MaxItems))
	if !ok {
		return nil, invalid("Invalid PageToken <%s>.", in.NextToken)
	}
	out := &struct {
		TemplatesMetadata []templateMeta `query:",empty"`
		NextToken         string
	}{[]templateMeta{}, next}
	for _, t := range page {
		out.TemplatesMetadata = append(out.TemplatesMetadata, templateMeta{t.Name, core.Time(t.Created)})
	}
	return out, nil
}

type configSet struct{ Name string }

func (s *Service) createConfigurationSet(c *core.Ctx, in *struct{ ConfigurationSet configSet }) (any, error) {
	name := in.ConfigurationSet.Name
	if !configSetName.MatchString(name) {
		return nil, invalid("Invalid configuration set name <%s>: only alphanumeric ASCII characters, '_', and '-' are allowed.", name)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.st.ConfigSets[scope(c)+name]; ok {
		return nil, core.Errorf(400, "ConfigurationSetAlreadyExists", "Configuration set <%s> already exists.", name)
	}
	s.st.ConfigSets[scope(c)+name] = time.Now().UTC()
	return empty, nil
}

func (s *Service) deleteConfigurationSet(c *core.Ctx, in *struct{ ConfigurationSetName string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.st.ConfigSets[scope(c)+in.ConfigurationSetName]; !ok {
		return nil, noConfigSet(in.ConfigurationSetName)
	}
	delete(s.st.ConfigSets, scope(c)+in.ConfigurationSetName)
	delete(s.st.ConfigDetails, scope(c)+in.ConfigurationSetName)
	return empty, nil
}

func (s *Service) listConfigurationSets(c *core.Ctx, in *struct {
	NextToken string
	MaxItems  int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var all []string
	for _, k := range core.SortedKeys(s.st.ConfigSets) {
		if n, ok := strings.CutPrefix(k, scope(c)); ok {
			all = append(all, n)
		}
	}
	page, next, ok := paginate(all, func(n string) string { return n }, in.NextToken, cmpMax(in.MaxItems))
	if !ok {
		return nil, invalid("Invalid NextToken <%s>.", in.NextToken)
	}
	out := &struct {
		ConfigurationSets []configSet `query:",empty"`
		NextToken         string
	}{[]configSet{}, next}
	for _, n := range page {
		out.ConfigurationSets = append(out.ConfigurationSets, configSet{n})
	}
	return out, nil
}

// ---- SES v2 (REST-JSON) ----

func (s *Service) routesV2() {
	route := func(pattern, op string, h func(*core.Ctx, *http.Request) (any, error)) {
		s.mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			c := core.C(r)
			c.Op = op
			out, err := any(nil), c.Intercept()
			if err == nil {
				out, err = h(c, r)
			}
			if err != nil {
				core.RESTJSONError(w, c, err)
				return
			}
			core.RESTJSON(w, c, http.StatusOK, out)
		})
	}
	route("POST /v2/email/outbound-emails", "SendEmail", s.sendEmailV2)
	route("POST /v2/email/identities", "CreateEmailIdentity", s.createIdentityV2)
	route("GET /v2/email/identities", "ListEmailIdentities", s.listIdentitiesV2)
	route("POST /v2/email/list-identities", "ListEmailIdentities", s.listIdentitiesV2) // newer SDKs
	route("GET /v2/email/identities/{id}", "GetEmailIdentity", s.getIdentityV2)
	route("DELETE /v2/email/identities/{id}", "DeleteEmailIdentity", s.deleteIdentityV2)
	route("PUT /v2/email/identities/{id}/dkim", "PutEmailIdentityDkimAttributes", s.putDkimV2)
	route("PUT /v2/email/identities/{id}/feedback", "PutEmailIdentityFeedbackAttributes", s.putFeedbackV2)
	route("PUT /v2/email/identities/{id}/mail-from", "PutEmailIdentityMailFromAttributes", s.putMailFromV2)
	route("GET /v2/email/identities/{id}/policies", "GetEmailIdentityPolicies", s.identityPolicyV2("get"))
	route("POST /v2/email/identities/{id}/policies/{policy}", "CreateEmailIdentityPolicy", s.identityPolicyV2("create"))
	route("PUT /v2/email/identities/{id}/policies/{policy}", "UpdateEmailIdentityPolicy", s.identityPolicyV2("update"))
	route("DELETE /v2/email/identities/{id}/policies/{policy}", "DeleteEmailIdentityPolicy", s.identityPolicyV2("delete"))
	route("POST /v2/email/templates", "CreateEmailTemplate", s.putTemplateV2(true))
	route("PUT /v2/email/templates/{name}", "UpdateEmailTemplate", s.putTemplateV2(false))
	route("GET /v2/email/templates", "ListEmailTemplates", s.listTemplatesV2)
	route("GET /v2/email/templates/{name}", "GetEmailTemplate", s.getTemplateV2)
	route("DELETE /v2/email/templates/{name}", "DeleteEmailTemplate", s.deleteTemplateV2)
	route("GET /v2/email/account", "GetAccount", s.getAccountV2)
	route("PUT /v2/email/account/sending", "PutAccountSendingAttributes", s.putAccountSendingV2)
	route("POST /v2/email/account/details", "PutAccountDetails", s.putAccountDetailsV2)
	route("POST /v2/email/configuration-sets", "CreateConfigurationSet", s.createConfigurationSetV2)
	route("GET /v2/email/configuration-sets", "ListConfigurationSets", s.listConfigurationSetsV2)
	route("POST /v2/email/list-configuration-sets", "ListConfigurationSets", s.listConfigurationSetsV2) // newer SDKs
	route("POST /v2/email/tags", "TagResource", s.tagResourceV2)
	route("DELETE /v2/email/tags", "UntagResource", s.untagResourceV2)
	route("GET /v2/email/tags", "ListTagsForResource", s.listTagsV2)
	route("GET /v2/email/configuration-sets/{name}", "GetConfigurationSet", s.getConfigurationSetV2)
	route("DELETE /v2/email/configuration-sets/{name}", "DeleteConfigurationSet", s.deleteConfigurationSetV2)
	for path, key := range options {
		route("PUT /v2/email/configuration-sets/{name}/"+path, "PutConfigurationSet"+key, s.putOptionV2(key))
	}
	route("POST /v2/email/configuration-sets/{name}/event-destinations", "CreateConfigurationSetEventDestination", s.createEventDestinationV2)
	route("GET /v2/email/configuration-sets/{name}/event-destinations", "GetConfigurationSetEventDestinations", s.getEventDestinationsV2)
	route("PUT /v2/email/configuration-sets/{name}/event-destinations/{dest}", "UpdateConfigurationSetEventDestination", s.updateEventDestinationV2)
	route("DELETE /v2/email/configuration-sets/{name}/event-destinations/{dest}", "DeleteConfigurationSetEventDestination", s.deleteEventDestinationV2)
	route("/", "Unknown", func(c *core.Ctx, r *http.Request) (any, error) {
		return nil, core.Errorf(501, "NotImplemented", "pogi does not implement SES v2 %s %s", r.Method, r.URL.Path)
	})
}

func decode(r *http.Request, v any) error {
	if b := core.Body(r); len(b) > 0 && json.Unmarshal(b, v) != nil {
		return core.Errorf(400, "BadRequestException", "Could not parse the request body as JSON.")
	}
	return nil
}

func notFound(format string, a ...any) error {
	return core.Errorf(404, "NotFoundException", format, a...)
}

func badRequest(format string, a ...any) error {
	return core.Errorf(400, "BadRequestException", format, a...)
}

type templateContent struct {
	Subject string `json:",omitempty"`
	Text    string `json:",omitempty"`
	Html    string `json:",omitempty"`
}

func (s *Service) sendEmailV2(c *core.Ctx, r *http.Request) (any, error) {
	var in struct {
		FromEmailAddress               string
		FromEmailAddressIdentityArn    string
		ReplyToAddresses               []string
		FeedbackForwardingEmailAddress string
		Destination                    *Destination
		EmailTags                      []tagIn
		ConfigurationSetName           string
		Content                        struct {
			Simple   *message
			Raw      *struct{ Data []byte }
			Template *struct {
				TemplateName    string
				TemplateData    string
				TemplateContent *templateContent
			}
		}
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	e := Email{Source: in.FromEmailAddress, Destination: in.Destination}
	var tmpl Template
	lookup := func() error { return nil }
	switch ct := in.Content; {
	case ct.Raw != nil:
		if !parseRaw(ct.Raw.Data, &e) {
			return nil, badRequest("Missing required header 'From'.")
		}
	case in.FromEmailAddress == "":
		return nil, badRequest("FromEmailAddress is required.")
	case ct.Simple != nil:
		e.Subject, e.Body = ct.Simple.Subject.Data, ct.Simple.body()
	case ct.Template != nil:
		lookup = func() error {
			t, ok := s.template(c, ct.Template.TemplateName)
			if tc := ct.Template.TemplateContent; tc != nil {
				t, ok = Template{Subject: tc.Subject, Text: tc.Text, Html: tc.Html}, true
			}
			if !ok {
				return notFound("Template %s does not exist.", ct.Template.TemplateName)
			}
			tmpl = t
			return nil
		}
	default:
		return nil, badRequest("Content must contain Simple, Raw or Template.")
	}
	q := sendReq{Source: e.Source, ConfigSet: in.ConfigurationSetName, ReplyTo: in.ReplyToAddresses, Tags: tagPairs(in.EmailTags), SourceArn: in.FromEmailAddressIdentityArn, ArnKind: "From"}
	q.To, q.Cc, q.Bcc = e.Destination.lists()
	q.NoDestination = len(q.To)+len(q.Cc)+len(q.Bcc) == 0
	if err := s.gate(c, q, true, lookup); err != nil {
		return nil, err
	}
	if t := in.Content.Template; t != nil {
		if !fill(&e, tmpl, t.TemplateData) {
			return nil, badRequest("TemplateData must be a JSON object.")
		}
	}
	id, err := s.send(c, e, in.ConfigurationSetName)
	if err != nil {
		return nil, err
	}
	return map[string]string{"MessageId": id}, nil
}

func (s *Service) putTemplateV2(create bool) func(*core.Ctx, *http.Request) (any, error) {
	return func(c *core.Ctx, r *http.Request) (any, error) {
		var in struct {
			TemplateName    string
			TemplateContent templateContent
		}
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		if !create {
			in.TemplateName = r.PathValue("name")
		}
		if in.TemplateName == "" {
			return nil, badRequest("TemplateName is required.")
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		k, tc := scope(c)+in.TemplateName, in.TemplateContent
		switch t := s.st.Templates[k]; {
		case create && t != nil:
			return nil, core.Errorf(400, "AlreadyExistsException", "Template %s already exists.", in.TemplateName)
		case !create && t == nil:
			return nil, notFound("Template %s does not exist.", in.TemplateName)
		case create:
			s.st.Templates[k] = &Template{in.TemplateName, tc.Subject, tc.Text, tc.Html, time.Now().UTC()}
		default:
			t.Subject, t.Text, t.Html = tc.Subject, tc.Text, tc.Html
		}
		return empty, nil
	}
}

type templateMetaV2 struct {
	TemplateName     string
	CreatedTimestamp core.Time
}

func (s *Service) listTemplatesV2(c *core.Ctx, r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := &struct{ TemplatesMetadata []templateMetaV2 }{[]templateMetaV2{}}
	for _, k := range core.SortedKeys(s.st.Templates) {
		if t := s.st.Templates[k]; strings.HasPrefix(k, scope(c)) {
			out.TemplatesMetadata = append(out.TemplatesMetadata, templateMetaV2{t.Name, core.Time(t.Created)})
		}
	}
	return out, nil
}

func (s *Service) getTemplateV2(c *core.Ctx, r *http.Request) (any, error) {
	t, ok := s.template(c, r.PathValue("name"))
	if !ok {
		return nil, notFound("Template %s does not exist.", r.PathValue("name"))
	}
	return map[string]any{"TemplateName": t.Name, "TemplateContent": templateContent{t.Subject, t.Text, t.Html}}, nil
}

func (s *Service) deleteTemplateV2(c *core.Ctx, r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := scope(c) + r.PathValue("name")
	if s.st.Templates[k] == nil {
		return nil, notFound("Template %s does not exist.", r.PathValue("name"))
	}
	delete(s.st.Templates, k)
	return empty, nil
}

func (s *Service) getAccountV2(c *core.Ctx, r *http.Request) (any, error) {
	s.mu.Lock()
	a := s.account(c)
	s.mu.Unlock()
	return map[string]any{"SendingEnabled": !a.SendingOff, "ProductionAccessEnabled": a.Production, "EnforcementStatus": "HEALTHY",
		"DedicatedIpAutoWarmupEnabled": false,
		"SendQuota":                    map[string]float64{"Max24HourSend": a.maxSend(), "MaxSendRate": a.maxRate(), "SentLast24Hours": s.sentLast24h(c)}}, nil
}

func (s *Service) putAccountSendingV2(c *core.Ctx, r *http.Request) (any, error) {
	var in struct{ SendingEnabled bool }
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.setAccount(c, func(a *Account) { a.SendingOff = !in.SendingEnabled })
	return empty, nil
}

func (s *Service) putAccountDetailsV2(c *core.Ctx, r *http.Request) (any, error) {
	var in struct {
		MailType, WebsiteURL, UseCaseDescription string
		ProductionAccessEnabled                  *bool
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if in.ProductionAccessEnabled != nil {
		s.setAccount(c, func(a *Account) { a.Production = *in.ProductionAccessEnabled })
	}
	return empty, nil
}

// ---- outbox, console ----

// Outbox returns the sent messages, oldest first.
func (s *Service) Outbox() []Email {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.st.Outbox)
}

// ClearOutbox forgets the sent messages (the console's "Clear inbox").
func (s *Service) ClearOutbox() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.st.Outbox = nil
}

// outboxHandler serves LocalStack's GET/DELETE /_aws/ses[?id=…][&email=…].
func (s *Service) outboxHandler(w http.ResponseWriter, r *http.Request) {
	id, email := r.URL.Query().Get("id"), r.URL.Query().Get("email")
	switch r.Method {
	case http.MethodGet:
		out := []Email{}
		for _, e := range s.Outbox() {
			if (id == "" || e.Id == id) && (email == "" || e.Source == email) {
				out = append(out, e)
			}
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"messages": out})
	case http.MethodDelete:
		s.mu.Lock()
		s.st.Outbox = slices.DeleteFunc(s.st.Outbox, func(e Email) bool { return id == "" || e.Id == id })
		s.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// Resources lists identities, templates and the outbox.
func (s *Service) Resources() []core.Table {
	s.mu.Lock()
	defer s.mu.Unlock()
	ids := core.Table{Name: "Identities", Columns: []string{"Identity", "Type", "Region", "Account"}}
	for _, k := range core.SortedKeys(s.st.Identities) {
		i := s.st.Identities[k]
		ids.Rows = append(ids.Rows, []string{i.Name, identityType(i), strings.Split(k, "/")[1], strings.Split(k, "/")[0]})
	}
	ts := core.Table{Name: "Templates", Columns: []string{"Name", "Subject", "Region", "Account"}}
	for _, k := range core.SortedKeys(s.st.Templates) {
		t := s.st.Templates[k]
		ts.Rows = append(ts.Rows, []string{t.Name, t.Subject, strings.Split(k, "/")[1], strings.Split(k, "/")[0]})
	}
	ob := core.Table{Name: "Outbox", Columns: []string{"Id", "From", "To", "Subject", "Sent", "Account"}}
	for _, e := range slices.Backward(s.st.Outbox) {
		ob.Rows = append(ob.Rows, []string{e.Id, e.Source, strings.Join(e.Destination.ToAddresses, ", "), e.Subject, e.Timestamp.Format(time.RFC3339), e.Account})
	}
	return []core.Table{ids, ts, ob}
}

// Inspect returns an identity, a template or a sent message.
func (s *Service) Inspect(table, id string) any {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch table {
	case "Identities":
		for _, i := range s.st.Identities {
			if i.Name == id {
				cp := *i
				cp.Topics, cp.Tags = maps.Clone(i.Topics), maps.Clone(i.Tags)
				return cp
			}
		}
	case "Templates":
		for _, t := range s.st.Templates {
			if t.Name == id {
				return *t
			}
		}
	case "Outbox":
		for _, e := range s.st.Outbox {
			if e.Id == id {
				return e
			}
		}
	}
	return nil
}
