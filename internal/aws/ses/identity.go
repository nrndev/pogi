package ses

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/mail"
	"slices"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// Identities. Like AWS, a new identity is Pending. pogi verifies it on its own in two ways:
//   - an email address: the verification message in the outbox holds a link to GET /_aws/ses/verify?identity=...;
//     open it (or POST to it) and the address is verified;
//   - a domain: it is verified as soon as pogi's Route 53 holds the TXT record _amazonses.<domain> with the
//     identity's token, or the three DKIM CNAME records. DKIM and MAIL FROM follow their own records the same way.

// dns reports whether the account's Route 53 holds a record; false when Route 53 is not running.
func (s *Service) dns(account, name, typ, value string) bool {
	if s.hub == nil {
		return false
	}
	r, ok := s.hub.Service("route53").(interface {
		HasRecord(account, name, typ, value string) bool
	})
	return ok && r.HasRecord(account, name, typ, value)
}

// verified reports whether the identity may send, and records a verification found in DNS; lock held.
func (s *Service) verified(c *core.Ctx, i *Identity) bool {
	if !i.Pending {
		return true
	}
	if i.Domain && (s.dns(c.Account, "_amazonses."+i.Name, "TXT", i.Token) || s.dkimDone(c, i)) {
		i.Pending = false
	}
	return !i.Pending
}

// dkimDone: all three DKIM CNAME records exist; lock held.
func (s *Service) dkimDone(c *core.Ctx, i *Identity) bool {
	return len(i.DkimTokens) == 3 && !slices.ContainsFunc(i.DkimTokens, func(t string) bool {
		return !s.dns(c.Account, t+"._domainkey."+i.Name, "CNAME", t+".dkim.amazonses.com")
	})
}

func (s *Service) dkimStatus(c *core.Ctx, i *Identity) string {
	switch {
	case i.DkimTokens == nil:
		return "NotStarted"
	case s.dkimDone(c, i):
		return "Success"
	}
	return "Pending"
}

func (s *Service) mailFromStatus(c *core.Ctx, i *Identity) string {
	if s.dns(c.Account, i.MailFrom, "MX", "feedback-smtp."+c.Region+".amazonses.com") {
		return "Success"
	}
	return "Pending"
}

// senderVerified reports whether an address (or its domain) is a verified identity; lock held.
func (s *Service) senderVerified(c *core.Ctx, addr string) bool {
	if a, err := mail.ParseAddress(addr); err == nil {
		addr = a.Address
	}
	for _, n := range []string{addr, addr[strings.LastIndex(addr, "@")+1:]} {
		if i := s.st.Identities[scope(c)+n]; i != nil && s.verified(c, i) {
			return true
		}
	}
	return false
}

// verify registers (or returns) a pending identity; lock held.
func (s *Service) verify(c *core.Ctx, name string) (*Identity, bool) {
	k := scope(c) + name
	if i := s.st.Identities[k]; i != nil {
		return i, false
	}
	i := &Identity{Name: name, Domain: !strings.Contains(name, "@"), Created: time.Now().UTC(), Pending: true}
	if i.Domain {
		b := make([]byte, 32)
		rand.Read(b)
		i.Token = base64.StdEncoding.EncodeToString(b)
	}
	s.st.Identities[k] = i
	return i, true
}

func dkimTokens() []string {
	const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
	return []string{core.RandString(32, alphabet), core.RandString(32, alphabet), core.RandString(32, alphabet)}
}

// requestVerification puts the verification message of an email identity in the outbox; lock held.
func (s *Service) requestVerification(c *core.Ctx, i *Identity) {
	link := "http://" + c.Host + "/_aws/ses/verify?identity=" + i.Name
	s.st.Outbox = append(s.st.Outbox, Email{Id: core.RandHex(8) + "-" + core.UUID() + "-000000", Region: c.Region, Account: c.Account,
		Source: "no-reply-aws@amazon.com", Destination: &Destination{ToAddresses: []string{i.Name}}, Verification: true,
		Subject: "Amazon Web Services – Email Address Verification Request in region " + c.Region,
		Body:    &Body{TextPart: "Open this link to verify " + i.Name + " with pogi:\n" + link + "\n"}, Timestamp: time.Now().UTC()})
	if n := len(s.st.Outbox) - maxOutbox; n > 0 {
		s.st.Outbox = s.st.Outbox[n:]
	}
}

func (s *Service) verifyEmail(c *core.Ctx, in *struct{ EmailAddress string }) (any, error) {
	if _, err := mail.ParseAddress(in.EmailAddress); err != nil || !strings.Contains(in.EmailAddress, "@") {
		return nil, invalid("Invalid email address <%s>.", in.EmailAddress)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if i, created := s.verify(c, in.EmailAddress); created || i.Pending {
		s.requestVerification(c, i)
	}
	return empty, nil
}

func (s *Service) verifyDomain(c *core.Ctx, in *struct{ Domain string }) (any, error) {
	if in.Domain == "" || strings.Contains(in.Domain, "@") {
		return nil, invalid("Invalid domain name <%s>.", in.Domain)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	i, _ := s.verify(c, in.Domain)
	return map[string]string{"VerificationToken": i.Token}, nil
}

func (s *Service) verifyDomainDkim(c *core.Ctx, in *struct{ Domain string }) (any, error) {
	if in.Domain == "" || strings.Contains(in.Domain, "@") {
		return nil, invalid("Invalid domain name <%s>.", in.Domain)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	i, _ := s.verify(c, in.Domain)
	if i.DkimTokens == nil {
		i.DkimTokens = dkimTokens()
	}
	return map[string][]string{"DkimTokens": i.DkimTokens}, nil
}

// identities returns the caller's identities, sorted; lock held.
func (s *Service) identities(c *core.Ctx) []*Identity {
	var out []*Identity
	for _, k := range core.SortedKeys(s.st.Identities) {
		if strings.HasPrefix(k, scope(c)) {
			out = append(out, s.st.Identities[k])
		}
	}
	return out
}

// ---- paging: a token is the base64 of the first name of the next page, shared by v1 and v2 ----

const tokenPrefix = "pogi:"

func pageToken(next string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(tokenPrefix + next))
}

// paginate cuts a sorted list at token and max; bad is false for a token pogi did not hand out.
func paginate[T any](items []T, name func(T) string, token string, max int) (page []T, next string, ok bool) {
	if token != "" {
		b, err := base64.RawURLEncoding.DecodeString(token)
		if err != nil || !strings.HasPrefix(string(b), tokenPrefix) {
			return nil, "", false
		}
		from := strings.TrimPrefix(string(b), tokenPrefix)
		items = items[slices.IndexFunc(items, func(x T) bool { return name(x) >= from }):]
		if len(items) > 0 && name(items[0]) < from {
			items = nil
		}
	}
	if max > 0 && len(items) > max {
		return items[:max], pageToken(name(items[max])), true
	}
	return items, "", true
}

func (s *Service) listIdentities(c *core.Ctx, in *struct {
	IdentityType, NextToken string
	MaxItems                int
}) (any, error) {
	if in.IdentityType != "" && in.IdentityType != "Domain" && in.IdentityType != "EmailAddress" {
		return nil, core.Errorf(400, "ValidationError", "1 validation error detected: Value at 'identityType' failed to satisfy constraint: Member must satisfy enum value set: [Domain, EmailAddress]")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var all []*Identity
	for _, i := range s.identities(c) {
		if in.IdentityType == "" || in.IdentityType == "Domain" == i.Domain {
			all = append(all, i)
		}
	}
	page, next, ok := paginate(all, func(i *Identity) string { return i.Name }, in.NextToken, cmpMax(in.MaxItems))
	if !ok {
		return nil, invalid("Invalid NextToken <%s>.", in.NextToken)
	}
	out := &struct {
		Identities []string `query:",empty"`
		NextToken  string
	}{[]string{}, next}
	for _, i := range page {
		out.Identities = append(out.Identities, i.Name)
	}
	return out, nil
}

func cmpMax(n int) int {
	if n <= 0 || n > 1000 {
		return 1000
	}
	return n
}

func (s *Service) listVerifiedEmailAddresses(c *core.Ctx, _ *struct{}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := &struct {
		VerifiedEmailAddresses []string `query:",empty"`
	}{[]string{}}
	for _, i := range s.identities(c) {
		if !i.Domain && s.verified(c, i) {
			out.VerifiedEmailAddresses = append(out.VerifiedEmailAddresses, i.Name)
		}
	}
	return out, nil
}

func status(pending bool) string {
	if pending {
		return "Pending"
	}
	return "Success"
}

type verification struct {
	VerificationStatus string
	VerificationToken  string `json:",omitempty"`
}

// attrs builds the map output of the Get...Attributes calls: unknown identities are left out, as SES does.
func attrs[T any](s *Service, c *core.Ctx, names []string, f func(*Identity) T) map[string]T {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]T{}
	for _, n := range names {
		if i := s.st.Identities[scope(c)+n]; i != nil {
			out[n] = f(i)
		}
	}
	return out
}

func (s *Service) getVerificationAttributes(c *core.Ctx, in *struct{ Identities []string }) (any, error) {
	s.mu.Lock()
	for _, n := range in.Identities {
		if i := s.st.Identities[scope(c)+n]; i != nil {
			s.verified(c, i)
		}
	}
	s.mu.Unlock()
	return &struct {
		VerificationAttributes map[string]verification `query:",empty"`
	}{attrs(s, c, in.Identities, func(i *Identity) verification {
		return verification{status(i.Pending), i.Token}
	})}, nil
}

type dkimAttributes struct {
	DkimEnabled            bool
	DkimVerificationStatus string
	DkimTokens             []string `json:",omitempty"`
	SigningKeyOrigin       string
}

func (i *Identity) dkimOn() bool { return i.DkimTokens != nil && !i.DkimOff }

func (s *Service) getDkimAttributes(c *core.Ctx, in *struct{ Identities []string }) (any, error) {
	s.mu.Lock()
	for _, n := range in.Identities {
		if i := s.st.Identities[scope(c)+n]; i != nil {
			s.verified(c, i)
		}
	}
	s.mu.Unlock()
	return &struct {
		DkimAttributes map[string]dkimAttributes `query:",empty"`
	}{attrs(s, c, in.Identities, func(i *Identity) dkimAttributes {
		return dkimAttributes{i.dkimOn(), s.dkimStatus(c, i), i.DkimTokens, "AWS_SES"}
	})}, nil
}

func (s *Service) setDkimEnabled(c *core.Ctx, in *struct {
	Identity    string
	DkimEnabled bool
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	i := s.st.Identities[scope(c)+in.Identity]
	if i == nil || i.DkimTokens == nil {
		return nil, invalid("Domain %s is not verified for DKIM signing.", in.Identity)
	}
	i.DkimOff = !in.DkimEnabled
	return empty, nil
}

type mailFrom struct {
	BehaviorOnMXFailure  string
	MailFromDomain       string `json:",omitempty"`
	MailFromDomainStatus string `json:",omitempty"`
}

func (s *Service) getMailFromAttributes(c *core.Ctx, in *struct{ Identities []string }) (any, error) {
	return &struct {
		MailFromDomainAttributes map[string]mailFrom `query:",empty"`
	}{attrs(s, c, in.Identities, func(i *Identity) mailFrom {
		m := mailFrom{BehaviorOnMXFailure: cmpOr(i.MailFromBehavior, "UseDefaultValue")}
		if i.MailFrom != "" {
			m.MailFromDomain, m.MailFromDomainStatus = i.MailFrom, s.mailFromStatus(c, i)
		}
		return m
	})}, nil
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func (s *Service) setMailFromDomain(c *core.Ctx, in *struct{ Identity, MailFromDomain, BehaviorOnMXFailure string }) (any, error) {
	if b := in.BehaviorOnMXFailure; b != "" && b != "UseDefaultValue" && b != "RejectMessage" {
		return nil, core.Errorf(400, "ValidationError", "1 validation error detected: Value '%s' at 'behaviorOnMXFailure' failed to satisfy constraint: Member must satisfy enum value set: [RejectMessage, UseDefaultValue]", b)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	i := s.st.Identities[scope(c)+in.Identity]
	if i == nil {
		return nil, invalid("Identity <%s> is invalid. Must be a verified email address or domain.", in.Identity)
	}
	if err := checkMailFrom(i, in.MailFromDomain); err != nil {
		return nil, err
	}
	i.MailFrom, i.MailFromBehavior = in.MailFromDomain, in.BehaviorOnMXFailure
	return empty, nil
}

// checkMailFrom: a MAIL FROM domain must sit under the identity's domain (an address's own domain).
func checkMailFrom(i *Identity, domain string) error {
	if domain == "" {
		return nil
	}
	base := i.Name
	if !i.Domain {
		base = base[strings.LastIndex(base, "@")+1:]
	}
	if !strings.HasSuffix(strings.ToLower(domain), "."+strings.ToLower(base)) {
		return invalid("Provided MAIL-FROM domain <%s> is not subdomain of the domain of the identity <%s>.", domain, i.Name)
	}
	return nil
}

func (s *Service) deleteIdentity(c *core.Ctx, in *struct{ Identity, EmailAddress string }) (any, error) {
	s.mu.Lock()
	delete(s.st.Identities, scope(c)+in.Identity+in.EmailAddress)
	s.mu.Unlock()
	return empty, nil
}

// withIdentity runs f on a known identity of v1 calls; lock taken.
func (s *Service) withIdentity(c *core.Ctx, name string, f func(*Identity) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	i := s.st.Identities[scope(c)+name]
	if i == nil {
		return invalid("Identity <%s> is invalid. Must be a verified email address or domain.", name)
	}
	return f(i)
}

func (s *Service) setNotificationTopic(c *core.Ctx, in *struct{ Identity, NotificationType, SnsTopic string }) (any, error) {
	if !slices.Contains([]string{"Bounce", "Complaint", "Delivery"}, in.NotificationType) {
		return nil, invalid("Invalid notification type <%s>.", in.NotificationType)
	}
	if in.SnsTopic != "" && !s.has("sns", "Topics", in.SnsTopic) {
		return nil, invalid("SNS topic %s is invalid.", in.SnsTopic)
	}
	return empty, s.withIdentity(c, in.Identity, func(i *Identity) error {
		if i.Topics == nil {
			i.Topics = map[string]string{}
		}
		i.Topics[in.NotificationType] = in.SnsTopic
		if in.SnsTopic == "" {
			delete(i.Topics, in.NotificationType)
		}
		return nil
	})
}

func (s *Service) setFeedbackForwarding(c *core.Ctx, in *struct {
	Identity          string
	ForwardingEnabled bool
}) (any, error) {
	return empty, s.withIdentity(c, in.Identity, func(i *Identity) error {
		i.NoForwarding = !in.ForwardingEnabled
		return nil
	})
}

func (s *Service) setHeadersInNotifications(c *core.Ctx, in *struct {
	Identity, NotificationType string
	Enabled                    bool
}) (any, error) {
	if !slices.Contains([]string{"Bounce", "Complaint", "Delivery"}, in.NotificationType) {
		return nil, core.Errorf(400, "ValidationError", "1 validation error detected: Value '%s' at 'notificationType' failed to satisfy constraint: Member must satisfy enum value set: [Bounce, Complaint, Delivery]", in.NotificationType)
	}
	return empty, s.withIdentity(c, in.Identity, func(i *Identity) error {
		if i.Headers == nil {
			i.Headers = map[string]bool{}
		}
		i.Headers[in.NotificationType] = in.Enabled
		return nil
	})
}

type notificationAttributes struct {
	BounceTopic, ComplaintTopic, DeliveryTopic                                                                         string `json:",omitempty"`
	ForwardingEnabled                                                                                                  bool
	HeadersInBounceNotificationsEnabled, HeadersInComplaintNotificationsEnabled, HeadersInDeliveryNotificationsEnabled bool
}

func (s *Service) getNotificationAttributes(c *core.Ctx, in *struct{ Identities []string }) (any, error) {
	return &struct {
		NotificationAttributes map[string]notificationAttributes `query:",empty"`
	}{attrs(s, c, in.Identities, func(i *Identity) notificationAttributes {
		return notificationAttributes{BounceTopic: i.Topics["Bounce"], ComplaintTopic: i.Topics["Complaint"],
			DeliveryTopic: i.Topics["Delivery"], ForwardingEnabled: !i.NoForwarding,
			HeadersInBounceNotificationsEnabled:    i.Headers["Bounce"],
			HeadersInComplaintNotificationsEnabled: i.Headers["Complaint"],
			HeadersInDeliveryNotificationsEnabled:  i.Headers["Delivery"]}
	})}, nil
}

// ---- identity policies (sending authorization) ----

const maxPolicy = 4000

// checkPolicy applies SES's own rules on top of JSON: a size limit, and ARNs for every Resource.
func checkPolicy(doc string) error {
	if len(doc) > maxPolicy {
		return core.Errorf(400, "InvalidPolicy", "The policy size, %d, is larger than the max policy size, %d. ", len(doc), maxPolicy)
	}
	var p struct{ Statement any }
	if json.Unmarshal([]byte(doc), &p) != nil {
		return core.Errorf(400, "InvalidPolicy", "Unable to parse policy.")
	}
	stmts, _ := p.Statement.([]any)
	if m, ok := p.Statement.(map[string]any); ok {
		stmts = []any{m}
	}
	for _, st := range stmts {
		m, _ := st.(map[string]any)
		var res []any
		switch r := m["Resource"].(type) {
		case []any:
			res = r
		case string:
			res = []any{r}
		}
		for _, r := range res {
			if str, _ := r.(string); !strings.HasPrefix(str, "arn:") {
				return core.Errorf(400, "InvalidPolicy", "Invalid ARN: ARNs must start with 'arn:': %v", r)
			}
		}
	}
	return nil
}

func (s *Service) putIdentityPolicy(c *core.Ctx, in *struct{ Identity, PolicyName, Policy string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	i := s.st.Identities[scope(c)+in.Identity]
	if i == nil {
		return nil, invalid("Invalid identity. Must be a verified email address or domain.")
	}
	if err := checkPolicy(in.Policy); err != nil {
		return nil, err
	}
	if i.Policies == nil {
		i.Policies = map[string]string{}
	}
	i.Policies[in.PolicyName] = in.Policy
	return empty, nil
}

func (s *Service) getIdentityPolicies(c *core.Ctx, in *struct {
	Identity    string
	PolicyNames []string
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := &struct {
		Policies map[string]string `query:",empty"`
	}{map[string]string{}}
	if i := s.st.Identities[scope(c)+in.Identity]; i != nil {
		for _, n := range in.PolicyNames {
			if p, ok := i.Policies[n]; ok {
				out.Policies[n] = p
			}
		}
	}
	return out, nil
}

func (s *Service) listIdentityPolicies(c *core.Ctx, in *struct{ Identity string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := &struct {
		PolicyNames []string `query:",empty"`
	}{[]string{}}
	if i := s.st.Identities[scope(c)+in.Identity]; i != nil {
		out.PolicyNames = core.SortedKeys(i.Policies)
	}
	return out, nil
}

func (s *Service) deleteIdentityPolicy(c *core.Ctx, in *struct{ Identity, PolicyName string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if i := s.st.Identities[scope(c)+in.Identity]; i != nil {
		delete(i.Policies, in.PolicyName)
	}
	return empty, nil
}

// ---- the verification link ----

// verifyHandler serves GET or POST /_aws/ses/verify?identity=...: it verifies the pending identity, the way the
// click in AWS's verification email does.
func (s *Service) verifyHandler(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("identity")
	n := 0
	s.mu.Lock()
	for _, i := range s.st.Identities {
		if i.Name == name && i.Pending {
			i.Pending = false
			n++
		}
	}
	s.mu.Unlock()
	if n == 0 {
		http.Error(w, "no pending identity "+name, http.StatusNotFound)
		return
	}
	fmt.Fprintf(w, "%s is verified\n", name)
}

// ---- SES v2 ----

type dkimV2 struct {
	SigningEnabled          bool
	Status                  string
	Tokens                  []string `json:",omitempty"`
	SigningAttributesOrigin string
}

func identityType(i *Identity) string {
	if i.Domain {
		return "DOMAIN"
	}
	return "EMAIL_ADDRESS"
}

func (s *Service) dkim(c *core.Ctx, i *Identity) dkimV2 {
	st := map[string]string{"NotStarted": "NOT_STARTED", "Pending": "PENDING", "Success": "SUCCESS"}[s.dkimStatus(c, i)]
	return dkimV2{i.dkimOn(), st, i.DkimTokens, "AWS_SES"}
}

func v2Status(pending bool) string {
	if pending {
		return "PENDING"
	}
	return "SUCCESS"
}

type tagV2 struct{ Key, Value string }

func (s *Service) createIdentityV2(c *core.Ctx, r *http.Request) (any, error) {
	var in struct {
		EmailIdentity string
		Tags          []tagV2
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	if in.EmailIdentity == "" {
		return nil, badRequest("EmailIdentity is required.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.st.Identities[scope(c)+in.EmailIdentity] != nil {
		return nil, core.Errorf(400, "AlreadyExistsException", "Email identity %s already exist.", in.EmailIdentity)
	}
	i, _ := s.verify(c, in.EmailIdentity)
	if i.Domain {
		i.DkimTokens = dkimTokens() // Easy DKIM
	} else {
		s.requestVerification(c, i)
	}
	for _, t := range in.Tags {
		if i.Tags == nil {
			i.Tags = map[string]string{}
		}
		i.Tags[t.Key] = t.Value
	}
	return map[string]any{"IdentityType": identityType(i), "VerifiedForSendingStatus": s.verified(c, i), "DkimAttributes": s.dkim(c, i)}, nil
}

type identitySummary struct {
	IdentityType       string
	IdentityName       string
	SendingEnabled     bool
	VerificationStatus string
}

func (s *Service) listIdentitiesV2(c *core.Ctx, r *http.Request) (any, error) {
	max, token := 0, r.URL.Query().Get("NextToken")
	fmt.Sscan(r.URL.Query().Get("PageSize"), &max)
	if r.Method == http.MethodPost { // the newer SDKs send these in the body
		var in struct {
			PageSize  int
			NextToken string
		}
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		max, token = in.PageSize, in.NextToken
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	page, next, ok := paginate(s.identities(c), func(i *Identity) string { return i.Name }, token, cmpMax(max))
	if !ok {
		return nil, badRequest("Invalid NextToken <%s>.", token)
	}
	out := &struct {
		EmailIdentities []identitySummary
		NextToken       string `json:",omitempty"`
	}{[]identitySummary{}, next}
	for _, i := range page {
		out.EmailIdentities = append(out.EmailIdentities, identitySummary{identityType(i), i.Name, true, v2Status(!s.verified(c, i))})
	}
	return out, nil
}

func (s *Service) getIdentityV2(c *core.Ctx, r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	i := s.st.Identities[scope(c)+r.PathValue("id")]
	if i == nil {
		return nil, notFound("Email identity <%s> does not exist.", r.PathValue("id"))
	}
	tags := []tagV2{}
	for _, k := range core.SortedKeys(i.Tags) {
		tags = append(tags, tagV2{k, i.Tags[k]})
	}
	ok := s.verified(c, i)
	out := map[string]any{"IdentityType": identityType(i), "FeedbackForwardingStatus": !i.NoForwarding, "VerifiedForSendingStatus": ok,
		"VerificationStatus": v2Status(!ok), "DkimAttributes": s.dkim(c, i), "Policies": maps.Clone(i.Policies), "Tags": tags}
	if out["Policies"] == nil {
		out["Policies"] = map[string]string{}
	}
	if i.MailFrom != "" {
		out["MailFromAttributes"] = map[string]string{"MailFromDomain": i.MailFrom, "MailFromDomainStatus": strings.ToUpper(s.mailFromStatus(c, i)),
			"BehaviorOnMxFailure": map[string]string{"RejectMessage": "REJECT_MESSAGE"}[i.MailFromBehavior] + map[string]string{"": "USE_DEFAULT_VALUE", "UseDefaultValue": "USE_DEFAULT_VALUE"}[i.MailFromBehavior]}
	}
	return out, nil
}

func (s *Service) deleteIdentityV2(c *core.Ctx, r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := scope(c) + r.PathValue("id")
	if s.st.Identities[k] == nil {
		return nil, notFound("Email identity <%s> does not exist.", r.PathValue("id"))
	}
	delete(s.st.Identities, k)
	return empty, nil
}

// v2Identity runs f on a known identity of a v2 call; lock taken.
func (s *Service) v2Identity(c *core.Ctx, r *http.Request, f func(*Identity) error) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	i := s.st.Identities[scope(c)+r.PathValue("id")]
	if i == nil {
		return nil, notFound("Email identity <%s> does not exist.", r.PathValue("id"))
	}
	return empty, f(i)
}

func (s *Service) putDkimV2(c *core.Ctx, r *http.Request) (any, error) {
	var in struct{ SigningEnabled bool }
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	return s.v2Identity(c, r, func(i *Identity) error {
		if i.DkimTokens == nil {
			return badRequest("Email identity <%s> does not support DKIM signing.", i.Name)
		}
		i.DkimOff = !in.SigningEnabled
		return nil
	})
}

func (s *Service) putFeedbackV2(c *core.Ctx, r *http.Request) (any, error) {
	var in struct{ EmailForwardingEnabled *bool }
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	return s.v2Identity(c, r, func(i *Identity) error {
		i.NoForwarding = in.EmailForwardingEnabled != nil && !*in.EmailForwardingEnabled
		return nil
	})
}

func (s *Service) putMailFromV2(c *core.Ctx, r *http.Request) (any, error) {
	var in struct{ MailFromDomain, BehaviorOnMxFailure string }
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	return s.v2Identity(c, r, func(i *Identity) error {
		if err := checkMailFrom(i, in.MailFromDomain); err != nil {
			return badRequest("%s", err.(*core.Error).Msg)
		}
		i.MailFrom = in.MailFromDomain
		i.MailFromBehavior = map[string]string{"REJECT_MESSAGE": "RejectMessage"}[in.BehaviorOnMxFailure]
		return nil
	})
}

func (s *Service) identityPolicyV2(op string) func(*core.Ctx, *http.Request) (any, error) {
	return func(c *core.Ctx, r *http.Request) (any, error) {
		var in struct{ Policy string }
		if op != "delete" && op != "get" {
			if err := decode(r, &in); err != nil {
				return nil, err
			}
		}
		name := r.PathValue("policy")
		var out any = empty
		_, err := s.v2Identity(c, r, func(i *Identity) error {
			_, has := i.Policies[name]
			switch {
			case op == "get":
				out = map[string]any{"Policies": cmpMapStr(i.Policies)}
				return nil
			case op == "create" && has:
				return core.Errorf(400, "AlreadyExistsException", "Policy <%s> already exists", name)
			case op != "create" && !has:
				return notFound("Policy <%s> does not exist", name)
			case op == "delete":
				delete(i.Policies, name)
				return nil
			}
			if err := checkPolicy(in.Policy); err != nil {
				return badRequest("%s", err.(*core.Error).Msg)
			}
			if i.Policies == nil {
				i.Policies = map[string]string{}
			}
			i.Policies[name] = in.Policy
			return nil
		})
		return out, err
	}
}

func cmpMapStr(m map[string]string) map[string]string {
	if m == nil {
		return map[string]string{}
	}
	return maps.Clone(m)
}

// ---- v2 tags: identities and configuration sets ----

// tagTarget returns the tag map an ARN names, and a function that stores it; lock held.
func (s *Service) tagTarget(c *core.Ctx, arn string) (tags map[string]string, save func(map[string]string), err error) {
	_, res, ok := strings.Cut(arn, ":ses:")
	parts := strings.SplitN(res, ":", 3)
	kind, name, _ := strings.Cut(map[bool]string{true: parts[len(parts)-1], false: ""}[ok && len(parts) == 3], "/")
	switch kind {
	case "identity":
		if i := s.st.Identities[scope(c)+name]; i != nil {
			return maps.Clone(i.Tags), func(t map[string]string) { i.Tags = t }, nil
		}
		return nil, nil, notFound("No EmailIdentity present with name: %s", name)
	case "configuration-set":
		if _, ok := s.st.ConfigSets[scope(c)+name]; ok {
			cs := s.details(c, name)
			cur := map[string]string{}
			var list []tagV2
			json.Unmarshal(cs.Options["Tags"], &list)
			for _, t := range list {
				cur[t.Key] = t.Value
			}
			return cur, func(t map[string]string) {
				list := []tagV2{}
				for _, k := range core.SortedKeys(t) {
					list = append(list, tagV2{k, t[k]})
				}
				if cs.Options == nil {
					cs.Options = map[string]json.RawMessage{}
				}
				cs.Options["Tags"], _ = json.Marshal(list)
			}, nil
		}
		return nil, nil, notFound("Configuration set <%s> does not exist.", name)
	}
	return nil, nil, badRequest("Invalid resource ARN: %s", arn)
}

func (s *Service) tagResourceV2(c *core.Ctx, r *http.Request) (any, error) {
	var in struct {
		ResourceArn string
		Tags        []tagV2
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	tags, save, err := s.tagTarget(c, in.ResourceArn)
	if err != nil {
		return nil, err
	}
	if tags == nil {
		tags = map[string]string{}
	}
	for _, t := range in.Tags {
		tags[t.Key] = t.Value
	}
	save(tags)
	return empty, nil
}

func (s *Service) untagResourceV2(c *core.Ctx, r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	tags, save, err := s.tagTarget(c, r.URL.Query().Get("ResourceArn"))
	if err != nil {
		return nil, err
	}
	for _, k := range r.URL.Query()["TagKeys"] {
		delete(tags, k)
	}
	save(tags)
	return empty, nil
}

func (s *Service) listTagsV2(c *core.Ctx, r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	tags, _, err := s.tagTarget(c, r.URL.Query().Get("ResourceArn"))
	if err != nil {
		return nil, err
	}
	out := []tagV2{}
	for _, k := range core.SortedKeys(tags) {
		out = append(out, tagV2{k, tags[k]})
	}
	return map[string]any{"Tags": out}, nil
}
