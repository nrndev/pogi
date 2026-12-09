package ses

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"

	"github.com/nrndev/pogi/internal/core"
)

// What AWS checks before it accepts a send, in AWS's order (the same for SendEmail, SendRawEmail,
// SendTemplatedEmail, SendBulkTemplatedEmail and SES v2 SendEmail): the request is well formed, the
// configuration set exists, the account is not paused, the configuration set is not paused, then the identities.
// An account is a sandbox account until PutAccountDetails (v2) turns on production access.

// Account holds the account-level settings of a region.
type Account struct {
	Production bool `json:"production,omitempty"` // out of the sandbox
	SendingOff bool `json:"sendingOff,omitempty"` // sending paused
}

// account returns the account's settings (a copy); lock held.
func (s *Service) account(c *core.Ctx) Account {
	if a := s.st.Accounts[scope(c)]; a != nil {
		return *a
	}
	return Account{}
}

// setAccount changes the account's settings; lock held.
func (s *Service) setAccount(c *core.Ctx, f func(*Account)) {
	if s.st.Accounts == nil {
		s.st.Accounts = map[string]*Account{}
	}
	a := s.st.Accounts[scope(c)]
	if a == nil {
		a = &Account{}
		s.st.Accounts[scope(c)] = a
	}
	f(a)
}

// sendReq is what a send call asks for.
type sendReq struct {
	Source, ReturnPath       string
	SourceArn, ReturnPathArn string
	ArnKind                  string // what the call calls its Source ARN: "From" or "Source"
	To, Cc, Bcc, ReplyTo     []string
	Tags                     [][2]string
	ConfigSet                string
	NoDestination            bool
}

const simulatorDomain = "@simulator.amazonses.com"

var (
	tagName  = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	tagValue = regexp.MustCompile(`^[A-Za-z0-9_.@-]+$`)
	identArn = regexp.MustCompile(`^arn:aws[a-z-]*:ses:[^:]*:[^:]*:identity/(.+)$`)
)

// bare returns the address inside "Name <a@b>".
func bareAddr(a string) string {
	if i := strings.LastIndex(a, "<"); i >= 0 && strings.HasSuffix(a, ">") {
		return a[i+1 : len(a)-1]
	}
	return strings.TrimSpace(a)
}

func domainOf(a string) string { return a[strings.LastIndex(a, "@")+1:] }

// gate runs the checks. v2 picks SES v2's error codes. between runs after the configuration set is found and
// before the account checks (v2 looks the template up there); it may be nil.
func (s *Service) gate(c *core.Ctx, r sendReq, v2 bool, between func() error) error {
	bad := func(format string, a ...any) error {
		if v2 {
			return badRequest(format, a...)
		}
		return invalid(format, a...)
	}
	if r.NoDestination {
		if v2 {
			return badRequest("Must specify at least one recipient.")
		}
		return core.Errorf(400, "ValidationError", "1 validation error detected: Value at 'destination' failed to satisfy constraint: Member must not be null")
	}
	for _, list := range [][]string{{r.Source, r.ReturnPath}, r.To, r.Cc, r.Bcc, r.ReplyTo} {
		for _, a := range list {
			if strings.ContainsAny(a, "\r\n") {
				return bad("Source, recipients and Subject must not contain line breaks.")
			}
			if a = bareAddr(a); a != "" && (!strings.Contains(a, "@") || strings.HasSuffix(a, "@")) {
				return bad("Missing final '@domain'")
			}
		}
	}
	seen := map[string]bool{}
	for _, t := range r.Tags {
		switch {
		case len(t[0]) > 256:
			return bad("Tag name cannot exceed 256 characters.")
		case len(t[1]) > 256:
			return bad("Tag value cannot exceed 256 characters.")
		case !tagName.MatchString(t[0]):
			return bad("Invalid tag name <%s>: only alphanumeric ASCII characters, '_',  '-' are allowed.", t[0])
		case !tagValue.MatchString(t[1]):
			return bad("Invalid tag value <%s>: only alphanumeric ASCII characters, '_',  '-' , '.', '@' are allowed.", t[1])
		case seen[t[0]]:
			return bad("Duplicate tag <%s>", t[0])
		}
		seen[t[0]] = true
	}
	if len(r.To)+len(r.Cc)+len(r.Bcc) > 50 {
		return bad("Recipient count exceeds 50.")
	}
	var arnIdents []string
	for _, a := range [][3]string{{r.SourceArn, r.ArnKind, bareAddr(r.Source)}, {r.ReturnPathArn, "Return Path", bareAddr(r.ReturnPath)}} {
		if a[0] == "" {
			continue
		}
		m := identArn.FindStringSubmatch(a[0])
		if m == nil {
			return bad("The %s ARN <%s> is not a valid SES identity.", a[1], a[0])
		}
		if a[2] != "" && !strings.EqualFold(m[1], a[2]) && !strings.EqualFold(m[1], domainOf(a[2])) {
			return bad("The address '%s' does not align with the given ARN '%s'.", a[2], a[0])
		}
		arnIdents = append(arnIdents, m[1])
	}
	missingSet := func() error {
		if v2 {
			return notFound("Configuration set <%s> does not exist.", r.ConfigSet)
		}
		return noConfigSet(r.ConfigSet)
	}
	s.mu.Lock()
	if r.ConfigSet != "" {
		if _, ok := s.st.ConfigSets[scope(c)+r.ConfigSet]; !ok {
			s.mu.Unlock()
			return missingSet()
		}
	}
	s.mu.Unlock()
	if between != nil {
		if err := between(); err != nil {
			return err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	acct := s.account(c)
	if acct.SendingOff {
		if v2 {
			return core.Errorf(400, "SendingPausedException", "Sending is paused for this account.")
		}
		return core.Errorf(400, "AccountSendingPausedException", "Sending is paused for this account.")
	}
	if r.ConfigSet != "" && !s.configSending(c, r.ConfigSet) {
		return core.Errorf(400, "ConfigurationSetSendingPausedException", "Sending is paused for configuration set %s", r.ConfigSet)
	}
	var failed []string
	src := bareAddr(r.Source)
	switch {
	case r.SourceArn != "" && !s.arnVerified(c, arnIdents[0]):
		failed = append(failed, r.SourceArn)
	case r.SourceArn == "" && src != "" && !s.senderVerified(c, src):
		failed = append(failed, src)
	}
	if !acct.Production {
		for _, l := range [][]string{r.To, r.Cc, r.Bcc} {
			for _, a := range l {
				if a = bareAddr(a); !strings.HasSuffix(strings.ToLower(a), simulatorDomain) && !s.senderVerified(c, a) {
					failed = append(failed, a)
				}
			}
		}
	}
	failed = slices.Compact(failed) // an address that is both sender and recipient counts once
	if len(failed) > 0 {
		return core.Errorf(400, "MessageRejected", "Email address is not verified. The following identities failed the check in region %s: %s", strings.ToUpper(c.Region), strings.Join(failed, ", "))
	}
	return nil
}

// arnVerified: the identity an ARN names is verified; lock held.
func (s *Service) arnVerified(c *core.Ctx, name string) bool {
	i := s.st.Identities[scope(c)+name]
	return i != nil && s.verified(c, i)
}

// configSending reports whether a configuration set may send; lock held.
func (s *Service) configSending(c *core.Ctx, set string) bool {
	if cs := s.st.ConfigDetails[scope(c)+set]; cs != nil {
		var o struct{ SendingEnabled *bool }
		if cs.Options["SendingOptions"] != nil && json.Unmarshal(cs.Options["SendingOptions"], &o) == nil && o.SendingEnabled != nil {
			return *o.SendingEnabled
		}
	}
	return true
}
