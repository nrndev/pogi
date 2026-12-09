package iam

import (
	"encoding/csv"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/nrndev/pogi/internal/core"
)

// Account-wide settings: account properties, the STS token version, outbound web identity federation, the
// credential report, and the password rules that CreateLoginProfile, UpdateLoginProfile and ChangePassword share.

// Settings are the account's switches. A zero value is AWS's default for a new account.
type Settings struct {
	Properties     map[string]string `json:",omitempty"` // RoleManager/Enabled and the like
	TokenV2        bool              // GlobalEndpointTokenVersion is 2
	OutboundIssuer string            `json:",omitempty"` // the issuer of outbound web identity federation, kept once made
	OutboundOn     bool              `json:",omitempty"` // whether the account may mint web identity tokens
	Report         string            `json:",omitempty"` // the credential report (CSV), "" until generated
	ReportTime     core.Time
	DeletionTasks  []string `json:",omitempty"` // ids DeleteServiceLinkedRole gave out
}

var propKey = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9/_-]*$`)

func (s *Service) getAccountProperties(c *core.Ctx, _ *struct{}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	props := map[string]string{"RoleManager/Enabled": "false"}
	for k, v := range s.acct(c.Account).Settings.Properties {
		props[k] = v
	}
	return map[string]any{"Properties": props}, nil
}

func (s *Service) putAccountProperties(c *core.Ctx, in *struct{ Properties map[string]string }) (any, error) {
	for k := range in.Properties {
		if len(k) < 1 || len(k) > 50 || !propKey.MatchString(k) {
			return nil, core.Errorf(400, "ValidationError", "1 validation error detected: Value at 'properties' failed to satisfy constraint: Map keys must satisfy constraint: [Member must have length less than or equal to 50, Member must have length greater than or equal to 1, Member must satisfy regular expression pattern: ^[A-Za-z][A-Za-z0-9/_-]*$]")
		}
		ns, name, ok := strings.Cut(k, "/")
		switch {
		case !ok:
			return nil, core.Errorf(400, "InvalidInput", "Property key must be in format Namespace/PropertyName: %s", k)
		case ns != "RoleManager":
			return nil, core.Errorf(400, "InvalidInput", "Unsupported namespace: %s", ns)
		case name != "Enabled":
			return nil, core.Errorf(400, "InvalidInput", "Unsupported property: %s", k)
		case in.Properties[k] != "true" && in.Properties[k] != "false":
			return nil, core.Errorf(400, "InvalidInput", "Invalid value for %s: %s", k, in.Properties[k])
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st := &s.acct(c.Account).Settings
	ensure(&st.Properties)
	for k, v := range in.Properties {
		st.Properties[k] = v
	}
	return nil, nil
}

func (s *Service) setSTSPreferences(c *core.Ctx, in *struct{ GlobalEndpointTokenVersion string }) (any, error) {
	if in.GlobalEndpointTokenVersion != "v1Token" && in.GlobalEndpointTokenVersion != "v2Token" {
		return nil, core.Errorf(400, "ValidationError", "1 validation error detected: Value at 'globalEndpointTokenVersion' failed to satisfy constraint: Member must satisfy enum value set: [v2Token, v1Token]")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.acct(c.Account).Settings.TokenV2 = in.GlobalEndpointTokenVersion == "v2Token"
	return nil, nil
}

// outboundFederation serves Enable-, Disable- and GetOutboundWebIdentityFederationInfo. The issuer is made on
// the first Enable and kept; Disable only stops token minting (the info then says JwtVendingEnabled is false).
func (s *Service) outboundFederation(c *core.Ctx, _ *struct{}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := &s.acct(c.Account).Settings
	switch c.Op {
	case "EnableOutboundWebIdentityFederation":
		if st.OutboundOn {
			return nil, core.Errorf(409, "FeatureEnabled", "Outbound identity federation is already enabled for account %s", c.Account)
		}
		if st.OutboundIssuer == "" {
			st.OutboundIssuer = "https://" + strings.ToLower(core.RandString(16, core.UpperNum)) + ".tokens.sts.global.api.aws"
		}
		st.OutboundOn = true
		return map[string]any{"IssuerIdentifier": st.OutboundIssuer}, nil
	case "DisableOutboundWebIdentityFederation":
		if !st.OutboundOn {
			return nil, core.Errorf(404, "FeatureDisabled", "Outbound identity federation is already disabled for account %s", c.Account)
		}
		st.OutboundOn = false
		return nil, nil
	}
	if st.OutboundIssuer == "" {
		return nil, core.Errorf(404, "FeatureDisabled", "Outbound identity federation is disabled for account %s", c.Account)
	}
	return map[string]any{"IssuerIdentifier": st.OutboundIssuer, "JwtVendingEnabled": st.OutboundOn}, nil
}

// OutboundFederation tells STS the issuer of an account's web identity tokens and whether it may mint them.
func (s *Service) OutboundFederation(account string) (issuer string, on bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.acct(account).Settings
	return st.OutboundIssuer, st.OutboundOn
}

// credentialReportTTL is how long AWS keeps a report before it must be made again.
const credentialReportTTL = 4 * time.Hour

func (s *Service) generateCredentialReport(c *core.Ctx, _ *struct{}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.acct(c.Account)
	st := &a.Settings
	fresh := st.Report != "" && time.Since(time.Time(st.ReportTime)) < credentialReportTTL
	out := map[string]any{"State": "COMPLETE"}
	if !fresh {
		st.Report, st.ReportTime = a.credentialReport(c.Account), now()
		out["State"] = "STARTED"
		out["Description"] = "No report exists. Starting a new report generation task"
	}
	return out, nil
}

func (s *Service) getCredentialReport(c *core.Ctx, _ *struct{}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.acct(c.Account).Settings
	switch {
	case st.Report == "":
		return nil, core.Errorf(410, "ReportNotPresent", "ReportNotPresent")
	case time.Since(time.Time(st.ReportTime)) >= credentialReportTTL:
		return nil, core.Errorf(410, "ReportExpired", "ReportExpired")
	}
	return map[string]any{"Content": []byte(st.Report), "ReportFormat": "text/csv", "GeneratedTime": st.ReportTime}, nil
}

// credentialReport is the account's users, one CSV row each.
func (a *Account) credentialReport(account string) string {
	var b strings.Builder
	w := csv.NewWriter(&b)
	_ = w.Write(strings.Split("user,arn,user_creation_time,password_enabled,password_last_used,password_last_changed,password_next_rotation,mfa_active,access_key_1_active,access_key_1_last_rotated,access_key_1_last_used_date,access_key_1_last_used_region,access_key_1_last_used_service,access_key_2_active,access_key_2_last_rotated,access_key_2_last_used_date,access_key_2_last_used_region,access_key_2_last_used_service,cert_1_active,cert_1_last_rotated,cert_2_active,cert_2_last_rotated", ","))
	row := func(user, arn string, created time.Time, u *User) {
		r := []string{user, arn, created.UTC().Format(time.RFC3339), "not_supported", "not_supported", "not_supported", "not_supported", "false"}
		if u != nil {
			r[3], r[4], r[5], r[6] = "false", "N/A", "N/A", "N/A"
			if u.Login != nil {
				r[3], r[5] = "true", time.Time(u.Login.CreateDate).UTC().Format(time.RFC3339)
			}
			r[7] = strconv.FormatBool(a.mfaOf(u.UserName) > 0)
		}
		for i := range 2 {
			if u != nil && i < len(u.Keys) {
				r = append(r, strconv.FormatBool(u.Keys[i].Status == "Active"), time.Time(u.Keys[i].CreateDate).UTC().Format(time.RFC3339), "N/A", "N/A", "N/A")
			} else {
				r = append(r, "false", "N/A", "N/A", "N/A", "N/A")
			}
		}
		for i := range 2 {
			if u != nil && i < len(u.Certs) {
				r = append(r, strconv.FormatBool(u.Certs[i].Status == "Active"), time.Time(u.Certs[i].UploadDate).UTC().Format(time.RFC3339))
			} else {
				r = append(r, "false", "N/A")
			}
		}
		_ = w.Write(r)
	}
	row("<root_account>", "arn:aws:iam::"+account+":root", time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC), nil)
	for _, k := range core.SortedKeys(a.Users) {
		u := a.Users[k]
		row(u.UserName, u.Arn, time.Time(u.CreateDate), u)
	}
	w.Flush()
	return b.String()
}

// ---- passwords ----

// checkPassword applies the account's password policy to a new password. With no policy only AWS's length
// limit applies.
func (a *Account) checkPassword(pw string) error {
	bad := func(format string, args ...any) error {
		return core.Errorf(400, "PasswordPolicyViolation", format, args...)
	}
	if len(pw) > 128 {
		return core.Errorf(400, "ValidationError", "1 validation error detected: Value at 'password' failed to satisfy constraint: Member must have length less than or equal to 128")
	}
	p := a.PasswordPolicy
	if p == nil {
		return nil
	}
	has := func(f func(rune) bool) bool { return strings.IndexFunc(pw, f) >= 0 }
	switch {
	case len(pw) < p.MinimumPasswordLength:
		return bad("Password should have a minimum length of %d", p.MinimumPasswordLength)
	case p.RequireSymbols && !has(func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) && !unicode.IsSpace(r) }):
		return bad("Password should have at least one symbol")
	case p.RequireNumbers && !has(unicode.IsDigit):
		return bad("Password should have at least one number")
	case p.RequireUppercaseCharacters && !has(unicode.IsUpper):
		return bad("Password should have at least one uppercase letter")
	case p.RequireLowercaseCharacters && !has(unicode.IsLower):
		return bad("Password should have at least one lowercase letter")
	}
	return nil
}

// setPassword stores a new password's hash on the profile, after the policy and the reuse rule agree.
func (a *Account) setPassword(lp *LoginProfile, pw string) error {
	if err := a.checkPassword(pw); err != nil {
		return err
	}
	h := newDigest(pw)
	if p := a.PasswordPolicy; p != nil && p.PasswordReusePrevention > 0 {
		recent := lp.Hashes[:min(len(lp.Hashes), p.PasswordReusePrevention)]
		for _, o := range recent {
			if o == h {
				return core.Errorf(400, "PasswordPolicyViolation", "Password cannot be the same as previously used password")
			}
		}
	}
	lp.Hashes = append([]string{h}, lp.Hashes...)
	if len(lp.Hashes) > 24 {
		lp.Hashes = lp.Hashes[:24]
	}
	return nil
}

func (s *Service) changePassword(c *core.Ctx, in *struct{ OldPassword, NewPassword string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.acct(c.Account)
	name := caller(c)
	u := a.Users[lower(name)]
	if name == "" || u == nil || u.Login == nil {
		who := name
		if who == "" {
			who = c.Principal
		}
		return nil, core.Errorf(404, "NoSuchEntity", "Login Profile for User %s cannot be found.", who)
	}
	if len(u.Login.Hashes) == 0 || u.Login.Hashes[0] != newDigest(in.OldPassword) {
		return nil, core.Errorf(403, "AccessDenied", "Either the new password does not conform to the account password policy or the old password was incorrect.")
	}
	if err := a.setPassword(u.Login, in.NewPassword); err != nil {
		return nil, err
	}
	u.Login.PasswordResetRequired = false
	return nil, nil
}
