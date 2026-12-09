package iam

import (
	"encoding/base32"
	"net/url"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// RoleID is the id of a role (AROA...), which an assumed-role session carries in its AssumedRoleId and UserId.
func (s *Service) RoleID(account, name string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if a := s.st.Accounts[account]; a != nil && a.Roles[lower(name)] != nil {
		return a.Roles[lower(name)].RoleId
	}
	return ""
}

// CheckTrust decides one action of an AssumeRole call (sts:AssumeRole, or the sts:TagSession and
// sts:SetSourceIdentity that tags and a source identity also need) against the role's trust policy alone.
// It applies in soft and strict mode only: IAM off allows every call (docs/how-to/switch-iam-modes.md). Soft mode
// only marks the request. named is the action the refusal names ("" for action itself); extra are condition keys
// beyond the request's own (lower case).
func (s *Service) CheckTrust(c *core.Ctx, roleArn, action, named string, extra map[string]string) *core.Error {
	who, ok := callerOf(c)
	if !enforced(c) || !ok { // the checks of soft and strict mode leave the default test credentials and unsigned calls alone
		return nil
	}
	keys := contextKeys(c)
	for k, v := range extra {
		keys[k] = v
	}
	if d, _, _ := s.withResourcePolicy(who, access{action, roleArn, keys}, "allowed", "", ""); d == "allowed" {
		return nil
	}
	if named == "" {
		named = action
	}
	msg := "User: " + c.Principal + " is not authorized to perform: " + named + " on resource: " + roleArn
	if c.IAMMode() == "soft" {
		c.IAM = "deny " + action
		return nil
	}
	return core.Errorf(403, "AccessDenied", "%s", msg)
}

// principalTags are the tags of the user or role behind a principal ARN (an assumed-role ARN maps to its role).
func (s *Service) principalTags(arn string) map[string]string {
	_, _, account, res, ok := core.ParseARN(arn)
	if !ok {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.st.Accounts[account]
	if a == nil {
		return nil
	}
	var tags []Tag
	switch kind, rest, _ := strings.Cut(res, "/"); kind {
	case "user":
		if u := a.Users[lower(rest[strings.LastIndex(rest, "/")+1:])]; u != nil {
			tags = u.Tags
		}
	case "role", "assumed-role":
		name, _, _ := strings.Cut(rest[strings.LastIndex(rest, "/")+1:], "/")
		if kind == "assumed-role" {
			name, _, _ = strings.Cut(rest, "/")
		}
		if r := a.Roles[lower(name)]; r != nil {
			tags = r.Tags
		}
	}
	out := map[string]string{}
	for _, t := range tags {
		out[t.Key] = t.Value
	}
	return out
}

// requestTagKeys adds the keys a request's Tags.member.N.Key/Value give a trust policy: aws:RequestTag/<key>,
// and sts:SourceIdentity.
func requestTagKeys(k map[string]string, body []byte) {
	form, _ := url.ParseQuery(string(body))
	for name, v := range form {
		if rest, ok := strings.CutPrefix(name, "Tags.member."); ok && strings.HasSuffix(rest, ".Key") {
			k["aws:requesttag/"+strings.ToLower(v[0])] = form.Get(strings.TrimSuffix(name, ".Key") + ".Value")
		}
	}
	if v := form.Get("SourceIdentity"); v != "" {
		k["sts:sourceidentity"] = v
	}
}

// HasSAMLProvider tells STS whether the SAML provider with this ARN exists.
func (s *Service) HasSAMLProvider(arn string) bool {
	_, _, account, _, _ := core.ParseARN(arn)
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.acct(account).SAML[arn] != nil
}

// enforced reports whether the request's account checks IAM (soft or strict mode).
func enforced(c *core.Ctx) bool { m := c.IAMMode(); return m == "soft" || m == "strict" }

// CheckMFA checks the MFA serial number and code of a GetSessionToken or AssumeRole call: the device must be a
// virtual device enabled for the calling user, and the code one of its TOTP codes for a step near now (a step
// is good once). It returns AWS's AccessDenied when not.
func (s *Service) CheckMFA(c *core.Ctx, serial, code string) *core.Error {
	_, _, account, res, _ := core.ParseARN(serial)
	_, _, _, caller, _ := core.ParseARN(c.Principal)
	user := caller[strings.LastIndex(caller, "/")+1:]
	s.mu.Lock()
	defer s.mu.Unlock()
	var m *VirtualMFA
	if a := s.st.Accounts[account]; a != nil && strings.HasPrefix(res, "mfa/") {
		m = a.MFA[serial]
	}
	if m == nil || m.User == "" || !strings.HasPrefix(caller, "user/") || !strings.EqualFold(m.User, user) || account != c.Account {
		return core.Errorf(403, "AccessDenied", "MultiFactorAuthentication failed, unable to validate MFA code.  Please verify your MFA serial number is valid and associated with this user.")
	}
	key, err := base32.StdEncoding.DecodeString(m.Seed)
	now := time.Now().Unix() / 30
	for step := now - 1; err == nil && step <= now+1; step++ {
		if step > m.Counter && totpCode(key, step) == code {
			m.Counter = step
			return nil
		}
	}
	return core.Errorf(403, "AccessDenied", "MultiFactorAuthentication failed with invalid MFA one time pass code. ")
}
