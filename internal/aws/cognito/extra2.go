package cognito

import (
	"bytes"
	"cmp"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// This file holds the user-level extras: managed login branding, user settings, devices, auth factors,
// auth events, WebAuthn, linked providers and GetClientToken.

// ---- managed login branding ----

// Branding is the managed login look of one app client.
type Branding struct {
	ID, ClientId             string
	UseCognitoProvidedValues bool
	Settings                 any
	Assets                   []any
	Created, Modified        core.Time
}

func (b *Branding) view(poolID string, merged bool) map[string]any {
	m := map[string]any{"ManagedLoginBrandingId": b.ID, "UserPoolId": poolID, "Assets": orList(b.Assets),
		"CreationDate": b.Created, "LastModifiedDate": b.Modified}
	if b.UseCognitoProvidedValues {
		m["UseCognitoProvidedValues"] = true
	}
	if b.Settings != nil {
		m["Settings"] = b.Settings
	} else if merged && b.UseCognitoProvidedValues { // the Cognito-provided look, only on request
		m["Settings"] = map[string]any{"ComponentSettings": map[string]any{}, "CategorySettings": map[string]any{}}
	}
	return m
}

type brandingInput struct {
	UserPoolId, ClientId, ManagedLoginBrandingId    string
	UseCognitoProvidedValues, ReturnMergedResources bool
	Settings                                        any
	Assets                                          []any
}

func errNoBranding() error {
	return core.Errorf(400, "ResourceNotFoundException", "ManagedLoginBranding does not exist.")
}

func (p *Pool) brandingOf(client string) *Branding {
	for _, b := range p.Branding {
		if b.ClientId == client {
			return b
		}
	}
	return nil
}

func (s *Service) createManagedLoginBranding(c *core.Ctx, in *brandingInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, cl, err := s.poolClient(in.UserPoolId, in.ClientId)
	if err != nil {
		return nil, err
	}
	if in.UseCognitoProvidedValues && in.Settings != nil {
		return nil, invalid("useCognitoProvidedValues or settings should be specified (but not both)")
	}
	if p.brandingOf(cl.ClientId) != nil {
		return nil, core.Errorf(400, "ManagedLoginBrandingExistsException", "A ManagedLoginBranding already exists for client %s", cl.ClientId)
	}
	now := core.Time(time.Now())
	b := &Branding{ID: core.UUID(), ClientId: cl.ClientId, UseCognitoProvidedValues: in.UseCognitoProvidedValues, Settings: in.Settings,
		Assets: in.Assets, Created: now, Modified: now}
	if p.Branding == nil {
		p.Branding = map[string]*Branding{}
	}
	p.Branding[b.ID] = b
	return map[string]any{"ManagedLoginBranding": b.view(p.ID, in.ReturnMergedResources)}, nil
}

func (s *Service) branding(in *brandingInput) (*Pool, *Branding, error) {
	p, err := s.pool(in.UserPoolId)
	if err != nil {
		return nil, nil, err
	}
	if b := p.Branding[in.ManagedLoginBrandingId]; b != nil {
		return p, b, nil
	}
	return nil, nil, errNoBranding()
}

func (s *Service) describeManagedLoginBranding(c *core.Ctx, in *brandingInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, b, err := s.branding(in)
	if err != nil {
		return nil, err
	}
	return map[string]any{"ManagedLoginBranding": b.view(p.ID, in.ReturnMergedResources)}, nil
}

func (s *Service) describeManagedLoginBrandingByClient(c *core.Ctx, in *brandingInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, cl, err := s.poolClient(in.UserPoolId, in.ClientId)
	if err != nil {
		return nil, err
	}
	b := p.brandingOf(cl.ClientId)
	if b == nil {
		return nil, core.Errorf(400, "ResourceNotFoundException", "ManagedLoginBranding for client %s does not exist.", cl.ClientId)
	}
	return map[string]any{"ManagedLoginBranding": b.view(p.ID, in.ReturnMergedResources)}, nil
}

func (s *Service) updateManagedLoginBranding(c *core.Ctx, in *brandingInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, b, err := s.branding(in)
	if err != nil {
		return nil, err
	}
	if in.UseCognitoProvidedValues && in.Settings != nil {
		return nil, invalid("useCognitoProvidedValues or settings should be specified (but not both)")
	}
	b.UseCognitoProvidedValues = in.UseCognitoProvidedValues
	if in.Settings != nil || in.UseCognitoProvidedValues {
		b.Settings = in.Settings
	}
	if in.Assets != nil {
		b.Assets = in.Assets
	}
	b.Modified = core.Time(time.Now())
	return map[string]any{"ManagedLoginBranding": b.view(p.ID, in.ReturnMergedResources)}, nil
}

func (s *Service) deleteManagedLoginBranding(c *core.Ctx, in *brandingInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, b, err := s.branding(in)
	if err != nil {
		return nil, err
	}
	delete(p.Branding, b.ID)
	return nil, nil
}

// ---- user settings (the older MFA delivery options) ----

// MFAOption is a delivery medium for MFA codes (API shape).
type MFAOption struct{ DeliveryMedium, AttributeName string }

type settingsInput struct {
	UserPoolId, Username, AccessToken string
	MFAOptions                        []MFAOption
}

func (u *User) setOptions(opts []MFAOption) error {
	for _, o := range opts {
		if o.AttributeName != "phone_number" {
			return invalid("Only phone_number attribute is currently supported as a MFA option.")
		}
	}
	u.MFAOpts = opts
	u.Modified = time.Now()
	return nil
}

func (s *Service) setUserSettings(c *core.Ctx, in *settingsInput) (any, error) {
	return nil, s.withToken(in.AccessToken, func(p *Pool, u *User, _ string) error {
		if u.Status == "RESET_REQUIRED" {
			return core.Errorf(400, "PasswordResetRequiredException", "Password reset required for the user")
		}
		if p.Settings.MfaConfiguration == "OFF" {
			return invalid("Cannot change the MFA setting when the user pool MFA is off.")
		}
		return u.setOptions(in.MFAOptions)
	})
}

func (s *Service) adminSetUserSettings(c *core.Ctx, in *settingsInput) (any, error) {
	return s.withUser(&userInput{UserPoolId: in.UserPoolId, Username: in.Username}, func(p *Pool, u *User) (any, error) {
		return nil, u.setOptions(in.MFAOptions)
	})
}

// ---- auth factors ----

// authFactors are the first factors a user could sign in with.
func (u *User) authFactors() []string {
	f := []string{"PASSWORD"}
	if u.Attrs["email"] != "" {
		f = append(f, "EMAIL_OTP")
	}
	if u.Attrs["phone_number"] != "" {
		f = append(f, "SMS_OTP")
	}
	if u.TOTP != "" {
		f = append(f, "SOFTWARE_TOKEN")
	}
	if len(u.Passkeys) > 0 {
		f = append(f, "WEB_AUTHN")
	}
	return f
}

func (u *User) factorView() map[string]any {
	m := map[string]any{"Username": u.Username, "ConfiguredUserAuthFactors": u.authFactors()}
	if len(u.MFA) > 0 {
		m["UserMFASettingList"] = slices.Clone(u.MFA)
	}
	if u.Preferred != "" {
		m["PreferredMfaSetting"] = u.Preferred
	}
	return m
}

func (s *Service) getUserAuthFactors(c *core.Ctx, in *userInput) (any, error) {
	var out map[string]any
	err := s.withToken(in.AccessToken, func(p *Pool, u *User, _ string) error {
		out = u.factorView()
		return nil
	})
	return out, err
}

func (s *Service) adminGetUserAuthFactors(c *core.Ctx, in *userInput) (any, error) {
	return s.withUser(in, func(p *Pool, u *User) (any, error) { return u.factorView(), nil })
}

// ---- auth events (need the advanced security add-on) ----

var errNoAddOn = core.Errorf(400, "UserPoolAddOnNotEnabledException",
	"This is an add on feature. Please update AdvancedSecurityMode for your user pool to access this API.")

// hasAddOn reports whether the pool runs advanced security (audit or enforced).
func (p *Pool) hasAddOn() bool {
	m, _ := p.Settings.UserPoolAddOns.(map[string]any)
	mode, _ := m["AdvancedSecurityMode"].(string)
	return mode == "AUDIT" || mode == "ENFORCED"
}

type eventInput struct {
	UserPoolId, Username, EventId, FeedbackToken, FeedbackValue string
	MaxResults                                                  int
	NextToken                                                   string
}

// AuthEvent is one entry of a user's sign-in history.
type AuthEvent struct {
	EventId, EventType, EventResponse string
	CreationDate                      core.Time
	EventRisk                         map[string]any
	ChallengeResponses                []map[string]string
	EventContextData                  map[string]string
	EventFeedback                     map[string]any `json:",omitempty"`
}

// event records a sign-in step of a user, when the pool runs the advanced security add-on; lock held.
func (p *Pool) event(u *User, typ, response, challenge string) {
	if !p.hasAddOn() {
		return
	}
	u.Events = append(u.Events, AuthEvent{EventId: core.UUID(), EventType: typ, EventResponse: response, CreationDate: core.Time(time.Now()),
		EventRisk:          map[string]any{"RiskDecision": "NoRisk", "RiskLevel": "Low", "CompromisedCredentialsDetected": false},
		ChallengeResponses: []map[string]string{{"ChallengeName": "Password", "ChallengeResponse": challenge}},
		EventContextData:   map[string]string{"IpAddress": "127.0.0.1", "Country": "", "City": "", "DeviceName": ""}})
	if len(u.Events) > 50 { // AWS keeps the last 50 events of a user
		u.Events = u.Events[len(u.Events)-50:]
	}
}

func (s *Service) adminListUserAuthEvents(c *core.Ctx, in *eventInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, err := s.pool(in.UserPoolId)
	if err != nil {
		return nil, err
	}
	if !p.hasAddOn() {
		return nil, errNoAddOn
	}
	u := p.Users[p.key(in.Username)]
	if u == nil {
		return nil, errNoUser()
	}
	list := []any{}
	for i := len(u.Events) - 1; i >= 0; i-- { // newest first
		list = append(list, u.Events[i])
	}
	// The token is the offset of the next event. One pogi never issued restarts at the newest, like AWS.
	start := 0
	if b, err := base64.RawURLEncoding.DecodeString(in.NextToken); err == nil {
		if n, err := strconv.Atoi(string(b)); err == nil && n > 0 && n <= len(list) {
			start = n
		}
	}
	list = list[start:]
	out := map[string]any{}
	if limit := cmp.Or(in.MaxResults, 60); len(list) > limit {
		list = list[:limit]
		out["NextToken"] = base64.RawURLEncoding.EncodeToString([]byte(strconv.Itoa(start + limit)))
	}
	out["AuthEvents"] = list
	return out, nil
}

func (s *Service) adminUpdateAuthEventFeedback(c *core.Ctx, in *eventInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, err := s.pool(in.UserPoolId)
	if err != nil {
		return nil, err
	}
	if !p.hasAddOn() {
		return nil, errNoAddOn
	}
	u := p.Users[p.key(in.Username)]
	if u == nil {
		return nil, core.Errorf(400, "NotAuthorizedException", "Incorrect username or password.")
	}
	for i := range u.Events {
		if u.Events[i].EventId == in.EventId {
			u.Events[i].EventFeedback = map[string]any{"FeedbackValue": in.FeedbackValue, "Provider": "Admin", "FeedbackDate": core.Time(time.Now())}
			return map[string]any{}, nil
		}
	}
	return nil, invalid("EventId is invalid")
}

func (s *Service) updateAuthEventFeedback(c *core.Ctx, in *eventInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, err := s.pool(in.UserPoolId)
	if err != nil {
		return nil, err
	}
	if !p.hasAddOn() {
		return nil, errNoAddOn
	}
	// ponytail: the feedback token comes from a risk email pogi does not send, so none is ever valid.
	return nil, core.Errorf(400, "NotAuthorizedException", "Invalid session provided")
}

// ---- WebAuthn ----

var errNoWebAuthn = core.Errorf(400, "WebAuthnNotEnabledException", "WebAuthn not enabled for this pool.")

type webauthnInput struct {
	AccessToken, CredentialId, NextToken string
	MaxResults                           int
	Credential                           any
}

// Passkey is a registered WebAuthn credential. Only registration is supported, not sign-in with one.
type Passkey struct {
	ID, Name, RP, Attachment string
	Transports               []string
	Created                  core.Time
	Key                      []byte // the COSE public key, as sent
}

// webauthnOn says whether passkeys are an allowed first factor of the pool.
func (p *Pool) webauthnOn() bool {
	sp, _ := p.Settings.Policies.SignInPolicy.(map[string]any)
	list, _ := sp["AllowedFirstAuthFactors"].([]any)
	return slices.Contains(list, any("WEB_AUTHN"))
}

// rpID is the relying party id of the pool: the configured one, else the hosted domain, else localhost.
func (p *Pool) rpID() string {
	if w, ok := p.Mfa.WebAuthnConfiguration.(map[string]any); ok {
		if id, _ := w["RelyingPartyId"].(string); id != "" {
			return id
		}
	}
	return "localhost"
}

func (p *Pool) userVerification() string {
	if w, ok := p.Mfa.WebAuthnConfiguration.(map[string]any); ok {
		if v, _ := w["UserVerification"].(string); v != "" {
			return v
		}
	}
	return "preferred"
}

func (s *Service) startWebAuthnRegistration(c *core.Ctx, in *webauthnInput) (any, error) {
	var out any
	err := s.withToken(in.AccessToken, func(p *Pool, u *User, client string) error {
		if !p.webauthnOn() {
			return errNoWebAuthn
		}
		if cl := p.Clients[client]; cl == nil || !cl.allows("USER_AUTH") {
			return core.Errorf(400, "WebAuthnNotEnabledException", "USER_AUTH flow is not enabled for the client")
		}
		if len(u.Passkeys) >= 20 {
			return core.Errorf(400, "LimitExceededException", "The limit for registered WebAuthn credentials is: 20.")
		}
		raw := make([]byte, 32)
		rand.Read(raw)
		ch := b64.EncodeToString(raw)
		if u.Challenges == nil {
			u.Challenges = map[string]*Challenge{}
		}
		for k, x := range u.Challenges { // challenges live five minutes
			if time.Now().After(x.Exp) {
				delete(u.Challenges, k)
			}
		}
		u.Challenges[ch] = &Challenge{Client: client, Exp: time.Now().Add(5 * time.Minute)}
		exclude := []any{}
		for _, k := range u.Passkeys {
			exclude = append(exclude, map[string]any{"id": k.ID, "type": "public-key"})
		}
		out = map[string]any{"CredentialCreationOptions": map[string]any{
			"challenge":        ch,
			"rp":               map[string]any{"id": p.rpID(), "name": p.rpID()},
			"user":             map[string]any{"id": b64.EncodeToString([]byte(u.Attrs["sub"])), "name": u.Username, "displayName": u.Username},
			"pubKeyCredParams": []any{map[string]any{"type": "public-key", "alg": -7}, map[string]any{"type": "public-key", "alg": -257}},
			"timeout":          60000, "attestation": "none", "excludeCredentials": exclude,
			"authenticatorSelection": map[string]any{"residentKey": "required", "requireResidentKey": true, "userVerification": p.userVerification()},
		}}
		return nil
	})
	return out, err
}

// Challenge is an issued WebAuthn registration challenge.
type Challenge struct {
	Client string
	Exp    time.Time
}

var errBadCredential = invalid("Credential data is not valid")

// completeWebAuthnRegistration checks a "none"-format attestation: the challenge, the origin and the relying
// party hash. The attestation signature does not exist for that format, so there is none to check.
func (s *Service) completeWebAuthnRegistration(c *core.Ctx, in *webauthnInput) (any, error) {
	return nil, s.withToken(in.AccessToken, func(p *Pool, u *User, client string) error {
		if !p.webauthnOn() {
			return errNoWebAuthn
		}
		cred, _ := in.Credential.(map[string]any)
		resp, _ := cred["response"].(map[string]any)
		id, _ := cred["id"].(string)
		cdj, e1 := b64.DecodeString(strings.TrimRight(str(resp["clientDataJSON"]), "="))
		att, e2 := b64.DecodeString(strings.TrimRight(str(resp["attestationObject"]), "="))
		var cd struct{ Type, Challenge, Origin string }
		if id == "" || e1 != nil || e2 != nil || json.Unmarshal(cdj, &cd) != nil || cd.Type != "webauthn.create" {
			return errBadCredential
		}
		ch := u.Challenges[cd.Challenge]
		switch {
		case ch == nil || time.Now().After(ch.Exp):
			return core.Errorf(400, "WebAuthnChallengeNotFoundException", "The challenge does not exist or has expired")
		case ch.Client != client:
			return core.Errorf(400, "WebAuthnClientMismatchException", "Challenge is not issued by the same client as the presented access token")
		}
		rp := p.rpID()
		if o, err := url.Parse(cd.Origin); err != nil || o.Scheme != "https" && o.Hostname() != "localhost" || o.Hostname() != rp && !strings.HasSuffix(o.Hostname(), "."+rp) {
			return core.Errorf(400, "WebAuthnOriginNotAllowedException", "The origin is not allowed")
		}
		var obj struct {
			Fmt      string `json:"fmt"`
			AuthData []byte `json:"authData"`
		}
		if core.DecodeCBOR(att, &obj) != nil || len(obj.AuthData) < 55 || obj.AuthData[32]&0x40 == 0 {
			return errBadCredential
		}
		if h := sha256.Sum256([]byte(rp)); !bytes.Equal(h[:], obj.AuthData[:32]) {
			return core.Errorf(400, "WebAuthnRelyingPartyMismatchException", "Credential's relying party id does not match with the configured value")
		}
		n := int(obj.AuthData[53])<<8 | int(obj.AuthData[54])
		if len(obj.AuthData) < 55+n {
			return errBadCredential
		}
		var cose struct {
			Kty int    `json:"1"`
			X   []byte `json:"-2"`
			Y   []byte `json:"-3"`
		}
		if core.DecodeCBOR(obj.AuthData[55+n:], &cose) != nil || len(cose.X) == 0 {
			return errBadCredential
		}
		delete(u.Challenges, cd.Challenge)
		attach, _ := cred["authenticatorAttachment"].(string)
		var tr []string
		for _, t := range anyList(resp["transports"]) {
			tr = append(tr, str(t))
		}
		u.Passkeys = append(u.Passkeys, Passkey{ID: id, Name: "passkey-" + core.RandString(8, lowerNum), RP: rp, Attachment: attach, Transports: tr,
			Created: core.Time(time.Now()), Key: append(cose.X, cose.Y...)})
		return nil
	})
}

func str(v any) string { s, _ := v.(string); return s }

func anyList(v any) []any { l, _ := v.([]any); return l }

func (s *Service) listWebAuthnCredentials(c *core.Ctx, in *webauthnInput) (any, error) {
	var out any
	err := s.withToken(in.AccessToken, func(p *Pool, u *User, _ string) error {
		list := []any{}
		for _, k := range u.Passkeys {
			m := map[string]any{"CredentialId": k.ID, "FriendlyCredentialName": k.Name, "RelyingPartyId": k.RP,
				"AuthenticatorTransports": orList(k.Transports), "CreatedAt": k.Created}
			if k.Attachment != "" {
				m["AuthenticatorAttachment"] = k.Attachment
			}
			list = append(list, m)
		}
		out = map[string]any{"Credentials": list}
		return nil
	})
	return out, err
}

func (s *Service) deleteWebAuthnCredential(c *core.Ctx, in *webauthnInput) (any, error) {
	return nil, s.withToken(in.AccessToken, func(p *Pool, u *User, _ string) error {
		i := slices.IndexFunc(u.Passkeys, func(k Passkey) bool { return k.ID == in.CredentialId })
		if i < 0 {
			return core.Errorf(400, "ResourceNotFoundException", "The credential does not exist")
		}
		u.Passkeys = slices.Delete(u.Passkeys, i, i+1)
		return nil
	})
}

// ---- linked providers ----

// Link ties a federated identity to a pool user.
type Link struct{ Provider, Name, Value, Username string }

type providerUser struct{ ProviderName, ProviderAttributeName, ProviderAttributeValue string }

type linkInput struct {
	UserPoolId                        string
	DestinationUser, SourceUser, User providerUser
}

func (s *Service) adminLinkProviderForUser(c *core.Ctx, in *linkInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, err := s.pool(in.UserPoolId)
	if err != nil {
		return nil, err
	}
	u := p.Users[p.key(in.DestinationUser.ProviderAttributeValue)]
	if u == nil {
		return nil, errNoUser()
	}
	src := in.SourceUser
	for _, l := range p.Links {
		if l.Provider == src.ProviderName && l.Value == src.ProviderAttributeValue {
			return nil, invalid("SourceUser is already linked to DestinationUser")
		}
	}
	p.Links = append(p.Links, Link{src.ProviderName, src.ProviderAttributeName, src.ProviderAttributeValue, u.Username})
	return nil, nil
}

func (s *Service) adminDisableProviderForUser(c *core.Ctx, in *linkInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, err := s.pool(in.UserPoolId)
	if err != nil {
		return nil, err
	}
	p.Links = slices.DeleteFunc(p.Links, func(l Link) bool {
		return l.Provider == in.User.ProviderName && l.Value == in.User.ProviderAttributeValue
	})
	return nil, nil
}

// ---- GetClientToken ----

// checkClientTokenInput applies the model's limits to the secret and scopes. AWS leaves the secret's 24
// character minimum to the lookup (a short secret is just a wrong one) and does not count the scopes.
func checkClientTokenInput(secret string, scopes []string) error {
	if len(secret) > 64 {
		return invalid("%s", "1 validation error detected: Value at 'secret' failed to satisfy constraint: Member must have length less than or equal to 64")
	}
	for _, sc := range scopes {
		if n := len(sc); n < 1 || n > 256 || strings.ContainsFunc(sc, func(r rune) bool { return r < 0x21 || r > 0x7E || r == '"' || r == '\\' }) {
			return invalid("%s", "1 validation error detected: Value '["+sc+"]' at 'scopes' failed to satisfy constraint: Member must satisfy constraint: "+
				`[Member must have length less than or equal to 256, Member must have length greater than or equal to 1, Member must satisfy regular expression pattern: [\x21\x23-\x5B\x5D-\x7E]+]`)
		}
	}
	return nil
}

func (s *Service) getClientToken(c *core.Ctx, in *struct {
	ClientId, Secret string
	Scopes           []string
}) (any, error) {
	if err := checkClientTokenInput(in.Secret, in.Scopes); err != nil {
		return nil, err
	}
	s.mu.Lock()
	p, cl, err := s.client(in.ClientId)
	if err == nil && (cl.ClientSecret == "" || cl.ClientSecret != in.Secret) {
		err = core.Errorf(400, "NotAuthorizedException", "Invalid client or secret")
	}
	if err == nil {
		for _, sc := range in.Scopes { // a scope must be allowed to the client and still exist on its resource server
			i := -1
			for j := len(sc) - 1; j >= 0; j-- {
				if sc[j] == '/' {
					i = j
					break
				}
			}
			defined := i > 0 && p.Servers[sc[:i]] != nil &&
				slices.ContainsFunc(p.Servers[sc[:i]].Scopes, func(x Scope) bool { return x.ScopeName == sc[i+1:] })
			if !defined {
				err = core.Errorf(400, "NotAuthorizedException", "Invalid scopes requested")
				break
			}
			if !slices.Contains(cl.AllowedOAuthScopes, sc) {
				err = core.Errorf(400, "NotAuthorizedException", "Client is not allowed to request these scopes")
				break
			}
		}
	}
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	scopes := slices.Compact(slices.Sorted(slices.Values(in.Scopes)))
	if len(scopes) == 0 { // no scopes asked: every scope the client may have
		scopes = slices.DeleteFunc(slices.Clone(cl.AllowedOAuthScopes), func(x string) bool { return slices.Contains(stdScopes, x) })
	}
	t, err := s.clientToken(c, p.ID, cl, scopes)
	if err != nil {
		return nil, err
	}
	return map[string]any{"ClientAuthenticationResult": map[string]any{"AccessToken": t.AccessToken, "ExpiresIn": t.ExpiresIn, "TokenType": t.TokenType}}, nil
}

// ---- devices ----

// Device is a remembered or pending device of a user. A device exists once a sign-in hands out its key; it
// shows in the lists after ConfirmDevice.
type Device struct {
	Key, GroupKey, Name           string
	Confirmed, Remembered         bool
	Created, Modified, LastAuthed core.Time
}

func (d *Device) view(p *Pool, u *User) map[string]any {
	status := "not_remembered"
	if d.Remembered {
		status = "remembered"
	}
	owner := u.Attrs["sub"] + "." + p.ID
	attrs := []Attr{{"device_name", d.Name}, {"device_status", "valid"}, {"last_ip_used", "127.0.0.1"}, {"dev:device_owner", owner},
		{"dev:device_arn", "arn:aws:cognito-idp:" + p.Region + ":" + p.Account + ":owner/" + owner + "/device/" + d.Key},
		{"dev:device_remembered_status", status}, {"dev:device_sdk", "aws-sdk-unknown"}}
	if d.Name == "" {
		attrs = slices.Delete(attrs, 0, 1)
	}
	return map[string]any{"DeviceKey": d.Key, "DeviceAttributes": attrs, "DeviceCreateDate": d.Created, "DeviceLastModifiedDate": d.Modified,
		"DeviceLastAuthenticatedDate": d.LastAuthed}
}

var errNoTracking = core.Errorf(400, "InvalidUserPoolConfigurationException", "Device tracking not currently enabled for this pool.")

func (p *Pool) tracking() bool { return p.Settings.DeviceConfiguration != nil }

// newDevice is the device a sign-in on a pool with device tracking hands out; lock held.
func (p *Pool) newDevice(u *User) map[string]string {
	if !p.tracking() {
		return nil
	}
	now := core.Time(time.Now())
	d := &Device{Key: p.Region + "_" + core.UUID(), GroupKey: core.UUID(), Created: now, Modified: now, LastAuthed: now}
	if u.Devices == nil {
		u.Devices = map[string]*Device{}
	}
	u.Devices[d.Key] = d
	return map[string]string{"DeviceGroupKey": d.GroupKey, "DeviceKey": d.Key}
}

type deviceInput struct {
	UserPoolId, Username, AccessToken, DeviceKey, DeviceName, DeviceRememberedStatus string
	DeviceSecretVerifierConfig                                                       any
	Limit                                                                            int
	PaginationToken                                                                  string
}

// device finds a confirmed device of a user.
func (p *Pool) device(u *User, key string) (*Device, error) {
	if !p.tracking() {
		return nil, errNoTracking
	}
	if d := u.Devices[key]; d != nil && d.Confirmed {
		return d, nil
	}
	return nil, core.Errorf(400, "ResourceNotFoundException", "Device does not exist.")
}

// onDevices runs fn on the user of a token (self service) or of the admin request.
func (s *Service) onDevices(in *deviceInput, fn func(p *Pool, u *User) (any, error)) (any, error) {
	if in.AccessToken != "" || in.UserPoolId == "" {
		var out any
		err := s.withToken(in.AccessToken, func(p *Pool, u *User, _ string) (err error) {
			out, err = fn(p, u)
			return err
		})
		return out, err
	}
	return s.withUser(&userInput{UserPoolId: in.UserPoolId, Username: in.Username}, fn)
}

func (s *Service) getDevice(c *core.Ctx, in *deviceInput) (any, error) {
	return s.onDevices(in, func(p *Pool, u *User) (any, error) {
		d, err := p.device(u, in.DeviceKey)
		if err != nil {
			return nil, err
		}
		return map[string]any{"Device": d.view(p, u)}, nil
	})
}

func (s *Service) listDevices(c *core.Ctx, in *deviceInput) (any, error) {
	return s.onDevices(in, func(p *Pool, u *User) (any, error) {
		if !p.tracking() {
			return nil, errNoTracking
		}
		start := 0
		if in.PaginationToken != "" {
			raw, err := base64.RawURLEncoding.DecodeString(in.PaginationToken)
			n, err2 := strconv.Atoi(string(raw))
			if err != nil || err2 != nil || n < 0 {
				return nil, invalid("Pagination token exception in operation 'ListDevices': decoding error; possible tampering detected")
			}
			start = n
		}
		var keys []string
		for k, d := range u.Devices {
			if d.Confirmed {
				keys = append(keys, k)
			}
		}
		slices.Sort(keys)
		keys = keys[min(start, len(keys)):]
		limit := cmp.Or(in.Limit, 10)
		out := map[string]any{}
		if len(keys) > limit {
			keys = keys[:limit]
			out["PaginationToken"] = base64.RawURLEncoding.EncodeToString([]byte(strconv.Itoa(start + limit)))
		}
		list := []map[string]any{}
		for _, k := range keys {
			list = append(list, u.Devices[k].view(p, u))
		}
		out["Devices"] = list
		return out, nil
	})
}

func (s *Service) updateDeviceStatus(c *core.Ctx, in *deviceInput) (any, error) {
	return s.onDevices(in, func(p *Pool, u *User) (any, error) {
		d, err := p.device(u, in.DeviceKey)
		if err != nil {
			return nil, err
		}
		d.Remembered, d.Modified = in.DeviceRememberedStatus == "remembered", core.Time(time.Now())
		return nil, nil
	})
}

func (s *Service) forgetDevice(c *core.Ctx, in *deviceInput) (any, error) {
	return s.onDevices(in, func(p *Pool, u *User) (any, error) {
		d, err := p.device(u, in.DeviceKey)
		if err != nil {
			return nil, err
		}
		delete(u.Devices, d.Key)
		return nil, nil
	})
}

func (s *Service) confirmDevice(c *core.Ctx, in *deviceInput) (any, error) {
	return s.onDevices(in, func(p *Pool, u *User) (any, error) {
		if !p.tracking() {
			return nil, errNoTracking
		}
		if in.DeviceSecretVerifierConfig == nil {
			return nil, invalid("Invalid device credentials given, no credentials given")
		}
		d := u.Devices[in.DeviceKey]
		if d == nil {
			return nil, invalid("Invalid device key given.")
		}
		if d.Confirmed {
			return nil, core.Errorf(400, "DeviceKeyExistsException", "Device key already exists.")
		}
		d.Confirmed, d.Name, d.Modified = true, in.DeviceName, core.Time(time.Now())
		prompt, _ := p.Settings.DeviceConfiguration.(map[string]any)["DeviceOnlyRememberedOnUserPrompt"].(bool)
		d.Remembered = !prompt
		return map[string]any{"UserConfirmationNecessary": prompt}, nil
	})
}
