package cognito

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"net/url"
	"slices"
	"strings"

	"github.com/nrndev/pogi/internal/core"
)

// USER_AUTH is choice-based sign-in: the client names a first factor
// (PREFERRED_CHALLENGE) or picks one from SELECT_CHALLENGE's AvailableChallenges.
// Supported first factors: PASSWORD, PASSWORD_SRP, EMAIL_OTP, SMS_OTP and WEB_AUTHN
// (ES256 passkeys).
// ponytail: a one-time-password or passkey sign-in skips MFA.

// available lists the first factors the pool allows and the user (nil for a
// user that does not exist) can use; lock held.
func (p *Pool) available(u *User) []string {
	factors := []any{"PASSWORD"}
	if pol := p.Settings.Policies; pol != nil {
		if sp, ok := pol.SignInPolicy.(map[string]any); ok {
			if l, ok := sp["AllowedFirstAuthFactors"].([]any); ok && len(l) > 0 {
				factors = l
			}
		}
	}
	var out []string
	for _, f := range factors {
		switch f {
		case "PASSWORD":
			out = append(out, "PASSWORD", "PASSWORD_SRP")
		case "EMAIL_OTP":
			if u != nil && u.Status == "CONFIRMED" && u.Attrs["email"] != "" && u.Attrs["email_verified"] == "true" {
				out = append(out, "EMAIL_OTP")
			}
		case "WEB_AUTHN":
			if u != nil && len(u.Passkeys) > 0 {
				out = append(out, "WEB_AUTHN")
			}
		case "SMS_OTP":
			if u != nil && u.Status == "CONFIRMED" && u.Attrs["phone_number"] != "" && u.Attrs["phone_number_verified"] == "true" {
				out = append(out, "SMS_OTP")
			}
		}
	}
	return out
}

// choices is available for the user of a sign-in.
func (s *Service) choices(ch *challenge) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, err := s.pool(ch.pool)
	if err != nil {
		return nil, err
	}
	if ch.ghost {
		return p.available(nil), nil
	}
	_, u, _, err := s.grantee(ch.grant)
	if err != nil {
		return nil, err
	}
	return p.available(u), nil
}

// userAuth starts USER_AUTH: straight to the preferred first factor when it
// is available, else SELECT_CHALLENGE.
func (s *Service) userAuth(c *core.Ctx, ch *challenge, params map[string]string) (any, error) {
	avail, err := s.choices(ch)
	if err != nil {
		return nil, err
	}
	if pref := params["PREFERRED_CHALLENGE"]; slices.Contains(avail, pref) {
		if pref == "PASSWORD" && params["PASSWORD"] != "" { // the password came with the request
			return s.passwordFactor(c, ch, params["PASSWORD"])
		}
		return s.runFactor(c, ch, pref, params["SRP_A"])
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	res := s.ask(ch, "SELECT_CHALLENGE", map[string]string{})
	res.AvailableChallenges = avail
	return res, nil
}

// passwordFactor checks the password of a choice-based sign-in and goes on from there.
func (s *Service) passwordFactor(c *core.Ctx, ch *challenge, pw string) (any, error) {
	if ch.ghost {
		return nil, errAuth()
	}
	if err := s.password(ch, pw); err != nil {
		return nil, err
	}
	return s.passed(c, ch)
}

// runFactor starts one first factor: PASSWORD asks for the password, PASSWORD_SRP
// continues with PASSWORD_VERIFIER, and the OTP factors send a code.
func (s *Service) runFactor(c *core.Ctx, ch *challenge, factor, srpA string) (any, error) {
	switch factor {
	case "PASSWORD":
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.ask(ch, "PASSWORD", map[string]string{}), nil
	case "PASSWORD_SRP":
		ch.srpA = srpA
		if ch.ghost { // a verifier no password can answer
			s.mu.Lock()
			defer s.mu.Unlock()
			return s.ask(ch, "PASSWORD_VERIFIER", map[string]string{"SALT": core.RandHex(16), "SRP_B": core.RandHex(384),
				"USERNAME": ch.user, "USER_ID_FOR_SRP": ch.user}), nil
		}
		return s.srpChallenge(ch)
	}
	if factor == "WEB_AUTHN" {
		return s.webauthnChallenge(ch)
	}
	attr, medium := "email", "EMAIL"
	if factor == "SMS_OTP" {
		attr, medium = "phone_number", "SMS"
	}
	s.mu.Lock()
	p, u, _, err := s.grantee(ch.grant)
	if err != nil {
		s.mu.Unlock()
		return nil, err
	}
	ch.code = core.RandString(6, digits)
	msg := p.sendTo(u, attr, ch.code, "Authentication", ch.client, ch.meta)
	res := s.ask(ch, factor, map[string]string{"CODE_DELIVERY_DELIVERY_MEDIUM": medium, "CODE_DELIVERY_DESTINATION": mask(u.Attrs[attr])})
	s.mu.Unlock()
	return res, s.deliver(msg)
}

// firstFactor answers SELECT_CHALLENGE, PASSWORD, EMAIL_OTP and SMS_OTP.
func (s *Service) firstFactor(c *core.Ctx, ch *challenge, r map[string]string) (any, error) {
	switch ch.name {
	case "SELECT_CHALLENGE":
		avail, err := s.choices(ch)
		if err != nil {
			return nil, err
		}
		if !slices.Contains(avail, r["ANSWER"]) {
			return nil, invalid("The selected challenge is not available.")
		}
		if r["ANSWER"] == "PASSWORD" && r["PASSWORD"] != "" {
			return s.passwordFactor(c, ch, r["PASSWORD"])
		}
		return s.runFactor(c, ch, r["ANSWER"], r["SRP_A"])
	case "PASSWORD":
		return s.passwordFactor(c, ch, r["PASSWORD"])
	}
	if ch.name == "WEB_AUTHN" {
		if err := s.webauthnVerify(ch, r["CREDENTIAL"]); err != nil {
			return nil, err
		}
		return s.finish(c, ch)
	}
	if code := r[ch.name+"_CODE"]; ch.code == "" || code != ch.code {
		return nil, core.Errorf(400, "CodeMismatchException", "Invalid code or auth state for the user.")
	}
	return s.finish(c, ch)
}

// webauthnChallenge asks for an assertion from one of the user's passkeys.
func (s *Service) webauthnChallenge(ch *challenge) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, u, _, err := s.grantee(ch.grant)
	if err != nil {
		return nil, err
	}
	raw := make([]byte, 32)
	rand.Read(raw)
	ch.code = b64.EncodeToString(raw)
	allow := []any{}
	for _, k := range u.Passkeys {
		allow = append(allow, map[string]any{"id": k.ID, "type": "public-key"})
	}
	opts, _ := json.Marshal(map[string]any{"challenge": ch.code, "timeout": 60000, "rpId": p.rpID(), "allowCredentials": allow,
		"userVerification": p.userVerification()})
	return s.ask(ch, "WEB_AUTHN", map[string]string{"CREDENTIAL_REQUEST_OPTIONS": string(opts)}), nil
}

var errBadAssertion = core.Errorf(400, "NotAuthorizedException", "Invalid credential")

// webauthnVerify checks an assertion against the user's passkeys: the credential, the challenge, the origin, the
// relying party hash, the user-present flag and the ES256 signature.
func (s *Service) webauthnVerify(ch *challenge, credential string) error {
	var cred struct {
		ID       string
		Response struct{ ClientDataJSON, AuthenticatorData, Signature string }
	}
	dec := func(v string) []byte { b, _ := b64.DecodeString(strings.TrimRight(v, "=")); return b }
	if json.Unmarshal([]byte(credential), &cred) != nil || cred.ID == "" {
		return errBadAssertion
	}
	cdj, authData, sig := dec(cred.Response.ClientDataJSON), dec(cred.Response.AuthenticatorData), dec(cred.Response.Signature)
	s.mu.Lock()
	defer s.mu.Unlock()
	p, u, _, err := s.grantee(ch.grant)
	if err != nil {
		return err
	}
	var cd struct{ Type, Challenge, Origin string }
	json.Unmarshal(cdj, &cd)
	rp := p.rpID()
	o, oerr := url.Parse(cd.Origin)
	if cd.Type != "webauthn.get" || ch.code == "" || cd.Challenge != ch.code || oerr != nil || o.Hostname() != rp && !strings.HasSuffix(o.Hostname(), "."+rp) {
		return errBadAssertion
	}
	if h := sha256.Sum256([]byte(rp)); len(authData) < 37 || !bytes.Equal(h[:], authData[:32]) || authData[32]&0x01 == 0 {
		return errBadAssertion
	}
	i := slices.IndexFunc(u.Passkeys, func(k Passkey) bool { return k.ID == cred.ID })
	if i < 0 || len(u.Passkeys[i].Key) != 64 {
		return errBadAssertion
	}
	key, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append([]byte{4}, u.Passkeys[i].Key...))
	if err != nil {
		return errBadAssertion
	}
	sum := sha256.Sum256(append(append([]byte{}, authData...), sha256sum(cdj)...))
	if !ecdsa.VerifyASN1(key, sum[:], sig) {
		return errBadAssertion
	}
	return nil
}

func sha256sum(b []byte) []byte { h := sha256.Sum256(b); return h[:] }
