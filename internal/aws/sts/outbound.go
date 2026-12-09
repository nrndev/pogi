package sts

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"strings"
	"sync"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// Outbound web identity federation: an account that has enabled it (IAM EnableOutboundWebIdentityFederation)
// can have STS sign a JWT that names the caller, for a service outside AWS to trust. The keys are made when
// first needed and live as long as the service.
type signer struct {
	once sync.Once
	rsa  *rsa.PrivateKey
	ec   *ecdsa.PrivateKey
}

var keys signer

func (k *signer) init() {
	k.once.Do(func() {
		k.rsa, _ = rsa.GenerateKey(rand.Reader, 2048)
		k.ec, _ = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	})
}

// sign returns a signed JWT for claims. alg is RS256 or ES384.
func sign(alg string, claims map[string]any) (string, error) {
	keys.init()
	enc := base64.RawURLEncoding.EncodeToString
	h, _ := json.Marshal(map[string]string{"alg": alg, "typ": "JWT", "kid": "pogi-" + strings.ToLower(alg)})
	p, _ := json.Marshal(claims)
	in := enc(h) + "." + enc(p)
	var sig []byte
	var err error
	if alg == "RS256" {
		sum := sha256.Sum256([]byte(in))
		sig, err = rsa.SignPKCS1v15(rand.Reader, keys.rsa, crypto.SHA256, sum[:])
	} else {
		sum := sha512.Sum384([]byte(in))
		var r, s []byte
		rr, ss, e := ecdsa.Sign(rand.Reader, keys.ec, sum[:])
		err = e
		if e == nil { // the JWT form is r and s, each 48 bytes, joined
			r, s = rr.FillBytes(make([]byte, 48)), ss.FillBytes(make([]byte, 48))
			sig = append(r, s...)
		}
	}
	return in + "." + enc(sig), err
}

// maxPayload is the largest JWT payload AWS signs, in bytes.
const maxPayload = 2048

func (s *Service) getWebIdentityToken(c *core.Ctx, in *struct {
	Audience         []string
	DurationSeconds  int
	SigningAlgorithm string
	Tags             []tagIn
}) (any, error) {
	if in.SigningAlgorithm != "RS256" && in.SigningAlgorithm != "ES384" {
		return nil, core.Errorf(400, "ValidationError", "Requested SigningAlgorithm is not supported. See the GetWebIdentityToken documentation for supported algorithms")
	}
	iam, _ := s.hub.Service("iam").(interface {
		OutboundFederation(account string) (string, bool)
	})
	if iam == nil {
		return nil, core.Errorf(403, "OutboundWebIdentityFederationDisabledException", "OutboundWebIdentityFederation is disabled.")
	}
	issuer, on := iam.OutboundFederation(c.Account)
	if !on {
		return nil, core.Errorf(403, "OutboundWebIdentityFederationDisabledException", "OutboundWebIdentityFederation is disabled.")
	}
	if err := checkTags(in.Tags, nil); err != nil {
		return nil, err
	}
	secs := in.DurationSeconds
	if secs == 0 {
		secs = 300
	}
	now := time.Now().UTC().Truncate(time.Second)
	exp := now.Add(time.Duration(secs) * time.Second)
	if id, session := s.sessionCaller(c); session && exp.After(id.Expires) {
		return nil, core.Errorf(400, "SessionDurationEscalationException", "Requested token expiry time must be before the original session's expiry time.")
	}
	var aud any = in.Audience
	if len(in.Audience) == 1 {
		aud = in.Audience[0]
	}
	claims := map[string]any{"iss": issuer, "sub": c.Principal, "aud": aud, "iat": now.Unix(), "exp": exp.Unix(), "jti": core.RandString(32, core.AlphaNum)}
	if len(in.Tags) > 0 {
		tags := map[string]string{}
		for _, t := range in.Tags {
			tags[t.Key] = t.Value
		}
		claims["https://sts.amazonaws.com/"] = map[string]any{"principal_tags": tags, "aws_account": c.Account}
	}
	if b, _ := json.Marshal(claims); len(b) > maxPayload {
		return nil, core.Errorf(400, "JWTPayloadSizeExceededException", "JWT payload exceeds maximum allowed size")
	}
	tok, err := sign(in.SigningAlgorithm, claims)
	if err != nil {
		return nil, core.Errorf(500, "InternalFailure", "could not sign the token")
	}
	return map[string]any{"WebIdentityToken": tok, "Expiration": exp.Format("2006-01-02T15:04:05Z")}, nil
}

// getDelegatedAccessToken: pogi has no broker that issues trade-in tokens, so none can be valid.
func (s *Service) getDelegatedAccessToken(c *core.Ctx, in *struct{ TradeInToken string }) (any, error) {
	return nil, core.Errorf(400, "ValidationError", "Invalid trade-in token")
}

// assumeRoot checks its input as AWS does, then refuses: root access for member accounts is a feature of an
// organization's management account, which pogi's Organizations does not offer.
func (s *Service) assumeRoot(c *core.Ctx, in *struct {
	TargetPrincipal string
	TaskPolicyArn   policyArn
	DurationSeconds int
}) (any, error) {
	if len(in.TargetPrincipal) != 12 || strings.Trim(in.TargetPrincipal, "0123456789") != "" {
		return nil, core.Errorf(400, "ValidationError", "Request must contain a valid target principal")
	}
	if !strings.HasPrefix(in.TaskPolicyArn.Arn, "arn:aws:iam::aws:policy/root-task/") {
		return nil, core.Errorf(400, "ValidationError", "Request must contain valid AWS managed task policy ARN")
	}
	return nil, core.Errorf(403, "AccessDenied", "User: %s is not authorized to perform: sts:AssumeRoot on resource: arn:aws:iam::%s:root", c.Principal, in.TargetPrincipal)
}
