// Package sts emulates AWS STS (Query protocol). Credentials returned by
// AssumeRole map to the role's account, so multi-account setups work.
package sts

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// Service is the STS emulator.
type Service struct {
	hub *core.Hub
	rpc *core.RPC
}

// New creates the STS service.
func New(hub *core.Hub) *Service {
	s := &Service{hub: hub}
	s.rpc = &core.RPC{XMLNS: "https://sts.amazonaws.com/doc/2011-06-15/", Ops: map[string]core.Handler{
		"GetCallerIdentity":          core.H(s.getCallerIdentity),
		"AssumeRole":                 core.H(s.assumeRole),
		"AssumeRoleWithWebIdentity":  core.H(s.assumeRole),
		"AssumeRoleWithSAML":         core.H(s.assumeRole),
		"GetSessionToken":            core.H(s.getSessionToken),
		"GetFederationToken":         core.H(s.getFederationToken),
		"GetAccessKeyInfo":           core.H(s.getAccessKeyInfo),
		"DecodeAuthorizationMessage": core.H(s.decode),
	}}
	return s
}

func (s *Service) Info() core.Info {
	return core.Info{Name: "sts", Cloud: core.AWS, Title: "STS", Signing: []string{"sts"}, Targets: []string{"AWSSecurityTokenServiceV20110615"},
		Match: anonymous, Protocol: "query"}
}

// anonymous takes the Query calls SDKs send unsigned, AssumeRoleWithWebIdentity
// and AssumeRoleWithSAML, which would otherwise fall to S3.
func anonymous(r *http.Request) bool {
	return r.Method == http.MethodPost && r.URL.Path == "/" && r.Header.Get("Authorization") == "" && !r.URL.Query().Has("X-Amz-Credential") &&
		strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded")
}

func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if anonymous(r) {
		s.hub.CORS(w, r) // the gateway leaves CORS to the services it routes by Match
	}
	s.rpc.ServeHTTP(w, r)
}

func (s *Service) getCallerIdentity(c *core.Ctx, _ *struct{}) (any, error) {
	userID := c.AccessKey
	if id, ok := s.hub.Identity(c.AccessKey); ok {
		userID = id.UserID
	} else if strings.HasSuffix(c.Principal, ":root") {
		userID = c.Account
	}
	return map[string]string{"UserId": userID, "Account": c.Account, "Arn": c.Principal}, nil
}

type credentials struct {
	AccessKeyId     string
	SecretAccessKey string
	SessionToken    string
	Expiration      time.Time
}

// issue mints temporary credentials bound to an identity. DurationSeconds
// below 900 is refused, as AWS does; 0 means the default hour.
func (s *Service) issue(id core.Identity, seconds int) (credentials, error) {
	if seconds == 0 {
		seconds = 3600
	}
	if seconds < 900 {
		return credentials{}, core.Errorf(400, "ValidationError", "1 validation error detected: Value '%d' at 'durationSeconds' failed to satisfy constraint: Member must have value greater than or equal to 900", seconds)
	}
	cr := credentials{
		AccessKeyId:     "ASIA" + core.RandString(16, core.UpperNum),
		SecretAccessKey: core.RandString(40, core.AlphaNum),
		SessionToken:    "FwoGZXIvYXdzE" + core.RandString(180, core.AlphaNum),
		Expiration:      time.Now().UTC().Add(time.Duration(seconds) * time.Second),
	}
	id.Secret, id.Expires = cr.SecretAccessKey, cr.Expiration
	s.hub.AddIdentity(cr.AccessKeyId, id)
	return cr, nil
}

// roleSource is the iam service: the roles of an account, and what a session may carry.
type roleSource interface {
	RoleExists(account, name string) bool
	// RoleTrust is the role's trust policy and its MaxSessionDuration (seconds).
	RoleTrust(account, name string) (trust string, maxSession int, ok bool)
	// SessionPolicies checks an inline session policy and resolves managed ones to documents.
	SessionPolicies(inline string, arns []string) ([]string, error)
	// CheckFederated decides AssumeRoleWithWebIdentity and AssumeRoleWithSAML against the role's trust policy.
	CheckFederated(c *core.Ctx, roleArn string, providers []string, keys map[string]string) *core.Error
}

// policyArn is one managed policy of a session (PolicyArns.member.N.arn).
type policyArn struct {
	Arn string `query:"arn"`
}

// tokenClaims reads the claims of a web identity token (a JWT). pogi does not check the signature; a token
// it cannot read has no claims.
func tokenClaims(token string) map[string]any {
	parts := strings.Split(token, ".")
	if len(parts) < 2 {
		return nil
	}
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return nil
	}
	var claims map[string]any
	json.Unmarshal(b, &claims)
	return claims
}

// tokenExpired reads the exp claim of a web identity token. A token with no expiry to read has not expired.
func tokenExpired(token string) bool {
	exp, _ := tokenClaims(token)["exp"].(float64)
	return exp > 0 && time.Now().Unix() >= int64(exp)
}

// federation is the identity provider of a web identity token and the condition keys its claims give a trust
// policy: <provider>:aud, :sub and :amr. The provider is the token's issuer without "https://", which is also
// the end of the OIDC provider ARN a trust policy names.
func federation(in *assumeRoleInput) (providers []string, keys map[string]string) {
	keys = map[string]string{}
	if in.PrincipalArn != "" { // SAML
		return []string{in.PrincipalArn}, keys
	}
	claims := tokenClaims(in.WebIdentityToken)
	iss, _ := claims["iss"].(string)
	provider := strings.TrimPrefix(strings.TrimPrefix(iss, "https://"), "http://")
	if in.ProviderId != "" {
		provider = in.ProviderId
	}
	if provider == "" {
		return nil, keys
	}
	for _, k := range []string{"aud", "sub", "amr"} {
		switch v := claims[k].(type) {
		case string:
			keys[strings.ToLower(provider+":"+k)] = v
		case []any:
			if len(v) > 0 {
				keys[strings.ToLower(provider+":"+k)], _ = v[0].(string)
			}
		}
	}
	keys["aws:federatedprovider"] = provider
	return []string{provider}, keys
}

type assumeRoleInput struct {
	RoleArn          string
	RoleSessionName  string
	DurationSeconds  int
	ProviderId       string
	WebIdentityToken string
	PrincipalArn     string // AssumeRoleWithSAML: the SAML provider
	Policy           string // session policy
	PolicyArns       []policyArn
}

func (s *Service) assumeRole(c *core.Ctx, in *assumeRoleInput) (any, error) {
	_, _, account, res, ok := core.ParseARN(in.RoleArn)
	if !ok || !strings.HasPrefix(res, "role/") || len(account) != 12 {
		return nil, core.Errorf(400, "ValidationError", "%q is not a valid role ARN", in.RoleArn)
	}
	role := res[strings.LastIndex(res, "/")+1:]
	iam, _ := s.hub.Service("iam").(roleSource)
	var maxSession int
	if iam != nil {
		var found bool
		if _, maxSession, found = iam.RoleTrust(account, role); !found {
			return nil, core.Errorf(403, "AccessDenied", "User: %s is not authorized to perform: sts:AssumeRole on resource: %s", c.Principal, in.RoleArn)
		}
	}
	// AWS checks the duration whoever asks and whatever the policies say, so this runs in every IAM mode.
	if maxSession > 0 && in.DurationSeconds > maxSession {
		return nil, core.Errorf(400, "ValidationError", "The requested DurationSeconds exceeds the MaxSessionDuration set for this role.")
	}
	if c.Op == "AssumeRoleWithWebIdentity" && tokenExpired(in.WebIdentityToken) {
		return nil, core.Errorf(400, "ExpiredTokenException", "Token expired: the web identity token is past its exp time.")
	}
	if iam != nil && c.Op != "AssumeRole" { // signed AssumeRole calls were checked by the IAM hook, which can see the caller
		providers, keys := federation(in)
		if e := iam.CheckFederated(c, in.RoleArn, providers, keys); e != nil {
			return nil, e
		}
	}
	var sessionPolicies []string
	if iam != nil && (in.Policy != "" || len(in.PolicyArns) > 0) {
		var arns []string
		for _, p := range in.PolicyArns {
			arns = append(arns, p.Arn)
		}
		var err error
		if sessionPolicies, err = iam.SessionPolicies(in.Policy, arns); err != nil {
			return nil, err
		}
	}
	session := in.RoleSessionName
	if session == "" {
		session = "pogi-session"
	}
	roleID := "AROA" + core.RandString(17, core.UpperNum)
	arn := core.GlobalARN("sts", c.Region, account, "assumed-role/"+role+"/"+session)
	cr, err := s.issue(core.Identity{Account: account, ARN: arn, UserID: roleID + ":" + session, Session: sessionPolicies}, in.DurationSeconds)
	if err != nil {
		return nil, err
	}
	out := map[string]any{
		"Credentials":      cr,
		"AssumedRoleUser":  struct{ AssumedRoleId, Arn string }{roleID + ":" + session, arn}, // a struct: Query XML renders maps as entries
		"PackedPolicySize": 6,
	}
	if c.Op == "AssumeRoleWithWebIdentity" {
		out["SubjectFromWebIdentityToken"] = session
		out["Provider"] = in.ProviderId
	}
	return out, nil
}

func (s *Service) getSessionToken(c *core.Ctx, in *struct{ DurationSeconds int }) (any, error) {
	cr, err := s.issue(core.Identity{Account: c.Account, ARN: c.Principal, UserID: c.AccessKey}, in.DurationSeconds)
	if err != nil {
		return nil, err
	}
	return map[string]any{"Credentials": cr}, nil
}

func (s *Service) getFederationToken(c *core.Ctx, in *struct {
	Name            string
	DurationSeconds int
	Policy          string
	PolicyArns      []policyArn
}) (any, error) {
	arn := c.GlobalARN("sts", "federated-user/"+in.Name)
	id := c.Account + ":" + in.Name
	var session []string
	if iam, ok := s.hub.Service("iam").(roleSource); ok && (in.Policy != "" || len(in.PolicyArns) > 0) {
		var arns []string
		for _, p := range in.PolicyArns {
			arns = append(arns, p.Arn)
		}
		var err error
		if session, err = iam.SessionPolicies(in.Policy, arns); err != nil {
			return nil, err
		}
	}
	// The federated user acts with the rights of the user who asked, cut down to the session policies.
	cr, err := s.issue(core.Identity{Account: c.Account, ARN: arn, UserID: id, Session: session, Parent: c.Principal}, in.DurationSeconds)
	if err != nil {
		return nil, err
	}
	return map[string]any{"Credentials": cr, "FederatedUser": struct{ FederatedUserId, Arn string }{id, arn}, "PackedPolicySize": 6}, nil
}

func (s *Service) getAccessKeyInfo(c *core.Ctx, in *struct{ AccessKeyId string }) (any, error) {
	if id, ok := s.hub.Identity(in.AccessKeyId); ok {
		return map[string]string{"Account": id.Account}, nil
	}
	if len(in.AccessKeyId) == 12 && strings.Trim(in.AccessKeyId, "0123456789") == "" {
		return map[string]string{"Account": in.AccessKeyId}, nil
	}
	return map[string]string{"Account": core.DefaultAccount}, nil
}

func (s *Service) decode(c *core.Ctx, in *struct{ EncodedMessage string }) (any, error) {
	return map[string]string{"DecodedMessage": `{"allowed":true,"explicitDeny":false,"matchedStatements":{"items":[]},"failures":{"items":[]},"context":{}}`}, nil
}

// userKeys is the iam service: a user's access key.
type userKeys interface {
	UserKey(account, user string) (akid, secret string, made bool, err error)
}

// Credentials makes the credentials of one identity of an account for pogi's account center. as is "" for the
// account's root (its id is the access key), user:NAME for one of that user's access keys (made when it has
// none), or role:NAME for temporary credentials from AssumeRole, which end after an hour. A key or session made
// here is logged as a console write in the account.
func (s *Service) Credentials(a core.Account, as string) (core.Credentials, error) {
	kind, name, _ := strings.Cut(as, ":")
	var akid, secret, token string
	var exp *time.Time
	start := time.Now()
	logw := func(service, op, target string, err error) {
		s.hub.LogConsole(a.ID, service, op, target, time.Since(start), err)
	}
	switch {
	case as == "":
		akid, secret = a.ID, "test"
	case kind == "user" && name != "":
		iam, ok := s.hub.Service("iam").(userKeys)
		if !ok {
			return core.Credentials{}, core.Errorf(501, "ServiceNotEnabled", "the iam service is off")
		}
		k, sec, made, err := iam.UserKey(a.ID, name)
		if made {
			logw("iam", "CreateAccessKey", "user/"+name, err)
		}
		if err != nil {
			return core.Credentials{}, err
		}
		akid, secret = k, sec
	case kind == "role" && name != "":
		if iam, ok := s.hub.Service("iam").(roleSource); ok && !iam.RoleExists(a.ID, name) {
			return core.Credentials{}, core.Errorf(404, "NoSuchEntity", "The role with name %s cannot be found in account %s.", name, a.ID)
		}
		session := "pogi-console"
		id := core.Identity{Account: a.ID, ARN: core.GlobalARN("sts", s.hub.Cfg.Region, a.ID, "assumed-role/"+name+"/"+session), UserID: "AROA" + core.RandString(17, core.UpperNum) + ":" + session}
		cr, err := s.issue(id, 3600)
		logw("sts", "AssumeRole", "role/"+name, err)
		if err != nil {
			return core.Credentials{}, err
		}
		akid, secret, token, exp = cr.AccessKeyId, cr.SecretAccessKey, cr.SessionToken, &cr.Expiration
	default:
		return core.Credentials{}, core.Errorf(400, "ValidationError", "as must be empty (the account's root), user:NAME or role:NAME")
	}
	lines := []string{"AWS_ACCESS_KEY_ID=" + akid, "AWS_SECRET_ACCESS_KEY=" + secret}
	if token != "" {
		lines = append(lines, "AWS_SESSION_TOKEN="+token)
	}
	out := core.Credentials{Env: map[string][]string{"aws": lines, "terraform": lines}, Expires: exp} // Terraform's AWS provider reads the same variables
	if exp != nil {
		out.Note = "These credentials expire at " + exp.Format(time.RFC3339) + ". Ask again for new ones."
	}
	return out, nil
}
