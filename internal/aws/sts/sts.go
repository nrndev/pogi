// Package sts emulates AWS STS (Query protocol). Credentials returned by
// AssumeRole map to the role's account, so multi-account setups work.
package sts

import (
	"cmp"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"fmt"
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
		"GetWebIdentityToken":        core.H(s.getWebIdentityToken),
		"GetDelegatedAccessToken":    core.H(s.getDelegatedAccessToken),
		"AssumeRoot":                 core.H(s.assumeRoot),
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
	return map[string]string{"UserId": s.userID(c), "Account": c.Account, "Arn": c.Principal}, nil
}

type credentials struct {
	AccessKeyId     string
	SecretAccessKey string
	SessionToken    string
	Expiration      string // AWS writes whole seconds: 2006-01-02T15:04:05Z
	expires         time.Time
}

// issue mints temporary credentials bound to an identity. seconds is the DurationSeconds the caller sent
// (0: none); def is the operation's default. The input checks (900 to the operation's maximum) are the
// model's, made before the handler runs; this one keeps the floor for the console, which calls it directly.
func (s *Service) issue(id core.Identity, seconds, def int) (credentials, error) {
	if seconds == 0 {
		seconds = def
	}
	if seconds < 900 {
		return credentials{}, core.Errorf(400, "ValidationError", "1 validation error detected: Value '%d' at 'durationSeconds' failed to satisfy constraint: Member must have value greater than or equal to 900", seconds)
	}
	exp := time.Now().UTC().Add(time.Duration(seconds) * time.Second).Truncate(time.Second) // AWS counts whole seconds
	cr := credentials{
		AccessKeyId:     "ASIA" + core.RandString(16, core.UpperNum),
		SecretAccessKey: core.RandString(40, core.AlphaNum),
		SessionToken:    "FwoGZXIvYXdzE" + core.RandString(180, core.AlphaNum),
		Expiration:      exp.Format("2006-01-02T15:04:05Z"),
		expires:         exp,
	}
	id.Secret, id.Expires = cr.SecretAccessKey, exp
	s.hub.AddIdentity(cr.AccessKeyId, id)
	return cr, nil
}

// maxToken is the most a session token may hold, in bytes (AWS's packed size limit).
const maxToken = 4096

// tokenSize estimates the size of the token AWS packs for a session: a fixed part for the operation, and the
// base64 of what the caller added (the names, tags and policies of the call). AWS counts the same things; its
// exact bytes depend on its own encoding, so this matches its sizes for the plain calls (see the wire checks).
func tokenSize(base int, parts ...string) int {
	n := 0
	for _, p := range parts {
		n += len(p)
	}
	return base + 4*((n+2)/3)
}

// withSize adds the size fields every token call reports: the size, its share of the limit in percent, and
// (the second map entry for calls that name policies) PackedPolicySize, which is the same percentage.
func withSize(out map[string]any, size int, packed bool) map[string]any {
	out["SessionTokenSize"], out["SessionTokenUtilization"] = size, size*100/maxToken
	if packed {
		out["PackedPolicySize"] = size * 100 / maxToken
	}
	return out
}

// tooLarge is AWS's refusal of a session whose token would pass the limit.
func tooLarge(size int) error {
	if size <= maxToken {
		return nil
	}
	return core.Errorf(400, "PackedPolicyTooLarge", "Serialized token too large for session. Token size of %d bytes exceeds the maximum allowed limit of %d bytes.", size, maxToken)
}

// sessionCaller is the identity behind temporary credentials (a role session, a federated user or a session
// token), false for a user's or the root's long-term keys and for an unsigned call.
func (s *Service) sessionCaller(c *core.Ctx) (core.Identity, bool) {
	id, ok := s.hub.Identity(c.AccessKey)
	return id, ok && !id.Expires.IsZero()
}

// refuseSession is AWS's answer when a session calls an operation that needs long-term credentials.
func refuseSession(op string) error {
	return core.Errorf(403, "AccessDenied", "Cannot call %s with session credentials", op)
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
	// CheckMFA checks an MFA serial number and code of the calling user.
	CheckMFA(c *core.Ctx, serial, code string) *core.Error
	// CheckTrust decides one action of an AssumeRole call against the role's trust policy.
	CheckTrust(c *core.Ctx, roleArn, action, named string, extra map[string]string) *core.Error
	// RoleID is the role's id (AROA...), "" when there is no such role.
	RoleID(account, name string) string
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

type tagIn struct{ Key, Value string }

type assumeRoleInput struct {
	RoleArn           string
	RoleSessionName   string
	DurationSeconds   int
	ProviderId        string
	WebIdentityToken  string
	PrincipalArn      string // AssumeRoleWithSAML: the SAML provider
	SAMLAssertion     string
	Policy            string // session policy
	PolicyArns        []policyArn
	Tags              []tagIn
	TransitiveTagKeys []string
	ExternalId        string
	SourceIdentity    string
	SerialNumber      string
	TokenCode         string
}

// jacksonError words a syntax error in a session policy the way AWS does (its parser is Jackson): for a
// document that ends inside an array or object, and for a first object key that is not quoted. Other
// breakage gets IAM's own wording, "Syntax errors in policy."; ok is false for a document that parses.
func jacksonError(doc string) (msg string, ok bool) {
	where := func(col int) string {
		return fmt.Sprintf("[Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: %d]", col)
	}
	if json.Valid([]byte(doc)) {
		return "", false
	}
	var open []int // columns of the markers still open
	var kinds []byte
	inStr, esc := false, false
	for i := 0; i < len(doc); i++ {
		ch := doc[i]
		switch {
		case inStr:
			if esc {
				esc = false
			} else if ch == '\\' {
				esc = true
			} else if ch == '"' {
				inStr = false
			}
		case ch == '"':
			inStr = true
		case ch == '{' || ch == '[':
			open, kinds = append(open, i+1), append(kinds, ch)
			if ch == '{' { // the first key must be quoted
				j := i + 1
				for j < len(doc) && strings.IndexByte(" \t\r\n", doc[j]) >= 0 {
					j++
				}
				if j < len(doc) && doc[j] != '"' && doc[j] != '}' {
					return fmt.Sprintf("Unexpected IOException: Unexpected character ('%c' (code %d)): was expecting double-quote to start field name\n at %s", doc[j], doc[j], where(j+1)), true
				}
			}
		case ch == '}' || ch == ']':
			if len(open) > 0 {
				open, kinds = open[:len(open)-1], kinds[:len(kinds)-1]
			}
		}
	}
	if len(open) > 0 {
		kind := "Object"
		if kinds[len(kinds)-1] == '[' {
			kind = "Array"
		}
		return fmt.Sprintf("Unexpected IOException: Unexpected end-of-input: expected close marker for %s (start marker at %s)\n at %s", kind, where(open[len(open)-1]), where(len(doc)+1)), true
	}
	return "", false
}

// checkSessionPolicy parses the inline session policy and resolves the managed ones. AssumeRole and its siblings
// word a syntax error as AWS's Jackson parser does (jackson); GetFederationToken says "Syntax errors in policy." The count of managed
// policies is a plain input check, made before anything is authorized.
func (s *Service) checkSessionPolicy(iam roleSource, policy string, arns []policyArn, jackson bool) ([]string, error) {
	if msg, bad := jacksonError(policy); jackson && bad && policy != "" {
		return nil, core.Errorf(400, "MalformedPolicyDocument", "%s", msg)
	}
	if iam == nil || (policy == "" && len(arns) == 0) {
		return nil, nil
	}
	var list []string
	for _, p := range arns {
		list = append(list, p.Arn)
	}
	return iam.SessionPolicies(policy, list)
}

// checkPolicyLength is the model's limit on an inline session policy. AssumeRole and the federation calls
// declare their policy member without it in the model the generic checker reads, yet AWS enforces it.
func checkPolicyLength(policy string) error {
	if len([]rune(policy)) <= 2048 {
		return nil
	}
	return core.Errorf(400, "ValidationError", "1 validation error detected: Value '%s' at 'policy' failed to satisfy constraint: Member must have length less than or equal to 2048", policy)
}

func tooManyPolicies(n int) error {
	if n <= 10 {
		return nil
	}
	return core.Errorf(400, "ValidationError", "The limit of ARNs for the PolicyArns parameter was exceeded. 10 ARNs can be requested at most in an API request.")
}

// checkTags refuses a tag key sent twice (AWS compares keys without regard to case) and a transitive key that
// is not one of the tags.
func checkTags(tags []tagIn, transitive []string) error {
	seen := map[string]bool{}
	for _, t := range tags {
		k := strings.ToLower(t.Key)
		if seen[k] {
			return core.Errorf(400, "InvalidParameterValue", "Duplicate tag keys found. Please note that Tag keys are case insensitive.")
		}
		seen[k] = true
	}
	for _, k := range transitive {
		if !seen[strings.ToLower(k)] {
			return core.Errorf(400, "InvalidParameterValue", "The following keys in TransitiveTagKeys are not in Tags: %s", k)
		}
	}
	return nil
}

func (s *Service) assumeRole(c *core.Ctx, in *assumeRoleInput) (any, error) {
	if err := cmp.Or(checkPolicyLength(in.Policy), tooManyPolicies(len(in.PolicyArns))); err != nil {
		return nil, err
	}
	if err := checkTags(in.Tags, in.TransitiveTagKeys); err != nil {
		return nil, err
	}
	iam, _ := s.hub.Service("iam").(roleSource)
	federated := c.Op != "AssumeRole"
	var sessionPolicies []string
	if federated { // AWS reads the session policy of the unsigned calls before the token and the role
		var err error
		if sessionPolicies, err = s.checkSessionPolicy(iam, in.Policy, in.PolicyArns, true); err != nil {
			return nil, err
		}
	}
	var saml samlFacts
	if c.Op == "AssumeRoleWithSAML" {
		var err error
		if saml, err = s.checkSAML(c, iam, in); err != nil {
			return nil, err
		}
	}
	_, _, account, res, ok := core.ParseARN(in.RoleArn)
	if !ok || !strings.HasPrefix(res, "role/") || len(account) != 12 {
		return nil, core.Errorf(400, "ValidationError", "%q is not a valid role ARN", in.RoleArn)
	}
	role := res[strings.LastIndex(res, "/")+1:]
	if c.Op == "AssumeRoleWithWebIdentity" {
		if strings.Count(in.WebIdentityToken, ".") != 2 {
			return nil, core.Errorf(400, "InvalidIdentityToken", "The ID Token provided is not a valid JWT. (You may see this error if you sent an Access Token)")
		}
		if claims := tokenClaims(in.WebIdentityToken); strings.HasSuffix(fmt.Sprint(claims["iss"]), ".tokens.sts.global.api.aws") {
			return nil, core.Errorf(400, "InvalidIdentityToken", "AssumeRoleWithWebIdentity with STS-issued tokens is not yet supported.")
		}
		if tokenExpired(in.WebIdentityToken) {
			return nil, core.Errorf(400, "ExpiredTokenException", "Token expired: the web identity token is past its exp time.")
		}
	}
	var maxSession int
	if iam != nil {
		var found bool
		if _, maxSession, found = iam.RoleTrust(account, role); !found {
			return nil, core.Errorf(403, "AccessDenied", "User: %s is not authorized to perform: sts:AssumeRole on resource: %s", c.Principal, in.RoleArn)
		}
	}
	caller, _ := s.hub.Identity(c.AccessKey)
	chained := !federated && strings.Contains(caller.ARN, ":assumed-role/")
	if !federated && strings.Contains(caller.ARN, ":federated-user/") {
		return nil, core.Errorf(403, "AccessDenied", "Roles may not be assumed by federated users")
	}
	// What the session inherits through a role chain: the tags its caller marked transitive and its source identity.
	tags := map[string]string{}
	for _, k := range caller.TransitiveKeys {
		tags[k] = caller.Tags[k]
	}
	transitive := slicesClone(in.TransitiveTagKeys)
	for _, t := range in.Tags {
		tags[t.Key] = t.Value
	}
	source := cmp.Or(in.SourceIdentity, caller.SourceIdentity)
	var mfa bool
	if iam != nil && !federated { // the trust policy: CheckTrust reads it only in soft and strict IAM mode
		extra := map[string]string{}
		if source != "" {
			extra["sts:sourceidentity"] = source
		}
		if in.SerialNumber != "" || in.TokenCode != "" {
			if e := iam.CheckMFA(c, in.SerialNumber, in.TokenCode); e != nil {
				return nil, e
			}
			extra["aws:multifactorauthpresent"] = "true"
			mfa = true
		}
		if e := iam.CheckTrust(c, in.RoleArn, "sts:AssumeRole", "", extra); e != nil {
			return nil, e
		}
		if len(in.Tags) > 0 || len(caller.TransitiveKeys) > 0 {
			if e := iam.CheckTrust(c, in.RoleArn, "sts:TagSession", "", extra); e != nil {
				return nil, e
			}
		}
		if source != "" {
			named := "sts:SetSourceIdentity"
			if in.SourceIdentity == "" { // inherited: AWS names the call, not the missing grant
				named = "sts:AssumeRole"
			}
			if e := iam.CheckTrust(c, in.RoleArn, "sts:SetSourceIdentity", named, extra); e != nil {
				return nil, e
			}
		}
	}
	// AWS checks the duration whoever asks and whatever the policies say, so this runs in every IAM mode.
	if maxSession > 0 && in.DurationSeconds > maxSession {
		return nil, core.Errorf(400, "ValidationError", "The requested DurationSeconds exceeds the MaxSessionDuration set for this role.")
	}
	if chained && in.DurationSeconds > 3600 {
		return nil, core.Errorf(400, "ValidationError", "The requested DurationSeconds exceeds the 1 hour session limit for roles assumed by role chaining.")
	}
	if iam != nil && federated {
		providers, keys := federation(in)
		if e := iam.CheckFederated(c, in.RoleArn, providers, keys); e != nil {
			return nil, e
		}
	}
	if !federated {
		var err error
		if sessionPolicies, err = s.checkSessionPolicy(iam, in.Policy, in.PolicyArns, true); err != nil {
			return nil, err
		}
	}
	session := cmp.Or(in.RoleSessionName, saml.session, saml.subject, "pogi-session")
	parts := []string{session, in.Policy}
	for _, p := range in.PolicyArns {
		parts = append(parts, p.Arn)
	}
	for _, t := range in.Tags {
		parts = append(parts, t.Key, t.Value)
	}
	size := tokenSize(724, parts...)
	if err := tooLarge(size); err != nil {
		return nil, err
	}
	roleID := "AROA" + core.RandString(17, core.UpperNum)
	if iam != nil {
		if id := iam.RoleID(account, role); id != "" {
			roleID = id
		}
	}
	arn := core.GlobalARN("sts", c.Region, account, "assumed-role/"+role+"/"+session)
	id := core.Identity{Account: account, ARN: arn, UserID: roleID + ":" + session, Session: sessionPolicies, Role: in.RoleArn, SourceIdentity: source, MFA: mfa}
	if len(tags) > 0 {
		id.Tags = tags
		id.TransitiveKeys = append(slicesClone(caller.TransitiveKeys), transitive...)
	}
	cr, err := s.issue(id, in.DurationSeconds, 3600)
	if err != nil {
		return nil, err
	}
	out := withSize(map[string]any{
		"Credentials":     cr,
		"AssumedRoleUser": struct{ AssumedRoleId, Arn string }{roleID + ":" + session, arn}, // a struct: Query XML renders maps as entries
	}, size, true)
	if source != "" {
		out["SourceIdentity"] = source
	}
	if c.Op == "AssumeRoleWithSAML" {
		out["Subject"], out["SubjectType"], out["Issuer"], out["Audience"], out["NameQualifier"] = saml.subject, cmp.Or(saml.subjectType, "unspecified"), saml.issuer, saml.audience, nameQualifier(saml.issuer, in.PrincipalArn)
	}
	if c.Op == "AssumeRoleWithWebIdentity" {
		// the token's own subject, audience and provider, as AWS reports them
		claims := tokenClaims(in.WebIdentityToken)
		sub, _ := claims["sub"].(string)
		out["SubjectFromWebIdentityToken"] = cmp.Or(sub, session)
		if aud, ok := claims["aud"].(string); ok {
			out["Audience"] = aud
		}
		out["Provider"] = in.ProviderId
		if providers, _ := federation(in); in.ProviderId == "" && len(providers) > 0 {
			out["Provider"] = providers[0]
		}
	}
	return out, nil
}

// nameQualifier is the base64 SHA-1 AWS gives as a SAML subject's qualifier: a hash of the issuer, the account's
// provider ARN and the provider name. pogi hashes the same three things.
func nameQualifier(issuer, provider string) string {
	sum := sha1.Sum([]byte(issuer + provider))
	return base64.StdEncoding.EncodeToString(sum[:])
}

func slicesClone(s []string) []string { return append([]string(nil), s...) }

// userID is the user id an identity answers GetCallerIdentity with (the access key itself for a plain key pogi
// has no user for, as before).
func (s *Service) userID(c *core.Ctx) string {
	if id, ok := s.hub.Identity(c.AccessKey); ok && id.UserID != "" {
		return id.UserID
	}
	if strings.HasSuffix(c.Principal, ":root") {
		return c.Account
	}
	return c.AccessKey
}

func (s *Service) getSessionToken(c *core.Ctx, in *struct {
	DurationSeconds int
	SerialNumber    string
	TokenCode       string
}) (any, error) {
	if _, session := s.sessionCaller(c); session {
		return nil, refuseSession("GetSessionToken")
	}
	mfa := in.SerialNumber != "" || in.TokenCode != ""
	if iam, ok := s.hub.Service("iam").(roleSource); mfa && ok {
		if e := iam.CheckMFA(c, in.SerialNumber, in.TokenCode); e != nil {
			return nil, e
		}
	}
	cr, err := s.issue(core.Identity{Account: c.Account, ARN: c.Principal, UserID: s.userID(c), MFA: mfa}, in.DurationSeconds, 43200)
	if err != nil {
		return nil, err
	}
	return withSize(map[string]any{"Credentials": cr}, 664, false), nil
}

func (s *Service) getFederationToken(c *core.Ctx, in *struct {
	Name            string
	DurationSeconds int
	Policy          string
	PolicyArns      []policyArn
	Tags            []tagIn
}) (any, error) {
	if _, session := s.sessionCaller(c); session {
		return nil, refuseSession("GetFederationToken")
	}
	if err := tooManyPolicies(len(in.PolicyArns)); err != nil {
		return nil, err
	}
	if err := checkTags(in.Tags, nil); err != nil {
		return nil, err
	}
	parts := []string{in.Name, in.Policy}
	for _, p := range in.PolicyArns {
		parts = append(parts, p.Arn)
	}
	for _, t := range in.Tags {
		parts = append(parts, t.Key, t.Value)
	}
	size := tokenSize(688, parts...)
	if err := tooLarge(size); err != nil {
		return nil, err
	}
	arn := c.GlobalARN("sts", "federated-user/"+in.Name)
	id := c.Account + ":" + in.Name
	iam, _ := s.hub.Service("iam").(roleSource)
	session, err := s.checkSessionPolicy(iam, in.Policy, in.PolicyArns, false)
	if err != nil {
		return nil, err
	}
	if len(session) == 0 { // no session policy: the federated user may do nothing (the caller's rights are only a ceiling)
		session = []string{`{"Version":"2012-10-17","Statement":[]}`}
	}
	// The federated user acts with the rights of the user who asked, cut down to the session policies.
	fid := core.Identity{Account: c.Account, ARN: arn, UserID: id, Session: session, Parent: c.Principal}
	if len(in.Tags) > 0 {
		fid.Tags = map[string]string{}
		for _, t := range in.Tags {
			fid.Tags[t.Key] = t.Value
		}
	}
	cr, err := s.issue(fid, in.DurationSeconds, 43200)
	if err != nil {
		return nil, err
	}
	return withSize(map[string]any{"Credentials": cr, "FederatedUser": struct{ FederatedUserId, Arn string }{id, arn}}, size, true), nil
}

func (s *Service) getAccessKeyInfo(c *core.Ctx, in *struct{ AccessKeyId string }) (any, error) {
	if id, ok := s.hub.Identity(in.AccessKeyId); ok {
		return map[string]string{"Account": id.Account}, nil
	}
	if strings.HasPrefix(in.AccessKeyId, "AKIA") || strings.HasPrefix(in.AccessKeyId, "ASIA") {
		return map[string]string{"Account": core.DefaultAccount}, nil
	}
	return nil, core.Errorf(400, "ValidationError", "Access key ID is not valid.")
}

// decode refuses every message: pogi writes no encoded authorization failures, so none can be valid. AWS's
// refusal lists the bytes of the text it decoded (base64, in its URL-safe alphabet, with signed bytes).
func (s *Service) decode(c *core.Ctx, in *struct{ EncodedMessage string }) (any, error) {
	var raw []int
	acc, bits := 0, 0
	for _, r := range in.EncodedMessage {
		v := strings.IndexRune("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_", r)
		if v < 0 {
			v = strings.IndexRune("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/", r)
		}
		if v < 0 {
			continue
		}
		acc, bits = acc<<6|v, bits+6
		if bits >= 8 {
			bits -= 8
			raw = append(raw, int(int8(acc>>bits&0xff)))
		}
	}
	list := make([]string, len(raw))
	for i, b := range raw {
		list[i] = fmt.Sprint(b)
	}
	return nil, core.Errorf(400, "InvalidAuthorizationMessageException", "Message is not valid: [%s]", strings.Join(list, ", "))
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
		cr, err := s.issue(id, 3600, 3600)
		logw("sts", "AssumeRole", "role/"+name, err)
		if err != nil {
			return core.Credentials{}, err
		}
		akid, secret, token, exp = cr.AccessKeyId, cr.SecretAccessKey, cr.SessionToken, &cr.expires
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
