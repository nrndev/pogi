// Package iam emulates AWS IAM over the Query protocol: users, access keys,
// groups, roles, managed and inline policies, instance profiles, identity
// providers, server certificates and account settings. IAM is global, so
// state is per account and regions are ignored. Access keys created here are
// registered with the hub: requests signed with them run as their user.
package iam

import (
	"bytes"
	"cmp"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// Service is the IAM emulator.
type Service struct {
	hub  *core.Hub
	rpc  *core.RPC
	mu   sync.Mutex
	st   state
	rec  recorder
	jobs map[string]lastJob // service last accessed jobs, by id
}

type state struct {
	Accounts map[string]*Account `json:"accounts"`
	Recorded []Principal         `json:"recorded,omitempty"` // the recorder, filled in only while saving
}

// Account is the IAM state of one AWS account. Entities are keyed by
// lower-case name (IAM names are case-insensitive), providers by ARN.
type Account struct {
	Users            map[string]*User            `json:"users"`
	Groups           map[string]*Group           `json:"groups"`
	Roles            map[string]*Role            `json:"roles"`
	Policies         map[string]*Policy          `json:"policies"`
	InstanceProfiles map[string]*InstanceProfile `json:"instanceProfiles"`
	OIDC             map[string]*OIDCProvider    `json:"oidc"`
	SAML             map[string]*SAMLProvider    `json:"saml"`
	Certs            map[string]*ServerCert      `json:"certs"`
	Aliases          []string                    `json:"aliases,omitempty"`
	PasswordPolicy   *PasswordPolicy             `json:"passwordPolicy,omitempty"`
	MFA              map[string]*VirtualMFA      `json:"mfa,omitempty"` // virtual MFA devices, by serial number
	Settings         Settings                    `json:"settings"`
	Root             *User                       `json:"root,omitempty"` // the account root, which user calls accept by its ARN
}

// The types below use AWS member names, so they are both the persisted state
// (JSON) and the response shapes (Query XML). `query:"-"` fields are internal;
// `json:"-"` fields are only filled in responses.

// Tag is an IAM tag.
type Tag struct{ Key, Value string }

// Boundary is an attached permissions boundary.
type Boundary struct{ PermissionsBoundaryType, PermissionsBoundaryArn string }

// perms are the policies of a user, group or role. Embedded unexported, so
// the Query encoder skips them while JSON keeps them.
type perms struct {
	Inline   map[string]string // inline policy name → document
	Attached []string          // managed policy ARNs
}

// AttachedPolicy is a managed policy attached to an entity.
type AttachedPolicy struct{ PolicyName, PolicyArn string }

// PolicyDetail is an inline policy in GetAccountAuthorizationDetails.
type PolicyDetail struct{ PolicyName, PolicyDocument string }

// User is an IAM user.
type User struct {
	Path, UserName, UserId, Arn string
	CreateDate                  core.Time
	PermissionsBoundary         *Boundary
	Tags                        []Tag
	perms
	Groups                  []string         `query:"-"`
	Keys                    []AccessKey      `query:"-"`
	Login                   *LoginProfile    `query:"-"`
	SSHKeys                 []SSHKey         `query:"-"`
	SSC                     []SSCred         `query:"-"`
	Certs                   []SigningCert    `query:"-"`
	UserPolicyList          []PolicyDetail   `json:"-" query:"UserPolicyList"`
	GroupList               []string         `json:"-" query:"GroupList"`
	AttachedManagedPolicies []AttachedPolicy `json:"-" query:"AttachedManagedPolicies"`
}

// AccessKey is a user's access key; the secret is kept for signature checks
// but only returned at creation.
type AccessKey struct {
	UserName, AccessKeyId, Status, SecretAccessKey string
	CreateDate                                     core.Time
}

// LoginProfile is a user's console password (the password is not kept).
type LoginProfile struct {
	UserName              string
	CreateDate            core.Time
	PasswordResetRequired bool
	Hashes                []string `json:",omitempty" query:"-"` // hashes of the passwords, newest first
}

// Group is an IAM group; memberships live on the users.
type Group struct {
	Path, GroupName, GroupId, Arn string
	CreateDate                    core.Time
	perms
	GroupPolicyList         []PolicyDetail   `json:"-" query:"GroupPolicyList"`
	AttachedManagedPolicies []AttachedPolicy `json:"-" query:"AttachedManagedPolicies"`
}

// Role is an IAM role. AssumeRolePolicyDocument is kept raw and URL-encoded
// on output, like AWS returns it.
type Role struct {
	Path, RoleName, RoleId, Arn string
	CreateDate                  core.Time
	AssumeRolePolicyDocument    string
	Description                 string
	MaxSessionDuration          int
	PermissionsBoundary         *Boundary
	Tags                        []Tag
	RoleLastUsed                *struct{} `json:"-" query:"RoleLastUsed"`
	SourceRoleTemplate          *sourceTemplate
	perms
	RolePolicyList          []PolicyDetail    `json:"-" query:"RolePolicyList"`
	AttachedManagedPolicies []AttachedPolicy  `json:"-" query:"AttachedManagedPolicies"`
	InstanceProfileList     []InstanceProfile `json:"-" query:"InstanceProfileList"`
}

// out is a response copy of the role.
func (r *Role) out() Role {
	o := *r
	o.AssumeRolePolicyDocument = enc(canonicalTrust(o.AssumeRolePolicyDocument))
	return o
}

// canonicalTrust is a trust policy as AWS returns it: white space removed, and the keys of the document and of
// each statement in AWS's own order, whatever order they were sent in.
func canonicalTrust(doc string) string {
	var top map[string]json.RawMessage
	if json.Unmarshal([]byte(doc), &top) != nil {
		return compact(doc)
	}
	var stmts []json.RawMessage
	if raw, ok := top["Statement"]; ok {
		if json.Unmarshal(raw, &stmts) != nil { // a single statement object
			stmts = []json.RawMessage{raw}
			if raw[0] != '{' {
				return compact(doc)
			}
		}
		for i, st := range stmts {
			var m map[string]json.RawMessage
			if json.Unmarshal(st, &m) != nil {
				return compact(doc)
			}
			stmts[i] = json.RawMessage(ordered(m, "Sid", "Effect", "Principal", "NotPrincipal", "Action", "NotAction", "Resource", "NotResource", "Condition"))
		}
		list, _ := json.Marshal(stmts)
		top["Statement"] = list
	}
	return ordered(top, "Version", "Id", "Statement")
}

// ordered writes a JSON object with the given keys first, then any others by name, with no white space.
func ordered(m map[string]json.RawMessage, first ...string) string {
	var b strings.Builder
	b.WriteByte('{')
	n := 0
	put := func(k string) {
		v, ok := m[k]
		if !ok {
			return
		}
		if n > 0 {
			b.WriteByte(',')
		}
		n++
		kb, _ := json.Marshal(k)
		b.Write(kb)
		b.WriteByte(':')
		b.WriteString(compact(string(v)))
		delete(m, k)
	}
	for _, k := range first {
		put(k)
	}
	for _, k := range core.SortedKeys(m) {
		put(k)
	}
	b.WriteByte('}')
	return b.String()
}

// compact is a JSON document with its white space removed, as AWS returns a stored document. A document that
// is not JSON comes back as it is.
func compact(doc string) string {
	var b bytes.Buffer
	if json.Compact(&b, []byte(doc)) != nil {
		return doc
	}
	return b.String()
}

// InstanceProfile holds at most one role, by name.
type InstanceProfile struct {
	Path, InstanceProfileName, InstanceProfileId, Arn string
	CreateDate                                        core.Time
	Roles                                             []Role   `json:"-" query:"Roles,empty"`
	Tags                                              []Tag    `query:",empty"`
	RoleNames                                         []string `query:"-"`
}

// OIDCProvider is an OpenID Connect identity provider; Url has no scheme.
type OIDCProvider struct {
	Arn, Url                     string
	ClientIDList, ThumbprintList []string `query:",empty"`
	CreateDate                   core.Time
	Tags                         []Tag `query:",empty"`
}

// SAMLProvider is a SAML identity provider.
type SAMLProvider struct {
	Arn, SAMLMetadataDocument, SAMLProviderUUID string
	CreateDate                                  core.Time
	Tags                                        []Tag
	AssertionEncryptionMode                     string // "" means Allowed
	PrivateKeys                                 []SAMLKey
}

// SAMLKey is one assertion decryption key on file (only its id and upload time are kept; the key itself is never shown).
type SAMLKey struct {
	KeyId     string
	Timestamp core.Time
}

// CertMeta is ServerCertificateMetadata.
type CertMeta struct {
	Path, ServerCertificateName, ServerCertificateId, Arn string
	UploadDate, Expiration                                core.Time
}

// ServerCert is an uploaded server certificate (the private key is not kept).
type ServerCert struct {
	ServerCertificateMetadata         CertMeta
	CertificateBody, CertificateChain string
	Tags                              []Tag
}

// PasswordPolicy is the account password policy (also the update input).
type PasswordPolicy struct {
	MinimumPasswordLength      int
	RequireSymbols             bool
	RequireNumbers             bool
	RequireUppercaseCharacters bool
	RequireLowercaseCharacters bool
	AllowUsersToChangePassword bool
	ExpirePasswords            bool
	MaxPasswordAge             int
	PasswordReusePrevention    int
	HardExpiry                 bool
}

// New creates the IAM service.
func New(hub *core.Hub) *Service {
	s := &Service{hub: hub}
	s.Reset()
	if hub != nil {
		hub.Authorize[core.AWS] = s.authorize
	}
	ops := map[string]core.Handler{
		"CreateUser":                                core.H(s.createUser),
		"UpdateGroup":                               core.H(s.updateGroup),
		"GetUser":                                   core.H(s.getUser),
		"ListUsers":                                 core.H(s.listUsers),
		"UpdateUser":                                core.H(s.updateUser),
		"DeleteUser":                                core.H(s.deleteUser),
		"CreateAccessKey":                           core.H(s.createAccessKey),
		"ListAccessKeys":                            core.H(s.listAccessKeys),
		"UpdateAccessKey":                           core.H(s.updateAccessKey),
		"DeleteAccessKey":                           core.H(s.deleteAccessKey),
		"GetAccessKeyLastUsed":                      core.H(s.getAccessKeyLastUsed),
		"CreateLoginProfile":                        core.H(s.loginProfile),
		"GetLoginProfile":                           core.H(s.loginProfile),
		"UpdateLoginProfile":                        core.H(s.loginProfile),
		"DeleteLoginProfile":                        core.H(s.loginProfile),
		"ListMFADevices":                            core.H(s.listMFADevices),
		"CreateVirtualMFADevice":                    core.H(s.createVirtualMFADevice),
		"DeleteVirtualMFADevice":                    core.H(s.deleteVirtualMFADevice),
		"ListVirtualMFADevices":                     core.H(s.listVirtualMFADevices),
		"EnableMFADevice":                           core.H(s.mfaDevice),
		"ResyncMFADevice":                           core.H(s.mfaDevice),
		"DeactivateMFADevice":                       core.H(s.mfaDevice),
		"GetMFADevice":                              core.H(s.getMFADevice),
		"UploadSSHPublicKey":                        core.H(s.uploadSSHPublicKey),
		"GetSSHPublicKey":                           core.H(s.getSSHPublicKey),
		"ListSSHPublicKeys":                         core.H(s.listSSHPublicKeys),
		"UpdateSSHPublicKey":                        core.H(s.changeSSHPublicKey),
		"DeleteSSHPublicKey":                        core.H(s.changeSSHPublicKey),
		"UploadSigningCertificate":                  core.H(s.uploadSigningCertificate),
		"ListSigningCertificates":                   core.H(s.listSigningCertificates),
		"UpdateSigningCertificate":                  core.H(s.changeSigningCertificate),
		"DeleteSigningCertificate":                  core.H(s.changeSigningCertificate),
		"CreateServiceSpecificCredential":           core.H(s.createSSC),
		"ListServiceSpecificCredentials":            core.H(s.listSSC),
		"UpdateServiceSpecificCredential":           core.H(s.changeSSC),
		"ResetServiceSpecificCredential":            core.H(s.changeSSC),
		"DeleteServiceSpecificCredential":           core.H(s.changeSSC),
		"CreateGroup":                               core.H(s.createGroup),
		"GetGroup":                                  core.H(s.getGroup),
		"ListGroups":                                core.H(s.listGroups),
		"DeleteGroup":                               core.H(s.deleteGroup),
		"AddUserToGroup":                            core.H(s.membership),
		"RemoveUserFromGroup":                       core.H(s.membership),
		"ListGroupsForUser":                         core.H(s.listGroupsForUser),
		"CreateRole":                                core.H(s.createRole),
		"GetRole":                                   core.H(s.getRole),
		"ListRoles":                                 core.H(s.listRoles),
		"UpdateRole":                                core.H(s.updateRole),
		"UpdateAssumeRolePolicy":                    core.H(s.updateAssumeRolePolicy),
		"DeleteRole":                                core.H(s.deleteRole),
		"CreateServiceLinkedRole":                   core.H(s.createServiceLinkedRole),
		"DeleteServiceLinkedRole":                   core.H(s.deleteServiceLinkedRole),
		"GetServiceLinkedRoleDeletionStatus":        core.H(s.deletionStatus),
		"PutUserPermissionsBoundary":                core.H(s.boundary),
		"DeleteUserPermissionsBoundary":             core.H(s.boundary),
		"PutRolePermissionsBoundary":                core.H(s.boundary),
		"DeleteRolePermissionsBoundary":             core.H(s.boundary),
		"CreatePolicy":                              core.H(s.createPolicy),
		"GetPolicy":                                 core.H(s.getPolicy),
		"ListPolicies":                              core.H(s.listPolicies),
		"DeletePolicy":                              core.H(s.deletePolicy),
		"CreatePolicyVersion":                       core.H(s.createPolicyVersion),
		"GetPolicyVersion":                          core.H(s.getPolicyVersion),
		"ListPolicyVersions":                        core.H(s.listPolicyVersions),
		"DeletePolicyVersion":                       core.H(s.deletePolicyVersion),
		"SetDefaultPolicyVersion":                   core.H(s.setDefaultPolicyVersion),
		"ListEntitiesForPolicy":                     core.H(s.listEntitiesForPolicy),
		"CreateInstanceProfile":                     core.H(s.createInstanceProfile),
		"GetInstanceProfile":                        core.H(s.getInstanceProfile),
		"DeleteInstanceProfile":                     core.H(s.deleteInstanceProfile),
		"ListInstanceProfiles":                      core.H(s.listInstanceProfiles),
		"AddRoleToInstanceProfile":                  core.H(s.profileRole),
		"RemoveRoleFromInstanceProfile":             core.H(s.profileRole),
		"ListInstanceProfilesForRole":               core.H(s.listInstanceProfilesForRole),
		"CreateOpenIDConnectProvider":               core.H(s.createOIDC),
		"GetOpenIDConnectProvider":                  core.H(s.getOIDC),
		"DeleteOpenIDConnectProvider":               core.H(s.updateOIDC),
		"AddClientIDToOpenIDConnectProvider":        core.H(s.updateOIDC),
		"RemoveClientIDFromOpenIDConnectProvider":   core.H(s.updateOIDC),
		"UpdateOpenIDConnectProviderThumbprint":     core.H(s.updateOIDC),
		"ListOpenIDConnectProviders":                core.H(s.listOIDC),
		"CreateSAMLProvider":                        core.H(s.createSAML),
		"GetSAMLProvider":                           core.H(s.samlProvider),
		"UpdateSAMLProvider":                        core.H(s.samlProvider),
		"DeleteSAMLProvider":                        core.H(s.samlProvider),
		"ListSAMLProviders":                         core.H(s.listSAML),
		"UpdateServerCertificate":                   core.H(s.updateServerCertificate),
		"UpdateRoleDescription":                     core.H(s.updateRoleDescription),
		"UploadServerCertificate":                   core.H(s.uploadServerCertificate),
		"GetServerCertificate":                      core.H(s.serverCertificate),
		"DeleteServerCertificate":                   core.H(s.serverCertificate),
		"ListServerCertificates":                    core.H(s.listServerCertificates),
		"GetAccountSummary":                         core.H(s.accountSummary),
		"CreateAccountAlias":                        core.H(s.accountAlias),
		"DeleteAccountAlias":                        core.H(s.accountAlias),
		"ListAccountAliases":                        core.H(s.accountAlias),
		"GetAccountPasswordPolicy":                  core.H(s.passwordPolicy),
		"UpdateAccountPasswordPolicy":               core.H(s.passwordPolicy),
		"DeleteAccountPasswordPolicy":               core.H(s.passwordPolicy),
		"GetAccountProperties":                      core.H(s.getAccountProperties),
		"PutAccountProperties":                      core.H(s.putAccountProperties),
		"SetSecurityTokenServicePreferences":        core.H(s.setSTSPreferences),
		"EnableOutboundWebIdentityFederation":       core.H(s.outboundFederation),
		"DisableOutboundWebIdentityFederation":      core.H(s.outboundFederation),
		"GetOutboundWebIdentityFederationInfo":      core.H(s.outboundFederation),
		"GenerateCredentialReport":                  core.H(s.generateCredentialReport),
		"GetCredentialReport":                       core.H(s.getCredentialReport),
		"ChangePassword":                            core.H(s.changePassword),
		"GenerateServiceLastAccessedDetails":        core.H(s.generateServiceLastAccessedDetails),
		"GetServiceLastAccessedDetails":             core.H(s.getServiceLastAccessedDetails),
		"GetAccountAuthorizationDetails":            core.H(s.authorizationDetails),
		"SimulatePrincipalPolicy":                   core.H(s.simulate),
		"SimulateCustomPolicy":                      core.H(s.simulate),
		"GetContextKeysForPrincipalPolicy":          core.H(s.contextKeys),
		"GetContextKeysForCustomPolicy":             core.H(s.contextKeys),
		"GetRoleTemplateVersion":                    core.H(s.getRoleTemplateVersion),
		"AcquireRole":                               core.H(s.acquireRole),
		"ListDelegationRequests":                    core.H(s.listDelegationRequests),
		"GetDelegationRequest":                      core.H(s.delegationNotFound),
		"AcceptDelegationRequest":                   core.H(s.delegationNotFound),
		"RejectDelegationRequest":                   core.H(s.delegationNotFound),
		"AssociateDelegationRequest":                core.H(s.delegationNotFound),
		"UpdateDelegationRequest":                   core.H(s.delegationNotFound),
		"SendDelegationToken":                       core.H(s.delegationNotFound),
		"CreateDelegationRequest":                   core.H(s.createDelegationRequest),
		"GetHumanReadableSummary":                   core.H(s.getHumanReadableSummary),
		"ListPoliciesGrantingServiceAccess":         core.H(s.listPoliciesGrantingServiceAccess),
		"GetServiceLastAccessedDetailsWithEntities": core.H(s.getServiceLastAccessedDetailsWithEntities),
	}
	for _, kind := range []string{"User", "Group", "Role"} {
		ops["Attach"+kind+"Policy"] = core.H(s.attach)
		ops["Detach"+kind+"Policy"] = core.H(s.detach)
		ops["ListAttached"+kind+"Policies"] = core.H(s.listAttached)
		ops["Put"+kind+"Policy"] = core.H(s.putInline)
		ops["Get"+kind+"Policy"] = core.H(s.getInline)
		ops["Delete"+kind+"Policy"] = core.H(s.deleteInline)
		ops["List"+kind+"Policies"] = core.H(s.listInline)
	}
	for _, kind := range []string{"User", "Role", "Policy", "InstanceProfile", "OpenIDConnectProvider", "SAMLProvider", "ServerCertificate", "MFADevice"} {
		ops["Tag"+kind] = core.H(s.tags)
		ops["Untag"+kind] = core.H(s.tags)
		ops["List"+kind+"Tags"] = core.H(s.tags)
	}
	s.rpc = &core.RPC{XMLNS: "https://iam.amazonaws.com/doc/2010-05-08/", Ops: ops}
	return s
}

func (s *Service) Info() core.Info {
	return core.Info{Name: "iam", Cloud: core.AWS, Title: "IAM", Signing: []string{"iam"}, Targets: []string{"AWSIdentityManagementV20100508"}, Protocol: "query"}
}

func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) { s.rpc.ServeHTTP(w, r) }

func (s *Service) Reset() {
	s.mu.Lock()
	s.st = state{Accounts: map[string]*Account{}}
	s.jobs = nil
	s.mu.Unlock()
	s.rec.mu.Lock()
	s.rec.m = nil
	s.rec.mu.Unlock()
}

func (s *Service) Save() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.st
	st.Recorded = s.rec.dump()
	return json.Marshal(st)
}

// Load restores state and re-registers the persisted access keys with the hub.
func (s *Service) Load(b []byte) error {
	var st state
	if err := json.Unmarshal(b, &st); err != nil {
		return err
	}
	if st.Accounts == nil {
		st.Accounts = map[string]*Account{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rec.restore(st.Recorded)
	st.Recorded = nil
	s.st = st
	for id, a := range st.Accounts {
		for _, u := range a.Users {
			s.register(id, u)
		}
	}
	return nil
}

// register maps the user's access keys to the user, so that requests signed
// with them run as the user.
func (s *Service) register(account string, u *User) {
	if s.hub == nil {
		return
	}
	for _, k := range u.Keys {
		if k.Status == "Active" {
			s.hub.AddIdentity(k.AccessKeyId, core.Identity{Account: account, ARN: u.Arn, UserID: u.UserId, Secret: k.SecretAccessKey})
		}
	}
}

// acct returns an account's state, creating it on first use; lock held.
func (s *Service) acct(id string) *Account {
	a := s.st.Accounts[id]
	if a == nil {
		a = &Account{}
		s.st.Accounts[id] = a
	}
	ensure(&a.Users)
	ensure(&a.Groups)
	ensure(&a.Roles)
	ensure(&a.Policies)
	ensure(&a.InstanceProfiles)
	ensure(&a.OIDC)
	ensure(&a.SAML)
	ensure(&a.Certs)
	return a
}

func ensure[T any](m *map[string]T) {
	if *m == nil {
		*m = map[string]T{}
	}
}

var lower = strings.ToLower

// get finds an entity by case-insensitive name.
func get[T any](m map[string]*T, kind, name string) (*T, error) {
	if v := m[lower(name)]; v != nil {
		return v, nil
	}
	if err := checkLookup(kind, name); err != nil {
		return nil, err
	}
	switch kind {
	case "instance profile":
		return nil, core.Errorf(404, "NoSuchEntity", "Instance Profile %s cannot be found.", name)
	case "server certificate":
		return nil, core.Errorf(404, "NoSuchEntity", "The Server Certificate with name %s cannot be found.", name)
	}
	return nil, core.Errorf(404, "NoSuchEntity", "The %s with name %s cannot be found.", kind, name)
}

func exists(kind, name string) error {
	if kind == "Instance Profile" {
		return core.Errorf(409, "EntityAlreadyExists", "Instance Profile %s already exists.", name)
	}
	if kind == "Server Certificate" {
		return core.Errorf(409, "EntityAlreadyExists", "The Server Certificate with name %s already exists.", name)
	}
	return core.Errorf(409, "EntityAlreadyExists", "%s with name %s already exists.", kind, name)
}

func conflict(what string) error {
	return core.Errorf(409, "DeleteConflict", "Cannot delete entity, %s.", what)
}

func now() core.Time { return core.Time(time.Now().UTC().Truncate(time.Second)) }

func newID(prefix string) string { return prefix + core.RandString(17, core.UpperNum) }

func iamARN(c *core.Ctx, kind, path, name string) string {
	return c.GlobalARN("iam", kind+path+name)
}

// without returns s minus element i, never touching the original array.
func without[T any](s []T, i int) []T { return append(s[:i:i], s[i+1:]...) }

var namePattern = regexp.MustCompile(`^[\w+=,.@-]+$`)

func checkName(field, name string, max int) error {
	switch {
	case len(name) > max:
		return core.Errorf(400, "ValidationError", "1 validation error detected: Value at '%s' failed to satisfy constraint: Member must have length less than or equal to %d", field, max)
	case len(name) == 0:
		return core.Errorf(400, "ValidationError", "1 validation error detected: Value at '%s' failed to satisfy constraint: Member must not be null", field)
	case !namePattern.MatchString(name):
		return core.Errorf(400, "ValidationError", "1 validation error detected: Value at '%s' failed to satisfy constraint: Member must satisfy regular expression pattern: [\\w+=,.@-]+", field)
	}
	return nil
}

// checkLookup refuses a name that no entity of that kind could have, as AWS does before it looks, so that an ARN
// passed for a name is told apart from a missing entity.
func checkLookup(kind, name string) error {
	if name == "" || namePattern.MatchString(name) {
		return nil
	}
	switch kind {
	case "user", "role", "group":
		return core.Errorf(400, "ValidationError", "The specified value for %sName is invalid. It must contain only alphanumeric characters and/or the following: +=,.@_-", kind)
	case "instance profile":
		return core.Errorf(400, "ValidationError", "1 validation error detected: Value at 'instanceProfileName' failed to satisfy constraint: Member must satisfy regular expression pattern: [\\w+=,.@-]+")
	}
	return nil
}

// checkPrefix refuses a PathPrefix that does not begin with a slash.
func checkPrefix(p string) error {
	if p != "" && !strings.HasPrefix(p, "/") {
		return core.Errorf(400, "ValidationError", "The specified value for pathPrefix is invalid. It must begin with the / character and contain only alphanumeric characters and/or / characters.")
	}
	return nil
}

func checkPath(p string) (string, error) {
	if p == "" {
		return "/", nil
	}
	if !strings.HasPrefix(p, "/") || !strings.HasSuffix(p, "/") || len(p) > 512 {
		return "", core.Errorf(400, "ValidationError", "The specified value for path is invalid. It must begin and end with / and contain only alphanumeric characters and/or / characters.")
	}
	return p, nil
}

// page returns one page of items after an offset Marker. MaxItems is 1 to 1000, 100 when not given; a Marker that
// this service did not hand out is refused.
// A marker is opaque, as in AWS: the offset, padded and base64 coded.
func encodeMarker(n int) string {
	return base64.StdEncoding.EncodeToString([]byte(fmt.Sprintf("%-96d", n)))
}

func decodeMarker(m string) (int, error) {
	b, err := base64.StdEncoding.DecodeString(m)
	if err != nil {
		return 0, err
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err == nil && n < 0 {
		err = errors.New("negative")
	}
	return n, err
}

func page[T any](key string, items []T, marker string, maxItems *int) (any, error) {
	start := 0
	if marker != "" {
		var err error
		if start, err = decodeMarker(marker); err != nil || start > len(items) {
			return nil, core.Errorf(400, "ValidationError", "Invalid Marker.")
		}
	}
	n := 100
	if maxItems != nil {
		if err := rangeError("maxItems", *maxItems, 1, 1000); err != nil {
			return nil, err
		}
		n = *maxItems
	}
	end := min(start+n, len(items))
	out := map[string]any{key: core.Listed[T](items[start:end]), "IsTruncated": end < len(items)}
	if end < len(items) {
		out["Marker"] = encodeMarker(end)
	}
	return out, nil
}

type listInput struct {
	PathPrefix, Marker string
	MaxItems           *int
}

// ---- users and access keys ----

func (s *Service) createUser(c *core.Ctx, in *struct {
	UserName, Path, PermissionsBoundary string
	Tags                                []Tag
}) (any, error) {
	path, err := checkPath(in.Path)
	if err != nil {
		return nil, err
	}
	if err := checkName("userName", in.UserName, 64); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.acct(c.Account)
	if a.Users[lower(in.UserName)] != nil {
		return nil, exists("User", in.UserName)
	}
	b, err := s.boundaryOf(c, in.PermissionsBoundary)
	if err != nil {
		return nil, err
	}
	u := &User{Path: path, UserName: in.UserName, UserId: newID("AIDA"), Arn: iamARN(c, "user", path, in.UserName),
		CreateDate: now(), PermissionsBoundary: b, Tags: in.Tags}
	a.Users[lower(u.UserName)] = u
	return map[string]any{"User": *u}, nil
}

// caller is the name of the calling IAM user, or "" for roots and roles.
func caller(c *core.Ctx) string {
	_, _, _, res, _ := core.ParseARN(c.Principal)
	if !strings.HasPrefix(res, "user/") {
		return ""
	}
	return res[strings.LastIndex(res, "/")+1:]
}

// user is get for a user name. The account root's ARN names a user without a name: it can join groups and
// has keys, but is not in the user list; lock held.
func (s *Service) user(c *core.Ctx, name string) (*User, error) {
	a := s.acct(c.Account)
	if name != "" && strings.HasPrefix(name, "arn:") && name == "arn:"+strings.Split(c.Principal, ":")[1]+":iam::"+c.Account+":root" {
		if a.Root == nil {
			a.Root = &User{UserName: name, Path: "/", UserId: c.Account, Arn: name}
		}
		return a.Root, nil
	}
	return get(a.Users, "user", name)
}

// userOrCaller resolves name, or the calling user when name is empty; lock held.
func (s *Service) userOrCaller(c *core.Ctx, name string) (*User, error) {
	if name == "" {
		if name = caller(c); name == "" {
			return nil, core.Errorf(400, "ValidationError", "Must specify userName when calling with non-User credentials")
		}
	}
	return s.user(c, name)
}

func (s *Service) getUser(c *core.Ctx, in *struct{ UserName string }) (any, error) {
	if in.UserName == "" && strings.HasSuffix(c.Principal, ":root") {
		return map[string]any{"User": User{UserId: c.Account, UserName: c.Principal, Path: "/", Arn: c.Principal, CreateDate: core.Time(time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC))}}, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	u, err := s.userOrCaller(c, in.UserName)
	if err != nil {
		return nil, err
	}
	return map[string]any{"User": *u}, nil
}

func (s *Service) listUsers(c *core.Ctx, in *listInput) (any, error) {
	if err := checkPrefix(in.PathPrefix); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.acct(c.Account)
	var out []User
	for _, k := range core.SortedKeys(a.Users) {
		if u := a.Users[k]; strings.HasPrefix(u.Path, in.PathPrefix) {
			out = append(out, *u)
		}
	}
	return page("Users", out, in.Marker, in.MaxItems)
}

func (s *Service) updateUser(c *core.Ctx, in *struct{ UserName, NewUserName, NewPath string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.acct(c.Account)
	u, err := s.user(c, in.UserName)
	if err != nil {
		return nil, err
	}
	path, name := u.Path, u.UserName
	if in.NewPath != "" {
		if path, err = checkPath(in.NewPath); err != nil {
			return nil, err
		}
	}
	if in.NewUserName != "" {
		if err := checkName("newUserName", in.NewUserName, 64); err != nil {
			return nil, err
		}
		if o := a.Users[lower(in.NewUserName)]; o != nil && o != u {
			return nil, exists("User", in.NewUserName)
		}
		name = in.NewUserName
	}
	delete(a.Users, lower(u.UserName))
	u.UserName, u.Path, u.Arn = name, path, iamARN(c, "user", path, name)
	a.Users[lower(name)] = u
	s.register(c.Account, u)
	return nil, nil
}

func (s *Service) updateGroup(c *core.Ctx, in *struct{ GroupName, NewGroupName, NewPath string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.acct(c.Account)
	g, err := get(a.Groups, "group", in.GroupName)
	if err != nil {
		return nil, err
	}
	path, name := g.Path, g.GroupName
	if in.NewPath != "" {
		if path, err = checkPath(in.NewPath); err != nil {
			return nil, err
		}
	}
	if in.NewGroupName != "" {
		if err := checkName("newGroupName", in.NewGroupName, 128); err != nil {
			return nil, err
		}
		if o := a.Groups[lower(in.NewGroupName)]; o != nil && o != g {
			return nil, exists("Group", in.NewGroupName)
		}
		name = in.NewGroupName
	}
	for _, u := range a.Users {
		for i, n := range u.Groups {
			if n == g.GroupName {
				u.Groups[i] = name
			}
		}
	}
	delete(a.Groups, lower(g.GroupName))
	g.GroupName, g.Path, g.Arn = name, path, iamARN(c, "group", path, name)
	a.Groups[lower(name)] = g
	return nil, nil
}

func (s *Service) deleteUser(c *core.Ctx, in *struct{ UserName string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.acct(c.Account)
	u, err := s.user(c, in.UserName)
	if err != nil {
		return nil, err
	}
	switch {
	case len(u.Keys) > 0:
		return nil, conflict("must delete access keys first")
	case len(u.Certs) > 0:
		return nil, conflict("must delete signing certificates first")
	case len(u.SSC) > 0:
		return nil, conflict("must delete service specific credentials first")
	case a.mfaOf(u.UserName) > 0:
		return nil, conflict("must remove tokens from principal first")
	case len(u.Attached) > 0:
		return nil, conflict("must detach all policies first")
	case len(u.Inline) > 0:
		return nil, conflict("must delete policies first")
	case len(u.Groups) > 0:
		return nil, conflict("must remove users from group first")
	case u.Login != nil:
		return nil, conflict("must delete login profile first")
	case len(u.SSHKeys) > 0:
		return nil, conflict("must delete SSH public keys first")
	}
	delete(a.Users, lower(u.UserName))
	return nil, nil
}

func (s *Service) createAccessKey(c *core.Ctx, in *struct{ UserName string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, err := s.userOrCaller(c, in.UserName)
	if err != nil {
		return nil, err
	}
	if len(u.Keys) >= 2 {
		return nil, core.Errorf(409, "LimitExceeded", "Cannot exceed quota for AccessKeysPerUser: 2")
	}
	k := AccessKey{AccessKeyId: "AKIA" + core.RandString(16, core.UpperNum), Status: "Active",
		SecretAccessKey: core.RandString(40, core.AlphaNum), CreateDate: now()}
	u.Keys = append(u.Keys, k)
	s.register(c.Account, u)
	k.UserName = u.UserName
	return map[string]any{"AccessKey": k}, nil
}

// ImportAccessKey gives a user a fixed access key (pogi.yaml identities). It
// is stored like CreateAccessKey stores keys and registered with the hub with
// its secret; importing a key the user already has only re-registers it.
func (s *Service) ImportAccessKey(account, user, akid, secret string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, err := get(s.acct(account).Users, "user", user)
	if err != nil {
		return err
	}
	if i := slices.IndexFunc(u.Keys, func(k AccessKey) bool { return k.AccessKeyId == akid }); i >= 0 {
		u.Keys[i].SecretAccessKey = secret
	} else {
		u.Keys = append(u.Keys, AccessKey{AccessKeyId: akid, Status: "Active", SecretAccessKey: secret, CreateDate: now()})
	}
	s.register(account, u)
	return nil
}

// UserKey is an access key of a user, for the account center: the user's first active key, or a new one when
// it has none (made says so). The user must exist in the account.
func (s *Service) UserKey(account, user string) (akid, secret string, made bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.st.Accounts[account]
	if a == nil {
		return "", "", false, core.Errorf(404, "NoSuchEntity", "The user with name %s cannot be found in account %s.", user, account)
	}
	u, err := get(a.Users, "user", user)
	if err != nil {
		return "", "", false, err
	}
	if i := slices.IndexFunc(u.Keys, func(k AccessKey) bool { return k.Status == "Active" }); i >= 0 {
		return u.Keys[i].AccessKeyId, u.Keys[i].SecretAccessKey, false, nil
	}
	if len(u.Keys) >= 2 {
		return "", "", false, core.Errorf(409, "LimitExceeded", "User %s has two access keys and neither is active: activate or delete one first.", user)
	}
	k := AccessKey{AccessKeyId: "AKIA" + core.RandString(16, core.UpperNum), Status: "Active",
		SecretAccessKey: core.RandString(40, core.AlphaNum), CreateDate: now()}
	u.Keys = append(u.Keys, k)
	s.register(account, u)
	return k.AccessKeyId, k.SecretAccessKey, true, nil
}

func (s *Service) listAccessKeys(c *core.Ctx, in *struct {
	UserName, Marker string
	MaxItems         *int
}) (any, error) {
	if in.UserName == "" && caller(c) == "" { // root keys are not modeled
		return map[string]any{"IsTruncated": false}, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	u, err := s.userOrCaller(c, in.UserName)
	if err != nil {
		return nil, err
	}
	keys := make([]AccessKey, len(u.Keys))
	for i, k := range u.Keys {
		k.UserName, k.SecretAccessKey = u.UserName, ""
		keys[i] = k
	}
	return page("AccessKeyMetadata", keys, in.Marker, in.MaxItems)
}

// key finds an access key of the account (of userName, when given); lock held.
func (s *Service) key(c *core.Ctx, userName, id string) (*User, int, error) {
	if userName != "" {
		if _, err := s.user(c, userName); err != nil {
			return nil, 0, err
		}
	}
	for _, u := range s.acct(c.Account).Users {
		if userName != "" && !strings.EqualFold(u.UserName, userName) {
			continue
		}
		for i, k := range u.Keys {
			if k.AccessKeyId == id {
				return u, i, nil
			}
		}
	}
	return nil, 0, core.Errorf(404, "NoSuchEntity", "The Access Key with id %s cannot be found.", id)
}

func (s *Service) updateAccessKey(c *core.Ctx, in *struct{ UserName, AccessKeyId, Status string }) (any, error) {
	if in.Status != "Active" && in.Status != "Inactive" {
		return nil, core.Errorf(400, "ValidationError", "Status must be Active or Inactive.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	u, i, err := s.key(c, in.UserName, in.AccessKeyId)
	if err != nil {
		return nil, err
	}
	u.Keys[i].Status = in.Status
	if in.Status == "Active" {
		s.register(c.Account, u)
	} else {
		s.hub.RemoveIdentity(in.AccessKeyId)
	}
	return nil, nil
}

func (s *Service) deleteAccessKey(c *core.Ctx, in *struct{ UserName, AccessKeyId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, i, err := s.key(c, in.UserName, in.AccessKeyId)
	if err != nil {
		return nil, err
	}
	u.Keys = without(u.Keys, i)
	s.hub.RemoveIdentity(in.AccessKeyId)
	return nil, nil
}

func (s *Service) getAccessKeyLastUsed(c *core.Ctx, in *struct{ AccessKeyId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, _, err := s.key(c, "", in.AccessKeyId)
	if err != nil {
		return nil, err
	}
	return map[string]any{"UserName": u.UserName, "AccessKeyLastUsed": struct{ ServiceName, Region string }{"N/A", "N/A"}}, nil
}

func (s *Service) loginProfile(c *core.Ctx, in *struct {
	UserName, Password    string
	PasswordResetRequired *bool
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, err := s.userOrCaller(c, in.UserName)
	if err != nil {
		return nil, err
	}
	switch {
	case c.Op == "CreateLoginProfile" && u.Login != nil:
		return nil, core.Errorf(409, "EntityAlreadyExists", "Login Profile for user %s already exists.", u.UserName)
	case c.Op == "CreateLoginProfile":
		lp := &LoginProfile{CreateDate: now(), PasswordResetRequired: in.PasswordResetRequired != nil && *in.PasswordResetRequired}
		if err := s.acct(c.Account).setPassword(lp, in.Password); err != nil {
			return nil, err
		}
		u.Login = lp
	case u.Login == nil:
		return nil, core.Errorf(404, "NoSuchEntity", "Login Profile for User %s cannot be found.", u.UserName)
	case c.Op == "UpdateLoginProfile":
		if in.Password != "" {
			if err := s.acct(c.Account).setPassword(u.Login, in.Password); err != nil {
				return nil, err
			}
		}
		if in.PasswordResetRequired != nil {
			u.Login.PasswordResetRequired = *in.PasswordResetRequired
		}
		return nil, nil
	case c.Op == "DeleteLoginProfile":
		u.Login = nil
		return nil, nil
	}
	lp := *u.Login
	lp.UserName = u.UserName
	return map[string]any{"LoginProfile": lp}, nil
}

// boundaryOf validates a permissions boundary policy ARN.
func (s *Service) boundaryOf(c *core.Ctx, arn string) (*Boundary, error) {
	if arn == "" {
		return nil, nil
	}
	if err := notReserved(c, arn); err != nil {
		return nil, err
	}
	if _, err := s.attachable(c, arn); err != nil {
		if e, ok := err.(*core.Error); ok && e.Code == "NoSuchEntity" {
			err = core.Errorf(404, "NoSuchEntity", "Scope ARN: %s does not exist or is not attachable.", arn)
		}
		return nil, err
	}
	return &Boundary{"Policy", arn}, nil
}

func (s *Service) boundary(c *core.Ctx, in *struct{ UserName, RoleName, PermissionsBoundary string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.acct(c.Account)
	var b **Boundary
	var id string
	if strings.Contains(c.Op, "User") {
		u, err := s.user(c, in.UserName)
		if e, ok := err.(*core.Error); ok && e.Code == "NoSuchEntity" {
			err = core.Errorf(404, "NoSuchEntity", "User %s was not found.", in.UserName)
		}
		if err != nil {
			return nil, err
		}
		b, id = &u.PermissionsBoundary, u.UserId
	} else {
		r, err := get(a.Roles, "role", in.RoleName)
		if err != nil {
			return nil, err
		}
		if err := protectedRole(c, r); err != nil {
			return nil, err
		}
		b, id = &r.PermissionsBoundary, r.RoleId
	}
	if strings.HasPrefix(c.Op, "Delete") {
		if *b == nil {
			return nil, core.Errorf(404, "NoSuchEntity", "Principal %s does not have scope", id)
		}
		*b = nil
		return nil, nil
	}
	nb, err := s.boundaryOf(c, in.PermissionsBoundary)
	if err != nil {
		return nil, err
	}
	*b = nb
	return nil, nil
}

// ---- groups ----

func (s *Service) createGroup(c *core.Ctx, in *struct{ GroupName, Path string }) (any, error) {
	path, err := checkPath(in.Path)
	if err != nil {
		return nil, err
	}
	if err := checkName("groupName", in.GroupName, 128); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.acct(c.Account)
	if a.Groups[lower(in.GroupName)] != nil {
		return nil, exists("Group", in.GroupName)
	}
	g := &Group{Path: path, GroupName: in.GroupName, GroupId: newID("AGPA"), Arn: iamARN(c, "group", path, in.GroupName), CreateDate: now()}
	a.Groups[lower(g.GroupName)] = g
	return map[string]any{"Group": *g}, nil
}

func (s *Service) getGroup(c *core.Ctx, in *struct {
	GroupName, Marker string
	MaxItems          *int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.acct(c.Account)
	g, err := get(a.Groups, "group", in.GroupName)
	if err != nil {
		return nil, err
	}
	var users []User
	for _, k := range core.SortedKeys(a.Users) {
		if u := a.Users[k]; slices.Contains(u.Groups, g.GroupName) {
			users = append(users, *u)
		}
	}
	res, err := page("Users", users, in.Marker, in.MaxItems)
	if err != nil {
		return nil, err
	}
	out := res.(map[string]any)
	out["Group"] = *g
	return out, nil
}

func (s *Service) listGroups(c *core.Ctx, in *listInput) (any, error) {
	if err := checkPrefix(in.PathPrefix); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.acct(c.Account)
	var out []Group
	for _, k := range core.SortedKeys(a.Groups) {
		if g := a.Groups[k]; strings.HasPrefix(g.Path, in.PathPrefix) {
			out = append(out, *g)
		}
	}
	return page("Groups", out, in.Marker, in.MaxItems)
}

func (s *Service) deleteGroup(c *core.Ctx, in *struct{ GroupName string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.acct(c.Account)
	g, err := get(a.Groups, "group", in.GroupName)
	if err != nil {
		return nil, err
	}
	for _, u := range a.Users {
		if slices.Contains(u.Groups, g.GroupName) {
			return nil, conflict("must remove users from group first")
		}
	}
	if len(g.Inline) > 0 {
		return nil, conflict("must delete policies first")
	}
	if len(g.Attached) > 0 {
		return nil, conflict("must detach all policies first")
	}
	delete(a.Groups, lower(g.GroupName))
	return nil, nil
}

func (s *Service) membership(c *core.Ctx, in *struct{ GroupName, UserName string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.acct(c.Account)
	u, err := s.user(c, in.UserName)
	if err != nil {
		return nil, err
	}
	g, err := get(a.Groups, "group", in.GroupName)
	if err != nil {
		return nil, err
	}
	i := slices.Index(u.Groups, g.GroupName)
	switch {
	case c.Op == "AddUserToGroup" && i < 0 && len(u.Groups) >= 10:
		return nil, core.Errorf(409, "LimitExceeded", "The maximum number of groups per user is exceeded for user: %s.", u.UserName)
	case c.Op == "AddUserToGroup" && i < 0:
		u.Groups = append(u.Groups, g.GroupName)
	case c.Op == "RemoveUserFromGroup" && i >= 0:
		u.Groups = without(u.Groups, i)
	}
	return nil, nil
}

func (s *Service) listGroupsForUser(c *core.Ctx, in *struct {
	UserName, Marker string
	MaxItems         *int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.acct(c.Account)
	u, err := s.user(c, in.UserName)
	if err != nil {
		return nil, err
	}
	var out []Group
	for _, n := range u.Groups {
		if g := a.Groups[lower(n)]; g != nil {
			out = append(out, *g)
		}
	}
	return page("Groups", out, in.Marker, in.MaxItems)
}

// ---- roles ----

func checkDuration(d int) error {
	if d < 3600 || d > 43200 {
		return core.Errorf(400, "ValidationError", "1 validation error detected: Value '%d' at 'maxSessionDuration' failed to satisfy constraint: Member must have value between 3600 and 43200", d)
	}
	return nil
}

func (s *Service) createRole(c *core.Ctx, in *struct {
	RoleName, Path, AssumeRolePolicyDocument, Description, PermissionsBoundary string
	MaxSessionDuration                                                         int
	Tags                                                                       []Tag
}) (any, error) {
	path, err := checkPath(in.Path)
	if err != nil {
		return nil, err
	}
	if err := checkName("roleName", in.RoleName, 64); err != nil {
		return nil, err
	}
	if err := checkDoc(in.AssumeRolePolicyDocument, true, true); err != nil {
		return nil, err
	}
	if in.MaxSessionDuration == 0 {
		in.MaxSessionDuration = 3600
	}
	if err := checkDuration(in.MaxSessionDuration); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.acct(c.Account)
	if a.Roles[lower(in.RoleName)] != nil {
		return nil, exists("Role", in.RoleName)
	}
	if err := checkTrust(in.AssumeRolePolicyDocument, a.principalExists(c.Account)); err != nil {
		return nil, err
	}
	b, err := s.boundaryOf(c, in.PermissionsBoundary)
	if err != nil {
		return nil, err
	}
	r := &Role{Path: path, RoleName: in.RoleName, RoleId: newID("AROA"), Arn: iamARN(c, "role", path, in.RoleName), CreateDate: now(),
		AssumeRolePolicyDocument: in.AssumeRolePolicyDocument, Description: in.Description, MaxSessionDuration: in.MaxSessionDuration,
		PermissionsBoundary: b, Tags: in.Tags}
	a.Roles[lower(r.RoleName)] = r
	o := r.out()
	o.AssumeRolePolicyDocument = enc(r.AssumeRolePolicyDocument) // CreateRole echoes the document as sent
	return map[string]any{"Role": o}, nil
}

// principalExists returns a check for the user and role ARNs of one account; other accounts' ARNs pass.
func (a *Account) principalExists(account string) func(string) bool {
	return func(arn string) bool {
		_, _, owner, res, _ := core.ParseARN(arn)
		kind, rest, _ := strings.Cut(res, "/")
		name := rest[strings.LastIndex(rest, "/")+1:]
		switch {
		case owner != account:
			return true
		case kind == "user":
			return a.Users[lower(name)] != nil
		}
		return a.Roles[lower(name)] != nil
	}
}

// protectedRole refuses a change to a service-linked role: only its service may change it.
func protectedRole(c *core.Ctx, r *Role) error {
	if c.Internal || !strings.HasPrefix(r.Path, "/aws-service-role/") {
		return nil
	}
	return core.Errorf(400, "UnmodifiableEntity", "Cannot perform the operation on the protected role '%s' - this role is only modifiable by AWS", r.RoleName)
}

// RoleExists tells STS whether a role exists in an account.
func (s *Service) RoleExists(account, name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.st.Accounts[account]
	return a != nil && a.Roles[lower(name)] != nil
}

// RoleTrust is a role's trust policy document and its maximum session duration in seconds. STS checks
// both when the role is assumed. ok is false when the account has no such role.
func (s *Service) RoleTrust(account, name string) (trust string, maxSession int, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.st.Accounts[account]
	if a == nil || a.Roles[lower(name)] == nil {
		return "", 0, false
	}
	r := a.Roles[lower(name)]
	return r.AssumeRolePolicyDocument, r.MaxSessionDuration, true
}

func (s *Service) getRole(c *core.Ctx, in *struct{ RoleName string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err := get(s.acct(c.Account).Roles, "role", in.RoleName)
	if err != nil {
		return nil, err
	}
	o := r.out()
	o.RoleLastUsed = &struct{}{}
	return map[string]any{"Role": o}, nil
}

func (s *Service) listRoles(c *core.Ctx, in *listInput) (any, error) {
	if err := checkPrefix(in.PathPrefix); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.acct(c.Account)
	var out []Role
	for _, k := range core.SortedKeys(a.Roles) {
		if r := a.Roles[k]; strings.HasPrefix(r.Path, in.PathPrefix) {
			out = append(out, r.out())
		}
	}
	return page("Roles", out, in.Marker, in.MaxItems)
}

func (s *Service) updateRole(c *core.Ctx, in *struct {
	RoleName           string
	Description        *string
	MaxSessionDuration int
}) (any, error) {
	if in.MaxSessionDuration != 0 {
		if err := checkDuration(in.MaxSessionDuration); err != nil {
			return nil, err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err := get(s.acct(c.Account).Roles, "role", in.RoleName)
	if err != nil {
		return nil, err
	}
	if in.MaxSessionDuration != 0 && strings.HasPrefix(r.Path, "/aws-service-role/") {
		return nil, core.Errorf(400, "UnmodifiableEntity", "%s is an AWS service linked role, max session duration cannot be changed.", r.RoleName)
	}
	if in.Description != nil {
		r.Description = *in.Description
	}
	if in.MaxSessionDuration != 0 {
		r.MaxSessionDuration = in.MaxSessionDuration
	}
	return nil, nil
}

func (s *Service) updateAssumeRolePolicy(c *core.Ctx, in *struct{ RoleName, PolicyDocument string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.acct(c.Account)
	r, err := get(a.Roles, "role", in.RoleName)
	if err != nil {
		return nil, err
	}
	if err := protectedRole(c, r); err != nil {
		return nil, err
	}
	if err := checkDoc(in.PolicyDocument, true, true); err != nil {
		return nil, err
	}
	if err := checkTrust(in.PolicyDocument, a.principalExists(c.Account)); err != nil {
		return nil, err
	}
	r.AssumeRolePolicyDocument = in.PolicyDocument
	return nil, nil
}

func (s *Service) deleteRole(c *core.Ctx, in *struct{ RoleName string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.acct(c.Account)
	r, err := get(a.Roles, "role", in.RoleName)
	if err != nil {
		return nil, err
	}
	if err := protectedRole(c, r); err != nil {
		return nil, err
	}
	for _, ip := range a.InstanceProfiles {
		if slices.Contains(ip.RoleNames, r.RoleName) {
			return nil, conflict("must remove roles from instance profile first")
		}
	}
	if len(r.Attached) > 0 {
		return nil, conflict("must detach all policies first")
	}
	if len(r.Inline) > 0 {
		return nil, conflict("must delete policies first")
	}
	delete(a.Roles, lower(r.RoleName))
	return nil, nil
}

// slrNames are the service-linked role suffixes that do not follow the
// capitalized-service-name rule.
var slrNames = map[string]string{
	"autoscaling": "AutoScaling", "elasticloadbalancing": "ElasticLoadBalancing", "ecs": "ECS", "rds": "RDS",
	"eks": "AmazonEKS", "es": "AmazonElasticsearchService", "opensearchservice": "AmazonOpenSearchService",
	"spot": "EC2Spot", "elasticache": "ElastiCache", "sso": "SSO", "reports.backup": "BackupReports",
	"elasticbeanstalk": "ElasticBeanstalk", "guardduty": "AmazonGuardDuty", "malware-protection.guardduty": "AmazonGuardDutyMalwareProtection",
	"codestar-notifications": "CodeStarNotifications", "ssm": "AmazonSSM", "license-manager": "AWSLicenseManagerRole",
	"license-manager-user-subscriptions": "AWSLicenseManagerUserSubscriptionsService", "imagebuilder": "ImageBuilder",
	"macie": "AmazonMacie", "observability.aoss": "AmazonOpenSearchServerless", "ssm-sap": "AWSSSMForSAP", "braket": "AmazonBraket",
	"spotfleet": "EC2SpotFleet", "supportplans": "SupportPlans", "batch": "Batch", "config": "Config", "lightsail": "Lightsail",
}

func (s *Service) createServiceLinkedRole(c *core.Ctx, in *struct{ AWSServiceName, Description, CustomSuffix string }) (any, error) {
	if err := checkName("AWSServiceName", in.AWSServiceName, 128); err != nil {
		return nil, err
	}
	base := strings.TrimSuffix(in.AWSServiceName, ".amazonaws.com")
	name := slrNames[base]
	// Application Auto Scaling has one role per target service: <service>.application-autoscaling.
	aas := strings.HasSuffix(base, ".application-autoscaling") && in.CustomSuffix != ""
	if aas {
		name = "ApplicationAutoScaling"
	}
	if name == "" {
		for _, w := range strings.FieldsFunc(base, func(r rune) bool { return r == '.' || r == '-' }) {
			name += strings.ToUpper(w[:1]) + w[1:]
		}
	}
	name = "AWSServiceRoleFor" + name
	if in.CustomSuffix != "" {
		name += "_" + in.CustomSuffix
	}
	path := "/aws-service-role/" + in.AWSServiceName + "/"
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.acct(c.Account)
	if a.Roles[lower(name)] != nil {
		return nil, core.Errorf(400, "InvalidInput", "Service role name %s has been taken in this account, please try a different suffix.", name)
	}
	r := &Role{Path: path, RoleName: name, RoleId: newID("AROA"), Arn: iamARN(c, "role", path, name), CreateDate: now(),
		AssumeRolePolicyDocument: `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"` + in.AWSServiceName + `"},"Action":"sts:AssumeRole"}]}`,
		Description:              in.Description, MaxSessionDuration: 3600}
	if aas {
		r.Attached = []string{core.GlobalARN("iam", c.Region, "aws", "policy/aws-service-role/AWSApplicationAutoscaling"+in.CustomSuffix+"Policy")}
	}
	a.Roles[lower(name)] = r
	o := r.out()
	// the answer to the create shows the document in the form AWS makes it
	o.AssumeRolePolicyDocument = enc(`{"Version": "2012-10-17", "Statement": [{"Action": ["sts:AssumeRole"], "Effect": "Allow", "Principal": {"Service": ["` + in.AWSServiceName + `"]}}]}`)
	return map[string]any{"Role": o}, nil
}

func (s *Service) deleteServiceLinkedRole(c *core.Ctx, in *struct{ RoleName string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.acct(c.Account)
	r := a.Roles[lower(in.RoleName)]
	if r == nil || !strings.HasPrefix(r.Path, "/aws-service-role/") {
		return nil, core.Errorf(404, "NoSuchEntity", "Cannot find the service role to delete.")
	}
	delete(a.Roles, lower(r.RoleName))
	task := "task" + r.Path + r.RoleName + "/" + core.UUID()
	a.Settings.DeletionTasks = append(a.Settings.DeletionTasks, task)
	return map[string]string{"DeletionTaskId": task}, nil
}

func (s *Service) deletionStatus(c *core.Ctx, in *struct{ DeletionTaskId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !slices.Contains(s.acct(c.Account).Settings.DeletionTasks, in.DeletionTaskId) {
		return nil, core.Errorf(404, "NoSuchEntity", "Cannot find deletion status for given id.")
	}
	return map[string]string{"Status": "SUCCEEDED"}, nil
}

// ---- instance profiles ----

// profileOut is a response copy of ip with its roles; lock held.
func (a *Account) profileOut(ip *InstanceProfile) InstanceProfile {
	o := *ip
	o.Roles = nil
	for _, n := range ip.RoleNames {
		if r := a.Roles[lower(n)]; r != nil {
			o.Roles = append(o.Roles, r.out())
		}
	}
	return o
}

func (s *Service) createInstanceProfile(c *core.Ctx, in *struct {
	InstanceProfileName, Path string
	Tags                      []Tag
}) (any, error) {
	path, err := checkPath(in.Path)
	if err != nil {
		return nil, err
	}
	if err := checkName("instanceProfileName", in.InstanceProfileName, 128); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.acct(c.Account)
	if a.InstanceProfiles[lower(in.InstanceProfileName)] != nil {
		return nil, exists("Instance Profile", in.InstanceProfileName)
	}
	ip := &InstanceProfile{Path: path, InstanceProfileName: in.InstanceProfileName, InstanceProfileId: newID("AIPA"),
		Arn: iamARN(c, "instance-profile", path, in.InstanceProfileName), CreateDate: now(), Tags: in.Tags}
	a.InstanceProfiles[lower(ip.InstanceProfileName)] = ip
	return map[string]any{"InstanceProfile": a.profileOut(ip)}, nil
}

func (s *Service) getInstanceProfile(c *core.Ctx, in *struct{ InstanceProfileName string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.acct(c.Account)
	ip, err := get(a.InstanceProfiles, "instance profile", in.InstanceProfileName)
	if err != nil {
		return nil, err
	}
	return map[string]any{"InstanceProfile": a.profileOut(ip)}, nil
}

func (s *Service) deleteInstanceProfile(c *core.Ctx, in *struct{ InstanceProfileName string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.acct(c.Account)
	ip, err := get(a.InstanceProfiles, "instance profile", in.InstanceProfileName)
	if err != nil {
		return nil, err
	}
	if len(ip.RoleNames) > 0 {
		return nil, conflict("must remove roles from instance profile first")
	}
	delete(a.InstanceProfiles, lower(ip.InstanceProfileName))
	return nil, nil
}

func (s *Service) listInstanceProfiles(c *core.Ctx, in *listInput) (any, error) {
	if err := checkPrefix(in.PathPrefix); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.acct(c.Account)
	var out []InstanceProfile
	for _, k := range core.SortedKeys(a.InstanceProfiles) {
		if ip := a.InstanceProfiles[k]; strings.HasPrefix(ip.Path, in.PathPrefix) {
			out = append(out, a.profileOut(ip))
		}
	}
	return page("InstanceProfiles", out, in.Marker, in.MaxItems)
}

func (s *Service) profileRole(c *core.Ctx, in *struct{ InstanceProfileName, RoleName string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.acct(c.Account)
	ip, err := get(a.InstanceProfiles, "instance profile", in.InstanceProfileName)
	if err != nil {
		return nil, err
	}
	r, err := get(a.Roles, "role", in.RoleName)
	if err != nil {
		return nil, err
	}
	i := slices.Index(ip.RoleNames, r.RoleName)
	switch {
	case c.Op == "AddRoleToInstanceProfile" && len(ip.RoleNames) > 0:
		return nil, core.Errorf(409, "LimitExceeded", "Cannot exceed quota for InstanceSessionsPerInstanceProfile: 1")
	case c.Op == "AddRoleToInstanceProfile":
		ip.RoleNames = append(ip.RoleNames, r.RoleName)
	case i < 0:
		return nil, core.Errorf(404, "NoSuchEntity", "Role %s in Instance Profile %s cannot be found.", r.RoleName, ip.InstanceProfileName)
	default:
		ip.RoleNames = without(ip.RoleNames, i)
	}
	return nil, nil
}

func (s *Service) listInstanceProfilesForRole(c *core.Ctx, in *struct {
	RoleName, Marker string
	MaxItems         *int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.acct(c.Account)
	r, err := get(a.Roles, "role", in.RoleName)
	if err != nil {
		return nil, err
	}
	var out []InstanceProfile
	for _, k := range core.SortedKeys(a.InstanceProfiles) {
		if ip := a.InstanceProfiles[k]; slices.Contains(ip.RoleNames, r.RoleName) {
			out = append(out, a.profileOut(ip))
		}
	}
	return page("InstanceProfiles", out, in.Marker, in.MaxItems)
}

// ---- identity providers ----

func (s *Service) createOIDC(c *core.Ctx, in *struct {
	Url                          string
	ClientIDList, ThumbprintList []string
	Tags                         []Tag
}) (any, error) {
	host, ok := strings.CutPrefix(in.Url, "https://")
	if !ok || host == "" {
		return nil, core.Errorf(400, "InvalidInput", "Invalid OpenID Connect Provider URL %q: it must begin with https://.", in.Url)
	}
	if strings.HasSuffix(strings.TrimSuffix(host, "/"), ".tokens.sts.global.api.aws") { // the issuer of outbound federation
		return nil, core.Errorf(400, "InvalidInput", "Creating an OIDC provider with an STS issuer URL from the same partition is not supported. Within a partition, use AssumeRole instead of web identity federation.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.acct(c.Account)
	arn := c.GlobalARN("iam", "oidc-provider/"+host)
	if a.OIDC[arn] != nil {
		return nil, core.Errorf(409, "EntityAlreadyExists", "Provider with url %s already exists.", in.Url)
	}
	a.OIDC[arn] = &OIDCProvider{Arn: arn, Url: host, ClientIDList: in.ClientIDList, ThumbprintList: in.ThumbprintList, CreateDate: now(), Tags: in.Tags}
	return map[string]any{"OpenIDConnectProviderArn": arn, "Tags": in.Tags}, nil
}

// oidc finds an OIDC provider of the caller's account; lock held.
func (s *Service) oidc(c *core.Ctx, arn string) (*OIDCProvider, error) {
	if p := s.acct(c.Account).OIDC[arn]; p != nil {
		return p, nil
	}
	if strings.HasPrefix(c.Op, "Delete") || strings.Contains(strings.ToLower(c.Op), "tag") {
		return nil, core.Errorf(404, "NoSuchEntity", "OpenId connect Provider %s cannot be found.", arn)
	}
	return nil, core.Errorf(404, "NoSuchEntity", "OpenIDConnect Provider not found for arn %s", arn)
}

func (s *Service) getOIDC(c *core.Ctx, in *struct{ OpenIDConnectProviderArn string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, err := s.oidc(c, in.OpenIDConnectProviderArn)
	if err != nil {
		return nil, err
	}
	return *p, nil
}

func (s *Service) updateOIDC(c *core.Ctx, in *struct {
	OpenIDConnectProviderArn, ClientID string
	ThumbprintList                     []string
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, err := s.oidc(c, in.OpenIDConnectProviderArn)
	if err != nil {
		return nil, err
	}
	i := slices.Index(p.ClientIDList, in.ClientID)
	switch {
	case c.Op == "DeleteOpenIDConnectProvider":
		delete(s.acct(c.Account).OIDC, p.Arn)
	case c.Op == "UpdateOpenIDConnectProviderThumbprint":
		p.ThumbprintList = in.ThumbprintList
	case c.Op == "AddClientIDToOpenIDConnectProvider" && i < 0 && len(p.ClientIDList) >= 100:
		return nil, core.Errorf(409, "LimitExceeded", "Cannot exceed quota for ClientIdsPerOpenIdConnectProvider: 100")
	case c.Op == "AddClientIDToOpenIDConnectProvider" && i < 0:
		p.ClientIDList = append(p.ClientIDList, in.ClientID)
	case c.Op == "RemoveClientIDFromOpenIDConnectProvider" && i >= 0:
		p.ClientIDList = without(p.ClientIDList, i)
	}
	return nil, nil
}

type arnEntry struct {
	Arn                                 string
	IsTrustedIdentityPropagationEnabled bool
}

type samlEntry struct {
	Arn                                 string
	CreateDate, ValidUntil              core.Time
	IsTrustedIdentityPropagationEnabled bool
}

func (s *Service) listOIDC(c *core.Ctx, _ *struct{}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []arnEntry
	for _, arn := range core.SortedKeys(s.acct(c.Account).OIDC) {
		out = append(out, arnEntry{Arn: arn})
	}
	return map[string]any{"OpenIDConnectProviderList": out}, nil
}

func (s *Service) createSAML(c *core.Ctx, in *struct {
	Name, SAMLMetadataDocument string
	Tags                       []Tag
}) (any, error) {
	if err := checkName("name", in.Name, 128); err != nil {
		return nil, err
	}
	if err := checkSAMLKeys(in.SAMLMetadataDocument); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.acct(c.Account)
	arn := c.GlobalARN("iam", "saml-provider/"+in.Name)
	if a.SAML[arn] != nil {
		return nil, exists("Provider", in.Name)
	}
	a.SAML[arn] = &SAMLProvider{Arn: arn, SAMLMetadataDocument: in.SAMLMetadataDocument, SAMLProviderUUID: "SAMLSP" + core.RandString(16, core.UpperNum), CreateDate: now(), Tags: in.Tags}
	return map[string]any{"SAMLProviderArn": arn, "Tags": in.Tags}, nil
}

func (s *Service) samlProvider(c *core.Ctx, in *struct {
	SAMLProviderArn, SAMLMetadataDocument, AssertionEncryptionMode, AddPrivateKey, RemovePrivateKey string
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.acct(c.Account)
	if _, _, _, res, ok := core.ParseARN(in.SAMLProviderArn); !ok || !strings.HasPrefix(res, "saml-provider/") {
		return nil, core.Errorf(400, "ValidationError", "Invalid resource type in ARN")
	}
	p := a.SAML[in.SAMLProviderArn]
	if p == nil {
		return nil, core.Errorf(404, "NoSuchEntity", "Manifest not found for arn %s", in.SAMLProviderArn)
	}
	switch c.Op {
	case "DeleteSAMLProvider":
		delete(a.SAML, p.Arn)
		return nil, nil
	case "UpdateSAMLProvider":
		if err := checkSAMLKeys(in.SAMLMetadataDocument); err != nil {
			return nil, err
		}
		// Work on a copy of the keys: a refused update changes nothing.
		keys := slices.Clone(p.PrivateKeys)
		if in.AddPrivateKey != "" {
			if b, _ := pem.Decode([]byte(in.AddPrivateKey)); b == nil {
				return nil, core.Errorf(400, "InvalidInput", "The private key is not a valid PEM-encoded key.")
			}
			keys = append(keys, SAMLKey{KeyId: "K" + core.RandString(19, core.UpperNum), Timestamp: now()})
		}
		if in.RemovePrivateKey != "" {
			keys = slices.DeleteFunc(keys, func(k SAMLKey) bool { return k.KeyId == in.RemovePrivateKey })
		}
		if in.AssertionEncryptionMode == "Required" && len(keys) == 0 {
			return nil, core.Errorf(400, "InvalidInput", "Failed to set assertion encryption mode to Required because no private key is present.")
		}
		p.PrivateKeys = keys
		if m := in.AssertionEncryptionMode; m != "" {
			p.AssertionEncryptionMode = m
		}
		if in.SAMLMetadataDocument != "" {
			p.SAMLMetadataDocument = in.SAMLMetadataDocument
		}
		return map[string]string{"SAMLProviderArn": p.Arn}, nil
	}
	if p.SAMLProviderUUID == "" {
		p.SAMLProviderUUID = "SAMLSP" + core.RandString(16, core.UpperNum)
	}
	issuer, hashes, until := samlInfo(p.SAMLMetadataDocument)
	type keyHash struct {
		IssuerURL string
		KeyHashes []string
	}
	return struct {
		SAMLProviderUUID, SAMLMetadataDocument string
		PrivateKeyList                         core.Listed[SAMLKey]
		SAMLKeyHash                            core.Listed[keyHash]
		ValidUntil                             core.Time
		AssertionEncryptionMode                string
		Tags                                   []Tag `query:",empty"`
		CreateDate                             core.Time
	}{p.SAMLProviderUUID, p.SAMLMetadataDocument, core.Listed[SAMLKey](append([]SAMLKey{}, p.PrivateKeys...)), core.Listed[keyHash]{{issuer, hashes}}, until, cmp.Or(p.AssertionEncryptionMode, "Allowed"), p.Tags, p.CreateDate}, nil
}

var (
	samlEntity = regexp.MustCompile(`entityID="([^"]*)"`)
	samlCert   = regexp.MustCompile(`<(?:\w+:)?X509Certificate>([^<]*)<`)
)

// samlInfo reads what GetSAMLProvider reports from the metadata: the issuer, a SHA-384 hash of the public
// key of each signing certificate, and when the last of the certificates ends.
func samlInfo(doc string) (issuer string, hashes []string, until core.Time) {
	if m := samlEntity.FindStringSubmatch(doc); m != nil {
		issuer = m[1]
	}
	var last time.Time
	for _, m := range samlCert.FindAllStringSubmatch(doc, -1) {
		der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(m[1]), ""))
		if err != nil {
			continue
		}
		if cert, err := x509.ParseCertificate(der); err == nil {
			sum := sha512.Sum384(cert.RawSubjectPublicKeyInfo)
			hashes = append(hashes, hex.EncodeToString(sum[:]))
			if cert.NotAfter.After(last) {
				last = cert.NotAfter
			}
		}
	}
	return issuer, hashes, core.Time(last)
}

// checkSAMLKeys holds a provider's metadata to AWS's limit of 10 certificates.
func checkSAMLKeys(doc string) error {
	if len(samlCert.FindAllStringIndex(doc, -1)) > 10 {
		return core.Errorf(409, "LimitExceeded", "Cannot exceed quota for KeysPerSamlIdp: 10")
	}
	return nil
}

func (s *Service) listSAML(c *core.Ctx, _ *struct{}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.acct(c.Account)
	var out []samlEntry
	for _, arn := range core.SortedKeys(a.SAML) {
		_, _, until := samlInfo(a.SAML[arn].SAMLMetadataDocument)
		out = append(out, samlEntry{arn, a.SAML[arn].CreateDate, until, false})
	}
	return map[string]any{"SAMLProviderList": out}, nil
}

// ---- server certificates ----

func (s *Service) uploadServerCertificate(c *core.Ctx, in *struct {
	ServerCertificateName, Path, CertificateBody, PrivateKey, CertificateChain string
	Tags                                                                       []Tag
}) (any, error) {
	path, err := checkPath(in.Path)
	if err != nil {
		return nil, err
	}
	if err := checkName("serverCertificateName", in.ServerCertificateName, 128); err != nil {
		return nil, err
	}
	block, _ := pem.Decode([]byte(in.CertificateBody))
	if block == nil {
		return nil, core.Errorf(400, "MalformedCertificate", "Unable to parse certificate. Please ensure the certificate is in PEM format.")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, core.Errorf(400, "MalformedCertificate", "Unable to parse certificate: %v", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.acct(c.Account)
	if a.Certs[lower(in.ServerCertificateName)] != nil {
		return nil, exists("Server Certificate", in.ServerCertificateName)
	}
	sc := &ServerCert{CertificateBody: in.CertificateBody, CertificateChain: in.CertificateChain, Tags: in.Tags,
		ServerCertificateMetadata: CertMeta{Path: path, ServerCertificateName: in.ServerCertificateName, ServerCertificateId: newID("ASCA"),
			Arn: iamARN(c, "server-certificate", path, in.ServerCertificateName), UploadDate: now(), Expiration: core.Time(cert.NotAfter)}}
	a.Certs[lower(in.ServerCertificateName)] = sc
	return map[string]any{"ServerCertificateMetadata": sc.ServerCertificateMetadata, "Tags": in.Tags}, nil
}

// ServerCertExists tells the load balancers whether IAM has a server certificate.
func (s *Service) ServerCertExists(arn string) bool {
	_, _, account, res, _ := core.ParseARN(arn)
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.st.Accounts[account]
	return a != nil && a.Certs[lower(res[strings.LastIndex(res, "/")+1:])] != nil
}

// ServerCertIDExists tells CloudFront whether an account has a server certificate with this ID (ASCA...).
func (s *Service) ServerCertIDExists(account, id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.st.Accounts[account]
	if a == nil {
		return false
	}
	for _, sc := range a.Certs {
		if sc.ServerCertificateMetadata.ServerCertificateId == id {
			return true
		}
	}
	return false
}

func (s *Service) serverCertificate(c *core.Ctx, in *struct{ ServerCertificateName string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.acct(c.Account)
	sc, err := get(a.Certs, "server certificate", in.ServerCertificateName)
	if err != nil {
		return nil, err
	}
	if c.Op == "DeleteServerCertificate" {
		// Remove first, then ask the load balancers, without holding their lock
		// together with ours; put the certificate back if a listener uses it.
		// A listener made at the same moment cannot find the certificate.
		key := lower(in.ServerCertificateName)
		delete(a.Certs, key)
		s.mu.Unlock()
		inUse := false
		if elb, ok := c.Hub.Service("elbv2").(interface{ CertInUse(arn string) bool }); ok {
			inUse = elb.CertInUse(sc.ServerCertificateMetadata.Arn)
		}
		s.mu.Lock()
		if inUse {
			a.Certs[key] = sc
			return nil, conflict("certificate is in use by a load balancer listener")
		}
		return nil, nil
	}
	return map[string]any{"ServerCertificate": *sc}, nil
}

func (s *Service) updateServerCertificate(c *core.Ctx, in *struct{ ServerCertificateName, NewServerCertificateName, NewPath string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.acct(c.Account)
	sc, err := get(a.Certs, "server certificate", in.ServerCertificateName)
	if err != nil {
		return nil, err
	}
	m := &sc.ServerCertificateMetadata
	path, name := m.Path, m.ServerCertificateName
	if in.NewPath != "" {
		if path, err = checkPath(in.NewPath); err != nil {
			return nil, err
		}
	}
	if in.NewServerCertificateName != "" {
		if err := checkName("newServerCertificateName", in.NewServerCertificateName, 128); err != nil {
			return nil, err
		}
		if o := a.Certs[lower(in.NewServerCertificateName)]; o != nil && o != sc {
			return nil, exists("Server Certificate", in.NewServerCertificateName)
		}
		name = in.NewServerCertificateName
	}
	delete(a.Certs, lower(m.ServerCertificateName))
	m.Path, m.ServerCertificateName, m.Arn = path, name, iamARN(c, "server-certificate", path, name)
	a.Certs[lower(name)] = sc
	return nil, nil
}

func (s *Service) updateRoleDescription(c *core.Ctx, in *struct{ RoleName, Description string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err := get(s.acct(c.Account).Roles, "role", in.RoleName)
	if err != nil {
		return nil, err
	}
	r.Description = in.Description
	o := r.out()
	o.RoleLastUsed = &struct{}{}
	return map[string]any{"Role": o}, nil
}

func (s *Service) listServerCertificates(c *core.Ctx, in *listInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.acct(c.Account)
	var out []CertMeta
	for _, k := range core.SortedKeys(a.Certs) {
		if m := a.Certs[k].ServerCertificateMetadata; strings.HasPrefix(m.Path, in.PathPrefix) {
			out = append(out, m)
		}
	}
	return page("ServerCertificateMetadataList", out, in.Marker, in.MaxItems)
}

// ---- account ----

func (s *Service) accountSummary(c *core.Ctx, _ *struct{}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.acct(c.Account)
	mfas, mfaUse := a.mfaCount()
	tokenVersion := 1
	if a.Settings.TokenV2 {
		tokenVersion = 2
	}
	versions := 0
	for _, p := range a.Policies {
		versions += len(p.Versions)
	}
	return map[string]any{"SummaryMap": map[string]int{
		"Users": len(a.Users), "UsersQuota": 5000, "Groups": len(a.Groups), "GroupsQuota": 300,
		"Roles": len(a.Roles), "RolesQuota": 1000, "Policies": len(a.Policies), "PoliciesQuota": 1500,
		"InstanceProfiles": len(a.InstanceProfiles), "InstanceProfilesQuota": 1000,
		"ServerCertificates": len(a.Certs), "ServerCertificatesQuota": 20, "Providers": len(a.OIDC) + len(a.SAML),
		"PolicyVersionsInUse": versions, "PolicyVersionsInUseQuota": 10000, "VersionsPerPolicyQuota": 5,
		"AccessKeysPerUserQuota": 2, "SigningCertificatesPerUserQuota": 2, "GroupsPerUserQuota": 10,
		"AttachedPoliciesPerUserQuota": 10, "AttachedPoliciesPerGroupQuota": 10, "AttachedPoliciesPerRoleQuota": 10,
		"PolicySizeQuota": 6144, "UserPolicySizeQuota": 2048, "GroupPolicySizeQuota": 5120, "RolePolicySizeQuota": 10240,
		"AssumeRolePolicySizeQuota": 2048, "MFADevices": mfas, "MFADevicesInUse": mfaUse, "AccountMFAEnabled": 0,
		"AccountAccessKeysPresent": 0, "AccountSigningCertificatesPresent": 0, "GlobalEndpointTokenVersion": tokenVersion,
	}}, nil
}

var aliasPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$`)

func (s *Service) accountAlias(c *core.Ctx, in *struct {
	AccountAlias, Marker string
	MaxItems             *int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.acct(c.Account)
	switch c.Op {
	case "CreateAccountAlias":
		if !aliasPattern.MatchString(in.AccountAlias) || strings.Contains(in.AccountAlias, "--") {
			return nil, core.Errorf(400, "ValidationError", "The specified value for accountAlias is invalid. It must be a minimum length of 3 characters and maximum length of 63 characters, contain only digits, lowercase letters, and hyphens (-), but cannot begin or end with a hyphen.")
		}
		for _, o := range s.st.Accounts {
			if slices.Contains(o.Aliases, in.AccountAlias) {
				return nil, core.Errorf(409, "EntityAlreadyExists", "The account alias %s already exists.", in.AccountAlias)
			}
		}
		a.Aliases = []string{in.AccountAlias}
	case "DeleteAccountAlias":
		if !slices.Contains(a.Aliases, in.AccountAlias) {
			return nil, core.Errorf(404, "NoSuchEntity", "The account alias %s cannot be found.", in.AccountAlias)
		}
		a.Aliases = nil
	default:
		return page("AccountAliases", a.Aliases, in.Marker, in.MaxItems)
	}
	return nil, nil
}

func rangeError(field string, v, lo, hi int) error {
	switch {
	case v < lo:
		return core.Errorf(400, "ValidationError", "1 validation error detected: Value at '%s' failed to satisfy constraint: Member must have value greater than or equal to %d", field, lo)
	case v > hi:
		return core.Errorf(400, "ValidationError", "1 validation error detected: Value at '%s' failed to satisfy constraint: Member must have value less than or equal to %d", field, hi)
	}
	return nil
}

func (s *Service) passwordPolicy(c *core.Ctx, raw *struct {
	PasswordPolicy
	MinimumPasswordLength, MaxPasswordAge, PasswordReusePrevention *int
}) (any, error) {
	in := &raw.PasswordPolicy
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.acct(c.Account)
	switch {
	case c.Op == "UpdateAccountPasswordPolicy": // unspecified settings revert to defaults, like AWS
		p := *in
		p.MinimumPasswordLength = 6
		for _, f := range []struct {
			name   string
			in     *int
			lo, hi int
			to     *int
		}{{"minimumPasswordLength", raw.MinimumPasswordLength, 6, 128, &p.MinimumPasswordLength},
			{"maxPasswordAge", raw.MaxPasswordAge, 0, 1095, &p.MaxPasswordAge},
			{"passwordReusePrevention", raw.PasswordReusePrevention, 1, 24, &p.PasswordReusePrevention}} {
			if f.in == nil {
				continue
			}
			if err := rangeError(f.name, *f.in, f.lo, f.hi); err != nil {
				return nil, err
			}
			*f.to = *f.in
		}
		p.ExpirePasswords = p.MaxPasswordAge > 0
		a.PasswordPolicy = &p
		return nil, nil
	case a.PasswordPolicy == nil && c.Op == "DeleteAccountPasswordPolicy":
		return nil, core.Errorf(404, "NoSuchEntity", "The account policy with name PasswordPolicy cannot be found.")
	case a.PasswordPolicy == nil:
		return nil, core.Errorf(404, "NoSuchEntity", "The Password Policy with domain name %s cannot be found.", c.Account)
	case c.Op == "DeleteAccountPasswordPolicy":
		a.PasswordPolicy = nil
		return nil, nil
	}
	return map[string]any{"PasswordPolicy": *a.PasswordPolicy}, nil
}

// ---- tags ----

type tagInput struct {
	UserName, RoleName, PolicyArn, InstanceProfileName string
	OpenIDConnectProviderArn, SAMLProviderArn          string
	ServerCertificateName, SerialNumber, Marker        string
	Tags                                               []Tag
	TagKeys                                            []string
	MaxItems                                           *int
}

// tags serves Tag*, Untag* and List*Tags for every taggable resource.
func (s *Service) tags(c *core.Ctx, in *tagInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, err := s.tagsOf(c, in)
	if err != nil {
		return nil, err
	}
	// Instance profile tag keys differ by case; the other resources' keys are case-insensitive.
	fold := !strings.HasSuffix(c.Op, "InstanceProfile")
	same := func(a, b string) bool { return a == b || (fold && strings.EqualFold(a, b)) }
	switch {
	case strings.HasPrefix(c.Op, "Tag"):
		if err := checkTags(in.Tags, c.Op == "TagUser" || c.Op == "TagRole", fold); err != nil {
			return nil, err
		}
		out := slices.Clone(*t)
		for _, nt := range in.Tags {
			if i := slices.IndexFunc(out, func(x Tag) bool { return same(x.Key, nt.Key) }); i >= 0 {
				out[i] = nt
			} else {
				out = append(out, nt)
			}
		}
		if len(out) > 50 {
			return nil, core.Errorf(409, "LimitExceeded", "Cannot exceed quota for TagsPerResource: 50")
		}
		*t = out
	case strings.HasPrefix(c.Op, "Untag"):
		*t = slices.DeleteFunc(slices.Clone(*t), func(x Tag) bool {
			return slices.ContainsFunc(in.TagKeys, func(k string) bool { return same(k, x.Key) })
		})
	default:
		return page("Tags", *t, in.Marker, in.MaxItems)
	}
	return nil, nil
}

var tagChars = regexp.MustCompile(`^[\p{L}\p{Z}\p{N}_.:/=+\-@]*$`)

// checkTags applies IAM's tag rules to one request: keys are 1-128 characters
// (case-insensitive, no duplicates, no "aws:" prefix), values at most 256.
// checkTags: user and role tag calls add a note to the duplicate key message; the others do not.
func checkTags(tags []Tag, note, fold bool) error {
	if len(tags) > 50 {
		return core.Errorf(400, "ValidationError", "1 validation error detected: Value at 'tags' failed to satisfy constraint: Member must have length less than or equal to 50")
	}
	seen := map[string]bool{}
	for _, t := range tags {
		k := t.Key
		if fold {
			k = strings.ToLower(k)
		}
		switch {
		case t.Key == "" || len(t.Key) > 128 || !tagChars.MatchString(t.Key):
			return core.Errorf(400, "InvalidInput", "Tag key %q is invalid: it must be 1-128 characters of letters, numbers, spaces and _ . : / = + - @.", t.Key)
		case len(t.Value) > 256 || !tagChars.MatchString(t.Value):
			return core.Errorf(400, "InvalidInput", "Tag value for key %q is invalid: it must be at most 256 characters of letters, numbers, spaces and _ . : / = + - @.", t.Key)
		case strings.HasPrefix(strings.ToLower(t.Key), "aws:"):
			return core.Errorf(400, "InvalidInput", "Tag keys beginning with aws: are reserved for system use.")
		case seen[k] && note:
			return core.Errorf(400, "InvalidInput", "Duplicate tag keys found. Please note that Tag keys are case insensitive.")
		case seen[k]:
			return core.Errorf(400, "InvalidInput", "Duplicate tag keys found.")
		}
		seen[k] = true
	}
	return nil
}

// tagsOf finds the tag list of the resource a tagging operation names; lock held.
func (s *Service) tagsOf(c *core.Ctx, in *tagInput) (*[]Tag, error) {
	a := s.acct(c.Account)
	switch {
	case in.UserName != "":
		u, err := s.user(c, in.UserName)
		if err != nil {
			return nil, err
		}
		return &u.Tags, nil
	case in.RoleName != "":
		r, err := get(a.Roles, "role", in.RoleName)
		if err != nil {
			return nil, err
		}
		return &r.Tags, nil
	case in.PolicyArn != "":
		_, p, err := s.localPolicy(c, in.PolicyArn)
		if err != nil {
			return nil, err
		}
		return &p.Tags, nil
	case in.InstanceProfileName != "":
		ip, err := get(a.InstanceProfiles, "instance profile", in.InstanceProfileName)
		if err != nil {
			return nil, err
		}
		return &ip.Tags, nil
	case in.OpenIDConnectProviderArn != "":
		p, err := s.oidc(c, in.OpenIDConnectProviderArn)
		if err != nil {
			return nil, err
		}
		return &p.Tags, nil
	case in.SAMLProviderArn != "":
		if p := a.SAML[in.SAMLProviderArn]; p != nil {
			return &p.Tags, nil
		}
		return nil, core.Errorf(404, "NoSuchEntity", "Manifest not found for arn %s", in.SAMLProviderArn)
	case in.SerialNumber != "":
		m := a.MFA[in.SerialNumber]
		if m == nil {
			return nil, mfaMissing(in.SerialNumber)
		}
		return &m.Tags, nil
	case in.ServerCertificateName != "":
		sc, err := get(a.Certs, "server certificate", in.ServerCertificateName)
		if err != nil {
			return nil, err
		}
		return &sc.Tags, nil
	}
	return nil, core.Errorf(400, "ValidationError", "No resource specified for %s.", c.Op)
}

// ---- console ----

func ts(t core.Time) string { return time.Time(t).UTC().Format(time.RFC3339) }

// Resources lists users, groups, roles and customer managed policies.
func (s *Service) Resources() []core.Table {
	s.mu.Lock()
	defer s.mu.Unlock()
	users := core.Table{Name: "Users", Columns: []string{"Name", "Account", "Path", "Created", "Groups", "Access keys"}}
	groups := core.Table{Name: "Groups", Columns: []string{"Name", "Account", "Path", "Created", "Policies"}}
	roles := core.Table{Name: "Roles", Columns: []string{"Name", "Account", "Path", "Created", "Policies"}}
	policies := core.Table{Name: "Policies", Columns: []string{"Name", "Account", "Path", "Created", "Default version", "Attachments"}}
	for _, id := range core.SortedKeys(s.st.Accounts) {
		a := s.st.Accounts[id]
		for _, k := range core.SortedKeys(a.Users) {
			u := a.Users[k]
			users.Rows = append(users.Rows, []string{u.UserName, id, u.Path, ts(u.CreateDate), strings.Join(u.Groups, ", "), strconv.Itoa(len(u.Keys))})
		}
		for _, k := range core.SortedKeys(a.Groups) {
			g := a.Groups[k]
			groups.Rows = append(groups.Rows, []string{g.GroupName, id, g.Path, ts(g.CreateDate), strconv.Itoa(len(g.Inline) + len(g.Attached))})
		}
		for _, k := range core.SortedKeys(a.Roles) {
			r := a.Roles[k]
			roles.Rows = append(roles.Rows, []string{r.RoleName, id, r.Path, ts(r.CreateDate), strconv.Itoa(len(r.Inline) + len(r.Attached))})
		}
		for _, k := range core.SortedKeys(a.Policies) {
			p := a.Policies[k]
			n, _ := a.usage(p.Arn)
			policies.Rows = append(policies.Rows, []string{p.PolicyName, id, p.Path, ts(p.CreateDate), p.DefaultVersionId, strconv.Itoa(n)})
		}
	}
	return []core.Table{users, groups, roles, policies}
}

// Inspect returns the stored form of a user, group, role or policy (a JSON
// snapshot taken under the lock, so callers can encode it safely).
func (s *Service) Inspect(table, id string) any {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, acct := range core.SortedKeys(s.st.Accounts) {
		a := s.st.Accounts[acct]
		var v any
		switch table {
		case "Users":
			if u := a.Users[lower(id)]; u != nil {
				cp := *u // without the key secrets
				cp.Keys = slices.Clone(u.Keys)
				for i := range cp.Keys {
					cp.Keys[i].SecretAccessKey = ""
				}
				v = &cp
			}
		case "Groups":
			if g := a.Groups[lower(id)]; g != nil {
				v = g
			}
		case "Roles":
			if r := a.Roles[lower(id)]; r != nil {
				v = r
			}
		case "Policies":
			if p := a.Policies[lower(id)]; p != nil {
				o := a.policyOut(p)
				v = &o
			}
		}
		if v != nil {
			b, _ := json.Marshal(v)
			return json.RawMessage(b)
		}
	}
	return nil
}
