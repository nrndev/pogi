package iam

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"slices"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// Credentials of a user other than access keys and SSH keys: virtual MFA devices, service-specific
// credentials and signing certificates. The account root is not a user here, so it holds none of them.

// credUser resolves the user a credential call names (the caller when name is empty). root is true for the
// account root, which has no such credentials; u is nil then.
func (s *Service) credUser(c *core.Ctx, name string) (u *User, root bool, err error) {
	if name == "" {
		if name = caller(c); name == "" {
			return nil, true, nil
		}
	}
	if name == c.Principal && strings.HasSuffix(name, ":root") {
		return nil, true, nil
	}
	u, err = get(s.acct(c.Account).Users, "user", name)
	return u, false, err
}

func newDigest(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

// ---- virtual MFA devices ----

// VirtualMFA is a virtual MFA device. Counter is the last TOTP step a code of it used: a code is good once.
type VirtualMFA struct {
	SerialNumber string
	Seed         string // base32
	User         string // name of the user it is enabled for, or ""
	EnableDate   core.Time
	Counter      int64
	Tags         []Tag
}

// mfaOut is the VirtualMFADevice shape. The seed and image are written only by CreateVirtualMFADevice.
type mfaOut struct {
	SerialNumber     string
	Base32StringSeed []byte
	QRCodePNG        []byte
	User             *User
	EnableDate       core.Time
	Tags             []Tag
}

// totpCode is the RFC 6238 code (SHA-1, 6 digits) of one 30-second step.
func totpCode(key []byte, step int64) string {
	h := hmac.New(sha1.New, key)
	_ = binary.Write(h, binary.BigEndian, step)
	sum := h.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(sum[off:off+4])&0x7fffffff)%1000000)
}

// accept tells whether the two codes are those of two consecutive steps near now, both newer than any step a
// device already used, and remembers the later step.
func (m *VirtualMFA) accept(code1, code2 string) bool {
	key, err := base32.StdEncoding.DecodeString(m.Seed)
	if err != nil {
		return false
	}
	now := time.Now().Unix() / 30
	for step := now - 2; step <= now+2; step++ {
		if step > m.Counter && totpCode(key, step) == code1 && totpCode(key, step+1) == code2 {
			m.Counter = step + 1
			return true
		}
	}
	return false
}

// qrImage is a PNG for a new device. ponytail: a pattern drawn from the seed, not a scannable QR code; enter the
// seed in the authenticator by hand. A real encoder would be a few hundred lines.
func qrImage(seed string) []byte {
	sum := sha256.Sum256([]byte(seed))
	img := image.NewGray(image.Rect(0, 0, 250, 250))
	for y := range 250 {
		for x := range 250 {
			bit := sum[((y/10)*25+x/10)%32] >> (uint(y/10+x/10) % 8) & 1
			img.SetGray(x, y, color.Gray{Y: 255 * (1 - bit)})
		}
	}
	var b bytes.Buffer
	_ = png.Encode(&b, img)
	return b.Bytes()
}

func mfaMissing(serial string) error {
	return core.Errorf(404, "NoSuchEntity", "MFA Device with serial number %s does not exist.", serial)
}

func (s *Service) createVirtualMFADevice(c *core.Ctx, in *struct {
	VirtualMFADeviceName, Path string
	Tags                       []Tag
}) (any, error) {
	path, err := checkPath(in.Path)
	if err != nil {
		return nil, err
	}
	if err := checkName("virtualMFADeviceName", in.VirtualMFADeviceName, 226); err != nil {
		return nil, err
	}
	if err := checkTags(in.Tags, false, true); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.acct(c.Account)
	serial := iamARN(c, "mfa", path, in.VirtualMFADeviceName)
	if a.MFA[serial] != nil {
		return nil, exists("MFA device", in.VirtualMFADeviceName)
	}
	raw := make([]byte, 40)
	_, _ = rand.Read(raw)
	seed := base32.StdEncoding.EncodeToString(raw)
	ensure(&a.MFA)
	a.MFA[serial] = &VirtualMFA{SerialNumber: serial, Seed: seed, Tags: in.Tags}
	return map[string]any{"VirtualMFADevice": mfaOut{SerialNumber: serial, Base32StringSeed: []byte(seed), QRCodePNG: qrImage(seed), Tags: in.Tags}}, nil
}

func (s *Service) deleteVirtualMFADevice(c *core.Ctx, in *struct{ SerialNumber string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.acct(c.Account)
	m := a.MFA[in.SerialNumber]
	switch {
	case m == nil:
		return nil, mfaMissing(in.SerialNumber)
	case m.User != "":
		return nil, core.Errorf(409, "DeleteConflict", "MFA VirtualDevice in use. Must deactivate first.")
	}
	delete(a.MFA, in.SerialNumber)
	return nil, nil
}

func (s *Service) listVirtualMFADevices(c *core.Ctx, in *struct {
	AssignmentStatus, Marker string
	MaxItems                 *int
}) (any, error) {
	if !slices.Contains([]string{"", "Assigned", "Unassigned", "Any"}, in.AssignmentStatus) {
		return nil, core.Errorf(400, "ValidationError", "1 validation error detected: Value at 'assignmentStatus' failed to satisfy constraint: Member must satisfy enum value set: [Any, Unassigned, Assigned]")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.acct(c.Account)
	var out []mfaOut
	for _, k := range core.SortedKeys(a.MFA) {
		m := a.MFA[k]
		if (in.AssignmentStatus == "Assigned" && m.User == "") || (in.AssignmentStatus == "Unassigned" && m.User != "") {
			continue
		}
		o := mfaOut{SerialNumber: m.SerialNumber, Tags: m.Tags}
		if u := a.Users[lower(m.User)]; u != nil && m.User != "" {
			uu := *u
			o.User, o.EnableDate = &uu, m.EnableDate
		}
		out = append(out, o)
	}
	return page("VirtualMFADevices", out, in.Marker, in.MaxItems)
}

func checkCode(field, code string) error {
	switch {
	case len(code) < 6:
		return core.Errorf(400, "ValidationError", "1 validation error detected: Value at '%s' failed to satisfy constraint: Member must have length greater than or equal to 6", field)
	case len(code) > 6:
		return core.Errorf(400, "ValidationError", "1 validation error detected: Value at '%s' failed to satisfy constraint: Member must have length less than or equal to 6", field)
	}
	return nil
}

// mfaDevice serves EnableMFADevice, ResyncMFADevice and DeactivateMFADevice.
func (s *Service) mfaDevice(c *core.Ctx, in *struct {
	UserName, SerialNumber, AuthenticationCode1, AuthenticationCode2 string
}) (any, error) {
	if c.Op != "DeactivateMFADevice" {
		if err := checkCode("authenticationCode1", in.AuthenticationCode1); err != nil {
			return nil, err
		}
		if err := checkCode("authenticationCode2", in.AuthenticationCode2); err != nil {
			return nil, err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.acct(c.Account)
	u, err := get(a.Users, "user", in.UserName)
	if err != nil {
		return nil, err
	}
	m := a.MFA[in.SerialNumber]
	switch c.Op {
	case "DeactivateMFADevice":
		if m == nil || !strings.EqualFold(m.User, u.UserName) {
			return nil, core.Errorf(404, "NoSuchEntity", "MFA Device invalid for user.")
		}
		m.User, m.EnableDate = "", core.Time{}
		return nil, nil
	case "ResyncMFADevice":
		if m == nil || !strings.EqualFold(m.User, u.UserName) {
			return nil, mfaMissing(in.SerialNumber)
		}
	default: // EnableMFADevice
		if m == nil {
			return nil, mfaMissing(in.SerialNumber)
		}
		if m.User != "" {
			return nil, core.Errorf(409, "EntityAlreadyExists", "MFA Device for user %s already exists.", m.User)
		}
		n := 0
		for _, o := range a.MFA {
			if strings.EqualFold(o.User, u.UserName) {
				n++
			}
		}
		if n >= 8 {
			return nil, core.Errorf(409, "LimitExceeded", "Cannot exceed quota limit for MFADevicesPerUser")
		}
	}
	if !m.accept(in.AuthenticationCode1, in.AuthenticationCode2) {
		return nil, core.Errorf(403, "InvalidAuthenticationCode", "Authentication code for device is not valid.")
	}
	if c.Op == "EnableMFADevice" {
		m.User, m.EnableDate = u.UserName, now()
	}
	return nil, nil
}

func (s *Service) listMFADevices(c *core.Ctx, in *struct {
	UserName, Marker string
	MaxItems         *int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, root, err := s.credUser(c, in.UserName)
	if err != nil {
		return nil, err
	}
	type device struct {
		UserName, SerialNumber string
		EnableDate             core.Time
	}
	var out []device
	if !root {
		a := s.acct(c.Account)
		for _, k := range core.SortedKeys(a.MFA) {
			if m := a.MFA[k]; strings.EqualFold(m.User, u.UserName) {
				out = append(out, device{u.UserName, m.SerialNumber, m.EnableDate})
			}
		}
	}
	return page("MFADevices", out, in.Marker, in.MaxItems)
}

// getMFADevice: AWS answers only for hardware FIDO keys, which pogi has none of.
func (s *Service) getMFADevice(*core.Ctx, *struct{ SerialNumber, UserName string }) (any, error) {
	return nil, core.Errorf(400, "ValidationError", "The MFA device serial number sent in the request is invalid or not supported by this API. Currently, only hardware FIDO security keys are supported. Please use the compatible device or API.")
}

// mfaCount is how many devices the account has and how many are enabled, for GetAccountSummary.
func (a *Account) mfaCount() (total, enabled int) {
	for _, m := range a.MFA {
		total++
		if m.User != "" {
			enabled++
		}
	}
	return
}

// ---- service-specific credentials ----

// SSCred is a service-specific credential. Password is kept (hashed) so that nothing can read it back.
type SSCred struct {
	ServiceSpecificCredentialId, ServiceName, ServiceUserName, Status string
	CreateDate, ExpirationDate                                        core.Time
	Secret                                                            string `json:",omitempty"` // sha-256 of the password or key
}

// sscOut is the ServiceSpecificCredential shape (full) and its metadata shape (secrets left empty).
type sscOut struct {
	CreateDate, ExpirationDate                      core.Time
	ServiceName, ServiceUserName, ServicePassword   string
	ServiceCredentialAlias, ServiceCredentialSecret string
	ServiceSpecificCredentialId, UserName, Status   string
}

// sscServices are the services that take service-specific credentials; a key service answers with an API key.
var sscServices = map[string]bool{"codecommit.amazonaws.com": false, "cassandra.amazonaws.com": false, "bedrock.amazonaws.com": true}

func sscMissing(id string) error {
	return core.Errorf(404, "NoSuchEntity", "No such credential %s exists", id)
}

func (s *Service) sscOf(c *core.Ctx, in *struct{ UserName, ServiceSpecificCredentialId string }) (*User, int, error) {
	u, root, err := s.credUser(c, in.UserName)
	if err != nil {
		return nil, 0, err
	}
	if root {
		return nil, 0, sscMissing(in.ServiceSpecificCredentialId)
	}
	i := slices.IndexFunc(u.SSC, func(x SSCred) bool { return x.ServiceSpecificCredentialId == in.ServiceSpecificCredentialId })
	if i < 0 {
		return nil, 0, sscMissing(in.ServiceSpecificCredentialId)
	}
	return u, i, nil
}

func (s *Service) newSSCSecret(c *core.Ctx, u *User, k *SSCred, o *sscOut) {
	secret := core.RandString(44, core.AlphaNum)
	k.Secret = newDigest(secret)
	if sscServices[k.ServiceName] {
		o.ServiceCredentialSecret = secret
	} else {
		o.ServicePassword = secret
	}
}

func (s *Service) sscShape(u *User, k SSCred) sscOut {
	o := sscOut{CreateDate: k.CreateDate, ExpirationDate: k.ExpirationDate, ServiceName: k.ServiceName, ServiceSpecificCredentialId: k.ServiceSpecificCredentialId,
		UserName: u.UserName, Status: k.Status}
	if sscServices[k.ServiceName] {
		o.ServiceCredentialAlias = k.ServiceUserName
	} else {
		o.ServiceUserName = k.ServiceUserName
	}
	return o
}

func (s *Service) createSSC(c *core.Ctx, in *struct {
	UserName, ServiceName string
	CredentialAgeDays     int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := sscServices[in.ServiceName]; !ok { // AWS checks the service before the user
		return nil, core.Errorf(404, "NoSuchEntity", "No such service %s is supported for Service Specific Credentials", in.ServiceName)
	}
	u, root, err := s.credUser(c, in.UserName)
	if err != nil {
		return nil, err
	}
	if root {
		return nil, core.Errorf(400, "ValidationError", "Must specify userName when calling with non-User credentials")
	}
	if in.CredentialAgeDays != 0 && (in.CredentialAgeDays < 1 || in.CredentialAgeDays > 36600) {
		return nil, core.Errorf(400, "ValidationError", "1 validation error detected: Value at 'credentialAgeDays' failed to satisfy constraint: Member must have value between 1 and 36600")
	}
	n := 0
	for _, k := range u.SSC {
		if k.ServiceName == in.ServiceName {
			n++
		}
	}
	if n >= 2 {
		return nil, core.Errorf(409, "LimitExceeded", "Cannot exceed quota for ContextSpecificCredentialsPerUserPerContext: 2")
	}
	k := SSCred{ServiceSpecificCredentialId: "ACCA" + core.RandString(16, core.UpperNum), ServiceName: in.ServiceName,
		ServiceUserName: u.UserName + "-at-" + c.Account, Status: "Active", CreateDate: now()}
	if in.CredentialAgeDays > 0 {
		k.ExpirationDate = core.Time(time.Time(k.CreateDate).AddDate(0, 0, in.CredentialAgeDays))
	}
	o := s.sscShape(u, k)
	s.newSSCSecret(c, u, &k, &o)
	u.SSC = append(u.SSC, k)
	return map[string]any{"ServiceSpecificCredential": o}, nil
}

func (s *Service) listSSC(c *core.Ctx, in *struct {
	UserName, ServiceName, Marker string
	MaxItems                      *int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, root, err := s.credUser(c, in.UserName)
	if err != nil {
		return nil, err
	}
	if _, ok := sscServices[in.ServiceName]; in.ServiceName != "" && !ok {
		return nil, core.Errorf(404, "NoSuchEntity", "No such service %s is supported for Service Specific Credentials", in.ServiceName)
	}
	var out []sscOut
	if !root {
		for _, k := range u.SSC {
			if in.ServiceName == "" || k.ServiceName == in.ServiceName {
				out = append(out, s.sscShape(u, k))
			}
		}
	}
	return page("ServiceSpecificCredentials", out, in.Marker, in.MaxItems)
}

func (s *Service) changeSSC(c *core.Ctx, in *struct{ UserName, ServiceSpecificCredentialId, Status string }) (any, error) {
	if c.Op == "UpdateServiceSpecificCredential" && in.Status != "Active" && in.Status != "Inactive" {
		return nil, core.Errorf(400, "ValidationError", "1 validation error detected: Value at 'status' failed to satisfy constraint: Member must satisfy enum value set: [Inactive, Active]")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	u, i, err := s.sscOf(c, &struct{ UserName, ServiceSpecificCredentialId string }{in.UserName, in.ServiceSpecificCredentialId})
	if err != nil {
		return nil, err
	}
	switch c.Op {
	case "DeleteServiceSpecificCredential":
		u.SSC = without(u.SSC, i)
	case "ResetServiceSpecificCredential":
		o := s.sscShape(u, u.SSC[i])
		s.newSSCSecret(c, u, &u.SSC[i], &o)
		return map[string]any{"ServiceSpecificCredential": o}, nil
	default:
		u.SSC[i].Status = in.Status
	}
	return nil, nil
}

// ---- signing certificates ----

// SigningCert is an X.509 certificate a user uploaded for signing requests.
type SigningCert struct {
	UserName, CertificateId, CertificateBody, Status string
	UploadDate                                       core.Time
}

func certMissing(id string) error {
	return core.Errorf(404, "NoSuchEntity", "The Certificate with id %s cannot be found.", id)
}

func (s *Service) uploadSigningCertificate(c *core.Ctx, in *struct{ UserName, CertificateBody string }) (any, error) {
	body := strings.TrimSpace(in.CertificateBody)
	s.mu.Lock()
	defer s.mu.Unlock()
	if blk, _ := pem.Decode([]byte(body)); blk == nil || blk.Type != "CERTIFICATE" { // AWS checks the body before the user
		return nil, core.Errorf(400, "MalformedCertificate", "Certificate %s is malformed.", in.CertificateBody)
	} else if _, err := x509.ParseCertificate(blk.Bytes); err != nil {
		return nil, core.Errorf(400, "MalformedCertificate", "Certificate %s is malformed.", in.CertificateBody)
	}
	u, root, err := s.credUser(c, in.UserName)
	if err != nil {
		return nil, err
	}
	if root {
		return nil, core.Errorf(400, "ValidationError", "Must specify userName when calling with non-User credentials")
	}
	for _, o := range s.acct(c.Account).Users {
		for _, k := range o.Certs {
			if k.CertificateBody == body {
				if o == u {
					return map[string]any{"Certificate": k}, nil // the same upload again answers with the certificate it made
				}
				return nil, core.Errorf(409, "DuplicateCertificate", "Duplicate certificate uploaded.")
			}
		}
	}
	if len(u.Certs) >= 2 {
		return nil, core.Errorf(409, "LimitExceeded", "Cannot exceed quota for CertificatesPerUser: 2")
	}
	k := SigningCert{UserName: u.UserName, CertificateId: core.RandString(32, core.UpperNum), CertificateBody: body, Status: "Active", UploadDate: now()}
	u.Certs = append(u.Certs, k)
	return map[string]any{"Certificate": k}, nil
}

func (s *Service) listSigningCertificates(c *core.Ctx, in *struct {
	UserName, Marker string
	MaxItems         *int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, root, err := s.credUser(c, in.UserName)
	if err != nil {
		return nil, err
	}
	var out []SigningCert
	if !root {
		out = u.Certs
	}
	return page("Certificates", out, in.Marker, in.MaxItems)
}

func (s *Service) changeSigningCertificate(c *core.Ctx, in *struct{ UserName, CertificateId, Status string }) (any, error) {
	if c.Op == "UpdateSigningCertificate" && !slices.Contains([]string{"Active", "Inactive", "Expired"}, in.Status) {
		return nil, core.Errorf(400, "ValidationError", "1 validation error detected: Value at 'status' failed to satisfy constraint: Member must satisfy enum value set: [Expired, Active, Inactive]")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	u, root, err := s.credUser(c, in.UserName)
	if err != nil {
		return nil, err
	}
	if root {
		return nil, certMissing(in.CertificateId)
	}
	i := slices.IndexFunc(u.Certs, func(k SigningCert) bool { return k.CertificateId == in.CertificateId })
	if i < 0 {
		return nil, certMissing(in.CertificateId)
	}
	if c.Op == "DeleteSigningCertificate" {
		u.Certs = without(u.Certs, i)
	} else {
		u.Certs[i].Status = in.Status
	}
	return nil, nil
}

// mfaOf counts the devices enabled for a user.
func (a *Account) mfaOf(user string) (n int) {
	for _, m := range a.MFA {
		if strings.EqualFold(m.User, user) {
			n++
		}
	}
	return
}
