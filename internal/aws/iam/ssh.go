package iam

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/nrndev/pogi/internal/core"
)

// SSHKey is a public key a user uploaded (for CodeCommit). The body is kept
// as uploaded; the fingerprint is the MD5 one ssh-keygen prints.
type SSHKey struct {
	UserName, SSHPublicKeyId, Fingerprint, SSHPublicKeyBody, Status string
	UploadDate                                                      core.Time
}

// sshMeta is the ListSSHPublicKeys shape.
type sshMeta struct {
	UserName, SSHPublicKeyId, Status string
	UploadDate                       core.Time
}

func (s *Service) sshKey(u *User, id string) (int, error) {
	if i := slices.IndexFunc(u.SSHKeys, func(k SSHKey) bool { return k.SSHPublicKeyId == id }); i >= 0 {
		return i, nil
	}
	return 0, s.sshMissing(id)
}

func (s *Service) sshMissing(id string) error {
	return core.Errorf(404, "NoSuchEntity", "The Public Key with id %s cannot be found.", id)
}

func (s *Service) uploadSSHPublicKey(c *core.Ctx, in *struct{ UserName, SSHPublicKeyBody string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	pub, err := parsePublicKey(in.SSHPublicKeyBody) // AWS checks the key before the user
	if err != nil {
		return nil, err
	}
	u, err := s.user(c, in.UserName)
	if err != nil {
		return nil, err
	}
	fp := ssh.FingerprintLegacyMD5(pub)
	switch {
	case len(u.SSHKeys) >= 5:
		return nil, core.Errorf(409, "LimitExceeded", "Cannot exceed quota for SSHPublicKeysPerUser: 5")
	case slices.ContainsFunc(u.SSHKeys, func(k SSHKey) bool { return k.Fingerprint == fp }):
		return nil, core.Errorf(400, "DuplicateSSHPublicKey", "Duplicate SSH public key uploaded.")
	}
	k := SSHKey{SSHPublicKeyId: "APKA" + core.RandString(17, core.UpperNum), Fingerprint: fp,
		SSHPublicKeyBody: strings.TrimSpace(in.SSHPublicKeyBody), Status: "Active", UploadDate: now()}
	u.SSHKeys = append(u.SSHKeys, k)
	k.UserName = u.UserName
	return map[string]any{"SSHPublicKey": k}, nil
}

// parsePublicKey reads an OpenSSH or PEM public key. RSA keys under 2048 bits are refused, as AWS refuses them.
func parsePublicKey(body string) (ssh.PublicKey, error) {
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(body))
	if err != nil {
		blk, _ := pem.Decode([]byte(body))
		if blk == nil {
			return nil, core.Errorf(400, "UnrecognizedPublicKeyEncoding", "Invalid public key uploaded.")
		}
		k, perr := x509.ParsePKIXPublicKey(blk.Bytes)
		if perr == nil {
			pub, perr = ssh.NewPublicKey(k)
		}
		if perr != nil {
			return nil, core.Errorf(400, "UnrecognizedPublicKeyEncoding", "Invalid public key uploaded.")
		}
	}
	if ck, ok := pub.(ssh.CryptoPublicKey); ok {
		if rk, ok := ck.CryptoPublicKey().(*rsa.PublicKey); ok && rk.N.BitLen() < 2048 {
			return nil, core.Errorf(400, "InvalidPublicKey", "Invalid body for public key")
		}
	}
	return pub, nil
}

func (s *Service) getSSHPublicKey(c *core.Ctx, in *struct{ UserName, SSHPublicKeyId, Encoding string }) (any, error) {
	if in.Encoding != "SSH" && in.Encoding != "PEM" {
		return nil, core.Errorf(400, "ValidationError", "Encoding must be SSH or PEM.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	u, root, err := s.credUser(c, in.UserName)
	if err != nil {
		return nil, err
	}
	if root {
		return nil, s.sshMissing(in.SSHPublicKeyId)
	}
	i, err := s.sshKey(u, in.SSHPublicKeyId)
	if err != nil {
		return nil, err
	}
	k := u.SSHKeys[i]
	k.UserName = u.UserName
	pub, err := parsePublicKey(k.SSHPublicKeyBody)
	if err != nil {
		return nil, err
	}
	if in.Encoding == "SSH" { // AWS shows the key type and data, without the comment
		k.SSHPublicKeyBody = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
	} else {
		ck, ok := pub.(ssh.CryptoPublicKey)
		if !ok {
			return nil, core.Errorf(400, "InvalidPublicKey", "This key cannot be shown as PEM.")
		}
		der, err := x509.MarshalPKIXPublicKey(ck.CryptoPublicKey())
		if err != nil {
			return nil, core.Errorf(400, "InvalidPublicKey", "This key cannot be shown as PEM.")
		}
		k.SSHPublicKeyBody = string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	}
	return map[string]any{"SSHPublicKey": k}, nil
}

func (s *Service) listSSHPublicKeys(c *core.Ctx, in *struct {
	UserName, Marker string
	MaxItems         *int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, root, err := s.credUser(c, in.UserName)
	if err != nil {
		return nil, err
	}
	if root {
		return page("SSHPublicKeys", []sshMeta(nil), in.Marker, in.MaxItems)
	}
	keys := make([]sshMeta, len(u.SSHKeys))
	for i, k := range u.SSHKeys {
		keys[i] = sshMeta{u.UserName, k.SSHPublicKeyId, k.Status, k.UploadDate}
	}
	return page("SSHPublicKeys", keys, in.Marker, in.MaxItems)
}

func (s *Service) changeSSHPublicKey(c *core.Ctx, in *struct{ UserName, SSHPublicKeyId, Status string }) (any, error) {
	if c.Op == "UpdateSSHPublicKey" && in.Status != "Active" && in.Status != "Inactive" {
		return nil, core.Errorf(400, "ValidationError", "Status must be Active or Inactive.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	u, root, err := s.credUser(c, in.UserName)
	if err != nil {
		return nil, err
	}
	if root {
		return nil, s.sshMissing(in.SSHPublicKeyId)
	}
	i, err := s.sshKey(u, in.SSHPublicKeyId)
	if err != nil {
		return nil, err
	}
	if c.Op == "DeleteSSHPublicKey" {
		u.SSHKeys = without(u.SSHKeys, i)
	} else {
		u.SSHKeys[i].Status = in.Status
	}
	return nil, nil
}
