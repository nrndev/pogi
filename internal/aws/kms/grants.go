package kms

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"

	"github.com/nrndev/pogi/internal/core"
)

// Grant is a KMS grant. It is listed, retired and revoked like AWS's; the
// grantee's rights are not enforced separately from the key policy.
type Grant struct {
	KeyId                   string
	GrantId                 string
	Name                    string
	GranteePrincipal        string `json:",omitempty"`
	GranteeServicePrincipal string `json:",omitempty"`
	RetiringPrincipal       string `json:",omitempty"`
	IssuingAccount          string
	Operations              []string
	Constraints             *Constraints `json:",omitempty"`
	CreationDate            core.Time
}

// Constraints limit a grant by encryption context.
type Constraints struct {
	EncryptionContextSubset map[string]string `json:",omitempty"`
	EncryptionContextEquals map[string]string `json:",omitempty"`
	SourceArn               string            `json:",omitempty"`
	SourceAccount           string            `json:",omitempty"`
}

var grantOps = []string{"Decrypt", "Encrypt", "GenerateDataKey", "GenerateDataKeyWithoutPlaintext", "ReEncryptFrom", "ReEncryptTo",
	"Sign", "Verify", "GetPublicKey", "CreateGrant", "RetireGrant", "DescribeKey", "GenerateDataKeyPair",
	"GenerateDataKeyPairWithoutPlaintext", "GenerateMac", "VerifyMac", "DeriveSharedSecret"}

// grantToken is a token the caller can later hand to RetireGrant: key id and grant id, base64.
func grantToken(keyID, grantID string) string {
	return base64.StdEncoding.EncodeToString([]byte(keyID + "/" + grantID))
}

func isGrantID(id string) bool {
	b, err := hex.DecodeString(id)
	return err == nil && len(b) == 32 && id == strings.ToLower(id)
}

func (s *Service) createGrant(c *core.Ctx, in *struct {
	KeyId, GranteePrincipal, GranteeServicePrincipal, RetiringPrincipal, Name string
	Operations                                                                []string
	Constraints                                                               *Constraints
	GrantTokens                                                               []string
	DryRun                                                                    bool
}) (any, error) {
	if in.GranteePrincipal == "" == (in.GranteeServicePrincipal == "") || len(in.Operations) == 0 {
		return nil, errorf("ValidationException", "Operations and exactly one of GranteePrincipal and GranteeServicePrincipal are required.")
	}
	for _, op := range in.Operations {
		if !slices.Contains(grantOps, op) {
			return nil, errorf("ValidationException", "1 validation error detected: Value '[%s]' at 'operations' failed to satisfy constraint: Member must satisfy constraint: [Member must satisfy enum value set: %v]", op, grantOps)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	k, err := s.key(c, in.KeyId)
	if err != nil {
		return nil, err
	}
	if err := usable(k); err != nil {
		return nil, err
	}
	if in.DryRun {
		return nil, errorf("DryRunOperationException", "The request would have succeeded, but the DryRun option is set.")
	}
	ops := slices.Clone(in.Operations)
	slices.SortFunc(ops, func(a, b string) int { return slices.Index(grantOps, a) - slices.Index(grantOps, b) })
	ops = slices.Compact(ops)
	id := hex.EncodeToString(random(32))
	if in.Name != "" { // a named grant's id comes from its parameters, so repeating the request names the same grant
		cj, _ := json.Marshal(in.Constraints)
		sum := sha256.Sum256([]byte(strings.Join([]string{k.Meta.Arn, in.Name, in.GranteePrincipal, in.GranteeServicePrincipal, in.RetiringPrincipal, strings.Join(ops, ","), string(cj)}, "\x00")))
		id = hex.EncodeToString(sum[:])
		if slices.ContainsFunc(k.Grants, func(g *Grant) bool { return g.GrantId == id }) {
			return k.withOrigin(map[string]any{"GrantId": id, "GrantToken": grantToken(k.Meta.KeyId, id)}, nil), nil
		}
	}
	k.Grants = append(k.Grants, &Grant{KeyId: k.Meta.Arn, GrantId: id, Name: in.Name, GranteePrincipal: in.GranteePrincipal, GranteeServicePrincipal: in.GranteeServicePrincipal,
		RetiringPrincipal: in.RetiringPrincipal, IssuingAccount: core.GlobalARN("iam", "", c.Account, "root"), Operations: ops,
		Constraints: in.Constraints, CreationDate: now()})
	return k.withOrigin(map[string]any{"GrantId": id, "GrantToken": grantToken(k.Meta.KeyId, id)}, nil), nil
}

func (s *Service) grantPage(grants []Grant, limit int, marker string) (any, error) {
	res, err := page("Grants", grants, limit, marker)
	if err != nil {
		return nil, err
	}
	res["GrantCount"] = len(res["Grants"].([]Grant))
	return res, nil
}

func (s *Service) listGrants(c *core.Ctx, in *struct {
	KeyId, GrantId, GranteePrincipal, GranteeServicePrincipal, Marker string
	Limit                                                             int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k, err := s.key(c, in.KeyId)
	if err != nil {
		return nil, err
	}
	if in.GrantId != "" && !isGrantID(in.GrantId) {
		return nil, errorf("InvalidGrantIdException", "")
	}
	var out []Grant
	for _, g := range k.Grants {
		if (in.GrantId == "" || g.GrantId == in.GrantId) && (in.GranteePrincipal == "" || g.GranteePrincipal == in.GranteePrincipal) && (in.GranteeServicePrincipal == "" || g.GranteeServicePrincipal == in.GranteeServicePrincipal) {
			out = append(out, *g)
		}
	}
	return s.grantPage(out, in.Limit, in.Marker)
}

func (s *Service) listRetirableGrants(c *core.Ctx, in *struct {
	RetiringPrincipal, Marker string
	Limit                     int
}) (any, error) {
	if in.RetiringPrincipal == "" {
		return nil, errorf("ValidationException", "RetiringPrincipal is required.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Grant
	for _, id := range core.SortedKeys(s.st.Keys) {
		if !strings.HasPrefix(id, c.Account+"/"+c.Region+"/") {
			continue
		}
		for _, g := range s.st.Keys[id].Grants {
			if g.RetiringPrincipal == in.RetiringPrincipal {
				out = append(out, *g)
			}
		}
	}
	return s.grantPage(out, in.Limit, in.Marker)
}

// removeGrant deletes one grant; lock held.
func removeGrant(k *Key, id string) bool {
	n := len(k.Grants)
	k.Grants = slices.DeleteFunc(k.Grants, func(g *Grant) bool { return g.GrantId == id })
	return len(k.Grants) < n
}

func (s *Service) revokeGrant(c *core.Ctx, in *struct {
	KeyId, GrantId string
	DryRun         bool
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k, err := s.key(c, in.KeyId)
	if err != nil {
		return nil, err
	}
	if !isGrantID(in.GrantId) {
		return nil, errorf("InvalidGrantIdException", "")
	}
	if !slices.ContainsFunc(k.Grants, func(g *Grant) bool { return g.GrantId == in.GrantId }) {
		return nil, errorf("NotFoundException", "Grant ID %s not found", in.GrantId)
	}
	if in.DryRun {
		return nil, errorf("DryRunOperationException", "The request would have succeeded, but the DryRun option is set.")
	}
	removeGrant(k, in.GrantId)
	return nil, nil
}

func (s *Service) retireGrant(c *core.Ctx, in *struct {
	GrantToken, KeyId, GrantId string
	DryRun                     bool
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var k *Key
	id := in.GrantId
	if in.GrantToken != "" {
		raw, err := base64.StdEncoding.DecodeString(in.GrantToken)
		keyID, gid, ok := strings.Cut(string(raw), "/")
		if err != nil || !ok {
			return nil, errorf("InvalidGrantTokenException", "")
		}
		id = gid
		k = s.st.Keys[c.Account+"/"+c.Region+"/"+keyID]
		if k == nil || !slices.ContainsFunc(k.Grants, func(g *Grant) bool { return g.GrantId == id }) {
			return nil, errorf("InvalidGrantTokenException", "")
		}
	} else {
		if !strings.HasPrefix(in.KeyId, "arn:") {
			return nil, errorf("NotFoundException", "Invalid arn %s", in.KeyId)
		}
		var err error
		if k, err = s.key(c, in.KeyId); err != nil {
			return nil, err
		}
		if !slices.ContainsFunc(k.Grants, func(g *Grant) bool { return g.GrantId == id }) {
			return nil, errorf("AccessDeniedException", "User: %s is not authorized to perform: kms:RetireGrant on this resource because the resource does not exist in this Region, no resource-based policies allow access, or a resource-based policy explicitly denies access", c.Principal)
		}
	}
	if in.DryRun {
		return nil, errorf("DryRunOperationException", "The request would have succeeded, but the DryRun option is set.")
	}
	removeGrant(k, id)
	return nil, nil
}
