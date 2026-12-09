package kms

import (
	"crypto"
	"crypto/aes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"slices"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// Imported key material (Origin EXTERNAL). GetParametersForImport makes a
// real RSA wrapping key pair and a token; ImportKeyMaterial unwraps the
// caller's material with the private half, so only material wrapped with the
// returned public key is accepted.

// importParams is what GetParametersForImport handed out; it stays until it expires.
type importParams struct {
	Token   []byte
	WrapAlg string
	Priv    []byte // PKCS #8 RSA wrapping key
	ValidTo core.Time
}

func originError(k *Key) error {
	return errorf("UnsupportedOperationException", "%s origin is %s which is not valid for this operation.", k.Meta.Arn, k.Meta.Origin)
}

func pendingImport(k *Key) error {
	return errorf("KMSInvalidStateException", "%s is pending import.", k.Meta.Arn)
}

// externalKey resolves an EXTERNAL-origin key that is not scheduled for deletion; lock held.
func (s *Service) externalKey(c *core.Ctx, id string) (*Key, error) {
	k, err := s.key(c, id)
	if err != nil {
		return nil, err
	}
	if k.Meta.Origin != "EXTERNAL" {
		return nil, originError(k)
	}
	return k, notPending(k)
}

var wrappingAlgs = []string{"RSAES_OAEP_SHA_1", "RSAES_OAEP_SHA_256", "RSA_AES_KEY_WRAP_SHA_1", "RSA_AES_KEY_WRAP_SHA_256", "RSAES_PKCS1_V1_5"}

func (s *Service) getParametersForImport(c *core.Ctx, in *struct{ KeyId, WrappingAlgorithm, WrappingKeySpec string }) (any, error) {
	bits := map[string]int{"RSA_2048": 2048, "RSA_3072": 3072, "RSA_4096": 4096}[in.WrappingKeySpec]
	switch {
	case !contains(wrappingAlgs[:4], in.WrappingAlgorithm):
		return nil, errorf("ValidationException", "1 validation error detected: Value '%s' at 'wrappingAlgorithm' failed to satisfy constraint: Member must satisfy enum value set: %v", in.WrappingAlgorithm, wrappingAlgs[:4])
	case bits == 0:
		return nil, errorf("ValidationException", "1 validation error detected: Value '%s' at 'wrappingKeySpec' failed to satisfy constraint: Member must satisfy enum value set: [RSA_2048, RSA_3072, RSA_4096]", in.WrappingKeySpec)
	}
	priv, err := rsa.GenerateKey(rand.Reader, bits) // outside the lock: slow
	if err != nil {
		return nil, err
	}
	der, _ := privDER(priv)
	pub, _ := pubDER(&priv.PublicKey)
	s.mu.Lock()
	defer s.mu.Unlock()
	k, err := s.externalKey(c, in.KeyId)
	if err != nil {
		return nil, err
	}
	p := &importParams{WrapAlg: in.WrappingAlgorithm, Token: random(256), Priv: der, ValidTo: core.Time(time.Now().UTC().Add(24 * time.Hour))}
	k.Imports = append(slices.DeleteFunc(k.Imports, func(o *importParams) bool { return time.Now().After(time.Time(o.ValidTo)) }), p)
	return map[string]any{"KeyId": k.Meta.Arn, "ImportToken": p.Token, "PublicKey": pub, "ParametersValidTo": p.ValidTo}, nil
}

func contains(l []string, v string) bool {
	for _, x := range l {
		if x == v {
			return true
		}
	}
	return false
}

// unwrap opens key material wrapped with an RSAES_OAEP or RSA_AES_KEY_WRAP algorithm.
func unwrap(priv *rsa.PrivateKey, alg string, blob []byte) ([]byte, error) {
	h := crypto.SHA256
	if alg == "RSAES_OAEP_SHA_1" || alg == "RSA_AES_KEY_WRAP_SHA_1" {
		h = crypto.SHA1
	}
	if alg == "RSAES_OAEP_SHA_1" || alg == "RSAES_OAEP_SHA_256" {
		return rsa.DecryptOAEP(h.New(), nil, priv, blob, nil)
	}
	n := priv.Size()
	if len(blob) <= n {
		return nil, errCiphertext
	}
	aesKey, err := rsa.DecryptOAEP(h.New(), nil, priv, blob[:n], nil)
	if err != nil {
		return nil, err
	}
	return kwpUnwrap(aesKey, blob[n:])
}

// kwpUnwrap is AES Key Wrap with Padding (RFC 5649) unwrapping.
func kwpUnwrap(key, c []byte) ([]byte, error) {
	b, err := aes.NewCipher(key)
	if err != nil || len(c) < 16 || len(c)%8 != 0 {
		return nil, errCiphertext
	}
	n := len(c)/8 - 1
	var a [8]byte
	var r []byte
	if n == 1 {
		var out [16]byte
		b.Decrypt(out[:], c)
		copy(a[:], out[:8])
		r = append(r, out[8:]...)
	} else {
		copy(a[:], c[:8])
		r = append(r, c[8:]...)
		for j := 5; j >= 0; j-- {
			for i := n; i >= 1; i-- {
				t := uint64(n*j + i)
				x := binary.BigEndian.Uint64(a[:]) ^ t
				var in, out [16]byte
				binary.BigEndian.PutUint64(in[:], x)
				copy(in[8:], r[(i-1)*8:i*8])
				b.Decrypt(out[:], in[:])
				copy(a[:], out[:8])
				copy(r[(i-1)*8:], out[8:])
			}
		}
	}
	mli := int(binary.BigEndian.Uint32(a[4:]))
	if a[0] != 0xA6 || a[1] != 0x59 || a[2] != 0x59 || a[3] != 0xA6 || mli <= 8*(n-1) || mli > 8*n {
		return nil, errCiphertext
	}
	for _, v := range r[mli:] {
		if v != 0 {
			return nil, errCiphertext
		}
	}
	return r[:mli], nil
}

func (s *Service) importKeyMaterial(c *core.Ctx, in *struct {
	KeyId, ExpirationModel string
	ImportToken            []byte
	EncryptedKeyMaterial   []byte
	ValidTo                *core.Time
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k, err := s.externalKey(c, in.KeyId)
	if err != nil {
		return nil, err
	}
	model := in.ExpirationModel
	if model == "" {
		model = "KEY_MATERIAL_EXPIRES"
	}
	switch {
	case model != "KEY_MATERIAL_EXPIRES" && model != "KEY_MATERIAL_DOES_NOT_EXPIRE":
		return nil, errorf("ValidationException", "1 validation error detected: Value '%s' at 'expirationModel' failed to satisfy constraint: Member must satisfy enum value set: [KEY_MATERIAL_EXPIRES, KEY_MATERIAL_DOES_NOT_EXPIRE]", model)
	case model == "KEY_MATERIAL_EXPIRES" && in.ValidTo == nil:
		return nil, errorf("ValidationException", "A ValidTo timestamp is required when ExpirationModel is KEY_MATERIAL_EXPIRES.")
	case model == "KEY_MATERIAL_DOES_NOT_EXPIRE" && in.ValidTo != nil:
		return nil, errorf("ValidationException", "ValidTo must not be specified when ExpirationModel is KEY_MATERIAL_DOES_NOT_EXPIRE.")
	case in.ValidTo != nil && !time.Time(*in.ValidTo).After(time.Now()):
		return nil, errorf("ValidationException", "ValidTo must be in the future")
	}
	i := slices.IndexFunc(k.Imports, func(o *importParams) bool {
		return len(in.ImportToken) > 0 && string(o.Token) == string(in.ImportToken)
	})
	if i < 0 {
		return nil, errorf("InvalidImportTokenException", "")
	}
	p := k.Imports[i]
	if time.Now().After(time.Time(p.ValidTo)) {
		return nil, errorf("ExpiredImportTokenException", "")
	}
	wrap, _ := parsePriv(p.Priv)
	m, err := unwrap(wrap.(*rsa.PrivateKey), p.WrapAlg, in.EncryptedKeyMaterial)
	if err != nil {
		return nil, errorf("InvalidCiphertextException", "")
	}
	if err := checkMaterial(k.Meta.KeySpec, m); err != nil {
		return nil, err
	}
	sum := sha256.Sum256(m)
	id := hex.EncodeToString(sum[:])
	// a key keeps the identity of the first material it was given: only that material can be imported again
	if k.ImportedID != "" && k.ImportedID != id {
		return nil, errorf("IncorrectKeyMaterialException", "Imported key material does not have the expected identifier (%s).", k.ImportedID)
	}
	if len(k.Material) == 0 {
		k.Material = [][]byte{m}
	} else {
		k.Material[0] = m
	}
	k.ImportedID = id
	k.Meta.KeyState, k.Meta.Enabled, k.Meta.ExpirationModel, k.Meta.ValidTo = "Enabled", true, model, in.ValidTo
	return map[string]any{"KeyId": k.Meta.Arn, "KeyMaterialId": id}, nil
}

// checkMaterial checks that imported bytes can be key material of the key spec.
func checkMaterial(keySpec string, m []byte) error {
	bad := errorf("IncorrectKeyMaterialException", "The key material is not valid for key spec %s.", keySpec)
	switch {
	case keySpec == "SYMMETRIC_DEFAULT":
		if len(m) != 32 {
			return bad
		}
	case len(keySpec) > 4 && keySpec[:4] == "HMAC":
		if len(m) < 28 || len(m) > 128 {
			return bad
		}
	default:
		priv, err := parsePriv(m)
		if err != nil {
			return bad
		}
		if _, isRSA := priv.(*rsa.PrivateKey); isRSA != (len(keySpec) > 3 && keySpec[:3] == "RSA") {
			return bad
		}
	}
	return nil
}

func (s *Service) deleteImportedKeyMaterial(c *core.Ctx, in *keyInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k, err := s.externalKey(c, in.KeyId)
	if err != nil {
		return nil, err
	}
	if len(k.Material) == 0 || len(k.Material[0]) == 0 { // nothing to delete: AWS answers with a null id
		return map[string]any{"KeyId": k.Meta.Arn, "KeyMaterialId": nilIfEmpty(k.ImportedID)}, nil
	}
	k.Material[0] = nil
	k.Meta.KeyState, k.Meta.Enabled, k.Meta.ValidTo, k.Meta.ExpirationModel = "PendingImport", false, nil, ""
	return map[string]any{"KeyId": k.Meta.Arn, "KeyMaterialId": k.ImportedID}, nil
}

// expireImports drops imported material whose ValidTo has passed; lock held.
func (s *Service) expireImports() {
	for _, k := range s.st.Keys {
		if v := k.Meta.ValidTo; v != nil && time.Now().After(time.Time(*v)) && len(k.Material) > 0 {
			k.Material[0] = nil
			k.Meta.KeyState, k.Meta.Enabled, k.Meta.ValidTo, k.Meta.ExpirationModel = "PendingImport", false, nil, ""
		}
	}
}

func nilIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}
