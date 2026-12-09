package kms

import (
	"crypto/mlkem"
	"encoding/asn1"

	"github.com/nrndev/pogi/internal/core"
)

// ML-KEM keys (key encapsulation) use the standard library's real ML-KEM.
// The key material is the 64-byte decapsulation seed. The standard library
// has ML-KEM-768 and ML-KEM-1024 only, so ML_KEM_512 is refused.

var kemUse = []string{"ENCAPSULATE_DECAPSULATE"}

// kemSeed makes a new ML-KEM decapsulation seed.
func kemSeed(spec string) ([]byte, error) {
	if spec == "ML_KEM_1024" {
		k, err := mlkem.GenerateKey1024()
		if err != nil {
			return nil, err
		}
		return k.Bytes(), nil
	}
	k, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, err
	}
	return k.Bytes(), nil
}

// kemKey rebuilds the key's decapsulation key and returns functions for it.
func (k *Key) kem() (encapsulate func() (secret, ct []byte), decapsulate func(ct []byte) ([]byte, error), pub []byte, ctLen int) {
	seed := k.Material[len(k.Material)-1]
	if k.Meta.KeySpec == "ML_KEM_1024" {
		dk, _ := mlkem.NewDecapsulationKey1024(seed)
		ek := dk.EncapsulationKey()
		return ek.Encapsulate, dk.Decapsulate, ek.Bytes(), mlkem.CiphertextSize1024
	}
	dk, _ := mlkem.NewDecapsulationKey768(seed)
	ek := dk.EncapsulationKey()
	return ek.Encapsulate, dk.Decapsulate, ek.Bytes(), mlkem.CiphertextSize768
}

// kemPublicDER is the SubjectPublicKeyInfo of an ML-KEM encapsulation key.
func kemPublicDER(spec string, ek []byte) []byte {
	oid := asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 2}
	if spec == "ML_KEM_1024" {
		oid[8] = 3
	}
	der, _ := asn1.Marshal(struct {
		Algo      struct{ Algorithm asn1.ObjectIdentifier }
		PublicKey asn1.BitString
	}{struct{ Algorithm asn1.ObjectIdentifier }{oid}, asn1.BitString{Bytes: ek, BitLength: 8 * len(ek)}})
	return der
}

// encapsulate serves Encapsulate and Decapsulate.
func (s *Service) encapsulate(c *core.Ctx, in *struct {
	KeyId, EncapsulationAlgorithm string
	SharedSecretCiphertextBlob    []byte
	GrantTokens                   []string
	DryRun                        bool
}) (any, error) {
	if err := checkTokens(in.GrantTokens); err != nil {
		return nil, err
	}
	if in.EncapsulationAlgorithm != "ML_KEM" {
		return nil, errorf("ValidationException", "1 validation error detected: Value '%s' at 'encapsulationAlgorithm' failed to satisfy constraint: Member must satisfy enum value set: [ML_KEM]", in.EncapsulationAlgorithm)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	k, err := s.cryptoKey(c, in.KeyId, "ENCAPSULATE_DECAPSULATE")
	if err != nil {
		return nil, err
	}
	enc, dec, _, ctLen := k.kem()
	if c.Op == "Decapsulate" && len(in.SharedSecretCiphertextBlob) != ctLen {
		return nil, errorf("InvalidCiphertextException", "SharedSecretCiphertextBlob length mismatch for %s KeySpec: expected %d bytes, got %d bytes.", k.Meta.KeySpec, ctLen, len(in.SharedSecretCiphertextBlob))
	}
	if in.DryRun {
		return nil, dryRunErr()
	}
	out := map[string]any{"KeyId": k.Meta.Arn, "EncapsulationAlgorithm": "ML_KEM"}
	if c.Op == "Encapsulate" {
		out["SharedSecret"], out["SharedSecretCiphertextBlob"] = enc()
		return out, nil
	}
	secret, err := dec(in.SharedSecretCiphertextBlob) // a wrong key gives another secret (implicit rejection), as in ML-KEM
	if err != nil {
		return nil, errorf("InvalidCiphertextException", "")
	}
	out["SharedSecret"] = secret
	return out, nil
}
