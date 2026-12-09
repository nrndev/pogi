package kms_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	kmssvc "github.com/nrndev/pogi/internal/aws/kms"
	"github.com/nrndev/pogi/internal/awstest"
	"github.com/nrndev/pogi/internal/core"
)

// Grants are created (named ones once), listed in AWS order, retired by token and revoked.
func TestGrants(t *testing.T) {
	ctx := context.Background()
	_, c := serve(t)
	key := must[*kms.CreateKeyOutput](t)(c.CreateKey(ctx, &kms.CreateKeyInput{})).KeyMetadata
	in := &kms.CreateGrantInput{KeyId: key.KeyId, GranteePrincipal: aws.String("arn:aws:iam::000000000000:role/r"), RetiringPrincipal: aws.String("arn:aws:iam::000000000000:role/ret"),
		Operations: []types.GrantOperation{"Encrypt", "Decrypt"}, Name: aws.String("n")}
	g1 := must[*kms.CreateGrantOutput](t)(c.CreateGrant(ctx, in))
	g2 := must[*kms.CreateGrantOutput](t)(c.CreateGrant(ctx, in))
	if *g1.GrantId != *g2.GrantId {
		t.Fatal("a repeated named grant must return the first one")
	}
	l := must[*kms.ListGrantsOutput](t)(c.ListGrants(ctx, &kms.ListGrantsInput{KeyId: key.KeyId}))
	if len(l.Grants) != 1 || l.Grants[0].Operations[0] != "Decrypt" {
		t.Fatalf("grants = %+v", l.Grants)
	}
	if r := must[*kms.ListRetirableGrantsOutput](t)(c.ListRetirableGrants(ctx, &kms.ListRetirableGrantsInput{RetiringPrincipal: in.RetiringPrincipal})); len(r.Grants) != 1 {
		t.Fatal("retirable grants =", r.Grants)
	}
	if _, err := c.RevokeGrant(ctx, &kms.RevokeGrantInput{KeyId: key.KeyId, GrantId: aws.String("nope")}); code(err) != "InvalidGrantIdException" {
		t.Fatal("bad id:", err)
	}
	if _, err := c.RetireGrant(ctx, &kms.RetireGrantInput{GrantToken: g1.GrantToken}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.RevokeGrant(ctx, &kms.RevokeGrantInput{KeyId: key.KeyId, GrantId: g1.GrantId}); code(err) != "NotFoundException" {
		t.Fatal("revoke after retire:", err)
	}
	if _, err := c.ListKeys(ctx, &kms.ListKeysInput{Marker: aws.String("junk")}); code(err) != "InvalidMarkerException" {
		t.Fatal("marker:", err)
	}
}

// Imported key material is unwrapped with the key pair GetParametersForImport made.
func TestImportKeyMaterial(t *testing.T) {
	ctx := context.Background()
	_, c := serve(t)
	key := must[*kms.CreateKeyOutput](t)(c.CreateKey(ctx, &kms.CreateKeyInput{Origin: types.OriginTypeExternal})).KeyMetadata
	if key.KeyState != types.KeyStatePendingImport || key.Enabled || key.CurrentKeyMaterialId != nil {
		t.Fatalf("metadata = %+v", key)
	}
	if _, err := c.Encrypt(ctx, &kms.EncryptInput{KeyId: key.KeyId, Plaintext: []byte("x")}); code(err) != "KMSInvalidStateException" {
		t.Fatal("encrypt while pending:", err)
	}
	p := must[*kms.GetParametersForImportOutput](t)(c.GetParametersForImport(ctx, &kms.GetParametersForImportInput{KeyId: key.KeyId,
		WrappingAlgorithm: types.AlgorithmSpecRsaesOaepSha256, WrappingKeySpec: types.WrappingKeySpecRsa2048}))
	pub := must[any](t)(x509.ParsePKIXPublicKey(p.PublicKey)).(*rsa.PublicKey)
	material := make([]byte, 32)
	rand.Read(material)
	wrapped := must[[]byte](t)(rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, material, nil))
	imp := &kms.ImportKeyMaterialInput{KeyId: key.KeyId, ImportToken: p.ImportToken, EncryptedKeyMaterial: wrapped, ExpirationModel: types.ExpirationModelTypeKeyMaterialDoesNotExpire}
	if _, err := c.ImportKeyMaterial(ctx, &kms.ImportKeyMaterialInput{KeyId: key.KeyId, ImportToken: p.ImportToken, EncryptedKeyMaterial: []byte("junk"), ExpirationModel: imp.ExpirationModel}); code(err) != "InvalidCiphertextException" {
		t.Fatal("junk:", err)
	}
	must[*kms.ImportKeyMaterialOutput](t)(c.ImportKeyMaterial(ctx, imp))
	enc := must[*kms.EncryptOutput](t)(c.Encrypt(ctx, &kms.EncryptInput{KeyId: key.KeyId, Plaintext: []byte("hello")}))
	if d := must[*kms.DecryptOutput](t)(c.Decrypt(ctx, &kms.DecryptInput{CiphertextBlob: enc.CiphertextBlob})); string(d.Plaintext) != "hello" {
		t.Fatal("round trip")
	}
	// other material cannot replace the first
	other := make([]byte, 32)
	rand.Read(other)
	w2 := must[[]byte](t)(rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, other, nil))
	if _, err := c.ImportKeyMaterial(ctx, &kms.ImportKeyMaterialInput{KeyId: key.KeyId, ImportToken: p.ImportToken, EncryptedKeyMaterial: w2, ExpirationModel: imp.ExpirationModel}); code(err) != "IncorrectKeyMaterialException" {
		t.Fatal("other material:", err)
	}
	must[*kms.DeleteImportedKeyMaterialOutput](t)(c.DeleteImportedKeyMaterial(ctx, &kms.DeleteImportedKeyMaterialInput{KeyId: key.KeyId}))
	if _, err := c.Decrypt(ctx, &kms.DecryptInput{CiphertextBlob: enc.CiphertextBlob}); code(err) != "KMSInvalidStateException" {
		t.Fatal("decrypt after delete:", err)
	}
	must[*kms.ImportKeyMaterialOutput](t)(c.ImportKeyMaterial(ctx, imp))
	if d := must[*kms.DecryptOutput](t)(c.Decrypt(ctx, &kms.DecryptInput{CiphertextBlob: enc.CiphertextBlob})); string(d.Plaintext) != "hello" {
		t.Fatal("decrypt after reimport")
	}
}

// ECDH agrees with the other side's computation; DryRun is refused after the checks pass.
func TestKeyAgreement(t *testing.T) {
	ctx := context.Background()
	_, c := serve(t)
	key := must[*kms.CreateKeyOutput](t)(c.CreateKey(ctx, &kms.CreateKeyInput{KeySpec: types.KeySpecEccNistP256, KeyUsage: types.KeyUsageTypeKeyAgreement})).KeyMetadata
	peer := must[*ecdsa.PrivateKey](t)(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	peerDER := must[[]byte](t)(x509.MarshalPKIXPublicKey(&peer.PublicKey))
	d := must[*kms.DeriveSharedSecretOutput](t)(c.DeriveSharedSecret(ctx, &kms.DeriveSharedSecretInput{KeyId: key.KeyId, KeyAgreementAlgorithm: types.KeyAgreementAlgorithmSpecEcdh, PublicKey: peerDER}))
	pk := must[*kms.GetPublicKeyOutput](t)(c.GetPublicKey(ctx, &kms.GetPublicKeyInput{KeyId: key.KeyId}))
	mine := must[any](t)(x509.ParsePKIXPublicKey(pk.PublicKey)).(*ecdsa.PublicKey)
	pe, _ := peer.ECDH()
	me, _ := mine.ECDH()
	want := must[[]byte](t)(pe.ECDH(me))
	if !bytes.Equal(d.SharedSecret, want) {
		t.Fatal("shared secrets differ")
	}
	if _, err := c.DeriveSharedSecret(ctx, &kms.DeriveSharedSecretInput{KeyId: key.KeyId, KeyAgreementAlgorithm: types.KeyAgreementAlgorithmSpecEcdh, PublicKey: peerDER, DryRun: aws.Bool(true)}); code(err) != "DryRunOperationException" {
		t.Fatal("dry run:", err)
	}
}

// A policy nobody can update the key with is refused unless the check is bypassed; aws: tags are reserved.
func TestPolicyLockoutAndReservedTags(t *testing.T) {
	ctx := context.Background()
	_, c := serve(t)
	key := must[*kms.CreateKeyOutput](t)(c.CreateKey(ctx, &kms.CreateKeyInput{})).KeyMetadata
	lock := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::000000000000:root"},"Action":"kms:DescribeKey","Resource":"*"}]}`
	if _, err := c.PutKeyPolicy(ctx, &kms.PutKeyPolicyInput{KeyId: key.KeyId, Policy: aws.String(lock)}); code(err) != "MalformedPolicyDocumentException" {
		t.Fatal("lockout:", err)
	}
	if _, err := c.PutKeyPolicy(ctx, &kms.PutKeyPolicyInput{KeyId: key.KeyId, Policy: aws.String(lock), BypassPolicyLockoutSafetyCheck: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.TagResource(ctx, &kms.TagResourceInput{KeyId: key.KeyId, Tags: []types.Tag{{TagKey: aws.String("aws:x"), TagValue: aws.String("1")}}}); code(err) != "TagException" {
		t.Fatal("reserved tag:", err)
	}
	if _, err := c.DescribeKey(ctx, &kms.DescribeKeyInput{KeyId: aws.String("not-a-key-id")}); err == nil || !strings.Contains(err.Error(), "Invalid keyId 'not-a-key-id'") {
		t.Fatal("bad key id:", err)
	}
}

// A replica shares its primary's id and material; UpdatePrimaryRegion swaps the roles.
func TestMultiRegionKeys(t *testing.T) {
	ctx := context.Background()
	var svc *kmssvc.Service
	_, endpoint := core.ServeTest(t, func(h *core.Hub) core.Service { svc = kmssvc.New(h); return svc })
	cfg := awstest.Config(t, endpoint)
	east := kms.NewFromConfig(cfg)
	west := kms.NewFromConfig(cfg, func(o *kms.Options) { o.Region = "us-west-2" })
	p := must[*kms.CreateKeyOutput](t)(east.CreateKey(ctx, &kms.CreateKeyInput{MultiRegion: aws.Bool(true)})).KeyMetadata
	if !strings.HasPrefix(*p.KeyId, "mrk-") || len(*p.KeyId) != 36 || p.MultiRegionConfiguration.MultiRegionKeyType != types.MultiRegionKeyTypePrimary {
		t.Fatalf("primary = %+v", p)
	}
	if _, err := east.ReplicateKey(ctx, &kms.ReplicateKeyInput{KeyId: p.KeyId, ReplicaRegion: aws.String("us-west-2")}); err != nil {
		t.Fatal(err)
	}
	if _, err := east.ReplicateKey(ctx, &kms.ReplicateKeyInput{KeyId: p.KeyId, ReplicaRegion: aws.String("us-west-2")}); code(err) != "AlreadyExistsException" {
		t.Fatal("second replica:", err)
	}
	enc := must[*kms.EncryptOutput](t)(east.Encrypt(ctx, &kms.EncryptInput{KeyId: p.KeyId, Plaintext: []byte("across")}))
	if d := must[*kms.DecryptOutput](t)(west.Decrypt(ctx, &kms.DecryptInput{CiphertextBlob: enc.CiphertextBlob})); string(d.Plaintext) != "across" {
		t.Fatal("the replica must decrypt the primary's ciphertext")
	}
	r := must[*kms.DescribeKeyOutput](t)(west.DescribeKey(ctx, &kms.DescribeKeyInput{KeyId: p.KeyId})).KeyMetadata
	if r.MultiRegionConfiguration.MultiRegionKeyType != types.MultiRegionKeyTypeReplica || *r.MultiRegionConfiguration.PrimaryKey.Region != "us-east-1" {
		t.Fatalf("replica = %+v", r.MultiRegionConfiguration)
	}
	if _, err := west.UpdatePrimaryRegion(ctx, &kms.UpdatePrimaryRegionInput{KeyId: p.KeyId, PrimaryRegion: aws.String("us-west-2")}); code(err) != "KMSInvalidStateException" {
		t.Fatal("from the replica:", err)
	}
	must[*kms.UpdatePrimaryRegionOutput](t)(east.UpdatePrimaryRegion(ctx, &kms.UpdatePrimaryRegionInput{KeyId: p.KeyId, PrimaryRegion: aws.String("us-west-2")}))
	if r := must[*kms.DescribeKeyOutput](t)(west.DescribeKey(ctx, &kms.DescribeKeyInput{KeyId: p.KeyId})).KeyMetadata; r.MultiRegionConfiguration.MultiRegionKeyType != types.MultiRegionKeyTypePrimary {
		t.Fatal("the replica did not become primary")
	}
}
