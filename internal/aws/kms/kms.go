// Package kms emulates AWS KMS over JSON 1.1 with real stdlib cryptography:
// symmetric (AES-256-GCM), RSA, ECC and HMAC keys, aliases, key policies,
// tags, rotation and scheduled deletion. Key material lives in state, so
// ciphertexts stay decryptable across restarts and snapshots.
package kms

import (
	"cmp"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"hash"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/nrndev/pogi/internal/aws/iam"
	"github.com/nrndev/pogi/internal/core"
)

// Service is the KMS emulator.
type Service struct {
	hub *core.Hub
	rpc *core.RPC
	mu  sync.Mutex
	st  state
}

type state struct {
	Keys    map[string]*Key   `json:"keys"`    // account/region/key id
	Aliases map[string]*Alias `json:"aliases"` // account/region/alias name
}

// Key is a KMS key. Material keeps every generation of key material (AES or
// HMAC bytes, or a PKCS#8 private key): the last one is current, older ones
// still decrypt after a rotation.
type Key struct {
	Meta           KeyMetadata     `json:"metadata"`
	Region         string          `json:"region"`
	Policy         string          `json:"policy"`
	Tags           []Tag           `json:"tags,omitempty"`
	Material       [][]byte        `json:"material"`
	Rotation       bool            `json:"rotation,omitempty"`
	RotationPeriod int             `json:"rotationPeriod,omitempty"`
	Rotations      []Rotation      `json:"rotations,omitempty"`
	MRKType        string          `json:"mrkType,omitempty"` // PRIMARY or REPLICA for a multi-Region key
	Usage          []Usage         `json:"usage,omitempty"`
	Grants         []*Grant        `json:"grants,omitempty"`
	Imports        []*importParams `json:"imports,omitempty"`
	ImportedID     string          `json:"importedId,omitempty"` // material id of the first import
}

// KeyMetadata is the DescribeKey shape.
type KeyMetadata struct {
	AWSAccountId                string
	KeyId                       string
	Arn                         string
	CreationDate                core.Time
	Enabled                     bool
	Description                 string
	KeyUsage                    string
	KeyState                    string
	DeletionDate                *core.Time `json:",omitempty"`
	Origin                      string
	KeyManager                  string
	CustomerMasterKeySpec       string
	KeySpec                     string
	EncryptionAlgorithms        []string  `json:",omitempty"`
	SigningAlgorithms           []string  `json:",omitempty"`
	MacAlgorithms               []string  `json:",omitempty"`
	KeyAgreementAlgorithms      []string  `json:",omitempty"`
	MultiRegionConfiguration    *mrConfig `json:",omitempty"` // filled by Service.metaOf, never stored
	EncapsulationAlgorithms     []string  `json:",omitempty"`
	MultiRegion                 bool
	PendingDeletionWindowInDays int        `json:",omitempty"`
	ExpirationModel             string     `json:",omitempty"`
	ValidTo                     *core.Time `json:",omitempty"`
	CurrentKeyMaterialId        string     `json:",omitempty"` // filled by Key.meta, never stored
}

// Usage is one use of a key in a cryptographic operation, kept for GetKeyLastUsage.
type Usage struct {
	Operation, KmsRequestId string
	Timestamp               core.Time
}

// Tag is a KMS tag.
type Tag struct{ TagKey, TagValue string }

// Rotation is one ListKeyRotations entry.
type Rotation struct {
	Gen          int // index of the material this rotation made
	KeyId        string
	RotationDate core.Time
	RotationType string
}

// Alias points a friendly name at a key id of the same account and region.
type Alias struct {
	AliasName, AliasArn, TargetKeyId string
	CreationDate, LastUpdatedDate    core.Time
}

// spec is what a key spec allows.
type spec struct{ usages, enc, sign, mac []string }

var agreeUse = []string{"SIGN_VERIFY", "KEY_AGREEMENT"}

var (
	rsaUse  = []string{"ENCRYPT_DECRYPT", "SIGN_VERIFY"}
	rsaEnc  = []string{"RSAES_OAEP_SHA_1", "RSAES_OAEP_SHA_256"}
	rsaSign = []string{"RSASSA_PKCS1_V1_5_SHA_256", "RSASSA_PKCS1_V1_5_SHA_384", "RSASSA_PKCS1_V1_5_SHA_512", "RSASSA_PSS_SHA_256", "RSASSA_PSS_SHA_384", "RSASSA_PSS_SHA_512"}
	signUse = []string{"SIGN_VERIFY"}
	macUse  = []string{"GENERATE_VERIFY_MAC"}
)

var specs = map[string]spec{
	"SYMMETRIC_DEFAULT":     {usages: []string{"ENCRYPT_DECRYPT"}, enc: []string{"SYMMETRIC_DEFAULT"}},
	"RSA_2048":              {usages: rsaUse, enc: rsaEnc, sign: rsaSign},
	"RSA_3072":              {usages: rsaUse, enc: rsaEnc, sign: rsaSign},
	"RSA_4096":              {usages: rsaUse, enc: rsaEnc, sign: rsaSign},
	"ECC_NIST_P256":         {usages: agreeUse, sign: []string{"ECDSA_SHA_256"}},
	"ECC_NIST_P384":         {usages: agreeUse, sign: []string{"ECDSA_SHA_384"}},
	"ECC_NIST_P521":         {usages: agreeUse, sign: []string{"ECDSA_SHA_512"}},
	"ECC_SECG_P256K1":       {usages: signUse, sign: []string{"ECDSA_SHA_256"}},
	"ECC_NIST_EDWARDS25519": {usages: signUse, sign: []string{"ED25519_SHA_512", "ED25519_PH_SHA_512"}},
	"ML_DSA_44":             {usages: signUse, sign: []string{"ML_DSA_SHAKE_256"}},
	"ML_DSA_65":             {usages: signUse, sign: []string{"ML_DSA_SHAKE_256"}},
	"ML_DSA_87":             {usages: signUse, sign: []string{"ML_DSA_SHAKE_256"}},
	"ML_KEM_768":            {usages: kemUse},
	"ML_KEM_1024":           {usages: kemUse},
	"HMAC_224":              {usages: macUse, mac: []string{"HMAC_SHA_224"}},
	"HMAC_256":              {usages: macUse, mac: []string{"HMAC_SHA_256"}},
	"HMAC_384":              {usages: macUse, mac: []string{"HMAC_SHA_384"}},
	"HMAC_512":              {usages: macUse, mac: []string{"HMAC_SHA_512"}},
}

// New creates the KMS service.
func New(h *core.Hub) *Service {
	s := &Service{hub: h}
	s.Reset()
	s.rpc = &core.RPC{JSONVersion: "1.1", Ops: map[string]core.Handler{
		"CreateKey":                           core.H(s.createKey),
		"DescribeKey":                         core.H(s.describeKey),
		"ListKeys":                            core.H(s.listKeys),
		"EnableKey":                           core.H(s.setEnabled),
		"DisableKey":                          core.H(s.setEnabled),
		"ScheduleKeyDeletion":                 core.H(s.scheduleKeyDeletion),
		"CancelKeyDeletion":                   core.H(s.cancelKeyDeletion),
		"DeriveSharedSecret":                  core.H(s.deriveSharedSecret),
		"GetKeyLastUsage":                     core.H(s.getKeyLastUsage),
		"ReplicateKey":                        core.H(s.replicateKey),
		"UpdatePrimaryRegion":                 core.H(s.updatePrimaryRegion),
		"Encapsulate":                         core.H(s.encapsulate),
		"Decapsulate":                         core.H(s.encapsulate),
		"UpdateKeyDescription":                core.H(s.updateKeyDescription),
		"GetKeyPolicy":                        core.H(s.keyPolicy),
		"PutKeyPolicy":                        core.H(s.keyPolicy),
		"ListKeyPolicies":                     core.H(s.keyPolicy),
		"EnableKeyRotation":                   core.H(s.rotation),
		"DisableKeyRotation":                  core.H(s.rotation),
		"GetKeyRotationStatus":                core.H(s.rotation),
		"RotateKeyOnDemand":                   core.H(s.rotation),
		"ListKeyRotations":                    core.H(s.listKeyRotations),
		"CreateAlias":                         core.H(s.alias),
		"UpdateAlias":                         core.H(s.alias),
		"DeleteAlias":                         core.H(s.alias),
		"ListAliases":                         core.H(s.listAliases),
		"TagResource":                         core.H(s.tags),
		"UntagResource":                       core.H(s.tags),
		"ListResourceTags":                    core.H(s.tags),
		"Encrypt":                             core.H(s.encrypt),
		"Decrypt":                             core.H(s.decrypt),
		"ReEncrypt":                           core.H(s.reEncrypt),
		"GenerateDataKey":                     core.H(s.generateDataKey),
		"GenerateDataKeyWithoutPlaintext":     core.H(s.generateDataKey),
		"GenerateDataKeyPair":                 core.H(s.generateDataKeyPair),
		"GenerateDataKeyPairWithoutPlaintext": core.H(s.generateDataKeyPair),
		"GenerateRandom":                      core.H(s.generateRandom),
		"Sign":                                core.H(s.sign),
		"Verify":                              core.H(s.sign),
		"GetPublicKey":                        core.H(s.getPublicKey),
		"GenerateMac":                         core.H(s.mac),
		"VerifyMac":                           core.H(s.mac),
		"CreateGrant":                         core.H(s.createGrant),
		"ListGrants":                          core.H(s.listGrants),
		"ListRetirableGrants":                 core.H(s.listRetirableGrants),
		"RevokeGrant":                         core.H(s.revokeGrant),
		"RetireGrant":                         core.H(s.retireGrant),
		"GetParametersForImport":              core.H(s.getParametersForImport),
		"ImportKeyMaterial":                   core.H(s.importKeyMaterial),
		"DeleteImportedKeyMaterial":           core.H(s.deleteImportedKeyMaterial),
	}}
	return s
}

func (s *Service) Info() core.Info {
	return core.Info{Name: "kms", Cloud: core.AWS, Title: "KMS", Targets: []string{"TrentService"}, Signing: []string{"kms"}, Protocol: "json"}
}

func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.sweep()
	s.mu.Unlock()
	s.rpc.ServeHTTP(w, r)
}

func (s *Service) Reset() {
	s.mu.Lock()
	s.st = state{Keys: map[string]*Key{}, Aliases: map[string]*Alias{}}
	s.mu.Unlock()
}

func (s *Service) Save() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return json.Marshal(s.st)
}

func (s *Service) Load(b []byte) error {
	var st state
	if err := json.Unmarshal(b, &st); err != nil {
		return err
	}
	if st.Keys == nil {
		st.Keys = map[string]*Key{}
	}
	if st.Aliases == nil {
		st.Aliases = map[string]*Alias{}
	}
	s.mu.Lock()
	s.st = st
	s.mu.Unlock()
	return nil
}

// sweep deletes keys (and their aliases) whose deletion date has passed;
// lock held. Runs per request, so idle costs nothing.
func (s *Service) sweep() {
	s.expireImports()
	for id, k := range s.st.Keys {
		if d := k.Meta.DeletionDate; d != nil && time.Now().After(time.Time(*d)) {
			delete(s.st.Keys, id)
			for name, a := range s.st.Aliases {
				if a.TargetKeyId == k.Meta.KeyId && strings.HasPrefix(name, k.Meta.AWSAccountId+"/"+k.Region+"/") {
					delete(s.st.Aliases, name)
				}
			}
		}
	}
}

// errorf builds a KMS client error; they are all HTTP 400.
func errorf(code, format string, a ...any) error { return core.Errorf(400, code, format, a...) }

func now() core.Time { return core.Time(time.Now().UTC()) }

func random(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

// generate makes fresh key material for a key spec.
func generate(spec string) ([]byte, error) {
	switch spec {
	case "SYMMETRIC_DEFAULT":
		return random(32), nil
	case "HMAC_224", "HMAC_256", "HMAC_384", "HMAC_512":
		bits, _ := strconv.Atoi(spec[5:])
		return random(bits / 8), nil
	}
	if strings.HasPrefix(spec, "ML_KEM") {
		return kemSeed(spec)
	}
	priv, err := generatePair(spec)
	if err != nil {
		return nil, err
	}
	return privDER(priv)
}

// generatePair makes an RSA, ECC, Ed25519 or ML-DSA key pair.
func generatePair(spec string) (crypto.Signer, error) {
	switch spec {
	case "RSA_2048", "RSA_3072", "RSA_4096":
		bits, _ := strconv.Atoi(spec[4:])
		return rsa.GenerateKey(rand.Reader, bits)
	case "ECC_NIST_P256":
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "ECC_NIST_P384":
		return ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case "ECC_NIST_P521":
		return ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	case "ECC_SECG_P256K1":
		k, err := secp256k1.GeneratePrivateKey()
		return k256{k}, err
	case "ECC_NIST_EDWARDS25519":
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		return priv, err
	case "ML_DSA_44":
		return mldsa.GenerateKey(mldsa.MLDSA44())
	case "ML_DSA_65":
		return mldsa.GenerateKey(mldsa.MLDSA65())
	case "ML_DSA_87":
		return mldsa.GenerateKey(mldsa.MLDSA87())
	}
	return nil, errorf("ValidationException", "1 validation error detected: Value '%s' at 'keySpec' failed to satisfy constraint: Member must satisfy enum value set", spec)
}

func defaultPolicy(account, region string) string {
	return `{"Version":"2012-10-17","Id":"key-default-1","Statement":[{"Sid":"Enable IAM User Permissions","Effect":"Allow","Principal":{"AWS":"` +
		core.GlobalARN("iam", region, account, "root") + `"},"Action":"kms:*","Resource":"*"}]}`
}

func newKey(account, region, keySpec, usage string) (*Key, error) {
	m, err := generate(keySpec)
	if err != nil {
		return nil, err
	}
	id, sp := core.UUID(), specs[keySpec]
	k := &Key{Region: region, Policy: defaultPolicy(account, region), Material: [][]byte{m}, Meta: KeyMetadata{
		AWSAccountId: account, KeyId: id, Arn: core.ARN("kms", region, account, "key/"+id), CreationDate: now(), Enabled: true,
		KeyUsage: usage, KeyState: "Enabled", Origin: "AWS_KMS", KeyManager: "CUSTOMER", CustomerMasterKeySpec: keySpec, KeySpec: keySpec,
	}}
	switch usage {
	case "ENCRYPT_DECRYPT":
		k.Meta.EncryptionAlgorithms = sp.enc
	case "SIGN_VERIFY":
		k.Meta.SigningAlgorithms = sp.sign
	case "GENERATE_VERIFY_MAC":
		k.Meta.MacAlgorithms = sp.mac
	case "KEY_AGREEMENT":
		k.Meta.KeyAgreementAlgorithms = []string{"ECDH"}
	case "ENCAPSULATE_DECAPSULATE":
		k.Meta.EncapsulationAlgorithms = []string{"ML_KEM"}
	}
	return k, nil
}

// key resolves a key id, key ARN, alias name or alias ARN; lock held. The
// AWS managed keys behind alias/aws/* appear on first use, like in AWS.
func (s *Service) key(c *core.Ctx, id string) (*Key, error) {
	account, region, ref := c.Account, c.Region, id
	if strings.HasPrefix(id, "arn:") {
		_, r, a, res, ok := core.ParseARN(id)
		if !ok || !strings.HasPrefix(res, "key/") && !strings.HasPrefix(res, "alias/") {
			return nil, errorf("NotFoundException", "Invalid arn %s", id)
		}
		if r != c.Region { // the region is named alone, as AWS does
			return nil, errorf("NotFoundException", "Invalid arn %s", r)
		}
		account, region, ref = a, r, strings.TrimPrefix(res, "key/")
	}
	if !strings.HasPrefix(ref, "alias/") && !keyIDForm.MatchString(ref) {
		return nil, errorf("NotFoundException", "Invalid keyId '%s'", id)
	}
	prefix := account + "/" + region + "/"
	if strings.HasPrefix(ref, "alias/") {
		al := s.st.Aliases[prefix+ref]
		if al == nil && managedName.MatchString(ref) {
			al = s.managedKey(account, region, ref)
		}
		if al == nil {
			return nil, errorf("NotFoundException", "Alias %s is not found.", core.ARN("kms", region, account, ref))
		}
		ref = al.TargetKeyId
	}
	if k := s.st.Keys[prefix+ref]; k != nil {
		return k, nil
	}
	return nil, errorf("NotFoundException", "Key '%s' does not exist", core.ARN("kms", region, account, "key/"+ref))
}

var keyIDForm = regexp.MustCompile(`^(mrk-[0-9a-f]{32}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$`)

// keyNoAlias is key for the operations that refuse alias names.
func (s *Service) keyNoAlias(c *core.Ctx, id string) (*Key, error) {
	if strings.HasPrefix(id, "alias/") || strings.Contains(id, ":alias/") {
		return nil, errorf("InvalidArnException", "Key Aliases are not supported for this operation.")
	}
	return s.key(c, id)
}

// managedName is the form of an AWS managed alias: lower case, like every real one.
var managedName = regexp.MustCompile(`^alias/aws/[a-z0-9-]+$`)

var managedCatalogue = []string{"dynamodb", "ebs", "lambda", "rds", "s3", "secretsmanager", "sns", "sqs", "ssm"}

// managedKey creates the AWS managed key behind alias/aws/<service>; lock held.
func (s *Service) managedKey(account, region, alias string) *Alias {
	k, _ := newKey(account, region, "SYMMETRIC_DEFAULT", "ENCRYPT_DECRYPT")
	k.Meta.KeyManager = "AWS"
	what := strings.TrimPrefix(alias, "alias/aws/") + " data"
	if what == "s3 data" {
		what = "S3 objects"
	}
	k.Meta.Description = "Default key that protects my " + what + " when no other key is defined"
	k.Rotation, k.RotationPeriod = true, 365
	s.st.Keys[account+"/"+region+"/"+k.Meta.KeyId] = k
	t := now()
	al := &Alias{AliasName: alias, AliasArn: core.ARN("kms", region, account, alias), TargetKeyId: k.Meta.KeyId, CreationDate: t, LastUpdatedDate: t}
	s.st.Aliases[account+"/"+region+"/"+alias] = al
	return al
}

// usable checks that a key's state allows cryptography.
func usable(k *Key) error {
	switch k.Meta.KeyState {
	case "Enabled":
		return nil
	case "Disabled":
		return errorf("DisabledException", "%s is disabled.", k.Meta.Arn)
	case "PendingImport":
		return pendingImport(k)
	}
	return errorf("KMSInvalidStateException", "%s is pending deletion.", k.Meta.Arn)
}

func notPending(k *Key) error {
	if k.Meta.KeyState == "PendingDeletion" {
		return errorf("KMSInvalidStateException", "%s is pending deletion.", k.Meta.Arn)
	}
	return nil
}

// cryptoKey resolves an enabled key with the given usage; lock held.
func (s *Service) cryptoKey(c *core.Ctx, id, usage string) (*Key, error) {
	k, err := s.key(c, id)
	if err != nil {
		return nil, err
	}
	if err := usable(k); err != nil {
		return nil, err
	}
	if k.Meta.KeyUsage != usage {
		return nil, errorf("InvalidKeyUsageException", "%s key usage is %s which is not valid for %s.", k.Meta.Arn, k.Meta.KeyUsage, c.Op)
	}
	// ponytail: counts a call that later fails on its input; keep the newest 20
	k.Usage = append(k.Usage[max(0, len(k.Usage)-19):], Usage{Operation: c.Op, KmsRequestId: c.RequestID, Timestamp: now()})
	return k, nil
}

func checkAlg(k *Key, alg string, supported []string) error {
	if !slices.Contains(supported, alg) {
		return errorf("InvalidKeyUsageException", "Algorithm %s is incompatible with key spec %s.", alg, k.Meta.KeySpec)
	}
	return nil
}

// materialID names one generation of a symmetric key's material: the SHA-256
// of the material in hex (AWS shows 64 hex characters).
func (k *Key) materialID(gen int) string {
	if len(k.Material[gen]) == 0 {
		return ""
	}
	sum := sha256.Sum256(k.Material[gen])
	return hex.EncodeToString(sum[:])
}

// meta is the DescribeKey shape; only symmetric keys carry CurrentKeyMaterialId.
func (k *Key) meta() KeyMetadata {
	m := k.Meta
	if m.KeySpec == "SYMMETRIC_DEFAULT" && len(k.Material) > 0 {
		m.CurrentKeyMaterialId = k.materialID(len(k.Material) - 1)
	}
	return m
}

// materialOf is the material id a symmetric ciphertext blob was sealed under ("" for other keys).
func (k *Key) materialOf(blob []byte) string {
	if k.Meta.KeySpec != "SYMMETRIC_DEFAULT" || len(blob) < hdr {
		return ""
	}
	if gen := int(binary.BigEndian.Uint32(blob[37:hdr])); gen < len(k.Material) {
		return k.materialID(gen)
	}
	return ""
}

// withOrigin adds KeyOrigin (and KeyMaterialId for symmetric keys) to a response.
func (k *Key) withOrigin(out map[string]any, blob []byte) map[string]any {
	out["KeyOrigin"] = k.Meta.Origin
	if id := k.materialOf(blob); id != "" {
		out["KeyMaterialId"] = id
	}
	return out
}

// signer parses the key's current private key.
func (k *Key) signer() crypto.Signer {
	priv, _ := parsePriv(k.Material[len(k.Material)-1])
	return priv
}

func gcm(key []byte) cipher.AEAD {
	b, _ := aes.NewCipher(key)
	g, _ := cipher.NewGCM(b)
	return g
}

func oaepHash(alg string) hash.Hash {
	if alg == "RSAES_OAEP_SHA_1" {
		return sha1.New()
	}
	return sha256.New()
}

// Symmetric ciphertext blobs are self-describing:
// 0x01 | key id (36) | material generation (uint32) | nonce (12) | AES-256-GCM sealed data.
// The header and the encryption context are authenticated as AAD.
const hdr = 1 + 36 + 4

func aad(header []byte, ctx map[string]string) []byte {
	b := slices.Clone(header)
	if len(ctx) > 0 {
		j, _ := json.Marshal(ctx) // sorted keys: a canonical form
		b = append(b, j...)
	}
	return b
}

var errIncorrectKey = errorf("IncorrectKeyException", "The key ID in the request does not identify a CMK that can perform this operation.")

var errCiphertext = errorf("InvalidCiphertextException", "")

// dryRunErr is what AWS answers when a DryRun request would have worked.
func dryRunErr() error {
	return errorf("DryRunOperationException", "The request would have succeeded, but the DryRun option is set.")
}

// checkTokens checks the GrantTokens limits AWS checks before anything else.
// Tokens are not needed (grants are not enforced apart from the key policy), but bad lists are refused.
func checkTokens(t []string) error {
	bad := func(msg string) error {
		return errorf("ValidationException", "1 validation error detected: Value '[%s]' at 'grantTokens' failed to satisfy constraint: %s", strings.Join(t, ", "), msg)
	}
	if len(t) > 10 {
		return bad("Member must have length less than or equal to 10")
	}
	for _, tok := range t {
		if tok == "" || len(tok) > 8192 {
			return bad("Member must satisfy constraint: [Member must have length less than or equal to 8192, Member must have length greater than or equal to 1]")
		}
	}
	return nil
}

func (k *Key) encrypt(pt []byte, alg string, ctx map[string]string) ([]byte, error) {
	if k.Meta.KeySpec == "SYMMETRIC_DEFAULT" {
		gen := len(k.Material) - 1
		blob := make([]byte, hdr, hdr+12+len(pt)+16)
		blob[0] = 1
		copy(blob[1:], k.Meta.KeyId)
		binary.BigEndian.PutUint32(blob[37:], uint32(gen))
		nonce := random(12)
		blob = append(blob, nonce...)
		return gcm(k.Material[gen]).Seal(blob, nonce, pt, aad(blob[:hdr], ctx)), nil
	}
	ct, err := rsa.EncryptOAEP(oaepHash(alg), rand.Reader, k.signer().Public().(*rsa.PublicKey), pt, nil)
	if err != nil {
		return nil, errorf("ValidationException", "Plaintext is too long for %s with %s.", k.Meta.KeySpec, alg)
	}
	return ct, nil
}

func (k *Key) decrypt(blob []byte, alg string, ctx map[string]string) ([]byte, error) {
	if k.Meta.KeySpec == "SYMMETRIC_DEFAULT" {
		if len(blob) < hdr+12+16 {
			return nil, errCiphertext
		}
		gen := int(binary.BigEndian.Uint32(blob[37:hdr]))
		if gen >= len(k.Material) {
			return nil, errCiphertext
		}
		pt, err := gcm(k.Material[gen]).Open(nil, blob[hdr:hdr+12], blob[hdr+12:], aad(blob[:hdr], ctx))
		if err != nil {
			return nil, errCiphertext
		}
		return pt, nil
	}
	pt, err := rsa.DecryptOAEP(oaepHash(alg), nil, k.signer().(*rsa.PrivateKey), blob, nil)
	if err != nil {
		return nil, errCiphertext
	}
	return pt, nil
}

// open finds the key of a ciphertext and decrypts it; lock held. Symmetric
// blobs name their key; asymmetric ciphertexts need KeyId.
func (s *Service) open(c *core.Ctx, blob []byte, keyID, alg string, ctx map[string]string) (*Key, string, []byte, error) {
	id := ""
	if len(blob) > hdr && blob[0] == 1 {
		id = string(blob[1:37])
	}
	if keyID == "" {
		if id == "" || strings.ContainsAny(id, "/:") {
			return nil, "", nil, errCiphertext
		}
		keyID = id
	}
	if id != "" && keyID != id && !strings.HasPrefix(keyID, "alias/") && !strings.Contains(keyID, ":alias/") {
		// a symmetric blob names its key: a KeyId that is another key, or none, is the wrong key
		if k, err := s.key(c, keyID); err != nil || k.Meta.KeyId != id {
			return nil, "", nil, errIncorrectKey
		}
	}
	k, err := s.cryptoKey(c, keyID, "ENCRYPT_DECRYPT")
	if err != nil {
		return nil, "", nil, err
	}
	alg = cmp.Or(alg, "SYMMETRIC_DEFAULT")
	if err := checkAlg(k, alg, k.Meta.EncryptionAlgorithms); err != nil {
		return nil, "", nil, err
	}
	if k.Meta.KeySpec == "SYMMETRIC_DEFAULT" && id != k.Meta.KeyId {
		if id == "" {
			return nil, "", nil, errCiphertext
		}
		return nil, "", nil, errIncorrectKey
	}
	pt, err := k.decrypt(blob, alg, ctx)
	return k, alg, pt, err
}

// ---- key management ----

func (s *Service) createKey(c *core.Ctx, in *struct {
	Policy, Description, KeyUsage, KeySpec, CustomerMasterKeySpec, Origin string
	BypassPolicyLockoutSafetyCheck                                        bool
	Tags                                                                  []Tag
	MultiRegion                                                           bool
}) (any, error) {
	keySpec := cmp.Or(in.KeySpec, in.CustomerMasterKeySpec, "SYMMETRIC_DEFAULT")
	usage := cmp.Or(in.KeyUsage, "ENCRYPT_DECRYPT")
	sp, ok := specs[keySpec]
	switch {
	case keySpec == "ML_KEM_512":
		return nil, errorf("UnsupportedOperationException", "pogi does not support KeySpec ML_KEM_512 (the Go standard library has ML-KEM-768 and ML-KEM-1024).")
	case keySpec == "SM2":
		return nil, errorf("UnsupportedOperationException", "KeySpec SM2 is not supported in this Region.")
	case !ok:
		return nil, errorf("ValidationException", "1 validation error detected: Value '%s' at 'keySpec' failed to satisfy constraint: Member must satisfy enum value set", keySpec)
	case !slices.Contains(sp.usages, usage):
		return nil, errorf("ValidationException", "KeyUsage %s is not compatible with KeySpec %s", usage, keySpec)
	case in.Origin != "" && in.Origin != "AWS_KMS" && in.Origin != "EXTERNAL":
		return nil, errorf("UnsupportedOperationException", "pogi only supports Origin AWS_KMS.")
	case in.Policy != "" && !json.Valid([]byte(in.Policy)):
		return nil, errorf("MalformedPolicyDocumentException", "")
	case in.Policy != "" && !in.BypassPolicyLockoutSafetyCheck && iam.CheckResourcePolicy(in.Policy) == nil && !allowsPolicyUpdates(in.Policy):
		return nil, errorf("MalformedPolicyDocumentException", "The new key policy will not allow you to update the key policy in the future.")
	case in.Policy != "" && iam.CheckResourcePolicy(in.Policy) != nil:
		return nil, errorf("MalformedPolicyDocumentException", "%v", iam.CheckResourcePolicy(in.Policy))
	case in.Policy != "" && !s.principalsExist(in.Policy):
		return nil, errorf("MalformedPolicyDocumentException", "Policy contains a statement with one or more invalid principals.")
	}
	k, err := newKey(c.Account, c.Region, keySpec, usage) // outside the lock: RSA generation is slow
	if err != nil {
		return nil, err
	}
	k.Meta.Description, k.Tags = in.Description, in.Tags
	if in.MultiRegion { // the id of a multi-Region key starts with mrk- and keeps the 36 characters of a UUID
		k.Meta.MultiRegion, k.MRKType = true, "PRIMARY"
		k.Meta.KeyId = "mrk-" + strings.ReplaceAll(k.Meta.KeyId, "-", "")
		k.Meta.Arn = core.ARN("kms", c.Region, c.Account, "key/"+k.Meta.KeyId)
	}
	if in.Origin == "EXTERNAL" { // no material until ImportKeyMaterial
		k.Meta.Origin, k.Meta.KeyState, k.Meta.Enabled, k.Material = "EXTERNAL", "PendingImport", false, nil
	}
	if in.Policy != "" {
		k.Policy = in.Policy
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.st.Keys[c.Account+"/"+c.Region+"/"+k.Meta.KeyId] = k
	return map[string]any{"KeyMetadata": s.metaOf(k)}, nil
}

type keyInput struct {
	KeyId, Description, Marker string
	Limit                      int
}

func (s *Service) describeKey(c *core.Ctx, in *keyInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k, err := s.key(c, in.KeyId)
	if err != nil {
		return nil, err
	}
	return map[string]any{"KeyMetadata": s.metaOf(k)}, nil
}

// page returns one page of items after an offset Marker (a number we issued).
func page[T any](key string, items []T, limit int, marker string) (map[string]any, error) {
	if limit < 0 || limit > 1000 {
		return nil, errorf("ValidationException", "1 validation error detected: Value '%d' at 'limit' failed to satisfy constraint: Member must have value %s", limit,
			map[bool]string{true: "greater than or equal to 1", false: "less than or equal to 1000"}[limit < 0])
	}
	start := 0
	if marker != "" {
		n, err := strconv.Atoi(marker)
		if err != nil || n < 0 {
			return nil, errorf("InvalidMarkerException", "")
		}
		n = min(n, len(items)) // past the end: the list shrank since pogi issued the token
		start = n
	}
	if limit == 0 {
		limit = 100
	}
	end := min(start+limit, len(items))
	out := map[string]any{key: append([]T{}, items[start:end]...), "Truncated": end < len(items)}
	if end < len(items) {
		out["NextMarker"] = strconv.Itoa(end)
	}
	return out, nil
}

func (s *Service) listKeys(c *core.Ctx, in *keyInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	type entry struct{ KeyId, KeyArn string }
	var out []entry
	for _, id := range core.SortedKeys(s.st.Keys) {
		if k := s.st.Keys[id]; strings.HasPrefix(id, c.Account+"/"+c.Region+"/") {
			out = append(out, entry{k.Meta.KeyId, k.Meta.Arn})
		}
	}
	return page("Keys", out, in.Limit, in.Marker)
}

func (s *Service) setEnabled(c *core.Ctx, in *keyInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k, err := s.key(c, in.KeyId)
	if err != nil {
		return nil, err
	}
	if err := notPending(k); err != nil {
		return nil, err
	}
	k.Meta.Enabled = c.Op == "EnableKey"
	k.Meta.KeyState = map[bool]string{true: "Enabled", false: "Disabled"}[k.Meta.Enabled]
	return nil, nil
}

func (s *Service) scheduleKeyDeletion(c *core.Ctx, in *struct {
	KeyId               string
	PendingWindowInDays int
}) (any, error) {
	days := cmp.Or(in.PendingWindowInDays, 30)
	if days < 7 || days > 30 {
		return nil, errorf("ValidationException", "PendingWindowInDays must be between 7 and 30.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	k, err := s.key(c, in.KeyId)
	if err != nil {
		return nil, err
	}
	if err := notPending(k); err != nil {
		return nil, err
	}
	at := core.Time(time.Now().UTC().AddDate(0, 0, days))
	k.Meta.KeyState, k.Meta.Enabled, k.Meta.DeletionDate, k.Meta.PendingDeletionWindowInDays = "PendingDeletion", false, &at, days
	return map[string]any{"KeyId": k.Meta.Arn, "DeletionDate": at, "KeyState": "PendingDeletion", "PendingWindowInDays": days}, nil
}

func (s *Service) cancelKeyDeletion(c *core.Ctx, in *keyInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k, err := s.key(c, in.KeyId)
	if err != nil {
		return nil, err
	}
	if k.Meta.KeyState != "PendingDeletion" {
		return nil, errorf("KMSInvalidStateException", "%s is not pending deletion.", k.Meta.Arn)
	}
	k.Meta.KeyState, k.Meta.DeletionDate, k.Meta.PendingDeletionWindowInDays = "Disabled", nil, 0
	return map[string]any{"KeyId": k.Meta.Arn}, nil
}

func (s *Service) updateKeyDescription(c *core.Ctx, in *keyInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k, err := s.key(c, in.KeyId)
	if err != nil {
		return nil, err
	}
	if err := notPending(k); err != nil {
		return nil, err
	}
	k.Meta.Description = in.Description
	return nil, nil
}

func (s *Service) keyPolicy(c *core.Ctx, in *struct {
	KeyId, PolicyName, Policy      string
	BypassPolicyLockoutSafetyCheck bool
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k, err := s.keyNoAlias(c, in.KeyId)
	if err != nil {
		return nil, err
	}
	if in.PolicyName != "" && in.PolicyName != "default" {
		return nil, errorf("NotFoundException", "No such policy exists: %s", in.PolicyName)
	}
	switch c.Op {
	case "GetKeyPolicy":
		return map[string]any{"Policy": k.Policy, "PolicyName": "default"}, nil
	case "ListKeyPolicies":
		return map[string]any{"PolicyNames": []string{"default"}, "Truncated": false}, nil
	}
	if err := notPending(k); err != nil {
		return nil, err
	}
	if !json.Valid([]byte(in.Policy)) {
		return nil, errorf("MalformedPolicyDocumentException", "")
	}
	if err := iam.CheckResourcePolicy(in.Policy); err != nil {
		return nil, errorf("MalformedPolicyDocumentException", "%v", err)
	}
	if !s.principalsExist(in.Policy) {
		return nil, errorf("MalformedPolicyDocumentException", "Policy contains a statement with one or more invalid principals.")
	}
	if !in.BypassPolicyLockoutSafetyCheck && !allowsPolicyUpdates(in.Policy) {
		return nil, errorf("MalformedPolicyDocumentException", "The new key policy will not allow you to update the key policy in the future.")
	}
	k.Policy = in.Policy
	return nil, nil
}

// rotation serves the rotation operations; only symmetric encryption keys rotate.
// ponytail: automatic rotation is recorded but never fires; RotateKeyOnDemand does rotate.
func (s *Service) rotation(c *core.Ctx, in *struct {
	KeyId                string
	RotationPeriodInDays int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k, err := s.key(c, in.KeyId)
	if err != nil {
		return nil, err
	}
	if c.Op == "GetKeyRotationStatus" {
		out := map[string]any{"KeyId": k.Meta.Arn, "KeyRotationEnabled": k.Rotation}
		if k.Rotation {
			out["RotationPeriodInDays"] = k.RotationPeriod
			out["NextRotationDate"] = core.Time(time.Time(k.Meta.CreationDate).AddDate(0, 0, k.RotationPeriod))
		}
		return out, nil
	}
	if err := usable(k); err != nil {
		return nil, err
	}
	if k.Meta.KeySpec != "SYMMETRIC_DEFAULT" {
		return nil, errorf("UnsupportedOperationException", "")
	}
	if k.MRKType == "REPLICA" { // a replica follows its primary
		return nil, errorf("UnsupportedOperationException", "%s is a multi-region replica key which is not valid for %s.", k.Meta.Arn, c.Op)
	}
	defer s.syncRotation(k)
	switch c.Op {
	case "EnableKeyRotation":
		days := cmp.Or(in.RotationPeriodInDays, 365)
		if days < 90 || days > 2560 {
			return nil, errorf("ValidationException", "RotationPeriodInDays must be between 90 and 2560.")
		}
		k.Rotation, k.RotationPeriod = true, days
	case "DisableKeyRotation":
		k.Rotation = false
	case "RotateKeyOnDemand":
		m, _ := generate("SYMMETRIC_DEFAULT")
		k.Material = append(k.Material, m)
		k.Rotations = append(k.Rotations, Rotation{Gen: len(k.Material) - 1, KeyId: k.Meta.KeyId, RotationDate: now(), RotationType: "ON_DEMAND"})
		return map[string]any{"KeyId": k.Meta.Arn}, nil
	}
	return nil, nil
}

func (s *Service) listKeyRotations(c *core.Ctx, in *keyInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k, err := s.key(c, in.KeyId)
	if err != nil {
		return nil, err
	}
	type entry struct {
		KeyId, KeyMaterialId, KeyMaterialState, RotationType string
		RotationDate                                         core.Time
	}
	var out []entry
	for _, r := range k.Rotations {
		state := "NON_CURRENT"
		if r.Gen == len(k.Material)-1 {
			state = "CURRENT"
		}
		out = append(out, entry{k.Meta.Arn, k.materialID(r.Gen), state, r.RotationType, r.RotationDate})
	}
	return page("Rotations", out, in.Limit, in.Marker)
}

var aliasName = regexp.MustCompile(`^alias/[a-zA-Z0-9/_-]{1,250}$`)

func (s *Service) alias(c *core.Ctx, in *struct{ AliasName, TargetKeyId string }) (any, error) {
	switch {
	case !strings.HasPrefix(in.AliasName, "alias/"):
		return nil, errorf("ValidationException", `Alias must start with the prefix "alias/". Please see https://docs.aws.amazon.com/kms/latest/developerguide/kms-alias.html`)
	case strings.HasPrefix(in.AliasName, "alias/aws/"):
		return nil, errorf("NotAuthorizedException", "The alias name for a customer managed CMK cannot begin with alias/aws/.")
	case !aliasName.MatchString(in.AliasName):
		return nil, errorf("ValidationException", "1 validation error detected: Value '%s' at 'aliasName' failed to satisfy constraint: Member must satisfy regular expression pattern: ^[a-zA-Z0-9/_-]+$", in.AliasName)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	name := c.Account + "/" + c.Region + "/" + in.AliasName
	al := s.st.Aliases[name]
	switch {
	case c.Op == "CreateAlias" && al != nil:
		return nil, errorf("AlreadyExistsException", "An alias with the name %s already exists", c.ARN("kms", in.AliasName))
	case c.Op != "CreateAlias" && al == nil:
		return nil, errorf("NotFoundException", "Alias %s is not found.", c.ARN("kms", in.AliasName))
	case c.Op == "DeleteAlias":
		delete(s.st.Aliases, name)
		return nil, nil
	}
	k, err := s.key(c, in.TargetKeyId)
	if err != nil {
		return nil, err
	}
	if err := notPending(k); err != nil {
		return nil, err
	}
	t := now()
	if al == nil {
		al = &Alias{AliasName: in.AliasName, AliasArn: c.ARN("kms", in.AliasName), CreationDate: t}
		s.st.Aliases[name] = al
	}
	al.TargetKeyId, al.LastUpdatedDate = k.Meta.KeyId, t
	return nil, nil
}

func (s *Service) listAliases(c *core.Ctx, in *keyInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	target := ""
	if in.KeyId != "" {
		k, err := s.keyNoAlias(c, in.KeyId)
		if err != nil {
			return nil, err
		}
		target = k.Meta.KeyId
	}
	if in.KeyId == "" {
		for _, svc := range managedCatalogue { // the AWS managed keys show in a full listing, as in AWS
			if s.st.Aliases[c.Account+"/"+c.Region+"/alias/aws/"+svc] == nil {
				s.managedKey(c.Account, c.Region, "alias/aws/"+svc)
			}
		}
	}
	var out []Alias
	for _, name := range core.SortedKeys(s.st.Aliases) {
		if a := s.st.Aliases[name]; strings.HasPrefix(name, c.Account+"/"+c.Region+"/") && (target == "" || a.TargetKeyId == target) {
			out = append(out, *a)
		}
	}
	res, err := page("Aliases", out, in.Limit, in.Marker)
	if err == nil && res["Truncated"] == false {
		res["AliasCount"] = len(out)
	}
	return res, err
}

func (s *Service) tags(c *core.Ctx, in *struct {
	KeyId, Marker string
	Tags          []Tag
	TagKeys       []string
	Limit         int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k, err := s.key(c, in.KeyId)
	if err != nil {
		return nil, err
	}
	if c.Op == "ListResourceTags" {
		res, err := page("Tags", k.Tags, in.Limit, in.Marker)
		if e, ok := err.(*core.Error); ok && e.Code == "InvalidMarkerException" {
			err = errorf("InvalidMarkerException", "Invalid NextMarker: %s", in.Marker)
		}
		return res, err
	}
	if err := notPending(k); err != nil {
		return nil, err
	}
	tags := slices.DeleteFunc(slices.Clone(k.Tags), func(t Tag) bool {
		return slices.Contains(in.TagKeys, t.TagKey) || slices.ContainsFunc(in.Tags, func(n Tag) bool { return n.TagKey == t.TagKey })
	})
	if c.Op == "TagResource" {
		keys := map[string]bool{}
		for _, t := range in.Tags {
			if strings.HasPrefix(strings.ToLower(t.TagKey), "aws:") {
				return nil, errorf("TagException", "Tags beginning with aws: are reserved")
			}
			if keys[t.TagKey] {
				return nil, errorf("TagException", "Duplicate tag keys")
			}
			keys[t.TagKey] = true
		}
		tags = append(tags, in.Tags...)
	}
	k.Tags = tags
	return nil, nil
}

// ---- cryptography ----

type cryptoInput struct {
	KeyId, EncryptionAlgorithm string
	Plaintext, CiphertextBlob  []byte
	EncryptionContext          map[string]string
	GrantTokens                []string
	DryRun                     bool
	DryRunModifiers            []string
}

func (s *Service) encrypt(c *core.Ctx, in *cryptoInput) (any, error) {
	if err := checkTokens(in.GrantTokens); err != nil {
		return nil, err
	}
	if len(in.Plaintext) == 0 || len(in.Plaintext) > 4096 {
		return nil, errorf("ValidationException", "Plaintext must be between 1 and 4096 bytes.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	k, err := s.cryptoKey(c, in.KeyId, "ENCRYPT_DECRYPT")
	if err != nil {
		return nil, err
	}
	alg := cmp.Or(in.EncryptionAlgorithm, "SYMMETRIC_DEFAULT")
	if err := checkAlg(k, alg, k.Meta.EncryptionAlgorithms); err != nil {
		return nil, err
	}
	if in.DryRun {
		return nil, dryRunErr()
	}
	blob, err := k.encrypt(in.Plaintext, alg, in.EncryptionContext)
	if err != nil {
		return nil, err
	}
	return map[string]any{"KeyId": k.Meta.Arn, "CiphertextBlob": blob, "EncryptionAlgorithm": alg}, nil
}

func (s *Service) decrypt(c *core.Ctx, in *cryptoInput) (any, error) {
	if err := checkTokens(in.GrantTokens); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if in.DryRun && slices.Contains(in.DryRunModifiers, "IGNORE_CIPHERTEXT") {
		if _, err := s.cryptoKey(c, in.KeyId, "ENCRYPT_DECRYPT"); err != nil {
			return nil, err
		}
		return nil, dryRunErr()
	}
	k, alg, pt, err := s.open(c, in.CiphertextBlob, in.KeyId, in.EncryptionAlgorithm, in.EncryptionContext)
	if err != nil {
		return nil, err
	}
	if in.DryRun {
		return nil, dryRunErr()
	}
	return k.withOrigin(map[string]any{"KeyId": k.Meta.Arn, "Plaintext": pt, "EncryptionAlgorithm": alg}, in.CiphertextBlob), nil
}

func (s *Service) reEncrypt(c *core.Ctx, in *struct {
	CiphertextBlob                                                                           []byte
	SourceKeyId, DestinationKeyId, SourceEncryptionAlgorithm, DestinationEncryptionAlgorithm string
	SourceEncryptionContext, DestinationEncryptionContext                                    map[string]string
	GrantTokens                                                                              []string
	DryRun                                                                                   bool
}) (any, error) {
	if err := checkTokens(in.GrantTokens); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	src, srcAlg, pt, err := s.open(c, in.CiphertextBlob, in.SourceKeyId, in.SourceEncryptionAlgorithm, in.SourceEncryptionContext)
	if err != nil {
		return nil, err
	}
	dst, err := s.cryptoKey(c, in.DestinationKeyId, "ENCRYPT_DECRYPT")
	if err != nil {
		return nil, err
	}
	dstAlg := cmp.Or(in.DestinationEncryptionAlgorithm, "SYMMETRIC_DEFAULT")
	if err := checkAlg(dst, dstAlg, dst.Meta.EncryptionAlgorithms); err != nil {
		return nil, err
	}
	if in.DryRun {
		return nil, dryRunErr()
	}
	blob, err := dst.encrypt(pt, dstAlg, in.DestinationEncryptionContext)
	if err != nil {
		return nil, err
	}
	out := map[string]any{"CiphertextBlob": blob, "SourceKeyId": src.Meta.Arn, "KeyId": dst.Meta.Arn,
		"SourceEncryptionAlgorithm": srcAlg, "DestinationEncryptionAlgorithm": dstAlg,
		"SourceKeyOrigin": src.Meta.Origin, "DestinationKeyOrigin": dst.Meta.Origin}
	if id := src.materialOf(in.CiphertextBlob); id != "" {
		out["SourceKeyMaterialId"] = id
	}
	if id := dst.materialOf(blob); id != "" {
		out["DestinationKeyMaterialId"] = id
	}
	return out, nil
}

type dataKeyInput struct {
	KeyId, KeySpec, KeyPairSpec string
	NumberOfBytes               int
	EncryptionContext           map[string]string
	GrantTokens                 []string
	DryRun                      bool
}

// dataKeyWrapper resolves the symmetric key that wraps data keys; lock held.
func (s *Service) dataKeyWrapper(c *core.Ctx, id string) (*Key, error) {
	k, err := s.cryptoKey(c, id, "ENCRYPT_DECRYPT")
	if err != nil {
		return nil, err
	}
	if k.Meta.KeySpec != "SYMMETRIC_DEFAULT" {
		return nil, errorf("InvalidKeyUsageException", "%s is not a symmetric encryption key.", k.Meta.Arn)
	}
	return k, nil
}

func (s *Service) generateDataKey(c *core.Ctx, in *dataKeyInput) (any, error) {
	if err := checkTokens(in.GrantTokens); err != nil {
		return nil, err
	}
	n := in.NumberOfBytes
	switch {
	case in.KeySpec != "" && n != 0:
		return nil, errorf("ValidationException", "Please specify either number of bytes or key spec.")
	case in.KeySpec == "AES_256":
		n = 32
	case in.KeySpec == "AES_128":
		n = 16
	case in.KeySpec != "":
		return nil, errorf("ValidationException", "1 validation error detected: Value '%s' at 'keySpec' failed to satisfy constraint: Member must satisfy enum value set: [AES_256, AES_128]", in.KeySpec)
	case n < 1 || n > 1024:
		return nil, errorf("ValidationException", "Please specify either number of bytes (1-1024) or key spec.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	k, err := s.dataKeyWrapper(c, in.KeyId)
	if err != nil {
		return nil, err
	}
	if in.DryRun {
		return nil, dryRunErr()
	}
	pt := random(n)
	blob, _ := k.encrypt(pt, "SYMMETRIC_DEFAULT", in.EncryptionContext)
	out := k.withOrigin(map[string]any{"KeyId": k.Meta.Arn, "CiphertextBlob": blob}, blob)
	if c.Op == "GenerateDataKey" {
		out["Plaintext"] = pt
	}
	return out, nil
}

var dataKeyPairSpecs = []string{"RSA_2048", "RSA_3072", "RSA_4096", "ECC_NIST_P256", "ECC_NIST_P384", "ECC_NIST_P521", "ECC_SECG_P256K1"}

func (s *Service) generateDataKeyPair(c *core.Ctx, in *dataKeyInput) (any, error) {
	if err := checkTokens(in.GrantTokens); err != nil {
		return nil, err
	}
	if !slices.Contains(dataKeyPairSpecs, in.KeyPairSpec) {
		return nil, errorf("ValidationException", "1 validation error detected: Value '%s' at 'keyPairSpec' failed to satisfy constraint: Member must satisfy enum value set", in.KeyPairSpec)
	}
	priv, err := generatePair(in.KeyPairSpec) // outside the lock: RSA generation is slow
	if err != nil {
		return nil, err
	}
	der, _ := privDER(priv)
	pub, _ := pubDER(priv.Public())
	s.mu.Lock()
	defer s.mu.Unlock()
	k, err := s.dataKeyWrapper(c, in.KeyId)
	if err != nil {
		return nil, err
	}
	if in.DryRun {
		return nil, dryRunErr()
	}
	blob, _ := k.encrypt(der, "SYMMETRIC_DEFAULT", in.EncryptionContext)
	out := k.withOrigin(map[string]any{"KeyId": k.Meta.Arn, "KeyPairSpec": in.KeyPairSpec, "PublicKey": pub, "PrivateKeyCiphertextBlob": blob}, blob)
	if c.Op == "GenerateDataKeyPair" {
		out["PrivateKeyPlaintext"] = der
	}
	return out, nil
}

func (s *Service) generateRandom(_ *core.Ctx, in *struct{ NumberOfBytes int }) (any, error) {
	if in.NumberOfBytes < 1 || in.NumberOfBytes > 1024 {
		return nil, errorf("ValidationException", "NumberOfBytes must be between 1 and 1024.")
	}
	return map[string]any{"Plaintext": random(in.NumberOfBytes)}, nil
}

// digestOf hashes a RAW message with the algorithm's hash; a DIGEST message
// must already have the hash's length.
func digestOf(alg, msgType string, msg []byte) ([]byte, crypto.Hash, error) {
	h := crypto.SHA256
	if strings.HasSuffix(alg, "_384") {
		h = crypto.SHA384
	} else if strings.HasSuffix(alg, "_512") {
		h = crypto.SHA512
	}
	switch {
	case len(msg) == 0 || len(msg) > 4096:
		return nil, 0, errorf("ValidationException", "Message must be between 1 and 4096 bytes.")
	case msgType == "DIGEST" && len(msg) != h.Size():
		return nil, 0, errorf("ValidationException", "Digest is invalid length for algorithm %s.", alg)
	case msgType == "DIGEST":
		return msg, h, nil
	case msgType != "" && msgType != "RAW":
		return nil, 0, errorf("ValidationException", "Invalid MessageType %s.", msgType)
	}
	d := h.New()
	d.Write(msg)
	return d.Sum(nil), h, nil
}

// hashless algorithms hash inside the signature scheme, so the message is passed as it is.
func hashless(alg string) bool {
	return strings.HasPrefix(alg, "ED25519") || strings.HasPrefix(alg, "ML_DSA")
}

// unhashedMessage checks the message and type: ED25519_SHA_512 and ML_DSA take
// RAW; ED25519_PH_SHA_512 takes a 64-byte DIGEST.
func unhashedMessage(alg, msgType string, msg []byte) ([]byte, error) {
	want := "RAW"
	if alg == "ED25519_PH_SHA_512" {
		want = "DIGEST"
	}
	switch {
	case len(msg) == 0 || len(msg) > 4096:
		return nil, errorf("ValidationException", "Message must be between 1 and 4096 bytes.")
	case cmp.Or(msgType, "RAW") != want:
		return nil, errorf("ValidationException", "MessageType %s is not valid for algorithm %s; use %s.", cmp.Or(msgType, "RAW"), alg, want)
	case want == "DIGEST" && len(msg) != 64:
		return nil, errorf("ValidationException", "Digest is invalid length for algorithm %s.", alg)
	}
	return msg, nil
}

func verify(pub crypto.PublicKey, alg string, h crypto.Hash, digest, sig []byte) bool {
	switch pub := pub.(type) {
	case *rsa.PublicKey:
		if strings.HasPrefix(alg, "RSASSA_PSS") {
			return rsa.VerifyPSS(pub, h, digest, sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthAuto}) == nil
		}
		return rsa.VerifyPKCS1v15(pub, h, digest, sig) == nil
	}
	return verifyECDSA(pub, digest, sig)
}

// sign serves Sign and Verify. ECDSA signatures are DER-encoded and PSS uses
// a salt as long as the hash, like AWS.
func (s *Service) sign(c *core.Ctx, in *struct {
	KeyId, MessageType, SigningAlgorithm string
	Message, Signature                   []byte
	GrantTokens                          []string
	DryRun                               bool
}) (any, error) {
	if err := checkTokens(in.GrantTokens); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	k, err := s.cryptoKey(c, in.KeyId, "SIGN_VERIFY")
	if err != nil {
		return nil, err
	}
	if err := checkAlg(k, in.SigningAlgorithm, k.Meta.SigningAlgorithms); err != nil {
		return nil, err
	}
	key := k.signer()
	out := k.withOrigin(map[string]any{"KeyId": k.Meta.Arn, "SigningAlgorithm": in.SigningAlgorithm}, nil)
	if hashless(in.SigningAlgorithm) {
		msg, err := unhashedMessage(in.SigningAlgorithm, in.MessageType, in.Message)
		if err != nil {
			return nil, err
		}
		if in.DryRun {
			return nil, dryRunErr()
		}
		if c.Op == "Verify" {
			if !verifyUnhashed(key.Public(), in.SigningAlgorithm, msg, in.Signature) {
				return nil, errorf("KMSInvalidSignatureException", "")
			}
			out["SignatureValid"] = true
			return out, nil
		}
		sig, err := signUnhashed(key, in.SigningAlgorithm, msg)
		if err != nil {
			return nil, err
		}
		out["Signature"] = sig
		return out, nil
	}
	digest, h, err := digestOf(in.SigningAlgorithm, in.MessageType, in.Message)
	if err != nil {
		return nil, err
	}
	if in.DryRun {
		return nil, dryRunErr()
	}
	if c.Op == "Verify" {
		if !verify(key.Public(), in.SigningAlgorithm, h, digest, in.Signature) {
			return nil, errorf("KMSInvalidSignatureException", "")
		}
		out["SignatureValid"] = true
		return out, nil
	}
	var opts crypto.SignerOpts = h
	if strings.HasPrefix(in.SigningAlgorithm, "RSASSA_PSS") {
		opts = &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: h}
	}
	sig, err := key.Sign(rand.Reader, digest, opts)
	if err != nil {
		return nil, err
	}
	out["Signature"] = sig
	return out, nil
}

func (s *Service) getPublicKey(c *core.Ctx, in *keyInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k, err := s.key(c, in.KeyId)
	if err != nil {
		return nil, err
	}
	if k.Meta.KeyState == "PendingImport" {
		return nil, pendingImport(k)
	}
	if err := notPending(k); err != nil { // a disabled key still gives its public key
		return nil, err
	}
	if k.Meta.KeySpec == "SYMMETRIC_DEFAULT" || strings.HasPrefix(k.Meta.KeySpec, "HMAC") {
		return nil, errorf("UnsupportedOperationException", "")
	}
	var der []byte
	if strings.HasPrefix(k.Meta.KeySpec, "ML_KEM") {
		_, _, ek, _ := k.kem()
		der = kemPublicDER(k.Meta.KeySpec, ek)
	} else {
		der, _ = pubDER(k.signer().Public())
	}
	return struct {
		KeyId                                               string
		PublicKey                                           []byte
		KeySpec, CustomerMasterKeySpec, KeyUsage, KeyOrigin string
		EncryptionAlgorithms                                []string `json:",omitempty"`
		SigningAlgorithms                                   []string `json:",omitempty"`
		KeyAgreementAlgorithms                              []string `json:",omitempty"`
		EncapsulationAlgorithms                             []string `json:",omitempty"`
	}{k.Meta.Arn, der, k.Meta.KeySpec, k.Meta.KeySpec, k.Meta.KeyUsage, k.Meta.Origin, k.Meta.EncryptionAlgorithms, k.Meta.SigningAlgorithms, k.Meta.KeyAgreementAlgorithms, k.Meta.EncapsulationAlgorithms}, nil
}

func macHash(alg string) func() hash.Hash {
	switch alg {
	case "HMAC_SHA_224":
		return sha256.New224
	case "HMAC_SHA_384":
		return sha512.New384
	case "HMAC_SHA_512":
		return sha512.New
	}
	return sha256.New
}

// mac serves GenerateMac and VerifyMac.
func (s *Service) mac(c *core.Ctx, in *struct {
	KeyId, MacAlgorithm string
	Message, Mac        []byte
	GrantTokens         []string
	DryRun              bool
}) (any, error) {
	if err := checkTokens(in.GrantTokens); err != nil {
		return nil, err
	}
	if len(in.Message) == 0 || len(in.Message) > 4096 {
		return nil, errorf("ValidationException", "Message must be between 1 and 4096 bytes.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	k, err := s.cryptoKey(c, in.KeyId, "GENERATE_VERIFY_MAC")
	if err != nil {
		return nil, err
	}
	if err := checkAlg(k, in.MacAlgorithm, k.Meta.MacAlgorithms); err != nil {
		return nil, err
	}
	if in.DryRun {
		return nil, dryRunErr()
	}
	m := hmac.New(macHash(in.MacAlgorithm), k.Material[len(k.Material)-1])
	m.Write(in.Message)
	sum := m.Sum(nil)
	if c.Op == "GenerateMac" {
		return k.withOrigin(map[string]any{"KeyId": k.Meta.Arn, "Mac": sum, "MacAlgorithm": in.MacAlgorithm}, nil), nil
	}
	if !hmac.Equal(sum, in.Mac) {
		return nil, errorf("KMSInvalidMacException", "")
	}
	return k.withOrigin(map[string]any{"KeyId": k.Meta.Arn, "MacValid": true, "MacAlgorithm": in.MacAlgorithm}, nil), nil
}

// ---- console ----

// Resources lists keys and aliases.
func (s *Service) Resources() []core.Table {
	s.mu.Lock()
	defer s.mu.Unlock()
	keys := core.Table{Name: "Keys", Columns: []string{"KeyId", "Alias", "Region", "Account", "Spec", "Usage", "State"}}
	aliases := core.Table{Name: "Aliases", Columns: []string{"Alias", "Target key", "Region", "Account"}}
	first := map[string]string{} // key id → first alias
	for _, name := range core.SortedKeys(s.st.Aliases) {
		a := s.st.Aliases[name]
		p := strings.SplitN(name, "/", 3)
		aliases.Rows = append(aliases.Rows, []string{a.AliasName, a.TargetKeyId, p[1], p[0]})
		if first[a.TargetKeyId] == "" {
			first[a.TargetKeyId] = a.AliasName
		}
	}
	for _, id := range core.SortedKeys(s.st.Keys) {
		k := s.st.Keys[id]
		keys.Rows = append(keys.Rows, []string{k.Meta.KeyId, first[k.Meta.KeyId], k.Region, k.Meta.AWSAccountId, k.Meta.KeySpec, k.Meta.KeyUsage, k.Meta.KeyState})
	}
	return []core.Table{keys, aliases}
}

// Inspect returns a key's metadata, policy, tags and rotation settings (never
// its material), or an alias.
func (s *Service) Inspect(table, id string) any {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch table {
	case "Keys":
		for _, k := range s.st.Keys {
			if k.Meta.KeyId == id {
				return map[string]any{"metadata": k.Meta, "policy": k.Policy, "tags": slices.Clone(k.Tags),
					"rotationEnabled": k.Rotation, "rotationPeriodInDays": k.RotationPeriod, "rotations": slices.Clone(k.Rotations)}
			}
		}
	case "Aliases":
		for _, name := range core.SortedKeys(s.st.Aliases) {
			if a := s.st.Aliases[name]; a.AliasName == id {
				return *a
			}
		}
	}
	return nil
}

// arnCtx is a context for a lookup by ARN from another service: the ARN names the region.
func arnCtx(arn string) *core.Ctx {
	_, r, a, _, _ := core.ParseARN(arn)
	return &core.Ctx{Account: a, Region: r}
}

// ResourcePolicy is the key policy of the key with this ARN, for IAM enforcement. exists is false for a
// key pogi does not have.
func (s *Service) ResourcePolicy(arn string) (doc string, exists bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k, err := s.key(arnCtx(arn), arn)
	if err != nil {
		return "", false
	}
	return k.Policy, true
}

// KeyEnabled reports whether pogi has the key with this ARN, and whether it is enabled. Other
// services use it to check a key a caller names.
func (s *Service) KeyEnabled(arn string) (exists, enabled bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k, err := s.key(arnCtx(arn), arn)
	if err != nil {
		return false, false
	}
	return true, k.Meta.Enabled && k.Meta.KeyState == "Enabled"
}

// deriveSharedSecret runs a real ECDH between the key's private half and the peer's public key.
func (s *Service) deriveSharedSecret(c *core.Ctx, in *struct {
	KeyId, KeyAgreementAlgorithm string
	PublicKey                    []byte
	GrantTokens                  []string
	DryRun                       bool
}) (any, error) {
	if err := checkTokens(in.GrantTokens); err != nil {
		return nil, err
	}
	if in.KeyAgreementAlgorithm != "ECDH" {
		return nil, errorf("ValidationException", "1 validation error detected: Value '%s' at 'keyAgreementAlgorithm' failed to satisfy constraint: Member must satisfy enum value set: [ECDH]", in.KeyAgreementAlgorithm)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	k, err := s.cryptoKey(c, in.KeyId, "KEY_AGREEMENT")
	if err != nil {
		return nil, err
	}
	peer, err := x509.ParsePKIXPublicKey(in.PublicKey)
	pub, ok := peer.(*ecdsa.PublicKey)
	if err != nil || !ok {
		return nil, errorf("ValidationException", "The PublicKey is not a valid DER-encoded ECC public key.")
	}
	priv, ok := k.signer().(*ecdsa.PrivateKey)
	if !ok {
		return nil, errorf("InvalidKeyUsageException", "%s is not an ECC key agreement key.", k.Meta.Arn)
	}
	mine, _ := priv.ECDH()
	theirs, err := pub.ECDH()
	if err != nil || mine.Curve() != theirs.Curve() {
		return nil, errorf("ValidationException", "The public key is on a different curve than key spec %s.", k.Meta.KeySpec)
	}
	if in.DryRun {
		return nil, dryRunErr()
	}
	secret, err := mine.ECDH(theirs)
	if err != nil {
		return nil, errorf("ValidationException", "The public key is not valid for key agreement.")
	}
	return k.withOrigin(map[string]any{"KeyId": k.Meta.Arn, "SharedSecret": secret, "KeyAgreementAlgorithm": "ECDH"}, nil), nil
}

// usageDelay is how long a use takes to show in GetKeyLastUsage; AWS records usage after a delay too.
const usageDelay = 5 * time.Second

func (s *Service) getKeyLastUsage(c *core.Ctx, in *keyInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k, err := s.key(c, in.KeyId)
	if err != nil {
		return nil, err
	}
	last := map[string]any{}
	for _, u := range slices.Backward(k.Usage) {
		if time.Since(time.Time(u.Timestamp)) >= usageDelay {
			last = map[string]any{"Operation": u.Operation, "Timestamp": u.Timestamp, "KmsRequestId": u.KmsRequestId}
			break
		}
	}
	return map[string]any{"KeyId": k.Meta.KeyId, "KeyCreationDate": k.Meta.CreationDate, "TrackingStartDate": k.Meta.CreationDate, "KeyLastUsage": last}, nil
}

// allowsPolicyUpdates is KMS's lockout safety check: some Allow statement must give kms:PutKeyPolicy.
// ponytail: conditions and principals are not weighed, only the actions.
func allowsPolicyUpdates(policy string) bool {
	var doc struct{ Statement json.RawMessage }
	if json.Unmarshal([]byte(policy), &doc) != nil {
		return true // the JSON checks answer for these
	}
	var list []struct {
		Effect string
		Action any
	}
	if json.Unmarshal(doc.Statement, &list) != nil {
		var one struct {
			Effect string
			Action any
		}
		if json.Unmarshal(doc.Statement, &one) != nil {
			return true
		}
		list = append(list, one)
	}
	for _, st := range list {
		if st.Effect != "Allow" {
			continue
		}
		acts, _ := st.Action.([]any)
		if a, ok := st.Action.(string); ok {
			acts = []any{a}
		}
		for _, a := range acts {
			if a, _ := a.(string); strings.EqualFold(a, "kms:*") || strings.EqualFold(a, "kms:PutKeyPolicy") || a == "*" {
				return true
			}
		}
	}
	return false
}

// principalsExist is KMS's check that the IAM roles a key policy names exist (it resolves them when the
// policy is written). Roles only; users and other principals are not looked up.
func (s *Service) principalsExist(policy string) bool {
	if s.hub == nil {
		return true
	}
	src, ok := s.hub.Service("iam").(interface {
		RoleExists(account, name string) bool
	})
	if !ok {
		return true
	}
	var doc struct{ Statement any }
	if json.Unmarshal([]byte(policy), &doc) != nil {
		return true
	}
	stmts, _ := doc.Statement.([]any)
	if one, isOne := doc.Statement.(map[string]any); isOne {
		stmts = []any{one}
	}
	for _, st := range stmts {
		m, _ := st.(map[string]any)
		p, _ := m["Principal"].(map[string]any)
		var arns []any
		switch v := p["AWS"].(type) {
		case string:
			arns = []any{v}
		case []any:
			arns = v
		}
		for _, a := range arns {
			if arn, _ := a.(string); strings.HasPrefix(arn, "arn:") {
				if _, _, account, res, ok := core.ParseARN(arn); ok && strings.HasPrefix(res, "role/") && !src.RoleExists(account, res[strings.LastIndex(res, "/")+1:]) {
					return false
				}
			}
		}
	}
	return true
}
