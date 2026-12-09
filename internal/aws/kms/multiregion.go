package kms

import (
	"cmp"
	"encoding/json"
	"regexp"
	"slices"
	"strings"

	"github.com/nrndev/pogi/internal/core"
)

// Multi-Region keys: a primary and replicas share the key id and the key material
// (they decrypt each other's ciphertext), each has its own policy, tags, state and ARN.
// The key spec, rotation settings and material follow the primary.

// regionKey is a Region and the key's ARN there.
type regionKey struct{ Arn, Region string }

// mrConfig is KeyMetadata.MultiRegionConfiguration.
type mrConfig struct {
	MultiRegionKeyType string
	PrimaryKey         regionKey
	ReplicaKeys        []regionKey
}

// copies returns the keys of the account that share k's multi-Region key id; lock held.
func (s *Service) copies(k *Key) []*Key {
	var out []*Key
	for _, id := range core.SortedKeys(s.st.Keys) {
		if o := s.st.Keys[id]; o.Meta.KeyId == k.Meta.KeyId && o.Meta.AWSAccountId == k.Meta.AWSAccountId {
			out = append(out, o)
		}
	}
	return out
}

// metaOf is meta plus the multi-Region configuration; lock held.
func (s *Service) metaOf(k *Key) KeyMetadata {
	m := k.meta()
	if !m.MultiRegion {
		return m
	}
	cfg := &mrConfig{MultiRegionKeyType: k.MRKType, ReplicaKeys: []regionKey{}}
	for _, o := range s.copies(k) {
		if o.MRKType == "PRIMARY" {
			cfg.PrimaryKey = regionKey{o.Meta.Arn, o.Region}
		} else {
			cfg.ReplicaKeys = append(cfg.ReplicaKeys, regionKey{o.Meta.Arn, o.Region})
		}
	}
	m.MultiRegionConfiguration = cfg
	return m
}

var regionForm = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-[0-9]$`)

func (s *Service) replicateKey(c *core.Ctx, in *struct {
	KeyId, ReplicaRegion, Policy, Description string
	BypassPolicyLockoutSafetyCheck            bool
	Tags                                      []Tag
}) (any, error) {
	if !regionForm.MatchString(in.ReplicaRegion) {
		return nil, errorf("ValidationException", "1 validation error detected: Value '%s' at 'replicaRegion' failed to satisfy constraint: Member must satisfy regular expression pattern: ^[a-z]{2}(-[a-z]+)+-\\d$", in.ReplicaRegion)
	}
	if in.Policy != "" {
		if !validJSON(in.Policy) {
			return nil, errorf("MalformedPolicyDocumentException", "")
		}
		if !in.BypassPolicyLockoutSafetyCheck && !allowsPolicyUpdates(in.Policy) {
			return nil, errorf("MalformedPolicyDocumentException", "The new key policy will not allow you to update the key policy in the future.")
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	k, err := s.keyNoAlias(c, in.KeyId)
	if err != nil {
		return nil, err
	}
	switch {
	case !k.Meta.MultiRegion:
		return nil, errorf("UnsupportedOperationException", "%s is not a multi-region key.", k.Meta.Arn)
	case k.MRKType != "PRIMARY":
		return nil, errorf("UnsupportedOperationException", "%s is not a multi-Region primary key.", k.Meta.Arn)
	}
	if err := usable(k); err != nil {
		return nil, err
	}
	if slices.ContainsFunc(s.copies(k), func(o *Key) bool { return o.Region == in.ReplicaRegion }) {
		return nil, errorf("AlreadyExistsException", "You can create only one replica of each primary key in each AWS Region.")
	}
	r := &Key{Region: in.ReplicaRegion, MRKType: "REPLICA", Policy: cmp.Or(in.Policy, defaultPolicy(k.Meta.AWSAccountId, in.ReplicaRegion)),
		Tags: in.Tags, Material: slices.Clone(k.Material), Rotation: k.Rotation, RotationPeriod: k.RotationPeriod, Meta: k.Meta}
	r.Meta.Arn = core.ARN("kms", in.ReplicaRegion, k.Meta.AWSAccountId, "key/"+k.Meta.KeyId)
	r.Meta.CreationDate = now()
	r.Meta.Description = cmp.Or(in.Description, k.Meta.Description)
	r.Meta.DeletionDate, r.Meta.PendingDeletionWindowInDays = nil, 0
	s.st.Keys[k.Meta.AWSAccountId+"/"+in.ReplicaRegion+"/"+k.Meta.KeyId] = r
	return map[string]any{"ReplicaKeyMetadata": s.metaOf(r), "ReplicaPolicy": r.Policy, "ReplicaTags": append([]Tag{}, r.Tags...)}, nil
}

func (s *Service) updatePrimaryRegion(c *core.Ctx, in *struct{ KeyId, PrimaryRegion string }) (any, error) {
	if !regionForm.MatchString(in.PrimaryRegion) {
		return nil, errorf("ValidationException", "1 validation error detected: Value '%s' at 'primaryRegion' failed to satisfy constraint: Member must satisfy regular expression pattern: ^[a-z]{2}(-[a-z]+)+-\\d$", in.PrimaryRegion)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	k, err := s.key(c, in.KeyId)
	if err != nil {
		return nil, err
	}
	switch {
	case !k.Meta.MultiRegion:
		return nil, errorf("UnsupportedOperationException", "%s is not a multi-region key.", k.Meta.Arn)
	case k.MRKType != "PRIMARY":
		return nil, errorf("KMSInvalidStateException", "%s is not a multi-Region primary key.", k.Meta.Arn)
	}
	if err := usable(k); err != nil {
		return nil, err
	}
	i := slices.IndexFunc(s.copies(k), func(o *Key) bool { return o.Region == in.PrimaryRegion && o.MRKType == "REPLICA" })
	if i < 0 {
		return nil, errorf("ValidationException", "%s does not have a replica key in the specified Region.", k.Meta.KeyId)
	}
	r := s.copies(k)[i]
	if err := usable(r); err != nil {
		return nil, err
	}
	k.MRKType, r.MRKType = "REPLICA", "PRIMARY"
	return nil, nil
}

// syncRotation copies a primary's rotation setting to its replicas, and new key material too; lock held.
func (s *Service) syncRotation(k *Key) {
	for _, o := range s.copies(k) {
		if o != k {
			o.Rotation, o.RotationPeriod, o.Material, o.Rotations = k.Rotation, k.RotationPeriod, slices.Clone(k.Material), slices.Clone(k.Rotations)
		}
	}
}

func validJSON(p string) bool { return strings.TrimSpace(p) != "" && json.Valid([]byte(p)) }
