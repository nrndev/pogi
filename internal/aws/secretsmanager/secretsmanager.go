// Package secretsmanager emulates AWS Secrets Manager over JSON 1.1: secrets
// with versions and staging labels, rotation through a Lambda function,
// random passwords, resource policies, tags, replica metadata and scheduled
// deletion.
package secretsmanager

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// Service is the Secrets Manager emulator.
type Service struct {
	hub   *core.Hub
	rpc   *core.RPC
	mu    sync.Mutex
	st    state
	tombs map[string]time.Time // force-deleted secrets: for a moment AWS still answers "marked for deletion"
}

type state struct {
	Secrets map[string]*Secret `json:"secrets"` // account/region/name
}

// Secret is one secret and its versions.
type Secret struct {
	Name           string              `json:"name"`
	Account        string              `json:"account"`
	Region         string              `json:"region"`
	ARN            string              `json:"arn"`
	Description    string              `json:"description,omitempty"`
	KmsKeyID       string              `json:"kmsKeyId,omitempty"`
	Tags           []Tag               `json:"tags,omitempty"`
	TagsSet        bool                `json:"tagsSet,omitempty"` // tagged once: DescribeSecret then shows Tags even when empty
	Type           string              `json:"type,omitempty"`
	PrimaryRegion  string              `json:"primaryRegion,omitempty"` // set on a replica: the Region of its primary
	RotationSeen   bool                `json:"rotationSeen,omitempty"`  // RotateSecret or CancelRotateSecret ran: RotationEnabled is shown
	RotationSet    time.Time           `json:"rotationSet,omitzero"`
	Pending        string              `json:"pending,omitempty"` // token of a rotation that is running
	Versions       map[string]*Version `json:"versions"`
	Policy         string              `json:"policy,omitempty"`
	Replicas       []Replica           `json:"replicas,omitempty"`
	Rotation       bool                `json:"rotation,omitempty"`
	RotationLambda string              `json:"rotationLambda,omitempty"`
	RotationRules  *RotationRules      `json:"rotationRules,omitempty"`
	Created        time.Time           `json:"created"`
	Changed        time.Time           `json:"changed"`
	Accessed       time.Time           `json:"accessed,omitzero"`
	Rotated        time.Time           `json:"rotated,omitzero"`
	Deleted        time.Time           `json:"deleted,omitzero"` // when DeleteSecret was called
	PurgeAt        time.Time           `json:"purgeAt,omitzero"` // end of the recovery window
}

// Version is one secret value and its staging labels. A version without a
// value is the placeholder RotateSecret creates for the rotation function.
type Version struct {
	ID       string    `json:"id"`
	String   *string   `json:"string,omitempty"`
	Binary   []byte    `json:"binary,omitempty"`
	Stages   []string  `json:"stages"`
	Created  time.Time `json:"created"`
	Accessed time.Time `json:"accessed,omitzero"`
}

// Tag is a secret tag (API shape).
type Tag struct {
	Key   string
	Value string
}

// RotationRules is the rotation schedule (API shape).
type RotationRules struct {
	AutomaticallyAfterDays int64  `json:",omitempty"`
	Duration               string `json:",omitempty"`
	ScheduleExpression     string `json:",omitempty"`
}

// Replica is the replication status of one region (API shape).
type Replica struct {
	Region        string
	KmsKeyId      string `json:",omitempty"`
	Status        string `json:",omitempty"`
	StatusMessage string `json:",omitempty"`
	added         time.Time
}

// New creates the Secrets Manager service.
func New(hub *core.Hub) *Service {
	s := &Service{hub: hub}
	s.Reset()
	s.rpc = &core.RPC{JSONVersion: "1.1", Ops: map[string]core.Handler{
		"CreateSecret":                 core.H(s.createSecret),
		"GetSecretValue":               core.H(s.getSecretValue),
		"BatchGetSecretValue":          core.H(s.batchGetSecretValue),
		"PutSecretValue":               core.H(s.putSecretValue),
		"UpdateSecret":                 core.H(s.updateSecret),
		"UpdateSecretVersionStage":     core.H(s.updateSecretVersionStage),
		"DescribeSecret":               core.H(s.describeSecret),
		"ListSecrets":                  core.H(s.listSecrets),
		"ListSecretVersionIds":         core.H(s.listSecretVersionIds),
		"DeleteSecret":                 core.H(s.deleteSecret),
		"RestoreSecret":                core.H(s.restoreSecret),
		"TagResource":                  core.H(s.tagResource),
		"UntagResource":                core.H(s.untagResource),
		"GetRandomPassword":            core.H(s.getRandomPassword),
		"GetResourcePolicy":            core.H(s.getResourcePolicy),
		"PutResourcePolicy":            core.H(s.putResourcePolicy),
		"DeleteResourcePolicy":         core.H(s.deleteResourcePolicy),
		"ValidateResourcePolicy":       core.H(s.validateResourcePolicy),
		"RotateSecret":                 core.H(s.rotateSecret),
		"CancelRotateSecret":           core.H(s.cancelRotateSecret),
		"ReplicateSecretToRegions":     core.H(s.replicateSecretToRegions),
		"RemoveRegionsFromReplication": core.H(s.removeRegionsFromReplication),
		"StopReplicationToReplica":     core.H(s.stopReplicationToReplica),
	}}
	for op, h := range s.rpc.Ops { // after any write, the replicas catch up with their primary
		s.rpc.Ops[op] = func(c *core.Ctx, decode func(any) error) (any, error) {
			out, err := h(c, decode)
			s.mu.Lock()
			s.mirrorAll()
			s.mu.Unlock()
			return out, err
		}
	}
	return s
}

func (s *Service) Info() core.Info {
	return core.Info{Name: "secretsmanager", Cloud: core.AWS, Title: "Secrets Manager", Targets: []string{"secretsmanager"},
		Signing: []string{"secretsmanager"}, Protocol: "json"}
}

func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) { s.rpc.ServeHTTP(w, r) }

func (s *Service) Reset() {
	s.mu.Lock()
	s.st = state{Secrets: map[string]*Secret{}}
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
	if st.Secrets == nil {
		st.Secrets = map[string]*Secret{}
	}
	s.mu.Lock()
	s.st = st
	s.mu.Unlock()
	return nil
}

func key(account, region, name string) string { return account + "/" + region + "/" + name }

func invalidParam(format string, a ...any) error {
	return core.Errorf(400, "InvalidParameterException", format, a...)
}

func invalidReq(format string, a ...any) error {
	return core.Errorf(400, "InvalidRequestException", format, a...)
}

// find resolves a SecretId (name, ARN, or ARN without the random suffix);
// live refuses secrets scheduled for deletion. Lock held.
func (s *Service) find(c *core.Ctx, id string, live bool) (*Secret, error) {
	if err := checkID(id); err != nil {
		return nil, err
	}
	account, region, name := c.Account, c.Region, id
	if _, r, a, res, ok := core.ParseARN(id); ok {
		account, region, name = a, r, strings.TrimPrefix(res, "secret:")
		if i := strings.LastIndex(name, "-"); i > 0 {
			if sec := s.st.Secrets[key(a, r, name[:i])]; sec != nil && sec.ARN == id {
				name = sec.Name
			}
		}
	}
	k := key(account, region, name)
	sec := s.st.Secrets[k]
	if sec != nil && !sec.PurgeAt.IsZero() && time.Now().After(sec.PurgeAt) {
		delete(s.st.Secrets, k)
		sec = nil
	}
	if sec == nil {
		return nil, core.Errorf(400, "ResourceNotFoundException", "Secrets Manager can't find the specified secret.")
	}
	if live && !sec.Deleted.IsZero() {
		return nil, invalidReq("You can't perform this operation on the secret because it was marked for deletion.")
	}
	return sec, nil
}

const badName = "Invalid name. Must be a valid name containing alphanumeric characters, or any of the following: -/_+=.@!"

func validation(msg string) error { return core.Errorf(400, "ValidationException", "%s", msg) }

// checkID refuses a SecretId that can't name a secret: too long, an ARN of something else, or illegal characters.
func checkID(id string) error {
	switch {
	case len(id) > 2046:
		return invalidParam("SecretId exceeds size limit.")
	case strings.HasPrefix(id, "arn:"):
		if _, _, _, res, ok := core.ParseARN(id); !ok || !strings.HasPrefix(res, "secret:") || !nameRe.MatchString(strings.TrimPrefix(res, "secret:")) {
			return validation(badName)
		}
	case !nameRe.MatchString(id) || len(id) > 512:
		return validation(badName)
	}
	return nil
}

// result is the small output most operations share.
type result struct {
	ARN               string
	Name              string    `json:",omitempty"`
	VersionId         string    `json:",omitempty"`
	VersionStages     []string  `json:",omitempty"`
	DeletionDate      core.Time `json:",omitzero"`
	ReplicationStatus []Replica `json:",omitempty"`
}

// update runs fn on a secret under the lock and answers with its ARN and name.
func (s *Service) update(c *core.Ctx, id string, live bool, fn func(*Secret) error) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sec, err := s.find(c, id, live)
	if err != nil {
		return nil, err
	}
	if err := fn(sec); err != nil {
		return nil, err
	}
	return &result{ARN: sec.ARN, Name: sec.Name}, nil
}

// ---- versions and staging labels ----

func (sec *Secret) byStage(label string) *Version {
	for _, v := range sec.Versions {
		if slices.Contains(v.Stages, label) {
			return v
		}
	}
	return nil
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

func drop(list []string, label string) []string {
	return slices.DeleteFunc(list, func(l string) bool { return l == label })
}

// stage moves a staging label to v; moving AWSCURRENT leaves AWSPREVIOUS on
// the version that had it. Lock held.
func (sec *Secret) stage(label string, v *Version) {
	for _, o := range sec.Versions {
		if o != v && slices.Contains(o.Stages, label) {
			o.Stages = drop(o.Stages, label)
			if label == "AWSCURRENT" {
				sec.stage("AWSPREVIOUS", o)
			}
		}
	}
	if !slices.Contains(v.Stages, label) {
		v.Stages = append(v.Stages, label)
		if label == "AWSCURRENT" { // AWS lists AWSCURRENT first
			slices.SortStableFunc(v.Stages, func(a, b string) int { return b2i(b == "AWSCURRENT") - b2i(a == "AWSCURRENT") })
		}
	}
	sec.Changed = time.Now().UTC()
}

// put stores a value as version token (idempotent for the same value) and
// applies its staging labels, AWSCURRENT by default. Lock held.
func (sec *Secret) put(token string, str *string, bin []byte, stages []string) (*Version, error) {
	if token == "" {
		token = core.UUID()
	}
	if len(stages) == 0 {
		stages = []string{"AWSCURRENT"}
	}
	v := sec.Versions[token]
	switch {
	case v == nil:
		v = &Version{ID: token, Stages: []string{}, Created: time.Now().UTC()}
		sec.Versions[token] = v
	case v.String == nil && v.Binary == nil: // the rotation placeholder gets its value
	case (v.String == nil) == (str == nil) && (str == nil || *v.String == *str) && bytes.Equal(v.Binary, bin):
		return v, nil
	default:
		return nil, core.Errorf(400, "ResourceExistsException", "You can't use ClientRequestToken %s because that value is already in use for a version of secret %s.", token, sec.ARN)
	}
	v.String, v.Binary = str, bin
	for _, l := range stages {
		sec.stage(l, v)
	}
	// ponytail: unlabeled versions beyond 100 are dropped right away; AWS does it eventually.
	for len(sec.Versions) > 100 {
		var old *Version
		for _, o := range sec.Versions {
			if len(o.Stages) == 0 && (old == nil || o.Created.Before(old.Created)) {
				old = o
			}
		}
		if old == nil {
			break
		}
		delete(sec.Versions, old.ID)
	}
	return v, nil
}

func (sec *Secret) version(id, stage string) (*Version, error) {
	if id == "" && stage == "" {
		stage = "AWSCURRENT"
	}
	var v *Version
	if id != "" {
		if v = sec.Versions[id]; v != nil && stage != "" && !slices.Contains(v.Stages, stage) {
			return nil, invalidReq("You provided a VersionStage that is not associated to the provided VersionId.")
		}
	} else {
		v = sec.byStage(stage)
	}
	if v == nil || v.String == nil && v.Binary == nil {
		what := "VersionId: " + id
		if id == "" {
			what = "staging label: " + stage
		}
		return nil, core.Errorf(400, "ResourceNotFoundException", "Secrets Manager can't find the specified secret value for %s", what)
	}
	return v, nil
}

// valueEntry is GetSecretValue's output and a BatchGetSecretValue entry.
type valueEntry struct {
	ARN           string
	Name          string
	VersionId     string
	SecretString  *string `json:",omitempty"`
	SecretBinary  []byte  `json:",omitempty"`
	VersionStages []string
	CreatedDate   core.Time
}

// value renders a version and records the access day, as AWS does. Lock held.
func (sec *Secret) value(v *Version) valueEntry {
	day := time.Now().UTC().Truncate(24 * time.Hour)
	sec.Accessed, v.Accessed = day, day
	return valueEntry{sec.ARN, sec.Name, v.ID, v.String, v.Binary, slices.Clone(v.Stages), core.Time(v.Created)}
}

func checkValue(str *string, bin []byte) error {
	switch {
	case str != nil && len(bin) > 0:
		return invalidParam("You can't specify both a binary secret value and a string secret value in the same secret.")
	case bin != nil && len(bin) == 0:
		return validation("1 validation error detected: Value at 'secretBinary' failed to satisfy constraint: Member must have length greater than or equal to 1")
	case len(bin) > 65536:
		return validation("1 validation error detected: Value at 'secretBinary' failed to satisfy constraint: Member must have length less than or equal to 65536")
	case str != nil && len(*str) > 65536: // the model counts characters; AWS also counts bytes
		return core.Errorf(400, "LimitExceededException", "The secure secret must be between 1 and 65536 bytes in size.")
	}
	return nil
}

const needToken = "You must provide a ClientRequestToken value. We recommend a UUID-type value."

// checkToken refuses a write without a ClientRequestToken. SDKs send one on their own; calls from
// other pogi services (CloudFormation, RDS) come in without and get a fresh one.
func checkToken(c *core.Ctx, token string) error {
	if token == "" && !c.Internal {
		return invalidReq(needToken)
	}
	return nil
}

// checkTags refuses what AWS refuses in a tag list: too many, system tags and repeated keys.
func checkTags(tags []Tag) error {
	if len(tags) > 50 {
		return invalidReq("The request included too many tags.")
	}
	seen := map[string]bool{}
	for _, t := range tags {
		if strings.HasPrefix(strings.ToLower(t.Key), "aws:") {
			return invalidParam("You can't modify system tags. Tag key: '%s'.", t.Key)
		}
		if seen[t.Key] {
			return invalidParam("Duplicate tag keys in request")
		}
		seen[t.Key] = true
	}
	return nil
}

// same reports whether a version holds exactly this value.
func (v *Version) same(str *string, bin []byte) bool {
	return (v.String == nil) == (str == nil) && (str == nil || *v.String == *str) && bytes.Equal(v.Binary, bin)
}

// ---- secrets ----

var nameRe = regexp.MustCompile(`^[A-Za-z0-9/_+=.@!-]+$`)

func (s *Service) createSecret(c *core.Ctx, in *struct {
	Name                        string
	ClientRequestToken          string
	Description                 string
	KmsKeyId                    string
	SecretString                *string
	SecretBinary                []byte
	Tags                        []Tag
	AddReplicaRegions           []Replica
	ForceOverwriteReplicaSecret bool
	Type                        string
}) (any, error) {
	if !nameRe.MatchString(in.Name) {
		return nil, validation(badName)
	}
	if in.Type != "" { // pogi knows no partner secret types
		return nil, invalidParam("Invalid type.")
	}
	if err := checkTags(in.Tags); err != nil {
		return nil, err
	}
	if err := checkValue(in.SecretString, in.SecretBinary); err != nil {
		return nil, err
	}
	if err := checkToken(c, in.ClientRequestToken); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if old, err := s.find(c, in.Name, false); err == nil {
		if !old.Deleted.IsZero() {
			return nil, invalidReq("You can't create this secret because a secret with this name is already scheduled for deletion.")
		}
		if v := old.Versions[in.ClientRequestToken]; v != nil && in.ClientRequestToken != "" && v.same(in.SecretString, in.SecretBinary) && old.Description == in.Description {
			return &result{ARN: old.ARN, Name: old.Name, VersionId: v.ID, ReplicationStatus: old.replicaView()}, nil // a replay
		}
		return nil, core.Errorf(400, "ResourceExistsException", "The operation failed because the secret %s already exists.", in.Name)
	}
	if err := s.checkKey(c, in.KmsKeyId); err != nil {
		return nil, err
	}
	for k := range s.tombs { // the name is reused: the old secret's tombstones end
		if k == key(c.Account, c.Region, in.Name) || strings.HasPrefix(k, c.ARN("secretsmanager", "secret:"+in.Name+"-")) {
			delete(s.tombs, k)
		}
	}
	now := time.Now().UTC()
	sec := &Secret{Name: in.Name, Account: c.Account, Region: c.Region, Description: in.Description, KmsKeyID: in.KmsKeyId,
		Tags: in.Tags, TagsSet: len(in.Tags) > 0, Versions: map[string]*Version{}, Created: now, Changed: now,
		ARN: c.ARN("secretsmanager", "secret:"+in.Name+"-"+core.RandString(6, core.AlphaNum))}
	out := &result{ARN: sec.ARN, Name: sec.Name}
	if in.SecretString != nil || in.SecretBinary != nil {
		v, err := sec.put(in.ClientRequestToken, in.SecretString, in.SecretBinary, nil)
		if err != nil {
			return nil, err
		}
		out.VersionId = v.ID
	}
	s.st.Secrets[key(c.Account, c.Region, in.Name)] = sec
	s.replicate(c, sec, in.AddReplicaRegions, in.ForceOverwriteReplicaSecret)
	out.ReplicationStatus = sec.replicaView()
	return out, nil
}

func (s *Service) getSecretValue(c *core.Ctx, in *struct{ SecretId, VersionId, VersionStage string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sec, err := s.find(c, in.SecretId, true)
	if err != nil {
		// A secret force-deleted a moment ago still reads as "marked for deletion" (AWS is not read-after-write here).
		if t, ok := s.tombs[key(c.Account, c.Region, in.SecretId)]; ok && time.Since(t) < time.Second {
			return nil, invalidReq("You can't perform this operation on the secret because it was marked for deletion.")
		}
		if t, ok := s.tombs[in.SecretId]; ok && time.Since(t) < time.Second {
			return nil, invalidReq("You can't perform this operation on the secret because it was marked for deletion.")
		}
		return nil, err
	}
	v, err := sec.version(in.VersionId, in.VersionStage)
	if err != nil {
		return nil, err
	}
	if err := s.checkKeyUsable(c, sec, "decrypt"); err != nil {
		return nil, err
	}
	return sec.value(v), nil
}

type filter struct {
	Key    string
	Values []string
}

func (s *Service) batchGetSecretValue(c *core.Ctx, in *struct {
	SecretIdList []string
	Filters      []filter
	MaxResults   *int
	NextToken    string
}) (any, error) {
	switch {
	case len(in.SecretIdList) > 0 && len(in.Filters) > 0:
		return nil, invalidParam("You can't specify a secret ID list and filters in the same request.")
	case len(in.SecretIdList) == 0 && len(in.Filters) == 0:
		return nil, invalidParam("You must specify a list of Secret IDs or a filter value.")
	case len(in.SecretIdList) > 20:
		return nil, invalidParam("The secret ID list has too many IDs. You can include up to 20 secret IDs.")
	case len(in.SecretIdList) > 0 && (in.MaxResults != nil || in.NextToken != ""):
		return nil, invalidParam("Max results can only be used with filters.")
	case in.MaxResults != nil && *in.MaxResults > 20:
		return nil, invalidReq("Max results must not exceed 20.")
	}
	seen := map[string]bool{}
	for _, id := range in.SecretIdList {
		if seen[id] {
			return nil, invalidReq("Duplicate secret ID encountered: %s. You cannot enter duplicate secrets in the secret ID list.", id)
		}
		seen[id] = true
	}
	for _, f := range in.Filters {
		if !slices.Contains([]string{"description", "name", "tag-key", "tag-value", "primary-region", "owning-service", "all"}, f.Key) {
			return nil, invalidParam("Invalid filter Key: %s", f.Key)
		}
		if len(f.Values) == 0 {
			return nil, invalidParam("Invalid filter values for key: %s", f.Key)
		}
		if len(f.Values) > 10 {
			return nil, invalidParam("The filter list has too many filters. You can include up to 10 filters.")
		}
		for _, v := range f.Values {
			if len(v) > 512 {
				return nil, invalidParam("Filter value length cannot exceed 512.")
			}
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	type apiError struct{ SecretId, ErrorCode, Message string }
	out := struct {
		SecretValues []valueEntry
		Errors       []apiError
		NextToken    string `json:",omitempty"`
	}{SecretValues: []valueEntry{}, Errors: []apiError{}}
	ids := in.SecretIdList
	if len(in.Filters) > 0 {
		max := 0
		if in.MaxResults != nil {
			max = *in.MaxResults
		}
		list, next, err := s.list(c, in.Filters, false, "", "", in.NextToken, max)
		if err != nil {
			return nil, err
		}
		ids, out.NextToken = nil, next
		for _, sec := range list {
			ids = append(ids, sec.ARN)
		}
	}
	for _, id := range ids {
		sec, err := s.find(c, id, true)
		var v *Version
		if err == nil {
			v, err = sec.version("", "")
		}
		if err != nil {
			e := core.AsError(err)
			if e.Code == "InvalidParameterException" { // a too-long id is an invalid name here
				e = core.AsError(validation(badName))
			}
			out.Errors = append(out.Errors, apiError{id, e.Code, e.Msg})
			continue
		}
		out.SecretValues = append(out.SecretValues, sec.value(v))
	}
	return &out, nil
}

func (s *Service) putSecretValue(c *core.Ctx, in *struct {
	SecretId           string
	ClientRequestToken string
	SecretString       *string
	SecretBinary       []byte
	VersionStages      []string
	RotationToken      string
}) (any, error) {
	if err := checkValue(in.SecretString, in.SecretBinary); err != nil {
		return nil, err
	}
	if in.SecretString == nil && in.SecretBinary == nil {
		return nil, invalidReq("You must provide either SecretString or SecretBinary.")
	}
	if in.RotationToken != "" && len(in.RotationToken) != 36 {
		return nil, invalidParam("Invalid rotation token value format.")
	}
	if err := checkToken(c, in.ClientRequestToken); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sec, err := s.find(c, in.SecretId, true)
	if err != nil {
		return nil, err
	}
	if err := s.guardReplica(sec); err != nil {
		return nil, err
	}
	if err := s.checkKeyUsable(c, sec, "encrypt"); err != nil {
		return nil, err
	}
	v, err := sec.put(in.ClientRequestToken, in.SecretString, in.SecretBinary, in.VersionStages)
	if err != nil {
		return nil, err
	}
	return &result{ARN: sec.ARN, Name: sec.Name, VersionId: v.ID, VersionStages: slices.Clone(v.Stages)}, nil
}

func (s *Service) updateSecret(c *core.Ctx, in *struct {
	SecretId           string
	ClientRequestToken string
	Description        *string
	KmsKeyId           *string
	SecretString       *string
	SecretBinary       []byte
	Type               string
}) (any, error) {
	if err := checkValue(in.SecretString, in.SecretBinary); err != nil {
		return nil, err
	}
	hasValue := in.SecretString != nil || in.SecretBinary != nil
	if hasValue {
		if err := checkToken(c, in.ClientRequestToken); err != nil {
			return nil, err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sec, err := s.find(c, in.SecretId, true)
	if err != nil {
		return nil, err
	}
	if err := s.guardReplica(sec); err != nil {
		return nil, err
	}
	if in.KmsKeyId != nil {
		if err := s.checkKey(c, *in.KmsKeyId); err != nil {
			return nil, err
		}
	}
	out := &result{ARN: sec.ARN, Name: sec.Name}
	if hasValue {
		if err := s.checkKeyUsable(c, sec, "encrypt"); err != nil {
			return nil, err
		}
		v, err := sec.put(in.ClientRequestToken, in.SecretString, in.SecretBinary, nil)
		if err != nil {
			return nil, err
		}
		for _, o := range sec.Versions { // UpdateSecret leaves no pending rotation version behind
			if o != v && !slices.Contains(o.Stages, "AWSCURRENT") {
				o.Stages = drop(o.Stages, "AWSPENDING")
			}
		}
		out.VersionId = v.ID
	}
	if in.Description != nil {
		sec.Description = *in.Description
	}
	if in.KmsKeyId != nil {
		sec.KmsKeyID = *in.KmsKeyId
	}
	sec.Changed = time.Now().UTC()
	return out, nil
}

func (s *Service) updateSecretVersionStage(c *core.Ctx, in *struct{ SecretId, VersionStage, RemoveFromVersionId, MoveToVersionId string }) (any, error) {
	return s.update(c, in.SecretId, true, func(sec *Secret) error {
		if err := s.guardReplica(sec); err != nil {
			return err
		}
		label := in.VersionStage
		holder := sec.byStage(label)
		switch {
		case in.MoveToVersionId == "" && in.RemoveFromVersionId == "":
			return invalidParam("You must specify MoveToVersionId or RemoveFromVersionId.")
		case in.RemoveFromVersionId != "" && (holder == nil || holder.ID != in.RemoveFromVersionId):
			if label == "AWSCURRENT" && in.MoveToVersionId != "" && holder != nil {
				return invalidParam("When you move staging label AWSCURRENT, if you specify RemoveFromVersionId, it must be set to the version that currently has the staging label %s.", holder.ID)
			}
			return invalidParam("The staging label %s isn't attached to the version %s.", label, in.RemoveFromVersionId)
		case in.MoveToVersionId == "" && label == "AWSCURRENT":
			return invalidParam("You can only move staging label AWSCURRENT to a different secret version. It can't be completely removed.")
		case in.RemoveFromVersionId == "" && holder != nil && holder.ID != in.MoveToVersionId:
			return invalidParam("The parameter RemoveFromVersionId can't be empty. Staging label %s is currently attached to version %s, so you must explicitly reference that version in RemoveFromVersionId.", label, holder.ID)
		case in.MoveToVersionId == "":
			holder.Stages = drop(holder.Stages, label)
			sec.Changed = time.Now().UTC()
			return nil
		}
		v := sec.Versions[in.MoveToVersionId]
		if v == nil {
			return core.Errorf(400, "ResourceNotFoundException", "Secrets Manager can't find the specified secret value for VersionId: %s", in.MoveToVersionId)
		}
		if custom := slices.DeleteFunc(slices.Clone(v.Stages), func(l string) bool { return strings.HasPrefix(l, "AWS") }); len(custom) >= 20 && !slices.Contains(v.Stages, label) && !strings.HasPrefix(label, "AWS") {
			return core.Errorf(400, "LimitExceededException", "You exceeded the maximum number of staging labels allowed on a secret.")
		}
		sec.stage(label, v)
		return nil
	})
}

// describeOutput is DescribeSecret's output and a ListSecrets entry.
type describeOutput struct {
	ARN                    string
	Name                   string
	Description            string              `json:",omitempty"`
	KmsKeyId               string              `json:",omitempty"`
	RotationEnabled        *bool               `json:",omitempty"`
	RotationLambdaARN      string              `json:",omitempty"`
	RotationRules          *RotationRules      `json:",omitempty"`
	LastRotatedDate        core.Time           `json:",omitzero"`
	LastChangedDate        core.Time           `json:",omitzero"`
	LastAccessedDate       core.Time           `json:",omitzero"`
	DeletedDate            core.Time           `json:",omitzero"`
	NextRotationDate       core.Time           `json:",omitzero"`
	CreatedDate            core.Time           `json:",omitzero"`
	Tags                   *[]Tag              `json:",omitempty"`
	Type                   string              `json:",omitempty"`
	VersionIdsToStages     map[string][]string `json:",omitempty"`
	SecretVersionsToStages map[string][]string `json:",omitempty"`
	PrimaryRegion          string              `json:",omitempty"`
	ReplicationStatus      []Replica           `json:",omitempty"`
}

func (sec *Secret) describe(list bool) *describeOutput {
	o := &describeOutput{ARN: sec.ARN, Name: sec.Name, Description: sec.Description, KmsKeyId: sec.KmsKeyID, Type: sec.Type,
		RotationLambdaARN: sec.RotationLambda, LastRotatedDate: core.Time(sec.Rotated), LastChangedDate: core.Time(sec.Changed),
		LastAccessedDate: core.Time(sec.Accessed), DeletedDate: core.Time(sec.Deleted), CreatedDate: core.Time(sec.Created),
		ReplicationStatus: sec.replicaView(), PrimaryRegion: sec.PrimaryRegion}
	if sec.TagsSet || len(sec.Tags) > 0 {
		tags := slices.Clone(sec.Tags)
		if tags == nil {
			tags = []Tag{}
		}
		o.Tags = &tags
	}
	if sec.Rotation || sec.RotationLambda != "" || sec.RotationSeen {
		on := sec.Rotation
		o.RotationEnabled = &on
	}
	if r := sec.RotationRules; r != nil && (r.AutomaticallyAfterDays > 0 || r.Duration != "" || r.ScheduleExpression != "") {
		rules := *r
		if rules.AutomaticallyAfterDays == 0 && rules.ScheduleExpression != "" { // AWS reports the interval of a schedule in days
			n1, _ := nextSchedule(rules.ScheduleExpression, time.Now().UTC())
			n2, _ := nextSchedule(rules.ScheduleExpression, n1)
			rules.AutomaticallyAfterDays = max(1, int64(n2.Sub(n1).Hours()/24+0.5))
		}
		o.RotationRules = &rules
		if sec.Rotation {
			o.NextRotationDate = core.Time(sec.nextRotation(time.Now().UTC()))
		}
	}
	if len(sec.Replicas) > 0 && sec.PrimaryRegion == "" {
		o.PrimaryRegion = sec.Region
	}
	stages := map[string][]string{} // versions without labels are deprecated and not shown
	for id, v := range sec.Versions {
		if len(v.Stages) > 0 {
			stages[id] = slices.Clone(v.Stages)
		}
	}
	if list {
		o.SecretVersionsToStages = stages
	} else {
		o.VersionIdsToStages = stages
	}
	return o
}

func (s *Service) describeSecret(c *core.Ctx, in *struct{ SecretId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sec, err := s.find(c, in.SecretId, false)
	if err != nil {
		return nil, err
	}
	return sec.describe(false), nil
}

// page slices n items for an offset NextToken and a page size (def when unset).
func page(n int, token string, size, def int) (start, end int, next string, err error) {
	if token != "" {
		if start, err = strconv.Atoi(token); err != nil || start < 0 {
			return 0, 0, "", core.Errorf(400, "InvalidNextTokenException", "The pagination token is no longer valid.")
		}
	}
	if size <= 0 {
		size = def
	}
	start = min(start, n)
	end = min(start+size, n)
	if end < n {
		next = strconv.Itoa(end)
	}
	return start, end, next, nil
}

// list returns the caller's matching secrets, sorted and paged. Lock held.
func (s *Service) list(c *core.Ctx, filters []filter, deleted bool, sortBy, order, token string, max int) ([]*Secret, string, error) {
	var all []*Secret
	for k, sec := range s.st.Secrets {
		switch {
		case sec.Account != c.Account || sec.Region != c.Region:
		case !sec.PurgeAt.IsZero() && time.Now().After(sec.PurgeAt):
			delete(s.st.Secrets, k)
		case (deleted || sec.Deleted.IsZero()) && sec.matches(filters):
			all = append(all, sec)
		}
	}
	sort.Slice(all, func(i, j int) bool {
		a, b := all[i], all[j]
		switch sortBy {
		case "name":
			return a.Name < b.Name
		case "last-changed-date":
			return a.Changed.Before(b.Changed)
		case "last-accessed-date":
			return a.Accessed.Before(b.Accessed)
		}
		return a.Created.Before(b.Created) || a.Created.Equal(b.Created) && a.Name < b.Name
	})
	if order == "desc" {
		slices.Reverse(all)
	}
	start, end, next, err := page(len(all), token, max, 100)
	if err != nil {
		return nil, "", err
	}
	return all[start:end], next, nil
}

func (sec *Secret) matches(filters []filter) bool {
	for _, f := range filters {
		var fields []string
		fold, words := false, false
		switch f.Key {
		case "name":
			fields = []string{sec.Name}
		case "description": // any word of it, in any case, as AWS matches it
			fields, fold, words = []string{sec.Description}, true, true
		case "primary-region":
			fields = []string{sec.Region}
			if sec.PrimaryRegion != "" {
				fields = []string{sec.PrimaryRegion}
			}
		case "owning-service":
		case "tag-key", "tag-value", "all":
			for _, t := range sec.Tags {
				if f.Key != "tag-value" {
					fields = append(fields, t.Key)
				}
				if f.Key != "tag-key" {
					fields = append(fields, t.Value)
				}
			}
			if f.Key == "all" {
				fields, fold, words = append(fields, sec.Name, sec.Description), true, true
			}
		}
		// Positive values are ORed; each negated value must also be absent.
		pos, ok := false, true
		for _, v := range f.Values {
			if neg, found := strings.CutPrefix(v, "!"); found {
				if prefixMatch(fields, neg, fold, words) {
					ok = false
				}
			} else if prefixMatch(fields, v, fold, words) {
				pos = true
			}
		}
		if !ok || !pos && slices.ContainsFunc(f.Values, func(v string) bool { return !strings.HasPrefix(v, "!") }) {
			return false
		}
	}
	return true
}

func prefixMatch(fields []string, v string, fold, words bool) bool {
	if fold {
		v = strings.ToLower(v)
	}
	for _, f := range fields {
		if fold {
			f = strings.ToLower(f)
		}
		if strings.HasPrefix(f, v) {
			return true
		}
		if words && slices.ContainsFunc(strings.FieldsFunc(f, func(r rune) bool { return strings.ContainsRune("/_+=.@- ", r) }), func(w string) bool { return strings.HasPrefix(w, v) }) {
			return true
		}
	}
	return false
}

func (s *Service) listSecrets(c *core.Ctx, in *struct {
	Filters                []filter
	IncludePlannedDeletion bool
	MaxResults             int
	NextToken              string
	SortBy                 string
	SortOrder              string
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	list, next, err := s.list(c, in.Filters, in.IncludePlannedDeletion, in.SortBy, in.SortOrder, in.NextToken, in.MaxResults)
	if err != nil {
		return nil, err
	}
	out := struct {
		SecretList []*describeOutput
		NextToken  string `json:",omitempty"`
	}{SecretList: []*describeOutput{}, NextToken: next}
	for _, sec := range list {
		out.SecretList = append(out.SecretList, sec.describe(true))
	}
	return &out, nil
}

func (s *Service) listSecretVersionIds(c *core.Ctx, in *struct {
	SecretId          string
	IncludeDeprecated bool
	MaxResults        int
	NextToken         string
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sec, err := s.find(c, in.SecretId, false)
	if err != nil {
		return nil, err
	}
	var vs []*Version
	for _, v := range sec.Versions {
		if len(v.Stages) > 0 || in.IncludeDeprecated {
			vs = append(vs, v)
		}
	}
	sort.Slice(vs, func(i, j int) bool { // oldest first, as AWS lists them
		return vs[i].Created.Before(vs[j].Created) || vs[i].Created.Equal(vs[j].Created) && vs[i].ID < vs[j].ID
	})
	start, end, next, err := page(len(vs), in.NextToken, in.MaxResults, 100)
	if err != nil {
		return nil, err
	}
	type entry struct {
		VersionId        string
		VersionStages    []string  `json:",omitempty"`
		CreatedDate      core.Time `json:",omitzero"`
		LastAccessedDate core.Time `json:",omitzero"`
		KmsKeyIds        []string
	}
	out := struct {
		ARN, Name string
		Versions  []entry
		NextToken string `json:",omitempty"`
	}{ARN: sec.ARN, Name: sec.Name, Versions: []entry{}, NextToken: next}
	kms := "DefaultEncryptionKey"
	if sec.KmsKeyID != "" {
		kms = sec.KmsKeyID
	}
	for _, v := range vs[start:end] {
		out.Versions = append(out.Versions, entry{v.ID, slices.Clone(v.Stages), core.Time(v.Created), core.Time(v.Accessed), []string{kms}})
	}
	return &out, nil
}

func (s *Service) deleteSecret(c *core.Ctx, in *struct {
	SecretId                   string
	RecoveryWindowInDays       *int
	ForceDeleteWithoutRecovery bool
}) (any, error) {
	days := 30
	switch {
	case in.ForceDeleteWithoutRecovery && in.RecoveryWindowInDays != nil:
		return nil, invalidParam("You can't use ForceDeleteWithoutRecovery in conjunction with RecoveryWindowInDays.")
	case in.RecoveryWindowInDays != nil:
		days = *in.RecoveryWindowInDays
	}
	if days < 7 || days > 30 {
		return nil, invalidParam("The RecoveryWindowInDays value must be between 7 and 30 days (inclusive).")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sec, err := s.find(c, in.SecretId, false)
	if err != nil {
		return nil, err
	}
	if err := s.guardReplica(sec); err != nil {
		return nil, err
	}
	if len(sec.Replicas) > 0 {
		regions := make([]string, len(sec.Replicas))
		for i, r := range sec.Replicas {
			regions[i] = r.Region
		}
		return nil, invalidParam("You can't delete secret %s that still has replica regions [%s].", sec.ARN, strings.Join(regions, ", "))
	}
	now := time.Now().UTC()
	if in.ForceDeleteWithoutRecovery {
		delete(s.st.Secrets, key(sec.Account, sec.Region, sec.Name))
		if !c.Internal { // calls from other pogi services (stack teardown) are not tombstoned
			if s.tombs == nil {
				s.tombs = map[string]time.Time{}
			}
			s.tombs[key(sec.Account, sec.Region, sec.Name)], s.tombs[sec.ARN] = now, now
		}
		return &result{ARN: sec.ARN, Name: sec.Name, DeletionDate: core.Time(now)}, nil
	}
	if !sec.Deleted.IsZero() { // deleting again moves the date
		sec.Deleted, sec.PurgeAt = now, now.AddDate(0, 0, days)
		return &result{ARN: sec.ARN, Name: sec.Name, DeletionDate: core.Time(sec.PurgeAt)}, nil
	}
	sec.Deleted, sec.PurgeAt = now, now.AddDate(0, 0, days)
	sec.Rotation = false // a restore does not turn rotation back on
	return &result{ARN: sec.ARN, Name: sec.Name, DeletionDate: core.Time(sec.PurgeAt)}, nil
}

func (s *Service) restoreSecret(c *core.Ctx, in *struct{ SecretId string }) (any, error) {
	return s.update(c, in.SecretId, false, func(sec *Secret) error {
		sec.Deleted, sec.PurgeAt, sec.Changed = time.Time{}, time.Time{}, time.Now().UTC()
		return nil
	})
}

func (s *Service) tagResource(c *core.Ctx, in *struct {
	SecretId string
	Tags     []Tag
}) (any, error) {
	if err := checkTags(in.Tags); err != nil {
		return nil, err
	}
	_, err := s.update(c, in.SecretId, true, func(sec *Secret) error {
		if err := s.guardReplica(sec); err != nil {
			return err
		}
		tags := slices.Clone(sec.Tags)
		for _, t := range in.Tags {
			if i := slices.IndexFunc(tags, func(x Tag) bool { return x.Key == t.Key }); i >= 0 {
				tags[i] = t
			} else {
				tags = append(tags, t)
			}
		}
		if len(tags) > 50 {
			return invalidReq("The request included too many tags.")
		}
		sec.Tags, sec.TagsSet, sec.Changed = tags, true, time.Now().UTC()
		return nil
	})
	return nil, err
}

func (s *Service) untagResource(c *core.Ctx, in *struct {
	SecretId string
	TagKeys  []string
}) (any, error) {
	_, err := s.update(c, in.SecretId, true, func(sec *Secret) error {
		if err := s.guardReplica(sec); err != nil {
			return err
		}
		sec.Tags = slices.DeleteFunc(sec.Tags, func(t Tag) bool { return slices.Contains(in.TagKeys, t.Key) })
		sec.TagsSet, sec.Changed = true, time.Now().UTC()
		return nil
	})
	return nil, err
}

// ---- random passwords ----

func (s *Service) getRandomPassword(c *core.Ctx, in *struct {
	PasswordLength          *int
	ExcludeCharacters       string
	ExcludeNumbers          bool
	ExcludePunctuation      bool
	ExcludeUppercase        bool
	ExcludeLowercase        bool
	IncludeSpace            bool
	RequireEachIncludedType *bool
}) (any, error) {
	n := 32
	if in.PasswordLength != nil {
		n = *in.PasswordLength
	}
	if n < 1 || n > 4096 {
		return nil, invalidParam("PasswordLength must be between 1 and 4096.")
	}
	if in.ExcludeLowercase && in.ExcludeUppercase && in.ExcludeNumbers && in.ExcludePunctuation && !in.IncludeSpace {
		return nil, invalidReq("All characters have been excluded from selection.")
	}
	keep := func(set string) string {
		return strings.Map(func(r rune) rune {
			if strings.ContainsRune(in.ExcludeCharacters, r) {
				return -1
			}
			return r
		}, set)
	}
	require := in.RequireEachIncludedType == nil || *in.RequireEachIncludedType
	var classes []string // each must appear once when RequireEachIncludedType
	for _, cl := range []struct {
		skip  bool
		chars string
	}{
		{in.ExcludeLowercase, "abcdefghijklmnopqrstuvwxyz"},
		{in.ExcludeUppercase, "ABCDEFGHIJKLMNOPQRSTUVWXYZ"},
		{in.ExcludeNumbers, "0123456789"},
		{in.ExcludePunctuation, "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~"},
	} {
		if cl.skip {
			continue
		}
		chars := keep(cl.chars)
		if chars == "" && require { // a class the caller wants, with every character excluded
			return nil, invalidParam("All characters of the desired type have been excluded.")
		}
		if chars != "" {
			classes = append(classes, chars)
		}
	}
	all := strings.Join(classes, "")
	if in.IncludeSpace {
		all += keep(" ")
	}
	if all == "" {
		return nil, invalidParam("All characters of the desired type have been excluded.")
	}
	pw := make([]byte, n)
	for i := range pw {
		pw[i] = all[randN(len(all))]
	}
	if require {
		if n < len(classes) {
			return nil, invalidParam("Password length is too short based on the required types.")
		}
		pos := make([]int, n) // a partial shuffle picks distinct positions for one character of each class
		for i := range pos {
			pos[i] = i
		}
		for i, cl := range classes {
			j := i + randN(n-i)
			pos[i], pos[j] = pos[j], pos[i]
			pw[pos[i]] = cl[randN(len(cl))]
		}
	}
	return map[string]string{"RandomPassword": string(pw)}, nil
}

func randN(n int) int {
	v, _ := rand.Int(rand.Reader, big.NewInt(int64(n)))
	return int(v.Int64())
}

// ---- resource policies ----

var policyAction = regexp.MustCompile(`(?i)^[a-z0-9-]+:[a-z0-9*?]+$`)

func malformed(msg string) error {
	return core.Errorf(400, "MalformedPolicyDocumentException", "%s", msg)
}

// checkPolicy parses a resource policy. It refuses what AWS refuses (a syntax problem or a principal
// it can't use) and returns the findings ValidateResourcePolicy reports without refusing.
func checkPolicy(doc string) (findings []policyFinding, err error) {
	const syntax = "This resource policy contains a syntax error."
	var p struct {
		Version   string
		Statement json.RawMessage
	}
	if json.Unmarshal([]byte(doc), &p) != nil || len(p.Statement) == 0 || p.Version != "2012-10-17" && p.Version != "2008-10-17" && p.Version != "" {
		return nil, malformed(syntax)
	}
	var stmts []map[string]any
	if json.Unmarshal(p.Statement, &stmts) != nil {
		var one map[string]any
		if json.Unmarshal(p.Statement, &one) != nil {
			return nil, malformed(syntax)
		}
		stmts = []map[string]any{one}
	}
	if len(stmts) == 0 {
		return nil, malformed(syntax)
	}
	for _, st := range stmts {
		if e, _ := st["Effect"].(string); e != "Allow" && e != "Deny" {
			return nil, malformed(syntax)
		}
		pr, hasPrincipal := st["Principal"]
		if !hasPrincipal {
			return nil, malformed(syntax)
		}
		for _, who := range principals(pr) {
			if who != "*" && !strings.HasPrefix(who, "arn:") && !regexp.MustCompile(`^\d{12}$`).MatchString(who) {
				return nil, malformed("This resource policy contains an unsupported principal.")
			}
		}
		if st["Action"] == nil && st["NotAction"] == nil {
			findings = append(findings, policyFinding{"MalformedCheck", "Missing required field Action"})
		}
		if st["Effect"] == "Allow" && slices.Contains(principals(pr), "*") && !scoped(st["Condition"]) {
			findings = append(findings, policyFinding{"BlockPublicPolicyCheck", "You can not attach a resource policy that grants Public access to your secret."})
		}
	}
	return findings, nil
}

type policyFinding struct{ CheckName, ErrorMessage string }

// principals lists the principal strings of a statement ("*", or the values under AWS, Service, ...).
func principals(p any) []string {
	var out []string
	switch v := p.(type) {
	case string:
		out = append(out, v)
	case map[string]any:
		for _, x := range v {
			switch y := x.(type) {
			case string:
				out = append(out, y)
			case []any:
				for _, e := range y {
					if str, ok := e.(string); ok {
						out = append(out, str)
					}
				}
			}
		}
	}
	return out
}

// scoped reports whether a condition limits who the wildcard principal is (an account, an
// organization or a principal ARN), which makes the statement not public.
func scoped(cond any) bool {
	m, _ := cond.(map[string]any)
	for _, keys := range m {
		for k := range keys.(map[string]any) {
			switch strings.ToLower(k) {
			case "aws:principalaccount", "aws:principalorgid", "aws:principalarn", "aws:principalorgpaths", "aws:sourceaccount", "aws:sourceorgid", "aws:sourcearn", "aws:userid", "aws:sourceowner":
				return true
			}
		}
	}
	return false
}

func (s *Service) getResourcePolicy(c *core.Ctx, in *struct{ SecretId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sec, err := s.find(c, in.SecretId, true)
	if err != nil {
		return nil, err
	}
	return &struct {
		ARN, Name      string
		ResourcePolicy string `json:",omitempty"`
		PolicyName     string `json:",omitempty"`
	}{sec.ARN, sec.Name, sec.Policy, "default"}, nil
}

func (s *Service) putResourcePolicy(c *core.Ctx, in *struct {
	SecretId, ResourcePolicy string
	BlockPublicPolicy        *bool
}) (any, error) {
	if len(in.ResourcePolicy) > 20480 {
		return nil, invalidParam("ResourcePolicy exceeds size limit.")
	}
	findings, err := checkPolicy(in.ResourcePolicy)
	if err != nil {
		return nil, err
	}
	for _, f := range findings {
		if f.CheckName == "MalformedCheck" || f.CheckName == "BlockPublicPolicyCheck" && in.BlockPublicPolicy != nil && *in.BlockPublicPolicy {
			if f.CheckName == "MalformedCheck" {
				return nil, malformed("This resource policy contains a syntax error.")
			}
			return nil, core.Errorf(400, "PublicPolicyException", "%s", f.ErrorMessage)
		}
	}
	return s.update(c, in.SecretId, true, func(sec *Secret) error {
		if err := s.guardReplica(sec); err != nil {
			return err
		}
		sec.Policy = in.ResourcePolicy
		return nil
	})
}

func (s *Service) deleteResourcePolicy(c *core.Ctx, in *struct{ SecretId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sec, err := s.find(c, in.SecretId, true)
	if err != nil {
		return nil, err
	}
	if err := s.guardReplica(sec); err != nil {
		return nil, err
	}
	sec.Policy = ""
	return &struct{ ARN, Name, PolicyName string }{sec.ARN, sec.Name, "default"}, nil
}

func (s *Service) validateResourcePolicy(c *core.Ctx, in *struct{ SecretId, ResourcePolicy string }) (any, error) {
	if len(in.ResourcePolicy) > 20480 {
		return nil, invalidParam("ResourcePolicy exceeds size limit.")
	}
	findings, err := checkPolicy(in.ResourcePolicy)
	if err != nil {
		return nil, err
	}
	if in.SecretId != "" {
		if err := checkID(in.SecretId); err != nil {
			return nil, err
		}
	}
	if findings == nil {
		findings = []policyFinding{}
	}
	return map[string]any{"PolicyValidationPassed": len(findings) == 0, "ValidationErrors": findings}, nil
}

// ---- rotation ----

// checkRules checks a RotationRules the way AWS words it: a field out of range is a validation error
// and a schedule that breaks the grammar is an invalid parameter.
func checkRules(r *RotationRules) error {
	if r == nil {
		return nil
	}
	const pre = "1 validation error detected: Value "
	switch {
	case r.Duration != "" && !durationRe.MatchString(r.Duration):
		return validation(pre + "'" + r.Duration + "' at 'rotationRules.duration' failed to satisfy constraint: Member must satisfy regular expression pattern: [0-9]+h")
	case len(r.Duration) > 3:
		return validation(pre + "'" + r.Duration + "' at 'rotationRules.duration' failed to satisfy constraint: Member must have length less than or equal to 3")
	case r.AutomaticallyAfterDays > 1000:
		return validation(pre + "'" + strconv.FormatInt(r.AutomaticallyAfterDays, 10) + "' at 'rotationRules.automaticallyAfterDays' failed to satisfy constraint: Member must have value less than or equal to 1000")
	case r.AutomaticallyAfterDays < 0:
		return validation(pre + "'" + strconv.FormatInt(r.AutomaticallyAfterDays, 10) + "' at 'rotationRules.automaticallyAfterDays' failed to satisfy constraint: Member must have value greater than or equal to 1")
	case r.ScheduleExpression != "" && !scheduleCharsRe.MatchString(r.ScheduleExpression):
		return validation(pre + "'" + r.ScheduleExpression + "' at 'rotationRules.scheduleExpression' failed to satisfy constraint: Member must satisfy regular expression pattern: [0-9A-Za-z\\(\\)#\\?\\*\\-\\/, ]+")
	case r.ScheduleExpression != "" && r.AutomaticallyAfterDays > 0:
		return invalidParam("You can't specify both AutomaticallyAfterDays and ScheduleExpression.")
	case r.Duration != "" && r.ScheduleExpression == "" && r.AutomaticallyAfterDays == 0:
		return invalidParam("You must provide a schedule expression or rotation frequency when using the duration option.")
	case r.ScheduleExpression != "":
		if _, ok := nextSchedule(r.ScheduleExpression, time.Now().UTC()); !ok {
			return invalidParam("Invalid schedule expression.")
		}
	}
	return nil
}

var (
	durationRe      = regexp.MustCompile(`^[0-9]+h$`)
	scheduleCharsRe = regexp.MustCompile(`^[0-9A-Za-z()#?*/, -]+$`)
	lambdaARNRe     = regexp.MustCompile(`^arn:aws[a-z-]*:lambda:[a-z0-9-]+:\d{12}:function:[A-Za-z0-9-_]+(:[A-Za-z0-9-_$]+)?$`)
)

// canInvoke reports whether the function's resource policy lets Secrets Manager call it. A function that
// does not exist has no policy, so it can't be called either. Without a Lambda service there is nothing to ask.
func (s *Service) canInvoke(c *core.Ctx, fn string) bool {
	if s.hub == nil {
		return true
	}
	src, ok := s.hub.Service("lambda").(interface {
		ResourcePolicy(arn string) (doc string, exists bool)
	})
	if !ok {
		return true
	}
	doc, found := src.ResourcePolicy(fn)
	return found && strings.Contains(doc, "secretsmanager.amazonaws.com")
}

func (s *Service) rotateSecret(c *core.Ctx, in *struct {
	SecretId           string
	ClientRequestToken string
	RotationLambdaARN  string
	RotationRules      *RotationRules
	RotateImmediately  *bool
}) (any, error) {
	if err := checkRules(in.RotationRules); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sec, err := s.find(c, in.SecretId, true)
	if err != nil {
		return nil, err
	}
	if err := s.guardReplica(sec); err != nil {
		return nil, err
	}
	fn := sec.RotationLambda
	if in.RotationLambdaARN != "" {
		if !lambdaARNRe.MatchString(in.RotationLambdaARN) {
			return nil, invalidReq("Invalid rotation Lambda ARN. Ensure the ARN matches format arn:aws:lambda:%s:<account>:function:<functionName>.", c.Region)
		}
		fn = in.RotationLambdaARN
	}
	if fn == "" {
		return nil, invalidReq("No Lambda rotation function ARN is associated with this secret.")
	}
	if !s.canInvoke(c, fn) {
		return nil, core.Errorf(400, "AccessDeniedException", "Secrets Manager cannot invoke the specified Lambda function. Ensure that the function policy grants access to the principal secretsmanager.amazonaws.com.")
	}
	token := in.ClientRequestToken
	if pend := sec.byStage("AWSPENDING"); pend != nil && !slices.Contains(pend.Stages, "AWSCURRENT") {
		if token != "" && token != pend.ID && sec.Pending != "" {
			return nil, invalidReq("A previous rotation isn't complete. That rotation will be reattempted.")
		}
		if token == "" {
			token = pend.ID // pick the stuck rotation up again
		}
	}
	if token == "" {
		token = core.UUID()
	}
	sec.RotationLambda, sec.Rotation, sec.RotationSeen, sec.RotationSet = fn, true, true, time.Now().UTC()
	if in.RotationRules != nil {
		sec.RotationRules = in.RotationRules
	}
	out := &result{ARN: sec.ARN, Name: sec.Name, VersionId: token}
	if in.RotateImmediately != nil && !*in.RotateImmediately {
		return out, nil // ponytail: scheduled rotations don't fire; RotateSecret rotates on demand
	}
	if sec.Versions[token] == nil {
		sec.Versions[token] = &Version{ID: token, Stages: []string{}, Created: time.Now().UTC()}
	}
	sec.stage("AWSPENDING", sec.Versions[token])
	sec.Pending = token
	go s.runRotation(c.Account, c.Region, sec.ARN, fn, token)
	return out, nil
}

// runRotation drives the rotation function through its four steps, as AWS does after RotateSecret has
// answered. A failed step leaves the AWSPENDING version in place for the next call to pick up.
func (s *Service) runRotation(account, region, arn, fn, token string) {
	// The function calls back into pogi to read and write the pending version.
	for _, step := range []string{"createSecret", "setSecret", "testSecret", "finishSecret"} {
		payload, _ := json.Marshal(map[string]string{"Step": step, "SecretId": arn, "ClientRequestToken": token})
		if _, err := s.hub.Invoke(fn, payload); err != nil {
			return
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sec, err := s.find(&core.Ctx{Account: account, Region: region}, arn, true)
	if err != nil {
		return
	}
	sec.Pending = ""
	v := sec.Versions[token]
	if v == nil || v.String == nil && v.Binary == nil {
		return
	}
	sec.stage("AWSCURRENT", v) // a no-op when finishSecret already moved it
	v.Stages = drop(v.Stages, "AWSPENDING")
	sec.Rotated = time.Now().UTC()
}

func (s *Service) cancelRotateSecret(c *core.Ctx, in *struct{ SecretId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sec, err := s.find(c, in.SecretId, true)
	if err != nil {
		return nil, err
	}
	sec.Rotation, sec.RotationSeen, sec.Pending = false, true, ""
	out := &result{ARN: sec.ARN, Name: sec.Name}
	if v := sec.byStage("AWSPENDING"); v != nil && !slices.Contains(v.Stages, "AWSCURRENT") {
		out.VersionId = v.ID // the unfinished version, for the caller to clean up
	}
	return out, nil
}

// ---- replication (metadata only) ----

// replicate adds replica Regions to a secret: each becomes a secret of its own in that Region, kept in
// step with the primary by mirror. A Region that holds a same-named secret fails unless force is set;
// so does a Region whose key doesn't exist. Lock held.
func (s *Service) replicate(c *core.Ctx, sec *Secret, add []Replica, force bool) {
	for _, r := range add {
		r.added = time.Now()
		r.Status, r.StatusMessage = "InSync", "Replication succeeded"
		if r.KmsKeyId == "" {
			r.KmsKeyId = "alias/aws/secretsmanager"
		}
		k := key(sec.Account, r.Region, sec.Name)
		switch other := s.st.Secrets[k]; {
		case other != nil && other.PrimaryRegion != sec.Region && !force:
			r.Status, r.StatusMessage = "Failed", fmt.Sprintf("Replication failed: a secret named %s already exists in Region %s.", sec.Name, r.Region)
		case s.checkKeyIn(sec.Account, r.Region, r.KmsKeyId) != nil:
			r.Status, r.StatusMessage = "Failed", fmt.Sprintf("Replication failed: the KMS key %s does not exist in Region %s.", r.KmsKeyId, r.Region)
		}
		sec.Replicas = slices.DeleteFunc(sec.Replicas, func(x Replica) bool { return x.Region == r.Region })
		sec.Replicas = append(sec.Replicas, r)
	}
	if len(add) > 0 {
		sec.Changed = time.Now().UTC()
	}
}

// mirrorAll brings every replica secret in step with its primary and drops replicas whose primary is gone. Lock held.
func (s *Service) mirrorAll() {
	for k, sec := range s.st.Secrets {
		if sec.PrimaryRegion != "" {
			if p := s.st.Secrets[key(sec.Account, sec.PrimaryRegion, sec.Name)]; p == nil || !slices.ContainsFunc(p.Replicas, func(r Replica) bool { return r.Region == sec.Region }) {
				delete(s.st.Secrets, k)
			}
			continue
		}
		for _, r := range sec.Replicas {
			rk := key(sec.Account, r.Region, sec.Name)
			if r.Status != "InSync" {
				if o := s.st.Secrets[rk]; o != nil && o.PrimaryRegion == sec.Region {
					delete(s.st.Secrets, rk)
				}
				continue
			}
			c := *sec
			c.Region, c.PrimaryRegion, c.KmsKeyID, c.Replicas = r.Region, sec.Region, r.KmsKeyId, nil
			c.ARN = strings.Replace(sec.ARN, ":"+sec.Region+":", ":"+r.Region+":", 1)
			c.Rotation, c.RotationLambda, c.RotationRules = false, "", nil
			c.Tags, c.Versions = slices.Clone(sec.Tags), map[string]*Version{}
			for id, v := range sec.Versions {
				vc := *v
				vc.Stages = slices.Clone(v.Stages)
				c.Versions[id] = &vc
			}
			s.st.Secrets[rk] = &c
		}
	}
}

// replicaView is the replication status of a secret as the API shows it: a new replica reports
// InProgress for a moment before it is InSync.
func (sec *Secret) replicaView() []Replica {
	var out []Replica
	for _, r := range sec.Replicas {
		if r.Status == "InSync" && time.Since(r.added) < 2*time.Second {
			r.Status, r.StatusMessage = "InProgress", ""
		}
		out = append(out, r)
	}
	return out
}

const replicaOnly = "Operation not permitted on a replica secret. Call must be made in primary secret's region."

// guardReplica refuses a write to a replica secret: only its primary may change it. Lock held.
func (s *Service) guardReplica(sec *Secret) error {
	if sec.PrimaryRegion != "" {
		return invalidParam(replicaOnly)
	}
	return nil
}

func (s *Service) replicateSecretToRegions(c *core.Ctx, in *struct {
	SecretId                    string
	AddReplicaRegions           []Replica
	ForceOverwriteReplicaSecret bool
}) (any, error) {
	return s.replication(c, in.SecretId, func(sec *Secret) error {
		s.replicate(c, sec, in.AddReplicaRegions, in.ForceOverwriteReplicaSecret)
		return nil
	})
}

func (s *Service) removeRegionsFromReplication(c *core.Ctx, in *struct {
	SecretId             string
	RemoveReplicaRegions []string
}) (any, error) {
	return s.replication(c, in.SecretId, func(sec *Secret) error {
		for _, r := range in.RemoveReplicaRegions {
			if !slices.ContainsFunc(sec.Replicas, func(x Replica) bool { return x.Region == r }) && !regionRe.MatchString(r) {
				return invalidParam("Invalid replica region.")
			}
		}
		sec.Replicas = slices.DeleteFunc(sec.Replicas, func(r Replica) bool { return slices.Contains(in.RemoveReplicaRegions, r.Region) })
		sec.Changed = time.Now().UTC()
		return nil
	})
}

var regionRe = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-\d{1,2}$`)

func (s *Service) stopReplicationToReplica(c *core.Ctx, in *struct{ SecretId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sec, err := s.find(c, in.SecretId, true)
	if err != nil {
		return nil, err
	}
	if sec.PrimaryRegion == "" {
		return nil, invalidParam("Operation not permitted on a primary secret. Call must be made in replica secret's region.")
	}
	if p := s.st.Secrets[key(sec.Account, sec.PrimaryRegion, sec.Name)]; p != nil { // the replica becomes a secret of its own
		p.Replicas = slices.DeleteFunc(p.Replicas, func(r Replica) bool { return r.Region == sec.Region })
	}
	sec.PrimaryRegion = ""
	return &struct{ ARN string }{sec.ARN}, nil
}

func (s *Service) replication(c *core.Ctx, id string, fn func(*Secret) error) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sec, err := s.find(c, id, true)
	if err != nil {
		return nil, err
	}
	if err := s.guardReplica(sec); err != nil {
		return nil, err
	}
	if err := fn(sec); err != nil {
		return nil, err
	}
	view := sec.replicaView()
	if view == nil {
		view = []Replica{}
	}
	return &struct {
		ARN               string
		ReplicationStatus []Replica
	}{sec.ARN, view}, nil
}

// ---- console ----

// Resources lists secrets for the console (never their values).
func (s *Service) Resources() []core.Table {
	s.mu.Lock()
	defer s.mu.Unlock()
	t := core.Table{Name: "Secrets", Columns: []string{"Name", "Region", "Account", "Versions", "Rotation", "Last changed"}}
	for _, k := range core.SortedKeys(s.st.Secrets) {
		sec := s.st.Secrets[k]
		rotation := map[bool]string{true: "enabled", false: "disabled"}[sec.Rotation]
		t.Rows = append(t.Rows, []string{sec.Name, sec.Region, sec.Account, strconv.Itoa(len(sec.Versions)), rotation, sec.Changed.Format(time.DateTime)})
	}
	return []core.Table{t}
}

// Inspect returns a secret's DescribeSecret view; the value is never shown.
func (s *Service) Inspect(table, id string) any {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range core.SortedKeys(s.st.Secrets) {
		if sec := s.st.Secrets[k]; sec.Name == id {
			return sec.describe(false)
		}
	}
	return nil
}

// ResourcePolicy is the resource policy of the secret with this ARN, for IAM enforcement. exists is false
// for a secret pogi does not have.
func (s *Service) ResourcePolicy(arn string) (doc string, exists bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sec, err := s.find(&core.Ctx{}, arn, false)
	if err != nil {
		return "", false
	}
	return sec.Policy, true
}

// kmsFailure words a KMS refusal the way Secrets Manager relays it.
func kmsFailure(detail, code string) string {
	return fmt.Sprintf("%s (Service: AWSKMS; Status Code: 400; Error Code: %s; Request ID: %s; Proxy: null)", detail, code, core.UUID())
}

// keyState asks KMS about a key. It answers "" when KMS is not running, so a Hub without it still works.
func (s *Service) keyState(account, region, id string) (arn, state string, err error) {
	if s.hub == nil || id == "" || id == "alias/aws/secretsmanager" || id == "DefaultEncryptionKey" {
		return "", "", nil
	}
	if _, r, a, _, ok := core.ParseARN(id); ok {
		account, region = a, r
	}
	var out struct {
		KeyMetadata struct{ Arn, KeyState string }
	}
	if err := s.hub.Call(account, region, "TrentService", "DescribeKey", map[string]string{"KeyId": id}, &out); err != nil {
		if e := core.AsError(err); e.Code == "ServiceNotEnabled" { // no KMS running
			return "", "", nil
		} else if e.Code != "NotFoundException" {
			return "", "", err
		}
		if strings.Contains(id, "alias/") {
			full := id
			if !strings.HasPrefix(id, "arn:") {
				full = "arn:aws:kms:" + region + ":" + account + ":" + id
			}
			return "", "", invalidParam("The operation failed because of an invalid KMS key: %s", kmsFailure("Alias "+full+" is not found.", "NotFoundException"))
		}
		full := id
		if !strings.HasPrefix(id, "arn:") {
			full = "arn:aws:kms:" + region + ":" + account + ":key/" + id
		}
		return "", "", invalidParam("The operation failed because of an invalid KMS key: %s", kmsFailure("Key '"+full+"' does not exist", "NotFoundException"))
	}
	return out.KeyMetadata.Arn, out.KeyMetadata.KeyState, nil
}

// checkKeyIn refuses a KMS key that does not exist. Lock held.
func (s *Service) checkKeyIn(account, region, id string) error {
	_, _, err := s.keyState(account, region, id)
	return err
}

// checkKey is the check on a KmsKeyId a caller names: it must exist and be usable.
func (s *Service) checkKey(c *core.Ctx, id string) error {
	arn, state, err := s.keyState(c.Account, c.Region, id)
	if err != nil {
		return err
	}
	if state == "PendingDeletion" || state == "PendingReplicaDeletion" {
		return core.Errorf(400, "PreconditionNotMetException", "The operation failed because of an invalid KMS key: %s", kmsFailure(arn+" is pending deletion.", "KMSInvalidStateException"))
	}
	return nil
}

// checkKeyUsable refuses a read (op "decrypt") or write ("encrypt") while the secret's own key is disabled or going away.
func (s *Service) checkKeyUsable(c *core.Ctx, sec *Secret, op string) error {
	arn, state, err := s.keyState(sec.Account, sec.Region, sec.KmsKeyID)
	if err != nil || state == "" || state == "Enabled" {
		return nil
	}
	code, name := "DecryptionFailure", "decrypt"
	if op == "encrypt" {
		code, name = "EncryptionFailure", "encrypt"
	}
	why, kc := "is disabled.", "DisabledException"
	if state != "Disabled" {
		why, kc = "is pending deletion.", "KMSInvalidStateException"
	}
	return core.Errorf(400, code, "Secrets Manager can't %s the secret value: %s", name, kmsFailure(arn+" "+why, kc))
}

// nextRotation is when the secret's schedule next fires after now.
func (sec *Secret) nextRotation(now time.Time) time.Time {
	r := sec.RotationRules
	if r.ScheduleExpression != "" {
		t, _ := nextSchedule(r.ScheduleExpression, now)
		return t
	}
	base := sec.Rotated
	if base.IsZero() {
		base = sec.RotationSet
	}
	if base.IsZero() {
		base = sec.Created
	}
	return base.AddDate(0, 0, int(r.AutomaticallyAfterDays))
}

// nextSchedule is the first time after t that a rate() or cron() expression fires, and whether the
// expression is one Secrets Manager accepts (cron fields as in EventBridge; no more often than every 4 hours).
func nextSchedule(expr string, t time.Time) (time.Time, bool) {
	expr = strings.TrimSpace(expr)
	if n, ok := strings.CutPrefix(expr, "rate("); ok {
		var count int
		var unit string
		if _, err := fmt.Sscanf(strings.TrimSuffix(n, ")"), "%d %s", &count, &unit); err != nil || count < 1 {
			return time.Time{}, false
		}
		switch strings.TrimSuffix(unit, "s") {
		case "day":
			return t.Truncate(24*time.Hour).AddDate(0, 0, count), true
		case "hour":
			if count < 4 {
				return time.Time{}, false
			}
			return t.Truncate(time.Hour).Add(time.Duration(count) * time.Hour), true
		}
		return time.Time{}, false
	}
	body, ok := strings.CutPrefix(expr, "cron(")
	f := strings.Fields(strings.TrimSuffix(body, ")"))
	if !ok || !strings.HasSuffix(expr, ")") || len(f) != 6 {
		return time.Time{}, false
	}
	minutes, ok1 := cronSet(f[0], 0, 59)
	hours, ok2 := cronSet(f[1], 0, 23)
	months, ok3 := cronSet(f[3], 1, 12)
	years, ok4 := cronSet(f[5], 1970, 2199)
	if !ok1 || !ok2 || !ok3 || !ok4 || len(hours) == 24 || len(hours) > 1 && hours[1]-hours[0] < 4 {
		return time.Time{}, false // a schedule more often than every four hours
	}
	dom, dow := f[2], f[4]
	if (dom == "?") == (dow == "?") {
		return time.Time{}, false // exactly one day field must be "?"
	}
	for d := 0; d < 800; d++ {
		day := t.Truncate(24*time.Hour).AddDate(0, 0, d)
		if !slices.Contains(months, int(day.Month())) || !slices.Contains(years, day.Year()) || !dayMatches(day, dom, dow) {
			continue
		}
		for _, h := range hours {
			for _, m := range minutes {
				if at := day.Add(time.Duration(h)*time.Hour + time.Duration(m)*time.Minute); at.After(t) {
					return at, true
				}
			}
		}
	}
	return time.Time{}, true
}

// dayMatches checks the day-of-month and day-of-week fields (one of them is "?"): lists, ranges, steps,
// L (last day), nL (last weekday n of the month) and n#k (the k-th weekday n).
func dayMatches(day time.Time, dom, dow string) bool {
	last := day.AddDate(0, 1, -day.Day()).Day()
	if dom != "?" {
		for _, p := range strings.Split(dom, ",") {
			if p == "L" && day.Day() == last {
				return true
			}
		}
		set, ok := cronSet(dom, 1, 31)
		return ok && slices.Contains(set, day.Day())
	}
	wd := int(day.Weekday()) + 1 // cron: 1 = Sunday
	for _, p := range strings.Split(dow, ",") {
		if n, k, ok := strings.Cut(p, "#"); ok {
			nn, _ := strconv.Atoi(n)
			kk, _ := strconv.Atoi(k)
			if nn == wd && (day.Day()-1)/7+1 == kk {
				return true
			}
		} else if n, ok := strings.CutSuffix(p, "L"); ok && n != "" {
			if nn, _ := strconv.Atoi(n); nn == wd && day.Day()+7 > last {
				return true
			}
		}
	}
	names := strings.NewReplacer("SUN", "1", "MON", "2", "TUE", "3", "WED", "4", "THU", "5", "FRI", "6", "SAT", "7")
	set, ok := cronSet(names.Replace(strings.ToUpper(dow)), 1, 7)
	return ok && slices.Contains(set, wd)
}

// cronSet expands one cron field ("*", "5", "1-5", "*/8", "0/8", "1,15") into its sorted values.
func cronSet(field string, lo, hi int) ([]int, bool) {
	seen := map[int]bool{}
	for _, p := range strings.Split(field, ",") {
		step := 1
		if a, b, ok := strings.Cut(p, "/"); ok {
			n, err := strconv.Atoi(b)
			if err != nil || n < 1 {
				return nil, false
			}
			p, step = a, n
		}
		from, to := lo, hi
		switch {
		case p == "*" || p == "?" || p == "":
		case strings.Contains(p, "-"):
			a, b, _ := strings.Cut(p, "-")
			var e1, e2 error
			from, e1 = strconv.Atoi(a)
			to, e2 = strconv.Atoi(b)
			if e1 != nil || e2 != nil {
				return nil, false
			}
		default:
			n, err := strconv.Atoi(p)
			if err != nil {
				return nil, false
			}
			from, to = n, n
			if step > 1 || strings.Contains(field, "/") {
				to = hi
			}
		}
		if from < lo || to > hi || from > to {
			return nil, false
		}
		for v := from; v <= to; v += step {
			seen[v] = true
		}
	}
	out := make([]int, 0, len(seen))
	for v := range seen {
		out = append(out, v)
	}
	sort.Ints(out)
	return out, true
}
