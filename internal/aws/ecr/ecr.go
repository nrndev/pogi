// Package ecr emulates Amazon ECR: the control plane (JSON 1.1) with
// repositories, images, policies and auth tokens, and the OCI registry that
// docker push and pull use (registry.go). Manifests live in the state, blobs
// in files.
package ecr

import (
	"bytes"
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"maps"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// Service is the ECR emulator.
type Service struct {
	hub     *core.Hub
	rpc     *core.RPC
	mu      sync.Mutex
	st      state
	uploads map[string]*Repo // blob uploads in progress: id → repository
	done    map[string]*Repo // blob uploads that are complete: id → repository
	claims  map[string]bool  // name prefixes other clouds' registries serve here, see Claim; kept across Reset

	dir      string        // blob store: blobs/sha256/<hex> and uploads/<id>
	temp     bool          // dir goes on Close: the state lives in memory
	seq      atomic.Uint64 // counts pushed images (see Image.Seq)
	exposed  atomic.Bool   // localhost:<ECRPort> is served, or being set up
	unexpose func()        // stops serving it; guarded by mu
	ctx      context.Context
	cancel   context.CancelFunc
}

type state struct {
	Repos map[string]*Repo     `json:"repos"`          // account/region/name
	Ext   map[string]*Repo     `json:"ext,omitempty"`  // repositories under claimed prefixes, by full name
	Regs  map[string]*Registry `json:"regs,omitempty"` // registry-level settings, by account/region
}

// Repo is a repository with its policies, tags and contents.
type Repo struct {
	repository
	Policy    string            `json:"policy,omitempty"`
	Lifecycle string            `json:"lifecycle,omitempty"`
	Tags      map[string]string `json:"tags,omitempty"`
	Images    map[string]*Image `json:"images,omitempty"`  // by manifest digest
	Blobs     map[string]int64  `json:"blobs,omitempty"`   // layers and configs pushed here: digest → size
	Preview   *preview          `json:"preview,omitempty"` // the last lifecycle policy preview
}

// Image is a pushed manifest (or index) and its tags.
type Image struct {
	Manifest  []byte    `json:"manifest"`
	MediaType string    `json:"mediaType"`
	Tags      []string  `json:"tags,omitempty"`
	Size      int64     `json:"size"` // its compressed layers; an index: its largest image
	Pushed    core.Time `json:"pushed"`
	Seq       uint64    `json:"seq,omitempty"` // the order of pushes, for images pushed in the same millisecond
	Scanned   bool      `json:"scanned,omitempty"`
	// Unsupported: the config is not a real image config, so a scan fails as ECR's does on a made-up image.
	Unsupported bool      `json:"unsupported,omitempty"`
	Status      string    `json:"status,omitempty"` // "", ARCHIVED or ACTIVATING (see state)
	Archived    core.Time `json:"archived,omitzero"`
	Activated   core.Time `json:"activated,omitzero"`
}

// repository is the wire shape; repositoryUri is built per request.
type repository struct {
	RepositoryArn              string     `json:"repositoryArn"`
	RegistryId                 string     `json:"registryId"`
	RepositoryName             string     `json:"repositoryName"`
	RepositoryUri              string     `json:"repositoryUri,omitempty"`
	CreatedAt                  core.Time  `json:"createdAt"`
	ImageTagMutability         string     `json:"imageTagMutability"`
	ImageScanningConfiguration scanning   `json:"imageScanningConfiguration"`
	EncryptionConfiguration    encryption `json:"encryptionConfiguration"`
	// ImageTagMutabilityExclusionFilters are the tag patterns that the *_WITH_EXCLUSION settings turn the other way.
	ImageTagMutabilityExclusionFilters []map[string]any `json:"imageTagMutabilityExclusionFilters,omitempty"`
}

type scanning struct {
	ScanOnPush bool `json:"scanOnPush"`
}

type encryption struct {
	EncryptionType string `json:"encryptionType"`
	KmsKey         string `json:"kmsKey,omitempty"`
}

type tag struct{ Key, Value string }

// New creates the ECR service. Blobs go to DataDir/ecr when the state is
// kept on disk, else to a temporary directory.
func New(hub *core.Hub) *Service {
	s := &Service{hub: hub, claims: map[string]bool{}}
	s.ctx, s.cancel = context.WithCancel(context.Background())
	cfg := hub.Cfg
	s.dir = filepath.Join(cfg.DataDir, "ecr")
	if cmp.Or(cfg.StorageModes["ecr"], cfg.Storage, map[bool]string{true: "hybrid"}[cfg.Persist], "memory") == "memory" { // the hub's storage mode
		if dir, err := os.MkdirTemp("", "pogi-ecr-"); err == nil {
			s.dir, s.temp = dir, true
		}
	}
	s.Reset()
	s.rpc = &core.RPC{JSONVersion: "1.1", Ops: map[string]core.Handler{
		"CreateRepository":                        core.H(s.createRepository),
		"DescribeRepositories":                    core.H(s.describeRepositories),
		"DeleteRepository":                        core.H(s.deleteRepository),
		"ListImages":                              core.H(s.listImages),
		"DescribeImages":                          core.H(s.describeImages),
		"BatchGetImage":                           core.H(s.batchGetImage),
		"BatchDeleteImage":                        core.H(s.batchDeleteImage),
		"PutImage":                                core.H(s.putImage),
		"GetDownloadUrlForLayer":                  core.H(s.getDownloadUrlForLayer),
		"BatchCheckLayerAvailability":             core.H(s.batchCheckLayerAvailability),
		"InitiateLayerUpload":                     core.H(s.initiateLayerUpload),
		"UploadLayerPart":                         core.H(s.uploadLayerPart),
		"CompleteLayerUpload":                     core.H(s.completeLayerUpload),
		"StartImageScan":                          core.H(s.startImageScan),
		"DescribeImageScanFindings":               core.H(s.describeImageScanFindings),
		"GetAuthorizationToken":                   core.H(s.getAuthorizationToken),
		"PutLifecyclePolicy":                      s.doc(true, "put"),
		"GetLifecyclePolicy":                      s.doc(true, "get"),
		"DeleteLifecyclePolicy":                   s.doc(true, "delete"),
		"SetRepositoryPolicy":                     s.doc(false, "put"),
		"GetRepositoryPolicy":                     s.doc(false, "get"),
		"DeleteRepositoryPolicy":                  s.doc(false, "delete"),
		"PutImageScanningConfiguration":           core.H(s.putScanning),
		"PutImageTagMutability":                   core.H(s.putTagMutability),
		"TagResource":                             core.H(s.tagResource),
		"UntagResource":                           core.H(s.untagResource),
		"ListTagsForResource":                     core.H(s.listTagsForResource),
		"DescribeRegistry":                        core.H(s.describeRegistry),
		"GetRegistryPolicy":                       core.H(s.getRegistryPolicy),
		"UpdateImageStorageClass":                 core.H(s.updateImageStorageClass),
		"ListImageReferrers":                      core.H(s.listImageReferrers),
		"StartLifecyclePolicyPreview":             core.H(s.startPreview),
		"GetLifecyclePolicyPreview":               core.H(s.getPreview),
		"PutRegistryPolicy":                       core.H(s.putRegistryPolicy),
		"DeleteRegistryPolicy":                    core.H(s.deleteRegistryPolicy),
		"PutSigningConfiguration":                 core.H(s.putSigningConfiguration),
		"GetSigningConfiguration":                 core.H(s.getSigningConfiguration),
		"DeleteSigningConfiguration":              core.H(s.deleteSigningConfiguration),
		"DescribeImageSigningStatus":              core.H(s.describeImageSigningStatus),
		"RegisterPullTimeUpdateExclusion":         core.H(s.registerExclusion),
		"DeregisterPullTimeUpdateExclusion":       core.H(s.deregisterExclusion),
		"ListPullTimeUpdateExclusions":            core.H(s.listExclusions),
		"GetAccountSetting":                       core.H(s.getAccountSetting),
		"PutAccountSetting":                       core.H(s.putAccountSetting),
		"PutRegistryScanningConfiguration":        core.H(s.putRegistryScanning),
		"GetRegistryScanningConfiguration":        core.H(s.getRegistryScanning),
		"BatchGetRepositoryScanningConfiguration": core.H(s.batchGetRepositoryScanning),
		"PutReplicationConfiguration":             core.H(s.putReplication),
		"StartReplicationBackfill":                core.H(s.startBackfill),
		"DescribeReplicationBackfillResults":      core.H(s.describeBackfill),
		"StopReplicationBackfill":                 core.H(s.stopBackfill),
		"ListReplicationBackfills":                core.H(s.listBackfills),
		"DescribeImageReplicationStatus":          core.H(s.describeImageReplicationStatus),
		"CreatePullThroughCacheRule":              core.H(s.createPTC),
		"DescribePullThroughCacheRules":           core.H(s.describePTC),
		"UpdatePullThroughCacheRule":              core.H(s.updatePTC),
		"DeletePullThroughCacheRule":              core.H(s.deletePTC),
		"ValidatePullThroughCacheRule":            core.H(s.validatePTC),
		"CreateRepositoryCreationTemplate":        core.H(s.createTemplate),
		"UpdateRepositoryCreationTemplate":        core.H(s.updateTemplate),
		"DeleteRepositoryCreationTemplate":        core.H(s.deleteTemplate),
		"DescribeRepositoryCreationTemplates":     core.H(s.describeTemplates),
	}}
	for op, h := range s.rpc.Ops {
		s.rpc.Ops[op] = guard(op, h)
	}
	return s
}

func (s *Service) Info() core.Info {
	return core.Info{Name: "ecr", Cloud: core.AWS, Title: "ECR", Targets: []string{"AmazonEC2ContainerRegistry_V20150921"}, Signing: []string{"ecr"},
		Match: isRegistry, Protocol: "json"}
}

// BodyLimit lifts the upload limit for image pushes (docker push to /v2/): layers can be large.
func (s *Service) BodyLimit(r *http.Request) int64 {
	if isRegistry(r) {
		return -1
	}
	return 0
}

func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if isRegistry(r) {
		s.registry(w, r)
		return
	}
	s.rpc.ServeHTTP(w, r)
}

func (s *Service) Reset() {
	s.mu.Lock()
	s.st, s.uploads, s.done = state{Repos: map[string]*Repo{}, Ext: map[string]*Repo{}}, map[string]*Repo{}, map[string]*Repo{}
	s.mu.Unlock()
}

func (s *Service) Save() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return json.Marshal(s.st)
}

// Load restores the state; its repositories get localhost:<ECRPort> served.
func (s *Service) Load(b []byte) error {
	st := state{Repos: map[string]*Repo{}}
	if err := json.Unmarshal(b, &st); err != nil {
		return err
	}
	if st.Ext == nil {
		st.Ext = map[string]*Repo{}
	}
	s.mu.Lock()
	s.st = st
	s.mu.Unlock()
	if len(st.Repos)+len(st.Ext) > 0 {
		s.expose()
	}
	return nil
}

func invalid(format string, a ...any) error {
	return core.Errorf(400, "InvalidParameterException", format, a...)
}

// host is the registry in repositoryUri and proxyEndpoint: localhost:<ECRPort>
// (ECR's is <account>.dkr.ecr.<region>.amazonaws.com), or without a registry
// port the host the request came to.
func (s *Service) host(c *core.Ctx) string {
	if p := s.hub.Cfg.ECRPort; p > 0 {
		return "localhost:" + strconv.Itoa(p)
	}
	return cmp.Or(c.Host, "localhost:7644")
}

// view is the wire shape with a repositoryUri of "<host>/<name>".
func (r *Repo) view(host string) repository {
	v := r.repository
	v.RepositoryUri = host + "/" + r.RepositoryName
	return v
}

// repo finds a repository of the caller; lock held.
func (s *Service) repo(c *core.Ctx, name string) (*Repo, error) {
	if !nameRe.MatchString(name) {
		return nil, badName()
	}
	if r := s.st.Repos[c.Account+"/"+c.Region+"/"+name]; r != nil {
		return r, nil
	}
	return nil, core.Errorf(400, "RepositoryNotFoundException", "The repository with name '%s' does not exist in the registry with id '%s'", name, c.Account)
}

// lookup is repo for callers without the lock.
func (s *Service) lookup(c *core.Ctx, name string) (*Repo, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.repo(c, name)
}

func (s *Service) deleteRepository(c *core.Ctx, in *struct {
	RepositoryName string
	Force          bool
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err := s.repo(c, in.RepositoryName)
	if err != nil {
		return nil, err
	}
	if len(r.Images) > 0 && !in.Force {
		return nil, core.Errorf(400, "RepositoryNotEmptyException", "The repository with name '%s' in registry with id '%s' cannot be deleted because it still contains images",
			in.RepositoryName, c.Account)
	}
	delete(s.st.Repos, c.Account+"/"+c.Region+"/"+in.RepositoryName)
	return map[string]repository{"repository": r.view(s.host(c))}, nil
}

type imageID struct {
	ImageDigest string `json:"imageDigest,omitempty"`
	ImageTag    string `json:"imageTag,omitempty"`
}

type imagesInput struct {
	RepositoryName string
	ImageIds       []imageID
	Filter         struct{ TagStatus string }
}

// image finds an image by digest and/or tag; lock held.
func (r *Repo) image(id imageID) (string, *Image) {
	if id == (imageID{}) {
		return "", nil
	}
	for d, img := range r.Images {
		if (id.ImageDigest == "" || d == id.ImageDigest) && (id.ImageTag == "" || slices.Contains(img.Tags, id.ImageTag)) {
			return d, img
		}
	}
	return "", nil
}

// drop deletes an image by digest, or one tag and with the last tag the
// image, as BatchDeleteImage does; lock held.
func (r *Repo) drop(id imageID) (imageID, bool) {
	d, img := r.image(id)
	if img == nil {
		return id, false
	}
	img.Tags = slices.DeleteFunc(img.Tags, func(t string) bool { return t == id.ImageTag })
	if id.ImageTag == "" || len(img.Tags) == 0 {
		delete(r.Images, d)
	}
	return imageID{d, id.ImageTag}, true
}

// is applies a tagStatus filter: TAGGED, UNTAGGED or ANY.
func (img *Image) is(status string) bool {
	switch status {
	case "TAGGED":
		return len(img.Tags) > 0
	case "UNTAGGED":
		return len(img.Tags) == 0
	}
	return true
}

var scanned = map[string]string{"status": "COMPLETE", "description": "The scan was completed successfully."}

// getDownloadUrlForLayer points at the registry on the host the caller used.
func (s *Service) getDownloadUrlForLayer(c *core.Ctx, in *struct{ RepositoryName, LayerDigest string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err := s.repo(c, in.RepositoryName)
	if err != nil {
		return nil, err
	}
	if _, ok := r.Blobs[in.LayerDigest]; !ok {
		return nil, core.Errorf(400, "LayersNotFoundException", "The image layer '%s' does not exist in the repository with name '%s' in the registry with id '%s'",
			in.LayerDigest, r.RepositoryName, r.RegistryId)
	}
	return map[string]string{"downloadUrl": "http://" + cmp.Or(c.Host, "localhost:7644") + "/v2/" + r.RepositoryName + "/blobs/" + in.LayerDigest,
		"layerDigest": in.LayerDigest}, nil
}

func (s *Service) initiateLayerUpload(c *core.Ctx, in *struct{ RepositoryName string }) (any, error) {
	r, err := s.lookup(c, in.RepositoryName)
	if err != nil {
		return nil, err
	}
	id, err := s.initiate(r)
	if err != nil {
		return nil, err
	}
	return map[string]any{"uploadId": id, "partSize": 10 << 20}, nil
}

func (s *Service) uploadLayerPart(c *core.Ctx, in *struct {
	RepositoryName, UploadId    string
	PartFirstByte, PartLastByte int64
	LayerPartBlob               []byte
}) (any, error) {
	r, err := s.lookup(c, in.RepositoryName)
	if err != nil {
		return nil, err
	}
	size, err := s.write(r, in.UploadId, in.PartFirstByte, bytes.NewReader(in.LayerPartBlob))
	if err != nil {
		return nil, err
	}
	return map[string]any{"registryId": r.RegistryId, "repositoryName": r.RepositoryName, "uploadId": in.UploadId, "lastByteReceived": size - 1}, nil
}

func (s *Service) completeLayerUpload(c *core.Ctx, in *struct {
	RepositoryName, UploadId string
	LayerDigests             []string
}) (any, error) {
	r, err := s.lookup(c, in.RepositoryName)
	if err != nil {
		return nil, err
	}
	if s.emptyUpload(r, in.UploadId) { // the upload stays, to be filled in
		return nil, core.Errorf(400, "EmptyUploadException", "The upload with id '%s' in the repository with name '%s' in registry with id '%s' cannot be completed because it does not have any parts", in.UploadId, r.RepositoryName, r.RegistryId)
	}
	d, err := s.complete(r, in.UploadId, true, in.LayerDigests...)
	if err != nil {
		return nil, err
	}
	return map[string]any{"registryId": r.RegistryId, "repositoryName": r.RepositoryName, "uploadId": in.UploadId, "layerDigest": d}, nil
}

type scanInput struct {
	RepositoryName string
	ImageId        imageID
}

// scan finds the image of a scan call; lock held.
func (s *Service) scan(c *core.Ctx, in *scanInput) (*Repo, string, *Image, error) {
	r, err := s.repo(c, in.RepositoryName)
	if err != nil {
		return nil, "", nil, err
	}
	d, img := r.image(in.ImageId)
	if img == nil {
		return nil, "", nil, notFound(c, in.RepositoryName, in.ImageId)
	}
	return r, d, img, nil
}

// getAuthorizationToken returns a password for docker login; the registry
// takes any.
func (s *Service) getAuthorizationToken(c *core.Ctx, _ *struct{}) (any, error) {
	s.expose()
	return map[string]any{"authorizationData": []map[string]any{{
		"authorizationToken": base64.StdEncoding.EncodeToString([]byte("AWS:password")),
		"expiresAt":          core.Time(time.Now().UTC().Add(12 * time.Hour)),
		"proxyEndpoint":      "http://" + s.host(c),
	}}}, nil
}

// doc serves put/get/delete of a repository's policy or lifecycle policy.
func (s *Service) doc(lifecycle bool, op string) core.Handler {
	return core.H(func(c *core.Ctx, in *struct{ RepositoryName, PolicyText, LifecyclePolicyText string }) (any, error) {
		if op == "put" {
			var err error
			if lifecycle {
				in.LifecyclePolicyText, err = lifecycleDoc(in.LifecyclePolicyText)
			} else {
				in.PolicyText, err = s.policyDoc(in.PolicyText, false)
			}
			if err != nil {
				return nil, err
			}
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		r, err := s.repo(c, in.RepositoryName)
		if err != nil {
			return nil, err
		}
		field, key, code, what := &r.Policy, "policyText", "RepositoryPolicyNotFoundException", "Repository policy"
		if lifecycle {
			field, key, code, what = &r.Lifecycle, "lifecyclePolicyText", "LifecyclePolicyNotFoundException", "Lifecycle policy"
		}
		switch text := in.PolicyText + in.LifecyclePolicyText; {
		case op == "put":
			*field = text
			if lifecycle {
				r.expire(text)
			}
		case *field == "":
			return nil, core.Errorf(400, code, "%s does not exist for the repository with name '%s' in the registry with id '%s'", what, r.RepositoryName, r.RegistryId)
		}
		out := map[string]any{"registryId": r.RegistryId, "repositoryName": r.RepositoryName, key: *field}
		if lifecycle && op != "put" {
			out["lastEvaluatedAt"] = 0.0 // ECR has not evaluated it on its schedule yet; pogi expires images when the policy is put
		}
		if op == "delete" {
			*field = ""
		}
		return out, nil
	})
}

// rule is a lifecycle policy rule.
type rule struct {
	RulePriority int
	Selection    struct {
		TagStatus                     string // tagged, untagged or any
		TagPrefixList, TagPatternList []string
		CountType                     string // imageCountMoreThan, or sinceImagePushed in days
		CountNumber                   int
	}
}

// picked is an image a lifecycle policy expires, and the priority of the rule that picked it.
type picked struct {
	digest   string
	priority int
}

// expiring lists what a lifecycle policy expires, where ECR takes up to a day: by priority, each rule
// expires, of the images no earlier rule selected, those past the newest countNumber or pushed more than
// countNumber days ago; lock held.
func (r *Repo) expiring(policy string) []picked {
	var p struct{ Rules []rule }
	json.Unmarshal([]byte(policy), &p)
	slices.SortFunc(p.Rules, func(a, b rule) int { return a.RulePriority - b.RulePriority })
	taken := map[string]bool{}
	var out []picked
	for _, ru := range p.Rules {
		sel := ru.Selection
		var ds []string
		for d, img := range r.Images {
			if !taken[d] && img.is(strings.ToUpper(sel.TagStatus)) && (sel.TagStatus != "tagged" || matches(img.Tags, sel.TagPrefixList, sel.TagPatternList)) {
				ds = append(ds, d)
			}
		}
		slices.SortFunc(ds, func(a, b string) int { return time.Time(r.Images[b].Pushed).Compare(time.Time(r.Images[a].Pushed)) }) // newest first
		for i, d := range ds {
			taken[d] = true
			old := time.Since(time.Time(r.Images[d].Pushed)) > time.Duration(sel.CountNumber)*24*time.Hour
			if sel.CountType == "imageCountMoreThan" && i >= sel.CountNumber || sel.CountType == "sinceImagePushed" && old {
				out = append(out, picked{d, ru.RulePriority})
			}
		}
	}
	return out
}

// expire deletes what the policy expires; lock held.
func (r *Repo) expire(policy string) {
	for _, pk := range r.expiring(policy) {
		delete(r.Images, pk.digest)
	}
}

// matches: each prefix and each pattern (* wildcards) matches one of tags.
func matches(tags, prefixes, patterns []string) bool {
	for _, p := range prefixes {
		if !slices.ContainsFunc(tags, func(t string) bool { return strings.HasPrefix(t, p) }) {
			return false
		}
	}
	for _, p := range patterns {
		if !slices.ContainsFunc(tags, func(t string) bool { ok, _ := path.Match(p, t); return ok }) {
			return false
		}
	}
	return true
}

func (s *Service) putScanning(c *core.Ctx, in *struct {
	RepositoryName             string
	ImageScanningConfiguration scanning
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err := s.repo(c, in.RepositoryName)
	if err != nil {
		return nil, err
	}
	r.ImageScanningConfiguration = in.ImageScanningConfiguration
	return map[string]any{"registryId": r.RegistryId, "repositoryName": r.RepositoryName, "imageScanningConfiguration": r.ImageScanningConfiguration}, nil
}

// byARN finds a repository from its ARN; lock held.
func (s *Service) byARN(arn string) (*Repo, error) {
	svc, region, account, res, ok := core.ParseARN(arn)
	if !ok || svc != "ecr" || !strings.HasPrefix(res, "repository/") {
		return nil, invalid("Invalid parameter at 'resourceArn' failed to satisfy constraint: 'Invalid ARN'")
	}
	if r := s.st.Repos[account+"/"+region+"/"+strings.TrimPrefix(res, "repository/")]; r != nil {
		return r, nil
	}
	return nil, core.Errorf(400, "RepositoryNotFoundException", "The repository with name '%s' does not exist in the registry with id '%s'", strings.TrimPrefix(res, "repository/"), account)
}

func (s *Service) tagResource(c *core.Ctx, in *struct {
	ResourceArn string
	Tags        []tag
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err := s.byARN(in.ResourceArn)
	if err != nil {
		return nil, err
	}
	if r.Tags == nil {
		r.Tags = map[string]string{}
	}
	for _, t := range in.Tags {
		r.Tags[t.Key] = t.Value
	}
	return nil, nil
}

func (s *Service) untagResource(c *core.Ctx, in *struct {
	ResourceArn string
	TagKeys     []string
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err := s.byARN(in.ResourceArn)
	if err != nil {
		return nil, err
	}
	for _, k := range in.TagKeys {
		delete(r.Tags, k)
	}
	return nil, nil
}

func (s *Service) listTagsForResource(c *core.Ctx, in *struct{ ResourceArn string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err := s.byARN(in.ResourceArn)
	if err != nil {
		return nil, err
	}
	tags := []tag{}
	for _, k := range core.SortedKeys(r.Tags) {
		tags = append(tags, tag{k, r.Tags[k]})
	}
	return map[string][]tag{"tags": tags}, nil
}

// TaggedResources lists repositories (ARN → tags) for the tagging API and Resource Explorer.
func (s *Service) TaggedResources(account, region string) map[string]map[string]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]map[string]string{}
	for k, r := range s.st.Repos {
		if strings.HasPrefix(k, account+"/"+region+"/") {
			out[r.RepositoryArn] = maps.Clone(r.Tags)
		}
	}
	return out
}

// Resources lists repositories.
func (s *Service) Resources() []core.Table {
	s.mu.Lock()
	defer s.mu.Unlock()
	t := core.Table{Name: "Repositories", Columns: []string{"Repository", "Region", "Images", "Tag mutability", "Created", "Account"}}
	for _, k := range core.SortedKeys(s.st.Repos) {
		r := s.st.Repos[k]
		t.Rows = append(t.Rows, []string{r.RepositoryName, strings.Split(k, "/")[1], strconv.Itoa(len(r.Images)), r.ImageTagMutability,
			time.Time(r.CreatedAt).Format(time.RFC3339), strings.Split(k, "/")[0]})
	}
	return []core.Table{t}
}

// Inspect returns a repository with its policies, tags and images.
func (s *Service) Inspect(table, id string) any {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range core.SortedKeys(s.st.Repos) {
		if r := s.st.Repos[k]; r.RepositoryName == id {
			images := []map[string]any{}
			for _, d := range core.SortedKeys(r.Images) {
				images = append(images, r.detail(d, r.Images[d]))
			}
			return map[string]any{"repository": r.repository, "policy": r.Policy, "lifecyclePolicy": r.Lifecycle, "tags": maps.Clone(r.Tags), "images": images}
		}
	}
	return nil
}
