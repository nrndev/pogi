package ecr

// Repositories and images in the ECR API: create, describe, list, get, delete, put and scan, with
// ECR's checks, failure codes and wording.

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// nameText is ECR's own spelling of the repository name rule, as it shows in its messages.
const nameText = `[a-z0-9]+((\.|_|__|-+)[a-z0-9]+)*(/[a-z0-9]+((\.|_|__|-+)[a-z0-9]+)*)*`

var (
	nameRe   = regexp.MustCompile(`^` + nameText + `$`)
	digestRe = regexp.MustCompile(`^[a-zA-Z0-9_+.-]+:[a-fA-F0-9]+$`)
	regIDRe  = regexp.MustCompile(`^[0-9]{12}$`)
)

func badName() error {
	return invalid("Invalid parameter at 'repositoryName' failed to satisfy constraint: 'must satisfy regular expression '%s''", nameText)
}

// filtersOK: exclusion filters go only with a mutability setting that has exclusions.
func filtersOK(mutability string, filters []map[string]any) error {
	if len(filters) > 0 && !strings.HasSuffix(mutability, "_WITH_EXCLUSION") {
		return invalid("Invalid parameter at 'imageTagMutabilityExclusionFilters' failed to satisfy constraint: 'ImageTagMutabilityExclusionFilters are not allowed when imageTagMutability is set as %s'", mutability)
	}
	return nil
}

func (s *Service) createRepository(c *core.Ctx, in *struct {
	RepositoryName                     string
	Tags                               []tag
	ImageTagMutability                 string
	ImageTagMutabilityExclusionFilters []map[string]any
	ImageScanningConfiguration         scanning
	EncryptionConfiguration            *encryption
}) (any, error) {
	if !nameRe.MatchString(in.RepositoryName) {
		return nil, badName()
	}
	mut := cmp.Or(in.ImageTagMutability, "MUTABLE")
	if err := filtersOK(mut, in.ImageTagMutabilityExclusionFilters); err != nil {
		return nil, err
	}
	enc := cmp.Or(in.EncryptionConfiguration, &encryption{EncryptionType: "AES256"})
	if enc.EncryptionType == "" {
		enc.EncryptionType = "AES256"
	}
	if enc.EncryptionType == "AES256" && enc.KmsKey != "" {
		return nil, invalid("Invalid parameter at 'encryptionConfiguration' failed to satisfy constraint: 'Invalid encryption configuration: Encryption key should not be set for AES256 encryption.'")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.repo(c, in.RepositoryName); err == nil {
		return nil, core.Errorf(400, "RepositoryAlreadyExistsException", "The repository with name '%s' already exists in the registry with id '%s'", in.RepositoryName, c.Account)
	}
	tags := map[string]string{}
	for _, t := range in.Tags {
		tags[t.Key] = t.Value
	}
	r := &Repo{repository: repository{RepositoryArn: c.ARN("ecr", "repository/"+in.RepositoryName), RegistryId: c.Account,
		RepositoryName: in.RepositoryName, CreatedAt: now(), ImageTagMutability: mut, ImageTagMutabilityExclusionFilters: in.ImageTagMutabilityExclusionFilters,
		ImageScanningConfiguration: in.ImageScanningConfiguration, EncryptionConfiguration: *enc},
		Tags: tags}
	s.st.Repos[c.Account+"/"+c.Region+"/"+in.RepositoryName] = r
	s.expose()
	return map[string]repository{"repository": r.view(s.host(c))}, nil
}

func (s *Service) describeRepositories(c *core.Ctx, in *struct {
	RepositoryNames []string
	MaxResults      int
	NextToken       string
}) (any, error) {
	if len(in.RepositoryNames) > 0 && in.MaxResults > 0 {
		return nil, invalid("Invalid parameter at 'MaxResults' failed to satisfy constraint: 'Cannot provide MaxResults if providing RepositoryNames'")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []repository{}
	for _, n := range in.RepositoryNames {
		r, err := s.repo(c, n)
		if err != nil {
			return nil, err
		}
		out = append(out, r.view(s.host(c)))
	}
	res := map[string]any{}
	if len(in.RepositoryNames) == 0 {
		var all []*Repo
		for k, r := range s.st.Repos {
			if strings.HasPrefix(k, c.Account+"/"+c.Region+"/") {
				all = append(all, r)
			}
		}
		slices.SortFunc(all, func(a, b *Repo) int {
			return cmp.Or(time.Time(a.CreatedAt).Compare(time.Time(b.CreatedAt)), strings.Compare(a.RepositoryName, b.RepositoryName))
		})
		page, next, err := pageOf(all, in.MaxResults, in.NextToken, 1000)
		if err != nil {
			return nil, err
		}
		for _, r := range page {
			out = append(out, r.view(s.host(c)))
		}
		if next != "" {
			res["nextToken"] = next
		}
	}
	res["repositories"] = out
	return res, nil
}

func (s *Service) putTagMutability(c *core.Ctx, in *struct {
	RepositoryName, ImageTagMutability string
	ImageTagMutabilityExclusionFilters []map[string]any
}) (any, error) {
	if err := filtersOK(in.ImageTagMutability, in.ImageTagMutabilityExclusionFilters); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err := s.repo(c, in.RepositoryName)
	if err != nil {
		return nil, err
	}
	r.ImageTagMutability, r.ImageTagMutabilityExclusionFilters = in.ImageTagMutability, in.ImageTagMutabilityExclusionFilters
	out := map[string]any{"registryId": r.RegistryId, "repositoryName": r.RepositoryName, "imageTagMutability": r.ImageTagMutability}
	if len(r.ImageTagMutabilityExclusionFilters) > 0 {
		out["imageTagMutabilityExclusionFilters"] = r.ImageTagMutabilityExclusionFilters
	}
	return out, nil
}

// excluded: a tag matches one of the exclusion filters.
func (r *Repo) excluded(tag string) bool {
	return slices.ContainsFunc(r.ImageTagMutabilityExclusionFilters, func(f map[string]any) bool {
		p, _ := f["filter"].(string)
		return wildcard(p, tag)
	})
}

// immutable says whether a tag that exists may not be moved to another image.
func (r *Repo) immutable(tag string) bool {
	switch r.ImageTagMutability {
	case "IMMUTABLE":
		return true
	case "IMMUTABLE_WITH_EXCLUSION":
		return !r.excluded(tag)
	case "MUTABLE_WITH_EXCLUSION":
		return r.excluded(tag)
	}
	return false
}

// ---- images

// state is ACTIVE, ARCHIVED or ACTIVATING: a restore finishes a second after it was asked for.
func (img *Image) state() string {
	if img.Status == "ACTIVATING" && time.Now().After(time.Time(img.Activated)) {
		img.Status = ""
	}
	return cmp.Or(img.Status, "ACTIVE")
}

// config is the media type of the manifest's config, and the digest of it.
func (img *Image) config() (mediaType, digest string) {
	var m struct {
		Config struct{ MediaType, Digest string }
	}
	json.Unmarshal(img.Manifest, &m)
	return m.Config.MediaType, m.Config.Digest
}

// sorted lists the digests of the images, oldest first.
func (r *Repo) sorted() []string {
	ds := core.SortedKeys(r.Images)
	slices.SortStableFunc(ds, func(a, b string) int {
		return cmp.Or(time.Time(r.Images[a].Pushed).Compare(time.Time(r.Images[b].Pushed)), cmp.Compare(r.Images[a].Seq, r.Images[b].Seq))
	})
	return ds
}

// detail is an image's imageDetails entry; lock held.
func (r *Repo) detail(d string, img *Image) map[string]any {
	out := map[string]any{"registryId": r.RegistryId, "repositoryName": r.RepositoryName, "imageDigest": d, "imageSizeInBytes": img.Size,
		"imagePushedAt": img.Pushed, "imageManifestMediaType": img.MediaType, "imageStatus": img.state()}
	if mt, _ := img.config(); mt != "" {
		out["artifactMediaType"] = mt
	}
	if len(img.Tags) > 0 {
		out["imageTags"] = slices.Clone(img.Tags)
	}
	if img.Archived != (core.Time{}) {
		out["lastArchivedAt"] = img.Archived
	}
	if img.Status == "" && img.Activated != (core.Time{}) {
		out["lastActivatedAt"] = img.Activated
	}
	if img.Scanned {
		out["imageScanStatus"] = r.scanStatus(img)
		if r.supported(img) {
			out["imageScanFindingsSummary"] = map[string]any{"imageScanCompletedAt": img.Pushed, "vulnerabilitySourceUpdatedAt": img.Pushed,
				"findingSeverityCounts": map[string]int{}}
		}
	}
	return out
}

// imageNotFound is ImageNotFoundException for the image as the caller named it.
func notFound(c *core.Ctx, repo string, id imageID) error {
	return core.Errorf(400, "ImageNotFoundException", "The image with imageId {imageDigest:'%s', imageTag:'%s'} does not exist within the repository with name '%s' in the registry with id '%s'",
		cmp.Or(id.ImageDigest, "null"), cmp.Or(id.ImageTag, "null"), repo, c.Account)
}

// failure is one entry of the failures of BatchGetImage or BatchDeleteImage.
func failure(id imageID, code, reason string) map[string]any {
	return map[string]any{"imageId": id, "failureCode": code, "failureReason": reason}
}

// lookup of one image id of a batch call: the image, or the failure.
func (r *Repo) batchFind(id imageID) (string, *Image, map[string]any) {
	switch {
	case id == (imageID{}):
		return "", nil, failure(id, "MissingDigestAndTag", "Invalid request parameters: both tag and digest cannot be null")
	case id.ImageDigest != "" && !digestRe.MatchString(id.ImageDigest):
		return "", nil, failure(id, "InvalidImageDigest", "Invalid request parameters: image digest should satisfy the regex '[a-zA-Z0-9-_+.]+:[a-fA-F0-9]+'")
	case id.ImageTag != "" && !tagRe.MatchString(id.ImageTag):
		return "", nil, failure(id, "InvalidImageTag", "Invalid request parameters: image tag should satisfy the regex '[a-zA-Z0-9-_.]+'")
	}
	d, img := r.image(id)
	if img == nil && id.ImageDigest != "" && id.ImageTag != "" {
		if _, byTag := r.image(imageID{ImageTag: id.ImageTag}); byTag != nil && r.Images[id.ImageDigest] != nil {
			return "", nil, failure(id, "ImageTagDoesNotMatchDigest", "Invalid request parameters: given tag does not map to the given digest")
		}
	}
	if img == nil {
		return "", nil, failure(id, "ImageNotFound", "Requested image not found")
	}
	return d, img, nil
}

func (s *Service) listImages(c *core.Ctx, in *struct {
	RepositoryName string
	Filter         struct{ TagStatus string }
	MaxResults     int
	NextToken      string
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err := s.repo(c, in.RepositoryName)
	if err != nil {
		return nil, err
	}
	ids := []imageID{}
	for _, d := range r.sorted() {
		img := r.Images[d]
		if !img.is(in.Filter.TagStatus) {
			continue
		}
		for _, t := range img.Tags {
			ids = append(ids, imageID{d, t})
		}
		if len(img.Tags) == 0 {
			ids = append(ids, imageID{ImageDigest: d})
		}
	}
	page, next, err := pageOf(ids, in.MaxResults, in.NextToken, 1000)
	if err != nil {
		return nil, err
	}
	out := map[string]any{"imageIds": page}
	if next != "" {
		out["nextToken"] = next
	}
	return out, nil
}

func (s *Service) describeImages(c *core.Ctx, in *struct {
	RepositoryName string
	ImageIds       []imageID
	Filter         struct{ TagStatus, ImageStatus string }
	MaxResults     int
	NextToken      string
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err := s.repo(c, in.RepositoryName)
	if err != nil {
		return nil, err
	}
	out := []map[string]any{}
	res := map[string]any{}
	if len(in.ImageIds) > 0 && in.MaxResults > 0 {
		return nil, invalid("Invalid parameter at 'MaxResults' failed to satisfy constraint: 'Cannot provide MaxResults if providing ImageIds'")
	}
	var missing []imageID // ECR names the first digest it cannot find before the first tag
	for _, id := range in.ImageIds {
		if _, img := r.image(id); img == nil {
			missing = append(missing, id)
		}
	}
	if len(missing) > 0 {
		i := slices.IndexFunc(missing, func(id imageID) bool { return id.ImageDigest != "" })
		return nil, notFound(c, in.RepositoryName, missing[max(i, 0)])
	}
	for _, id := range in.ImageIds {
		d, img := r.image(id)
		out = append(out, r.detail(d, img))
	}
	if len(in.ImageIds) == 0 {
		var all []map[string]any
		for _, d := range r.sorted() {
			if img := r.Images[d]; img.is(in.Filter.TagStatus) && (in.Filter.ImageStatus == "" || in.Filter.ImageStatus == "ANY" || in.Filter.ImageStatus == img.state()) {
				all = append(all, r.detail(d, img))
			}
		}
		page, next, err := pageOf(all, in.MaxResults, in.NextToken, 1000)
		if err != nil {
			return nil, err
		}
		out = orEmpty(page, []map[string]any{})
		if next != "" {
			res["nextToken"] = next
		}
	}
	res["imageDetails"] = out
	return res, nil
}

func (s *Service) batchGetImage(c *core.Ctx, in *imagesInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err := s.repo(c, in.RepositoryName)
	if err != nil {
		return nil, err
	}
	images, failures := []map[string]any{}, []map[string]any{}
	for _, id := range in.ImageIds {
		d, img, fail := r.batchFind(id)
		if fail != nil {
			failures = append(failures, fail)
			continue
		}
		images = append(images, map[string]any{"registryId": r.RegistryId, "repositoryName": r.RepositoryName, "imageId": imageID{d, id.ImageTag},
			"imageManifest": string(img.Manifest), "imageManifestMediaType": img.MediaType, "imageManifestSize": len(img.Manifest)})
	}
	return map[string]any{"images": images, "failures": failures}, nil
}

// referencedBy lists the manifest lists of r that name the digest.
func (r *Repo) referencedBy(digest string) []string {
	var out []string
	for _, d := range r.sorted() {
		var m struct{ Manifests []struct{ Digest string } }
		if json.Unmarshal(r.Images[d].Manifest, &m) == nil && slices.ContainsFunc(m.Manifests, func(x struct{ Digest string }) bool { return x.Digest == digest }) {
			out = append(out, d)
		}
	}
	return out
}

func (s *Service) batchDeleteImage(c *core.Ctx, in *imagesInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err := s.repo(c, in.RepositoryName)
	if err != nil {
		return nil, err
	}
	ids, failures := []imageID{}, []map[string]any{}
	for _, id := range in.ImageIds {
		d, img, fail := r.batchFind(id)
		if fail != nil {
			failures = append(failures, fail)
			continue
		}
		if refs := r.referencedBy(d); len(refs) > 0 && (id.ImageTag == "" || len(img.Tags) <= 1) {
			failures = append(failures, failure(id, "ImageReferencedByManifestList", "Requested image referenced by manifest list: ["+strings.Join(refs, ", ")+"]"))
			continue
		}
		gone, _ := r.drop(id)
		ids = append(ids, gone)
	}
	return map[string]any{"imageIds": ids, "failures": failures}, nil
}

func (s *Service) putImage(c *core.Ctx, in *struct {
	RepositoryName, ImageManifest, ImageManifestMediaType, ImageTag, ImageDigest string
}) (any, error) {
	r, err := s.lookup(c, in.RepositoryName)
	if err != nil {
		return nil, err
	}
	d, mt, same, err := s.put(r, []byte(in.ImageManifest), in.ImageManifestMediaType, in.ImageTag, in.ImageDigest)
	if err != nil {
		return nil, err
	}
	if same {
		return nil, core.Errorf(400, "ImageAlreadyExistsException", "Image with digest '%s' and tag '%s' already exists in the repository with name '%s' in registry with id '%s'",
			d, in.ImageTag, r.RepositoryName, r.RegistryId)
	}
	return map[string]any{"image": map[string]any{"registryId": r.RegistryId, "repositoryName": r.RepositoryName, "imageId": imageID{d, in.ImageTag},
		"imageManifest": in.ImageManifest, "imageManifestMediaType": mt}}, nil
}

func (s *Service) batchCheckLayerAvailability(c *core.Ctx, in *struct {
	RepositoryName string
	LayerDigests   []string
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err := s.repo(c, in.RepositoryName)
	if err != nil {
		return nil, err
	}
	layers, failures := []map[string]any{}, []map[string]any{}
	for _, d := range in.LayerDigests {
		if !digestRe.MatchString(d) {
			failures = append(failures, map[string]any{"layerDigest": d, "failureCode": "InvalidLayerDigest", "failureReason": "Invalid request parameters: layer digest does not match expected regex."})
		} else if size, ok := r.Blobs[d]; ok {
			layers = append(layers, map[string]any{"layerDigest": d, "layerAvailability": "AVAILABLE", "layerSize": size})
		} else {
			layers = append(layers, map[string]any{"layerDigest": d, "layerAvailability": "UNAVAILABLE"})
		}
	}
	return map[string]any{"layers": layers, "failures": failures}, nil
}

// ---- storage class

func (s *Service) updateImageStorageClass(c *core.Ctx, in *struct {
	RepositoryName     string
	ImageId            imageID
	TargetStorageClass string
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, d, img, err := s.scan(c, &scanInput{RepositoryName: in.RepositoryName, ImageId: in.ImageId})
	if err != nil {
		return nil, err
	}
	cur := img.state()
	if (in.TargetStorageClass == "ARCHIVE") != (cur == "ACTIVE") { // only ACTIVE to ARCHIVE and ARCHIVED to STANDARD
		return nil, core.Errorf(400, "ImageStorageClassUpdateNotSupportedException", "Image cannot be updated to %s storage class when it is in %s state", in.TargetStorageClass, cur)
	}
	if in.TargetStorageClass == "ARCHIVE" {
		img.Status, img.Archived = "ARCHIVED", now()
	} else {
		img.Status, img.Activated = "ACTIVATING", core.Time(time.Now().UTC().Add(time.Second))
	}
	return map[string]any{"registryId": r.RegistryId, "repositoryName": r.RepositoryName, "imageId": imageID{d, in.ImageId.ImageTag}, "imageStatus": img.Status}, nil
}

// ---- referrers

func (s *Service) listImageReferrers(c *core.Ctx, in *struct {
	RepositoryName string
	SubjectId      struct{ ImageDigest string }
	Filter         struct{ ArtifactTypes []string }
	MaxResults     int
	NextToken      string
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err := s.repo(c, in.RepositoryName)
	if err != nil {
		return nil, err
	}
	all := []map[string]any{}
	for _, d := range r.sorted() {
		img := r.Images[d]
		var m struct {
			ArtifactType string
			Config       struct{ MediaType string }
			Subject      struct{ Digest string }
			Annotations  map[string]string
		}
		if json.Unmarshal(img.Manifest, &m) != nil || m.Subject.Digest != in.SubjectId.ImageDigest {
			continue
		}
		at := cmp.Or(m.ArtifactType, m.Config.MediaType)
		if len(in.Filter.ArtifactTypes) > 0 && !slices.Contains(in.Filter.ArtifactTypes, at) {
			continue
		}
		ref := map[string]any{"digest": d, "mediaType": img.MediaType, "artifactType": at, "size": len(img.Manifest), "artifactStatus": img.state()}
		if len(m.Annotations) > 0 {
			ref["annotations"] = m.Annotations
		}
		all = append(all, ref)
	}
	page, next, err := pageOf(all, in.MaxResults, in.NextToken, 50)
	if err != nil {
		return nil, err
	}
	out := map[string]any{"referrers": page}
	if next != "" {
		out["nextToken"] = next
	}
	return out, nil
}

// ---- scans

// supported: pogi scans images whose config is a real image config (put sets Unsupported for the rest, as ECR
// says of a made-up image).
func (r *Repo) supported(img *Image) bool { return !img.Unsupported }

func (r *Repo) scanStatus(img *Image) map[string]any {
	if !r.supported(img) {
		return map[string]any{"status": "FAILED", "description": "UnsupportedImageError: The image is not supported."}
	}
	return map[string]any{"status": "COMPLETE", "description": "The scan was completed successfully."}
}

func (s *Service) startImageScan(c *core.Ctx, in *scanInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, d, img, err := s.scan(c, in)
	if err != nil {
		return nil, err
	}
	if img.state() == "ARCHIVED" {
		return nil, core.Errorf(400, "ImageArchivedException", "The image with imageId {imageDigest:'%s', imageTag:'%s'} is archived within the repository with name '%s' in the registry with id '%s'",
			cmp.Or(in.ImageId.ImageDigest, "null"), cmp.Or(in.ImageId.ImageTag, "null"), r.RepositoryName, r.RegistryId)
	}
	img.Scanned = true
	return map[string]any{"registryId": r.RegistryId, "repositoryName": r.RepositoryName, "imageId": imageID{d, in.ImageId.ImageTag}, "imageScanStatus": map[string]any{"status": "PENDING"}}, nil
}

func (s *Service) describeImageScanFindings(c *core.Ctx, in *scanInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, d, img, err := s.scan(c, in)
	if err != nil {
		return nil, err
	}
	if !img.Scanned {
		return nil, core.Errorf(400, "ScanNotFoundException", "Image scan does not exist for the image with '{imageDigest:'%s', imageTag:'%s'}' in the repository with name '%s' in the registry with id '%s'",
			cmp.Or(in.ImageId.ImageDigest, "null"), cmp.Or(in.ImageId.ImageTag, "null"), r.RepositoryName, r.RegistryId)
	}
	out := map[string]any{"registryId": r.RegistryId, "repositoryName": r.RepositoryName, "imageId": imageID{d, in.ImageId.ImageTag}, "imageScanStatus": r.scanStatus(img)}
	if r.supported(img) {
		out["imageScanFindings"] = map[string]any{"imageScanCompletedAt": img.Pushed, "vulnerabilitySourceUpdatedAt": img.Pushed,
			"findingSeverityCounts": map[string]int{}, "findings": []any{}}
	}
	return out, nil
}

// ---- lifecycle policies

var lifecycleOrder = map[string][]string{
	"rule":      {"rulePriority", "description", "selection", "action"},
	"selection": {"tagStatus", "tagPrefixList", "tagPatternList", "countType", "countUnit", "countNumber"},
}

// compact writes v as compact JSON, the members of a lifecycle rule and selection in ECR's order.
func compact(b *bytes.Buffer, v any, kind string) {
	switch v := v.(type) {
	case *node:
		keys := make([]int, len(v.keys))
		for i := range keys {
			keys[i] = i
		}
		if order := lifecycleOrder[kind]; order != nil {
			rank := func(i int) int { return cmp.Or(slices.Index(order, v.keys[i])+1, len(order)+1) }
			slices.SortStableFunc(keys, func(a, b int) int { return rank(a) - rank(b) })
		}
		b.WriteString("{")
		for n, i := range keys {
			if n > 0 {
				b.WriteString(",")
			}
			compact(b, v.keys[i], "")
			b.WriteString(":")
			sub := ""
			if k := v.keys[i]; k == "selection" || k == "rules" {
				sub = k
			}
			compact(b, v.vals[i], sub)
		}
		b.WriteString("}")
	case []any:
		b.WriteString("[")
		for i, e := range v {
			if i > 0 {
				b.WriteString(",")
			}
			k := ""
			if kind == "rules" {
				k = "rule"
			}
			compact(b, e, k)
		}
		b.WriteString("]")
	default:
		e := json.NewEncoder(b)
		e.SetEscapeHTML(false)
		e.Encode(v)
		b.Truncate(b.Len() - 1)
	}
}

func lifecycleBad(why string) error {
	return invalid("Invalid parameter at 'LifecyclePolicyText' failed to satisfy constraint: 'Lifecycle policy %s'", why)
}

// lifecycleDoc checks a lifecycle policy as ECR does and returns it in ECR's compact form.
func lifecycleDoc(text string) (string, error) {
	d := json.NewDecoder(strings.NewReader(text))
	d.UseNumber()
	root, err := parseNode(d)
	doc, ok := root.(*node)
	if err != nil || !ok || d.More() {
		return "", lifecycleBad("parsing failure: Could not map policyString into LifecyclePolicy.")
	}
	rules, ok := doc.get("rules").([]any)
	if !ok || len(rules) == 0 || len(rules) > 50 {
		return "", lifecycleBad("validation failure: instance failed to match exactly one schema (matched 0 out of 4)\n")
	}
	oneOf := lifecycleBad("validation failure: instance failed to match exactly one schema (matched 0 out of 4)\n")
	seen := map[float64]bool{}
	for _, v := range rules {
		rule, ok := v.(*node)
		if !ok {
			return "", oneOf
		}
		sel, ok := rule.get("selection").(*node)
		act, ok2 := rule.get("action").(*node)
		prio, ok3 := rule.get("rulePriority").(json.Number)
		if !ok || !ok2 || !ok3 {
			return "", oneOf
		}
		if t, _ := act.get("type").(string); t != "expire" {
			return "", oneOf
		}
		n, _ := prio.Float64()
		if seen[n] {
			return "", lifecycleBad("validation failure: Rule priorities must be unique.")
		}
		seen[n] = true
		status, _ := sel.get("tagStatus").(string)
		ct, _ := sel.get("countType").(string)
		count, _ := sel.get("countNumber").(json.Number)
		if !slices.Contains([]string{"tagged", "untagged", "any"}, status) || !slices.Contains([]string{"imageCountMoreThan", "sinceImagePushed"}, ct) || count == "" {
			return "", oneOf
		}
		if c, _ := count.Float64(); c < 1 {
			return "", lifecycleBad(fmt.Sprintf("validation failure: numeric instance is lower than the required minimum (minimum: 1, found: %s)\n", count))
		}
		if status == "tagged" && sel.get("tagPrefixList") == nil && sel.get("tagPatternList") == nil {
			return "", lifecycleBad("validation failure: Must specify tagPrefixList or tagPatternList when tagStatus=TAGGED.")
		}
	}
	var b bytes.Buffer
	compact(&b, doc, "")
	return b.String(), nil
}

// ---- lifecycle policy preview

// preview is what a lifecycle policy would expire, as of when it was asked for.
type preview struct {
	Text    string           `json:"text"`
	Results []map[string]any `json:"results"`
}

func noLifecycle(r *Repo) error {
	return core.Errorf(400, "LifecyclePolicyNotFoundException", "Lifecycle policy does not exist for the repository with name '%s' in the registry with id '%s'", r.RepositoryName, r.RegistryId)
}

// startPreview takes the policy given or the repository's own; the preview is ready at once.
func (s *Service) startPreview(c *core.Ctx, in *struct{ RepositoryName, LifecyclePolicyText string }) (any, error) {
	text := in.LifecyclePolicyText
	if text != "" {
		var err error
		if text, err = lifecycleDoc(text); err != nil {
			return nil, err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err := s.repo(c, in.RepositoryName)
	if err != nil {
		return nil, err
	}
	if text = cmp.Or(text, r.Lifecycle); text == "" {
		return nil, noLifecycle(r)
	}
	results := []map[string]any{}
	for _, pk := range r.expiring(text) {
		img := r.Images[pk.digest]
		res := map[string]any{"imageDigest": pk.digest, "imagePushedAt": img.Pushed, "action": map[string]string{"type": "EXPIRE"}, "appliedRulePriority": pk.priority}
		if len(img.Tags) > 0 {
			res["imageTags"] = img.Tags
		}
		results = append(results, res)
	}
	r.Preview = &preview{text, results}
	return map[string]any{"registryId": r.RegistryId, "repositoryName": r.RepositoryName, "lifecyclePolicyText": text, "status": "IN_PROGRESS"}, nil
}

func (s *Service) getPreview(c *core.Ctx, in *struct {
	RepositoryName string
	MaxResults     int
	NextToken      string
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err := s.repo(c, in.RepositoryName)
	if err != nil {
		return nil, err
	}
	if r.Preview == nil {
		return nil, core.Errorf(400, "LifecyclePolicyPreviewNotFoundException", "Lifecycle policy preview does not exist for the repository with name '%s' in the registry with id '%s'", r.RepositoryName, r.RegistryId)
	}
	page, next, err := pageOf(r.Preview.Results, in.MaxResults, in.NextToken, 100)
	if err != nil {
		return nil, err
	}
	out := map[string]any{"registryId": r.RegistryId, "repositoryName": r.RepositoryName, "lifecyclePolicyText": r.Preview.Text, "status": "COMPLETE",
		"previewResults": orEmpty(page, []map[string]any{}), "summary": map[string]int{"expiringImageTotalCount": len(r.Preview.Results)}}
	if next != "" {
		out["nextToken"] = next
	}
	return out, nil
}

// guard checks the registry ids of a call before its operation runs: they are 12 digits, and a call
// to another account's registry is refused, as ECR does when no resource policy lets the caller in.
func guard(op string, next core.Handler) core.Handler {
	return func(c *core.Ctx, decode func(any) error) (any, error) {
		var in struct {
			RegistryId      string
			RegistryIds     []string
			RepositoryName  string
			RepositoryNames []string
		}
		if decode(&in) == nil {
			if in.RegistryId != "" && !regIDRe.MatchString(in.RegistryId) {
				return nil, invalid("Invalid parameter at 'registryId' failed to satisfy constraint: 'must satisfy regular expression [0-9]{12}'")
			}
			for _, id := range in.RegistryIds {
				if !regIDRe.MatchString(id) {
					return nil, invalid("Invalid parameter at 'registryIds' failed to satisfy constraint: 'Member must satisfy constraint: [Member must satisfy regular expression pattern: [0-9]{12}]'")
				}
			}
			if in.RegistryId != "" && in.RegistryId != c.Account {
				res := "*"
				if name := cmp.Or(in.RepositoryName, strings.Join(in.RepositoryNames[:min(1, len(in.RepositoryNames))], "")); name != "" {
					res = core.ARN("ecr", c.Region, in.RegistryId, "repository/"+name)
				}
				user := cmp.Or(c.Principal, core.GlobalARN("iam", c.Region, c.Account, "root"))
				return nil, core.Errorf(400, "AccessDeniedException", "User: %s is not authorized to perform: ecr:%s on resource: %s because no resource-based policy allows the ecr:%s action", user, op, res, op)
			}
		}
		return next(c, decode)
	}
}
