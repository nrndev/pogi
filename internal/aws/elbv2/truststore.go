package elbv2

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/nrndev/pogi/internal/core"
)

// Trust stores hold the CA certificates (and revocation lists) that a listener
// uses to check client certificates. The files are read from S3 once, when
// they are added, and kept here.

const tsPath = "/_aws/elbv2/truststore/" // where the "Location" URLs are served

type trustStore struct {
	Name    string `json:"name"`
	Arn     string `json:"arn"`
	Bundle  []byte `json:"bundle"`
	Certs   int    `json:"certs"`
	NextRev int64  `json:"nextRev"`
	Revs    []*revocation
}

type revocation struct {
	Id      int64  `json:"id"`
	Entries int    `json:"entries"`
	Content []byte `json:"content"`
}

type tsDesc struct {
	Name, TrustStoreArn, Status string
	NumberOfCaCertificates      int
	TotalRevokedEntries         int
}

type revDesc struct {
	TrustStoreArn          string
	RevocationId           int64
	RevocationType         string
	NumberOfRevokedEntries int
}

func (t *trustStore) desc() tsDesc {
	n := 0
	for _, r := range t.Revs {
		n += r.Entries
	}
	return tsDesc{t.Name, t.Arn, "ACTIVE", t.Certs, n}
}

func (t *trustStore) revDesc(r *revocation) revDesc {
	return revDesc{t.Arn, r.Id, "CRL", r.Entries}
}

// trustStore looks a trust store up by ARN; lock held.
func (s *Service) trustStore(c *core.Ctx, arn string) (*trustStore, error) {
	if arn == "" {
		return nil, invalid("1 validation error detected: Value null at 'trustStoreArn' failed to satisfy constraint: Member must not be null")
	}
	if t := s.st.TrustStores[arn]; t != nil && mine(c, arn) {
		return t, nil
	}
	return nil, errf("TrustStoreNotFound", "Trust store ARN '%s' not found", arn)
}

// s3Object reads an object from pogi's S3; false when it is not there.
func (s *Service) s3Object(c *core.Ctx, bucket, key, version string) ([]byte, bool) {
	p := "/" + bucket + "/" + key
	if version != "" {
		p += "?versionId=" + url.QueryEscape(version)
	}
	status, _, body := s.hub.Do(c.Account, c.Region, "s3", http.MethodGet, p, nil, nil)
	return body, status == http.StatusOK
}

// readBundle fetches a CA bundle and counts its certificates.
func (s *Service) readBundle(c *core.Ctx, bucket, key, version string) ([]byte, int, error) {
	b, ok := s.s3Object(c, bucket, key, version)
	if !ok {
		return nil, 0, errf("CaCertificatesBundleNotFound", "Provided CA certificate bundle was not found")
	}
	n := 0
	for rest := b; ; {
		var blk *pem.Block
		if blk, rest = pem.Decode(rest); blk == nil {
			break
		}
		if blk.Type == "CERTIFICATE" {
			n++
		}
	}
	if n == 0 {
		return nil, 0, errf("InvalidCaCertificatesBundle", "CA certificate bundle does not contain any certificates")
	}
	return b, n, nil
}

type bundleIn struct {
	CaCertificatesBundleS3Bucket, CaCertificatesBundleS3Key, CaCertificatesBundleS3ObjectVersion string
}

func (s *Service) createTrustStore(c *core.Ctx, in *struct {
	Name string
	bundleIn
	Tags []kv
}) (any, error) {
	if in.Name == "" || len(in.Name) > 32 {
		return nil, invalid("Trust store name '%s' must be between 1 and 32 characters", in.Name)
	}
	tags, err := tagMap(in.Tags)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	for _, t := range s.st.TrustStores {
		if t.Name == in.Name && mine(c, t.Arn) {
			s.mu.Unlock()
			return nil, errf("DuplicateTrustStoreName", "A trust store with the name '%s' already exists", in.Name)
		}
	}
	s.mu.Unlock()
	b, n, err := s.readBundle(c, in.CaCertificatesBundleS3Bucket, in.CaCertificatesBundleS3Key, in.CaCertificatesBundleS3ObjectVersion)
	if err != nil {
		return nil, err
	}
	t := &trustStore{Name: in.Name, Arn: c.ARN("elasticloadbalancing", "truststore/"+in.Name+"/"+core.RandHex(8)), Bundle: b, Certs: n}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, o := range s.st.TrustStores {
		if o.Name == in.Name && mine(c, o.Arn) { // created meanwhile
			return nil, errf("DuplicateTrustStoreName", "A trust store with the name '%s' already exists", in.Name)
		}
	}
	s.st.TrustStores[t.Arn] = t
	if len(tags) > 0 {
		s.st.Tags[t.Arn] = tags
	}
	d := t.desc()
	d.Status = "CREATING" // AWS answers before the store is ready; it is ACTIVE when described
	return map[string]any{"TrustStores": core.Listed[tsDesc]([]tsDesc{d})}, nil
}

func (s *Service) modifyTrustStore(c *core.Ctx, in *struct {
	TrustStoreArn string
	bundleIn
}) (any, error) {
	s.mu.Lock()
	_, err := s.trustStore(c, in.TrustStoreArn)
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	b, n, err := s.readBundle(c, in.CaCertificatesBundleS3Bucket, in.CaCertificatesBundleS3Key, in.CaCertificatesBundleS3ObjectVersion)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	t, err := s.trustStore(c, in.TrustStoreArn)
	if err != nil {
		return nil, err
	}
	t.Bundle, t.Certs = b, n
	return map[string]any{"TrustStores": core.Listed[tsDesc]([]tsDesc{t.desc()})}, nil
}

// users lists the load balancers with a listener that uses a trust store (AWS reports the load balancer); lock held.
func (s *Service) users(arn string) []string {
	var out []string
	for _, k := range core.SortedKeys(s.st.Listeners) {
		l := s.st.Listeners[k]
		if m := l.MutualAuthentication; m != nil && m.TrustStoreArn == arn && !slices.Contains(out, l.LoadBalancerArn) {
			out = append(out, l.LoadBalancerArn)
		}
	}
	return out
}

func (s *Service) deleteTrustStore(c *core.Ctx, in *struct{ TrustStoreArn string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, err := s.trustStore(c, in.TrustStoreArn)
	if err != nil {
		return nil, err
	}
	if len(s.users(t.Arn)) > 0 {
		return nil, errf("TrustStoreInUse", "Trust store with ARN '%s' is currently associated", t.Arn)
	}
	delete(s.st.TrustStores, t.Arn)
	delete(s.st.Tags, t.Arn)
	return nil, nil
}

func (s *Service) describeTrustStores(c *core.Ctx, in *struct {
	TrustStoreArns, Names []string
	Marker                string
	PageSize              *int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var all []*trustStore // this account's, in ARN order
	for _, k := range core.SortedKeys(s.st.TrustStores) {
		if mine(c, k) {
			all = append(all, s.st.TrustStores[k])
		}
	}
	var out []tsDesc
	switch {
	case len(in.TrustStoreArns) > 0 && len(in.Names) > 0:
		return nil, invalid("Trust store ARNs and names cannot both be specified")
	case len(in.TrustStoreArns) > 0:
		for _, a := range in.TrustStoreArns {
			t, err := s.trustStore(c, a)
			if err != nil {
				return nil, err
			}
			out = append(out, t.desc())
		}
	case len(in.Names) > 0:
		for _, n := range in.Names {
			i := slices.IndexFunc(all, func(t *trustStore) bool { return t.Name == n })
			if i < 0 {
				return nil, errf("TrustStoreNotFound", "Trust store name '%s' not found", n)
			}
			out = append(out, all[i].desc())
		}
	default:
		for _, t := range all {
			out = append(out, t.desc())
		}
	}
	out, next, err := page(out, in.Marker, in.PageSize)
	if err != nil {
		return nil, err
	}
	return map[string]any{"TrustStores": core.Listed[tsDesc](out), "NextMarker": next}, nil
}

func (s *Service) describeTrustStoreAssociations(c *core.Ctx, in *struct {
	TrustStoreArn, Marker string
	PageSize              *int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, err := s.trustStore(c, in.TrustStoreArn)
	if err != nil {
		return nil, err
	}
	type assoc struct{ ResourceArn string }
	var out []assoc
	for _, a := range s.users(t.Arn) {
		out = append(out, assoc{a})
	}
	out, next, err := page(out, in.Marker, in.PageSize)
	if err != nil {
		return nil, err
	}
	return map[string]any{"TrustStoreAssociations": core.Listed[assoc](out), "NextMarker": next}, nil
}

// deleteSharedTrustStoreAssociation: pogi has one account per request, so a
// trust store and its listener are always in the same account, and AWS refuses.
func (s *Service) deleteSharedTrustStoreAssociation(c *core.Ctx, in *struct{ TrustStoreArn, ResourceArn string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.trustStore(c, in.TrustStoreArn); err != nil {
		return nil, err
	}
	return nil, errf("DeleteAssociationSameAccount", "Cannot remove the association because the trust store ARN '%s' and resource ARN '%s' belong to the same account", in.TrustStoreArn, in.ResourceArn)
}

func (s *Service) getTrustStoreCaCertificatesBundle(c *core.Ctx, in *struct{ TrustStoreArn string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, err := s.trustStore(c, in.TrustStoreArn)
	if err != nil {
		return nil, err
	}
	return map[string]any{"Location": tsURL(c, t, "ca")}, nil
}

// tsURL is where a trust store's file is served: region/account/name/id/(ca|crl/N).
func tsURL(c *core.Ctx, t *trustStore, what string) string {
	i := strings.Index(t.Arn, ":truststore/")
	return "http://" + c.Host + tsPath + c.Region + "/" + c.Account + "/" + t.Arn[i+len(":truststore/"):] + "/" + what
}

// serveTrustStore serves the files that the Location URLs point to.
func (s *Service) serveTrustStore(w http.ResponseWriter, r *http.Request) {
	p := strings.Split(strings.TrimPrefix(r.URL.Path, tsPath), "/")
	if len(p) < 5 {
		http.NotFound(w, r)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var body []byte
	for _, t := range s.st.TrustStores {
		if !strings.HasSuffix(t.Arn, ":"+p[1]+":truststore/"+p[2]+"/"+p[3]) || !strings.Contains(t.Arn, ":"+p[0]+":") {
			continue
		}
		switch {
		case p[4] == "ca":
			body = t.Bundle
		case p[4] == "crl" && len(p) == 6:
			for _, rv := range t.Revs {
				if strconv.FormatInt(rv.Id, 10) == p[5] {
					body = rv.Content
				}
			}
		}
	}
	if body == nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Write(body)
}

// ---- revocations ----

func (s *Service) addTrustStoreRevocations(c *core.Ctx, in *struct {
	TrustStoreArn      string
	RevocationContents []struct{ S3Bucket, S3Key, S3ObjectVersion, RevocationType string }
}) (any, error) {
	s.mu.Lock()
	_, err := s.trustStore(c, in.TrustStoreArn)
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if len(in.RevocationContents) > 1 {
		return nil, invalid("Up to 1 revocation contents can be specified, but %d were specified", len(in.RevocationContents))
	}
	if len(in.RevocationContents) == 0 {
		return nil, invalid("1 validation error detected: Value null at 'revocationContents' failed to satisfy constraint: Member must not be null")
	}
	rc := in.RevocationContents[0]
	b, ok := s.s3Object(c, rc.S3Bucket, rc.S3Key, rc.S3ObjectVersion)
	if !ok {
		return nil, errf("RevocationContentNotFound", "Provided revocation content was not found")
	}
	blk, _ := pem.Decode(b)
	if blk == nil || blk.Type != "X509 CRL" {
		return nil, errf("InvalidRevocationContent", "Provided revocation file is not in the correct format")
	}
	crl, err := x509.ParseRevocationList(blk.Bytes)
	if err != nil {
		return nil, errf("InvalidRevocationContent", "Provided revocation file is not in the correct format")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	t, err := s.trustStore(c, in.TrustStoreArn)
	if err != nil {
		return nil, err
	}
	if len(t.Revs) >= 30 { // the account limit "revocations-per-trust-store"
		return nil, errf("TooManyTrustStoreRevocationEntries", "Trust store can have up to 30 revocation contents")
	}
	t.NextRev++
	r := &revocation{Id: t.NextRev, Entries: len(crl.RevokedCertificateEntries), Content: b}
	t.Revs = append(t.Revs, r)
	return map[string]any{"TrustStoreRevocations": core.Listed[revDesc]([]revDesc{t.revDesc(r)})}, nil
}

func (t *trustStore) rev(id int64) (*revocation, error) {
	for _, r := range t.Revs {
		if r.Id == id {
			return r, nil
		}
	}
	return nil, errf("RevocationIdNotFound", "Revocation ID '%d' not found", id)
}

func (s *Service) removeTrustStoreRevocations(c *core.Ctx, in *struct {
	TrustStoreArn string
	RevocationIds []int64
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, err := s.trustStore(c, in.TrustStoreArn)
	if err != nil {
		return nil, err
	}
	for _, id := range in.RevocationIds { // check all first, so a bad id removes nothing
		if _, err := t.rev(id); err != nil {
			return nil, err
		}
	}
	t.Revs = slices.DeleteFunc(t.Revs, func(r *revocation) bool { return slices.Contains(in.RevocationIds, r.Id) })
	return nil, nil
}

func (s *Service) describeTrustStoreRevocations(c *core.Ctx, in *struct {
	TrustStoreArn string
	RevocationIds []int64
	Marker        string
	PageSize      *int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, err := s.trustStore(c, in.TrustStoreArn)
	if err != nil {
		return nil, err
	}
	revs := t.Revs
	if len(in.RevocationIds) > 0 {
		revs = nil
		for _, id := range in.RevocationIds {
			r, err := t.rev(id)
			if err != nil {
				return nil, err
			}
			revs = append(revs, r)
		}
	}
	var out []revDesc
	for _, r := range revs {
		out = append(out, t.revDesc(r))
	}
	out, next, err := page(out, in.Marker, in.PageSize)
	if err != nil {
		return nil, err
	}
	return map[string]any{"TrustStoreRevocations": core.Listed[revDesc](out), "NextMarker": next}, nil
}

func (s *Service) getTrustStoreRevocationContent(c *core.Ctx, in *struct {
	TrustStoreArn string
	RevocationId  int64
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, err := s.trustStore(c, in.TrustStoreArn)
	if err != nil {
		return nil, err
	}
	if _, err := t.rev(in.RevocationId); err != nil {
		return nil, err
	}
	return map[string]any{"Location": tsURL(c, t, fmt.Sprintf("crl/%d", in.RevocationId))}, nil
}

// checkMTLS: a listener that verifies client certificates needs a trust store that exists; lock held.
func (s *Service) checkMTLS(c *core.Ctx, m *mtls) error {
	if m == nil || m.Mode != "verify" {
		return nil
	}
	_, err := s.trustStore(c, m.TrustStoreArn)
	return err
}

// ---- resource policy and IP pools ----

// getResourcePolicy: only trust stores can be shared, and pogi has no way to share one, so the policy is always empty.
func (s *Service) getResourcePolicy(c *core.Ctx, in *struct{ ResourceArn string }) (any, error) {
	switch {
	case in.ResourceArn == "":
		return nil, invalid("An ARN must be specified")
	case !strings.HasPrefix(in.ResourceArn, "arn:") || strings.Count(in.ResourceArn, ":") < 5:
		return nil, invalid("'%s' must be in ARN format", in.ResourceArn)
	case !strings.Contains(in.ResourceArn, ":truststore/"):
		return nil, invalid("The specified resource type is not supported")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if t := s.st.TrustStores[in.ResourceArn]; t == nil || !mine(c, t.Arn) {
		return nil, errf("ResourceNotFound", "Trust store ARN '%s' not found", in.ResourceArn)
	}
	return map[string]any{"Policy": "{}"}, nil
}

func (s *Service) modifyIpPools(c *core.Ctx, in *struct {
	LoadBalancerArn string
	IpamPools       *struct{ Ipv4IpamPoolId string }
	RemoveIpamPools []string
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	lb, err := s.lb(c, in.LoadBalancerArn)
	if err != nil {
		return nil, err
	}
	if in.IpamPools == nil && len(in.RemoveIpamPools) == 0 {
		return nil, invalid("Either 'IpamPools' or 'RemoveIpamPools' must be specified.")
	}
	if in.IpamPools != nil {
		// pogi's EC2 has no IPAM pools, so every pool id is unknown.
		return nil, invalid("IPAM pool '%s' not found", in.IpamPools.Ipv4IpamPoolId)
	}
	delete(lb.Attrs, "ipv4.ipam.ipv4pool.id")
	return map[string]any{}, nil
}
