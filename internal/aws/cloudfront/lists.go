package cloudfront

import (
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/nrndev/pogi/internal/core"
)

// distSummary is a DistributionSummary; the config elements are inlined and clients skip the extras.
func (s *Service) distSummary(d *Distribution) string {
	var b strings.Builder
	for _, f := range [][2]string{{"Id", d.Id}, {"ARN", d.ARN}, {"ETag", d.ETag}, {"Status", "Deployed"},
		{"LastModifiedTime", stamp(d.Modified)}, {"DomainName", s.edgeHost(d)}} {
		el(&b, f[0], f[1])
	}
	return "<DistributionSummary>" + b.String() + d.Config + "</DistributionSummary>"
}

// distributionsWhere lists the caller's distributions whose config satisfies keep, in id order;
// ids says whether the answer is a DistributionIdList.
func (s *Service) distributionsWhere(c *core.Ctx, r *http.Request, ids bool, keep func(cfg string) bool) (any, error) {
	var items, order []string
	for _, id := range core.SortedKeys(s.st.Distributions) {
		d := s.st.Distributions[id]
		if d.Account != c.Account || !keep(d.Config) {
			continue
		}
		order = append(order, id)
		if ids {
			var b strings.Builder
			el(&b, "DistributionId", id)
			items = append(items, b.String())
		} else {
			items = append(items, s.distSummary(d))
		}
	}
	root := "DistributionList"
	if ids {
		root = "DistributionIdList"
	}
	out, err := list(r, items, page{ids: order, noun: "Distribution", empty: ids})
	return doc{root, out}, err
}

func (s *Service) listDistributions(c *core.Ctx, w http.ResponseWriter, r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.distributionsWhere(c, r, false, func(string) bool { return true })
}

// listByPolicy serves ListDistributionsBy<CachePolicy|OriginRequestPolicy|ResponseHeadersPolicy|KeyGroup>Id:
// the distributions with the resource on a cache behavior.
func (s *Service) listByPolicy(k *kind, elem string) handler {
	return func(c *core.Ctx, w http.ResponseWriter, r *http.Request) (any, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		id := r.PathValue("Id")
		if s.item(c.Account, k, id) == nil {
			return nil, k.notFound(id)
		}
		return s.distributionsWhere(c, r, true, func(cfg string) bool { return strings.Contains(cfg, "<"+elem+">"+id+"</"+elem+">") })
	}
}

func (s *Service) listByWebACL(c *core.Ctx, w http.ResponseWriter, r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	acl, _ := url.PathUnescape(r.PathValue("Id"))
	return s.distributionsWhere(c, r, false, func(cfg string) bool { return strings.Contains(cfg, "<WebACLId>"+acl+"</WebACLId>") })
}

var connectionModes = []string{"direct", "tenant-only"}

func (s *Service) listByConnectionMode(c *core.Ctx, w http.ResponseWriter, r *http.Request) (any, error) {
	mode := r.PathValue("Mode")
	if !slices.Contains(connectionModes, mode) {
		return nil, malformed(mode, "connectionMode", "enum value set: [direct, tenant-only]")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.distributionsWhere(c, r, false, func(cfg string) bool {
		tenant := strings.Contains(cfg, "<ConnectionMode>tenant-only</ConnectionMode>")
		return tenant == (mode == "tenant-only")
	})
}
