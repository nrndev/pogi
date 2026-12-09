package opensearch

import (
	"encoding/json"
	"net/http"
	"regexp"
	"strings"

	"github.com/nrndev/pogi/internal/core"
)

// domainPath finds the domain a path of the 2021-01-01 API is about: /domain/{name}/..., /upgradeDomain/{name}/...
var domainPath = regexp.MustCompile(`^/2021-01-01/(?:opensearch/(?:domain|upgradeDomain)|domain)/([^/]+)/([^/]+)`)

// bodyDomain are the operations that name their domain in the body.
var bodyDomain = map[string]bool{"/2021-01-01/opensearch/upgradeDomain": true, "/2021-01-01/opensearch/serviceSoftwareUpdate/start": true,
	"/2021-01-01/opensearch/serviceSoftwareUpdate/cancel": true, "/2021-01-01/opensearch/serviceSoftwareUpdate/rollback": true}

// baseError lists the domain operations whose unknown-domain answer is a 400 BaseException.
var baseError = map[string]bool{"health": true, "nodes": true, "domainMaintenance": true, "domainMaintenances": true}

// fallback gives the model engine an operation that has no code here, after the check every
// domain operation shares: the domain must exist.
func (s *Service) fallback(w http.ResponseWriter, r *http.Request) {
	c := core.C(r)
	name, what := "", ""
	if m := domainPath.FindStringSubmatch(r.URL.Path); m != nil {
		name, what = m[1], m[2]
	} else if bodyDomain[r.URL.Path] {
		var in struct{ DomainName string }
		json.Unmarshal(core.Body(r), &in)
		name = in.DomainName
	}
	if name != "" && what != "packages" { // a package's domains are checked by the package code
		s.mu.Lock()
		_, err := s.domain(c, name)
		s.mu.Unlock()
		if err != nil {
			switch {
			case baseError[what]:
				err = core.Errorf(400, "BaseException", "Domain not found: %s", name)
			case strings.HasSuffix(what, "VpcEndpointAccess"):
				err = core.Errorf(404, "ResourceNotFoundException", "Either the domain doesn't exist, it doesn't support creation of VPC endpoints, or you don't have permission to create a VPC endpoint for the domain.")
			}
			core.RESTJSONError(w, c, err)
			return
		}
	}
	s.gen.ServeHTTP(w, r)
}
