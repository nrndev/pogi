package appsync

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// The API cache is kept as a record, not run: it only shows the lifecycle (CREATING, then AVAILABLE).
// ponytail: resolvers do not read or fill a cache.

// cacheReady is how long a new cache stays CREATING (AWS takes minutes).
const cacheReady = 4 * time.Second

// apiCache is the cache record of a GraphQL API.
type apiCache struct {
	TTL                 int64           `json:"ttl"`
	Behavior            string          `json:"apiCachingBehavior"`
	Type                string          `json:"type"`
	TransitEncryption   bool            `json:"transitEncryptionEnabled"`
	AtRestEncryption    bool            `json:"atRestEncryptionEnabled"`
	HealthMetricsConfig json.RawMessage `json:"healthMetricsConfig,omitempty"`
	Created             time.Time       `json:"created"`
	Deleted             bool            `json:"deleted,omitempty"`
}

func (k *apiCache) status() string {
	if time.Since(k.Created) < cacheReady {
		return "CREATING"
	}
	return "AVAILABLE"
}

func (k *apiCache) view() map[string]any {
	hm := any(nil)
	if len(k.HealthMetricsConfig) > 0 {
		hm = k.HealthMetricsConfig
	}
	return map[string]any{"apiCache": map[string]any{"ttl": k.TTL, "apiCachingBehavior": k.Behavior, "transitEncryptionEnabled": k.TransitEncryption,
		"atRestEncryptionEnabled": k.AtRestEncryption, "type": k.Type, "status": k.status(), "healthMetricsConfig": hm}}
}

const ttlMsg = "TTL value cannot be smaller than 1 second and larger than 3600 seconds."

type cacheIn struct {
	TTL                 int64           `json:"ttl"`
	Behavior            string          `json:"apiCachingBehavior"`
	Type                string          `json:"type"`
	TransitEncryption   *bool           `json:"transitEncryptionEnabled"`
	AtRestEncryption    *bool           `json:"atRestEncryptionEnabled"`
	HealthMetricsConfig json.RawMessage `json:"healthMetricsConfig"`
}

func (s *Service) createCache(r *http.Request, c *core.Ctx) (any, error) {
	a, err := s.api(r, c)
	if err != nil {
		return nil, err
	}
	var in cacheIn
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	if in.TTL < 1 || in.TTL > 3600 {
		return nil, badRequest(ttlMsg)
	}
	if a.Cache != nil && !a.Cache.Deleted {
		return nil, badRequest("The API has already enabled caching.")
	}
	k := &apiCache{TTL: in.TTL, Behavior: in.Behavior, Type: in.Type, TransitEncryption: in.TransitEncryption == nil || *in.TransitEncryption,
		AtRestEncryption: in.AtRestEncryption == nil || *in.AtRestEncryption, HealthMetricsConfig: in.HealthMetricsConfig, Created: time.Now()}
	a.Cache = k
	return k.view(), nil
}

// cache finds the live cache of the request's API; verb is the word in AWS's "Unable to <verb> the cache" message.
func (s *Service) cache(r *http.Request, c *core.Ctx, verb string) (*API, *apiCache, error) {
	a, err := s.api(r, c)
	if err != nil {
		return nil, nil, err
	}
	switch {
	case a.Cache == nil:
		return nil, nil, notFound("Unable to %s the cache as it doesn't exist, please create the cache first.", verb)
	case a.Cache.Deleted:
		return nil, nil, notFound("Unable to %s the cache as it has been deleted, please re-create the cache.", verb)
	}
	return a, a.Cache, nil
}

func (s *Service) getCache(r *http.Request, c *core.Ctx) (any, error) {
	_, k, err := s.cache(r, c, "get")
	if err != nil {
		return nil, err
	}
	return k.view(), nil
}

func (s *Service) updateCache(r *http.Request, c *core.Ctx) (any, error) {
	a, k, err := s.cache(r, c, "update")
	if err != nil {
		return nil, err
	}
	var in cacheIn
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	if in.TTL < 1 || in.TTL > 3600 {
		return nil, badRequest(ttlMsg)
	}
	if k.status() != "AVAILABLE" {
		return nil, badRequest("The cache is not yet available. Please wait until it becomes available.")
	}
	n := *k
	n.TTL, n.Behavior, n.Type = in.TTL, in.Behavior, in.Type
	a.Cache = &n
	return n.view(), nil
}

func (s *Service) deleteCache(r *http.Request, c *core.Ctx) (any, error) {
	a, k, err := s.cache(r, c, "delete")
	if err != nil {
		return nil, err
	}
	if k.status() != "AVAILABLE" {
		return nil, badRequest("Cannot delete cache as it is either not available or its creation failed.")
	}
	n := *k
	n.Deleted = true
	a.Cache = &n
	return nil, nil
}

func (s *Service) flushCache(r *http.Request, c *core.Ctx) (any, error) {
	if _, _, err := s.cache(r, c, "flush"); err != nil {
		return nil, err
	}
	return nil, nil
}
