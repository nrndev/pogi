package apigateway

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"time"
)

// The stage cache: a GET to a method whose settings turn caching on, on a stage with a cache cluster, is answered
// from memory until its ttl ends or the cache is flushed. Entries are kept per API, stage, resource and the
// request parameters the integration lists in cacheKeyParameters (and no others). They live in memory only.

type cacheEntry struct {
	status  int
	header  http.Header
	body    []byte
	expires time.Time
}

// cacheFor is how long x is cached and under which key; zero when it is not cached. Lock held.
func (st *Stage) cacheFor(x *call) (time.Duration, string) {
	in := x.method.MethodIntegration
	if !st.CacheClusterEnabled || x.r.Method != http.MethodGet || in == nil {
		return 0, ""
	}
	var settings map[string]any
	for _, k := range []string{methodKey(x.resource + "/GET"), "*/*"} {
		if m, ok := st.MethodSettings[k].(map[string]any); ok {
			settings = m
			break
		}
	}
	if on, _ := settings["cachingEnabled"].(bool); !on {
		return 0, ""
	}
	ttl, ok := settings["cacheTtlInSeconds"].(float64)
	if !ok {
		ttl = 300
	}
	key := []string{x.apiID, x.stage, x.resID}
	for _, p := range slices.Sorted(slices.Values(in.CacheKeyParameters)) {
		key = append(key, p+"="+x.identity(p))
	}
	return time.Duration(ttl) * time.Second, strings.Join(key, "\x00")
}

// cached answers x from the cache, or runs it and keeps a 200 answer.
func (s *Service) cached(w http.ResponseWriter, x *call, run func(http.ResponseWriter) error) error {
	s.cacheMu.Lock()
	e := s.cache[x.cacheKey]
	s.cacheMu.Unlock()
	if e == nil || time.Now().After(e.expires) {
		rec := httptest.NewRecorder()
		if err := run(rec); err != nil {
			return err
		}
		e = &cacheEntry{status: rec.Code, header: rec.Header().Clone(), body: bytes.Clone(rec.Body.Bytes()), expires: time.Now().Add(x.cacheTTL)}
		if e.status == http.StatusOK {
			s.cacheMu.Lock()
			if s.cache == nil {
				s.cache = map[string]*cacheEntry{}
			}
			s.cache[x.cacheKey] = e
			s.cacheMu.Unlock()
		}
	}
	for k, vs := range e.header {
		w.Header()[k] = slices.Clone(vs)
	}
	w.WriteHeader(e.status)
	w.Write(e.body)
	return nil
}

// flushCache forgets the cached answers of a stage.
func (s *Service) flushCache(api, stage string) {
	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	for k := range s.cache {
		if strings.HasPrefix(k, api+"\x00"+stage+"\x00") {
			delete(s.cache, k)
		}
	}
}
