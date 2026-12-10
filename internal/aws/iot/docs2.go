package iot

import (
	"maps"
	"net/http"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// ---- custom authorizers ----

func (s *Service) authorizer(c *core.Ctx, name string) (*Doc, error) {
	if d := s.doc(c, "authorizer", name); d != nil {
		return d, nil
	}
	return nil, notFound("Authorizer %s not found", name)
}

// checkKeys checks the token signing keys of an authorizer: one or two when there are any.
func checkKeys(name string, f obj) error {
	k, set := f["tokenSigningPublicKeys"].(obj)
	switch {
	case set && len(k) == 0:
		return invalid("Token signing keys map for authorizer %s cannot be null or empty. There must be at least one and at most two token signing public keys in the map", name)
	case len(k) > 2:
		return invalid("Token signing keys map for authorizer %s cannot contain more than 2 keys", name)
	}
	return nil
}

var authorizerFields = []string{"authorizerFunctionArn", "tokenKeyName", "tokenSigningPublicKeys", "status", "signingDisabled", "enableCachingForHttp"}

func (s *Service) createAuthorizer(c *core.Ctx, r *http.Request) (any, error) {
	in, err := fields(r)
	if err != nil {
		return nil, err
	}
	name := r.PathValue("name")
	f := sub(in, authorizerFields...)
	if f["status"] == nil {
		f["status"] = "INACTIVE"
	}
	if f["enableCachingForHttp"] == nil {
		f["enableCachingForHttp"] = false
	}
	if f["signingDisabled"] == nil {
		f["signingDisabled"] = false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if d := s.doc(c, "authorizer", name); d != nil {
		return nil, &core.ErrorWith{E: core.Errorf(409, "ResourceAlreadyExistsException", "Authorizer %s already exist for this account", name),
			Extra: obj{"resourceArn": d.Arn, "resourceId": name}}
	}
	if err := checkKeys(name, f); err != nil {
		return nil, err
	}
	d := s.newDoc(c, "authorizer", "authorizer", name, f)
	s.tag(d.Arn, tagsOf(in))
	return obj{"authorizerName": name, "authorizerArn": d.Arn}, nil
}

func (s *Service) describeAuthorizer(c *core.Ctx, r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.authorizer(c, r.PathValue("name"))
	if err != nil {
		return nil, err
	}
	out := maps.Clone(d.F)
	out["authorizerName"], out["authorizerArn"], out["creationDate"], out["lastModifiedDate"] = d.Name, d.Arn, d.Created, d.Modified
	return obj{"authorizerDescription": out}, nil
}

func (s *Service) updateAuthorizer(c *core.Ctx, r *http.Request) (any, error) {
	in, err := fields(r)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.authorizer(c, r.PathValue("name"))
	if err != nil {
		return nil, err
	}
	f := maps.Clone(d.F)
	maps.Copy(f, sub(in, authorizerFields...))
	if err := checkKeys(d.Name, f); err != nil {
		return nil, err
	}
	nd := *d
	nd.F, nd.Modified = f, core.Time(time.Now())
	s.st.Docs[dkey(c, "authorizer", d.Name)] = &nd
	return obj{"authorizerName": d.Name, "authorizerArn": d.Arn}, nil
}

func (s *Service) deleteAuthorizer(c *core.Ctx, r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.authorizer(c, r.PathValue("name"))
	if err != nil {
		return nil, err
	}
	if d.F["status"] == "ACTIVE" {
		return nil, invalid("Cannot delete authorizer %s in ACTIVE status. Update status to INACTIVE and delete.", d.Name)
	}
	s.drop(c, "authorizer", d.Name)
	if def := s.doc(c, "authdefault", "default"); def != nil && def.F["name"] == d.Name {
		s.drop(c, "authdefault", "default")
	}
	return nil, nil
}

func (s *Service) listAuthorizers(c *core.Ctx, r *http.Request) (any, error) {
	q := r.URL.Query()
	s.mu.Lock()
	var all []obj
	for _, d := range s.docs(c, "authorizer") {
		if st := q.Get("status"); st == "" || st == d.F["status"] {
			all = append(all, obj{"authorizerName": d.Name, "authorizerArn": d.Arn})
		}
	}
	s.mu.Unlock()
	items, next, err := pageAt(all, q.Get("marker"), q.Get("pageSize"))
	if err != nil {
		return nil, err
	}
	return obj{"authorizers": items, "nextMarker": next}, nil
}

func (s *Service) setDefaultAuthorizer(c *core.Ctx, r *http.Request) (any, error) {
	in, err := fields(r)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.authorizer(c, str(in, "authorizerName"))
	if err != nil {
		return nil, err
	}
	if s.doc(c, "authdefault", "default") != nil {
		return nil, exists("Default authorizer already exists for this account")
	}
	s.newDoc(c, "authdefault", "authdefault", "default", obj{"name": d.Name})
	return obj{"authorizerName": d.Name, "authorizerArn": d.Arn}, nil
}

func (s *Service) describeDefaultAuthorizer(c *core.Ctx, r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	def := s.doc(c, "authdefault", "default")
	if def == nil {
		return nil, notFound("Default authorizer not found")
	}
	return s.describeAuthorizerNamed(c, def.F["name"].(string))
}

func (s *Service) describeAuthorizerNamed(c *core.Ctx, name string) (any, error) {
	d, err := s.authorizer(c, name)
	if err != nil {
		return nil, err
	}
	out := maps.Clone(d.F)
	out["authorizerName"], out["authorizerArn"], out["creationDate"], out["lastModifiedDate"] = d.Name, d.Arn, d.Created, d.Modified
	return obj{"authorizerDescription": out}, nil
}

func (s *Service) clearDefaultAuthorizer(c *core.Ctx, r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.drop(c, "authdefault", "default")
	return nil, nil
}

// testInvokeAuthorizer checks the request as AWS does. ponytail: pogi does not call the authorizer's function; it answers
// as AWS does for a function that IoT may not invoke.
func (s *Service) testInvokeAuthorizer(c *core.Ctx, r *http.Request) (any, error) {
	in, err := fields(r)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.authorizer(c, r.PathValue("name"))
	if err != nil {
		return nil, err
	}
	if in["httpContext"] == nil && in["mqttContext"] == nil && in["tlsContext"] == nil {
		return nil, invalid("Request must have Http/Mqtt/Tls context.")
	}
	_ = d
	return nil, core.Errorf(400, "InvalidResponseException", "AccessDeniedException encountered when invoking lambda; requestId: %s", core.UUID())
}
