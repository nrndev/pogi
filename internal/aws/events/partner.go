package events

import (
	"cmp"
	"regexp"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// Partner event sources answer as an AWS account that is not a partner does: creating a source is
// refused and nothing is listed. Global endpoints are stored and described.

// partnerNamespace is the first two parts of a source name: aws.partner/<namespace>.
func partnerNamespace(name string) string {
	parts := strings.SplitN(name, "/", 3)
	if len(parts) < 2 {
		return name
	}
	return parts[0] + "/" + parts[1]
}

func notWhitelisted(name string) error {
	return invalid("Caller is not whitelisted for the event source partner namespace %s", partnerNamespace(name))
}

func (s *Service) partnerRefuse(c *core.Ctx, in *struct{ Name string }) (any, error) {
	return nil, notWhitelisted(in.Name)
}

func (s *Service) listPartnerSources(c *core.Ctx, in *struct{ NamePrefix string }) (any, error) {
	return nil, notWhitelisted(in.NamePrefix)
}

func (s *Service) listPartnerAccounts(c *core.Ctx, in *struct{ EventSourceName string }) (any, error) {
	return nil, notWhitelisted(in.EventSourceName)
}

func (s *Service) describeEventSource(c *core.Ctx, in *struct{ Name string }) (any, error) {
	return nil, notFound("Event source %s does not exist.", in.Name)
}

// putPartnerEvents fails every entry: only a partner account may call it.
func (s *Service) putPartnerEvents(c *core.Ctx, in *struct{ Entries []struct{ Source string } }) (any, error) {
	type result struct{ ErrorCode, ErrorMessage string }
	out := struct {
		Entries          []result
		FailedEntryCount int
	}{Entries: []result{}, FailedEntryCount: len(in.Entries)}
	for range in.Entries {
		out.Entries = append(out.Entries, result{"NotAuthorizedForSourceException", "Not authorized for the source."})
	}
	return &out, nil
}

func (s *Service) listEventSources(c *core.Ctx, in *struct{ NamePrefix string }) (any, error) {
	return list("EventSources", []any{}, ""), nil
}

func (s *Service) eventSourceMissing(c *core.Ctx, in *struct{ Name string }) (any, error) {
	return nil, notFound("Event source %s or event bus %s does not exist.", in.Name, in.Name)
}

// ---- endpoints ----

// Endpoint is a global endpoint. pogi has one place to run, so it stores the configuration and answers
// from it; no event is ever failed over.
type Endpoint struct {
	Name, Arn, Description, RoleArn string
	RoutingConfig                   struct {
		FailoverConfig struct {
			Primary   struct{ HealthCheck string }
			Secondary struct{ Route string }
		}
	}
	ReplicationConfig struct{ State string }
	EventBuses        []struct{ EventBusArn string }
	EndpointId        string
	EndpointUrl       string
	State             string
	CreationTime      float64
	LastModifiedTime  float64
}

// checkEndpoint checks a routing config as EventBridge does: the health check must be one Route 53 holds.
func (s *Service) checkEndpoint(c *core.Ctx, e *Endpoint) error {
	f := e.RoutingConfig.FailoverConfig
	switch {
	case f.Secondary.Route == c.Region:
		return invalid("Parameter Route is not valid. Reason: Provided route for the secondary region cannot be the same as the primary region.")
	case e.ReplicationConfig.State != "DISABLED" && e.RoleArn == "":
		return invalid("When replication is enabled, role cannot be empty.")
	}
	id := f.Primary.HealthCheck[strings.LastIndex(f.Primary.HealthCheck, "/")+1:]
	if r, ok := s.hub.Service("route53").(core.Inspectable); !ok || r.Inspect("Health checks", id) == nil {
		return invalid("A health check with ARN %s does not exist.", f.Primary.HealthCheck)
	}
	return nil
}

func (e *Endpoint) full() Endpoint { return *e }

func (e *Endpoint) short() map[string]any {
	return map[string]any{"Name": e.Name, "Arn": e.Arn, "RoleArn": e.RoleArn, "RoutingConfig": e.RoutingConfig,
		"ReplicationConfig": e.ReplicationConfig, "EventBuses": e.EventBuses, "EndpointId": e.EndpointId, "EndpointUrl": e.EndpointUrl, "State": e.State}
}

func (s *Service) createEndpoint(c *core.Ctx, in *Endpoint) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkEndpoint(c, in); err != nil {
		return nil, err
	}
	k := key(c.Account, c.Region, in.Name)
	if s.st.Endpoints[k] != nil {
		return nil, exists("Endpoint %s already exists.", in.Name)
	}
	now := core.Unix(time.Now())
	in.Arn = c.ARN("events", "endpoint/"+in.Name)
	in.EndpointId = core.UUID()[:10] + ".veo"
	in.EndpointUrl = "https://" + in.EndpointId + ".endpoint.events.amazonaws.com"
	in.CreationTime, in.LastModifiedTime = now, now
	if in.ReplicationConfig.State == "" {
		in.ReplicationConfig.State = "ENABLED"
	}
	s.st.Endpoints[k] = in
	out := in.short()
	out["State"] = "CREATING" // later reads find it ACTIVE
	return out, nil
}

func (s *Service) endpoint(c *core.Ctx, name, home string) (*Endpoint, error) {
	if e := s.st.Endpoints[key(c.Account, c.Region, name)]; e != nil {
		return e, nil
	}
	return nil, notFound("Endpoint %s does not exist in region %s.", name, cmp.Or(home, c.Region))
}

var regionRe = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-[0-9]$`)

func (s *Service) describeEndpoint(c *core.Ctx, in *struct{ Name, HomeRegion string }) (any, error) {
	if in.HomeRegion != "" && !regionRe.MatchString(in.HomeRegion) {
		return nil, invalid("Parameter HomeRegion is not valid.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	e, err := s.endpoint(c, in.Name, in.HomeRegion)
	if err != nil {
		return nil, err
	}
	e.State = "ACTIVE"
	return e.full(), nil
}

func (s *Service) updateEndpoint(c *core.Ctx, in *Endpoint) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	old, err := s.endpoint(c, in.Name, "")
	if err != nil {
		return nil, err
	}
	n := *old
	if in.Description != "" {
		n.Description = in.Description
	}
	if in.RoutingConfig.FailoverConfig.Primary.HealthCheck != "" {
		n.RoutingConfig = in.RoutingConfig
	}
	if in.ReplicationConfig.State != "" {
		n.ReplicationConfig = in.ReplicationConfig
	}
	if in.RoleArn != "" {
		n.RoleArn = in.RoleArn
	}
	if err := s.checkEndpoint(c, &n); err != nil {
		return nil, err
	}
	n.LastModifiedTime, n.State = core.Unix(time.Now()), "ACTIVE"
	s.st.Endpoints[key(c.Account, c.Region, in.Name)] = &n
	out := n.short()
	out["State"] = "UPDATING"
	return out, nil
}

func (s *Service) listEndpoints(c *core.Ctx, in *struct {
	listInput
	HomeRegion string
}) (any, error) {
	if in.HomeRegion != "" && !regionRe.MatchString(in.HomeRegion) {
		return nil, invalid("Parameter HomeRegion is not valid.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Endpoint
	for k, e := range s.st.Endpoints {
		if strings.HasPrefix(k, key(c.Account, c.Region, in.NamePrefix)) {
			e.State = "ACTIVE"
			out = append(out, e.full())
		}
	}
	items, next, err := page(out, func(e Endpoint) string { return e.Name }, in.NextToken, in.Limit)
	if err != nil {
		return nil, err
	}
	return list("Endpoints", items, next), nil
}

func (s *Service) deleteEndpoint(c *core.Ctx, in *struct{ Name string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.st.Endpoints, key(c.Account, c.Region, in.Name))
	return map[string]any{}, nil
}

// ---- connection and API destination updates ----

func (s *Service) updateAPIDestination(c *core.Ctx, in *struct {
	Name                         string
	ConnectionArn                string
	InvocationEndpoint           string
	HttpMethod                   string
	Description                  *string
	InvocationRateLimitPerSecond int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.destination(c, in.Name, "update")
	if err != nil {
		return nil, err
	}
	n := *d
	if in.ConnectionArn != "" {
		if s.connByARN(in.ConnectionArn) == nil {
			return nil, notFound("Failed to update the api-destination(s). Connection '%s' does not exist.", in.ConnectionArn)
		}
		n.ConnectionArn = in.ConnectionArn
	}
	if in.InvocationEndpoint != "" {
		n.InvocationEndpoint = in.InvocationEndpoint
	}
	if in.HttpMethod != "" {
		n.HttpMethod = in.HttpMethod
	}
	if in.Description != nil {
		n.Description = *in.Description
	}
	if in.InvocationRateLimitPerSecond != 0 {
		n.InvocationRateLimitPerSecond = in.InvocationRateLimitPerSecond
	}
	n.LastModifiedTime = core.Unix(time.Now())
	// stored values are never changed in place (Invoke reads them unlocked)
	s.st.Destinations[key(c.Account, c.Region, in.Name)] = &n
	return n.summary(), nil
}
