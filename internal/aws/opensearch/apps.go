package opensearch

import (
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// App is an OpenSearch application (the dashboards workspace of the 2021-01-01 API).
type App struct {
	ID       string                 `json:"id"`
	Name     string                 `json:"name"`
	Account  string                 `json:"account"`
	Region   string                 `json:"region"`
	Created  time.Time              `json:"created"`
	Updated  time.Time              `json:"updated"`
	Configs  []map[string]any       `json:"configs,omitempty"`
	Sources  []map[string]any       `json:"sources,omitempty"`
	Identity map[string]any         `json:"identity,omitempty"`
	KMS      any                    `json:"kms,omitempty"`
	Tags     any                    `json:"tags,omitempty"`
	Caps     map[string]*Cap        `json:"caps,omitempty"`
	Attached map[string]*Attachment `json:"attached,omitempty"` // by data source ARN
}

// Cap is a capability registered on an application.
type Cap struct {
	Config  any       `json:"config"`
	Created time.Time `json:"created"`
}

var appName = regexp.MustCompile(`^[a-z][a-z0-9-]+$`)

// capReady is how long a capability stays "creating" (AWS takes minutes; pogi has nothing to wait for).
const capReady = 2 * time.Second

func (a *App) arn() string { return core.ARN("opensearch", a.Region, a.Account, "application/"+a.ID) }

// summary is the application as the 2021-01-01 API shows it.
func (a *App) view() map[string]any {
	return map[string]any{"id": a.ID, "arn": a.arn(), "name": a.Name, "createdAt": core.Time(a.Created), "lastUpdatedAt": core.Time(a.Updated),
		"endpoint": a.ID + "." + a.Region + ".opensearch.app.localhost", "status": "ACTIVE",
		"appConfigs": orEmpty(a.Configs), "dataSources": nilIfEmpty(a.Sources), "iamIdentityCenterOptions": nilIfNil(a.Identity),
		"kmsKeyArn": a.KMS, "tagList": a.Tags}
}

func orEmpty(l []map[string]any) any {
	if l == nil {
		return []any{}
	}
	return l
}

func nilIfEmpty(l []map[string]any) any {
	if len(l) == 0 {
		return nil
	}
	return l
}

func nilIfNil(m map[string]any) any {
	if m == nil {
		return nil
	}
	return m
}

func (s *Service) app(c *core.Ctx, id string) (*App, error) {
	if err := checkAppID(id); err != nil {
		return nil, err
	}
	if a := s.st.Apps[key(c.Account, c.Region, id)]; a != nil {
		return a, nil
	}
	return nil, core.Errorf(404, "ResourceNotFoundException", "Application does not exist")
}

func (s *Service) createApp(c *core.Ctx, r *http.Request, _ bool) (any, error) {
	var in struct {
		Name                     string
		ClientToken              string
		AppConfigs               []map[string]any
		DataSources              []map[string]any
		IamIdentityCenterOptions map[string]any
		KmsKeyArn                any
		TagList                  any
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	if !appName.MatchString(in.Name) {
		return nil, invalid("1 validation error detected: Value '%s' at 'name' failed to satisfy constraint: Member must satisfy regular expression pattern: [a-z][a-z0-9\\-]+", in.Name)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, a := range s.st.Apps {
		if a.Account == c.Account && a.Region == c.Region && a.Name == in.Name {
			return nil, core.Errorf(409, "ConflictException", "Application name %s already exists", in.Name)
		}
	}
	now := time.Now().UTC()
	a := &App{ID: core.RandHex(10), Name: in.Name, Account: c.Account, Region: c.Region, Created: now, Updated: now, Configs: in.AppConfigs,
		Sources: in.DataSources, Identity: in.IamIdentityCenterOptions, KMS: in.KmsKeyArn, Tags: in.TagList}
	s.st.Apps[key(c.Account, c.Region, a.ID)] = a
	out := map[string]any{"id": a.ID, "arn": a.arn(), "name": a.Name, "createdAt": core.Time(now), "appConfigs": nilIfEmpty(a.Configs),
		"dataSources": nilIfEmpty(a.Sources), "iamIdentityCenterOptions": nilIfNil(a.Identity), "kmsKeyArn": a.KMS, "tagList": a.Tags}
	return out, nil
}

func (s *Service) getApp(c *core.Ctx, r *http.Request, _ bool) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, err := s.app(c, r.PathValue("id"))
	if err != nil {
		return nil, err
	}
	return a.view(), nil
}

func (s *Service) updateApp(c *core.Ctx, r *http.Request, _ bool) (any, error) {
	var in struct {
		AppConfigs               []map[string]any
		DataSources              []map[string]any
		IamIdentityCenterOptions map[string]any
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a, err := s.app(c, r.PathValue("id"))
	if err != nil {
		return nil, err
	}
	if in.AppConfigs != nil {
		a.Configs = in.AppConfigs
	}
	if in.DataSources != nil {
		a.Sources = in.DataSources
	}
	if in.IamIdentityCenterOptions != nil {
		a.Identity = in.IamIdentityCenterOptions
	}
	a.Updated = time.Now().UTC()
	return map[string]any{"id": a.ID, "arn": a.arn(), "name": a.Name, "createdAt": core.Time(a.Created), "lastUpdatedAt": core.Time(a.Updated),
		"appConfigs": orEmpty(a.Configs), "dataSources": nilIfEmpty(a.Sources), "iamIdentityCenterOptions": nilIfNil(a.Identity)}, nil
}

// deleteApp is idempotent: AWS answers 200 for an application that is already gone.
func (s *Service) deleteApp(c *core.Ctx, r *http.Request, _ bool) (any, error) {
	if err := checkAppID(r.PathValue("id")); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	k := key(c.Account, c.Region, r.PathValue("id"))
	if s.st.Apps[k] != nil && s.st.Default[c.Account] == s.st.Apps[k].arn() {
		delete(s.st.Default, c.Account)
	}
	delete(s.st.Apps, k)
	return map[string]any{}, nil
}

func (s *Service) listApps(c *core.Ctx, r *http.Request, _ bool) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	list := []any{}
	for _, k := range core.SortedKeys(s.st.Apps) {
		if a := s.st.Apps[k]; a.Account == c.Account && a.Region == c.Region {
			v := a.view()
			list = append(list, map[string]any{"id": v["id"], "arn": v["arn"], "name": v["name"], "createdAt": v["createdAt"],
				"lastUpdatedAt": v["lastUpdatedAt"], "endpoint": v["endpoint"], "status": v["status"]})
		}
	}
	return map[string]any{"ApplicationSummaries": list}, nil
}

// ---- the default application ----

func (s *Service) getDefault(c *core.Ctx, _ *http.Request, _ bool) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if arn := s.st.Default[c.Account]; arn != "" {
		return map[string]any{"applicationArn": arn}, nil
	}
	return nil, core.Errorf(404, "ResourceNotFoundException", "No default application is set for this account.")
}

func (s *Service) putDefault(c *core.Ctx, r *http.Request, _ bool) (any, error) {
	var in struct {
		ApplicationArn string
		SetAsDefault   bool
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	_, _, _, res, _ := core.ParseARN(in.ApplicationArn)
	id := strings.TrimPrefix(res, "application/")
	s.mu.Lock()
	defer s.mu.Unlock()
	var found *App
	hasApps := false
	for _, a := range s.st.Apps {
		if a.Account == c.Account {
			hasApps = true
			if a.ID == id {
				found = a
			}
		}
	}
	switch {
	case !hasApps:
		return nil, core.Errorf(404, "ResourceNotFoundException", "No applications found for account ID: %s", c.Account)
	case found == nil:
		return nil, core.Errorf(404, "ResourceNotFoundException", "Application not found for ARN: %s", in.ApplicationArn)
	}
	if in.SetAsDefault {
		s.st.Default[c.Account] = found.arn()
	} else if s.st.Default[c.Account] == found.arn() {
		delete(s.st.Default, c.Account)
	}
	return map[string]string{"applicationArn": in.ApplicationArn}, nil
}

// ---- capabilities ----

func (a *App) capStatus(cp *Cap) string {
	if time.Since(cp.Created) < capReady {
		return "creating"
	}
	return "active"
}

func (s *Service) registerCap(c *core.Ctx, r *http.Request, _ bool) (any, error) {
	var in struct {
		CapabilityName   string
		CapabilityConfig any
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	id := r.PathValue("ApplicationId")
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.st.Apps[key(c.Account, c.Region, id)]
	if a == nil {
		return nil, core.Errorf(404, "ResourceNotFoundException", "Application %s does not exist", id)
	}
	if a.Caps == nil {
		a.Caps = map[string]*Cap{}
	}
	cp := a.Caps[in.CapabilityName]
	if cp == nil { // a second registration changes nothing
		cp = &Cap{Config: in.CapabilityConfig, Created: time.Now()}
		a.Caps[in.CapabilityName] = cp
	}
	return map[string]any{"applicationId": a.ID, "capabilityName": in.CapabilityName, "capabilityConfig": cp.Config, "status": a.capStatus(cp)}, nil
}

func (s *Service) getCap(c *core.Ctx, r *http.Request, _ bool) (any, error) {
	id, name := r.PathValue("ApplicationId"), r.PathValue("CapabilityName")
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.st.Apps[key(c.Account, c.Region, id)]
	if a == nil {
		return nil, core.Errorf(404, "ResourceNotFoundException", "Application %s does not exist", id)
	}
	cp := a.Caps[name]
	if cp == nil {
		return nil, core.Errorf(404, "ResourceNotFoundException", "Capability %s not found for application %s", name, id)
	}
	return map[string]any{"applicationId": a.ID, "capabilityName": name, "capabilityConfig": cp.Config, "status": a.capStatus(cp)}, nil
}

func (s *Service) deregisterCap(c *core.Ctx, r *http.Request, _ bool) (any, error) {
	id, name := r.PathValue("ApplicationId"), r.PathValue("CapabilityName")
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.st.Apps[key(c.Account, c.Region, id)]
	if a == nil {
		return nil, core.Errorf(404, "ResourceNotFoundException", "Application %s does not exist", id)
	}
	cp := a.Caps[name]
	if cp == nil {
		return nil, core.Errorf(404, "ResourceNotFoundException", "Capability %s not found for application %s", name, id)
	}
	if a.capStatus(cp) == "creating" {
		return nil, core.Errorf(409, "ConflictException", "Conflict while deregister AI capability for application %s", id)
	}
	delete(a.Caps, name)
	return map[string]any{"status": "deleting"}, nil
}

// ---- insights: pogi has none to report ----

func (s *Service) listInsights(c *core.Ctx, r *http.Request, _ bool) (any, error) {
	var in struct{ Entity struct{ Type, Value string } }
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if in.Entity.Type == "DomainName" {
		if _, err := s.domain(c, in.Entity.Value); err != nil {
			return nil, err
		}
	}
	return map[string]any{"Insights": []any{}, "NextToken": nil}, nil
}

// describeInsight: no insight exists, so an account entity is never found; a domain's details
// answer with AWS's pointer to the console.
func (s *Service) describeInsight(c *core.Ctx, r *http.Request, _ bool) (any, error) {
	var in struct{ Entity struct{ Type, Value string } }
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.domain(c, in.Entity.Value); in.Entity.Type != "DomainName" || err != nil {
		return nil, core.Errorf(404, "ResourceNotFoundException", "Resource not found")
	}
	return map[string]any{"Fields": []any{map[string]any{"Name": "Message", "Type": "text",
		"Value": "Please use the Amazon OpenSearch Console to view the Insight Details for a better user experience."}}}, nil
}

func (s *Service) insightFeedback(c *core.Ctx, r *http.Request, _ bool) (any, error) {
	var in struct {
		Entity struct{ Type string }
		Thumbs string
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	var bad []string // the model allows Account too, but feedback takes only a domain
	if in.Entity.Type != "DomainName" {
		bad = append(bad, "Value '"+in.Entity.Type+"' at 'entity.type' failed to satisfy constraint: Member must satisfy enum value set: [DomainName]")
	}
	if in.Thumbs != "Up" && in.Thumbs != "Down" {
		bad = append(bad, "Value '"+in.Thumbs+"' at 'thumbs' failed to satisfy constraint: Member must satisfy enum value set: [Down, Up]")
	}
	if n := len(bad); n == 1 {
		return nil, invalid("1 validation error detected: %s", bad[0])
	} else if n > 1 {
		return nil, invalid("%d validation errors detected: %s", n, strings.Join(bad, "; "))
	}
	return nil, core.Errorf(404, "ResourceNotFoundException", "Resource not found")
}

// ---- ids and names the model's limits do not word the way AWS does ----

// checkAppID words a bad application id as AWS does, with the pattern it enforces (the model's is looser).
func checkAppID(id string) error {
	if !strings.HasPrefix(id, "-") && len(id) >= 3 && len(id) <= 30 && strings.Trim(id, "abcdefghijklmnopqrstuvwxyz0123456789-") == "" {
		return nil
	}
	return invalid("1 validation error detected: Value '%s' at 'id' failed to satisfy constraint: Member must satisfy regular expression pattern: ^(?!-)[a-z0-9\\-]{3,30}$", id)
}

// ---- data source attachments ----

// Attachment ties a data source (a domain, say) to an application.
type Attachment struct {
	ID  string `json:"id"`
	ARN string `json:"arn"`
}

// status is PENDING while the attached domain is being created, ATTACHED after.
func (s *Service) attachStatus(c *core.Ctx, arn string) string {
	if _, _, _, res, ok := core.ParseARN(arn); ok && strings.HasPrefix(res, "domain/") {
		if d := s.st.Domains[key(c.Account, c.Region, strings.TrimPrefix(res, "domain/"))]; d != nil && d.Pogi.State == "creating" {
			return "PENDING"
		}
	}
	return "ATTACHED"
}

func (s *Service) attachment(c *core.Ctx, r *http.Request, arn string) (*App, *Attachment, error) {
	id := r.PathValue("id")
	if err := checkAppID(id); err != nil {
		return nil, nil, err
	}
	a := s.st.Apps[key(c.Account, c.Region, id)]
	if a == nil {
		return nil, nil, core.Errorf(404, "ResourceNotFoundException", "Application %s does not exist", id)
	}
	return a, a.Attached[arn], nil
}

func (s *Service) attachSource(c *core.Ctx, r *http.Request, _ bool) (any, error) {
	var in struct{ DataSourceArn string }
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a, at, err := s.attachment(c, r, in.DataSourceArn)
	if err != nil {
		return nil, err
	}
	if at == nil {
		at = &Attachment{ID: core.UUID(), ARN: in.DataSourceArn}
		if _, _, _, res, ok := core.ParseARN(in.DataSourceArn); ok && strings.HasPrefix(res, "domain/") &&
			s.st.Domains[key(c.Account, c.Region, strings.TrimPrefix(res, "domain/"))] == nil {
			// AWS accepts an ARN of a domain that is not there, and attaches nothing
			return map[string]any{"id": a.ID, "arn": a.arn(), "dataSourceArn": in.DataSourceArn, "attachmentId": at.ID, "status": "PENDING"}, nil
		}
		if a.Attached == nil {
			a.Attached = map[string]*Attachment{}
		}
		a.Attached[in.DataSourceArn] = at
	}
	return map[string]any{"id": a.ID, "arn": a.arn(), "dataSourceArn": at.ARN, "attachmentId": at.ID, "status": s.attachStatus(c, at.ARN)}, nil
}

func (s *Service) describeAttachment(c *core.Ctx, r *http.Request, _ bool) (any, error) {
	var in struct{ DataSourceArn string }
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a, at, err := s.attachment(c, r, in.DataSourceArn)
	if err != nil {
		return nil, err
	}
	if at == nil {
		return nil, core.Errorf(404, "ResourceNotFoundException", "Data source attachment not found for application %s and data source %s", a.ID, in.DataSourceArn)
	}
	return map[string]any{"id": a.ID, "arn": a.arn(), "dataSourceArn": at.ARN, "attachmentId": at.ID, "status": s.attachStatus(c, at.ARN)}, nil
}

func (s *Service) detachSource(c *core.Ctx, r *http.Request, _ bool) (any, error) {
	var in struct{ DataSourceArn string }
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a, at, err := s.attachment(c, r, in.DataSourceArn)
	if err != nil {
		return nil, err
	}
	if at == nil {
		return nil, core.Errorf(404, "ResourceNotFoundException", "Data source %s is not attached to application %s.", in.DataSourceArn, a.ID)
	}
	if s.attachStatus(c, at.ARN) == "PENDING" {
		return nil, core.Errorf(409, "ConflictException", "Data source %s attachment to application %s is still PENDING.", in.DataSourceArn, a.ID)
	}
	delete(a.Attached, in.DataSourceArn)
	return map[string]any{"id": a.ID, "arn": a.arn(), "dataSourceArn": in.DataSourceArn}, nil
}

func (s *Service) listAttachments(c *core.Ctx, r *http.Request, _ bool) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, _, err := s.attachment(c, r, "")
	if err != nil {
		return nil, err
	}
	list := []any{}
	for _, k := range core.SortedKeys(a.Attached) {
		at := a.Attached[k]
		list = append(list, map[string]any{"attachmentId": at.ID, "dataSourceArn": at.ARN, "status": s.attachStatus(c, at.ARN)})
	}
	return map[string]any{"attachments": list}, nil
}
