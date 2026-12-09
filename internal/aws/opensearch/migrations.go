package opensearch

import (
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// Migration is a saved-objects migration into an application. pogi has no source to read, so it
// records the request and reports it done.
type Migration struct {
	ID, AppID, Source, Account, Region string
	Created                            time.Time
}

var (
	collectionARN = regexp.MustCompile(`^arn:aws[a-z\-]*:aoss:[a-z0-9\-]+:[0-9]{12}:collection/[a-z0-9]+$`)
	alnum         = regexp.MustCompile(`^[a-z0-9]+$`)
	workspaceType = []string{"ALL", "OBSERVABILITY", "ESSENTIALS", "SECURITY_ANALYTICS", "SEARCH"}
)

func (s *Service) startMigration(c *core.Ctx, r *http.Request, _ bool) (any, error) {
	var in struct {
		ApplicationId    string
		MigrationOptions struct {
			Source    struct{ DatasourceArn string }
			Workspace struct{ Type string }
		}
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	var bad []string
	o := in.MigrationOptions
	if !slices.Contains(workspaceType, o.Workspace.Type) {
		bad = append(bad, "Value '"+o.Workspace.Type+"' at 'migrationOptions.workspace.type' failed to satisfy constraint: Member must satisfy enum value set: ["+strings.Join(workspaceType, ", ")+"]")
	}
	if !collectionARN.MatchString(o.Source.DatasourceArn) {
		bad = append(bad, "Value '"+o.Source.DatasourceArn+"' at 'migrationOptions.source.datasourceArn' failed to satisfy constraint: Member must satisfy regular expression pattern: arn:aws[a-z\\-]*:aoss:[a-z0-9\\-]+:[0-9]{12}:collection/[a-z0-9]+")
	}
	if !alnum.MatchString(in.ApplicationId) {
		bad = append(bad, "Value '"+in.ApplicationId+"' at 'applicationId' failed to satisfy constraint: Member must satisfy regular expression pattern: [a-z0-9]+")
	}
	switch len(bad) {
	case 0:
	case 1:
		return nil, invalid("1 validation error detected: %s", bad[0])
	default:
		return nil, invalid("%d validation errors detected: %s", len(bad), strings.Join(bad, "; "))
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.st.Apps[key(c.Account, c.Region, in.ApplicationId)] == nil {
		return nil, core.Errorf(404, "ResourceNotFoundException", "Application %s does not exist", in.ApplicationId)
	}
	m := &Migration{ID: core.RandHex(8), AppID: in.ApplicationId, Source: o.Source.DatasourceArn, Account: c.Account, Region: c.Region, Created: time.Now().UTC()}
	s.st.Migrations[key(c.Account, c.Region, m.ID)] = m
	return map[string]any{"migrationId": m.ID, "status": "SUCCEEDED"}, nil
}

func (m *Migration) view() map[string]any {
	return map[string]any{"migrationId": m.ID, "applicationId": m.AppID, "status": "SUCCEEDED", "createdAt": core.Time(m.Created),
		"source": map[string]any{"datasourceArn": m.Source}, "exportedCount": 0, "importedCount": 0}
}

func (s *Service) getMigration(c *core.Ctx, r *http.Request, _ bool) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if m := s.st.Migrations[key(c.Account, c.Region, r.PathValue("migrationId"))]; m != nil {
		return m.view(), nil
	}
	return nil, core.Errorf(404, "ResourceNotFoundException", "Application does not found")
}

func (s *Service) listMigrations(c *core.Ctx, r *http.Request, _ bool) (any, error) {
	app := r.URL.Query().Get("applicationId")
	s.mu.Lock()
	defer s.mu.Unlock()
	list := []any{}
	for _, k := range core.SortedKeys(s.st.Migrations) {
		if m := s.st.Migrations[k]; m.Account == c.Account && m.Region == c.Region && (app == "" || m.AppID == app) {
			list = append(list, m.view())
		}
	}
	return map[string]any{"migrations": list}, nil
}
