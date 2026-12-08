package ssm

import (
	"regexp"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// connector is an SSM cloud connector. pogi keeps its settings but never reaches the other cloud.
type connector struct {
	ID, DisplayName, Description, RoleArn, ConfigConnectorArn string
	Configuration                                             map[string]any
	Created, Updated                                          time.Time
}

var (
	connIDRe      = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	connRoleRe    = regexp.MustCompile(`^arn:aws[a-z0-9-]*:iam::\d{12}:role\/[\w-\/.@+=,]{1,1000}$`) // RE2 allows 1000 repeats at most; the role name ends at 1017 in AWS's text
	connRoleText  = `^arn:aws[a-z0-9-]*:iam::\d{12}:role\/[\w-\/.@+=,]{1,1017}$`
	connProjectRe = regexp.MustCompile(`^([a-z][a-z0-9-]{4,28}[a-z0-9]|NONE)$`)
	errNoConn     = func() error {
		return core.Errorf(400, "ResourceNotFoundException", "CloudConnector not found for account.")
	}
)

// roleTrust is what IAM offers: a role's trust policy.
type roleTrust interface {
	RoleTrust(account, name string) (trust string, maxSession int, ok bool)
}

func (s *Service) createCloudConnector(c *core.Ctx, in *struct {
	DisplayName, RoleArn, Description, ConfigConnectorArn string
	Configuration                                         map[string]any
}) (any, error) {
	if !connRoleRe.MatchString(in.RoleArn) { // AWS's own pattern; the model's differs
		return nil, validation("1 validation error detected: Value '%s' at 'roleArn' failed to satisfy constraint: Member must satisfy regular expression pattern: %s", in.RoleArn, connRoleText)
	}
	if az, ok := in.Configuration["AzureConfiguration"].(map[string]any); ok {
		if n, _ := az["TenantDisplayName"].(string); len(n) > 256 {
			return nil, validation("1 validation error detected: Value '%s' at 'configuration.azureConfiguration.tenantDisplayName' failed to satisfy constraint: Member must have length less than or equal to 256", n)
		}
	}
	role := in.RoleArn[strings.LastIndex(in.RoleArn, "/")+1:]
	trust := ""
	if r, ok := s.hub.Service("iam").(roleTrust); ok {
		trust, _, ok = r.RoleTrust(c.Account, role)
		if !ok {
			trust = ""
		}
	}
	if !strings.Contains(trust, "ssm.amazonaws.com") {
		return nil, validation("Nonexistent role or missing ssm service principal in trust policy: %s", in.RoleArn)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	cn := &connector{ID: core.UUID(), DisplayName: in.DisplayName, Description: in.Description, RoleArn: in.RoleArn, ConfigConnectorArn: in.ConfigConnectorArn, Configuration: in.Configuration, Created: now, Updated: now}
	s.st.Connectors[key(c.Account, c.Region, cn.ID)] = cn
	return map[string]any{"CloudConnectorId": cn.ID}, nil
}

func (s *Service) connector(c *core.Ctx, id string) (*connector, error) {
	if cn := s.st.Connectors[key(c.Account, c.Region, id)]; cn != nil {
		return cn, nil
	}
	return nil, errNoConn()
}

func (s *Service) getCloudConnector(c *core.Ctx, in *struct{ CloudConnectorId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cn, err := s.connector(c, in.CloudConnectorId)
	if err != nil {
		return nil, err
	}
	return map[string]any{"CloudConnectorArn": core.ARN("ssm", c.Region, c.Account, "cloud-connector/"+cn.ID), "DisplayName": cn.DisplayName, "Description": cn.Description,
		"RoleArn": cn.RoleArn, "Configuration": cn.Configuration, "ConfigConnectorArn": cn.ConfigConnectorArn, "CreatedAt": core.Unix(cn.Created), "UpdatedAt": core.Unix(cn.Updated)}, nil
}

func (s *Service) updateCloudConnector(c *core.Ctx, in *struct {
	CloudConnectorId, DisplayName, Description string
	Configuration                              map[string]any
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cn, err := s.connector(c, in.CloudConnectorId)
	if err != nil {
		return nil, err
	}
	if in.DisplayName != "" {
		cn.DisplayName = in.DisplayName
	}
	if in.Description != "" {
		cn.Description = in.Description
	}
	if in.Configuration != nil {
		cn.Configuration = in.Configuration
	}
	cn.Updated = time.Now().UTC()
	return map[string]any{"CloudConnectorId": cn.ID}, nil
}

func (s *Service) deleteCloudConnector(c *core.Ctx, in *struct{ CloudConnectorId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.connector(c, in.CloudConnectorId); err != nil {
		return nil, err
	}
	delete(s.st.Connectors, key(c.Account, c.Region, in.CloudConnectorId))
	return map[string]any{"CloudConnectorId": in.CloudConnectorId}, nil
}

// validateCloudConnector finds nothing wrong: pogi has no other cloud to check against.
func (s *Service) validateCloudConnector(c *core.Ctx, in *struct {
	CloudConnectorId, NextToken string
	MaxResults                  int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.connector(c, in.CloudConnectorId); err != nil {
		return nil, err
	}
	return map[string]any{"ValidationFindings": []any{}}, nil
}

func (s *Service) listCloudConnectors(c *core.Ctx, in *struct {
	Filters []struct {
		FilterKey    string
		FilterValues []string
	}
	NextToken  string
	MaxResults int
}) (any, error) {
	for _, f := range in.Filters {
		for _, v := range f.FilterValues {
			if len(v) < 1 || len(v) > 256 {
				return nil, validation("1 validation error detected: Value '[%s]' at 'filters.1.member.filterValues' failed to satisfy constraint: Member must satisfy constraint: [Member must have length less than or equal to 256, Member must have length greater than or equal to 1]", v)
			}
			if f.FilterKey == "TenantId" && !connIDRe.MatchString(v) || f.FilterKey == "ProjectId" && !connProjectRe.MatchString(v) {
				pat := map[string]string{"TenantId": connIDRe.String(), "ProjectId": connProjectRe.String()}[f.FilterKey]
				return nil, validation("Value '%s' at '%s' failed to satisfy constraint: Member must satisfy regular expression pattern: %s", v, f.FilterKey, pat)
			}
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []any
	for _, k := range core.SortedKeys(s.st.Connectors) {
		cn := s.st.Connectors[k]
		if !strings.HasPrefix(k, c.Account+"/"+c.Region+"/") || !connMatch(cn, in.Filters) {
			continue
		}
		out = append(out, map[string]any{"CloudConnectorId": cn.ID, "DisplayName": cn.DisplayName, "Description": cn.Description, "RoleArn": cn.RoleArn, "CreatedAt": core.Unix(cn.Created), "UpdatedAt": core.Unix(cn.Updated)})
	}
	return map[string]any{"CloudConnectors": orEmpty(out)}, nil
}

// connMatch applies the TenantId filter; the other keys are accepted but do not narrow the list.
func connMatch(cn *connector, filters []struct {
	FilterKey    string
	FilterValues []string
}) bool {
	az, _ := cn.Configuration["AzureConfiguration"].(map[string]any)
	for _, f := range filters {
		if t, _ := az["TenantId"].(string); f.FilterKey == "TenantId" && len(f.FilterValues) > 0 && t != f.FilterValues[0] {
			return false
		}
	}
	return true
}
