package logs

import (
	"regexp"
	"strings"

	"github.com/nrndev/pogi/internal/core"
)

// S3 table integrations and OpenSearch integrations belong to services pogi does not have
// (observabilityadmin, OpenSearch), so no integration can exist here. These calls check their input
// as AWS does and then answer that nothing is there.

var srcNameRe = regexp.MustCompile(`^\w+$`)

var s3TableArnRe = regexp.MustCompile(`^arn:aws[a-z-]*:(logs|observabilityadmin):[a-z0-9-]*:\d{12}:s3tableintegration/[^/]+$`)

// checkS3TableArn answers for an integration ARN: wrong form, other account, or no such integration.
func checkS3TableArn(c *core.Ctx, arn string) error {
	m := s3TableArnRe.FindStringSubmatch(arn)
	if m == nil {
		return validation("Invalid S3 table integration ARN format. Expected: s3tableintegration/{integration-id}: %s", arn)
	}
	if _, _, acct, _, _ := core.ParseARN(arn); acct != c.Account {
		return validation("Cross account access not supported for S3 Table Integrations: %s", arn)
	}
	if m[1] == "logs" {
		return validation("Invalid integration ARN: %s", arn)
	}
	return validation("Integration not found: %s", arn)
}

func (s *Service) associateSourceToS3TableIntegration(c *core.Ctx, in *struct {
	IntegrationArn string
	DataSource     struct{ Name, Type string }
}) (any, error) {
	if len(in.IntegrationArn) < 20 {
		return nil, validation("1 validation error detected: Value at 'integrationArn' failed to satisfy constraint: Member must have length greater than or equal to 20")
	}
	if !srcNameRe.MatchString(in.DataSource.Name) {
		return nil, validation("Source name must only contain letters, numbers, and underscores")
	}
	if in.DataSource.Type == "" {
		return nil, validation("1 validation error detected: Value null at 'sourceType' failed to satisfy constraint: Member must not be null")
	}
	if !srcNameRe.MatchString(in.DataSource.Type) {
		return nil, validation("Source type must only contain letters, numbers, and underscores")
	}
	return nil, checkS3TableArn(c, in.IntegrationArn)
}

func (s *Service) disassociateSourceFromS3TableIntegration(c *core.Ctx, in *struct{ Identifier string }) (any, error) {
	return nil, core.Errorf(400, "ResourceNotFoundException", "Association not found for identifier: %s", in.Identifier)
}

func (s *Service) listSourcesForS3TableIntegration(c *core.Ctx, in *struct{ IntegrationArn string }) (any, error) {
	return nil, checkS3TableArn(c, in.IntegrationArn)
}

func noIntegration(name string) error {
	return core.Errorf(400, "ResourceNotFoundException", "Integration with name %s does not exist.", name)
}

func (s *Service) getIntegration(c *core.Ctx, in *struct{ IntegrationName string }) (any, error) {
	return nil, noIntegration(in.IntegrationName)
}

func (s *Service) deleteIntegration(c *core.Ctx, in *struct{ IntegrationName string }) (any, error) {
	return nil, noIntegration(in.IntegrationName)
}

func (s *Service) listIntegrations(c *core.Ctx, in *struct{ IntegrationNamePrefix string }) (any, error) {
	return map[string]any{"integrationSummaries": []any{}, "integrations": []any{}}, nil
}

func (s *Service) putIntegration(c *core.Ctx, in *struct {
	IntegrationName string
	ResourceConfig  struct {
		OpenSearchResourceConfig struct {
			DataSourceRoleArn string
			RetentionDays     *int
		}
	}
}) (any, error) {
	// The shared input check skips these two members (see limitSkip): its model caps retention at 30 days
	// and has no least length for the role ARN.
	oc := in.ResourceConfig.OpenSearchResourceConfig
	if oc.RetentionDays != nil && *oc.RetentionDays > 3650 {
		return nil, invalidParam("1 validation error detected: Value at 'resourceConfig.openSearchResourceConfig.retentionDays' failed to satisfy constraint: Member must have value less than or equal to 3650")
	}
	if len(oc.DataSourceRoleArn) < 20 {
		return nil, invalidParam("1 validation error detected: Value at 'resourceConfig.openSearchResourceConfig.dataSourceRoleArn' failed to satisfy constraint: Member must have length greater than or equal to 20")
	}
	return nil, core.Errorf(400, "InvalidParameterException", "pogi cannot provision the OpenSearch application behind integration %s", strings.TrimSpace(in.IntegrationName))
}
