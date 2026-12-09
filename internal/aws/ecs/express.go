package ecs

import (
	"strings"

	"github.com/nrndev/pogi/internal/core"
)

// Express Gateway services: pogi checks the request the way AWS does, then
// says it cannot build one. A real one needs a load balancer, a certificate
// and a role pogi would have to assume, none of which pogi runs.
var errNoExpress = core.Errorf(400, "UnsupportedFeatureException", "Express Gateway services are not supported by pogi.")

func (s *Service) createExpressGatewayService(c *core.Ctx, in *struct {
	Cluster, ServiceName, ExecutionRoleArn, InfrastructureRoleArn string
}) (any, error) {
	if in.ExecutionRoleArn == "" {
		return nil, invalid("ExecutionRoleArn can not be blank.")
	}
	for _, arn := range []string{in.ExecutionRoleArn, in.InfrastructureRoleArn} {
		if _, _, _, _, ok := core.ParseARN(arn); !ok {
			return nil, invalid("Invalid ARN format: %s", arn)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.cluster(c, in.Cluster); err != nil {
		return nil, err
	}
	return nil, errNoExpress
}

// expressTarget checks the service ARN of a Describe, Update or Delete call and
// finds its cluster. pogi has no Express Gateway services, so what is left is
// the not-found error of the call: notFound.
func (s *Service) expressTarget(c *core.Ctx, arn string, notFound error) (any, error) {
	_, region, _, res, ok := core.ParseARN(arn)
	if !ok {
		return nil, invalid("Invalid ARN format: %s", arn)
	}
	if region != c.Region {
		return nil, invalid("Invalid Region in ARN")
	}
	parts := strings.Split(res, "/")
	if parts[0] != "service" || len(parts) != 3 {
		return nil, invalid("Invalid target type in ARN: %s", parts[0])
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.cluster(c, parts[1]); err != nil {
		return nil, err
	}
	return nil, notFound
}

func (s *Service) describeExpressGatewayService(c *core.Ctx, in *struct{ ServiceArn string }) (any, error) {
	return s.expressTarget(c, in.ServiceArn, core.Errorf(400, "ResourceNotFoundException", "Service not found"))
}

func (s *Service) updateExpressGatewayService(c *core.Ctx, in *struct{ ServiceArn string }) (any, error) {
	return s.expressTarget(c, in.ServiceArn, invalid("Resource not found: %s", in.ServiceArn))
}

func (s *Service) deleteExpressGatewayService(c *core.Ctx, in *struct{ ServiceArn string }) (any, error) {
	return s.expressTarget(c, in.ServiceArn, core.Errorf(400, "ServiceNotFoundException", "Service not found"))
}
