package ecs

import (
	"regexp"
	"strings"

	"github.com/nrndev/pogi/internal/core"
)

// uuidRe is the shape of an id AWS never gives a service deployment or revision (they are numbers).
var uuidRe = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// deploymentArn splits a service-deployment or service-revision ARN into cluster, service and id.
// It refuses what AWS refuses: another kind of ARN, a bad shape, a UUID id.
func deploymentArn(arn, kind string) (cluster, service, id string, err error) {
	_, _, _, res, ok := core.ParseARN(arn)
	p := strings.Split(res, "/")
	switch {
	case ok && len(p) == 4 && p[0] == kind && !uuidRe.MatchString(p[3]):
		return p[1], p[2], p[3], nil
	case ok && p[0] == "service", !ok && strings.HasPrefix(arn, "ecs-svc/"), ok && len(p) == 4 && p[0] != kind:
		return "", "", "", invalid("The Service ARN provided is invalid.")
	}
	name := map[string]string{"service-deployment": "ServiceDeployment", "service-revision": "ServiceRevision"}[kind]
	return "", "", "", invalid("The %s ARN is invalid.", name)
}

// describeServiceRevisions shows the revisions a service still holds.
// ponytail: like the deployment calls, only revisions of deployments the service still has.
func (s *Service) describeServiceRevisions(c *core.Ctx, in *struct{ ServiceRevisionArns []string }) (any, error) {
	if len(in.ServiceRevisionArns) == 0 {
		return nil, invalid("Service Revision ARN is required.")
	}
	if len(in.ServiceRevisionArns) > 20 {
		return nil, invalid("Service Revision ARN count cannot exceed 20")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := struct {
		ServiceRevisions []map[string]any `json:"serviceRevisions"`
		Failures         []failure        `json:"failures"`
	}{[]map[string]any{}, []failure{}}
	for _, arn := range in.ServiceRevisionArns {
		cluster, service, id, err := deploymentArn(arn, "service-revision")
		if err != nil {
			return nil, err
		}
		sv, err := s.service(c, cluster, service)
		if err != nil && strings.Contains(err.Error(), "luster") {
			return nil, err
		}
		var d *Deployment
		if sv != nil {
			d = sv.deployment("ecs-svc/" + id)
		}
		if d == nil {
			out.Failures = append(out.Failures, failure{Arn: arn, Reason: "MISSING"})
			continue
		}
		out.ServiceRevisions = append(out.ServiceRevisions, s.revisionView(c, sv, d))
	}
	return snap(out), nil
}

func (s *Service) revisionView(c *core.Ctx, sv *Svc, d *Deployment) map[string]any {
	v := map[string]any{"serviceRevisionArn": sv.arnOf("service-revision", d), "serviceArn": sv.ServiceArn, "clusterArn": sv.ClusterArn,
		"taskDefinition": d.TaskDefinition, "launchType": d.LaunchType, "networkConfiguration": d.NetworkConfiguration,
		"platformVersion": d.PlatformVersion, "platformFamily": d.PlatformFamily, "capacityProviderStrategy": d.CapacityProviderStrategy}
	images := []map[string]any{}
	if td := s.taskDef(c, d.TaskDefinition); td != nil {
		cds, _ := td.Def["containerDefinitions"].([]any)
		for _, cd := range cds {
			m, _ := cd.(map[string]any)
			images = append(images, map[string]any{"containerName": m["name"], "image": m["image"]})
		}
	}
	v["containerImages"] = images
	for k, x := range v { // leave out what the service never set
		if x == nil || x == "" {
			delete(v, k)
		}
	}
	return v
}

// stopDeployment serves StopServiceDeployment and ContinueServiceDeployment.
// Every deployment pogi makes is finished or superseded at once, so there is nothing to stop or continue.
func (s *Service) stopDeployment(c *core.Ctx, in *struct{ ServiceDeploymentArn, StopType, HookId string }) (any, error) {
	cluster, service, id, err := deploymentArn(in.ServiceDeploymentArn, "service-deployment")
	if err != nil {
		return nil, err
	}
	stop := c.Op == "StopServiceDeployment"
	if stop && in.StopType != "" && in.StopType != "ABORT" && in.StopType != "ROLLBACK" {
		return nil, invalid("Invalid stopType: %s", in.StopType)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var d *Deployment
	if sv, err := s.service(c, cluster, service); err == nil {
		d = sv.deployment("ecs-svc/" + id)
	}
	switch {
	case d == nil && stop:
		return nil, core.Errorf(400, "ClientException", "Service deployment: %s, not found", in.ServiceDeploymentArn)
	case d == nil:
		return nil, core.Errorf(400, "ClientException", "The service deployment does not exist.")
	case stop:
		return nil, core.Errorf(400, "ConflictException", "The service deployment is not in a state that can be stopped.")
	}
	return nil, core.Errorf(400, "ConflictException", "The service deployment is not waiting on a lifecycle hook.")
}
