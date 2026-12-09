package ecs

import (
	"github.com/nrndev/pogi/internal/core"
)

// The calls below are made by the ECS agent on a container instance. pogi
// has no agent, so they only check their input and acknowledge it.

// agentCluster finds the cluster of an agent call, or says it is missing.
func (s *Service) agentCluster(c *core.Ctx, ref string) (*Cluster, error) {
	cl, err := s.cluster(c, ref)
	if err != nil {
		return nil, core.Errorf(400, "ClientException", "Cluster not found.")
	}
	return cl, nil
}

func (s *Service) submitTaskState(c *core.Ctx, in *struct{ Cluster, Task, Status, ContainerName string }) (any, error) {
	code := "InvalidParameterException"
	if c.Op == "SubmitContainerStateChange" {
		code = "ClientException"
	}
	if _, region, _, _, ok := core.ParseARN(in.Task); ok && region != c.Region {
		return nil, core.Errorf(400, code, "Invalid Region in ARN")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.agentCluster(c, in.Cluster); err != nil {
		return nil, err
	}
	if _, err := s.task(c, in.Cluster, in.Task); err != nil {
		return nil, err
	}
	return map[string]string{"acknowledgment": "ACK"}, nil
}

func (s *Service) submitAttachmentState(c *core.Ctx, in *struct {
	Cluster     string
	Attachments []struct{ AttachmentArn, Status string }
}) (any, error) {
	for _, a := range in.Attachments {
		if _, region, _, _, ok := core.ParseARN(a.AttachmentArn); ok && region != c.Region {
			return nil, invalid("Invalid Region in ARN")
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.agentCluster(c, in.Cluster); err != nil {
		return nil, err
	}
	for _, a := range in.Attachments {
		return nil, invalid("Attachment with id %s does not exist", last(a.AttachmentArn))
	}
	return map[string]string{"acknowledgment": "ACK"}, nil
}

func (s *Service) updateContainerAgent(c *core.Ctx, in *struct{ Cluster, ContainerInstance string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cl, err := s.cluster(c, in.Cluster)
	if err != nil {
		return nil, err
	}
	ci := s.instance(c, cl, in.ContainerInstance)
	if ci == nil {
		return nil, core.Errorf(400, "ClientException", "Referenced container instance %s not found.", last(in.ContainerInstance))
	}
	return nil, core.Errorf(400, "NoUpdateAvailableException", "There is no update available for this Amazon ECS container agent.")
}
