package ecs

import (
	"encoding/json"
	"slices"
	"strings"

	"github.com/nrndev/pogi/internal/core"
)

// Attribute is a custom attribute of a container instance, as PutAttributes writes it.
type Attribute struct {
	Name       string `json:"name"`
	Value      string `json:"value,omitempty"`
	TargetType string `json:"targetType,omitempty"`
	TargetId   string `json:"targetId,omitempty"`
}

type attrInput struct {
	Cluster    string
	Attributes []Attribute
}

// attrTarget finds the container instance an attribute names; lock held.
func (s *Service) attrTarget(c *core.Ctx, cl *Cluster, a *Attribute) (*Instance, error) {
	_, _, _, res, isArn := core.ParseARN(a.TargetId)
	if !isArn && a.TargetType == "" {
		return nil, invalid("TargetType is required when targetId is not a fully qualified ARN.")
	}
	if a.TargetType != "" && a.TargetType != "container-instance" {
		return nil, invalid("TargetType must be container-instance.")
	}
	id := last(a.TargetId)
	if isArn && !strings.HasPrefix(res, "container-instance/") {
		return nil, invalid("Invalid target type in ARN: %s", strings.SplitN(res, "/", 2)[0])
	}
	if ci := s.instance(c, cl, id); ci != nil {
		return ci, nil
	}
	return nil, core.Errorf(400, "TargetNotFoundException", "Container instance %s not found.", id)
}

// putAttributes serves PutAttributes and DeleteAttributes.
func (s *Service) putAttributes(c *core.Ctx, in *attrInput) (any, error) {
	if len(in.Attributes) == 0 {
		return nil, invalid("attributes cannot be empty.")
	}
	if len(in.Attributes) > 10 {
		return nil, invalid("attributes can have at most 10 items.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cl, err := s.cluster(c, in.Cluster)
	if err != nil {
		return nil, err
	}
	del := c.Op == "DeleteAttributes"
	// find every target first, so a bad one changes nothing
	targets := make([]*Instance, len(in.Attributes))
	for i := range in.Attributes {
		if targets[i], err = s.attrTarget(c, cl, &in.Attributes[i]); err != nil {
			return nil, err
		}
	}
	for i, a := range in.Attributes {
		var have []Attribute
		json.Unmarshal(targets[i].Attributes, &have)
		j := slices.IndexFunc(have, func(x Attribute) bool { return x.Name == a.Name })
		switch {
		case del && j < 0:
			return nil, core.Errorf(400, "AttributeLimitExceededException", "Attribute %s does not exist on the target.", a.Name)
		case del:
			have = slices.Delete(have, j, j+1)
		case j >= 0:
			have[j].Value = a.Value
		default:
			have = append(have, Attribute{Name: a.Name, Value: a.Value})
		}
		targets[i].Attributes = snap(have)
	}
	out := make([]Attribute, len(in.Attributes))
	for i, a := range in.Attributes {
		out[i] = Attribute{Name: a.Name, Value: a.Value, TargetType: "container-instance", TargetId: targets[i].ContainerInstanceArn}
	}
	return snap(map[string]any{"attributes": out}), nil
}

func (s *Service) listAttributes(c *core.Ctx, in *struct {
	Cluster, TargetType, AttributeName, AttributeValue, NextToken string
	MaxResults                                                    int
}) (any, error) {
	if in.TargetType != "container-instance" {
		return nil, invalid("TargetType must be container-instance.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cl, err := s.cluster(c, in.Cluster)
	if err != nil {
		return nil, err
	}
	var all []Attribute
	arns := []string{}
	for _, ci := range s.st.Instances {
		if ci.in(cl) {
			arns = append(arns, ci.ContainerInstanceArn)
		}
	}
	slices.Sort(arns)
	for _, arn := range arns {
		var have []Attribute
		json.Unmarshal(s.st.Instances[key(c.Account, c.Region, last(arn))].Attributes, &have)
		for _, a := range have {
			if (in.AttributeName == "" || a.Name == in.AttributeName) && (in.AttributeValue == "" || a.Value == in.AttributeValue) {
				all = append(all, Attribute{Name: a.Name, Value: a.Value, TargetType: "container-instance", TargetId: arn})
			}
		}
	}
	// ponytail: no paging, the list is every attribute of the cluster's instances
	return snap(map[string]any{"attributes": orEmpty(all)}), nil
}
