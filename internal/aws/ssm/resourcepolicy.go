package ssm

import (
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"slices"
	"strings"

	"github.com/nrndev/pogi/internal/core"
)

// resPolicy is a resource policy that shares an advanced parameter.
type resPolicy struct{ ID, Hash, Text string }

// policyParam finds the parameter that a parameter ARN names. Lock held.
func (s *Service) policyParam(c *core.Ctx, arn string) (*Param, error) {
	rest, ok := strings.CutPrefix(arn, "arn:aws:ssm:")
	parts := strings.SplitN(rest, ":", 3)
	if !ok || len(parts) < 3 {
		return nil, validation("Invalid arn: %s", arn)
	}
	name, ok := strings.CutPrefix(parts[2], "parameter/")
	if !ok {
		return nil, core.Errorf(400, "ResourceNotFoundException", "Resource with ARN %s does not exist or you are not the owner.", arn)
	}
	if len(name) > 1011 {
		return nil, validation("Invalid arn: %s", arn)
	}
	for _, n := range []string{name, "/" + name} {
		if p := s.st.Params[key(c.Account, c.Region, n)]; p != nil {
			return p, nil
		}
	}
	return nil, core.Errorf(400, "ResourceNotFoundException", "Parameter %s not found", arn)
}

func (s *Service) putResourcePolicy(c *core.Ctx, in *struct{ ResourceArn, Policy, PolicyId, PolicyHash string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	text, ok := normPolicy(in.Policy)
	if !ok {
		return nil, core.Errorf(400, "MalformedResourcePolicyDocumentException", "Policy is malformed and cannot be parsed")
	}
	in.Policy = text
	p, err := s.policyParam(c, in.ResourceArn)
	if err != nil {
		return nil, err
	}
	if p.Versions[len(p.Versions)-1].Tier != "Advanced" {
		return nil, validation("Only advanced parameters can be shared")
	}
	sum := md5.Sum([]byte(in.Policy))
	np := &resPolicy{ID: core.UUID(), Hash: hex.EncodeToString(sum[:]), Text: in.Policy}
	if in.PolicyId != "" { // replace a policy: the caller must name it and its current hash
		i := slices.IndexFunc(p.ResPolicies, func(r *resPolicy) bool { return r.ID == in.PolicyId && r.Hash == in.PolicyHash })
		if i < 0 {
			return nil, errNoPolicy(in.ResourceArn, in.PolicyId, in.PolicyHash)
		}
		np.ID = in.PolicyId
		p.ResPolicies = slices.Delete(p.ResPolicies, i, i+1)
	}
	p.ResPolicies = append(p.ResPolicies, np)
	return map[string]any{"PolicyId": np.ID, "PolicyHash": np.Hash}, nil
}

func errNoPolicy(arn, id, hash string) error {
	return core.Errorf(400, "ResourcePolicyNotFoundException", "Resource policy for resource %s with policy ID %s and policy hash %s does not exist", arn, id, hash)
}

func (s *Service) getResourcePolicies(c *core.Ctx, in *struct {
	ResourceArn, NextToken string
	MaxResults             int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, err := s.policyParam(c, in.ResourceArn)
	if err != nil {
		return nil, err
	}
	var out []any
	for _, r := range p.ResPolicies {
		out = append(out, map[string]any{"PolicyId": r.ID, "PolicyHash": r.Hash, "Policy": r.Text})
	}
	return map[string]any{"Policies": orEmpty(out)}, nil
}

func (s *Service) deleteResourcePolicy(c *core.Ctx, in *struct{ ResourceArn, PolicyId, PolicyHash, DeletionMode string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, err := s.policyParam(c, in.ResourceArn)
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(p.ResPolicies, func(r *resPolicy) bool { return r.ID == in.PolicyId && r.Hash == in.PolicyHash })
	if i < 0 {
		return nil, errNoPolicy(in.ResourceArn, in.PolicyId, in.PolicyHash)
	}
	p.ResPolicies = slices.Delete(p.ResPolicies, i, i+1)
	return map[string]any{}, nil
}

type policyDoc struct {
	Version   string `json:"Version,omitempty"`
	Id        string `json:"Id,omitempty"`
	Statement []struct {
		Sid         string `json:"Sid,omitempty"`
		Effect      string `json:"Effect,omitempty"`
		Principal   any    `json:"Principal,omitempty"`
		Action      any    `json:"Action,omitempty"`
		NotAction   any    `json:"NotAction,omitempty"`
		Resource    any    `json:"Resource,omitempty"`
		NotResource any    `json:"NotResource,omitempty"`
		Condition   any    `json:"Condition,omitempty"`
	} `json:"Statement"`
}

var accountIDRe = regexp.MustCompile(`^\d{12}$`)

// one turns a one-item list into the item, as AWS stores a policy.
func one(v any) any {
	if l, ok := v.([]any); ok && len(l) == 1 {
		return l[0]
	}
	return v
}

// normPolicy parses a policy and writes it the way AWS gives it back: a bare account id in a principal
// becomes that account's root ARN, and a list of one action or resource becomes the single value.
// ponytail: policy members beyond the common ones are dropped; keep the raw text if that matters.
func normPolicy(text string) (string, bool) {
	var d policyDoc
	if json.Unmarshal([]byte(text), &d) != nil {
		return "", false
	}
	for i := range d.Statement {
		st := &d.Statement[i]
		if m, ok := st.Principal.(map[string]any); ok {
			for k, v := range m {
				if l, ok := v.([]any); ok {
					for j, x := range l {
						if a, ok := x.(string); ok && accountIDRe.MatchString(a) && k == "AWS" {
							l[j] = "arn:aws:iam::" + a + ":root"
						}
					}
				} else if a, ok := v.(string); ok && accountIDRe.MatchString(a) && k == "AWS" {
					m[k] = "arn:aws:iam::" + a + ":root"
				}
				m[k] = one(m[k])
			}
		}
		st.Action, st.NotAction, st.Resource, st.NotResource = one(st.Action), one(st.NotAction), one(st.Resource), one(st.NotResource)
	}
	b, err := json.Marshal(d)
	return string(b), err == nil
}
