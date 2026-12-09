package opensearch

import (
	"net/http"
	"slices"

	"github.com/nrndev/pogi/internal/core"
)

// VpcEndpoint is a VPC endpoint to a domain. It keeps the request's options; no network is built.
type VpcEndpoint struct {
	ID, Account, Region, DomainArn string
	VPC                            string
	Subnets, Groups                []string
	Egress                         bool
}

func (v *VpcEndpoint) summary() map[string]any {
	return map[string]any{"VpcEndpointId": v.ID, "VpcEndpointOwner": v.Account, "DomainArn": v.DomainArn, "Status": "ACTIVE"}
}

func (v *VpcEndpoint) view() map[string]any {
	out := v.summary()
	out["Endpoint"] = v.ID + "." + v.Region + ".vpce.opensearch.localhost"
	out["VpcOptions"] = map[string]any{"VPCId": v.VPC, "SubnetIds": v.Subnets, "SecurityGroupIds": v.Groups, "EgressEnabled": v.Egress, "AvailabilityZones": []string{}}
	return out
}

func notFoundEndpoint() error {
	return core.Errorf(404, "ResourceNotFoundException", "The VPC endpoint doesn't exist, or you don't have access to it.")
}

// subnetVPC is the VPC of a subnet, or "" when EC2 does not have the subnet.
func (s *Service) subnetVPC(c *core.Ctx, subnet string) string {
	if ec2, ok := s.hub.Service("ec2").(interface {
		VPCOfSubnet(account, region, subnet string) string
	}); ok {
		return ec2.VPCOfSubnet(c.Account, c.Region, subnet)
	}
	return ""
}

func (s *Service) createVpcEndpoint(c *core.Ctx, r *http.Request, _ bool) (any, error) {
	var in struct {
		DomainArn  string
		VpcOptions struct {
			SubnetIds, SecurityGroupIds []string
			EgressEnabled               bool
		}
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	vpc := ""
	for _, sn := range in.VpcOptions.SubnetIds {
		if vpc = s.subnetVPC(c, sn); vpc == "" {
			return nil, invalid("The subnet ID '%s' does not exist", sn)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.tagged(in.DomainArn); err != nil {
		return nil, core.Errorf(404, "ResourceNotFoundException", "Domain not found: %s", in.DomainArn)
	}
	v := &VpcEndpoint{ID: "aos-" + core.RandHex(8), Account: c.Account, Region: c.Region, DomainArn: in.DomainArn, VPC: vpc,
		Subnets: in.VpcOptions.SubnetIds, Groups: in.VpcOptions.SecurityGroupIds, Egress: in.VpcOptions.EgressEnabled}
	s.st.Endpoints[key(c.Account, c.Region, v.ID)] = v
	return map[string]any{"VpcEndpoint": v.view()}, nil
}

// mineEndpoints are the caller's endpoints, of one domain when arn is set.
func (s *Service) mineEndpoints(c *core.Ctx, arn string) []any {
	list := []any{}
	for _, k := range core.SortedKeys(s.st.Endpoints) {
		if v := s.st.Endpoints[k]; v.Account == c.Account && v.Region == c.Region && (arn == "" || v.DomainArn == arn) {
			list = append(list, v.summary())
		}
	}
	return list
}

func (s *Service) listVpcEndpoints(c *core.Ctx, r *http.Request, _ bool) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return map[string]any{"VpcEndpointSummaryList": s.mineEndpoints(c, ""), "NextToken": nil}, nil
}

func (s *Service) listVpcEndpointsForDomain(c *core.Ctx, r *http.Request, _ bool) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.domain(c, r.PathValue("name"))
	if err != nil {
		return nil, err
	}
	return map[string]any{"VpcEndpointSummaryList": s.mineEndpoints(c, d.arn()), "NextToken": nil}, nil
}

func (s *Service) describeVpcEndpoints(c *core.Ctx, r *http.Request, _ bool) (any, error) {
	var in struct{ VpcEndpointIds []string }
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	found, failed := []any{}, []any{}
	for _, id := range in.VpcEndpointIds {
		if v := s.st.Endpoints[key(c.Account, c.Region, id)]; v != nil {
			found = append(found, v.view())
		} else {
			failed = append(failed, map[string]any{"VpcEndpointId": id, "ErrorCode": "ENDPOINT_NOT_FOUND", "ErrorMessage": "VpcEndpoint does not exist"})
		}
	}
	return map[string]any{"VpcEndpoints": found, "VpcEndpointErrors": failed}, nil
}

func (s *Service) updateVpcEndpoint(c *core.Ctx, r *http.Request, _ bool) (any, error) {
	var in struct {
		VpcEndpointId string
		VpcOptions    struct{ SubnetIds, SecurityGroupIds []string }
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	v := s.st.Endpoints[key(c.Account, c.Region, in.VpcEndpointId)]
	if v == nil {
		return nil, notFoundEndpoint()
	}
	for _, sn := range in.VpcOptions.SubnetIds {
		if s.subnetVPC(c, sn) == "" {
			return nil, invalid("The subnet ID '%s' does not exist", sn)
		}
	}
	if in.VpcOptions.SubnetIds != nil {
		v.Subnets = slices.Clone(in.VpcOptions.SubnetIds)
	}
	if in.VpcOptions.SecurityGroupIds != nil {
		v.Groups = slices.Clone(in.VpcOptions.SecurityGroupIds)
	}
	return map[string]any{"VpcEndpoint": v.view()}, nil
}

func (s *Service) deleteVpcEndpoint(c *core.Ctx, r *http.Request, _ bool) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := key(c.Account, c.Region, r.PathValue("VpcEndpointId"))
	v := s.st.Endpoints[k]
	if v == nil {
		return nil, notFoundEndpoint()
	}
	delete(s.st.Endpoints, k)
	out := v.summary()
	out["Status"] = "DELETING"
	return map[string]any{"VpcEndpointSummary": out}, nil
}
