package elasticache

import (
	"encoding/xml"
	"net/http"
	"net/url"
	"strings"

	"github.com/nrndev/pogi/internal/core"
)

// ec2 asks pogi's EC2 a Query-protocol question; ok is false when there is no EC2 or it did not answer 200.
func (s *Service) ec2(c *core.Ctx, form url.Values) (body []byte, ok bool) {
	if s.hub == nil || s.hub.Service("ec2") == nil {
		return nil, false
	}
	form.Set("Version", "2016-11-15")
	code, _, b := s.hub.Do(c.Account, c.Region, "ec2", http.MethodPost, "/",
		http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}, []byte(form.Encode()))
	return b, code == http.StatusOK
}

// subnetInfo is a subnet's VPC and zone from EC2. known is false for a subnet EC2 does not have;
// without an EC2 service every subnet is accepted, in the default VPC.
func (s *Service) subnetInfo(c *core.Ctx, id string) (vpc, az string, known bool) {
	b, ok := s.ec2(c, url.Values{"Action": {"DescribeSubnets"}, "SubnetId.1": {id}})
	if b == nil {
		return "", "", true
	}
	var got struct {
		Subnets []struct {
			VPC string `xml:"vpcId"`
			AZ  string `xml:"availabilityZone"`
		} `xml:"subnetSet>item"`
	}
	if !ok || xml.Unmarshal(b, &got) != nil || len(got.Subnets) != 1 {
		return "", "", false
	}
	return got.Subnets[0].VPC, got.Subnets[0].AZ, true
}

// checkSecurityGroups refuses security group ids EC2 does not know.
func (s *Service) checkSecurityGroups(c *core.Ctx, ids []string) error {
	var bad []string
	for _, id := range ids {
		if _, ok := s.ec2(c, url.Values{"Action": {"DescribeSecurityGroups"}, "GroupId.1": {id}}); !ok && s.hub != nil && s.hub.Service("ec2") != nil {
			bad = append(bad, id)
		}
	}
	if len(bad) > 0 {
		return invalid("Some security group Id not recognized by EC2: securityGroupIds[%v], awsAccountId[%s]", bad, c.Account)
	}
	return nil
}

// subnetsOf describes the subnets of a group from EC2: its VPC (all must share one) and the subnets with their zones.
func (s *Service) subnetsOf(c *core.Ctx, ids []string) (string, []subnetDesc, error) {
	var bad []string
	var out []subnetDesc
	vpc, first := "", ""
	for _, id := range ids {
		v, az, known := s.subnetInfo(c, id)
		if !known {
			bad = append(bad, id)
			continue
		}
		if vpc == "" {
			vpc, first = v, id
		} else if v != vpc {
			return "", nil, core.Errorf(400, "InvalidSubnet", "Subnets %s and %s are not in the same VPC.", first, id)
		}
		out = append(out, subnetDesc{id, az})
	}
	if len(bad) > 0 {
		return "", nil, invalid("Some input subnets in :[%s] are invalid.", strings.Join(ids, ", "))
	}
	return vpc, out, nil
}

type subnetDesc struct{ id, az string }

// defaultSecurityGroup is the default security group of the VPC of the first subnet, from EC2; none without EC2.
func (s *Service) defaultSecurityGroup(c *core.Ctx, subnets []string) []string {
	if len(subnets) == 0 {
		return nil
	}
	vpc, _, known := s.subnetInfo(c, subnets[0])
	if !known || vpc == "" {
		return nil
	}
	b, ok := s.ec2(c, url.Values{"Action": {"DescribeSecurityGroups"}, "Filter.1.Name": {"vpc-id"}, "Filter.1.Value.1": {vpc}, "Filter.2.Name": {"group-name"}, "Filter.2.Value.1": {"default"}})
	var got struct {
		ID string `xml:"securityGroupInfo>item>groupId"`
	}
	if !ok || xml.Unmarshal(b, &got) != nil || got.ID == "" {
		return nil
	}
	return []string{got.ID}
}
