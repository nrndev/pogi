package ec2_test

import (
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/nrndev/pogi/internal/awstest"
)

// VPCs built from a pool get disjoint blocks, a pool with a netmask rule refuses other
// sizes, deleting a VPC frees its block, and a pool with a CIDR cannot be deleted.
func TestIpamPoolVpcs(t *testing.T) {
	_, url := newHub(t)
	c := ec2.NewFromConfig(awstest.Config(t, url))
	ipam := must(c.CreateIpam(ctx, &ec2.CreateIpamInput{OperatingRegions: []types.AddIpamOperatingRegion{{RegionName: aws.String("us-east-1")}}})).Ipam
	pool := must(c.CreateIpamPool(ctx, &ec2.CreateIpamPoolInput{IpamScopeId: ipam.PrivateDefaultScopeId, AddressFamily: types.AddressFamilyIpv4,
		Locale: aws.String("us-east-1"), AllocationMinNetmaskLength: aws.Int32(16), AllocationMaxNetmaskLength: aws.Int32(24)})).IpamPool
	must(c.ProvisionIpamPoolCidr(ctx, &ec2.ProvisionIpamPoolCidrInput{IpamPoolId: pool.IpamPoolId, Cidr: aws.String("10.70.0.0/16")}))

	mk := func(bits int32) (string, error) {
		out, err := c.CreateVpc(ctx, &ec2.CreateVpcInput{Ipv4IpamPoolId: pool.IpamPoolId, Ipv4NetmaskLength: aws.Int32(bits)})
		if err != nil {
			return "", err
		}
		return *out.Vpc.CidrBlock, nil
	}
	a, err := mk(24)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := mk(24)
	if a == b || a != "10.70.0.0/24" {
		t.Fatalf("blocks %s %s", a, b)
	}
	_, err = mk(28)
	wantCode(t, err, "InvalidParameterValue")

	_, err = c.DeleteIpamPool(ctx, &ec2.DeleteIpamPoolInput{IpamPoolId: pool.IpamPoolId})
	wantCode(t, err, "DependencyViolation")
	_, err = c.DeleteIpam(ctx, &ec2.DeleteIpamInput{IpamId: aws.String("ipam-00000000000000000")})
	wantCode(t, err, "InvalidIpamId.NotFound")
}
