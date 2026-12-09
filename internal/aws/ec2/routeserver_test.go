package ec2_test

import (
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/nrndev/pogi/internal/awstest"
)

// A route server is created, associated with a VPC, and cannot be deleted while associated.
func TestRouteServer(t *testing.T) {
	_, url := newHub(t)
	c := ec2.NewFromConfig(awstest.Config(t, url))
	rs := must(c.CreateRouteServer(ctx, &ec2.CreateRouteServerInput{AmazonSideAsn: aws.Int64(64512)})).RouteServer
	vpc, _ := vpcWithSubnet(t, c, "10.71.0.0/16", "10.71.1.0/24")
	must(c.AssociateRouteServer(ctx, &ec2.AssociateRouteServerInput{RouteServerId: rs.RouteServerId, VpcId: &vpc}))
	_, err := c.DeleteRouteServer(ctx, &ec2.DeleteRouteServerInput{RouteServerId: rs.RouteServerId})
	wantCode(t, err, "IncorrectState")
	must(c.DisassociateRouteServer(ctx, &ec2.DisassociateRouteServerInput{RouteServerId: rs.RouteServerId, VpcId: &vpc}))
	must(c.DeleteRouteServer(ctx, &ec2.DeleteRouteServerInput{RouteServerId: rs.RouteServerId}))
	_, err = c.DeleteRouteServer(ctx, &ec2.DeleteRouteServerInput{RouteServerId: aws.String("rs-00000000000000000")})
	wantCode(t, err, "InvalidRouteServerId.NotFound")
}
