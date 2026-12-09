package ec2_test

import (
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/nrndev/pogi/internal/awstest"
)

// A VPC attachment lands on the default table, moves to a custom one only after it is
// disassociated, and static and propagated routes show in SearchTransitGatewayRoutes.
func TestTransitGatewayRouteTables(t *testing.T) {
	_, url := newHub(t)
	c := ec2.NewFromConfig(awstest.Config(t, url))
	tgw := must(c.CreateTransitGateway(ctx, &ec2.CreateTransitGatewayInput{})).TransitGateway
	vpc, subnet := vpcWithSubnet(t, c, "10.60.0.0/16", "10.60.1.0/24")
	att := must(c.CreateTransitGatewayVpcAttachment(ctx, &ec2.CreateTransitGatewayVpcAttachmentInput{TransitGatewayId: tgw.TransitGatewayId, VpcId: &vpc, SubnetIds: []string{subnet}})).TransitGatewayVpcAttachment
	def := tgw.Options.AssociationDefaultRouteTableId
	rt := must(c.CreateTransitGatewayRouteTable(ctx, &ec2.CreateTransitGatewayRouteTableInput{TransitGatewayId: tgw.TransitGatewayId})).TransitGatewayRouteTable
	if rt.DefaultAssociationRouteTable == nil || *rt.DefaultAssociationRouteTable {
		t.Fatalf("custom table = %+v", rt)
	}
	_, err := c.AssociateTransitGatewayRouteTable(ctx, &ec2.AssociateTransitGatewayRouteTableInput{TransitGatewayRouteTableId: rt.TransitGatewayRouteTableId, TransitGatewayAttachmentId: att.TransitGatewayAttachmentId})
	wantCode(t, err, "Resource.AlreadyAssociated")
	_, err = c.DeleteTransitGatewayRouteTable(ctx, &ec2.DeleteTransitGatewayRouteTableInput{TransitGatewayRouteTableId: def})
	wantCode(t, err, "IncorrectState")
	must(c.DisassociateTransitGatewayRouteTable(ctx, &ec2.DisassociateTransitGatewayRouteTableInput{TransitGatewayRouteTableId: def, TransitGatewayAttachmentId: att.TransitGatewayAttachmentId}))
	must(c.AssociateTransitGatewayRouteTable(ctx, &ec2.AssociateTransitGatewayRouteTableInput{TransitGatewayRouteTableId: rt.TransitGatewayRouteTableId, TransitGatewayAttachmentId: att.TransitGatewayAttachmentId}))
	_, err = c.DeleteTransitGatewayRouteTable(ctx, &ec2.DeleteTransitGatewayRouteTableInput{TransitGatewayRouteTableId: rt.TransitGatewayRouteTableId})
	wantCode(t, err, "IncorrectState")

	must(c.EnableTransitGatewayRouteTablePropagation(ctx, &ec2.EnableTransitGatewayRouteTablePropagationInput{TransitGatewayRouteTableId: rt.TransitGatewayRouteTableId, TransitGatewayAttachmentId: att.TransitGatewayAttachmentId}))
	_, err = c.EnableTransitGatewayRouteTablePropagation(ctx, &ec2.EnableTransitGatewayRouteTablePropagationInput{TransitGatewayRouteTableId: rt.TransitGatewayRouteTableId, TransitGatewayAttachmentId: att.TransitGatewayAttachmentId})
	wantCode(t, err, "TransitGatewayRouteTablePropagation.Duplicate")
	must(c.CreateTransitGatewayRoute(ctx, &ec2.CreateTransitGatewayRouteInput{TransitGatewayRouteTableId: rt.TransitGatewayRouteTableId, DestinationCidrBlock: aws.String("10.9.0.0/24"), Blackhole: aws.Bool(true)}))
	_, err = c.CreateTransitGatewayRoute(ctx, &ec2.CreateTransitGatewayRouteInput{TransitGatewayRouteTableId: rt.TransitGatewayRouteTableId, DestinationCidrBlock: aws.String("10.9.0.0/24"), TransitGatewayAttachmentId: att.TransitGatewayAttachmentId})
	wantCode(t, err, "RouteAlreadyExists")
	got := must(c.SearchTransitGatewayRoutes(ctx, &ec2.SearchTransitGatewayRoutesInput{TransitGatewayRouteTableId: rt.TransitGatewayRouteTableId, MaxResults: aws.Int32(10),
		Filters: []types.Filter{filter("type", "propagated")}})).Routes
	if len(got) != 1 || *got[0].DestinationCidrBlock != "10.60.0.0/16" {
		t.Fatalf("propagated routes = %+v", got)
	}
	_, err = c.DeleteTransitGatewayRoute(ctx, &ec2.DeleteTransitGatewayRouteInput{TransitGatewayRouteTableId: rt.TransitGatewayRouteTableId, DestinationCidrBlock: aws.String("192.0.2.0/24")})
	wantCode(t, err, "InvalidRoute.NotFound")
	_, err = c.CreateTransitGatewayRouteTable(ctx, &ec2.CreateTransitGatewayRouteTableInput{TransitGatewayId: aws.String("tgw-00000000000000000")})
	wantCode(t, err, "InvalidTransitGatewayID.NotFound")
}
