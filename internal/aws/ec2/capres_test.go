package ec2_test

import (
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/nrndev/pogi/internal/awstest"
)

// A split leaves the source one instance, a cancelled reservation cannot be changed, and an
// unknown id is malformed when described but not found when cancelled.
func TestCapacityReservations(t *testing.T) {
	_, url := newHub(t)
	c := ec2.NewFromConfig(awstest.Config(t, url))
	cr := must(c.CreateCapacityReservation(ctx, &ec2.CreateCapacityReservationInput{InstanceType: aws.String("t3.micro"), InstancePlatform: "Linux/UNIX",
		AvailabilityZone: aws.String("us-east-1a"), InstanceCount: aws.Int32(4)})).CapacityReservation
	if cr.State != "active" {
		t.Fatalf("state = %v", cr.State)
	}
	_, err := c.CreateCapacityReservationBySplitting(ctx, &ec2.CreateCapacityReservationBySplittingInput{SourceCapacityReservationId: cr.CapacityReservationId, InstanceCount: aws.Int32(4)})
	wantCode(t, err, "InvalidParameterValue")
	sp := must(c.CreateCapacityReservationBySplitting(ctx, &ec2.CreateCapacityReservationBySplittingInput{SourceCapacityReservationId: cr.CapacityReservationId, InstanceCount: aws.Int32(3)}))
	if *sp.SourceCapacityReservation.TotalInstanceCount != 1 || *sp.DestinationCapacityReservation.TotalInstanceCount != 3 {
		t.Fatalf("split = %+v", sp)
	}
	must(c.CancelCapacityReservation(ctx, &ec2.CancelCapacityReservationInput{CapacityReservationId: cr.CapacityReservationId}))
	_, err = c.ModifyCapacityReservation(ctx, &ec2.ModifyCapacityReservationInput{CapacityReservationId: cr.CapacityReservationId, InstanceCount: aws.Int32(2)})
	wantCode(t, err, "InvalidStateTransition")
	_, err = c.DescribeCapacityReservations(ctx, &ec2.DescribeCapacityReservationsInput{CapacityReservationIds: []string{"cr-0123456789abcdef0"}})
	wantCode(t, err, "InvalidCapacityReservationId.Malformed")
	_, err = c.CancelCapacityReservation(ctx, &ec2.CancelCapacityReservationInput{CapacityReservationId: aws.String("cr-0123456789abcdef0")})
	wantCode(t, err, "InvalidCapacityReservationId.NotFound")
}
