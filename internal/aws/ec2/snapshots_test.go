package ec2_test

import (
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/ec2/types"
)

func TestSnapshots(t *testing.T) {
	_, c, _, _ := netEnv(t)
	vol := must(c.CreateVolume(ctx, &ec2.CreateVolumeInput{AvailabilityZone: aws.String("us-east-1a"), Size: aws.Int32(20), Encrypted: aws.Bool(true)}))
	sn := must(c.CreateSnapshot(ctx, &ec2.CreateSnapshotInput{VolumeId: vol.VolumeId, TagSpecifications: tagSpec(types.ResourceTypeSnapshot)}))
	if *sn.VolumeSize != 20 || sn.State != types.SnapshotStateCompleted || len(sn.Tags) != 1 || !*sn.Encrypted {
		t.Fatalf("snapshot = %+v", sn)
	}
	_, err := c.CreateSnapshot(ctx, &ec2.CreateSnapshotInput{VolumeId: aws.String("vol-0123")})
	wantCode(t, err, "InvalidVolume.NotFound")
	// a volume made from it takes its size and encryption, and cannot be smaller
	v2 := must(c.CreateVolume(ctx, &ec2.CreateVolumeInput{AvailabilityZone: aws.String("us-east-1a"), SnapshotId: sn.SnapshotId}))
	if *v2.Size != 20 || !*v2.Encrypted {
		t.Fatalf("volume = %+v", v2)
	}
	_, err = c.CreateVolume(ctx, &ec2.CreateVolumeInput{AvailabilityZone: aws.String("us-east-1a"), SnapshotId: sn.SnapshotId, Size: aws.Int32(10)})
	wantCode(t, err, "InvalidParameterValue")
	must(c.ModifySnapshotAttribute(ctx, &ec2.ModifySnapshotAttributeInput{SnapshotId: sn.SnapshotId, Attribute: types.SnapshotAttributeNameCreateVolumePermission,
		OperationType: types.OperationTypeAdd, UserIds: []string{"111122223333"}}))
	a := must(c.DescribeSnapshotAttribute(ctx, &ec2.DescribeSnapshotAttributeInput{SnapshotId: sn.SnapshotId, Attribute: types.SnapshotAttributeNameCreateVolumePermission}))
	if len(a.CreateVolumePermissions) != 1 || *a.CreateVolumePermissions[0].UserId != "111122223333" {
		t.Fatalf("permissions = %+v", a.CreateVolumePermissions)
	}
	must(c.DeleteSnapshot(ctx, &ec2.DeleteSnapshotInput{SnapshotId: sn.SnapshotId}))
	_, err = c.DeleteSnapshot(ctx, &ec2.DeleteSnapshotInput{SnapshotId: sn.SnapshotId})
	wantCode(t, err, "InvalidSnapshot.NotFound")
}

func TestRegisterImageFromSnapshot(t *testing.T) {
	_, c, _, _ := netEnv(t)
	vol := must(c.CreateVolume(ctx, &ec2.CreateVolumeInput{AvailabilityZone: aws.String("us-east-1a"), Size: aws.Int32(8)}))
	sn := must(c.CreateSnapshot(ctx, &ec2.CreateSnapshotInput{VolumeId: vol.VolumeId}))
	dev := []types.BlockDeviceMapping{{DeviceName: aws.String("/dev/xvda"), Ebs: &types.EbsBlockDevice{SnapshotId: sn.SnapshotId}}}
	_, err := c.RegisterImage(ctx, &ec2.RegisterImageInput{Name: aws.String("img-one")})
	wantCode(t, err, "InvalidParameterCombination")
	_, err = c.RegisterImage(ctx, &ec2.RegisterImageInput{Name: aws.String("img-one"), RootDeviceName: aws.String("/dev/xvda"),
		BlockDeviceMappings: []types.BlockDeviceMapping{{DeviceName: aws.String("/dev/xvda"), Ebs: &types.EbsBlockDevice{SnapshotId: aws.String("snap-0")}}}})
	wantCode(t, err, "InvalidSnapshotID.NotFound")
	img := must(c.RegisterImage(ctx, &ec2.RegisterImageInput{Name: aws.String("img-one"), RootDeviceName: aws.String("/dev/xvda"), BlockDeviceMappings: dev}))
	d := must(c.DescribeImages(ctx, &ec2.DescribeImagesInput{ImageIds: []string{*img.ImageId}})).Images[0]
	if *d.BlockDeviceMappings[0].Ebs.SnapshotId != *sn.SnapshotId {
		t.Fatalf("image = %+v", d)
	}
	_, err = c.DeleteSnapshot(ctx, &ec2.DeleteSnapshotInput{SnapshotId: sn.SnapshotId})
	wantCode(t, err, "InvalidSnapshot.InUse")
	must(c.DeregisterImage(ctx, &ec2.DeregisterImageInput{ImageId: img.ImageId}))
	must(c.DeleteSnapshot(ctx, &ec2.DeleteSnapshotInput{SnapshotId: sn.SnapshotId}))
}

func TestEndpointServices(t *testing.T) {
	_, c, _, _ := netEnv(t)
	out := must(c.DescribeVpcEndpointServices(ctx, &ec2.DescribeVpcEndpointServicesInput{ServiceNames: []string{"com.amazonaws.us-east-1.sqs"}}))
	if len(out.ServiceDetails) != 1 || len(out.ServiceDetails[0].AvailabilityZones) != 3 || out.ServiceDetails[0].ServiceType[0].ServiceType != types.ServiceTypeInterface {
		t.Fatalf("details = %+v", out.ServiceDetails)
	}
	_, err := c.DescribeVpcEndpointServices(ctx, &ec2.DescribeVpcEndpointServicesInput{ServiceNames: []string{"com.amazonaws.us-east-1.nope"}})
	wantCode(t, err, "InvalidServiceName")
}
