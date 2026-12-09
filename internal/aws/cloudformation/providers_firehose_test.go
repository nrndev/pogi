package cloudformation_test

import (
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	cfn "github.com/aws/aws-sdk-go-v2/service/cloudformation"
	"github.com/aws/aws-sdk-go-v2/service/cloudformation/types"
	"github.com/aws/aws-sdk-go-v2/service/firehose"
	fhtypes "github.com/aws/aws-sdk-go-v2/service/firehose/types"
)

// A stream leaves CREATING a few seconds after CreateDeliveryStream. As on AWS, the stack is done only once
// it is ACTIVE, so a record put right after takes; and a deleted stack's stream name can be used again at once.
func TestDeliveryStreamReadyWithStack(t *testing.T) {
	cfg := start(t)
	c := cfn.NewFromConfig(cfg)
	tpl := `{"Resources":{"B":{"Type":"AWS::S3::Bucket"},
"R":{"Type":"AWS::IAM::Role","Properties":{"AssumeRolePolicyDocument":{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"firehose.amazonaws.com"},"Action":"sts:AssumeRole"}]}}},
"S":{"Type":"AWS::KinesisFirehose::DeliveryStream","Properties":{"DeliveryStreamName":"fh-ready","DeliveryStreamType":"DirectPut",
"ExtendedS3DestinationConfiguration":{"BucketARN":{"Fn::GetAtt":["B","Arn"]},"RoleARN":{"Fn::GetAtt":["R","Arn"]}}}}}}`
	fh := firehose.NewFromConfig(cfg)
	for range 2 {
		wantStatus(t, c, deploy(t, c, "fh", tpl), types.StackStatusCreateComplete)
		if _, err := fh.PutRecord(ctx, &firehose.PutRecordInput{DeliveryStreamName: aws.String("fh-ready"), Record: &fhtypes.Record{Data: []byte("hi")}}); err != nil {
			t.Fatal(err)
		}
		remove(t, c, "fh")
	}
}
