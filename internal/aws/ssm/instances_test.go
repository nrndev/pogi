package ssm_test

import (
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
	"github.com/aws/aws-sdk-go-v2/service/ssm/types"
)

// Without EC2 or a container there is nothing managed, and bad filters are refused as SSM refuses them.
func TestDescribeInstanceInformation(t *testing.T) {
	c, _ := setup(t)
	out := must(c.DescribeInstanceInformation(ctx, &ssm.DescribeInstanceInformationInput{}))
	if len(out.InstanceInformationList) != 0 {
		t.Fatalf("list = %+v", out.InstanceInformationList)
	}
	_, err := c.DescribeInstanceInformation(ctx, &ssm.DescribeInstanceInformationInput{Filters: []types.InstanceInformationStringFilter{{Key: aws.String("Q"), Values: []string{"x"}}}})
	if err == nil || !strings.Contains(err.Error(), "Q filter Key is invalid.") {
		t.Fatalf("bad key: %v", err)
	}
	_, err = c.DescribeInstanceInformation(ctx, &ssm.DescribeInstanceInformationInput{MaxResults: aws.Int32(4)})
	if err == nil {
		t.Fatal("MaxResults 4 was accepted")
	}
}
