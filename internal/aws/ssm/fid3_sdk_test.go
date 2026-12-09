package ssm_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
	"github.com/aws/aws-sdk-go-v2/service/ssm/types"
)

func TestPatchBaselineLifecycle(t *testing.T) {
	c, _ := setup(t)
	if _, err := c.CreatePatchBaseline(ctx, &ssm.CreatePatchBaselineInput{Name: aws.String("empty"), OperatingSystem: types.OperatingSystemAmazonLinux2}); err == nil || !strings.Contains(err.Error(), "at least one must be non empty") {
		t.Fatalf("a baseline with no patches and no rules must be refused: %v", err)
	}
	b := must(c.CreatePatchBaseline(ctx, &ssm.CreatePatchBaselineInput{Name: aws.String("mine"), OperatingSystem: types.OperatingSystemWindows, ApprovedPatches: []string{"KB1"}}))
	must(c.RegisterPatchBaselineForPatchGroup(ctx, &ssm.RegisterPatchBaselineForPatchGroupInput{BaselineId: b.BaselineId, PatchGroup: aws.String("web")}))
	var inUse *types.ResourceInUseException
	if _, err := c.DeletePatchBaseline(ctx, &ssm.DeletePatchBaselineInput{BaselineId: b.BaselineId}); !errors.As(err, &inUse) {
		t.Fatalf("delete of a baseline in use: %v", err)
	}
	must(c.RegisterDefaultPatchBaseline(ctx, &ssm.RegisterDefaultPatchBaselineInput{BaselineId: b.BaselineId}))
	if d := must(c.GetDefaultPatchBaseline(ctx, &ssm.GetDefaultPatchBaselineInput{OperatingSystem: types.OperatingSystemWindows})); aws.ToString(d.BaselineId) != aws.ToString(b.BaselineId) {
		t.Fatalf("default = %v", d)
	}
	must(c.DeregisterPatchBaselineForPatchGroup(ctx, &ssm.DeregisterPatchBaselineForPatchGroupInput{BaselineId: b.BaselineId, PatchGroup: aws.String("web")}))
	must(c.DeletePatchBaseline(ctx, &ssm.DeletePatchBaselineInput{BaselineId: b.BaselineId}))
	var gone *types.DoesNotExistException
	if _, err := c.GetPatchBaseline(ctx, &ssm.GetPatchBaselineInput{BaselineId: b.BaselineId}); !errors.As(err, &gone) {
		t.Fatalf("get after delete: %v", err)
	}
}

func TestResourcePolicyAndDataSync(t *testing.T) {
	c, _ := setup(t)
	must(c.PutParameter(ctx, &ssm.PutParameterInput{Name: aws.String("shared"), Value: aws.String("v"), Type: types.ParameterTypeString, Tier: types.ParameterTierAdvanced}))
	arn := aws.String("arn:aws:ssm:us-east-1:000000000000:parameter/shared")
	pol := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"123456789012"},"Action":["ssm:GetParameter"],"Resource":"*"}]}`
	p := must(c.PutResourcePolicy(ctx, &ssm.PutResourcePolicyInput{ResourceArn: arn, Policy: aws.String(pol)}))
	got := must(c.GetResourcePolicies(ctx, &ssm.GetResourcePoliciesInput{ResourceArn: arn}))
	if len(got.Policies) != 1 || !strings.Contains(aws.ToString(got.Policies[0].Policy), "arn:aws:iam::123456789012:root") {
		t.Fatalf("policies = %+v", got.Policies)
	}
	var nf *types.ResourcePolicyNotFoundException
	if _, err := c.DeleteResourcePolicy(ctx, &ssm.DeleteResourcePolicyInput{ResourceArn: arn, PolicyId: p.PolicyId, PolicyHash: aws.String("stale")}); !errors.As(err, &nf) {
		t.Fatalf("stale hash: %v", err)
	}
	must(c.DeleteResourcePolicy(ctx, &ssm.DeleteResourcePolicyInput{ResourceArn: arn, PolicyId: p.PolicyId, PolicyHash: p.PolicyHash}))

	in := &ssm.CreateResourceDataSyncInput{SyncName: aws.String("s1"), SyncType: aws.String("SyncFromSource"),
		SyncSource: &types.ResourceDataSyncSource{SourceType: aws.String("SingleAccountMultiRegions"), SourceRegions: []string{"us-east-1"}}}
	must(c.CreateResourceDataSync(ctx, in))
	var dup *types.ResourceDataSyncAlreadyExistsException
	if _, err := c.CreateResourceDataSync(ctx, in); !errors.As(err, &dup) {
		t.Fatalf("duplicate sync: %v", err)
	}
	must(c.DeleteResourceDataSync(ctx, &ssm.DeleteResourceDataSyncInput{SyncName: aws.String("s1"), SyncType: aws.String("SyncFromSource")}))
	var missing *types.ResourceDataSyncNotFoundException
	if _, err := c.DeleteResourceDataSync(ctx, &ssm.DeleteResourceDataSyncInput{SyncName: aws.String("s1"), SyncType: aws.String("SyncFromSource")}); !errors.As(err, &missing) {
		t.Fatalf("delete twice: %v", err)
	}
}
