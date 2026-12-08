package generic_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/bedrock"
	"github.com/aws/aws-sdk-go-v2/service/bedrock/types"
	"github.com/nrndev/pogi"
)

// emptyPolicyHash is the SHA-512 AWS gives the definition of a new policy without rules (seen in its answers).
const emptyPolicyHash = "f16ba1ceca36e1d21adce559481add6a4998b79ae203d933fd0206a28d5c2896513dd62f57b293cba282441269a72063b1d9da02fcf2b421e9bf8495ff8c87af"

// A policy's DRAFT changes its hash; a version freezes it and needs the current hash; test cases and
// workflows hang off the policy and block its delete.
func TestBedrockAutomatedReasoning(t *testing.T) {
	ctx := context.Background()
	c := bedrock.NewFromConfig(aiStart(t, pogi.Config{}))
	p, err := c.CreateAutomatedReasoningPolicy(ctx, &bedrock.CreateAutomatedReasoningPolicyInput{Name: aws.String("p1")})
	if err != nil || aws.ToString(p.DefinitionHash) != emptyPolicyHash || aws.ToString(p.Version) != "DRAFT" {
		t.Fatalf("create: %v %+v", err, p)
	}
	def := &types.AutomatedReasoningPolicyDefinition{Rules: []types.AutomatedReasoningPolicyDefinitionRule{{Id: aws.String("RULE00000001"), Expression: aws.String("true")}}}
	u, err := c.UpdateAutomatedReasoningPolicy(ctx, &bedrock.UpdateAutomatedReasoningPolicyInput{PolicyArn: p.PolicyArn, PolicyDefinition: def})
	if err != nil || strings.HasPrefix(aws.ToString(u.DefinitionHash), "f16ba1ce") {
		t.Fatalf("update: %v %+v", err, u)
	}
	if _, err := c.CreateAutomatedReasoningPolicyVersion(ctx, &bedrock.CreateAutomatedReasoningPolicyVersionInput{PolicyArn: p.PolicyArn, LastUpdatedDefinitionHash: p.DefinitionHash}); err == nil || !strings.Contains(err.Error(), "does not match the DRAFT") {
		t.Fatalf("stale hash: %v", err)
	}
	v, err := c.CreateAutomatedReasoningPolicyVersion(ctx, &bedrock.CreateAutomatedReasoningPolicyVersionInput{PolicyArn: p.PolicyArn, LastUpdatedDefinitionHash: u.DefinitionHash})
	if err != nil || aws.ToString(v.Version) != "1" || aws.ToString(v.PolicyArn) != aws.ToString(p.PolicyArn)+":1" {
		t.Fatalf("version: %v %+v", err, v)
	}
	if _, err := c.DeleteAutomatedReasoningPolicy(ctx, &bedrock.DeleteAutomatedReasoningPolicyInput{PolicyArn: p.PolicyArn}); err == nil || !strings.Contains(err.Error(), "existing versions") {
		t.Fatalf("delete with a version: %v", err)
	}
	tc, err := c.CreateAutomatedReasoningPolicyTestCase(ctx, &bedrock.CreateAutomatedReasoningPolicyTestCaseInput{PolicyArn: p.PolicyArn, GuardContent: aws.String("g"), ExpectedAggregatedFindingsResult: types.AutomatedReasoningCheckResultValid})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.DeleteAutomatedReasoningPolicyTestCase(ctx, &bedrock.DeleteAutomatedReasoningPolicyTestCaseInput{PolicyArn: p.PolicyArn, TestCaseId: tc.TestCaseId, LastUpdatedAt: aws.Time(time.Unix(1, 0))}); err == nil || !strings.Contains(err.Error(), "Conflict with deleting TestCase") {
		t.Fatalf("stale test case time: %v", err)
	}
	w, err := c.StartAutomatedReasoningPolicyBuildWorkflow(ctx, &bedrock.StartAutomatedReasoningPolicyBuildWorkflowInput{PolicyArn: p.PolicyArn, BuildWorkflowType: types.AutomatedReasoningPolicyBuildWorkflowTypeGeneratePolicyScenarios,
		SourceContent: &types.AutomatedReasoningPolicyBuildWorkflowSource{}})
	if err == nil {
		t.Fatalf("a workflow without content: %+v", w)
	}
	if _, err := c.DeleteAutomatedReasoningPolicy(ctx, &bedrock.DeleteAutomatedReasoningPolicyInput{PolicyArn: p.PolicyArn, Force: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.GetAutomatedReasoningPolicy(ctx, &bedrock.GetAutomatedReasoningPolicyInput{PolicyArn: p.PolicyArn}); err == nil || !strings.Contains(err.Error(), "Policy does not exist") {
		t.Fatalf("after delete: %v", err)
	}
}
