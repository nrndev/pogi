package iam_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/iam/types"

	"github.com/nrndev/pogi/internal/awstest"
)

// A role whose only policy has a single statement object (not a list) is simulated: allowed, with the
// statement's place in the document, and the answer must come back.
func TestSimulatePrincipalPolicy(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, endpoint := serve(t)
	c := iam.NewFromConfig(awstest.Config(t, endpoint))
	trust := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}]}`
	if _, err := c.CreateRole(ctx, &iam.CreateRoleInput{RoleName: aws.String("r"), AssumeRolePolicyDocument: aws.String(trust)}); err != nil {
		t.Fatal(err)
	}
	doc := `{"Version":"2012-10-17","Statement":{"Action":"ec2:DescribeVpcs","Effect":"Allow","Resource":"*"}}`
	if _, err := c.PutRolePolicy(ctx, &iam.PutRolePolicyInput{RoleName: aws.String("r"), PolicyName: aws.String("p"), PolicyDocument: aws.String(doc)}); err != nil {
		t.Fatal(err)
	}
	out, err := c.SimulatePrincipalPolicy(ctx, &iam.SimulatePrincipalPolicyInput{
		PolicySourceArn: aws.String("arn:aws:iam::000000000000:role/r"), ActionNames: []string{"ec2:DescribeVpcs", "ec2:RunInstances"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(out.EvaluationResults) != 2 || out.EvaluationResults[0].EvalDecision != "allowed" || out.EvaluationResults[1].EvalDecision != "implicitDeny" {
		t.Fatalf("results: %+v", out.EvaluationResults)
	}
	m := out.EvaluationResults[0].MatchedStatements
	if len(m) != 1 || *m[0].SourcePolicyId != "role_r_p" || m[0].StartPosition.Column < 1 {
		t.Fatalf("matched: %s %d", *m[0].SourcePolicyId, m[0].StartPosition.Column)
	}
}

// GetRole shows a trust policy in AWS's key order, whatever order it was sent in.
func TestTrustPolicyKeyOrder(t *testing.T) {
	ctx := context.Background()
	_, endpoint := serve(t)
	c := iam.NewFromConfig(awstest.Config(t, endpoint))
	sent := `{"Statement":[{"Action":"sts:AssumeRole","Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Sid":""}],"Version":"2012-10-17"}`
	if _, err := c.CreateRole(ctx, &iam.CreateRoleInput{RoleName: aws.String("r"), AssumeRolePolicyDocument: aws.String(sent)}); err != nil {
		t.Fatal(err)
	}
	out, err := c.GetRole(ctx, &iam.GetRoleInput{RoleName: aws.String("r")})
	if err != nil {
		t.Fatal(err)
	}
	want := `%7B%22Version%22%3A%222012-10-17%22%2C%22Statement%22%3A%5B%7B%22Sid%22%3A%22%22%2C%22Effect%22%3A%22Allow%22%2C%22Principal%22%3A%7B%22Service%22%3A%22ec2.amazonaws.com%22%7D%2C%22Action%22%3A%22sts%3AAssumeRole%22%7D%5D%7D`
	if got := *out.Role.AssumeRolePolicyDocument; got != want {
		t.Fatalf("got %s", got)
	}
}

// A boundary shows in the simulation's detail, bad policy text is named by its place in the list,
// and a service-role policy cannot be a boundary.
func TestSimulateBoundaryAndBadInput(t *testing.T) {
	ctx := context.Background()
	_, endpoint := serve(t)
	c := iam.NewFromConfig(awstest.Config(t, endpoint))
	trust := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}]}`
	if _, err := c.CreateRole(ctx, &iam.CreateRoleInput{RoleName: aws.String("r"), AssumeRolePolicyDocument: aws.String(trust)}); err != nil {
		t.Fatal(err)
	}
	b, err := c.CreatePolicy(ctx, &iam.CreatePolicyInput{PolicyName: aws.String("b"), PolicyDocument: aws.String(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:*","Resource":"*"}]}`)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.PutRolePermissionsBoundary(ctx, &iam.PutRolePermissionsBoundaryInput{RoleName: aws.String("r"), PermissionsBoundary: b.Policy.Arn}); err != nil {
		t.Fatal(err)
	}
	out, err := c.SimulatePrincipalPolicy(ctx, &iam.SimulatePrincipalPolicyInput{PolicySourceArn: aws.String("arn:aws:iam::000000000000:role/r"), ActionNames: []string{"s3:ListAllMyBuckets", "sqs:SendMessage"}})
	if err != nil {
		t.Fatal(err)
	}
	if d := out.EvaluationResults[0].PermissionsBoundaryDecisionDetail; d == nil || !d.AllowedByPermissionsBoundary {
		t.Fatalf("s3 detail: %+v", d)
	}
	if d := out.EvaluationResults[1].PermissionsBoundaryDecisionDetail; d == nil || d.AllowedByPermissionsBoundary {
		t.Fatalf("sqs detail: %+v", d)
	}
	_, err = c.SimulateCustomPolicy(ctx, &iam.SimulateCustomPolicyInput{PolicyInputList: []string{"{not-json"}, ActionNames: []string{"s3:Get*"}})
	if err == nil || !strings.Contains(err.Error(), "Policy input list item 1 has invalid content") {
		t.Fatalf("bad list: %v", err)
	}
	_, err = c.PutRolePermissionsBoundary(ctx, &iam.PutRolePermissionsBoundaryInput{RoleName: aws.String("r"), PermissionsBoundary: aws.String("arn:aws:iam::aws:policy/aws-service-role/AmazonECSServiceRolePolicy")})
	if err == nil || !strings.Contains(err.Error(), "Cannot attach AWS reserved policy to an IAM role.") {
		t.Fatalf("reserved: %v", err)
	}
}

// Instance profile tag keys are case-sensitive, and Required assertion encryption needs a key on file.
func TestInstanceProfileTagCaseAndSAMLEncryption(t *testing.T) {
	ctx := context.Background()
	_, endpoint := serve(t)
	c := iam.NewFromConfig(awstest.Config(t, endpoint))
	if _, err := c.CreateInstanceProfile(ctx, &iam.CreateInstanceProfileInput{InstanceProfileName: aws.String("ip")}); err != nil {
		t.Fatal(err)
	}
	tags := []types.Tag{{Key: aws.String("Region"), Value: aws.String("x")}, {Key: aws.String("region"), Value: aws.String("y")}}
	if _, err := c.TagInstanceProfile(ctx, &iam.TagInstanceProfileInput{InstanceProfileName: aws.String("ip"), Tags: tags}); err != nil {
		t.Fatal(err)
	}
	if got, _ := c.ListInstanceProfileTags(ctx, &iam.ListInstanceProfileTagsInput{InstanceProfileName: aws.String("ip")}); len(got.Tags) != 2 {
		t.Fatalf("tags: %+v", got.Tags)
	}
	meta := `<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://e"><IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"></IDPSSODescriptor></EntityDescriptor>`
	p, err := c.CreateSAMLProvider(ctx, &iam.CreateSAMLProviderInput{Name: aws.String("p"), SAMLMetadataDocument: aws.String(meta)})
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.UpdateSAMLProvider(ctx, &iam.UpdateSAMLProviderInput{SAMLProviderArn: p.SAMLProviderArn, AssertionEncryptionMode: types.AssertionEncryptionModeTypeRequired})
	if err == nil || !strings.Contains(err.Error(), "no private key is present") {
		t.Fatalf("required without key: %v", err)
	}
	// Removing the only key while asking for Required is refused, and the key stays.
	key := "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"
	if _, err := c.UpdateSAMLProvider(ctx, &iam.UpdateSAMLProviderInput{SAMLProviderArn: p.SAMLProviderArn, AddPrivateKey: aws.String(key)}); err != nil {
		t.Fatal(err)
	}
	got, err := c.GetSAMLProvider(ctx, &iam.GetSAMLProviderInput{SAMLProviderArn: p.SAMLProviderArn})
	if err != nil || len(got.PrivateKeyList) != 1 {
		t.Fatalf("after add: %v %+v", err, got)
	}
	_, err = c.UpdateSAMLProvider(ctx, &iam.UpdateSAMLProviderInput{SAMLProviderArn: p.SAMLProviderArn,
		RemovePrivateKey: got.PrivateKeyList[0].KeyId, AssertionEncryptionMode: types.AssertionEncryptionModeTypeRequired})
	if err == nil || !strings.Contains(err.Error(), "no private key is present") {
		t.Fatalf("remove last key with Required: %v", err)
	}
	if again, _ := c.GetSAMLProvider(ctx, &iam.GetSAMLProviderInput{SAMLProviderArn: p.SAMLProviderArn}); len(again.PrivateKeyList) != 1 {
		t.Fatalf("a refused update removed the key: %+v", again.PrivateKeyList)
	}
}
