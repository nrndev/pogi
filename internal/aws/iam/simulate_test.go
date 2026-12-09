package iam_test

import (
	"context"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"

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
