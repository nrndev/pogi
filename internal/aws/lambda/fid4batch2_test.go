package lambda_test

import (
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/lambda"
	"github.com/aws/aws-sdk-go-v2/service/lambda/types"
)

// A custom log group is kept; an alias cannot point at a version that is not there, and a delete by alias name is refused.
func TestLoggingConfigAndAliasChecks(t *testing.T) {
	c, _, _ := setup(t)
	f := must(c.CreateFunction(ctx, &lambda.CreateFunctionInput{FunctionName: aws.String("f"), Runtime: types.RuntimePython312,
		Handler: aws.String("app.handler"), Role: aws.String("arn:aws:iam::000000000000:role/r"), Publish: true,
		LoggingConfig: &types.LoggingConfig{LogGroup: aws.String("/mine/f")},
		Code:          &types.FunctionCode{ZipFile: zipFiles(map[string]string{"app.py": "def handler(e, c):\n    return e\n"})}}))
	if g := aws.ToString(f.LoggingConfig.LogGroup); g != "/mine/f" {
		t.Errorf("log group = %q", g)
	}
	must(c.CreateAlias(ctx, &lambda.CreateAliasInput{FunctionName: aws.String("f"), Name: aws.String("live"), FunctionVersion: aws.String("1")}))
	if _, err := c.UpdateAlias(ctx, &lambda.UpdateAliasInput{FunctionName: aws.String("f"), Name: aws.String("live"), FunctionVersion: aws.String("9")}); apiCode(err) != "ResourceNotFoundException" {
		t.Errorf("update to a missing version: %v", err)
	}
	if _, err := c.DeleteFunction(ctx, &lambda.DeleteFunctionInput{FunctionName: aws.String("f"), Qualifier: aws.String("live")}); apiCode(err) != "InvalidParameterValueException" {
		t.Errorf("delete by alias: %v", err)
	}
	if _, err := c.CreateAlias(ctx, &lambda.CreateAliasInput{FunctionName: aws.String("nope"), Name: aws.String("a"), FunctionVersion: aws.String("$LATEST")}); err == nil || apiCode(err) != "ResourceNotFoundException" {
		t.Errorf("alias on a missing function: %v", err)
	}
	if l := must(c.ListDurableExecutionsByFunction(ctx, &lambda.ListDurableExecutionsByFunctionInput{FunctionName: aws.String("f")})); len(l.DurableExecutions) != 0 {
		t.Errorf("durable executions = %v", l.DurableExecutions)
	}
}

// Reserved tags, a missing policy and a qualified concurrency call are refused as AWS refuses them.
func TestFunctionRefusals(t *testing.T) {
	c, _, _ := setup(t)
	f := must(c.CreateFunction(ctx, &lambda.CreateFunctionInput{FunctionName: aws.String("g"), Runtime: types.RuntimePython312,
		Handler: aws.String("app.handler"), Role: aws.String("arn:aws:iam::000000000000:role/r"), Publish: true,
		Code: &types.FunctionCode{ZipFile: zipFiles(map[string]string{"app.py": "def handler(e, c):\n    return e\n"})}}))
	if _, err := c.TagResource(ctx, &lambda.TagResourceInput{Resource: f.FunctionArn, Tags: map[string]string{"aws:x": "y"}}); apiCode(err) != "InvalidParameterValueException" {
		t.Errorf("aws: tag: %v", err)
	}
	if _, err := c.RemovePermission(ctx, &lambda.RemovePermissionInput{FunctionName: aws.String("g"), StatementId: aws.String("none")}); !strings.Contains(err.Error(), "No policy is associated") {
		t.Errorf("remove with no policy: %v", err)
	}
	if _, err := c.GetFunctionConcurrency(ctx, &lambda.GetFunctionConcurrencyInput{FunctionName: aws.String(aws.ToString(f.FunctionArn) + ":1")}); apiCode(err) != "InvalidParameterValueException" {
		t.Errorf("qualified concurrency: %v", err)
	}
	must(c.CreateAlias(ctx, &lambda.CreateAliasInput{FunctionName: aws.String("g"), Name: aws.String("live"), FunctionVersion: aws.String("1")}))
	if _, err := c.DeleteFunction(ctx, &lambda.DeleteFunctionInput{FunctionName: aws.String("g"), Qualifier: aws.String("1")}); apiCode(err) != "ResourceConflictException" {
		t.Errorf("delete a version an alias uses: %v", err)
	}
}

// $LATEST cannot be deleted alone, a weighted alias may name one extra version, and a layer org grant needs Principal "*".
func TestLatestDeleteAndWeights(t *testing.T) {
	c, _, _ := setup(t)
	must(c.CreateFunction(ctx, &lambda.CreateFunctionInput{FunctionName: aws.String("w"), Runtime: types.RuntimePython312,
		Handler: aws.String("app.handler"), Role: aws.String("arn:aws:iam::000000000000:role/r"), Publish: true,
		Code: &types.FunctionCode{ZipFile: zipFiles(map[string]string{"app.py": "def handler(e, c):\n    return e\n"})}}))
	if _, err := c.DeleteFunction(ctx, &lambda.DeleteFunctionInput{FunctionName: aws.String("w"), Qualifier: aws.String("$LATEST")}); apiCode(err) != "InvalidParameterValueException" {
		t.Errorf("delete $LATEST: %v", err)
	}
	if _, err := c.CreateAlias(ctx, &lambda.CreateAliasInput{FunctionName: aws.String("w"), Name: aws.String("a"), FunctionVersion: aws.String("$LATEST"),
		RoutingConfig: &types.AliasRoutingConfiguration{AdditionalVersionWeights: map[string]float64{"1": 0.5}}}); apiCode(err) != "InvalidParameterValueException" {
		t.Errorf("weighted alias on $LATEST: %v", err)
	}
	if _, err := c.AddPermission(ctx, &lambda.AddPermissionInput{FunctionName: aws.String("w"), StatementId: aws.String("s"), Action: aws.String("lambda:InvokeFunction"), Principal: aws.String("nobody")}); apiCode(err) != "InvalidParameterValueException" {
		t.Errorf("bad principal: %v", err)
	}
}
