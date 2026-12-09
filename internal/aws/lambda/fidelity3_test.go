package lambda_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/lambda"
	"github.com/aws/aws-sdk-go-v2/service/lambda/types"
	"github.com/aws/aws-sdk-go-v2/service/sqs"
	sqstypes "github.com/aws/aws-sdk-go-v2/service/sqs/types"
	"github.com/aws/smithy-go"
)

func apiCode(err error) string {
	var ae smithy.APIError
	if errors.As(err, &ae) {
		return ae.ErrorCode()
	}
	return ""
}

// A layer version keeps the statements added to it; the same id twice, a wrong revision and an
// empty policy are answered as AWS does.
func TestLayerVersionPolicy(t *testing.T) {
	c, _, _ := setup(t)
	pub := must(c.PublishLayerVersion(ctx, &lambda.PublishLayerVersionInput{LayerName: aws.String("l"),
		Content: &types.LayerVersionContentInput{ZipFile: zipFiles(map[string]string{"python/x.py": "x=1\n"})}}))
	if pub.LicenseInfo != nil {
		t.Errorf("LicenseInfo = %q, want none", *pub.LicenseInfo)
	}
	in := &lambda.GetLayerVersionPolicyInput{LayerName: aws.String("l"), VersionNumber: aws.Int64(1)}
	if _, err := c.GetLayerVersionPolicy(ctx, in); apiCode(err) != "ResourceNotFoundException" || !strings.Contains(err.Error(), "No policy is associated") {
		t.Fatalf("empty policy: %v", err)
	}
	add := func(sid, rev string) (*lambda.AddLayerVersionPermissionOutput, error) {
		i := &lambda.AddLayerVersionPermissionInput{LayerName: aws.String("l"), VersionNumber: aws.Int64(1), StatementId: aws.String(sid),
			Action: aws.String("lambda:GetLayerVersion"), Principal: aws.String("123456789012")}
		if rev != "" {
			i.RevisionId = aws.String(rev)
		}
		return c.AddLayerVersionPermission(ctx, i)
	}
	first := must(add("a", ""))
	if !strings.Contains(*first.Statement, `"arn:aws:iam::123456789012:root"`) {
		t.Errorf("statement = %s", *first.Statement)
	}
	if _, err := add("a", ""); apiCode(err) != "ResourceConflictException" {
		t.Errorf("same id twice: %v", err)
	}
	if _, err := add("b", "00000000-0000-4000-8000-000000000000"); apiCode(err) != "PreconditionFailedException" {
		t.Errorf("wrong revision: %v", err)
	}
	must(add("b", *first.RevisionId))
	if p := must(c.GetLayerVersionPolicy(ctx, in)); !strings.Contains(*p.Policy, `"Sid":"b"`) {
		t.Errorf("policy = %s", *p.Policy)
	}
	for _, sid := range []string{"a", "b"} {
		must(c.RemoveLayerVersionPermission(ctx, &lambda.RemoveLayerVersionPermissionInput{LayerName: aws.String("l"), VersionNumber: aws.Int64(1), StatementId: aws.String(sid)}))
	}
	if _, err := c.GetLayerVersionPolicy(ctx, in); apiCode(err) != "ResourceNotFoundException" || !strings.Contains(err.Error(), "does not have any resource policy") {
		t.Errorf("after the last removal: %v", err)
	}
	if _, err := c.GetLayerVersionPolicy(ctx, &lambda.GetLayerVersionPolicyInput{LayerName: aws.String("l"), VersionNumber: aws.Int64(9)}); !strings.Contains(err.Error(), "does not exist") {
		t.Errorf("missing version: %v", err)
	}
}

// Event invoke configs belong to a qualifier; the list shows each, and an unqualified call means $LATEST.
func TestEventInvokeConfigPerQualifier(t *testing.T) {
	c, _, _ := setup(t)
	must(c.CreateFunction(ctx, &lambda.CreateFunctionInput{FunctionName: aws.String("f"), Runtime: types.RuntimePython312,
		Handler: aws.String("app.handler"), Role: aws.String("arn:aws:iam::000000000000:role/r"), Publish: true,
		Code: &types.FunctionCode{ZipFile: zipFiles(map[string]string{"app.py": "def handler(e, c):\n    return e\n"})}}))
	put := func(q *string, retries int32) {
		must(c.PutFunctionEventInvokeConfig(ctx, &lambda.PutFunctionEventInvokeConfigInput{FunctionName: aws.String("f"), Qualifier: q, MaximumRetryAttempts: aws.Int32(retries)}))
	}
	put(nil, 1)
	put(aws.String("1"), 0)
	l := must(c.ListFunctionEventInvokeConfigs(ctx, &lambda.ListFunctionEventInvokeConfigsInput{FunctionName: aws.String("f"), MaxItems: aws.Int32(1)}))
	if len(l.FunctionEventInvokeConfigs) != 1 || l.NextMarker == nil || !strings.HasSuffix(*l.FunctionEventInvokeConfigs[0].FunctionArn, ":f:1") {
		t.Fatalf("page 1 = %d configs, marker %v, first %v", len(l.FunctionEventInvokeConfigs), l.NextMarker, aws.ToString(l.FunctionEventInvokeConfigs[0].FunctionArn))
	}
	l = must(c.ListFunctionEventInvokeConfigs(ctx, &lambda.ListFunctionEventInvokeConfigsInput{FunctionName: aws.String("f"), Marker: l.NextMarker}))
	if len(l.FunctionEventInvokeConfigs) != 1 || !strings.HasSuffix(*l.FunctionEventInvokeConfigs[0].FunctionArn, ":f:$LATEST") || l.NextMarker != nil {
		t.Fatalf("page 2 = %+v", l)
	}
	if _, err := c.PutFunctionEventInvokeConfig(ctx, &lambda.PutFunctionEventInvokeConfigInput{FunctionName: aws.String("f"),
		DestinationConfig: &types.DestinationConfig{OnSuccess: &types.OnSuccess{Destination: aws.String("arn:aws:s3:::b")}}}); apiCode(err) != "InvalidParameterValueException" {
		t.Errorf("s3 on success: %v", err)
	}
	must(c.DeleteFunctionEventInvokeConfig(ctx, &lambda.DeleteFunctionEventInvokeConfigInput{FunctionName: aws.String("f"), Qualifier: aws.String("1")}))
	if _, err := c.GetFunctionEventInvokeConfig(ctx, &lambda.GetFunctionEventInvokeConfigInput{FunctionName: aws.String("f"), Qualifier: aws.String("1")}); apiCode(err) != "ResourceNotFoundException" {
		t.Errorf("deleted config: %v", err)
	}
}

// The state of a function answered by Create is Pending; a Get right after says Active.
func TestCreateAnswersPending(t *testing.T) {
	c, _, _ := setup(t)
	out := must(c.CreateFunction(ctx, &lambda.CreateFunctionInput{FunctionName: aws.String("f"), Runtime: types.RuntimePython312,
		Handler: aws.String("app.handler"), Role: aws.String("arn:aws:iam::000000000000:role/r"),
		Code: &types.FunctionCode{ZipFile: zipFiles(map[string]string{"app.py": "def handler(e, c):\n    return e\n"})}}))
	if out.State != types.StatePending || out.StateReasonCode != types.StateReasonCodeCreating || out.RuntimeVersionConfig == nil {
		t.Errorf("create = %v %v %v", out.State, out.StateReasonCode, out.RuntimeVersionConfig)
	}
	got := must(c.GetFunctionConfiguration(ctx, &lambda.GetFunctionConfigurationInput{FunctionName: aws.String("f")}))
	if got.State != types.StateActive || got.LastUpdateStatus != types.LastUpdateStatusSuccessful {
		t.Errorf("get = %v %v", got.State, got.LastUpdateStatus)
	}
}

func newFn(t *testing.T, c *lambda.Client) string {
	t.Helper()
	out := must(c.CreateFunction(ctx, &lambda.CreateFunctionInput{FunctionName: aws.String("f"), Runtime: types.RuntimePython312,
		Handler: aws.String("app.handler"), Role: aws.String("arn:aws:iam::000000000000:role/r"),
		Code: &types.FunctionCode{ZipFile: zipFiles(map[string]string{"app.py": "def handler(e, c):\n    return e\n"})}}))
	return *out.FunctionArn
}

// PutResourcePolicy replaces the policy, keeps its Id, and refuses a stale RevisionId or a broken document.
func TestResourcePolicy(t *testing.T) {
	c, _, _ := setup(t)
	arn := newFn(t, c)
	if _, err := c.GetResourcePolicy(ctx, &lambda.GetResourcePolicyInput{ResourceArn: aws.String(arn)}); apiCode(err) != "ResourceNotFoundException" {
		t.Fatalf("no policy: %v", err)
	}
	doc := `{"Version":"2012-10-17","Id":"mine","Statement":[{"Sid":"s1","Effect":"Allow","Principal":{"AWS":"arn:aws:iam::000000000000:root"},"Action":"lambda:GetFunction","Resource":"` + arn + `"}]}`
	put := must(c.PutResourcePolicy(ctx, &lambda.PutResourcePolicyInput{ResourceArn: aws.String(arn), Policy: aws.String(doc)}))
	if *put.Policy != doc {
		t.Errorf("policy = %s", *put.Policy)
	}
	if _, err := c.PutResourcePolicy(ctx, &lambda.PutResourcePolicyInput{ResourceArn: aws.String(arn), Policy: aws.String(doc),
		RevisionId: aws.String("00000000-0000-4000-8000-000000000000")}); apiCode(err) != "PreconditionFailedException" {
		t.Errorf("stale revision: %v", err)
	}
	if _, err := c.PutResourcePolicy(ctx, &lambda.PutResourcePolicyInput{ResourceArn: aws.String(arn), Policy: aws.String("{nope")}); !strings.Contains(err.Error(), "Policy has syntax errors.") {
		t.Errorf("broken document: %v", err)
	}
	must(c.DeleteResourcePolicy(ctx, &lambda.DeleteResourcePolicyInput{ResourceArn: aws.String(arn), RevisionId: put.RevisionId}))
	if _, err := c.GetResourcePolicy(ctx, &lambda.GetResourcePolicyInput{ResourceArn: aws.String(arn)}); apiCode(err) != "ResourceNotFoundException" {
		t.Errorf("after delete: %v", err)
	}
}

// A code signing config is kept, tied to a function, and cannot be deleted while a function uses it.
func TestCodeSigningConfig(t *testing.T) {
	c, _, _ := setup(t)
	newFn(t, c)
	cs := must(c.CreateCodeSigningConfig(ctx, &lambda.CreateCodeSigningConfigInput{
		AllowedPublishers: &types.AllowedPublishers{SigningProfileVersionArns: []string{"arn:aws:signer:us-east-1:000000000000:/signing-profiles/p/abc"}}}))
	arn := cs.CodeSigningConfig.CodeSigningConfigArn
	if cs.CodeSigningConfig.CodeSigningPolicies.UntrustedArtifactOnDeployment != types.CodeSigningPolicyWarn {
		t.Errorf("default policy = %v", cs.CodeSigningConfig.CodeSigningPolicies)
	}
	must(c.PutFunctionCodeSigningConfig(ctx, &lambda.PutFunctionCodeSigningConfigInput{FunctionName: aws.String("f"), CodeSigningConfigArn: arn}))
	if l := must(c.ListFunctionsByCodeSigningConfig(ctx, &lambda.ListFunctionsByCodeSigningConfigInput{CodeSigningConfigArn: arn})); len(l.FunctionArns) != 1 {
		t.Errorf("functions = %v", l.FunctionArns)
	}
	if _, err := c.DeleteCodeSigningConfig(ctx, &lambda.DeleteCodeSigningConfigInput{CodeSigningConfigArn: arn}); apiCode(err) != "ResourceConflictException" {
		t.Errorf("delete in use: %v", err)
	}
	must(c.DeleteFunctionCodeSigningConfig(ctx, &lambda.DeleteFunctionCodeSigningConfigInput{FunctionName: aws.String("f")}))
	must(c.DeleteCodeSigningConfig(ctx, &lambda.DeleteCodeSigningConfigInput{CodeSigningConfigArn: arn}))
	if _, err := c.GetCodeSigningConfig(ctx, &lambda.GetCodeSigningConfigInput{CodeSigningConfigArn: arn}); apiCode(err) != "ResourceNotFoundException" {
		t.Errorf("after delete: %v", err)
	}
}

// A capacity provider is Pending when created, Active after, Deleting when deleted, then gone.
func TestCapacityProvider(t *testing.T) {
	c, _, _ := setup(t)
	in := &lambda.CreateCapacityProviderInput{CapacityProviderName: aws.String("cp"),
		VpcConfig:         &types.CapacityProviderVpcConfig{SubnetIds: []string{"subnet-1"}, SecurityGroupIds: []string{"sg-1"}},
		PermissionsConfig: &types.CapacityProviderPermissionsConfig{CapacityProviderOperatorRoleArn: aws.String("arn:aws:iam::000000000000:role/r")}}
	if o := must(c.CreateCapacityProvider(ctx, in)); o.CapacityProvider.State != types.CapacityProviderStatePending {
		t.Errorf("create state = %v", o.CapacityProvider.State)
	}
	if _, err := c.CreateCapacityProvider(ctx, in); apiCode(err) != "ResourceConflictException" {
		t.Errorf("duplicate: %v", err)
	}
	if o := must(c.GetCapacityProvider(ctx, &lambda.GetCapacityProviderInput{CapacityProviderName: aws.String("cp")})); o.CapacityProvider.State != types.CapacityProviderStateActive {
		t.Errorf("get state = %v", o.CapacityProvider.State)
	}
	if o := must(c.DeleteCapacityProvider(ctx, &lambda.DeleteCapacityProviderInput{CapacityProviderName: aws.String("cp")})); o.CapacityProvider.State != types.CapacityProviderStateDeleting {
		t.Errorf("delete state = %v", o.CapacityProvider.State)
	}
	if _, err := c.GetCapacityProvider(ctx, &lambda.GetCapacityProviderInput{CapacityProviderName: aws.String("cp")}); apiCode(err) != "ResourceNotFoundException" {
		t.Errorf("after delete: %v", err)
	}
}

// A payload that is not JSON is refused with the parser's wording; a response stream carries the function's answer.
func TestInvokeBadPayloadAndStream(t *testing.T) {
	c, _, _ := setup(t)
	newFn(t, c)
	_, err := c.Invoke(ctx, &lambda.InvokeInput{FunctionName: aws.String("f"), Payload: []byte("loose words")})
	if apiCode(err) != "InvalidRequestContentException" || !strings.Contains(err.Error(), "Unrecognized token 'loose': was expecting") || !strings.Contains(err.Error(), "line: 1, column: 1]") {
		t.Errorf("loose words: %v", err)
	}
	_, err = c.Invoke(ctx, &lambda.InvokeInput{FunctionName: aws.String("f"), Payload: []byte("<order>7</order>")})
	if err == nil || !strings.Contains(err.Error(), "Unexpected character ('<' (code 60))") {
		t.Errorf("xml: %v", err)
	}
	out := must(c.InvokeWithResponseStream(ctx, &lambda.InvokeWithResponseStreamInput{FunctionName: aws.String("f"), Payload: []byte(`{"a":1}`)}))
	var chunk []byte
	var complete bool
	for ev := range out.GetStream().Events() {
		switch v := ev.(type) {
		case *types.InvokeWithResponseStreamResponseEventMemberPayloadChunk:
			chunk = append(chunk, v.Value.Payload...)
		case *types.InvokeWithResponseStreamResponseEventMemberInvokeComplete:
			complete = true
		}
	}
	if string(chunk) != `{"a": 1}` && string(chunk) != `{"a":1}` || !complete {
		t.Errorf("stream chunk = %q, complete %v", chunk, complete)
	}
	if _, err := c.Invoke(ctx, &lambda.InvokeInput{FunctionName: aws.String("ghost")}); err == nil || !strings.HasSuffix(strings.TrimSpace(err.Error()[strings.Index(err.Error(), "Function not found"):]), ":ghost:$LATEST") {
		t.Errorf("ghost: %v", err)
	}
}

// Settings AWS refuses: ephemeral storage over 10240, a handler on an image function, a policy over 20480
// bytes, an Event payload over 1 MiB, a mapping with a big batch and no window.
func TestRefusedSettings(t *testing.T) {
	c, sq, _ := setup(t)
	newFn(t, c)
	if _, err := c.UpdateFunctionConfiguration(ctx, &lambda.UpdateFunctionConfigurationInput{FunctionName: aws.String("f"),
		EphemeralStorage: &types.EphemeralStorage{Size: aws.Int32(10241)}}); apiCode(err) != "ValidationException" || !strings.Contains(err.Error(), "less than or equal to 10240") {
		t.Errorf("ephemeral storage: %v", err)
	}
	if _, err := c.UpdateFunctionConfiguration(ctx, &lambda.UpdateFunctionConfigurationInput{FunctionName: aws.String("f"),
		Environment: &types.Environment{Variables: map[string]string{"1bad": "x"}}}); apiCode(err) != "ValidationException" {
		t.Errorf("environment key: %v", err)
	}
	var big error
	for i := 0; i < 100 && big == nil; i++ {
		_, big = c.AddPermission(ctx, &lambda.AddPermissionInput{FunctionName: aws.String("f"), StatementId: aws.String("s" + strings.Repeat("x", 300) + string(rune('a'+i%26)) + string(rune('a'+i/26))),
			Action: aws.String("lambda:InvokeFunction"), Principal: aws.String("s3.amazonaws.com")})
	}
	if apiCode(big) != "PolicyLengthExceededException" || !strings.Contains(big.Error(), "is bigger than the limit (20480)") {
		t.Errorf("policy length: %v", big)
	}
	_, err := c.Invoke(ctx, &lambda.InvokeInput{FunctionName: aws.String("f"), InvocationType: types.InvocationTypeEvent,
		Payload: []byte(`"` + strings.Repeat("x", 1<<20) + `"`)})
	if apiCode(err) != "RequestEntityTooLargeException" || !strings.Contains(err.Error(), "is too large for the Event invocation type") {
		t.Errorf("event payload: %v", err)
	}
	q := must(sq.CreateQueue(ctx, &sqs.CreateQueueInput{QueueName: aws.String("q")}))
	arn := must(sq.GetQueueAttributes(ctx, &sqs.GetQueueAttributesInput{QueueUrl: q.QueueUrl, AttributeNames: []sqstypes.QueueAttributeName{"QueueArn"}})).Attributes["QueueArn"]
	if _, err := c.CreateEventSourceMapping(ctx, &lambda.CreateEventSourceMappingInput{FunctionName: aws.String("f"), EventSourceArn: aws.String(arn), BatchSize: aws.Int32(11)}); !strings.Contains(err.Error(), "Maximum batch window in seconds must be greater than 0") {
		t.Errorf("batch window: %v", err)
	}
}
