package generic_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/bedrockruntime"
	"github.com/aws/aws-sdk-go-v2/service/bedrockruntime/document"
	brtypes "github.com/aws/aws-sdk-go-v2/service/bedrockruntime/types"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/smithy-go"
	"github.com/nrndev/pogi"
)

func TestBedrockAsyncInvoke(t *testing.T) {
	cfg := aiStart(t, pogi.Config{})
	ctx := context.Background()
	rt := bedrockruntime.NewFromConfig(cfg)
	s := s3.NewFromConfig(cfg, func(o *s3.Options) { o.UsePathStyle = true })
	if _, err := s.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: aws.String("async-out")}); err != nil {
		t.Fatal(err)
	}
	out := func(uri string) *brtypes.AsyncInvokeOutputDataConfigMemberS3OutputDataConfig {
		return &brtypes.AsyncInvokeOutputDataConfigMemberS3OutputDataConfig{Value: brtypes.AsyncInvokeS3OutputDataConfig{S3Uri: aws.String(uri)}}
	}
	code := func(err error) string {
		var ae smithy.APIError
		if errors.As(err, &ae) {
			return ae.ErrorCode() + ": " + ae.ErrorMessage()
		}
		return "no error"
	}

	// a good job: InProgress, then Completed, with the id appended to the prefix and files in the bucket
	st, err := rt.StartAsyncInvoke(ctx, &bedrockruntime.StartAsyncInvokeInput{ModelId: aws.String("luma.ray-v2:0"),
		ModelInput: document.NewLazyDocument(map[string]any{"prompt": "a forest"}), OutputDataConfig: out("s3://async-out/r/")})
	if err != nil {
		t.Fatal(err)
	}
	g, err := rt.GetAsyncInvoke(ctx, &bedrockruntime.GetAsyncInvokeInput{InvocationArn: st.InvocationArn})
	if err != nil || g.Status != brtypes.AsyncInvokeStatusInProgress || !strings.HasPrefix(aws.ToString(g.OutputDataConfig.(*brtypes.AsyncInvokeOutputDataConfigMemberS3OutputDataConfig).Value.S3Uri), "s3://async-out/r/") {
		t.Fatalf("get: %+v %v", g, err)
	}
	time.Sleep(1700 * time.Millisecond)
	g, _ = rt.GetAsyncInvoke(ctx, &bedrockruntime.GetAsyncInvokeInput{InvocationArn: st.InvocationArn})
	if g.Status != brtypes.AsyncInvokeStatusCompleted || g.EndTime == nil || !g.EndTime.After(*g.SubmitTime) {
		t.Fatalf("done: %+v", g)
	}
	if l, _ := s.ListObjectsV2(ctx, &s3.ListObjectsV2Input{Bucket: aws.String("async-out"), Prefix: aws.String("r/")}); len(l.Contents) != 2 {
		t.Fatalf("objects: %v", l.Contents)
	}

	// refusals
	bad := map[string]struct {
		model, uri string
		want       string
	}{
		"not async": {"amazon.titan-text-premier-v1:0", "s3://async-out/", "ValidationException: The provided model doesn't support async inference."},
		"bad uri":   {"luma.ray-v2:0", "nope", "ValidationException: 1 validation error detected"},
		"no bucket": {"luma.ray-v2:0", "s3://no-such-bucket/", "ValidationException: Invalid S3 credentials"},
		"bad model": {"amazon.nope-v1:0", "s3://async-out/", "ValidationException: The provided model identifier is invalid."},
		"retired":   {"anthropic.claude-v2", "s3://async-out/", "ResourceNotFoundException: This model version has reached the end of its life."},
	}
	for name, b := range bad {
		_, err := rt.StartAsyncInvoke(ctx, &bedrockruntime.StartAsyncInvokeInput{ModelId: aws.String(b.model),
			ModelInput: document.NewLazyDocument(map[string]any{}), OutputDataConfig: out(b.uri)})
		if got := code(err); !strings.HasPrefix(got, b.want) {
			t.Errorf("%s: %s", name, got)
		}
	}
	for arn, want := range map[string]string{
		"nope": "ValidationException: The provided Async Invoke arn is not valid",
		"arn:aws:bedrock:us-east-1:000000000000:async-invoke/000000000000": "ValidationException: jobArn: {} is not found.",
		"arn:aws:bedrock:us-east-1:999999999999:async-invoke/000000000000": "AccessDeniedException: The provided resource ARN is from a different account.",
	} {
		_, err := rt.GetAsyncInvoke(ctx, &bedrockruntime.GetAsyncInvokeInput{InvocationArn: aws.String(arn)})
		if got := code(err); got != want {
			t.Errorf("%s: %s", arn, got)
		}
	}

	// the same token with the same destination replays the job; another destination conflicts
	in := func(uri string) *bedrockruntime.StartAsyncInvokeInput {
		return &bedrockruntime.StartAsyncInvokeInput{ModelId: aws.String("luma.ray-v2:0"), ClientRequestToken: aws.String("tok"),
			ModelInput: document.NewLazyDocument(map[string]any{"prompt": "x"}), OutputDataConfig: out(uri)}
	}
	a, _ := rt.StartAsyncInvoke(ctx, in("s3://async-out/a/"))
	b, _ := rt.StartAsyncInvoke(ctx, in("s3://async-out/a/"))
	if a == nil || b == nil || aws.ToString(a.InvocationArn) != aws.ToString(b.InvocationArn) {
		t.Fatalf("replay: %+v %+v", a, b)
	}
	if _, err := rt.StartAsyncInvoke(ctx, in("s3://async-out/other/")); !strings.HasPrefix(code(err), "ConflictException") {
		t.Fatalf("conflict: %v", err)
	}

	// listing: newest first, filtered by status
	l, err := rt.ListAsyncInvokes(ctx, &bedrockruntime.ListAsyncInvokesInput{MaxResults: aws.Int32(1)})
	if err != nil || len(l.AsyncInvokeSummaries) != 1 || l.NextToken == nil || aws.ToString(l.AsyncInvokeSummaries[0].InvocationArn) != aws.ToString(a.InvocationArn) {
		t.Fatalf("list: %+v %v", l, err)
	}
	if _, err := rt.ListAsyncInvokes(ctx, &bedrockruntime.ListAsyncInvokesInput{MaxResults: aws.Int32(1001)}); !strings.Contains(code(err), "less than or equal to 1000") {
		t.Fatalf("max: %v", err)
	}
}
