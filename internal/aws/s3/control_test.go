package s3_test

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	s3sdk "github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3control"
	"github.com/aws/aws-sdk-go-v2/service/s3control/types"
	"github.com/nrndev/pogi"
	"github.com/nrndev/pogi/internal/awstest"
)

// The AWS Terraform provider reads and writes bucket tags through S3 Control.
func TestControlBucketTags(t *testing.T) {
	s := pogi.Start(t)
	ctx := context.Background()
	cfg := awstest.Config(t, s.URL)
	s3c := s3sdk.NewFromConfig(cfg, func(o *s3sdk.Options) { o.UsePathStyle = true })
	if _, err := s3c.CreateBucket(ctx, &s3sdk.CreateBucketInput{Bucket: aws.String("tagged")}); err != nil {
		t.Fatal(err)
	}
	// S3 Control prefixes the host with the account id, so it needs a name, not an IP
	ctl := s3control.NewFromConfig(awstest.Config(t, strings.Replace(s.URL, "127.0.0.1", "localhost", 1)))
	arn, acct := aws.String("arn:aws:s3:::tagged"), aws.String("000000000000")
	if _, err := ctl.TagResource(ctx, &s3control.TagResourceInput{AccountId: acct, ResourceArn: arn,
		Tags: []types.Tag{{Key: aws.String("a"), Value: aws.String("1")}, {Key: aws.String("b"), Value: aws.String("2")}}}); err != nil {
		t.Fatal(err)
	}
	// an S3 Control call pogi lacks says so, rather than S3's NoSuchBucket for a bucket named v20180820
	if _, err := ctl.ListJobs(ctx, &s3control.ListJobsInput{AccountId: acct}); err == nil || !strings.Contains(err.Error(), "pogi does not implement S3 Control") {
		t.Fatalf("ListJobs: %v", err)
	}
	if _, err := ctl.UntagResource(ctx, &s3control.UntagResourceInput{AccountId: acct, ResourceArn: arn, TagKeys: []string{"b"}}); err != nil {
		t.Fatal(err)
	}
	out, err := ctl.ListTagsForResource(ctx, &s3control.ListTagsForResourceInput{AccountId: acct, ResourceArn: arn})
	if err != nil || len(out.Tags) != 1 || *out.Tags[0].Key != "a" {
		t.Fatalf("tags = %+v, %v", out, err)
	}
	// the same tag set as GetBucketTagging
	bt, err := s3c.GetBucketTagging(ctx, &s3sdk.GetBucketTaggingInput{Bucket: aws.String("tagged")})
	if err != nil || len(bt.TagSet) != 1 || *bt.TagSet[0].Value != "1" {
		t.Fatalf("bucket tagging = %+v, %v", bt, err)
	}
	// floci #557: the error is wrapped in <ErrorResponse>, so the SDK reads its code
	if _, err := ctl.ListTagsForResource(ctx, &s3control.ListTagsForResourceInput{AccountId: acct, ResourceArn: aws.String("arn:aws:s3:::nope")}); code(err) != "NoSuchBucket" {
		t.Fatalf("missing bucket: %v", err)
	}
}

// Each tag call is logged, and checked by IAM, as its own operation, even when its ARN is refused
// (the log once named every one ListTagsForResource).
func TestControlTagOpNames(t *testing.T) {
	s := pogi.Start(t)
	ctx := context.Background()
	ctl := s3control.NewFromConfig(awstest.Config(t, strings.Replace(s.URL, "127.0.0.1", "localhost", 1)))
	acct, bad := aws.String("000000000000"), aws.String("not-an-arn")
	ctl.TagResource(ctx, &s3control.TagResourceInput{AccountId: acct, ResourceArn: bad, Tags: []types.Tag{{Key: aws.String("a"), Value: aws.String("1")}}})
	ctl.UntagResource(ctx, &s3control.UntagResourceInput{AccountId: acct, ResourceArn: bad, TagKeys: []string{"a"}})
	ctl.ListTagsForResource(ctx, &s3control.ListTagsForResourceInput{AccountId: acct, ResourceArn: bad})
	var ops []string
	for _, e := range s.Hub.Requests.Query(0, 0, "s3", "", false) {
		if e.Status != 400 {
			t.Errorf("%s: status %d, want 400 for a bad ARN", e.Op, e.Status)
		}
		ops = append(ops, e.Op)
	}
	if strings.Join(ops, ",") != "TagResource,UntagResource,ListTagsForResource" {
		t.Fatalf("logged ops = %v", ops)
	}
}

// S3 Express calls are signed "s3express" (ListDirectoryBuckets, CreateSession); they stay S3's,
// not the unknown-API answer that other s3-like signing names (s3-outposts, s3files) get.
func TestS3ExpressSigningIsS3s(t *testing.T) {
	s := pogi.Start(t)
	req, _ := http.NewRequest(http.MethodGet, s.URL+"/?x-id=ListDirectoryBuckets", nil)
	awstest.Sign(t, req, "s3express")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || !strings.Contains(string(b), "ListAllMyDirectoryBucketsResult") {
		t.Fatalf("%d %s", resp.StatusCode, b)
	}
}
