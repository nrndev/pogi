package s3_test

import (
	"context"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	s3sdk "github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/nrndev/pogi/internal/aws/iam"
	s3svc "github.com/nrndev/pogi/internal/aws/s3"
	"github.com/nrndev/pogi/internal/awstest"
	"github.com/nrndev/pogi/internal/core"
)

const dirBucket = "demo--use1-az4--x-s3"

// With IAM strict and signatures checked, keys from CreateSession work: the SDK makes its own session for a
// directory bucket and signs with it (s3express, x-amz-s3session-token). A read-only session refuses writes,
// and a session key refuses another bucket.
func TestCreateSessionKeysUnderIAM(t *testing.T) {
	h, url := core.ServeTest(t,
		func(h *core.Hub) core.Service { return iam.New(h) },
		func(h *core.Hub) core.Service { return s3svc.New(h) })
	h.Cfg.IAM, h.Cfg.ValidateSigs = "strict", true
	ctx := context.Background()
	c := s3sdk.NewFromConfig(awstest.Config(t, url), func(o *s3sdk.Options) { o.UsePathStyle = true })
	admin := s3sdk.NewFromConfig(awstest.Config(t, url), func(o *s3sdk.Options) { o.UsePathStyle, o.DisableS3ExpressSessionAuth = true, aws.Bool(true) })
	if _, err := admin.CreateBucket(ctx, &s3sdk.CreateBucketInput{Bucket: aws.String(dirBucket),
		CreateBucketConfiguration: &types.CreateBucketConfiguration{
			Location: &types.LocationInfo{Name: aws.String("use1-az4"), Type: types.LocationTypeAvailabilityZone},
			Bucket:   &types.BucketInfo{DataRedundancy: types.DataRedundancySingleAvailabilityZone, Type: types.BucketTypeDirectory}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.CreateBucket(ctx, &s3sdk.CreateBucketInput{Bucket: aws.String("plain")}); err != nil {
		t.Fatal(err)
	}
	// the SDK's automatic session: PutObject then GetObject both signed with session keys
	if _, err := c.PutObject(ctx, &s3sdk.PutObjectInput{Bucket: aws.String(dirBucket), Key: aws.String("k"), Body: strings.NewReader("hi")}); err != nil {
		t.Fatalf("PutObject with session keys: %v", err)
	}
	if _, err := c.GetObject(ctx, &s3sdk.GetObjectInput{Bucket: aws.String(dirBucket), Key: aws.String("k")}); err != nil {
		t.Fatalf("GetObject with session keys: %v", err)
	}
	// a read-only session, used by hand
	s := mustT(t, func() (*s3sdk.CreateSessionOutput, error) {
		return admin.CreateSession(ctx, &s3sdk.CreateSessionInput{Bucket: aws.String(dirBucket), SessionMode: types.SessionModeReadOnly})
	})
	cfg := awstest.ConfigAs(t, url, *s.Credentials.AccessKeyId, *s.Credentials.SecretAccessKey, *s.Credentials.SessionToken)
	ro := s3sdk.NewFromConfig(cfg, func(o *s3sdk.Options) { o.UsePathStyle, o.DisableS3ExpressSessionAuth = true, aws.Bool(true) })
	if _, err := ro.GetObject(ctx, &s3sdk.GetObjectInput{Bucket: aws.String(dirBucket), Key: aws.String("k")}); err != nil {
		t.Fatalf("read-only GetObject: %v", err)
	}
	_, err := ro.PutObject(ctx, &s3sdk.PutObjectInput{Bucket: aws.String(dirBucket), Key: aws.String("w"), Body: strings.NewReader("x")})
	if code(err) != "AccessDenied" {
		t.Fatalf("read-only PutObject: %v", err)
	}
	_, err = ro.HeadBucket(ctx, &s3sdk.HeadBucketInput{Bucket: aws.String("plain")})
	if err == nil {
		t.Fatal("a session key worked on another bucket")
	}
	// the keys stop working when the session ends: the hub refuses them after Expires
	if id, _ := h.Identity(*s.Credentials.AccessKeyId); id.Expires.IsZero() || !id.Expires.Equal(*s.Credentials.Expiration) {
		t.Fatalf("session identity expires %v, session %v", id.Expires, *s.Credentials.Expiration)
	}
}

func mustT[T any](t *testing.T, f func() (T, error)) T {
	t.Helper()
	v, err := f()
	if err != nil {
		t.Fatal(err)
	}
	return v
}
