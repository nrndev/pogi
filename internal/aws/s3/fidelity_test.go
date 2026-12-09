package s3_test

import (
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

// Each case is one request S3 refuses (or reads in a special way); the answer is checked by its code or status.
func TestWriteAndReadRefusals(t *testing.T) {
	c, _, url := setup(t)
	must(c.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: aws.String("bkt")}))
	must(c.PutObject(ctx, &s3.PutObjectInput{Bucket: aws.String("bkt"), Key: aws.String("k"), Body: strings.NewReader("0123456789")}))
	for _, tc := range []struct {
		name, method, path, body string
		hdr                      []string
		status                   int
		in                       string // a word the answer holds
	}{
		{"sse value", "PUT", "/bkt/x", "x", []string{"x-amz-server-side-encryption", "aws:kms:sha256"}, 400, "encryption method"},
		{"tag character", "PUT", "/bkt/x", "x", []string{"x-amz-tagging", "a=b%2A"}, 400, "InvalidTag"},
		{"two checksums", "PUT", "/bkt/x", "x", []string{"x-amz-checksum-crc32", "AAAAAA==", "x-amz-checksum-sha1", "AAAAAAAAAAAAAAAAAAAAAAAAAAA="}, 400, "single x-amz-checksum"},
		{"copy range", "PUT", "/bkt/y", "", []string{"x-amz-copy-source", "bkt/k", "Range", "bytes=0-3"}, 400, "RANGE is not supported"},
		{"copy directive", "PUT", "/bkt/y", "", []string{"x-amz-copy-source", "bkt/k", "x-amz-metadata-directive", "MERGE"}, 400, "Unknown metadata directive"},
		{"copy s3 url", "PUT", "/bkt/y", "", []string{"x-amz-copy-source", "s3://bkt/k"}, 400, "Invalid copy source URI"},
		{"copy plus is a space", "PUT", "/bkt/y", "", []string{"x-amz-copy-source", "bkt/k+k"}, 404, "NoSuchKey"},
		{"copy from a missing bucket", "PUT", "/bkt/y", "", []string{"x-amz-copy-source", "nope/k"}, 404, "<BucketName>nope<"},
		{"acl on a bucket without ACLs", "PUT", "/bkt?acl", "", []string{"x-amz-acl", "private"}, 400, "AccessControlListNotSupported"},
		{"public acl is blocked first", "PUT", "/bkt?acl", "", []string{"x-amz-acl", "public-read"}, 403, "BlockPublicAcls"},
		{"public policy is blocked", "PUT", "/bkt?policy", `{"Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::bkt/*"}]}`, nil, 403, "BlockPublicPolicy"},
		{"object action on a bucket arn", "PUT", "/bkt?policy", `{"Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::bkt"}]}`, nil, 400, "does not apply"},
		{"logging permission", "PUT", "/bkt?logging", `<BucketLoggingStatus><LoggingEnabled><TargetBucket>bkt</TargetBucket><TargetGrants><Grant><Grantee xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="Group"><URI>u</URI></Grantee><Permission>READ_EVERYTHING</Permission></Grant></TargetGrants></LoggingEnabled></BucketLoggingStatus>`, nil, 400, "MalformedXML"},
		{"accelerate status", "PUT", "/bkt?accelerate", `<AccelerateConfiguration><Status>Paused</Status></AccelerateConfiguration>`, nil, 400, "MalformedXML"},
		{"restore a standard object", "POST", "/bkt/k?restore", `<RestoreRequest><Days>1</Days></RestoreRequest>`, nil, 403, "InvalidObjectState"},
		{"empty version id", "GET", "/bkt/k?versionId=", "", nil, 400, "Version id cannot be the empty string"},
		{"empty attribute list", "GET", "/bkt/k?attributes", "", nil, 400, "either missing or empty"},
		{"delete if-match", "DELETE", "/bkt/k", "", []string{"If-Match", `"nope"`}, 412, "PreconditionFailed"},
		{"delete size header", "DELETE", "/bkt/k", "", []string{"x-amz-if-match-size", "9"}, 501, "NotImplemented"},
		{"range past the end", "GET", "/bkt/k", "", []string{"Range", "bytes=20-29"}, 416, "<ActualObjectSize>10<"},
		{"several ranges are ignored", "GET", "/bkt/k", "", []string{"Range", "bytes=0-1,4-5"}, 200, "0123456789"},
		{"another unit is ignored", "GET", "/bkt/k", "", []string{"Range", "BYTES=0-4"}, 200, "0123456789"},
		{"part one of a plain object", "GET", "/bkt/k?partNumber=1", "", nil, 206, "0123456789"},
	} {
		if st, body := send(t, tc.method, url+tc.path, tc.body, tc.hdr...); st != tc.status || !strings.Contains(body, tc.in) {
			t.Errorf("%s: %d %q, want %d with %q", tc.name, st, body, tc.status, tc.in)
		}
	}
}
