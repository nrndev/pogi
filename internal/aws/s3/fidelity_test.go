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
		{"if-none-match with an etag", "PUT", "/bkt/z", "x", []string{"If-None-Match", `"abc"`}, 501, "<Header>If-None-Match<"},
		{"legal hold without object lock", "PUT", "/bkt/z", "x", []string{"x-amz-object-lock-legal-hold", "ON"}, 400, "missing ObjectLockConfiguration"},
		{"copy from a bucket of another owner", "PUT", "/bkt/y", "", []string{"x-amz-copy-source", "bkt/k", "x-amz-source-expected-bucket-owner", "111122223333"}, 403, "AccessDenied"},
		{"empty annotation", "PUT", "/bkt/k?annotation&annotation-name=a", "", nil, 400, "EntityTooSmall"},
		{"md5 with a full-object upload", "POST", "/bkt/m?uploads", "", []string{"x-amz-checksum-algorithm", "MD5", "x-amz-checksum-type", "FULL_OBJECT"}, 400, "cannot be used with the md5"},
		{"complete with no parts", "POST", "/bkt/m?uploadId=x", "<CompleteMultipartUpload></CompleteMultipartUpload>", nil, 400, "MalformedXML"},
		{"delete if-match size on a plain bucket", "DELETE", "/bkt/k", "", []string{"x-amz-if-match-size", "9"}, 501, "NotImplemented"},
		{"lifecycle glacier too soon after IA", "PUT", "/bkt?lifecycle", `<LifecycleConfiguration><Rule><ID>r</ID><Status>Enabled</Status><Filter><Prefix>p/</Prefix></Filter><Transition><Days>30</Days><StorageClass>STANDARD_IA</StorageClass></Transition><Transition><Days>40</Days><StorageClass>GLACIER</StorageClass></Transition></Rule></LifecycleConfiguration>`, nil, 400, "30 days more"},
		{"lifecycle expiration with days and date", "PUT", "/bkt?lifecycle", `<LifecycleConfiguration><Rule><ID>r</ID><Status>Enabled</Status><Filter><Prefix>p/</Prefix></Filter><Expiration><Days>3</Days><Date>2030-01-01T00:00:00Z</Date></Expiration></Rule></LifecycleConfiguration>`, nil, 400, "MalformedXML"},
		{"lifecycle abort days zero", "PUT", "/bkt?lifecycle", `<LifecycleConfiguration><Rule><ID>r</ID><Status>Enabled</Status><Filter><Prefix>p/</Prefix></Filter><AbortIncompleteMultipartUpload><DaysAfterInitiation>0</DaysAfterInitiation></AbortIncompleteMultipartUpload></Rule></LifecycleConfiguration>`, nil, 400, "must be a positive integer"},
		{"lifecycle date off midnight", "PUT", "/bkt?lifecycle", `<LifecycleConfiguration><Rule><ID>r</ID><Status>Enabled</Status><Filter><Prefix>p/</Prefix></Filter><Expiration><Date>2030-01-01T10:00:00Z</Date></Expiration></Rule></LifecycleConfiguration>`, nil, 400, "at midnight GMT"},
		{"part one of a plain object", "GET", "/bkt/k?partNumber=1", "", nil, 206, "0123456789"},
	} {
		if st, body := send(t, tc.method, url+tc.path, tc.body, tc.hdr...); st != tc.status || !strings.Contains(body, tc.in) {
			t.Errorf("%s: %d %q, want %d with %q", tc.name, st, body, tc.status, tc.in)
		}
	}
}

// An ACL set by body replaces the whole ACL (owner included), grant headers give only the grants they name,
// a body beside a canned ACL is refused, and more than 100 grants are refused.
func TestStoredACLs(t *testing.T) {
	c, _, url := setup(t)
	must(c.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: aws.String("bkt"), ObjectOwnership: "ObjectWriter"}))
	must(c.PutObject(ctx, &s3.PutObjectInput{Bucket: aws.String("bkt"), Key: aws.String("k"), Body: strings.NewReader("x")}))
	grant := func(perm string) string {
		return `<Grant><Grantee xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="Group"><URI>` + logDeliveryURIForTest + `</URI></Grantee><Permission>` + perm + `</Permission></Grant>`
	}
	doc := func(grants string) string {
		return `<AccessControlPolicy><Owner><ID>abc</ID></Owner><AccessControlList>` + grants + `</AccessControlList></AccessControlPolicy>`
	}
	if st, body := send(t, "PUT", url+"/bkt/k?acl", doc(grant("READ"))); st != 200 {
		t.Fatalf("put acl: %d %s", st, body)
	}
	if _, body := send(t, "GET", url+"/bkt/k?acl", ""); strings.Count(body, "<Grant>") != 1 || !strings.Contains(body, "READ") {
		t.Errorf("a body ACL must be the whole ACL: %s", body)
	}
	if st, body := send(t, "PUT", url+"/bkt/k?acl", doc(grant("READ")), "x-amz-acl", "private"); st != 400 || !strings.Contains(body, "UnexpectedContent") {
		t.Errorf("body with a canned ACL: %d %s", st, body)
	}
	if st, body := send(t, "PUT", url+"/bkt/k?acl", doc(strings.Repeat(grant("READ"), 101))); st != 400 || !strings.Contains(body, "MalformedACLError") {
		t.Errorf("101 grants: %d %s", st, body)
	}
	if st, body := send(t, "PUT", url+"/bkt/k?acl", "", "x-amz-grant-write-acp", `id="abc"`); st != 200 {
		t.Fatalf("grant header: %d %s", st, body)
	}
	if _, body := send(t, "GET", url+"/bkt/k?acl", ""); strings.Count(body, "<Grant>") != 1 || !strings.Contains(body, "WRITE_ACP") {
		t.Errorf("grant headers give only the named grants: %s", body)
	}
}

const logDeliveryURIForTest = "http://acs.amazonaws.com/groups/s3/LogDelivery"
