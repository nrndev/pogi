package s3_test

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/nrndev/pogi"
	"github.com/nrndev/pogi/internal/awstest"
)

// call sends one unsigned request (pogi's default is no auth) and returns status and body.
func call(t *testing.T, method, url, body string, hdr ...string) (int, string, http.Header) {
	t.Helper()
	req, err := http.NewRequest(method, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), resp.Header
}

func want(t *testing.T, what string, status int, body, contains string, wantStatus int) {
	t.Helper()
	if status != wantStatus || !strings.Contains(body, contains) {
		t.Errorf("%s: want %d containing %q, got %d %s", what, wantStatus, contains, status, body)
	}
}

// The id-keyed configurations: put, get, list, delete, and the not-found error.
func TestIDConfigs(t *testing.T) {
	s := pogi.Start(t)
	b := s.URL + "/idb"
	call(t, "PUT", b, "")
	doc := `<MetricsConfiguration><Id>m1</Id></MetricsConfiguration>`
	st, body, _ := call(t, "PUT", b+"?metrics&id=m1", doc)
	want(t, "put", st, body, "", 204)
	st, body, _ = call(t, "GET", b+"?metrics&id=m1", "")
	want(t, "get", st, body, "<Id>m1</Id>", 200)
	st, body, _ = call(t, "GET", b+"?metrics", "")
	want(t, "list", st, body, "<Id>m1</Id>", 200)
	st, body, _ = call(t, "PUT", b+"?metrics&id=other", doc)
	want(t, "id differs from the document", st, body, "<Code>", 400)
	st, body, _ = call(t, "DELETE", b+"?metrics&id=m1", "")
	want(t, "delete", st, body, "", 204)
	st, body, _ = call(t, "GET", b+"?metrics&id=m1", "")
	want(t, "get after delete", st, body, "<Code>NoSuchConfiguration</Code>", 404)
}

// Routing: ABAC is not CreateBucket, ListDirectoryBuckets is found by x-id and by signing name, and
// a plain GET / is still ListBuckets.
func TestRouting(t *testing.T) {
	s := pogi.Start(t)
	call(t, "PUT", s.URL+"/rbk", "")
	st, body, _ := call(t, "PUT", s.URL+"/rbk?abac", `<AbacStatus><Status>Enabled</Status></AbacStatus>`)
	want(t, "PutBucketAbac", st, body, "", 200)
	st, body, _ = call(t, "GET", s.URL+"/rbk?abac", "")
	want(t, "GetBucketAbac", st, body, "<Status>Enabled</Status>", 200)
	st, body, _ = call(t, "GET", s.URL+"/", "")
	want(t, "ListBuckets", st, body, "ListAllMyBucketsResult", 200)
	st, body, _ = call(t, "GET", s.URL+"/?x-id=ListDirectoryBuckets", "")
	want(t, "ListDirectoryBuckets by x-id", st, body, "ListAllMyDirectoryBucketsResult", 200)
	st, body, _ = call(t, "GET", s.URL+"/", "", "Authorization", "AWS4-HMAC-SHA256 Credential=k/20260101/us-east-1/s3express/aws4_request, SignedHeaders=host, Signature=x")
	want(t, "ListDirectoryBuckets by signing name", st, body, "ListAllMyDirectoryBucketsResult", 200)
}

// Directory buckets: the create rules, and ListDirectoryBuckets paging.
func TestDirectoryBuckets(t *testing.T) {
	s := pogi.Start(t)
	mk := func(name, zone string) (int, string) {
		st, body, _ := call(t, "PUT", s.URL+"/"+name, `<CreateBucketConfiguration><Location><Type>AvailabilityZone</Type><Name>`+zone+`</Name></Location><Bucket><DataRedundancy>SingleAvailabilityZone</DataRedundancy><Type>Directory</Type></Bucket></CreateBucketConfiguration>`)
		return st, body
	}
	for _, n := range []string{"aaa", "bbb", "ccc"} {
		if st, body := mk(n+"--use1-az4--x-s3", "use1-az4"); st != 200 {
			t.Fatalf("create %s: %d %s", n, st, body)
		}
	}
	if st, body := mk("ddd--use1-az4--x-s3", "use1-az5"); st != 400 {
		t.Errorf("zone differs from the name: %d %s", st, body)
	}
	if st, body := mk("aaa--use1-az4--x-s3", "use1-az4"); st != 409 {
		t.Errorf("created twice: %d %s", st, body)
	}
	st, body, _ := call(t, "GET", s.URL+"/?x-id=ListDirectoryBuckets&max-directory-buckets=2", "")
	want(t, "page 1", st, body, "aaa--use1-az4--x-s3", 200)
	if strings.Contains(body, "ccc--") || !strings.Contains(body, "<ContinuationToken>") {
		t.Errorf("page 1 should hold two buckets and a token: %s", body)
	}
	tok := body[strings.Index(body, "<ContinuationToken>")+len("<ContinuationToken>"):]
	tok = tok[:strings.Index(tok, "<")]
	st, body, _ = call(t, "GET", s.URL+"/?x-id=ListDirectoryBuckets&continuation-token="+tok, "")
	want(t, "page 2", st, body, "ccc--use1-az4--x-s3", 200)
	st, body, _ = call(t, "GET", s.URL+"/?x-id=ListDirectoryBuckets&continuation-token=made-up", "")
	want(t, "made-up token", st, body, "<Code>InvalidRequest</Code>", 400)
	st, body, _ = call(t, "GET", s.URL+"/", "")
	if strings.Contains(body, "--x-s3") {
		t.Errorf("ListBuckets lists directory buckets: %s", body)
	}
}

// The bucket metadata configuration: create, read, a second create is refused, delete.
func TestMetadataConfiguration(t *testing.T) {
	s := pogi.Start(t)
	b := s.URL + "/mbk"
	call(t, "PUT", b, "")
	doc := `<MetadataConfiguration><JournalTableConfiguration><RecordExpiration><Expiration>DISABLED</Expiration></RecordExpiration></JournalTableConfiguration></MetadataConfiguration>`
	st, body, _ := call(t, "POST", b+"?metadataConfiguration", doc)
	want(t, "create", st, body, "", 200)
	st, body, _ = call(t, "GET", b+"?metadataConfiguration", "")
	want(t, "get", st, body, "GetBucketMetadataConfigurationResult", 200)
	st, body, _ = call(t, "POST", b+"?metadataConfiguration", doc)
	want(t, "create twice", st, body, "<Code>MetadataConfigurationAlreadyExists</Code>", 409)
	st, body, _ = call(t, "POST", b+"?metadataConfiguration", `<MetadataConfiguration><AnnotationTableConfiguration><ConfigurationState>ENABLED</ConfigurationState></AnnotationTableConfiguration></MetadataConfiguration>`)
	if st < 400 {
		t.Errorf("annotation table enabled without a role: %d %s", st, body)
	}
	st, body, _ = call(t, "DELETE", b+"?metadataConfiguration", "")
	want(t, "delete", st, body, "", 204)
	st, body, _ = call(t, "GET", b+"?metadataConfiguration", "")
	want(t, "get after delete", st, body, "<Code>MetadataConfigurationNotFound</Code>", 404)
}

// Object annotations: put, get with the right checksum, list, delete, and the name rules.
func TestAnnotations(t *testing.T) {
	s := pogi.Start(t)
	b := s.URL + "/abk"
	call(t, "PUT", b, "")
	call(t, "PUT", b+"/k", "data")
	st, body, h := call(t, "PUT", b+"/k?annotation&annotationName=note", "hello", "x-amz-checksum-algorithm", "SHA256")
	want(t, "put", st, body, "PutObjectAnnotationOutput", 200)
	if h.Get("x-amz-checksum-sha256") == "" {
		t.Errorf("no SHA256 checksum header: %v", h)
	}
	st, body, _ = call(t, "GET", b+"/k?annotation&annotationName=note", "")
	want(t, "get", st, body, "hello", 200)
	st, body, _ = call(t, "GET", b+"/k?annotation", "")
	want(t, "list", st, body, "note", 200)
	st, body, _ = call(t, "PUT", b+"/k?annotation&annotationName=aws-x", "no")
	want(t, "reserved name", st, body, "<Code>InvalidAnnotation</Code>", 400)
	st, body, _ = call(t, "DELETE", b+"/k?annotation&annotationName=note", "")
	if st >= 300 {
		t.Errorf("delete: %d %s", st, body)
	}
	st, body, _ = call(t, "GET", b+"/k?annotation&annotationName=note", "")
	want(t, "get after delete", st, body, "<Code>NoSuchAnnotation</Code>", 404)
}

// Error answers carry the extra elements S3 adds and a HostId that matches x-amz-id-2.
func TestErrorExtras(t *testing.T) {
	s := pogi.Start(t)
	call(t, "PUT", s.URL+"/ebk", "")
	st, body, h := call(t, "GET", s.URL+"/ebk?list-type=2&max-keys=-1", "")
	want(t, "bad max-keys", st, body, "<ArgumentName>maxKeys</ArgumentName>", 400)
	if !strings.Contains(body, "<ArgumentValue>-1</ArgumentValue>") {
		t.Errorf("no ArgumentValue: %s", body)
	}
	if id := h.Get("x-amz-id-2"); id == "" || !strings.Contains(body, "<HostId>"+id+"</HostId>") {
		t.Errorf("HostId does not match x-amz-id-2 %q: %s", id, body)
	}
	st, body, _ = call(t, "GET", s.URL+"/ebk/nokey", "")
	want(t, "missing key", st, body, "<Key>nokey</Key>", 404)
}

var _ = awstest.Config
