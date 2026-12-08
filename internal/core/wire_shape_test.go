package core

import (
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// shapeSvc answers every path in a way a test picks.
type shapeSvc struct {
	cloud string
	fn    http.HandlerFunc
}

func (s shapeSvc) Info() Info {
	return Info{Name: "shape", Cloud: s.cloud, Protocol: "rest-json", Match: func(r *http.Request) bool { return strings.HasPrefix(r.URL.Path, "/shape") }}
}
func (s shapeSvc) ServeHTTP(w http.ResponseWriter, r *http.Request) { s.fn(w, r) }

var uuidRE = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

func TestAWSAnswerShape(t *testing.T) {
	big := strings.Repeat("x", 100<<10) // over Go's 2 KB buffer: would be chunked
	h := NewHub(Config{DataDir: t.TempDir()}, nil)
	h.Register(shapeSvc{AWS, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("x-seen-id", C(r).RequestID)
		switch r.URL.Path {
		case "/shape/big":
			io.WriteString(w, big)
		case "/shape/empty":
			w.WriteHeader(http.StatusNoContent)
		case "/shape/stream":
			io.WriteString(w, "a")
			w.(http.Flusher).Flush()
			io.WriteString(w, "b")
		}
	}})
	base := Listen(t, h)
	get := func(path, method string) *http.Response {
		req, _ := http.NewRequest(method, base+path, nil)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, res.Body)
		res.Body.Close()
		return res
	}
	res := get("/shape/big", "GET")
	if res.ContentLength != int64(len(big)) {
		t.Errorf("big answer: content-length %d, want %d", res.ContentLength, len(big))
	}
	if id := res.Header.Get("x-seen-id"); !uuidRE.MatchString(id) {
		t.Errorf("request ID %q is not a UUID", id)
	}
	res = get("/shape/empty", "GET")
	if res.StatusCode != 204 || res.Header.Get("Content-Length") != "" || res.Header.Get("Content-Type") != "application/json" {
		t.Errorf("204: status %d, length %q, type %q", res.StatusCode, res.Header.Get("Content-Length"), res.Header.Get("Content-Type"))
	}
	if res = get("/shape/stream", "GET"); res.ContentLength != -1 {
		t.Errorf("a flushed answer must stream, got content-length %d", res.ContentLength)
	}
	if res = get("/shape/big", "HEAD"); res.Header.Get("Content-Length") != "" && res.Header.Get("Content-Length") != strconv.Itoa(len(big)) {
		t.Errorf("HEAD: content-length %q", res.Header.Get("Content-Length"))
	}
}

func TestS3RequestIDShape(t *testing.T) {
	if id := AWSRequestID("s3"); !regexp.MustCompile(`^[0-9A-F]{16}$`).MatchString(id) {
		t.Errorf("S3 request ID %q", id)
	}
}

func TestJSONErrorMessageKey(t *testing.T) {
	for _, tc := range []struct{ service, code, key string }{
		{"ssm", "ValidationException", "message"}, // no entry: the default
		{"glue", "EntityNotFoundException", "Message"},
		{"glue", "ValidationException", "message"},
		{"dynamodb", "AccessDeniedException", "Message"},
		{"nosuchservice", "X", "message"},
	} {
		if k := JSONMessageKey(tc.service, tc.code); k != tc.key {
			t.Errorf("%s/%s: key %q, want %q", tc.service, tc.code, k, tc.key)
		}
		rec := httptest.NewRecorder()
		WriteJSONError(rec, &Ctx{Service: tc.service, RequestID: "r"}, "1.1", Errorf(400, tc.code, "bad"))
		if !strings.Contains(rec.Body.String(), `"`+tc.key+`":"bad"`) {
			t.Errorf("%s/%s: body %s", tc.service, tc.code, rec.Body)
		}
	}
}

func TestQueryErrorHeader(t *testing.T) {
	p := &RPC{QueryCodes: map[string]string{"A": "B;Sender"}}
	for code, want := range map[string]string{"A": "B;Sender", "Other": "Other;Sender"} {
		if got := p.queryError(Errorf(400, code, "x")); got != want {
			t.Errorf("%s: %q, want %q", code, got, want)
		}
	}
	if got := p.queryError(Errorf(500, "Boom", "x")); got != "Boom;Receiver" {
		t.Errorf("5xx: %q", got)
	}
	if got := (&RPC{}).queryError(Errorf(400, "A", "x")); got != "" {
		t.Errorf("a service without QueryCodes sends %q", got)
	}
}
