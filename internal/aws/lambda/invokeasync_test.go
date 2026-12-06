package lambda_test

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/nrndev/pogi/internal/awstest"
)

// InvokeAsync reaches Lambda with or without the trailing slash: the aws CLI sends
// /2014-11-13/functions/{name}/invoke-async, the Go SDK .../invoke-async/. Neither gets a redirect.
func TestInvokeAsyncReachesLambda(t *testing.T) {
	_, _, url := setup(t)
	noRedirect := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for _, path := range []string{"/2014-11-13/functions/nosuch/invoke-async", "/2014-11-13/functions/nosuch/invoke-async/"} {
		req, _ := http.NewRequest(http.MethodPost, url+path, strings.NewReader(`{}`))
		awstest.Sign(t, req, "lambda")
		resp, err := noRedirect.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 404 || !strings.Contains(string(b), "ResourceNotFoundException") {
			t.Errorf("%s: %d %s %s", path, resp.StatusCode, resp.Header.Get("Location"), b)
		}
	}
}
