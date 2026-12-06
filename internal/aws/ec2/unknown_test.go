package ec2_test

import (
	"io"
	"net/http"
	"strings"
	"testing"

	ec2svc "github.com/nrndev/pogi/internal/aws/ec2"
	"github.com/nrndev/pogi/internal/awstest"
	"github.com/nrndev/pogi/internal/core"
)

// An action pogi lacks says so, rather than AWS's "not valid for this web service", which reads as "no such action".
func TestUnknownActionSaysNotImplemented(t *testing.T) {
	_, url := core.ServeTest(t, func(h *core.Hub) core.Service { return ec2svc.New(h) })
	req, _ := http.NewRequest(http.MethodPost, url+"/", strings.NewReader("Action=DescribePogiWidgets&Version=2016-11-15"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	awstest.Sign(t, req, "ec2")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 400 || !strings.Contains(string(b), "<Code>InvalidAction</Code>") || !strings.Contains(string(b), "pogi does not implement ec2.DescribePogiWidgets") {
		t.Fatalf("%d %s", resp.StatusCode, b)
	}
}
