package main

import (
	"errors"
	"flag"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/nrndev/pogi"
	"github.com/nrndev/pogi/internal/gcp/gapi"
	giam "github.com/nrndev/pogi/internal/gcp/iam"
)

func TestIAMCommand(t *testing.T) {
	srv := pogi.Start(t)
	if err := srv.Hub.Service("gcpiam").(*giam.Service).CreateUser("alice@example.com"); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) (string, error) {
		var err error
		out := stdout(t, func() error { err = iamCmd(append([]string{"--endpoint", srv.URL}, args...)); return nil })
		return out, err
	}
	if out, err := run("mode", "soft"); err != nil || !strings.Contains(out, "now soft") {
		t.Fatalf("set mode: %v %q", err, out)
	}
	if out, err := run("accounts"); err == nil {
		t.Fatalf("unknown command: %q", out)
	}
	if out, err := run("mode"); err != nil || !strings.Contains(out, "default mode: soft") {
		t.Fatalf("mode: %v %q", err, out)
	}
	if out, err := run("ls", "--cloud", "gcp"); err != nil || !strings.Contains(out, "user:alice@example.com") {
		t.Fatalf("ls: %v\n%s", err, out)
	}
	if out, err := run("access", "alice@example.com", "--cloud", "gcp"); err != nil || !strings.Contains(out, "KIND") {
		t.Fatalf("access: %v\n%s", err, out)
	}
	out, err := run("simulate", "user:alice@example.com", "pubsub.topics.get", "projects/pogi/topics/orders", "--cloud", "gcp", "--context", "time=2030-01-01T00:00:00Z")
	if err != nil || !strings.HasPrefix(out, "denied: ") {
		t.Fatalf("simulate: %v %q", err, out)
	}
	// a call as alice, so there is something to log and record
	req, _ := http.NewRequest("GET", srv.URL+"/v1/projects/pogi/topics", nil)
	req.Header.Set("Authorization", "Bearer "+gapi.AccessToken("alice@example.com", "", time.Hour))
	if res, err := http.DefaultClient.Do(req); err != nil {
		t.Fatal(err)
	} else {
		res.Body.Close()
	}
	if out, err := run("decisions", "--cloud", "gcp", "--limit", "5"); err != nil || !strings.Contains(out, "deny") {
		t.Fatalf("decisions: %v\n%s", err, out)
	}
	if out, err := run("policy", "user:alice@example.com", "--cloud", "gcp", "--json"); err != nil || !strings.Contains(out, `"policy"`) {
		t.Fatalf("policy: %v\n%s", err, out)
	}
	for _, c := range []struct {
		args []string
		msg  string
		use  bool
	}{
		{[]string{"mode", "loud"}, "mode", false},
		{[]string{"simulate", "x"}, "usage:", true},
		{[]string{"simulate", "x", "a", "--cloud", "gcp", "--context", "novalue"}, "key=value", true},
		{[]string{"ls", "--limit", "3"}, "does not work with it", true},
		{[]string{"decisions", "--limit", "0"}, "limit", false},
		{[]string{"access", "x"}, "cloud is required", false},
		{[]string{}, "say what to do", true},
	} {
		_, err := run(c.args...)
		if err == nil || !strings.Contains(err.Error(), c.msg) || errors.As(err, new(usageError)) != c.use {
			t.Errorf("%v: %v (want %q, usage error %v)", c.args, err, c.msg, c.use)
		}
	}
	if err := iamCmd([]string{"-h"}); !errors.Is(err, flag.ErrHelp) {
		t.Errorf("-h: %v", err)
	}
}
