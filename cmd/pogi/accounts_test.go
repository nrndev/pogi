package main

import (
	"errors"
	"flag"
	"strings"
	"testing"

	"github.com/nrndev/pogi"
)

func TestAccountsCommand(t *testing.T) {
	srv := pogi.Start(t)
	run := func(args ...string) (string, error) {
		var err error
		out := stdout(t, func() error { err = accountsCmd(append([]string{"--endpoint", srv.URL}, args...)); return nil })
		return out, err
	}
	out, err := run("create", "aws", "dev")
	if err != nil || !strings.Contains(out, "created aws ") || !strings.Contains(out, "(dev)") || !strings.Contains(out, "made one first") {
		t.Fatalf("create: %v %q", err, out)
	}
	if out, err = run("create", "gcp", "Shop Backend", "--iam", "strict"); err != nil || !strings.Contains(out, "created gcp shop-backend (Shop Backend)") {
		t.Fatalf("create gcp: %v %q", err, out)
	}
	out, err = run("ls", "--cloud", "gcp")
	if err != nil || !strings.Contains(out, "shop-backend") || !strings.Contains(out, "Shop Backend") || !strings.Contains(out, "strict") || strings.Contains(out, "aws") {
		t.Fatalf("ls: %v\n%s", err, out)
	}
	if out, err = run("ls"); err != nil || !strings.Contains(out, "default (off)") || !strings.Contains(out, "000000000000") {
		t.Fatalf("ls all: %v\n%s", err, out)
	}
	if out, err = run("set", "shop-backend", "--name", "Shop", "--iam", "default"); err != nil || !strings.Contains(out, `name "Shop"`) || !strings.Contains(out, "IAM default (off)") {
		t.Fatalf("set: %v %q", err, out)
	}
	if out, err = run("rm", "shop-backend"); err != nil || !strings.Contains(out, "closed gcp shop-backend") {
		t.Fatalf("rm: %v %q", err, out)
	}
	if out, err = run("reopen", "shop-backend"); err != nil || !strings.Contains(out, "reopened") {
		t.Fatalf("reopen: %v %q", err, out)
	}
	// The API's message is the error, and a usage mistake is a usage error.
	for _, c := range []struct {
		args []string
		msg  string
		use  bool
	}{
		{[]string{"rm", "pogi"}, "default project", false},
		{[]string{"rm", "999999999999"}, "no account", false},
		{[]string{"create", "aws", "dev"}, "already named", false},
		{[]string{"create", "aws", "x", "--id", "12"}, "12-digit", false},
		{[]string{"set", "pogi"}, "give --name", true},
		{[]string{"set", "pogi", "--iam", "maybe"}, "iam must be", false},
		{[]string{"set"}, "usage:", true},
		{[]string{"ls", "--id", "x"}, "does not work with it", true},
		{[]string{"frobnicate"}, "unknown command", true},
	} {
		_, err := run(c.args...)
		if err == nil || !strings.Contains(err.Error(), c.msg) || errors.As(err, new(usageError)) != c.use {
			t.Errorf("%v: %v (want %q, usage error %v)", c.args, err, c.msg, c.use)
		}
	}
	if err := accountsCmd([]string{"-h"}); !errors.Is(err, flag.ErrHelp) {
		t.Errorf("-h: %v", err)
	}
}

func TestEnvAccount(t *testing.T) {
	t.Setenv("HOME", t.TempDir()) // pogi env writes gcloud's token file under HOME
	srv := pogi.Start(t)
	if err := accountsCmd([]string{"--endpoint", srv.URL, "create", "aws", "dev", "--id", "123456789012"}); err != nil {
		t.Fatal(err)
	}
	var err error
	out := stdout(t, func() error { err = env([]string{"--endpoint", srv.URL, "--account", "123456789012"}); return nil })
	if err != nil || !strings.Contains(out, `export AWS_ACCESS_KEY_ID="123456789012"`) || strings.Index(out, `AWS_ACCESS_KEY_ID="test"`) > strings.Index(out, `AWS_ACCESS_KEY_ID="123456789012"`) {
		t.Fatalf("env --account: %v\n%s", err, out)
	}
	if err := env([]string{"--endpoint", srv.URL, "--as", "user:x"}); err == nil || !errors.As(err, new(usageError)) {
		t.Errorf("--as without --account: %v", err)
	}
	if err := env([]string{"--endpoint", srv.URL, "--account", "123456789012", "--as", "user:nobody"}); err == nil || !strings.Contains(err.Error(), "cannot be found") {
		t.Errorf("an identity that does not exist: %v", err)
	}
}
