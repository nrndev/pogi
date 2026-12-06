package iam_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/nrndev/pogi"
	"github.com/nrndev/pogi/internal/gcp/gapi"
	giam "github.com/nrndev/pogi/internal/gcp/iam"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestUserDirectory(t *testing.T) {
	s := pogi.Start(t, pogi.Config{Services: []string{"gcpiam", "resourcemanager"}})
	svc := s.Hub.Service("gcpiam").(*giam.Service)
	if err := svc.CreateUser("Alice@Example.com"); err != nil {
		t.Fatal(err)
	}
	if err := svc.CreateUser("alice@example.com"); status.Code(err) != codes.AlreadyExists {
		t.Errorf("added twice: %v", err)
	}
	if err := svc.EnsureUser("alice@example.com"); err != nil {
		t.Errorf("ensure: %v", err)
	}
	for _, bad := range []string{"", "alice", "Alice <a@example.com>", "a@b@c", "x@p.iam.gserviceaccount.com", "user@example.com"} {
		if err := svc.CreateUser(bad); status.Code(err) != codes.InvalidArgument {
			t.Errorf("%q: %v", bad, err)
		}
	}
	// saved and loaded again (--persist, snapshots)
	b, _ := svc.Save()
	svc.Reset()
	if len(svc.Users()) != 0 {
		t.Fatal("reset kept users")
	}
	if svc.Load(b); strings.Join(svc.Users(), ",") != "alice@example.com" {
		t.Fatalf("after load: %v", svc.Users())
	}
	if err := svc.DeleteUser("alice@example.com"); err != nil || status.Code(svc.DeleteUser("alice@example.com")) != codes.NotFound {
		t.Errorf("delete")
	}
}

// A user's token is checked as user:EMAIL, and a binding with a condition counts while the condition holds.
func TestUserAndConditions(t *testing.T) {
	s := pogi.Start(t, pogi.Config{Services: []string{"gcpiam", "resourcemanager", "pubsub"}, IAM: "strict"})
	svc := s.Hub.Service("gcpiam").(*giam.Service)
	svc.CreateUser("alice@example.com")
	tok := gapi.AccessToken("alice@example.com", "", time.Hour)
	call(t, s, "PUT", "/v1/projects/pogi/topics/orders", "", "")
	const get = "/v1/projects/pogi/topics/orders"
	if code, _ := call(t, s, "GET", get, tok, ""); code != 403 {
		t.Fatalf("no binding: %d", code)
	}
	bind := func(cond string) (int, string) {
		return call(t, s, "POST", "/v1/projects/pogi:setIamPolicy", "", `{"policy":{"version":3,"bindings":[{"role":"roles/pubsub.viewer","members":["user:alice@example.com"],"condition":{"title":"c","expression":`+quote(cond)+`}}]}}`)
	}
	future := `request.time < timestamp("2099-01-01T00:00:00Z") && resource.name.startsWith("projects/pogi/topics/or")`
	if code, b := bind(future); code != 200 || !strings.Contains(b, "condition") {
		t.Fatalf("set: %d %s", code, b)
	}
	if code, b := call(t, s, "GET", get, tok, ""); code != 200 {
		t.Fatalf("condition holds: %d %s", code, b)
	}
	// the same binding, on a time that has passed, or a resource it does not name
	for _, c := range []string{`request.time < timestamp("2020-01-01T00:00:00Z")`, `resource.name.startsWith("projects/pogi/topics/other")`, `resource.type == "storage.googleapis.com/Bucket"`} {
		bind(c)
		if code, _ := call(t, s, "GET", get, tok, ""); code != 403 {
			t.Errorf("%s: %d", c, code)
		}
	}
	bind(`resource.type == "pubsub.googleapis.com/Topic" && resource.service == "pubsub.googleapis.com"`)
	if code, b := call(t, s, "GET", get, tok, ""); code != 200 {
		t.Errorf("type and service: %d %s", code, b)
	}
	// refused when set, naming the part pogi does not support
	if code, b := bind(`resource.name.matches("a.*")`); code != 400 || !strings.Contains(b, "matches") || !strings.Contains(b, "INVALID_ARGUMENT") {
		t.Errorf("unsupported: %d %s", code, b)
	}
	if code, b := call(t, s, "POST", "/v1/projects/pogi:setIamPolicy", "", `{"policy":{"version":1,"bindings":[{"role":"roles/pubsub.viewer","members":["user:a@example.com"],"condition":{"expression":"true"}}]}}`); code != 400 || !strings.Contains(b, "version 3") {
		t.Errorf("version: %d %s", code, b)
	}
	// a refused policy changed nothing: the last good binding still applies
	if code, _ := call(t, s, "GET", get, tok, ""); code != 200 {
		t.Errorf("after a refused policy: %d", code)
	}

	// the simulation says the same, with the binding
	d, err := svc.Simulate(context.Background(), "user:alice@example.com", "pubsub.topics.get", "projects/pogi/topics/orders", time.Time{})
	if err != nil || !d.Allowed || d.Role != "roles/pubsub.viewer" || d.Resource != "projects/pogi" || !strings.Contains(d.Condition, "resource.service") {
		t.Errorf("simulate: %+v %v", d, err)
	}
	if d, _ = svc.Simulate(context.Background(), "user:bob@example.com", "pubsub.topics.get", "projects/pogi/topics/orders", time.Time{}); d.Allowed || d.Reason == "" {
		t.Errorf("simulate bob: %+v", d)
	}
	for _, c := range [][3]string{{"user:alice@example.com", "nope.things.get", "projects/pogi"}, {"user:alice@example.com", "pubsub.topics.get", "orders"}, {"alice", "pubsub.topics.get", "projects/pogi"}} {
		if _, err := svc.Simulate(context.Background(), c[0], c[1], c[2], time.Time{}); status.Code(err) != codes.InvalidArgument {
			t.Errorf("%v: %v", c, err)
		}
	}
}

func quote(s string) string { return `"` + strings.ReplaceAll(s, `"`, `\"`) + `"` }
