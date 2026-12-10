package ssm

import (
	"strings"
	"testing"
)

func TestCheckAddTags(t *testing.T) {
	ok := []tag{{"env", "prod"}, {"a b", "x=y"}}
	if err := checkAddTags("Parameter", ok); err != nil {
		t.Fatal(err)
	}
	if checkAddTags("Bucket", ok) == nil {
		t.Error("resource type outside the enum accepted")
	}
	bad := checkAddTags("Parameter", []tag{{"ok", "1"}, {"bad#", "x"}, {"", "y"}})
	if bad == nil || !strings.HasPrefix(bad.Error(), "ValidationException: 2 validation errors detected") ||
		!strings.Contains(bad.Error(), "tags.2.member.key") || !strings.Contains(bad.Error(), "tags.3.member.key") {
		t.Errorf("got %v", bad)
	}
	if checkAddTags("Parameter", []tag{{"k", strings.Repeat("v", 257)}}) == nil {
		t.Error("257-character value accepted")
	}
}

func TestCheckInfoFilterRules(t *testing.T) {
	s := &Service{}
	s.Reset()
	req := func(keys ...string) filterReq {
		r := filterReq{NewName: "filtersWithOperator", Inventory: true}
		for _, k := range keys {
			k := k
			r.New = append(r.New, rawFilter{Key: &k, Values: []string{"v"}})
		}
		return r
	}
	if _, err := s.checkInfoFilters(nil, req("tag:a", "tag:b", "tag:c", "tag:d", "tag:e")); err != nil {
		t.Errorf("five tag filters refused: %v", err)
	}
	if _, err := s.checkInfoFilters(nil, req("tag:a", "tag:b", "tag:c", "tag:d", "tag:e", "tag:f")); err == nil || !strings.Contains(err.Error(), "tag keys was 6") {
		t.Errorf("six tag filters: %v", err)
	}
	if _, err := s.checkInfoFilters(nil, req("tag:a", "PingStatus")); err == nil || !strings.Contains(err.Error(), "Cannot mix") {
		t.Errorf("tag mixed with another filter: %v", err)
	}
}

func TestConvertDocYAML(t *testing.T) {
	in := `{"schemaVersion":"2.2","description":"d","mainSteps":[{"action":"aws:runShellScript","name":"run","inputs":{"runCommand":["echo hello"]}}]}`
	want := "---\nschemaVersion: \"2.2\"\ndescription: \"d\"\nmainSteps:\n- action: \"aws:runShellScript\"\n  name: \"run\"\n  inputs:\n    runCommand:\n    - \"echo hello\"\n"
	got, err := convertDoc(in, "YAML")
	if err != nil || got != want {
		t.Fatalf("got %q, %v", got, err)
	}
	if j, err := convertDoc("retries: 3\n", "JSON"); err != nil || !strings.Contains(j, `"retries": 3`) {
		t.Fatalf("got %q, %v", j, err)
	}
}
