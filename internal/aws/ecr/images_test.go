package ecr

import (
	"strings"
	"testing"
)

func TestPolicyDoc(t *testing.T) {
	s := &Service{hub: nil}
	// no hub: roleExists must not be reached for a service principal
	in := `{"Version":"2012-10-17","Statement":[{"Sid":"A","Effect":"Allow","Principal":{"AWS":"123456789012"},"Action":["ecr:BatchGetImage","ecr:ListImages"]},{"Effect":"Deny","Principal":{"Service":["x.amazonaws.com"]},"Action":["ecr:*"]}]}`
	want := "{\n  \"Version\" : \"2012-10-17\",\n  \"Statement\" : [ {\n    \"Sid\" : \"A\",\n    \"Effect\" : \"Allow\",\n    \"Principal\" : {\n      \"AWS\" : \"arn:aws:iam::123456789012:root\"\n    },\n    \"Action\" : [ \"ecr:BatchGetImage\", \"ecr:ListImages\" ]\n  }, {\n    \"Effect\" : \"Deny\",\n    \"Principal\" : {\n      \"Service\" : \"x.amazonaws.com\"\n    },\n    \"Action\" : \"ecr:*\"\n  } ]\n}"
	got, err := s.policyDoc(in, false)
	if err != nil || got != want {
		t.Fatalf("policyDoc = %q, %v", got, err)
	}
	for name, bad := range map[string]string{
		"resource in a repository policy": `{"Statement":[{"Effect":"Allow","Principal":"*","Action":"ecr:*","Resource":"*"}]}`,
		"effect":                          `{"Statement":[{"Effect":"Maybe","Principal":"*","Action":"ecr:*"}]}`,
		"not json":                        `{`,
	} {
		if _, err := s.policyDoc(bad, false); err == nil || !strings.Contains(err.Error(), "Invalid repository policy provided") {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	if _, err := s.policyDoc(`{"Statement":[{"Effect":"Allow","Principal":"*","Action":"ecr:*"}]}`, true); err == nil || !strings.Contains(err.Error(), "Invalid registry policy provided") {
		t.Errorf("registry policy without Resource: err = %v", err)
	}
}

func TestLifecycleDoc(t *testing.T) {
	ok := `{"rules":[{"action":{"type":"expire"},"selection":{"countNumber":5,"countType":"imageCountMoreThan","tagStatus":"any"},"rulePriority":1,"description":"d"}]}`
	want := `{"rules":[{"rulePriority":1,"description":"d","selection":{"tagStatus":"any","countType":"imageCountMoreThan","countNumber":5},"action":{"type":"expire"}}]}`
	if got, err := lifecycleDoc(ok); err != nil || got != want {
		t.Fatalf("lifecycleDoc = %q, %v", got, err)
	}
	for text, why := range map[string]string{
		`not json`: "Could not map policyString",
		`{"rules":[{"rulePriority":1,"selection":{"tagStatus":"any","countType":"imageCountMoreThan","countNumber":0},"action":{"type":"expire"}}]}`:    "(minimum: 1, found: 0)",
		`{"rules":[{"rulePriority":1,"selection":{"tagStatus":"tagged","countType":"imageCountMoreThan","countNumber":2},"action":{"type":"expire"}}]}`: "Must specify tagPrefixList or tagPatternList",
		`{"rules":[{"rulePriority":1,"selection":{"tagStatus":"any","countType":"nope","countNumber":2},"action":{"type":"expire"}}]}`:                  "matched 0 out of 4",
	} {
		if _, err := lifecycleDoc(text); err == nil || !strings.Contains(err.Error(), why) {
			t.Errorf("%.40s: err = %v, want %q", text, err, why)
		}
	}
}

func TestPageOf(t *testing.T) {
	all := []int{1, 2, 3, 4, 5}
	page, next, err := pageOf(all, 2, "", 1000)
	if err != nil || len(page) != 2 || next == "" {
		t.Fatalf("first page = %v %q %v", page, next, err)
	}
	page, next, err = pageOf(all, 10, next, 1000)
	if err != nil || len(page) != 3 || next != "" {
		t.Fatalf("rest = %v %q %v", page, next, err)
	}
	if _, _, err = pageOf(all, 1001, "", 1000); err == nil || !strings.Contains(err.Error(), "less than or equal to 1000") {
		t.Errorf("max too big: %v", err)
	}
	if _, _, err = pageOf(all, 0, "garbage", 1000); err == nil {
		t.Errorf("bad token accepted")
	}
}
