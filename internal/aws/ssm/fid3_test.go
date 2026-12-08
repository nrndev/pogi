package ssm

import (
	"strings"
	"testing"
)

func TestNormPolicy(t *testing.T) {
	got, ok := normPolicy(`{"Version":"2012-10-17","Statement":[{"Sid":"s","Effect":"Allow","Principal":{"AWS":"123456789012"},"Action":["ssm:GetParameter"],"Resource":"*"}]}`)
	want := `{"Version":"2012-10-17","Statement":[{"Sid":"s","Effect":"Allow","Principal":{"AWS":"arn:aws:iam::123456789012:root"},"Action":"ssm:GetParameter","Resource":"*"}]}`
	if !ok || got != want {
		t.Fatalf("got %q, %v", got, ok)
	}
	if _, ok := normPolicy(`{not json`); ok {
		t.Fatal("malformed policy accepted")
	}
}

func TestCompMatch(t *testing.T) {
	cs := &compSet{Type: "Custom:Probe"}
	f := func(typ, v string) bool {
		return compMatch(cs, []struct {
			Key, Type string
			Values    []string
		}{{"ComplianceType", typ, []string{v}}})
	}
	if !f("EQUAL", "Custom:Probe") || f("NOT_EQUAL", "Custom:Probe") || !f("BeginWith", "Custom:") || f("EQUAL", "Custom:Other") {
		t.Fatal("ComplianceType filter wrong")
	}
}

func TestSyncNotFoundWithoutMessage(t *testing.T) {
	if e := syncNotFound("x", "", false); strings.Contains(e.Error(), "does not exists") {
		t.Fatalf("summary calls must not carry a message: %v", e)
	}
}

func TestConnectorPatterns(t *testing.T) {
	if !connRoleRe.MatchString("arn:aws:iam::123456789012:role/a/b-c") || connRoleRe.MatchString("arn:aws:s3:::x") || connRoleRe.MatchString("arn:aws:iam::123456789012:role/a b") {
		t.Fatal("role arn pattern wrong")
	}
	if connIDRe.MatchString("5E2F8A41-7b3c-4d9e-a0f1-2c6b8d4e0a93") || !connIDRe.MatchString("5e2f8a41-7b3c-4d9e-a0f1-2c6b8d4e0a93") {
		t.Fatal("connector id must be lower-case hex")
	}
}

func TestPolicyAndSettingID(t *testing.T) {
	if checkPolicy("Expiration", []byte(`{"Attributes":{"Timestamp":"tomorrow"}}`)) == nil {
		t.Error("bad timestamp accepted")
	}
	if checkPolicy("NoChangeNotification", []byte(`{"Attributes":{"Unit":"Weeks"}}`)) == nil {
		t.Error("bad unit accepted")
	}
	if err := checkPolicy("Expiration", []byte(`{"Attributes":{"Timestamp":"2030-01-02T03:04:05Z"}}`)); err != nil {
		t.Error(err)
	}
	if got := settingID("arn:aws:ssm:us-east-1:111122223333:servicesetting/ssm/opsinsights/opscenter"); got != "/ssm/opsinsights/opscenter" {
		t.Error(got)
	}
	if !intRe.MatchString("-12") || intRe.MatchString("007") || intRe.MatchString("+1") {
		t.Error("integer pattern")
	}
}
