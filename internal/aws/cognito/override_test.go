package cognito

import (
	"encoding/json"
	"reflect"
	"testing"
)

func applyReply(t *testing.T, version, reply string, id, access map[string]any) error {
	t.Helper()
	var o override
	if err := json.Unmarshal([]byte(reply), &o); err != nil {
		t.Fatal(err)
	}
	return o.apply(version, "client1", id, access)
}

// A V1 event reads only claimsOverrideDetails, as strings; a V2 event reads only claimsAndScopeOverrideDetails.
func TestPreTokenVersions(t *testing.T) {
	v1 := `{"claimsOverrideDetails":{"claimsToAddOrOverride":{"shade":7,"cognito:x":"no"}},
		"claimsAndScopeOverrideDetails":{"accessTokenGeneration":{"claimsToAddOrOverride":{"hue":"red"}}}}`
	id, access := map[string]any{}, map[string]any{}
	if err := applyReply(t, "1", v1, id, access); err != nil || !reflect.DeepEqual(id, map[string]any{"shade": "7"}) || len(access) != 0 {
		t.Fatalf("V1: %v %v %v", err, id, access)
	}
	id, access = map[string]any{}, map[string]any{}
	if err := applyReply(t, "2", v1, id, access); err != nil || len(id) != 0 || access["hue"] != "red" {
		t.Fatalf("V2: %v %v %v", err, id, access)
	}
	if err := applyReply(t, "1", `{"claimsOverrideDetails":{"claimsToAddOrOverride":{"shade":{"a":1}}}}`, map[string]any{}, map[string]any{}); err == nil {
		t.Fatal("an object claim on a V1 event was accepted")
	}
}

// An override beats a suppress, cognito: claims are never added, suppressing the groups drops the roles, an aud
// is taken only if it is the client, and a scope with a space is left out.
func TestPreTokenClaimRules(t *testing.T) {
	id := map[string]any{"cognito:groups": []string{"g"}, "cognito:roles": []string{"r"}, "cognito:preferred_role": "r", "email": "a@b"}
	access := map[string]any{"scope": "openid"}
	reply := `{"claimsAndScopeOverrideDetails":{
		"idTokenGeneration":{"claimsToAddOrOverride":{"email":"new@b","cognito:groups":["x"]},"claimsToSuppress":["email","cognito:groups"]},
		"accessTokenGeneration":{"claimsToAddOrOverride":{"aud":"client1"},"scopesToAdd":["a b","a.b"]}}}`
	if err := applyReply(t, "2", reply, id, access); err != nil {
		t.Fatal(err)
	}
	if id["email"] != "new@b" || id["cognito:groups"] != nil || id["cognito:roles"] != nil || id["cognito:preferred_role"] != nil {
		t.Errorf("id token = %v", id)
	}
	if access["aud"] != "client1" || access["scope"] != "openid a.b" {
		t.Errorf("access token = %v", access)
	}
	if err := applyReply(t, "2", `{"claimsAndScopeOverrideDetails":{"accessTokenGeneration":{"claimsToAddOrOverride":{"aud":"other"}}}}`, id, access); err != nil || access["aud"] != "client1" {
		t.Errorf("a foreign aud changed the token: %v %v", err, access)
	}
}

// An empty groupOverrideDetails takes every group claim away, a null one leaves them.
func TestPreTokenGroupOverride(t *testing.T) {
	mk := func() map[string]any {
		return map[string]any{"cognito:groups": []string{"g"}, "cognito:roles": []string{"r"}, "cognito:preferred_role": "r"}
	}
	id := mk()
	applyReply(t, "2", `{"claimsAndScopeOverrideDetails":{"groupOverrideDetails":{}}}`, id, map[string]any{})
	if len(id) != 0 {
		t.Errorf("empty override left %v", id)
	}
	id = mk()
	applyReply(t, "2", `{"claimsAndScopeOverrideDetails":{"groupOverrideDetails":null}}`, id, map[string]any{})
	if len(id) != 3 {
		t.Errorf("null override changed %v", id)
	}
}

// Two groups tied at the lowest precedence with different roles leave no preferred role.
func TestPreferredRoleTie(t *testing.T) {
	one, two := 1, 2
	_, roles, pref := groupClaims([]*Group{{GroupName: "a", RoleArn: "r1", Precedence: &one}, {GroupName: "b", RoleArn: "r2", Precedence: &one}})
	if len(roles) != 2 || pref != nil {
		t.Errorf("tie: %v %v", roles, pref)
	}
	_, _, pref = groupClaims([]*Group{{GroupName: "a", RoleArn: "r1", Precedence: &one}, {GroupName: "b", RoleArn: "r2", Precedence: &two}})
	if pref != "r1" {
		t.Errorf("no tie: %v", pref)
	}
}
