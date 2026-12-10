package cognito_test

import (
	"fmt"
	"testing"
)

func attrOf(out M, name string) any {
	list, _ := out["UserAttributes"].([]any)
	for _, x := range list {
		if m, _ := x.(map[string]any); m["Name"] == name {
			return m["Value"]
		}
	}
	return nil
}

// SignUp adds email_verified=false; AdminCreateUser adds nothing. A case-insensitive pool keeps names in
// lower case and group lookups still find the user.
func TestVerifiedFlagAndLowerCaseGroups(t *testing.T) {
	a, _ := setup(t)
	pool := a.pool(M{"UsernameConfiguration": M{"CaseSensitive": false}})
	id := str(a.client(M{"UserPoolId": pool, "ClientName": "app"}), "ClientId")
	a.must("SignUp", M{"ClientId": id, "Username": "Sue", "Password": "Passw0rd!", "UserAttributes": []M{{"Name": "email", "Value": "s@example.com"}}})
	a.must("AdminCreateUser", M{"UserPoolId": pool, "Username": "Bob", "MessageAction": "SUPPRESS", "UserAttributes": []M{{"Name": "email", "Value": "b@example.com"}}})
	sue := a.must("AdminGetUser", M{"UserPoolId": pool, "Username": "SUE"})
	bob := a.must("AdminGetUser", M{"UserPoolId": pool, "Username": "bob"})
	if attrOf(sue, "email_verified") != "false" || attrOf(bob, "email_verified") != nil || sue["Username"] != "sue" || bob["Username"] != "bob" {
		t.Fatalf("sue = %v, bob = %v", sue, bob)
	}
	a.must("CreateGroup", M{"UserPoolId": pool, "GroupName": "g"})
	a.must("AdminAddUserToGroup", M{"UserPoolId": pool, "Username": "Bob", "GroupName": "g"})
	in := a.must("ListUsersInGroup", M{"UserPoolId": pool, "GroupName": "g"})
	if n := len(in["Users"].([]any)); n != 1 {
		t.Fatalf("group members = %s", fmt.Sprint(in))
	}
}

// The code that set up a software token in an MFA_SETUP sign-in is accepted once more at the next sign-in.
func TestSetupCodeNotSpent(t *testing.T) {
	a, _ := setup(t)
	pool := a.pool(M{})
	a.must("SetUserPoolMfaConfig", M{"UserPoolId": pool, "MfaConfiguration": "ON", "SoftwareTokenMfaConfiguration": M{"Enabled": true}})
	id := str(a.client(M{"UserPoolId": pool, "ClientName": "app", "ExplicitAuthFlows": []string{"ALLOW_USER_PASSWORD_AUTH"}}), "ClientId")
	a.must("AdminCreateUser", M{"UserPoolId": pool, "Username": "gus", "MessageAction": "SUPPRESS"})
	a.must("AdminSetUserPassword", M{"UserPoolId": pool, "Username": "gus", "Password": "Passw0rd!", "Permanent": true})
	login := M{"AuthFlow": "USER_PASSWORD_AUTH", "ClientId": id, "AuthParameters": M{"USERNAME": "gus", "PASSWORD": "Passw0rd!"}}
	ch := a.must("InitiateAuth", login)
	if ch["ChallengeName"] != "MFA_SETUP" {
		t.Fatalf("challenge = %v", ch)
	}
	as := a.must("AssociateSoftwareToken", M{"Session": ch["Session"]})
	secret := str(as, "SecretCode")
	code := totpNow(secret)
	v := a.must("VerifySoftwareToken", M{"Session": as["Session"], "UserCode": code})
	a.must("RespondToAuthChallenge", M{"ClientId": id, "ChallengeName": "MFA_SETUP", "Session": v["Session"], "ChallengeResponses": M{"USERNAME": "gus"}})
	ch = a.must("InitiateAuth", login)
	if ch["ChallengeName"] != "SOFTWARE_TOKEN_MFA" {
		t.Fatalf("challenge = %v", ch)
	}
	a.must("RespondToAuthChallenge", M{"ClientId": id, "ChallengeName": "SOFTWARE_TOKEN_MFA", "Session": ch["Session"], "ChallengeResponses": M{"USERNAME": "gus", "SOFTWARE_TOKEN_MFA_CODE": code}})
}

// Threat protection with no tier named makes a PLUS pool; naming ESSENTIALS refuses it.
func TestThreatProtectionDefaultTier(t *testing.T) {
	a, _ := setup(t)
	out := a.must("CreateUserPool", M{"PoolName": "p", "UserPoolAddOns": M{"AdvancedSecurityMode": "ENFORCED"}})
	if str(out, "UserPool", "UserPoolTier") != "PLUS" {
		t.Fatalf("pool = %v", out)
	}
	a.fails("CreateUserPool", M{"PoolName": "q", "UserPoolTier": "ESSENTIALS", "UserPoolAddOns": M{"AdvancedSecurityMode": "ENFORCED"}}, "FeatureUnavailableInTierException")
}

// A client secret added right after creation has its own id, and deleting it twice fails the second time.
func TestClientSecretIdsUnique(t *testing.T) {
	a, _ := setup(t)
	pool := a.pool(M{})
	cl := str(a.client(M{"UserPoolId": pool, "ClientName": "c", "GenerateSecret": true}), "ClientId")
	id := str(a.must("AddUserPoolClientSecret", M{"UserPoolId": pool, "ClientId": cl}), "ClientSecretDescriptor", "ClientSecretId")
	del := M{"UserPoolId": pool, "ClientId": cl, "ClientSecretId": id}
	a.must("DeleteUserPoolClientSecret", del)
	a.fails("DeleteUserPoolClientSecret", del, "ResourceNotFoundException")
	list := a.must("ListUserPoolClientSecrets", M{"UserPoolId": pool, "ClientId": cl})
	if n := len(list["ClientSecrets"].([]any)); n != 1 {
		t.Fatalf("secrets = %v", list)
	}
}
