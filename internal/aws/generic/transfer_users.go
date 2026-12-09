package generic

import (
	"encoding/base64"
	"encoding/json"
	"regexp"
	"strings"
)

var trRoleARN = regexp.MustCompile(`^arn:[a-z-]+:iam::([0-9]{12}):role/.+$`)

// trKeyOK is AWS's look at an SSH public key body: a supported algorithm name and a base64 payload. It does not
// look inside the payload.
func trKeyOK(body string) bool {
	f := strings.Fields(body)
	if len(f) < 2 || !(f[0] == "ssh-rsa" || f[0] == "ssh-ed25519" || strings.HasPrefix(f[0], "ecdsa-sha2-")) {
		return false
	}
	b, err := base64.StdEncoding.DecodeString(f[1])
	return err == nil && len(b) > 0
}

// trCheckHome refuses the user (or access) settings that AWS refuses: a malformed role or policy, and a
// LOGICAL home directory that has no mappings, overlapping ones, or a home that is not one of them.
func trCheckHome(c *Call) error {
	if role := str(c.In["Role"]); role != "" && !trRoleARN.MatchString(role) {
		return c.Invalid("Invalid Role ARN")
	}
	policy := str(c.In["Policy"])
	if policy != "" && !json.Valid([]byte(policy)) {
		return c.Invalid("Policy is not a valid JSON document")
	}
	if body := str(c.In["SshPublicKeyBody"]); body != "" && !trKeyOK(body) {
		return c.Invalid("Unsupported or invalid SSH public key format")
	}
	typ, mappings := str(c.In["HomeDirectoryType"]), asList(c.In["HomeDirectoryMappings"])
	if typ == "" {
		if r := c.Get("User", str(c.In["ServerId"]), str(c.In["UserName"])); r != nil {
			typ = str(r.Data["HomeDirectoryType"])
		}
	}
	if typ != "LOGICAL" {
		return nil
	}
	if c.In["HomeDirectoryMappings"] == nil && strings.HasPrefix(c.Op, "Create") || c.In["HomeDirectoryMappings"] != nil && len(mappings) == 0 {
		return c.Invalid("HomeDirectoryMappings must not be empty")
	}
	var entries []string
	for _, m := range mappings {
		entries = append(entries, str(s2Map(m)["Entry"]))
	}
	if home := str(c.In["HomeDirectory"]); home != "" && len(entries) > 0 && !contains(entries, home) {
		return c.Invalid("[HomeDirectoryMappings does not contain home directory '%s' mapping]", home)
	}
	for _, a := range entries {
		for _, b := range entries {
			if a != b && (a == "/" || strings.HasPrefix(b, strings.TrimSuffix(a, "/")+"/")) {
				return c.Invalid("[Contains overlapping mapping with: %s]", b)
			}
		}
	}
	if strings.Contains(policy, "${transfer:Home") {
		return c.Invalid("${transfer:Home*} variable used in policy for a user with a logical home directory")
	}
	return nil
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// trCheckAccess: accesses exist only on servers whose users live in a directory.
func trCheckAccess(c *Call) error {
	if err := trCheckHome(c); err != nil {
		return err
	}
	srv := c.Get("Server", str(c.In["ServerId"]))
	if srv == nil || (str(srv.Data["IdentityProviderType"]) != "SERVICE_MANAGED" && str(srv.Data["IdentityProviderType"]) != "") {
		return nil
	}
	verb := strings.ToLower(strings.TrimSuffix(strings.TrimSuffix(c.Op, "Access"), "Accesses"))
	if strings.HasPrefix(c.Op, "List") {
		return c.Invalid("Cannot list accesses on server with IdP type: SERVICE_MANAGED")
	}
	return c.Invalid("Cannot %s access on server with IdP type: SERVICE_MANAGED", verb)
}

// trMappings keeps the mappings of a user with ${transfer:UserName} in the targets replaced by the user's name.
func trMappings(c *Call, out map[string]any) error {
	if c.Res == nil {
		return nil
	}
	ms := asList(c.Res.Data["HomeDirectoryMappings"])
	for _, m := range ms {
		if mm := s2Map(m); mm != nil {
			mm["Target"] = strings.ReplaceAll(str(mm["Target"]), "${transfer:UserName}", str(c.In["UserName"]))
		}
	}
	if len(ms) > 0 {
		c.Put(c.Res)
	}
	return nil
}

func init() {
	s2After("transfer", "UpdateUser", trMappings)
	for _, op := range []string{"CreateUser", "UpdateUser"} {
		Check("transfer", op, trCheckHome)
	}
	for _, op := range []string{"CreateAccess", "UpdateAccess", "DeleteAccess", "DescribeAccess", "ListAccesses"} {
		Check("transfer", op, trCheckAccess)
	}
	// AWS describes a resource with an empty Tags list, not without one.
	for op, member := range map[string]string{"DescribeUser": "User", "DescribeHostKey": "HostKey", "DescribeAgreement": "Agreement",
		"DescribeConnector": "Connector", "DescribeProfile": "Profile", "DescribeCertificate": "Certificate",
		"DescribeWebApp": "WebApp"} {
		s2After("transfer", op, func(c *Call, out map[string]any) error {
			if m := s2Map(out[member]); m != nil {
				if m["Tags"] == nil {
					m["Tags"] = []any{}
				}
				if member == "Profile" && m["CertificateIds"] == nil {
					m["CertificateIds"] = []any{}
				}
			}
			return nil
		})
	}
}
