package generic

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"
)

// trUnknown is the not-found error for a thing of the Transfer API.
func trUnknown(typ, id string) error {
	msg := map[string]string{"HostKey": "Unknown host key", "WebApp": "Unknown WebApp", "SecurityPolicy": "Unknown SecurityPolicy"}[typ]
	if msg == "" {
		msg = "Unknown " + strings.ToLower(typ)
	}
	return trNotFound(typ, id, msg)
}

// trBadToken is the error for a NextToken that was never issued.
func trBadToken(c *Call) error { return c.Err("InvalidNextTokenException", "Invalid nextToken") }

// trNeed checks that the resource a call names exists.
func trNeed(typ, field string) func(c *Call) error {
	return func(c *Call) error {
		if id := str(c.In[field]); id != "" && c.Get(typ, id) == nil {
			return trUnknown(typ, id)
		}
		return nil
	}
}

// trConnector checks a call on a connector: it exists, and AS2 connectors have no file operations of the SFTP kind.
func trConnector(c *Call) error {
	id := str(c.In["ConnectorId"])
	r := c.Get("Connector", id)
	if r == nil {
		return trUnknown("Connector", id)
	}
	if r.Data["As2Config"] == nil {
		return nil
	}
	switch c.Op {
	case "StartRemoteMove":
		return c.Invalid("Remote move not supported for AS2 connectors")
	case "StartRemoteDelete":
		return c.Invalid("Remote delete not supported for AS2 connectors")
	case "StartDirectoryListing":
		return c.Invalid("Directory listing not supported for AS2 connectors")
	case "ListFileTransferResults":
		return c.Invalid("ListFileTransferResults is not supported for AS2 connectors")
	case "StartFileTransfer":
		if len(asList(c.In["SendFilePaths"])) == 0 && len(asList(c.In["RetrieveFilePaths"])) == 0 {
			return c.Invalid("Empty send file list")
		}
	}
	return nil
}

// trCheckConnector refuses a CreateConnector that AWS refuses.
func trCheckConnector(c *Call) error {
	as2, sftp := c.In["As2Config"] != nil, c.In["SftpConfig"] != nil
	switch {
	case as2 && sftp:
		return c.Invalid("Only one of As2Config or SftpConfig must be specified")
	case !as2 && !sftp:
		return c.Invalid("One of As2Config or SftpConfig must be specified")
	}
	u, err := url.Parse(str(c.In["Url"]))
	if as2 {
		cfg := s2Map(c.In["As2Config"])
		for _, f := range []string{"Compression", "EncryptionAlgorithm", "SigningAlgorithm"} {
			if cfg[f] == nil {
				return c.Invalid("%s is required in As2Config", f)
			}
		}
		// ponytail: pogi does not look the host up; a name under .invalid (RFC 2606) is the one it knows is unresolvable.
		if err != nil || u.Host == "" || strings.HasSuffix(u.Hostname(), ".invalid") {
			return c.Invalid("The specified Url is not valid")
		}
		return nil
	}
	if err != nil || u.Scheme != "sftp" || u.Host == "" {
		return c.Invalid("Invalid URL; Configured protocol does not support path information in the url")
	}
	return nil
}

// trConnectorDefaults fills what AWS shows of a connector that the caller did not give.
func trConnectorDefaults(c *Call) {
	d := c.Res.Data
	if cfg := s2Map(d["As2Config"]); d["As2Config"] != nil && cfg != nil {
		for k, v := range map[string]string{"MdnSigningAlgorithm": "DEFAULT", "PreserveContentType": "DISABLED"} {
			if cfg[k] == nil {
				cfg[k] = v
			}
		}
		d["As2Config"] = cfg
	}
	if cfg := s2Map(d["SftpConfig"]); d["SftpConfig"] != nil && cfg != nil {
		if cfg["MaxConcurrentConnections"] == nil {
			cfg["MaxConcurrentConnections"] = float64(1)
		}
		if cfg["TrustedHostKeys"] == nil {
			cfg["TrustedHostKeys"] = []any{}
		}
		if cfg["OrderedUserSecretVersionStages"] == nil {
			cfg["OrderedUserSecretVersionStages"] = []any{"AWSCURRENT"}
		}
		d["SftpConfig"] = cfg
		d["EgressType"] = "SERVICE_MANAGED"
		if d["SecurityPolicyName"] == nil {
			d["SecurityPolicyName"] = "TransferSFTPConnectorSecurityPolicy-2024-03"
		}
	}
	if d["IpAddressType"] == nil {
		d["IpAddressType"] = "IPV4"
	}
	// ponytail: pogi has no egress addresses; these are from the reserved documentation range 203.0.113.0/24.
	d["ServiceManagedEgressIpAddresses"] = []any{"203.0.113.13", "203.0.113.14", "203.0.113.15"}
	d["Status"] = "ACTIVE"
	c.Put(c.Res)
}

// trDirectoryText is how AWS prints CustomDirectories in its error.
func trDirectoryText(m map[string]any) string {
	var parts []string
	for _, k := range []string{"FailedFilesDirectory", "MdnFilesDirectory", "PayloadFilesDirectory", "StatusFilesDirectory", "TemporaryFilesDirectory"} {
		parts = append(parts, strings.ToLower(k[:1])+k[1:]+"="+str(m[k]))
	}
	return "CustomDirectoriesType(" + strings.Join(parts, ", ") + ")"
}

// trCheckAgreement: an agreement has a base directory or custom directories, not both.
func trCheckAgreement(c *Call) error {
	if c.Op == "CreateAgreement" && c.In["BaseDirectory"] == nil && c.In["CustomDirectories"] == nil {
		return nil
	}
	if base, cd := str(c.In["BaseDirectory"]), s2Map(c.In["CustomDirectories"]); base != "" && trAnyValue(cd) {
		return c.Invalid("Both BaseDirectory and CustomDirectories are configured. BaseDirectory: %s, CustomDirectories: %s", base, trDirectoryText(cd))
	}
	return nil
}

func trAnyValue(m map[string]any) bool {
	for _, v := range m {
		if str(v) != "" {
			return true
		}
	}
	return false
}

var trStepDefaults = map[string]string{"CopyStepDetails": "OverwriteExisting"}

// trWorkflowSteps fills the defaults AWS shows in a workflow's steps.
func trWorkflowSteps(v any) []any {
	var out []any
	for _, s := range asList(v) {
		step := s2Map(s)
		for k, d := range step {
			det, ok := d.(map[string]any)
			if !ok || !strings.HasSuffix(k, "StepDetails") || k == "CustomStepDetails" {
				continue
			}
			if det["SourceFileLocation"] == nil {
				det["SourceFileLocation"] = "${previous.file}"
			}
			if f := trStepDefaults[k]; f != "" && det[f] == nil {
				det[f] = "FALSE"
			}
		}
		out = append(out, step)
	}
	return out
}

// trCheckWorkflow: a step of Type CUSTOM names a target.
func trCheckWorkflow(c *Call) error {
	for _, k := range []string{"Steps", "OnExceptionSteps"} {
		for _, s := range asList(c.In[k]) {
			step := s2Map(s)
			if str(step["Type"]) == "CUSTOM" && s2Map(step["CustomStepDetails"])["Target"] == nil {
				return c.Invalid("Invalid function provided")
			}
		}
	}
	return nil
}

// ---- certificates

// trCertificate reads the dates and the serial of a certificate in PEM.
func trCertificate(body string) (*x509.Certificate, error) {
	blk, _ := pem.Decode([]byte(body))
	if blk == nil {
		return nil, fmt.Errorf("no PEM block")
	}
	return x509.ParseCertificate(blk.Bytes)
}

// ---- security policies

// ponytail: the algorithm lists of TransferSecurityPolicy-2024-01 are as AWS answers; the other policies get
// the same lists (FIPS ones without the curve25519 key exchanges). They describe the policy, and pogi's SFTP server negotiates the algorithms of its Go SSH library.
var trPolicyNames = []string{"TransferSFTPConnectorSecurityPolicy-2023-07", "TransferSFTPConnectorSecurityPolicy-2024-03",
	"TransferSFTPConnectorSecurityPolicy-FIPS-2024-10", "TransferSecurityPolicy-2018-11", "TransferSecurityPolicy-2020-06",
	"TransferSecurityPolicy-2022-03", "TransferSecurityPolicy-2023-05", "TransferSecurityPolicy-2024-01", "TransferSecurityPolicy-2025-03",
	"TransferSecurityPolicy-AS2Restricted-2025-07", "TransferSecurityPolicy-FIPS-2020-06", "TransferSecurityPolicy-FIPS-2023-05",
	"TransferSecurityPolicy-FIPS-2024-01", "TransferSecurityPolicy-FIPS-2024-05", "TransferSecurityPolicy-FIPS-2025-03",
	"TransferSecurityPolicy-PQ-SSH-Experimental-2023-04", "TransferSecurityPolicy-PQ-SSH-FIPS-Experimental-2023-04",
	"TransferSecurityPolicy-Restricted-2018-11", "TransferSecurityPolicy-Restricted-2020-06", "TransferSecurityPolicy-SshAuditCompliant-2025-02"}

func trPolicy(name string) map[string]any {
	fips := strings.Contains(name, "-FIPS-")
	conn := strings.Contains(name, "ConnectorSecurityPolicy")
	p := map[string]any{"SecurityPolicyName": name, "Fips": fips, "Type": "SERVER",
		"SshCiphers": []any{"aes128-gcm@openssh.com", "aes256-gcm@openssh.com", "aes128-ctr", "aes256-ctr", "aes192-ctr"},
		"SshKexs":    []any{"ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521", "curve25519-sha256", "curve25519-sha256@libssh.org", "diffie-hellman-group18-sha512", "diffie-hellman-group16-sha512", "diffie-hellman-group-exchange-sha256"},
		"SshMacs":    []any{"hmac-sha2-256-etm@openssh.com", "hmac-sha2-512-etm@openssh.com"},
		"Protocols":  []any{"SFTP", "FTPS"},
		"TlsCiphers": []any{"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256", "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
			"TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384", "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384"}}
	if fips {
		p["SshKexs"] = []any{"ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521", "diffie-hellman-group18-sha512", "diffie-hellman-group16-sha512", "diffie-hellman-group-exchange-sha256"}
	}
	if conn {
		p["Type"] = "CONNECTOR"
		delete(p, "Protocols")
		delete(p, "TlsCiphers")
	}
	return p
}

func init() {
	arnTemplates["transfer/Agreement"] = "agreement/{ServerId}/{AgreementId}"
	arnTemplates["transfer/Certificate"] = "certificate/{CertificateId}"

	Check("transfer", "ListExecutions", trNeed("Workflow", "WorkflowId"))
	Check("transfer", "ListExecutions", func(c *Call) error {
		if c.In["NextToken"] != nil {
			return trBadToken(c) // pogi runs no workflow executions yet, so no token was ever issued
		}
		return nil
	})
	Check("transfer", "DescribeExecution", trNeed("Workflow", "WorkflowId"))
	Check("transfer", "SendWorkflowStepState", trNeed("Workflow", "WorkflowId"))
	for _, op := range []string{"DescribeExecution", "SendWorkflowStepState"} {
		Check("transfer", op, func(c *Call) error { return trUnknown("Execution", str(c.In["ExecutionId"])) })
	}
	for _, op := range []string{"TestConnection", "StartFileTransfer", "StartRemoteDelete", "StartRemoteMove", "StartDirectoryListing", "ListFileTransferResults"} {
		Check("transfer", op, trConnector)
	}
	for _, op := range []string{"DescribeAgreement", "DeleteAgreement", "UpdateAgreement"} {
		Check("transfer", op, func(c *Call) error { // an agreement of a deleted server is gone with it
			if c.Get("Server", str(c.In["ServerId"])) == nil {
				return trUnknown("Agreement", str(c.In["AgreementId"]))
			}
			return nil
		})
	}
	Check("transfer", "CreateConnector", trCheckConnector)
	Check("transfer", "UpdateConnector", func(c *Call) error {
		if c.In["As2Config"] != nil && c.In["SftpConfig"] != nil {
			return c.Invalid("Only one of As2Config or SftpConfig must be specified")
		}
		return nil
	})
	for _, op := range []string{"CreateAgreement", "UpdateAgreement"} {
		Check("transfer", op, trCheckAgreement)
	}
	Check("transfer", "CreateWorkflow", trCheckWorkflow)
	Check("transfer", "TestIdentityProvider", func(c *Call) error {
		if srv := c.Get("Server", str(c.In["ServerId"])); srv != nil && str(srv.Data["IdentityProviderType"]) == "SERVICE_MANAGED" {
			return c.Invalid("%s not configured for external auth", srv.ID)
		}
		return nil
	})
	Check("transfer", "DeleteWorkflow", func(c *Call) error {
		for _, s := range c.List("Server") {
			for _, w := range asList(s2Map(s.Data["WorkflowDetails"])["OnUpload"]) {
				if str(s2Map(w)["WorkflowId"]) == str(c.In["WorkflowId"]) {
					return c.Invalid("Workflow is still in use by server %s", s.ID)
				}
			}
		}
		return nil
	})

	s2After("transfer", "CreateConnector", func(c *Call, out map[string]any) error { trConnectorDefaults(c); return nil })
	Override("transfer", "DescribeConnector", func(c *Call) (map[string]any, error) {
		out, err := c.Default()
		if m := s2Map(out["Connector"]); err == nil && m != nil {
			for _, k := range []string{"As2Config", "SftpConfig"} {
				if c.Res.Data[k] == nil {
					delete(m, k)
				}
			}
			if c.Res.Data["EgressType"] == nil {
				delete(m, "EgressType")
			}
		}
		return out, err
	})
	Override("transfer", "CreateAgreement", func(c *Call) (map[string]any, error) {
		out, err := c.Default()
		if err != nil {
			return nil, err
		}
		for _, k := range []string{"EnforceMessageSigning", "PreserveFilename"} {
			if c.Res.Data[k] == nil {
				s2Set(c, nil, map[string]any{k: "DISABLED"})
			}
		}
		return out, nil
	})
	Override("transfer", "CreateWorkflow", func(c *Call) (map[string]any, error) {
		out, err := c.Default()
		if err != nil {
			return nil, err
		}
		s2Set(c, nil, map[string]any{"Steps": trWorkflowSteps(c.In["Steps"])})
		if c.In["OnExceptionSteps"] != nil {
			s2Set(c, nil, map[string]any{"OnExceptionSteps": trWorkflowSteps(c.In["OnExceptionSteps"])})
		}
		return out, nil
	})
	s2After("transfer", "DescribeWorkflow", func(c *Call, out map[string]any) error {
		if w := s2Map(out["Workflow"]); w != nil {
			for _, k := range []string{"Steps", "OnExceptionSteps"} {
				for _, s := range asList(w[k]) {
					s2Map(s)["__type"] = "WorkflowStep"
				}
			}
			if w["Tags"] == nil {
				w["Tags"] = []any{}
			}
		}
		return nil
	})

	// certificates
	Override("transfer", "ImportCertificate", func(c *Call) (map[string]any, error) {
		cert, err := trCertificate(str(c.In["Certificate"]))
		if err != nil {
			return nil, c.Invalid("Invalid certificate")
		}
		out, err := c.Default()
		if err != nil {
			return nil, err
		}
		d := map[string]any{"Status": "ACTIVE", "Type": "CERTIFICATE", "NotBeforeDate": s2Time(cert.NotBefore), "NotAfterDate": s2Time(cert.NotAfter),
			"Serial": strings.TrimLeft(hex.EncodeToString(cert.SerialNumber.Bytes()), "0")}
		if c.In["PrivateKey"] != nil {
			d["Type"] = "CERTIFICATE_WITH_PRIVATE_KEY"
		}
		for k, v := range map[string]time.Time{"ActiveDate": cert.NotBefore, "InactiveDate": cert.NotAfter} {
			if c.In[k] == nil {
				d[k] = s2Time(v)
			}
		}
		delete(c.Res.Data, "PrivateKey") // the key is not shown again, as AWS does not
		for _, k := range []string{"Certificate", "CertificateChain"} {
			if v := str(c.Res.Data[k]); v != "" {
				d[k] = strings.TrimSpace(v) // AWS keeps the PEM without its trailing newline
			}
		}
		s2Set(c, nil, d)
		return out, nil
	})

	// security policies
	Override("transfer", "ListSecurityPolicies", func(c *Call) (map[string]any, error) {
		names := slices.Clone(trPolicyNames)
		sort.Strings(names)
		items := make([]any, len(names))
		for i, n := range names {
			items[i] = n
		}
		return trPage(c, "SecurityPolicyNames", items)
	})
	Override("transfer", "DescribeSecurityPolicy", func(c *Call) (map[string]any, error) {
		name := str(c.In["SecurityPolicyName"])
		if !slices.Contains(trPolicyNames, name) {
			return nil, trUnknown("SecurityPolicy", name)
		}
		return map[string]any{"SecurityPolicy": trPolicy(name)}, nil
	})
	s2After("transfer", "ListTagsForResource", func(c *Call, out map[string]any) error {
		if out["Tags"] == nil {
			out["Tags"] = []any{}
		}
		return nil
	})
}

// trPage pages a list the way the engine's lists do: MaxResults and an opaque NextToken (the offset, hashed
// so that a forged token is told from an issued one).
func trPage(c *Call, member string, items []any) (map[string]any, error) {
	start := 0
	if tok := str(c.In["NextToken"]); tok != "" {
		var ok bool
		if start, ok = trTokenOffset(tok, len(items)); !ok {
			return nil, trBadToken(c)
		}
	}
	end := len(items)
	if n, ok := c.In["MaxResults"].(float64); ok && int(n) > 0 && start+int(n) < end {
		end = start + int(n)
	}
	out := map[string]any{member: items[start:end]}
	if end < len(items) {
		out["NextToken"] = trToken(end)
	}
	return out, nil
}

func trToken(off int) string {
	sum := sha256.Sum256([]byte(fmt.Sprint("transfer-page", off)))
	return fmt.Sprintf("%d.%s", off, hex.EncodeToString(sum[:6]))
}

func trTokenOffset(tok string, n int) (int, bool) {
	var off int
	if _, err := fmt.Sscanf(tok, "%d.", &off); err != nil || off < 0 || off > n || tok != trToken(off) {
		return 0, false
	}
	return off, true
}
