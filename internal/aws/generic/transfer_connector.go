package generic

import (
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
	"golang.org/x/crypto/ssh"
)

// TestConnection of an SFTP connector really connects to the server in its Url and reads its host key.
func init() {
	Override("transfer", "TestConnection", func(c *Call) (map[string]any, error) {
		r := c.Get("Connector", str(c.In["ConnectorId"]))
		out := map[string]any{"ConnectorId": r.IDs["ConnectorId"]}
		if r.Data["SftpConfig"] == nil {
			out["Status"], out["StatusMessage"] = "ERROR", "pogi does not test AS2 connectors"
			return out, nil
		}
		u, err := url.Parse(str(r.Data["Url"]))
		if err != nil || u.Host == "" {
			out["Status"], out["StatusMessage"] = "ERROR", "The connector Url is not valid"
			return out, nil
		}
		host := u.Host
		if u.Port() == "" {
			host = net.JoinHostPort(u.Hostname(), "22")
		}
		var seen ssh.PublicKey
		cl, _ := ssh.Dial("tcp", host, &ssh.ClientConfig{User: "pogi", Timeout: 5 * time.Second,
			HostKeyCallback: func(_ string, _ net.Addr, k ssh.PublicKey) error { seen = k; return nil }})
		if cl != nil {
			cl.Close()
		}
		if seen == nil {
			out["Status"], out["StatusMessage"] = "ERROR", "Unable to connect to "+host
			return out, nil
		}
		line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(seen)))
		out["SftpConnectionDetails"] = map[string]any{"HostKey": line}
		trusted := asList(s2Map(r.Data["SftpConfig"])["TrustedHostKeys"])
		switch {
		case len(trusted) == 0:
			out["Status"], out["StatusMessage"] = "ERROR", "No TrustedHostKeys provided."
		case trustedKey(trusted, seen):
			out["Status"], out["StatusMessage"] = "OK", "Connection succeeded"
		default:
			out["Status"], out["StatusMessage"] = "ERROR", "The host key of the server is not in TrustedHostKeys"
		}
		return out, nil
	})
}

// trustedKey says whether the key is among the trusted ones (lines of an authorized_keys file; a comment is ignored).
func trustedKey(trusted []any, seen ssh.PublicKey) bool {
	for _, t := range trusted {
		if pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(str(t))); err == nil && string(pk.Marshal()) == string(seen.Marshal()) {
			return true
		}
	}
	return false
}

// Connector file transfers. ponytail: pogi does not move files for a connector yet, so each path of a started
// transfer is recorded as FAILED, with the reason, rather than as done.
func init() {
	Override("transfer", "StartFileTransfer", func(c *Call) (map[string]any, error) {
		id := core.UUID()
		var results []any
		for _, k := range []string{"SendFilePaths", "RetrieveFilePaths"} {
			for _, p := range asList(c.In[k]) {
				results = append(results, map[string]any{"FilePath": str(p), "StatusCode": "FAILED", "FailureCode": "NOT_SUPPORTED",
					"FailureMessage": "pogi does not run connector file transfers yet"})
			}
		}
		s2Store(c, "FileTransfer", c.In["ConnectorId"].(string)+"/"+id, id, "", map[string]any{"ConnectorId": c.In["ConnectorId"], "Results": results}, "TransferId")
		return map[string]any{"TransferId": id}, nil
	})
	Override("transfer", "ListFileTransferResults", func(c *Call) (map[string]any, error) {
		var items []any
		if t := c.Get("FileTransfer", str(c.In["ConnectorId"]), str(c.In["TransferId"])); t != nil {
			items = asList(t.Data["Results"])
		} else if c.In["TransferId"] != nil {
			return nil, trUnknown("Transfer", str(c.In["TransferId"]))
		}
		return trPage(c, "FileTransferResults", items)
	})
}
