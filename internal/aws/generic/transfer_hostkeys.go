package generic

import (
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/aws/transfer"
	"golang.org/x/crypto/ssh"
)

// Host keys of a server: the one pogi's SFTP server really presents, and the ones a caller imports.
//
// ponytail: pogi has one SFTP listener for every server, so an imported key is stored and listed but
// the listener keeps presenting its own; DescribeServer's HostKeyFingerprint is the key it presents.
func init() {
	arnTemplates["transfer/HostKey"] = "host-key/{ServerId}/{HostKeyId}"
	Override("transfer", "ImportHostKey", func(c *Call) (map[string]any, error) {
		pk, err := ssh.ParseRawPrivateKey([]byte(str(c.In["HostKeyBody"])))
		if err != nil {
			return nil, c.Invalid("Invalid host key format")
		}
		signer, err := ssh.NewSignerFromKey(pk)
		if err != nil {
			return nil, c.Invalid("Invalid host key format")
		}
		fp := transfer.Fingerprint(signer.PublicKey())
		for _, k := range trHostKeys(c, str(c.In["ServerId"])) {
			if str(k.Data["Fingerprint"]) == fp {
				return nil, c.Exists("Host key already exists")
			}
		}
		out, err := c.Default()
		if err != nil {
			return nil, err
		}
		s2Set(c, out, map[string]any{"Fingerprint": fp, "HostKeyFingerprint": fp, "Type": signer.PublicKey().Type(),
			"DateImported": s2Time(time.Now())})
		return out, nil
	})
}

func trHostKeys(c *Call, server string) []*Resource {
	var out []*Resource
	for _, k := range c.List("HostKey") {
		if k.IDs["ServerId"] == server {
			out = append(out, k)
		}
	}
	return out
}

// trDefaultHostKey records the key a new server presents as its first host key.
func trDefaultHostKey(c *Call, fp string) {
	id := "hostkey-" + randHex(17)
	key := c.Res.ID + "/" + id
	r := s2Store(c, "HostKey", key, "", "", map[string]any{"HostKeyId": id, "Fingerprint": fp, "HostKeyFingerprint": fp,
		"Type": "ssh-rsa", "DateImported": s2Time(time.Now())})
	r.IDs = map[string]string{"ServerId": c.Res.ID, "HostKeyId": id}
	r.ID = id
	r.ARN = c.arnOf(strings.ReplaceAll(strings.ReplaceAll(arnTemplates["transfer/HostKey"], "{ServerId}", c.Res.ID), "{HostKeyId}", id), nil)
	c.Put(r)
}
