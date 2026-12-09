package eks

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"maps"
	"math/big"
	"net/http"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

const caSeg = "certificate-authorities"

// newCAPEM makes a self-signed certificate authority certificate, base64 of its PEM, as EKS
// shows it in certificateAuthority.data.
func newCAPEM(name string) string {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return ""
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "kubernetes"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().AddDate(10, 0, 0), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return ""
	}
	return base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// caData is the certificate of the cluster.
func caData(cl *cluster) string { return str(object(cl.Doc["certificateAuthority"])["data"]) }

// cas returns the certificate authorities of the cluster, adding the first one when it has none; lock held.
func (cl *cluster) cas() map[string]doc {
	if len(cl.Parts[caSeg]) == 0 {
		id, created := core.UUID(), cl.Doc["createdAt"]
		cl.add(caSeg, id, doc{"id": id, "createdAt": created, "createdBy": "EKS", "activatedAt": created, "activatedBy": "EKS",
			"signingStatus": "IN_USE", "distributionStatus": "COMPLETE"})
	}
	return cl.Parts[caSeg]
}

// caView is a certificate authority as the API shows it (full: Describe, else a summary).
func caView(cl *cluster, d doc, full bool) doc {
	out := maps.Clone(d)
	if n, _ := d["_settle"].(float64); n != 0 && float64(time.Now().UnixNano()) < n {
		out["distributionStatus"] = "IN_PROGRESS"
	}
	for k := range out {
		if strings.HasPrefix(k, "_") {
			delete(out, k)
		}
	}
	if !full {
		return out
	}
	from := d["createdAt"].(float64)
	out["validity"] = doc{"notBefore": from, "notAfter": from + 10*365*24*3600}
	out["scheduledEvents"] = doc{"firstAutoActivation": nil, "finalAutoActivation": nil}
	out["rollbackAvailable"] = false
	out["data"] = caData(cl)
	return out
}

func caUpdate(cl *cluster, params doc) doc {
	return cl.change("", "CertificateAuthorityUpdate", params)
}

func createCA(_ *core.Ctx, _ *http.Request, cl *cluster, _ doc) (any, error) {
	cas := cl.cas()
	if err := cl.busy("CertificateAuthorityUpdate"); err != nil {
		return nil, err
	}
	if len(cas) >= 2 {
		return nil, core.Errorf(400, "InvalidRequestException", "Cluster already has the maximum number of certificate authorities (2). Delete an existing CA before creating a new one.")
	}
	id, now := core.UUID(), time.Now()
	d := doc{"id": id, "createdAt": core.Unix(now), "createdBy": "CUSTOMER", "signingStatus": "NOT_USED",
		"distributionStatus": "IN_PROGRESS", "_settle": float64(now.Add(updateWindow).UnixNano())}
	cl.add(caSeg, id, d)
	return doc{"update": caUpdate(cl, doc{"certificateAuthorityId": id}), "certificateAuthority": caView(cl, d, false)}, nil
}

func describeCA(_ *core.Ctx, r *http.Request, cl *cluster, _ doc) (any, error) {
	d := cl.cas()[r.PathValue("id")]
	if d == nil {
		return nil, core.Errorf(404, "ResourceNotFoundException", "certificate authority not found (Service: EksCertificateAuthority, Status Code: 404, Request ID: %s) (SDK Attempt Count: 1)", core.UUID())
	}
	return doc{"certificateAuthority": caView(cl, d, true)}, nil
}

func listCAs(_ *core.Ctx, r *http.Request, cl *cluster, _ doc) (any, error) {
	all := []doc{}
	for _, id := range core.SortedKeys(cl.cas()) {
		all = append(all, caView(cl, cl.cas()[id], false))
	}
	pg, next, err := page(r, all, "The specified nextToken is invalid: unrecognized format.", 100)
	if err != nil {
		return nil, err
	}
	return doc{"certificateAuthorities": pg, "nextToken": nilIf(next)}, nil
}

func activateCA(_ *core.Ctx, r *http.Request, cl *cluster, _ doc) (any, error) {
	id, name := r.PathValue("id"), str(cl.Doc["name"])
	d := cl.cas()[id]
	if d == nil {
		return nil, core.Errorf(404, "ResourceNotFoundException", "Certificate authority %s is not in the trusted list for cluster %s", id, name)
	}
	if d["signingStatus"] == "IN_USE" {
		return nil, core.Errorf(400, "InvalidRequestException", "Certificate authority %s is already active for cluster %s", id, name)
	}
	if err := cl.busy("CertificateAuthorityUpdate"); err != nil {
		return nil, err
	}
	if caView(cl, d, false)["distributionStatus"] != "COMPLETE" {
		return nil, core.Errorf(404, "ResourceNotFoundException", "Certificate authority %s is not in the trusted list for cluster %s", id, name)
	}
	// The CA reads ACTIVATING until its update ends (settle then makes it the one in use).
	u := caUpdate(cl, doc{"certificateAuthorityId": id})
	d["signingStatus"], d["_act"] = "ACTIVATING", float64(cl.Updates[str(u["id"])].Settle)
	return doc{"update": u, "certificateAuthority": caView(cl, d, false)}, nil
}

func deleteCA(_ *core.Ctx, r *http.Request, cl *cluster, _ doc) (any, error) {
	id := r.PathValue("id")
	d := cl.cas()[id]
	if d == nil {
		return nil, core.Errorf(404, "ResourceNotFoundException", "Certificate authority %s not found for cluster %s", id, str(cl.Doc["name"]))
	}
	if d["signingStatus"] == "IN_USE" {
		return nil, core.Errorf(409, "ResourceInUseException", "Cannot delete the active certificate authority. Activate a different CA first.")
	}
	if err := cl.busy("CertificateAuthorityUpdate"); err != nil {
		return nil, err
	}
	delete(cl.Parts[caSeg], id)
	v := caView(cl, d, false)
	v["distributionStatus"] = "DELETING"
	return doc{"update": caUpdate(cl, doc{"certificateAuthorityId": id}), "certificateAuthority": v}, nil
}
