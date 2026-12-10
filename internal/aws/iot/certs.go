package iot

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

func (s *Service) certRoutes() map[string]op {
	return map[string]op{
		"PATCH /transfer-certificate/{id}":        {"TransferCertificate", s.transferCert},
		"PATCH /accept-certificate-transfer/{id}": {"AcceptCertificateTransfer", s.acceptTransfer},
		"PATCH /reject-certificate-transfer/{id}": {"RejectCertificateTransfer", s.rejectTransfer},
		"PATCH /cancel-certificate-transfer/{id}": {"CancelCertificateTransfer", s.cancelTransfer},
		"GET /certificates-out-going":             {"ListOutgoingCertificates", s.listOutgoing},
		"POST /cacertificate":                     {"RegisterCACertificate", s.registerCA},
		"GET /cacertificate/{id}":                 {"DescribeCACertificate", s.describeCA},
		"PUT /cacertificate/{id}":                 {"UpdateCACertificate", s.updateCA},
		"DELETE /cacertificate/{id}":              {"DeleteCACertificate", s.deleteCA},
		"GET /cacertificates":                     {"ListCACertificates", s.listCAs},
		"GET /certificates-by-ca/{id}":            {"ListCertificatesByCA", s.certsByCA},
		"GET /registrationcode":                   {"GetRegistrationCode", s.getRegistrationCode},
		"DELETE /registrationcode":                {"DeleteRegistrationCode", s.deleteRegistrationCode},
	}
}

// ---- certificate transfer ----
// A transfer is recorded as a Doc of kind "xfer" named by the certificate id; its F holds the target account.

var digitsRe = regexp.MustCompile(`^[0-9]+$`)

func (s *Service) transferCert(c *core.Ctx, r *http.Request) (any, error) {
	in, err := fields(r)
	if err != nil {
		return nil, err
	}
	target := r.URL.Query().Get("targetAwsAccount")
	var bad []string
	if len(target) > 12 {
		bad = append(bad, "Value at 'targetAwsAccount' failed to satisfy constraint: Member must have length less than or equal to 12")
	}
	if !digitsRe.MatchString(target) {
		bad = append(bad, "Value at 'targetAwsAccount' failed to satisfy constraint: Member must satisfy regular expression pattern: [0-9]+")
	}
	if len(bad) > 0 {
		n := "1 validation error"
		if len(bad) > 1 {
			n = "2 validation errors"
		}
		return nil, invalid("%s detected: %s", n, strings.Join(bad, "; "))
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cert, err := s.cert(c, r.PathValue("id"))
	if err != nil {
		return nil, err
	}
	switch {
	case target == c.Account:
		return nil, invalid("Cannot perform a self-transfer")
	case cert.Status != "INACTIVE":
		return nil, core.Errorf(406, "CertificateStateException", "Certificate must be deactivated (not %s) before transfer. Id: %s", cert.Status, cert.CertificateId)
	}
	v := *cert
	now := core.Time(time.Now())
	v.Status, v.LastModifiedDate, v.CustomerVersion = "PENDING_TRANSFER", now, cert.CustomerVersion+1
	v.TransferData.TransferMessage, v.TransferData.TransferDate = nstr(str(in, "transferMessage")), &now
	s.st.Certs[v.CertificateId] = &v
	s.newDoc(c, "xfer", "xfer", v.CertificateId, obj{"to": target})
	return obj{"transferredCertificateArn": strings.Replace(v.CertificateArn, ":"+c.Account+":", ":"+target+":", 1)}, nil
}

// pending finds a certificate by id for the transfer calls, whoever owns it now; lock held.
func (s *Service) pending(id string) (*Cert, error) {
	if cert := s.st.Certs[id]; cert != nil {
		return cert, nil
	}
	return nil, notFound("CertificateId %s does not exist", id)
}

func (s *Service) acceptTransfer(c *core.Ctx, r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cert, err := s.pending(r.PathValue("id"))
	if err != nil {
		return nil, err
	}
	x := s.doc(&core.Ctx{Account: cert.OwnedBy, Region: c.Region}, "xfer", cert.CertificateId)
	if cert.Status != "PENDING_TRANSFER" || x == nil || x.F["to"] != c.Account {
		return nil, core.Errorf(410, "TransferAlreadyCompletedException", "Transfer already completed for certificateId %s", cert.CertificateId)
	}
	v := *cert
	now := core.Time(time.Now())
	v.PreviousOwnedBy, v.OwnedBy = nstr(cert.OwnedBy), c.Account
	v.CertificateArn = strings.Replace(v.CertificateArn, ":"+cert.OwnedBy+":", ":"+c.Account+":", 1)
	v.Status, v.LastModifiedDate, v.CustomerVersion = "INACTIVE", now, cert.CustomerVersion+1
	if r.URL.Query().Get("setAsActive") != "false" {
		v.Status = "ACTIVE"
	}
	v.TransferData.AcceptDate = &now
	s.st.Certs[v.CertificateId] = &v
	s.drop(&core.Ctx{Account: cert.OwnedBy, Region: c.Region}, "xfer", cert.CertificateId)
	return nil, nil
}

func (s *Service) rejectTransfer(c *core.Ctx, r *http.Request) (any, error) {
	in, err := fields(r)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cert, err := s.pending(r.PathValue("id"))
	if err != nil {
		return nil, err
	}
	owner := &core.Ctx{Account: cert.OwnedBy, Region: c.Region}
	if x := s.doc(owner, "xfer", cert.CertificateId); cert.Status != "PENDING_TRANSFER" || x == nil || x.F["to"] != c.Account {
		return nil, core.Errorf(410, "TransferAlreadyCompletedException", "Transfer cannot be rejected for certificateId %s with status: %s", cert.CertificateId, cert.Status)
	}
	v := *cert
	now := core.Time(time.Now())
	v.Status, v.LastModifiedDate, v.CustomerVersion = "INACTIVE", now, cert.CustomerVersion+1
	v.TransferData.RejectDate, v.TransferData.RejectReason = &now, nstr(str(in, "rejectReason"))
	s.st.Certs[v.CertificateId] = &v
	s.drop(owner, "xfer", cert.CertificateId)
	return nil, nil
}

func (s *Service) cancelTransfer(c *core.Ctx, r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cert, err := s.cert(c, r.PathValue("id"))
	if err != nil || s.doc(c, "xfer", cert.CertificateId) == nil {
		return nil, notFound("CertificateId %s does not exist", r.PathValue("id"))
	}
	v := *cert
	v.Status, v.LastModifiedDate, v.CustomerVersion = "INACTIVE", core.Time(time.Now()), cert.CustomerVersion+1
	s.st.Certs[v.CertificateId] = &v
	s.drop(c, "xfer", cert.CertificateId)
	return nil, nil
}

func (s *Service) listOutgoing(c *core.Ctx, r *http.Request) (any, error) {
	q := r.URL.Query()
	s.mu.Lock()
	all := []obj{}
	for _, d := range s.docs(c, "xfer") {
		if cert := s.st.Certs[d.Name]; cert != nil {
			all = append(all, obj{"certificateArn": cert.CertificateArn, "certificateId": cert.CertificateId, "transferredTo": d.F["to"],
				"transferDate": cert.TransferData.TransferDate, "transferMessage": cert.TransferData.TransferMessage, "creationDate": cert.CreationDate})
		}
	}
	s.mu.Unlock()
	items, next, err := pageAt(all, q.Get("marker"), q.Get("pageSize"))
	if err != nil {
		return nil, err
	}
	return obj{"outgoingCertificates": items, "nextMarker": next}, nil
}

// ---- CA certificates (kind "cacert", named by certificate id) ----

func (s *Service) caDoc(c *core.Ctx, id string) (*Doc, error) {
	if d := s.doc(c, "cacert", id); d != nil {
		return d, nil
	}
	return nil, notFound("Requested CA Certificate does not exist.")
}

func (s *Service) registerCA(c *core.Ctx, r *http.Request) (any, error) {
	in, err := fields(r)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode([]byte(str(in, "caCertificate")))
	if block == nil {
		return nil, unparsable()
	}
	x, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, unparsable()
	}
	sum := sha256.Sum256(block.Bytes)
	id := hex.EncodeToString(sum[:])
	q := r.URL.Query()
	status, auto := "INACTIVE", "DISABLE"
	if q.Get("setAsActive") == "true" {
		status = "ACTIVE"
	}
	if q.Get("allowAutoRegistration") == "true" {
		auto = "ENABLE"
	}
	mode := "SNI_ONLY"
	if m := str(in, "certificateMode"); m != "" {
		mode = m
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if d := s.doc(c, "cacert", id); d != nil {
		return nil, &core.ErrorWith{E: core.Errorf(409, "ResourceAlreadyExistsException", "The certificate is already provisioned or registered"),
			Extra: obj{"resourceArn": d.Arn, "resourceId": id}}
	}
	d := s.newDoc(c, "cacert", "cacert", id, obj{
		"pem": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: block.Bytes})), "status": status, "autoRegistrationStatus": auto,
		"mode": mode, "customerVersion": float64(1), "generationId": core.UUID(), "registrationConfig": in["registrationConfig"],
		"notBefore": core.Time(x.NotBefore), "notAfter": core.Time(x.NotAfter),
	})
	d.Id = id
	s.tag(d.Arn, tagsOf(in))
	return obj{"certificateArn": d.Arn, "certificateId": id}, nil
}

func (s *Service) describeCA(c *core.Ctx, r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.caDoc(c, r.PathValue("id"))
	if err != nil {
		return nil, err
	}
	return obj{"certificateDescription": obj{
		"certificateArn": d.Arn, "certificateId": d.Name, "status": d.F["status"], "certificatePem": d.F["pem"], "ownedBy": c.Account,
		"creationDate": d.Created, "lastModifiedDate": d.Modified, "customerVersion": d.F["customerVersion"], "generationId": d.F["generationId"],
		"autoRegistrationStatus": d.F["autoRegistrationStatus"], "certificateMode": d.F["mode"],
		"validity": obj{"notBefore": d.F["notBefore"], "notAfter": d.F["notAfter"]},
	}, "registrationConfig": d.F["registrationConfig"]}, nil
}

func (s *Service) updateCA(c *core.Ctx, r *http.Request) (any, error) {
	in, err := fields(r)
	if err != nil {
		return nil, err
	}
	q := r.URL.Query()
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.caDoc(c, r.PathValue("id"))
	if err != nil {
		return nil, err
	}
	if v := q.Get("newStatus"); v != "" {
		if !slices.Contains([]string{"ACTIVE", "INACTIVE"}, v) {
			return nil, invalid("Invalid certificate status %s.", v)
		}
		d.F["status"] = v
	}
	if v := q.Get("newAutoRegistrationStatus"); v != "" {
		d.F["autoRegistrationStatus"] = v
	}
	if in["registrationConfig"] != nil {
		d.F["registrationConfig"] = in["registrationConfig"]
	}
	d.F["customerVersion"] = d.F["customerVersion"].(float64) + 1
	d.Modified = core.Time(time.Now())
	return nil, nil
}

func (s *Service) deleteCA(c *core.Ctx, r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.caDoc(c, r.PathValue("id"))
	if err != nil {
		return nil, err
	}
	if d.F["status"] == "ACTIVE" {
		return nil, core.Errorf(406, "CertificateStateException", "CA Certificate must be deactivated (not ACTIVE) before deletion. Id: %s", d.Name)
	}
	s.drop(c, "cacert", d.Name)
	return nil, nil
}

func (s *Service) listCAs(c *core.Ctx, r *http.Request) (any, error) {
	q := r.URL.Query()
	s.mu.Lock()
	all := []obj{}
	for _, d := range s.docs(c, "cacert") {
		all = append(all, obj{"certificateArn": d.Arn, "certificateId": d.Name, "status": d.F["status"], "creationDate": d.Created})
	}
	s.mu.Unlock()
	items, next, err := pageAt(all, q.Get("marker"), q.Get("pageSize"))
	if err != nil {
		return nil, err
	}
	return obj{"certificates": items, "nextMarker": next}, nil
}

func (s *Service) certsByCA(c *core.Ctx, r *http.Request) (any, error) {
	q := r.URL.Query()
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.caDoc(c, r.PathValue("id")); err != nil {
		return nil, err
	}
	var all []obj
	for _, cert := range s.st.Certs {
		if string(cert.CaCertificateId) == r.PathValue("id") && cert.OwnedBy == c.Account {
			all = append(all, obj{"certificateArn": cert.CertificateArn, "certificateId": cert.CertificateId, "status": cert.Status,
				"creationDate": cert.CreationDate})
		}
	}
	slices.SortFunc(all, func(a, b obj) int { return strings.Compare(a["certificateId"].(string), b["certificateId"].(string)) })
	items, next, err := pageAt(all, q.Get("marker"), q.Get("pageSize"))
	if err != nil {
		return nil, err
	}
	return obj{"certificates": items, "nextMarker": next}, nil
}

// signedBy finds the registered CA certificate of the caller that signed x; lock held.
func (s *Service) signedBy(c *core.Ctx, x *x509.Certificate) *Doc {
	for _, d := range s.docs(c, "cacert") {
		b, _ := pem.Decode([]byte(d.F["pem"].(string)))
		if b == nil {
			continue
		}
		if ca, err := x509.ParseCertificate(b.Bytes); err == nil && ca.CheckSignature(x.SignatureAlgorithm, x.RawTBSCertificate, x.Signature) == nil {
			return d
		}
	}
	return nil
}

// ---- the registration code ----

func (s *Service) getRegistrationCode(c *core.Ctx, r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.doc(c, "regcode", "code")
	if d == nil {
		b := make([]byte, 32)
		_, _ = rand.Read(b)
		d = s.newDoc(c, "regcode", "regcode", "code", obj{"code": hex.EncodeToString(b)})
	}
	return obj{"registrationCode": d.F["code"]}, nil
}

func (s *Service) deleteRegistrationCode(c *core.Ctx, r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.drop(c, "regcode", "code")
	return nil, nil
}
