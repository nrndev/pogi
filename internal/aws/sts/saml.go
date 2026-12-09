package sts

import (
	"bytes"
	"encoding/base64"
	"encoding/xml"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// samlFacts is what AssumeRoleWithSAML reads from an assertion: its Subject, issuer, audience, validity end and
// the attributes AWS defines (the roles it may assume as "role-arn,provider-arn", and the session name).
// pogi reads the facts; it does not check the XML signature.
type samlFacts struct {
	subject, subjectType, issuer, audience, session string
	notOnOrAfter, issued                            time.Time
	roles                                           []string
}

func parseSAML(doc []byte) (f samlFacts, ok bool) {
	d := xml.NewDecoder(bytes.NewReader(doc))
	var path []string
	var attr string
	for {
		tok, err := d.Token()
		if err != nil {
			return f, len(path) == 0 && f.subject+f.issuer != "" || len(f.roles) > 0
		}
		switch t := tok.(type) {
		case xml.StartElement:
			path = append(path, t.Name.Local)
			for _, a := range t.Attr {
				switch {
				case t.Name.Local == "Conditions" && a.Name.Local == "NotOnOrAfter":
					f.notOnOrAfter, _ = time.Parse(time.RFC3339, a.Value)
				case t.Name.Local == "Assertion" && a.Name.Local == "IssueInstant":
					f.issued, _ = time.Parse(time.RFC3339, a.Value)
				case t.Name.Local == "NameID" && a.Name.Local == "Format":
					f.subjectType = a.Value
				case t.Name.Local == "Attribute" && a.Name.Local == "Name":
					attr = a.Value
				}
			}
		case xml.EndElement:
			path = path[:len(path)-1]
		case xml.CharData:
			if len(path) == 0 {
				continue
			}
			text := strings.TrimSpace(string(t))
			switch path[len(path)-1] {
			case "NameID":
				f.subject = text
			case "Issuer":
				if f.issuer == "" {
					f.issuer = text
				}
			case "Audience":
				f.audience = text
			case "AttributeValue":
				switch {
				case strings.HasSuffix(attr, "/SAML/Attributes/Role"):
					f.roles = append(f.roles, text)
				case strings.HasSuffix(attr, "/SAML/Attributes/RoleSessionName"):
					f.session = text
				}
			}
		}
	}
}

// checkSAML refuses what AWS refuses before it looks at the role: an assertion that is not base64, a provider
// that does not exist, an assertion past its NotOnOrAfter, and one whose Role claim does not name this role and
// provider. It returns the facts of an assertion it could read.
func (s *Service) checkSAML(c *core.Ctx, iam roleSource, in *assumeRoleInput) (samlFacts, error) {
	raw, err := base64.StdEncoding.DecodeString(in.SAMLAssertion)
	if err != nil {
		return samlFacts{}, core.Errorf(400, "InvalidIdentityToken", "Invalid base64 SAMLResponse (Service: AWSOpenIdDiscoveryService; Status Code: 400; Error Code: AuthSamlInvalidSamlResponseException; Request ID: %s; Proxy: null)", c.RequestID)
	}
	if p, ok := s.hub.Service("iam").(interface{ HasSAMLProvider(arn string) bool }); ok && !p.HasSAMLProvider(in.PrincipalArn) {
		return samlFacts{}, core.Errorf(400, "InvalidIdentityToken", "Specified provider doesn't exist (Service: AWSOpenIdDiscoveryService; Status Code: 400; Error Code: AuthSamlManifestNotFoundException; Request ID: %s; Proxy: null)", c.RequestID)
	}
	f, ok := parseSAML(raw)
	if !ok {
		return f, nil // not an assertion pogi can read: it has nothing to check
	}
	if !f.issued.IsZero() && time.Since(f.issued) > 5*time.Minute {
		return f, core.Errorf(400, "ExpiredTokenException", "Token must be redeemed within 5 minutes of issuance")
	}
	if !f.notOnOrAfter.IsZero() && time.Now().After(f.notOnOrAfter) {
		return f, core.Errorf(400, "ExpiredTokenException", "Response has expired")
	}
	named := false
	for _, r := range f.roles {
		a, b, _ := strings.Cut(r, ",")
		named = named || (strings.TrimSpace(a) == in.RoleArn && strings.TrimSpace(b) == in.PrincipalArn) || (strings.TrimSpace(b) == in.RoleArn && strings.TrimSpace(a) == in.PrincipalArn)
	}
	if len(f.roles) > 0 && !named {
		return f, core.Errorf(400, "InvalidIdentityToken", "SAML Assertion doesn't contain the requested Role and Metadata in the attributes")
	}
	return f, nil
}
