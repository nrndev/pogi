package cloudfront

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/nrndev/pogi/internal/core"
)

// Checks for the resources that name each other: field level encryption configs name
// profiles, profiles name public keys. Wording is AWS's.

type fleProfile struct {
	Entities  []fleEntity `xml:"EncryptionEntities>Items>EncryptionEntity"`
	EntitiesQ *int        `xml:"EncryptionEntities>Quantity"`
}

type fleEntity struct {
	PublicKeyId string
	Patterns    []string `xml:"FieldPatterns>Items>FieldPattern"`
	PatternsQ   *int     `xml:"FieldPatterns>Quantity"`
}

func checkFLEProfile(s *Service, account, cfg string, _ *Item) error {
	var p fleProfile
	if err := parse(cfg, &p); err != nil {
		return invalid("The FieldLevelEncryptionProfileConfig is malformed: %v", err)
	}
	if p.EntitiesQ != nil && *p.EntitiesQ != len(p.Entities) {
		return mismatch("EncryptionEntities", *p.EntitiesQ, len(p.Entities))
	}
	for _, e := range p.Entities {
		if e.PatternsQ != nil && *e.PatternsQ != len(e.Patterns) {
			return mismatch("FieldPatterns", *e.PatternsQ, len(e.Patterns))
		}
		if s.item(account, publicKeys, e.PublicKeyId) == nil {
			return publicKeys.missing()
		}
		for i, a := range e.Patterns {
			for j, b := range e.Patterns {
				if i != j && strings.HasSuffix(b, "*") && strings.HasPrefix(a, strings.TrimSuffix(b, "*")) {
					return invalid("The parameter FieldPattern cannot start with a prefix field pattern already present in the encryption entity.")
				}
			}
		}
	}
	return nil
}

type fleConfig struct {
	QueryArgQ   *int     `xml:"QueryArgProfileConfig>QueryArgProfiles>Quantity"`
	QueryArgIDs []string `xml:"QueryArgProfileConfig>QueryArgProfiles>Items>QueryArgProfile>ProfileId"`
	ContentQ    *int     `xml:"ContentTypeProfileConfig>ContentTypeProfiles>Quantity"`
	ContentIDs  []string `xml:"ContentTypeProfileConfig>ContentTypeProfiles>Items>ContentTypeProfile>ProfileId"`
}

func checkFLEConfig(s *Service, account, cfg string, old *Item) error {
	var c fleConfig
	if err := parse(cfg, &c); err != nil {
		return invalid("The FieldLevelEncryptionConfig is malformed: %v", err)
	}
	if old != nil && !strings.Contains(cfg, "<QueryArgProfileConfig") {
		return core.Errorf(400, "IllegalUpdate", "QueryArgProfileConfig is required for updates")
	}
	if c.QueryArgQ != nil && *c.QueryArgQ != len(c.QueryArgIDs) {
		return mismatch("QueryArgProfiles", *c.QueryArgQ, len(c.QueryArgIDs))
	}
	if c.ContentQ != nil && *c.ContentQ != len(c.ContentIDs) {
		return mismatch("ContentTypeProfiles", *c.ContentQ, len(c.ContentIDs))
	}
	for _, id := range append(c.QueryArgIDs, c.ContentIDs...) {
		if s.item(account, fleProfiles, id) == nil {
			return fleProfiles.missing()
		}
	}
	if len(c.QueryArgIDs) == 0 && len(c.ContentIDs) == 0 {
		return core.Errorf(400, "QueryArgProfileEmpty", "The query arg profile in field level encryption config cannot be empty when content type profile is empty or when no default profile id is given in any content type profile.")
	}
	return nil
}

// fillFLEConfig adds what AWS adds to a field level encryption config: an empty
// query arg profile config and a URL-encoded content type profile when they are
// absent. A config that names query arg profiles reads back with
// ForwardWhenQueryArgProfileIsUnknown false, as AWS answers it.
func fillFLEConfig(c string) string {
	c = fillTop(c, []element{comment})
	var q struct {
		N *int `xml:"QueryArgProfileConfig>QueryArgProfiles>Quantity"`
	}
	parse(c, &q)
	named := q.N != nil && *q.N > 0
	// Without a ContentTypeProfileConfig of its own, a config that names query-arg
	// profiles is answered with ForwardWhenQueryArgProfileIsUnknown false.
	flip := named && !strings.Contains(c, "<ContentTypeProfileConfig")
	if !strings.Contains(c, "<QueryArgProfileConfig") {
		c += "<QueryArgProfileConfig><ForwardWhenQueryArgProfileIsUnknown>true</ForwardWhenQueryArgProfileIsUnknown><QueryArgProfiles><Quantity>0</Quantity><Items></Items></QueryArgProfiles></QueryArgProfileConfig>"
	} else if flip {
		c = strings.Replace(c, "<ForwardWhenQueryArgProfileIsUnknown>true<", "<ForwardWhenQueryArgProfileIsUnknown>false<", 1)
	}
	if !strings.Contains(c, "<ContentTypeProfileConfig") {
		c += "<ContentTypeProfileConfig><ForwardWhenContentTypeIsUnknown>" + fmt.Sprint(!named) + "</ForwardWhenContentTypeIsUnknown><ContentTypeProfiles><Quantity>1</Quantity><Items><ContentTypeProfile><Format>URLEncoded</Format><ProfileId></ProfileId><ContentType>application/x-www-form-urlencoded</ContentType></ContentTypeProfile></Items></ContentTypeProfiles></ContentTypeProfileConfig>"
	}
	return c
}

var nameChars = regexp.MustCompile(`^[A-Za-z0-9_-]*$`)

// checkKeyGroup holds a key group to AWS's bounds: a name of letters, digits, - and _ up to 128
// long, a comment up to 128, and members that are public keys of the account.
func checkKeyGroup(s *Service, account, cfg string, _ *Item) error {
	var g struct {
		Name, Comment string
		Keys          []string `xml:"Items>PublicKey"`
	}
	if err := parse(cfg, &g); err != nil {
		return invalid("The KeyGroupConfig is malformed: %v", err)
	}
	switch {
	case len(g.Keys) == 0:
		return invalid("The parameter publicKeyIdsList is invalid.")
	case len(g.Name) > 128:
		return invalid("The parameter KeyGroupName is too big.")
	case !nameChars.MatchString(g.Name):
		return invalid("The parameter Name contains illegal characters.")
	case len(g.Comment) > 128:
		return invalid("The parameter Comment is too big.")
	}
	for _, id := range g.Keys {
		if s.item(account, publicKeys, id) == nil {
			return invalid("The specified CloudFront public key does not exist in key group.")
		}
	}
	return nil
}

// checkPublicKey keeps a public key's name and key material from changing, and holds a new one
// to AWS's bounds: a 2048-bit RSA, P-256 or Ed25519 key in PEM.
func checkPublicKey(_ *Service, _, cfg string, old *Item) error {
	var n, o struct{ Name, EncodedKey, Comment string }
	if err := parse(cfg, &n); err != nil || old != nil && parse(old.Config, &o) != nil {
		return invalid("The PublicKeyConfig is malformed.")
	}
	if len(n.Comment) > 128 {
		return invalid("The parameter Comment is too big.")
	}
	if old != nil {
		if n.Name != o.Name || n.EncodedKey != o.EncodedKey {
			return core.Errorf(400, "CannotChangeImmutablePublicKeyFields", "You cannot modify encoded material and name of a public key once created.")
		}
		return nil
	}
	switch {
	case len(n.Name) > 128:
		return invalid("The parameter PublicKeyName is too big.")
	case !nameChars.MatchString(n.Name):
		return invalid("The parameter PublicKey:Name contains illegal characters.")
	}
	bad := invalid("Your request contains empty/invalid/out of limits RSA Encoded Key")
	block, _ := pem.Decode([]byte(n.EncodedKey))
	if block == nil || block.Type != "PUBLIC KEY" {
		return bad
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return bad
	}
	switch k := key.(type) {
	case *rsa.PublicKey:
		if k.N.BitLen() != 2048 {
			return bad
		}
	case *ecdsa.PublicKey:
		if k.Curve != elliptic.P256() {
			return bad
		}
	case ed25519.PublicKey:
	default:
		return bad
	}
	return nil
}

// A response headers policy may not set or remove the headers CloudFront manages.
var managedHeaders = strings.Fields(`connection content-encoding content-length expect host keep-alive proxy-authenticate proxy-authorization
	proxy-connection trailer transfer-encoding upgrade via warning x-cache x-forwarded-proto x-real-ip`)

func checkHeadersPolicy(_ *Service, _, cfg string, _ *Item) error {
	var p struct {
		Custom []string `xml:"CustomHeadersConfig>Items>ResponseHeadersPolicyCustomHeader>Header"`
		Remove []string `xml:"RemoveHeadersConfig>Items>ResponseHeadersPolicyRemoveHeader>Header"`
		CSP    string   `xml:"SecurityHeadersConfig>ContentSecurityPolicy>ContentSecurityPolicy"`
	}
	if err := parse(cfg, &p); err != nil {
		return invalid("The ResponseHeadersPolicyConfig is malformed: %v", err)
	}
	blocked := func(h string) bool {
		h = strings.ToLower(h)
		return slices.Contains(managedHeaders, h) || strings.HasPrefix(h, "x-amz-cf-") || strings.HasPrefix(h, "x-amzn-") || strings.HasPrefix(h, "x-edge-") || strings.HasPrefix(h, "x-accel-")
	}
	switch {
	case len(p.Custom) > 10:
		return core.Errorf(400, "TooManyCustomHeadersInResponseHeadersPolicy", "Your request contains more headers in the Response Headers Policy than are allowed.")
	case len(p.CSP) > 1783:
		return core.Errorf(400, "TooLongCSPInResponseHeadersPolicy", "Your request contains longer Content Security Policy value in the Response Headers Policy than is allowed.")
	}
	for _, h := range p.Remove {
		if blocked(h) {
			return invalid("The parameter RemoveHeaders contains %s that is not allowed.", h)
		}
	}
	return nil
}

// fillKeyGroup drops a key group's repeated members, as AWS does.
func fillKeyGroup(c string) string {
	c = fillTop(c, []element{comment})
	var g struct {
		Keys []string `xml:"Items>PublicKey"`
	}
	parse(c, &g)
	var keys []string
	for _, k := range g.Keys {
		if !slices.Contains(keys, k) {
			keys = append(keys, k)
		}
	}
	if len(keys) == len(g.Keys) {
		return c
	}
	var b strings.Builder
	for _, k := range keys {
		el(&b, "PublicKey", k)
	}
	i := strings.Index(c, "<Items>")
	j := strings.Index(c, "</Items>")
	if i < 0 || j < i {
		return c
	}
	return c[:i] + "<Items>" + b.String() + c[j:]
}
