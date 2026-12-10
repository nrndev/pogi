package s3

import (
	"encoding/xml"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/nrndev/pogi/internal/core"
)

// What a stored ACL is. A request with a canned ACL or x-amz-grant-* headers leaves the owner's full control in
// place and keeps the extra grants in Grants (permission → header value). A request with an AccessControlPolicy
// body replaces the whole ACL, owner included, so its grants are kept in Explicit.

// ACLGrant is one grant of an explicit ACL: Type is CanonicalUser, Group or AmazonCustomerByEmail.
type ACLGrant struct {
	Type string `json:"t"`
	Val  string `json:"v"` // the ID, URI or e-mail address of the grantee
	Perm string `json:"p"`
}

const logDeliveryURI = "http://acs.amazonaws.com/groups/s3/LogDelivery"

// maxACLGrants is how many grants one ACL may hold.
const maxACLGrants = 100

// aclFromBody reads an AccessControlPolicy document. The owner is required, and so is a known permission.
func aclFromBody(body string) ([]ACLGrant, error) {
	var doc struct {
		Owner struct {
			ID string `xml:"ID"`
		} `xml:"Owner"`
		Grants []struct {
			Grantee struct {
				Type  string `xml:"type,attr"`
				ID    string `xml:"ID"`
				URI   string `xml:"URI"`
				Email string `xml:"EmailAddress"`
			} `xml:"Grantee"`
			Permission string `xml:"Permission"`
		} `xml:"AccessControlList>Grant"`
	}
	if err := xml.Unmarshal([]byte(body), &doc); err != nil || doc.Owner.ID == "" || len(doc.Grants) > maxACLGrants {
		return nil, errMalformedACL()
	}
	out := []ACLGrant{}
	for _, g := range doc.Grants {
		gr := ACLGrant{Type: g.Grantee.Type, Perm: strings.TrimSpace(g.Permission)}
		switch gr.Type {
		case "CanonicalUser":
			gr.Val = g.Grantee.ID
		case "Group":
			gr.Val = g.Grantee.URI
		case "AmazonCustomerByEmail":
			gr.Val = g.Grantee.Email
		default:
			return nil, errMalformedACL()
		}
		if gr.Val == "" || !contains(aclPerms, gr.Perm) {
			return nil, errMalformedACL()
		}
		out = append(out, gr)
	}
	return out, nil
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// explicitXML renders the grants of an explicit ACL.
func explicitXML(grants []ACLGrant) string {
	var b strings.Builder
	for _, g := range grants {
		var v strings.Builder
		xml.EscapeText(&v, []byte(g.Val))
		tag := map[string]string{"CanonicalUser": "ID", "Group": "URI", "AmazonCustomerByEmail": "EmailAddress"}[g.Type]
		fmt.Fprintf(&b, `<Grant><Grantee xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="%s"><%s>%s</%s></Grantee><Permission>%s</Permission></Grant>`, g.Type, tag, v.String(), tag, g.Perm)
	}
	return b.String()
}

// headerACL reads the ACL of a write request. x-amz-grant-* headers give exactly the grants they name; a canned ACL
// keeps the owner's full control and adds its own grants (returned as extras).
func headerACL(h http.Header) (extras map[string]string, explicit []ACLGrant) {
	for header, perm := range grantHeaders {
		for _, g := range strings.Split(h.Get(header), ",") {
			kind, val, ok := strings.Cut(strings.TrimSpace(g), "=")
			val = strings.Trim(val, `"`)
			t := map[string]string{"id": "CanonicalUser", "uri": "Group", "emailaddress": "AmazonCustomerByEmail"}[strings.ToLower(kind)]
			if ok && t != "" {
				explicit = append(explicit, ACLGrant{t, val, perm})
			}
		}
	}
	if explicit != nil {
		slices.SortFunc(explicit, func(a, b ACLGrant) int { return strings.Compare(a.Perm+a.Val, b.Perm+b.Val) })
		return nil, explicit
	}
	return grantsOf(h), nil
}

// aclRequest works out the ACL a PutBucketAcl or PutObjectAcl request sets: the extras of its headers, or the
// explicit grants of its body. A body beside a canned ACL or grant headers is refused.
func aclRequest(h http.Header, body string) (grants map[string]string, explicit []ACLGrant, err error) {
	headers := h.Get("X-Amz-Acl") != ""
	for header := range grantHeaders {
		headers = headers || h.Get(header) != ""
	}
	if strings.TrimSpace(body) == "" {
		grants, explicit = headerACL(h)
		return grants, explicit, nil
	}
	if headers {
		return nil, nil, core.Errorf(400, "UnexpectedContent", "This request does not support content")
	}
	if err := checkGrantees(body, errMalformedACL()); err != nil {
		return nil, nil, err
	}
	explicit, err = aclFromBody(body)
	return nil, explicit, err
}

// aclXML renders the whole ACL document of an owner with the grants a bucket or object holds.
func aclXML(owner string, extras map[string]string, explicit []ACLGrant) string {
	list := ""
	switch {
	case explicit != nil:
		list = explicitXML(explicit)
	default:
		list = fmt.Sprintf(`<Grant><Grantee xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="CanonicalUser"><ID>%s</ID><DisplayName>pogi</DisplayName></Grantee><Permission>FULL_CONTROL</Permission></Grant>%s`, owner, grantsXML(extras))
	}
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<AccessControlPolicy xmlns="%s"><Owner><ID>%s</ID><DisplayName>pogi</DisplayName></Owner><AccessControlList>%s</AccessControlList></AccessControlPolicy>`, xmlns, owner, list)
}

// hasLogDelivery is true when the ACL grants anything to the log delivery group.
func hasLogDelivery(extras map[string]string, explicit []ACLGrant) bool {
	for _, v := range extras {
		if strings.Contains(v, logDeliveryURI) {
			return true
		}
	}
	for _, g := range explicit {
		if g.Val == logDeliveryURI {
			return true
		}
	}
	return false
}
