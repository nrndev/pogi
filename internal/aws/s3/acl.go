package s3

import (
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/nrndev/pogi/internal/core"
)

// Checks of the ACLs a request sets: what the bucket's ownership setting and Block Public Access allow.

const (
	allUsers  = "http://acs.amazonaws.com/groups/global/AllUsers"
	authUsers = "http://acs.amazonaws.com/groups/global/AuthenticatedUsers"
)

// ownership is the bucket's ObjectOwnership; a bucket with no ownership controls is ObjectWriter.
func (b *Bucket) ownership() string {
	if n, err := parseNode([]byte(b.Config["ownershipControls"])); err == nil {
		if r := n.kid("Rule"); r != nil {
			return r.val("ObjectOwnership")
		}
	}
	return "ObjectWriter"
}

// blocks is true when the bucket's Block Public Access setting has the named block on.
func (b *Bucket) blocks(name string) bool {
	n, err := parseNode([]byte(b.Config["publicAccessBlock"]))
	return err == nil && n.val(name) == "true"
}

// isPublicACL is true when the request's canned ACL or grant headers (or ACL document) name everyone.
func isPublicACL(h http.Header, doc string) bool {
	switch h.Get("X-Amz-Acl") {
	case "public-read", "public-read-write", "authenticated-read":
		return true
	}
	for header := range grantHeaders {
		if v := h.Get(header); strings.Contains(v, allUsers) || strings.Contains(v, authUsers) {
			return true
		}
	}
	return strings.Contains(doc, allUsers) || strings.Contains(doc, authUsers)
}

// checkACLRequest refuses an ACL the bucket does not take. op and resource name the call in the AccessDenied text;
// set is true for PutBucketAcl and PutObjectAcl (every ACL is refused on a BucketOwnerEnforced bucket), false for a
// write that carries an ACL header (the owner's own canned ACLs are allowed there).
func checkACLRequest(c *core.Ctx, b *Bucket, h http.Header, doc, op, resource string, set bool) error {
	canned := h.Get("X-Amz-Acl")
	if canned != "" && !slices.Contains(cannedACLs, canned) {
		return argErr("x-amz-acl", canned, "")
	}
	grants := false
	for header := range grantHeaders {
		grants = grants || h.Get(header) != ""
	}
	if canned != "" && grants {
		return invalidReq("Specifying both Canned ACLs and Header Grants is not allowed")
	}
	enforced := b.ownership() == "BucketOwnerEnforced"
	if enforced && !set && (grants || canned != "" && !slices.Contains(ownerOnlyACLs, canned)) { // a write may name only an owner-only ACL there
		return core.Errorf(400, "AccessControlListNotSupported", "The bucket does not allow ACLs")
	}
	if isPublicACL(h, doc) && b.blocks("BlockPublicAcls") {
		return core.Errorf(403, "AccessDenied", "User: %s is not authorized to perform: s3:%s on resource: \"%s\" because public ACLs are prevented by the BlockPublicAcls setting in S3 Block Public Access.", c.Principal, op, resource)
	}
	if enforced && set {
		return core.Errorf(400, "AccessControlListNotSupported", "The bucket does not allow ACLs")
	}
	return nil
}

// ownerOnlyACLs are the canned ACLs a write may carry into a BucketOwnerEnforced bucket: each leaves the owner with
// FULL_CONTROL alone.
var ownerOnlyACLs = []string{"private", "bucket-owner-full-control", "bucket-owner-read"}

var cannedACLs = []string{"private", "public-read", "public-read-write", "authenticated-read", "aws-exec-read", "bucket-owner-read", "bucket-owner-full-control", "log-delivery-write"}

var (
	granteeTypes = []string{"CanonicalUser", "AmazonCustomerByEmail", "Group"}
	aclPerms     = []string{"FULL_CONTROL", "READ", "WRITE", "READ_ACP", "WRITE_ACP"}
	xsiType      = regexp.MustCompile(`xsi:type="([^"]*)"`)
)

// checkGrantees refuses an ACL or logging document whose grantee type or permission is outside S3's vocabulary.
func checkGrantees(doc string, malformed error) error {
	for _, m := range xsiType.FindAllStringSubmatch(doc, -1) {
		if !slices.Contains(granteeTypes, m[1]) {
			return malformed
		}
	}
	n, err := parseNode([]byte(doc))
	if err != nil {
		return malformed
	}
	var walk func(*node) bool
	walk = func(n *node) bool {
		if n.name == "Permission" && !slices.Contains(aclPerms, strings.TrimSpace(n.text)) {
			return false
		}
		for _, k := range n.kids {
			if !walk(k) {
				return false
			}
		}
		return true
	}
	if !walk(n) {
		return malformed
	}
	return nil
}

func errMalformedACL() error {
	return core.Errorf(400, "MalformedACLError", "The XML you provided was not well-formed or did not validate against our published schema")
}

// ---- bucket configuration documents with closed vocabularies ----

func parseDoc(body []byte, root string) (*node, error) {
	if len(strings.TrimSpace(string(body))) == 0 {
		return nil, core.Errorf(400, "MissingRequestBodyError", "Request Body is empty")
	}
	n, err := parseNode(body)
	if err != nil || n.name != root {
		return nil, errMalformed()
	}
	return n, nil
}

func validateAccelerate(body []byte) error {
	n, err := parseDoc(body, "AccelerateConfiguration")
	if err != nil {
		return err
	}
	return conform(n, kids{"Status": {enum: []string{"Enabled", "Suspended"}}})
}

func validateEncryption(body []byte) error {
	n, err := parseDoc(body, "ServerSideEncryptionConfiguration")
	if err != nil {
		return err
	}
	return conform(n, kids{"Rule": {many: true, group: true, kids: kids{
		"ApplyServerSideEncryptionByDefault": {group: true, kids: kids{"SSEAlgorithm": {req: true, enum: sseMethods}, "KMSMasterKeyID": {}}},
		"BucketKeyEnabled":                   {enum: []string{"true", "false"}},
		"BlockedEncryptionTypes":             {group: true, kids: kids{"EncryptionType": {many: true, enum: []string{"NONE", "SSE-C"}}}}}}})
}

func validateLogging(body []byte) error {
	n, err := parseDoc(body, "BucketLoggingStatus")
	if err != nil {
		return err
	}
	grantee := kids{"ID": {}, "DisplayName": {}, "EmailAddress": {}, "URI": {}}
	if err := conform(n, kids{"LoggingEnabled": {group: true, kids: kids{"TargetBucket": {req: true}, "TargetPrefix": {},
		"TargetGrants": {group: true, kids: kids{"Grant": {many: true, group: true, kids: kids{"Grantee": {group: true, kids: grantee}, "Permission": {}}}}},
		"TargetObjectKeyFormat": {group: true, kids: kids{"SimplePrefix": {group: true}, "PartitionedPrefix": {group: true,
			kids: kids{"PartitionDateSource": {enum: []string{"EventTime", "DeliveryTime"}}}}}}}}}); err != nil {
		return err
	}
	if err := checkGrantees(string(body), errMalformed()); err != nil {
		return err
	}
	if le := n.kid("LoggingEnabled"); le != nil {
		if f := le.kid("TargetObjectKeyFormat"); f != nil && f.kid("SimplePrefix") != nil && f.kid("PartitionedPrefix") != nil {
			return errMalformed() // the two key formats exclude each other
		}
		for _, g := range le.kid("TargetGrants").all("Grant") {
			gt := g.kid("Grantee")
			if id := gt.val("ID"); gt.kid("ID") != nil && !canonicalID.MatchString(id) {
				return argErr("ID", id, "Invalid id")
			}
			if u := gt.val("URI"); gt.kid("URI") != nil && !slices.Contains([]string{allUsers, authUsers, logDeliveryURI}, u) {
				return argErr("URI", u, "Invalid group uri")
			}
		}
	}
	return nil
}

var canonicalID = regexp.MustCompile(`^[0-9a-f]{64}$`)

// checkLoggingTarget refuses a log target that is not a bucket here, is a directory bucket, or has bucket-owner
// enforced ownership while the request names target grants.
func (s *Service) checkLoggingTarget(body []byte) error {
	n, err := parseNode(body)
	if err != nil {
		return nil
	}
	le := n.kid("LoggingEnabled")
	if le == nil {
		return nil
	}
	target := le.val("TargetBucket")
	s.mu.RLock()
	defer s.mu.RUnlock()
	t := s.st.Buckets[target]
	if t == nil || isDirectoryName(target) {
		return core.Errorf(400, "InvalidTargetBucketForLogging", "The target bucket for logging does not exist")
	}
	if le.kid("TargetGrants") != nil && t.ownership() == "BucketOwnerEnforced" {
		return core.Errorf(400, "AccessControlListNotSupported", "Target grants not allowed for bucket owner enforced buckets")
	}
	return nil
}

func validateObjectLock(body []byte) error {
	n, err := parseDoc(body, "ObjectLockConfiguration")
	if err != nil {
		return err
	}
	return conform(n, kids{"ObjectLockEnabled": {enum: []string{"Enabled"}}, "Rule": {group: true, kids: kids{"DefaultRetention": {group: true,
		kids: kids{"Mode": {enum: wormModes}, "Days": {}, "Years": {}}}}}})
}

func validateOwnership(body []byte) error {
	n, err := parseDoc(body, "OwnershipControls")
	if err != nil {
		return err
	}
	return conform(n, kids{"Rule": {req: true, many: true, group: true, kids: kids{"ObjectOwnership": {req: true, enum: []string{"BucketOwnerPreferred", "ObjectWriter", "BucketOwnerEnforced"}}}}})
}

func validatePublicAccessBlock(body []byte) error {
	n, err := parseDoc(body, "PublicAccessBlockConfiguration")
	if err != nil {
		return err
	}
	return conform(n, kids{"BlockPublicAcls": {}, "IgnorePublicAcls": {}, "BlockPublicPolicy": {}, "RestrictPublicBuckets": {}})
}

// validateRestore checks the closed vocabularies of a RestoreObject request; the select and output parts are not read.
func validateRestore(body []byte) error {
	if len(strings.TrimSpace(string(body))) == 0 {
		return nil
	}
	n, err := parseDoc(body, "RestoreRequest")
	if err != nil {
		return err
	}
	tiers := []string{"", "Standard", "Bulk", "Expedited"}
	if g := n.kid("GlacierJobParameters"); g != nil && (g.kid("Tier") == nil || !slices.Contains(tiers, g.val("Tier"))) ||
		!slices.Contains(tiers, n.val("Tier")) || !slices.Contains([]string{"", "SELECT"}, n.val("Type")) {
		return errMalformed()
	}
	return nil
}

// restoreObject answers RestoreObject: only an archived object (Glacier Flexible Retrieval or Deep Archive) can be restored.
// pogi keeps no restore state: the object stays readable.
func (s *Service) restoreObject(w http.ResponseWriter, r *http.Request, c *core.Ctx, bucket, key string) error {
	body, _, err := readBody(r)
	if err != nil {
		return err
	}
	if err := validateRestore(body); err != nil {
		return err
	}
	return s.withBucket(bucket, false, func(b *Bucket) error {
		o, err := lookup(w, b, key, r.URL.Query().Get("versionId"))
		if err != nil {
			return err
		}
		if o.StorageClass != "GLACIER" && o.StorageClass != "DEEP_ARCHIVE" {
			return core.Errorf(403, "InvalidObjectState", "Restore is not allowed for the object's current storage class")
		}
		w.WriteHeader(http.StatusAccepted)
		return nil
	})
}

// canonicalPublicAccessBlock is the document S3 keeps: all four blocks, false for one the request left out or gave no "true".
func canonicalPublicAccessBlock(body []byte) string {
	n, _ := parseNode(body)
	doc := `<PublicAccessBlockConfiguration xmlns="` + xmlns + `">`
	for _, name := range []string{"BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"} {
		doc += "<" + name + ">" + strconv.FormatBool(n.val(name) == "true") + "</" + name + ">"
	}
	return doc + "</PublicAccessBlockConfiguration>"
}
