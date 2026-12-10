package s3

import (
	"bytes"
	"encoding/base64"
	"encoding/xml"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/nrndev/pogi/internal/core"
)

// The four bucket configurations kept by id: analytics, inventory, metrics and intelligent-tiering.
// Each is stored as the document the client sent, in Bucket.Config under "<subresource>/<id>".

type idFamily struct {
	sub      string // the query name
	name     string // PutBucket<name>Configuration
	list     string // root element of the list answer
	item     string // root element of one configuration
	validate func(id string, n *node) error
}

var idFamilies = []*idFamily{
	{"analytics", "Analytics", "ListBucketAnalyticsConfigurationsResult", "AnalyticsConfiguration", validateAnalytics},
	{"inventory", "Inventory", "ListInventoryConfigurationsResult", "InventoryConfiguration", validateInventory},
	{"metrics", "Metrics", "ListMetricsConfigurationsResult", "MetricsConfiguration", validateMetrics},
	{"intelligent-tiering", "IntelligentTiering", "ListIntelligentTieringConfigurationsResult", "IntelligentTieringConfiguration", validateTiering},
}

func familyOf(q url.Values) *idFamily {
	for _, f := range idFamilies {
		if q.Has(f.sub) {
			return f
		}
	}
	return nil
}

func errMalformed() error {
	return core.Errorf(400, "MalformedXML", "The XML you provided was not well-formed or did not validate against our published schema")
}
func errConfigID() error {
	return core.Errorf(400, "InvalidConfigurationId", "The specified configuration id is invalid.")
}
func errNoConfig() error {
	return core.Errorf(404, "NoSuchConfiguration", "The specified configuration does not exist.")
}

var configIDPattern = regexp.MustCompile(`^[a-zA-Z0-9\-_.]+$`)

// tokenPrefix marks a continuation token pogi made, so a made-up one is refused as S3 refuses it.
const tokenPrefix = "pogi:"

func (f *idFamily) key(id string) string { return f.sub + "/" + id }

// route names the operation of a request on a family: an id picks one configuration, a GET without id lists them.
func (s *Service) routeFamily(f *idFamily, r *http.Request) (string, handler) {
	switch r.Method {
	case http.MethodPut:
		return "PutBucket" + f.name + "Configuration", s.putFamily(f)
	case http.MethodDelete:
		return "DeleteBucket" + f.name + "Configuration", s.deleteFamily(f)
	case http.MethodGet:
		if r.URL.Query().Has("id") {
			return "GetBucket" + f.name + "Configuration", s.getFamily(f)
		}
		return "ListBucket" + f.name + "Configurations", s.listFamily(f)
	}
	return "Unknown", nil
}

func (s *Service) putFamily(f *idFamily) handler {
	return func(w http.ResponseWriter, r *http.Request, c *core.Ctx, bucket, _ string) error {
		body, _, err := readBody(r)
		if err != nil {
			return err
		}
		id := r.URL.Query().Get("id")
		if id == "" {
			if f.sub == "inventory" { // S3 answers an inventory put without an id with a server error
				return core.Errorf(500, "InternalError", "We encountered an internal error. Please try again.")
			}
			return errConfigID()
		}
		n, err := parseNode(body)
		if err != nil || n.name != f.item {
			return errMalformed()
		}
		if err := f.validate(id, n); err != nil {
			return err
		}
		err = s.withBucket(bucket, true, func(b *Bucket) error {
			if _, ok := b.Config[f.key(id)]; !ok { // a bucket holds at most 1000 of a family
				n := 0
				for k := range b.Config {
					if strings.HasPrefix(k, f.sub+"/") {
						n++
					}
				}
				if n >= 1000 {
					return core.Errorf(400, "TooManyConfigurations", "You have attempted to create more configurations than the 1000 allowed.")
				}
			}
			b.Config[f.key(id)] = string(body)
			s.journalBucket(b)
			return nil
		})
		if err != nil {
			return err
		}
		w.WriteHeader(http.StatusNoContent)
		return nil
	}
}

func (s *Service) getFamily(f *idFamily) handler {
	return func(w http.ResponseWriter, r *http.Request, c *core.Ctx, bucket, _ string) error {
		id := r.URL.Query().Get("id")
		if id == "" {
			return errConfigID()
		}
		var doc string
		err := s.withBucket(bucket, false, func(b *Bucket) error {
			if doc = b.Config[f.key(id)]; doc == "" {
				return errNoConfig()
			}
			return nil
		})
		if err != nil {
			return err
		}
		w.Header().Set("Content-Type", "application/xml")
		io.WriteString(w, doc)
		return nil
	}
}

func (s *Service) deleteFamily(f *idFamily) handler {
	return func(w http.ResponseWriter, r *http.Request, c *core.Ctx, bucket, _ string) error {
		id := r.URL.Query().Get("id")
		if id == "" {
			return errConfigID()
		}
		return s.withBucket(bucket, true, func(b *Bucket) error {
			if _, ok := b.Config[f.key(id)]; !ok {
				return errNoConfig()
			}
			delete(b.Config, f.key(id))
			s.journalBucket(b)
			w.WriteHeader(http.StatusNoContent)
			return nil
		})
	}
}

// listPage is how many configurations one list answer holds, as on S3.
const listPage = 100

func (s *Service) listFamily(f *idFamily) handler {
	return func(w http.ResponseWriter, r *http.Request, c *core.Ctx, bucket, _ string) error {
		q := r.URL.Query()
		after := ""
		if q.Has("continuation-token") && q.Get("continuation-token") != "" {
			raw, err := base64.RawURLEncoding.DecodeString(q.Get("continuation-token"))
			if err != nil || !strings.HasPrefix(string(raw), tokenPrefix) {
				return core.Errorf(400, "MalformedContinuationToken", "The continuation-token you provided invalid.")
			}
			after = strings.TrimPrefix(string(raw), tokenPrefix)
		}
		var b2 strings.Builder
		b2.WriteString(xml.Header + "<" + f.list + ` xmlns="` + xmlns + `">`)
		err := s.withBucket(bucket, false, func(b *Bucket) error {
			var ids []string
			for k := range b.Config {
				if id, ok := strings.CutPrefix(k, f.sub+"/"); ok && id > after {
					ids = append(ids, id)
				}
			}
			slices.Sort(ids)
			truncated := len(ids) > listPage
			if truncated {
				ids = ids[:listPage]
			}
			if q.Has("continuation-token") {
				b2.WriteString("<ContinuationToken>")
				xml.EscapeText(&b2, []byte(q.Get("continuation-token")))
				b2.WriteString("</ContinuationToken>")
			}
			if truncated {
				b2.WriteString("<NextContinuationToken>" + base64.RawURLEncoding.EncodeToString([]byte(tokenPrefix+ids[len(ids)-1])) + "</NextContinuationToken>")
			}
			b2.WriteString("<IsTruncated>" + strconv.FormatBool(truncated) + "</IsTruncated>")
			for _, id := range ids {
				b2.WriteString(stripXMLNS(b.Config[f.key(id)], f.item))
			}
			return nil
		})
		if err != nil {
			return err
		}
		b2.WriteString("</" + f.list + ">")
		w.Header().Set("Content-Type", "application/xml")
		io.WriteString(w, b2.String())
		return nil
	}
}

// stripXMLNS drops the xml header and the namespace of a stored document so it nests in a list answer.
func stripXMLNS(doc, root string) string {
	if i := strings.Index(doc, "<"+root); i > 0 {
		doc = doc[i:]
	}
	end := strings.Index(doc, ">")
	if end < 0 {
		return doc
	}
	return xmlnsAttr.ReplaceAllString(doc[:end], "") + doc[end:]
}

var xmlnsAttr = regexp.MustCompile(`\sxmlns="[^"]*"`)

// ---- a small XML tree, so each configuration can be checked against its schema ----

type node struct {
	name string
	text string
	kids []*node
}

func parseNode(b []byte) (*node, error) {
	d := xml.NewDecoder(bytes.NewReader(b))
	var stack []*node
	var root *node
	for {
		t, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		switch t := t.(type) {
		case xml.StartElement:
			n := &node{name: t.Name.Local}
			if len(stack) > 0 {
				p := stack[len(stack)-1]
				p.kids = append(p.kids, n)
			} else if root != nil {
				return nil, io.ErrUnexpectedEOF
			} else {
				root = n
			}
			stack = append(stack, n)
		case xml.EndElement:
			stack = stack[:len(stack)-1]
		case xml.CharData:
			if len(stack) > 0 {
				stack[len(stack)-1].text += string(t)
			}
		}
	}
	if root == nil || len(stack) > 0 {
		return nil, io.ErrUnexpectedEOF
	}
	return root, nil
}

func (n *node) kid(name string) *node {
	if n == nil { // an absent element: lookups through it find nothing
		return nil
	}
	for _, k := range n.kids {
		if k.name == name {
			return k
		}
	}
	return nil
}

func (n *node) all(name string) []*node {
	if n == nil { // an absent element: lookups through it find nothing
		return nil
	}
	var out []*node
	for _, k := range n.kids {
		if k.name == name {
			out = append(out, k)
		}
	}
	return out
}

// val is the text of a child, "" when absent.
func (n *node) val(name string) string {
	if k := n.kid(name); k != nil {
		return strings.TrimSpace(k.text)
	}
	return ""
}

// rule describes one allowed child: req means it must be there, many that it may repeat, enum the allowed text,
// kids the allowed children of a child with children. A rule with no kids and no enum is a text leaf.
type rule struct {
	req, many, nonEmpty bool
	enum                []string
	kids                map[string]rule
	group               bool // has children (an empty one is still allowed to be absent of them)
}

type kids = map[string]rule

// conform checks a node against the rules; anything unknown, missing, repeated or outside its enum is malformed.
func conform(n *node, rules kids) error {
	for _, k := range n.kids {
		if _, ok := rules[k.name]; !ok {
			return errMalformed()
		}
	}
	for name, r := range rules {
		ks := n.all(name)
		switch {
		case len(ks) == 0 && r.req:
			return errMalformed()
		case len(ks) > 1 && !r.many:
			return errMalformed()
		}
		for _, k := range ks {
			text := strings.TrimSpace(k.text)
			switch {
			case r.group:
				if err := conform(k, r.kids); err != nil {
					return err
				}
			case len(k.kids) > 0:
				return errMalformed()
			case r.enum != nil && !slices.Contains(r.enum, text):
				return errMalformed()
			case r.nonEmpty && text == "":
				return errMalformed()
			}
		}
	}
	return nil
}

var (
	tagRule    = rule{group: true, many: true, kids: kids{"Key": {req: true}, "Value": {req: true}}}
	prefixRule = rule{}
)

// checkID checks the id the way a family wants: the query id was given, the document id is well formed, they match.
// short names the error when the id is outside 1 to 64 characters or has other characters.
func checkID(id string, n *node, idErr func(pattern, length bool) error) error {
	doc := n.val("Id")
	for _, x := range []string{id, doc} {
		if !configIDPattern.MatchString(x) {
			return idErr(true, false)
		}
		if len(x) > 64 {
			return idErr(false, true)
		}
	}
	return nil
}

func malformedID(bool, bool) error { return errMalformed() }

// ---- metrics ----

func validateMetrics(id string, n *node) error {
	if err := conform(n, kids{"Id": {req: true}, "Filter": {group: true, kids: kids{"Prefix": prefixRule, "Tag": {group: true, kids: tagRule.kids},
		"AccessPointArn": {}, "And": {group: true, kids: kids{"Prefix": prefixRule, "Tag": tagRule, "AccessPointArn": {}}}}}}); err != nil {
		return err
	}
	if err := checkID(id, n, malformedID); err != nil {
		return err
	}
	if n.val("Id") != id {
		return errMalformed()
	}
	f := n.kid("Filter")
	if f == nil {
		return nil
	}
	if len(f.kids) != 1 { // exactly one of Prefix, Tag, AccessPointArn, And
		return errMalformed()
	}
	if err := metricsFilterPart(f, 1024); err != nil {
		return err
	}
	if and := f.kid("And"); and != nil {
		if len(and.kids) < 2 {
			return errMalformed()
		}
		return metricsFilterPart(and, 1024)
	}
	return nil
}

var accessPointARN = regexp.MustCompile(`^arn:aws[a-z-]*:s3:[a-z0-9-]+:[0-9]{12}:accesspoint/[A-Za-z0-9.-]+$`)

func metricsFilterPart(f *node, maxPrefix int) error {
	if p := f.kid("Prefix"); p != nil && len(p.text) > maxPrefix {
		return errMalformed()
	}
	for _, t := range f.all("Tag") {
		if t.val("Key") == "" || len(t.val("Key")) > 128 {
			return errMalformed()
		}
	}
	if a := f.kid("AccessPointArn"); a != nil && !accessPointARN.MatchString(strings.TrimSpace(a.text)) {
		return errMalformed()
	}
	return nil
}

// ---- analytics and intelligent-tiering share the filter ----

type filterErrs struct{ prefixEmpty, tag, andFew string }

func filterRules() rule {
	return rule{group: true, kids: kids{"Prefix": prefixRule, "Tag": {group: true, kids: tagRule.kids},
		"And": {group: true, kids: kids{"Prefix": prefixRule, "Tag": tagRule}}}}
}

// checkFilter applies the semantic rules of an analytics or intelligent-tiering filter.
func checkFilter(f *node, e filterErrs, codeAnd string, uniqueTags bool) error {
	if f == nil {
		return nil
	}
	if len(f.kids) != 1 {
		return errMalformed()
	}
	part := func(p *node) error {
		if x := p.kid("Prefix"); x != nil {
			if strings.TrimSpace(x.text) == "" {
				return core.Errorf(400, "InvalidPrefix", "%s", e.prefixEmpty)
			}
			if len(x.text) > 1024 {
				return core.Errorf(400, "InvalidPrefix", "Filter Prefix cannot be longer than 1024 bytes.")
			}
		}
		for _, t := range p.all("Tag") {
			if k := t.val("Key"); k == "" || len(k) > 128 {
				return core.Errorf(400, "InvalidTag", "%s", e.tag)
			}
		}
		return nil
	}
	if err := part(f); err != nil {
		return err
	}
	and := f.kid("And")
	if and == nil {
		return nil
	}
	if len(and.kids) < 2 {
		return core.Errorf(400, codeAnd, "%s", e.andFew)
	}
	if err := part(and); err != nil {
		return err
	}
	if uniqueTags {
		seen := map[string]bool{}
		for _, t := range and.all("Tag") {
			if seen[t.val("Key")] {
				return core.Errorf(400, codeAnd, "All Tag Keys in an And must be unique. Found duplicate entry for %s.", t.val("Key"))
			}
			seen[t.val("Key")] = true
		}
	}
	return nil
}

// ---- analytics ----

func validateAnalytics(id string, n *node) error {
	if err := conform(n, kids{"Id": {req: true}, "Filter": filterRules(), "StorageClassAnalysis": {req: true, group: true, kids: kids{
		"DataExport": {group: true, kids: kids{"OutputSchemaVersion": {req: true, enum: []string{"V_1"}},
			"Destination": {req: true, group: true, kids: kids{"S3BucketDestination": {req: true, group: true, kids: kids{
				"Format": {req: true, enum: []string{"CSV"}}, "BucketAccountId": {}, "Bucket": {req: true}, "Prefix": {}}}}}}}}}}); err != nil {
		if n.kid("StorageClassAnalysis") == nil {
			return core.Errorf(400, "MissingStorageClassAnalysis", "Storage Class Analysis cannot be null.")
		}
		return err
	}
	err := checkID(id, n, func(pattern, length bool) error {
		if pattern {
			return core.Errorf(400, "InvalidConfigId", `Config Id does not match the pattern ^[a-zA-Z0-9\-_.]+$`)
		}
		return core.Errorf(400, "InvalidConfigId", "Config Id should not be more than 1 char and less than 64 chars in length")
	})
	if err != nil {
		return err
	}
	if n.val("Id") != id {
		return errMalformed()
	}
	if err := checkFilter(n.kid("Filter"), filterErrs{
		prefixEmpty: "Filter Prefix should be set to a valid non-empty value or not set at all.",
		tag:         "Tag Key cannot be empty or longer than 128 chars.",
		andFew:      "Number of tags should not be less than 1 and more than 10 within And. And cannot contain less than 2 elements.",
	}, "InvalidAnd", false); err != nil {
		return err
	}
	if de := n.kid("StorageClassAnalysis").kid("DataExport"); de != nil {
		d := de.kid("Destination").kid("S3BucketDestination")
		return checkBucketARN(d.val("Bucket"), "InvalidDestination")
	}
	return nil
}

// checkBucketARN checks a destination bucket: a plain s3 ARN with no region, account or key part.
func checkBucketARN(arn, code string) error {
	if arn == "" || !strings.HasPrefix(arn, "arn:") {
		return core.Errorf(400, code, "Invalid bucket ARN.")
	}
	parts := strings.SplitN(arn, ":", 6)
	switch {
	case len(parts) != 6:
		return core.Errorf(400, code, "Invalid bucket ARN.")
	case parts[2] != "s3":
		return core.Errorf(400, code, "Bucket ARN must have the s3 vendor.")
	case parts[3] != "":
		return core.Errorf(400, code, "Bucket ARN should not specify a region.")
	case parts[4] != "":
		return core.Errorf(400, code, "Bucket ARN should not specify a namespace.")
	case strings.Contains(parts[5], "/") || parts[5] == "":
		return core.Errorf(400, code, "Invalid Bucket Name: %s", parts[5])
	}
	return nil
}

// ---- intelligent-tiering ----

func validateTiering(id string, n *node) error {
	if err := conform(n, kids{"Id": {req: true}, "Filter": filterRules(), "Status": {req: true, enum: []string{"Enabled", "Disabled"}},
		"Tiering": {req: true, many: true, group: true, kids: kids{"Days": {req: true}, "AccessTier": {req: true, enum: []string{"ARCHIVE_ACCESS", "DEEP_ARCHIVE_ACCESS"}}}}}); err != nil {
		return err
	}
	err := checkID(id, n, func(pattern, length bool) error {
		if pattern {
			return core.Errorf(400, "InvalidConfigId", `Config Id does not match the pattern ^[a-zA-Z0-9\-_.]+$`)
		}
		return core.Errorf(400, "InvalidConfigId", "Config Id should be more than 1 character and less than 64 characters in length.")
	})
	if err != nil {
		return err
	}
	if n.val("Id") != id {
		return errMalformed()
	}
	if err := checkFilter(n.kid("Filter"), filterErrs{
		prefixEmpty: "Filter Prefix should be set to a valid non-empty value or not set at all.",
		tag:         "Tag Key cannot be null or empty.",
		andFew:      "Number of Prefixes and Tags combined cannot be less than 2. And cannot contain less than 2 elements.",
	}, "InvalidAnd", true); err != nil {
		return err
	}
	days := map[string]int{}
	for _, t := range n.all("Tiering") {
		tier := t.val("AccessTier")
		d, err := strconv.Atoi(t.val("Days"))
		if err != nil {
			return errMalformed()
		}
		if _, dup := days[tier]; dup {
			return core.Errorf(400, "InvalidAccessTier", "All Access Tiers in a configuration must be unique. Found duplicate entry for %s.", tier)
		}
		days[tier] = d
		min := map[string]int{"ARCHIVE_ACCESS": 90, "DEEP_ARCHIVE_ACCESS": 180}[tier]
		if d < min {
			return core.Errorf(400, "InvalidAccessTier", "Days specified in %s tier should not be less than %d.", tier, min)
		}
		if d > 730 {
			return core.Errorf(400, "InvalidAccessTier", "Days specified in %s tier should not be more than 730.", tier)
		}
	}
	if a, ok := days["ARCHIVE_ACCESS"]; ok && days["DEEP_ARCHIVE_ACCESS"] != 0 && days["DEEP_ARCHIVE_ACCESS"] <= a {
		return core.Errorf(400, "InvalidAccessTier", "Days specified in DEEP_ARCHIVE_ACCESS should be greater than days specified in ARCHIVE_ACCESS")
	}
	return nil
}

// ---- inventory ----

var inventoryFields = []string{"Size", "LastModifiedDate", "StorageClass", "ETag", "IsMultipartUploaded", "ReplicationStatus", "EncryptionStatus",
	"ObjectLockRetainUntilDate", "ObjectLockMode", "ObjectLockLegalHoldStatus", "IntelligentTieringAccessTier", "BucketKeyStatus",
	"ChecksumAlgorithm", "ObjectAccessControlList", "ObjectOwner", "LifecycleExpirationDate"}

func validateInventory(id string, n *node) error {
	if err := conform(n, kids{"Id": {req: true}, "IsEnabled": {req: true, enum: []string{"true", "false"}},
		"Filter": {group: true, kids: kids{"Prefix": {req: true, nonEmpty: true}}},
		"Destination": {req: true, group: true, kids: kids{"S3BucketDestination": {req: true, group: true, kids: kids{
			"AccountId": {}, "Bucket": {req: true}, "Format": {req: true, enum: []string{"CSV", "ORC", "Parquet"}}, "Prefix": {},
			"Encryption": {group: true, kids: kids{"SSE-S3": {group: true, kids: kids{}}, "SSE-KMS": {group: true, kids: kids{"KeyId": {req: true, nonEmpty: true}}}}}}}}},
		"Schedule":               {req: true, group: true, kids: kids{"Frequency": {req: true, enum: []string{"Daily", "Weekly"}}}},
		"IncludedObjectVersions": {req: true, enum: []string{"All", "Current"}},
		"OptionalFields":         {group: true, kids: kids{"Field": {many: true, enum: inventoryFields}}}}); err != nil {
		return err
	}
	if err := checkID(id, n, malformedID); err != nil {
		return err
	}
	if n.val("Id") != id {
		return core.Errorf(400, "IdMismatch", "Document ID does not match the specified configuration ID.")
	}
	if f := n.kid("Filter"); f != nil && len(f.val("Prefix")) > 1024 {
		return core.Errorf(400, "InvalidFilterPrefix", "Filter Prefix cannot be longer than 1024 bytes.")
	}
	d := n.kid("Destination").kid("S3BucketDestination")
	if err := checkBucketARN(d.val("Bucket"), "InvalidS3DestinationBucket"); err != nil {
		return err
	}
	if len(d.val("Prefix")) > 512 {
		return core.Errorf(400, "InvalidS3DestinationBucketPrefix", "S3BucketDestination Prefix cannot be longer than 512 bytes.")
	}
	if e := d.kid("Encryption"); e != nil {
		if k := e.kid("SSE-KMS"); k != nil && !strings.HasPrefix(k.val("KeyId"), "arn:") {
			return core.Errorf(400, "InvalidKmskeyId", "Invalid kms key id ARN.")
		}
	}
	return nil
}
