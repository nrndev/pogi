package s3

import (
	"cmp"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// regionName is the shape of an AWS region name (eu-west-1, us-gov-east-1); no list, so new regions still work.
var regionName = regexp.MustCompile(`^[a-z]{2}(-gov|-iso[a-z]?)?-[a-z]+-[0-9]+$`)

var bucketName = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)

// bucketsCursor starts every ListBuckets continuation token (the token is long and opaque, as S3's is).
const bucketsCursor = "pogi-list-buckets-cursor-v1:"

func (s *Service) listBuckets(w http.ResponseWriter, r *http.Request, c *core.Ctx, _, _ string) error {
	q := r.URL.Query()
	prefix, region, token := q.Get("prefix"), q.Get("bucket-region"), q.Get("continuation-token")
	maxBuckets := 10000
	if n, err := strconv.Atoi(q.Get("max-buckets")); err == nil && n > 0 {
		maxBuckets = n
	}
	type bucketXML struct {
		Name         string `xml:"Name"`
		CreationDate string `xml:"CreationDate"`
		BucketRegion string `xml:"BucketRegion"`
		BucketArn    string `xml:"BucketArn"`
	}
	if q.Has("bucket-region") && !regionName.MatchString(region) {
		return withExtra(core.Errorf(400, "InvalidArgument", "Argument value %s is not a valid AWS Region", region), "ArgumentName", "bucket-region")
	}
	if token != "" {
		raw, err := base64.RawURLEncoding.DecodeString(token)
		if err != nil || !strings.HasPrefix(string(raw), bucketsCursor) {
			return core.Errorf(400, "InvalidArgument", "Invalid continuation token")
		}
		token = strings.TrimPrefix(string(raw), bucketsCursor)
	}
	out := struct {
		XMLName           xml.Name    `xml:"ListAllMyBucketsResult"`
		Xmlns             string      `xml:"xmlns,attr"`
		Owner             *owner      `xml:"Owner"`
		Buckets           []bucketXML `xml:"Buckets>Bucket"`
		ContinuationToken string      `xml:"ContinuationToken,omitempty"`
		Prefix            string      `xml:"Prefix,omitempty"`
	}{Xmlns: xmlns, Owner: ownerOf(c.Account), Prefix: prefix}
	s.mu.RLock()
	for _, name := range core.SortedKeys(s.st.Buckets) {
		b := s.st.Buckets[name]
		if b.Account != c.Account || isDirectoryName(name) || !strings.HasPrefix(name, prefix) || region != "" && b.Region != region || name <= token {
			continue
		}
		if len(out.Buckets) == maxBuckets {
			out.ContinuationToken = base64.RawURLEncoding.EncodeToString([]byte(bucketsCursor + out.Buckets[len(out.Buckets)-1].Name))
			break
		}
		out.Buckets = append(out.Buckets, bucketXML{name, b.Created.Truncate(time.Second).Format(core.ISO), b.Region, core.GlobalARN("s3", b.Region, "", name)})
	}
	s.mu.RUnlock()
	return writeXML(w, 200, out)
}

func (s *Service) headBucket(w http.ResponseWriter, r *http.Request, c *core.Ctx, bucket, _ string) error {
	return s.withBucket(bucket, false, func(b *Bucket) error {
		h := w.Header()
		h.Set("x-amz-bucket-region", b.Region)
		h.Set("x-amz-bucket-arn", core.GlobalARN("s3", b.Region, "", b.Name))
		h.Set("x-amz-access-point-alias", "false")
		h.Set("Content-Type", "application/xml")
		w.WriteHeader(http.StatusOK)
		return nil
	})
}

func (s *Service) createBucket(w http.ResponseWriter, r *http.Request, c *core.Ctx, bucket, _ string) error {
	directory := isDirectoryName(bucket)
	if !directory && (!bucketName.MatchString(bucket) || strings.Contains(bucket, "..")) {
		return withExtra(core.Errorf(400, "InvalidBucketName", "The specified bucket is not valid."), "BucketName", bucket)
	}
	ownership := r.Header.Get("x-amz-object-ownership")
	if ownership != "" && !slices.Contains([]string{"BucketOwnerPreferred", "ObjectWriter", "BucketOwnerEnforced"}, ownership) {
		return withExtra(core.Errorf(400, "InvalidArgument", "Invalid x-amz-object-ownership header: %s", ownership), "ArgumentName", "x-amz-object-ownership")
	}
	if ownership == "" || ownership == "BucketOwnerEnforced" {
		for h := range r.Header {
			l := strings.ToLower(h)
			if l == "x-amz-acl" && r.Header.Get(h) == "private" || l == "x-amz-grant-full-control" { // the owner's own full control is allowed
				continue
			}
			if l == "x-amz-acl" || strings.HasPrefix(l, "x-amz-grant-") {
				return core.Errorf(400, "InvalidBucketAclWithObjectOwnership", "Bucket cannot have ACLs set with ObjectOwnership's BucketOwnerEnforced setting")
			}
		}
	}
	if ownership != "" && ownership != "BucketOwnerEnforced" && isPublicACL(r.Header, "") { // a new bucket blocks public ACLs
		return core.Errorf(400, "InvalidBucketAclWithBlockPublicAccessError", "Bucket cannot have public ACLs set with BlockPublicAccess enabled")
	}
	body, _, err := readBody(r)
	if err != nil {
		return err
	}
	var cfg createConfig
	if len(strings.TrimSpace(string(body))) > 0 {
		if err := xml.Unmarshal(body, &cfg); err != nil {
			return core.Errorf(400, "MalformedXML", "The XML you provided was not well-formed or did not validate against our published schema")
		}
	}
	if directory { // a directory bucket takes its zone from Location; the region is the endpoint's
		if _, err := checkDirectory(bucket, cfg); err != nil {
			return err
		}
		cfg.LocationConstraint = c.Region
		if c.Region == "us-east-1" {
			cfg.LocationConstraint = ""
		}
	}
	region := cfg.LocationConstraint
	if region == "EU" { // the old name of eu-west-1
		region = "eu-west-1"
	}
	// us-east-1 is the default, so naming it is an error on S3
	if region == "us-east-1" || region != "" && !regionName.MatchString(region) {
		return withExtra(core.Errorf(400, "InvalidLocationConstraint", "The specified location-constraint is not valid"), "LocationConstraint", region)
	}
	// The endpoint of another region than us-east-1 takes only its own region as the constraint.
	if c.Region != "us-east-1" && region != c.Region {
		return core.Errorf(400, "IllegalLocationConstraintException", "The %s location constraint is incompatible for the region specific endpoint this request was sent to.", map[bool]string{true: "unspecified", false: region}[region == ""])
	}
	if region == "" {
		region = c.Region
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if b := s.st.Buckets[bucket]; b != nil {
		if b.Account != c.Account {
			return core.Errorf(409, "BucketAlreadyExists", "The requested bucket name is not available. The bucket namespace is shared by all users of the system.")
		}
		if region != "us-east-1" || isDirectoryName(bucket) { // directory buckets are always refused
			return core.Errorf(409, "BucketAlreadyOwnedByYou", "Your previous request to create the named bucket succeeded and you already own it.")
		}
	} else {
		b := &Bucket{Name: bucket, Account: c.Account, Region: region, Created: time.Now().UTC(), Objects: map[string][]*Object{}, Config: defaultConfig()}
		if ownership != "" && ownership != "BucketOwnerEnforced" {
			b.Grants, b.ACL = headerACL(r.Header)
			b.Config["ownershipControls"] = `<OwnershipControls xmlns="` + xmlns + `"><Rule><ObjectOwnership>` + ownership + `</ObjectOwnership></Rule></OwnershipControls>`
		}
		if strings.EqualFold(r.Header.Get("x-amz-bucket-object-lock-enabled"), "true") {
			b.Versioning = "Enabled"
			b.Config["object-lock"] = `<ObjectLockConfiguration xmlns="` + xmlns + `"><ObjectLockEnabled>Enabled</ObjectLockEnabled></ObjectLockConfiguration>`
		}
		s.st.Buckets[bucket] = b
		s.journalBucket(b)
	}
	// S3 answers a request without a location constraint with the path of the bucket, the others with its address;
	// the address is pogi's own, so a client can follow it
	if cfg.LocationConstraint == "" {
		w.Header().Set("Location", "/"+bucket)
	} else {
		host := s.hub.Cfg.Hostname
		if _, port, err := net.SplitHostPort(r.Host); err == nil {
			host += ":" + port
		}
		w.Header().Set("Location", "http://"+bucket+".s3."+host+"/")
	}
	w.Header().Set("x-amz-bucket-arn", core.GlobalARN("s3", region, "", bucket))
	if directory {
		zone := directoryName.FindStringSubmatch(bucket)[2]
		w.Header().Set("Location", "https://"+bucket+".s3express-"+zone+"."+region+".amazonaws.com/")
		w.Header().Set("x-amz-bucket-arn", "arn:aws:s3express:"+region+":"+c.Account+":bucket/"+bucket)
	}
	w.WriteHeader(http.StatusOK)
	return nil
}

func (s *Service) deleteBucket(w http.ResponseWriter, r *http.Request, c *core.Ctx, bucket, _ string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	b := s.st.Buckets[bucket]
	if b == nil {
		return errNoBucket(bucket)
	}
	if len(b.Objects) > 0 {
		if b.Versioning != "" {
			return core.Errorf(409, "BucketNotEmpty", "The bucket you tried to delete is not empty. You must delete all versions in the bucket.")
		}
		return core.Errorf(409, "BucketNotEmpty", "The bucket you tried to delete is not empty")
	}
	delete(s.st.Buckets, bucket)
	s.j.Delete("b/" + bucket)
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Service) getLocation(w http.ResponseWriter, r *http.Request, c *core.Ctx, bucket, _ string) error {
	return s.withBucket(bucket, false, func(b *Bucket) error {
		region := b.Region
		if region == "us-east-1" {
			region = ""
		}
		return writeXML(w, 200, struct {
			XMLName xml.Name `xml:"LocationConstraint"`
			Xmlns   string   `xml:"xmlns,attr"`
			Region  string   `xml:",chardata"`
		}{Xmlns: xmlns, Region: region})
	})
}

// defaultOwnership is what a new bucket has: ACLs off, as on AWS since 2023.
const defaultOwnership = `<OwnershipControls xmlns="` + xmlns + `"><Rule><ObjectOwnership>BucketOwnerEnforced</ObjectOwnership></Rule></OwnershipControls>`

// defaultPublicAccessBlock is what a new bucket has: all four blocks on, as on AWS since 2023.
const defaultPublicAccessBlock = `<PublicAccessBlockConfiguration xmlns="` + xmlns + `"><BlockPublicAcls>true</BlockPublicAcls><IgnorePublicAcls>true</IgnorePublicAcls><BlockPublicPolicy>true</BlockPublicPolicy><RestrictPublicBuckets>true</RestrictPublicBuckets></PublicAccessBlockConfiguration>`

// defaultConfig is the configuration of a new bucket.
func defaultConfig() map[string]string {
	return map[string]string{"ownershipControls": defaultOwnership, "publicAccessBlock": defaultPublicAccessBlock}
}

// Bucket subresources stored as raw documents. "missing" is the error when
// unset (empty means return "def"). Terraform reads all of these.
var configs = map[string]struct{ missing, def string }{
	"cors":              {"NoSuchCORSConfiguration", ""},
	"policy":            {"NoSuchBucketPolicy", ""},
	"lifecycle":         {"NoSuchLifecycleConfiguration", ""},
	"website":           {"NoSuchWebsiteConfiguration", ""},
	"replication":       {"ReplicationConfigurationNotFoundError", ""},
	"object-lock":       {"ObjectLockConfigurationNotFoundError", ""},
	"publicAccessBlock": {"NoSuchPublicAccessBlockConfiguration", ""}, // new buckets start with defaultPublicAccessBlock
	"tagging":           {"NoSuchTagSet", ""},
	"ownershipControls": {"OwnershipControlsNotFoundError", ""}, // new buckets start with defaultOwnership; deleting it makes this error
	"encryption":        {"", `<ServerSideEncryptionConfiguration xmlns="` + xmlns + `"><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>AES256</SSEAlgorithm></ApplyServerSideEncryptionByDefault><BucketKeyEnabled>false</BucketKeyEnabled><BlockedEncryptionTypes><EncryptionType>SSE-C</EncryptionType></BlockedEncryptionTypes></Rule></ServerSideEncryptionConfiguration>`},
	"logging":           {"", `<BucketLoggingStatus xmlns="` + xmlns + `"></BucketLoggingStatus>`},
	"accelerate":        {"", `<AccelerateConfiguration xmlns="` + xmlns + `"></AccelerateConfiguration>`},
	"requestPayment":    {"", `<RequestPaymentConfiguration xmlns="` + xmlns + `"><Payer>BucketOwner</Payer></RequestPaymentConfiguration>`},
	"notification":      {"", `<NotificationConfiguration xmlns="` + xmlns + `"></NotificationConfiguration>`},
	"versioning":        {"", ""},
	"acl":               {"", ""},
	"abac":              {"", `<AbacStatus xmlns="` + xmlns + `"><Status>Disabled</Status></AbacStatus>`},
}

// missingMsg is the text of the 404 answer for a configuration that is not set.
var missingMsg = map[string]string{
	"cors":              "The CORS configuration does not exist",
	"policy":            "The bucket policy does not exist",
	"lifecycle":         "The lifecycle configuration does not exist",
	"website":           "The specified bucket does not have a website configuration",
	"replication":       "The replication configuration was not found",
	"object-lock":       "Object Lock configuration does not exist for this bucket",
	"publicAccessBlock": "The public access block configuration was not found",
	"tagging":           "The TagSet does not exist",
	"ownershipControls": "The bucket ownership controls were not found",
}

var subresources = []string{"versioning", "acl", "cors", "policy", "lifecycle", "website", "replication", "object-lock",
	"publicAccessBlock", "tagging", "ownershipControls", "encryption", "logging", "accelerate", "requestPayment", "notification",
	"retention", "legal-hold", "abac"}

func subresource(q url.Values) string {
	for _, s := range subresources {
		if q.Has(s) {
			return s
		}
	}
	return ""
}

func opName(sub string) string {
	if n, ok := map[string]string{"cors": "Cors", "acl": "Acl", "object-lock": "ObjectLockConfiguration", "lifecycle": "LifecycleConfiguration",
		"notification": "NotificationConfiguration", "accelerate": "AccelerateConfiguration", "legal-hold": "LegalHold"}[sub]; ok {
		return n
	}
	if sub == "" {
		return ""
	}
	return strings.ToUpper(sub[:1]) + sub[1:]
}

// The lifecycle minimum object size for transitions is kept beside the lifecycle document.
const (
	minSizeHeader = "x-amz-transition-default-minimum-object-size"
	minSizeKey    = "x-lifecycle-min-size"
)

func minSizeOf(b *Bucket) string { return cmp.Or(b.Config[minSizeKey], "all_storage_classes_128K") }

// filterName matches the name of a notification filter rule; S3 keeps it as Prefix or Suffix whatever the case sent.
var filterName = regexp.MustCompile(`(?i)<Name>\s*(prefix|suffix)\s*</Name>`)

func normalizeFilterNames(doc []byte) []byte {
	return filterName.ReplaceAllFunc(doc, func(m []byte) []byte {
		if strings.Contains(strings.ToLower(string(m)), "prefix") {
			return []byte("<Name>Prefix</Name>")
		}
		return []byte("<Name>Suffix</Name>")
	})
}

// directoryConfig answers a directory bucket's call for a setting it does not have, as S3 Express does.
func directoryConfig(bucket, sub string, put bool) error {
	if !isDirectoryName(bucket) {
		return nil
	}
	switch sub {
	case "object-lock":
		return core.Errorf(501, "NotImplemented", "This bucket does not support Object Locks.")
	case "versioning", "notification", "replication":
		if put {
			name := map[string]string{"versioning": "VersioningConfiguration", "notification": "NotificationConfiguration", "replication": "ReplicationConfiguration"}[sub]
			return argErr(name, "", "%s is not valid, expected CreateBucketConfiguration", name)
		}
		if sub != "replication" {
			return core.Errorf(405, "MethodNotAllowed", "The specified method is not allowed against this resource.")
		}
	case "website", "logging":
		if put {
			return core.Errorf(501, "NotImplemented", "The information you provided implies functionality that is not implemented.")
		}
		return core.Errorf(405, "MethodNotAllowed", "The specified method is not allowed against this resource.")
	}
	return nil
}

func (s *Service) getConfig(sub string) handler {
	return func(w http.ResponseWriter, r *http.Request, c *core.Ctx, bucket, _ string) error {
		if sub == "acl" {
			return s.getACL(w, r, c, bucket, "")
		}
		if err := directoryConfig(bucket, sub, false); err != nil {
			return err
		}
		spec, ok := configs[sub]
		if !ok {
			return core.Errorf(501, "NotImplemented", "pogi does not implement GetBucket%s", opName(sub))
		}
		var doc string
		err := s.withBucket(bucket, false, func(b *Bucket) error {
			if sub == "versioning" {
				doc = `<VersioningConfiguration xmlns="` + xmlns + `">`
				if b.Versioning != "" {
					doc += "<Status>" + b.Versioning + "</Status>"
				}
				if m := b.Config["mfaDelete"]; m != "" {
					doc += "<MfaDelete>" + m + "</MfaDelete>"
				}
				doc += "</VersioningConfiguration>"
				return nil
			}
			doc = b.Config[sub]
			if sub == "lifecycle" && doc != "" {
				w.Header().Set(minSizeHeader, minSizeOf(b))
			}
			if doc == "" && spec.missing != "" {
				if sub == "lifecycle" && isDirectoryName(bucket) {
					return core.Errorf(404, spec.missing, "The bucket lifecycle configuration does not exist")
				}
				return core.Errorf(404, spec.missing, "%s", missingMsg[sub])
			}
			if doc == "" {
				doc = spec.def
			} else if sub == "encryption" {
				doc = encryptionDoc(doc)
			}
			return nil
		})
		if err != nil {
			return err
		}
		ct := "application/xml"
		if sub == "policy" {
			ct = "application/json"
		}
		w.Header().Set("Content-Type", ct)
		w.Write([]byte(doc))
		return nil
	}
}

func (s *Service) putConfig(sub string) handler {
	return func(w http.ResponseWriter, r *http.Request, c *core.Ctx, bucket, _ string) error {
		body, _, err := readBody(r)
		if err != nil {
			return err
		}
		if err := directoryConfig(bucket, sub, true); err != nil {
			return err
		}
		switch sub {
		case "acl":
			grants, explicit, err := aclRequest(r.Header, string(body))
			if err != nil {
				return err
			}
			err = s.withBucket(bucket, true, func(b *Bucket) error {
				if isDirectoryName(bucket) {
					return core.Errorf(501, "NotImplemented", "The information you provided implies functionality that is not implemented.")
				}
				if err := checkACLRequest(c, b, r.Header, string(body), "PutBucketAcl", "arn:aws:s3:::"+bucket, true); err != nil {
					return err
				}
				b.Grants, b.ACL = grants, explicit
				s.journalBucket(b)
				return nil
			})
			if err != nil {
				return err
			}
			return s.accept(w, r, c, bucket, "")
		case "retention", "legal-hold":
			return s.accept(w, r, c, bucket, "")
		case "versioning":
			var v struct {
				Status string `xml:"Status"`
			}
			if err := xml.Unmarshal(body, &v); err != nil || v.Status != "Enabled" && v.Status != "Suspended" {
				return core.Errorf(400, "MalformedXML", "The XML you provided was not well-formed or did not validate against our published schema")
			}
			if n, err := parseDoc(body, "VersioningConfiguration"); err != nil || conform(n, kids{"Status": {}, "MfaDelete": {enum: []string{"Enabled", "Disabled"}}}) != nil {
				return errMalformed()
			}
			return s.withBucket(bucket, true, func(b *Bucket) error {
				if v.Status == "Suspended" && b.Config["replication"] != "" {
					return core.Errorf(409, "InvalidBucketState", "A replication configuration is present on this bucket, so you cannot change the versioning state. To change the versioning state, first delete the replication configuration.")
				}
				b.Versioning = v.Status
				if n, _ := parseNode(body); n != nil && n.val("MfaDelete") != "" {
					b.Config["mfaDelete"] = n.val("MfaDelete")
				}
				s.journalBucket(b)
				return nil
			})
		case "abac":
			var v struct {
				Status string `xml:"Status"`
			}
			if err := xml.Unmarshal(body, &v); err != nil || v.Status != "Enabled" && v.Status != "Disabled" {
				return errMalformed()
			}
		case "notification":
			if err := checkNotification(body); err != nil {
				return err
			}
			if err := s.validateNotification(c, bucket, body); err != nil {
				return err
			}
		case "accelerate":
			if err := validateAccelerate(body); err != nil {
				return err
			}
		case "encryption":
			if err := validateEncryption(body); err != nil {
				return err
			}
		case "logging":
			if err := validateLogging(body); err != nil {
				return err
			}
			if err := s.checkLoggingTarget(body); err != nil {
				return err
			}
		case "object-lock":
			if err := validateObjectLock(body); err != nil {
				return err
			}
		case "ownershipControls":
			if err := validateOwnership(body); err != nil {
				return err
			}
		case "publicAccessBlock":
			if err := validatePublicAccessBlock(body); err != nil {
				return err
			}
		case "tagging":
			if err := validateTagging(body, 50); err != nil {
				return err
			}
		case "cors":
			if err := validateCORS(body); err != nil {
				return err
			}
		case "replication":
			if err := validateReplication(body); err != nil {
				return err
			}
		case "website":
			if err := validateWebsite(body); err != nil {
				return err
			}
		case "lifecycle":
			if isDirectoryName(bucket) {
				if err := directoryLifecycle(r.Header, body); err != nil {
					return err
				}
			}
			if v := r.Header.Get(minSizeHeader); v != "" && v != "varies_by_storage_class" && v != "all_storage_classes_128K" {
				return core.Errorf(400, "InvalidRequest", "Invalid TransitionDefaultMinimumObjectSize found: %s", v)
			}
			if err := validateLifecycle(body); err != nil {
				return err
			}
		case "policy":
			if err := validatePolicy(body); err != nil {
				return err
			}
			if err := checkPolicyResources(body, bucket); err != nil {
				return err
			}
			err := s.withBucket(bucket, false, func(b *Bucket) error {
				if b.blocks("BlockPublicPolicy") && policyIsPublic(string(body)) {
					return core.Errorf(403, "AccessDenied", "User: %s is not authorized to perform: s3:PutBucketPolicy on resource: \"arn:aws:s3:::%s\" because public policies are prevented by the BlockPublicPolicy setting in S3 Block Public Access.", c.Principal, bucket)
				}
				return nil
			})
			if err != nil {
				return err
			}
		default:
			if _, ok := configs[sub]; !ok {
				return core.Errorf(501, "NotImplemented", "pogi does not implement PutBucket%s", opName(sub))
			}
		}
		if sub == "notification" {
			body = normalizeFilterNames(body)
		}
		if sub == "lifecycle" {
			body = addRuleIDs(body)
		}
		if sub == "publicAccessBlock" {
			body = []byte(canonicalPublicAccessBlock(body))
		}
		err = s.withBucket(bucket, true, func(b *Bucket) error {
			if sub == "tagging" && strings.Contains(b.Config["abac"], "<Status>Enabled</Status>") {
				return core.Errorf(400, "BadRequest", "This S3 general purpose bucket has attribute-based access control (ABAC) enabled. To add tags to this bucket, initiate a TagResource request. To delete tags from this bucket, initiate an UntagResource request.")
			}
			if sub == "ownershipControls" && strings.Contains(string(body), "BucketOwnerEnforced") && hasLogDelivery(b.Grants, b.ACL) {
				return core.Errorf(400, "InvalidBucketAclWithObjectOwnership", "Bucket cannot have ACLs set with ObjectOwnership's BucketOwnerEnforced setting")
			}
			b.Config[sub] = string(body)
			if sub == "lifecycle" {
				b.Config[minSizeKey] = cmp.Or(r.Header.Get(minSizeHeader), "all_storage_classes_128K")
			}
			s.journalBucket(b)
			return nil
		})
		if err != nil {
			return err
		}
		if sub == "lifecycle" {
			w.Header().Set(minSizeHeader, cmp.Or(r.Header.Get(minSizeHeader), "all_storage_classes_128K"))
		}
		w.WriteHeader(map[bool]int{true: http.StatusNoContent, false: http.StatusOK}[sub == "policy" || sub == "tagging"])
		return nil
	}
}

// addRuleIDs gives every lifecycle rule that has no ID a generated one, as S3 does.
func addRuleIDs(doc []byte) []byte {
	var out strings.Builder
	rest := string(doc)
	for {
		i := strings.Index(rest, "<Rule>")
		if i < 0 {
			out.WriteString(rest)
			return []byte(out.String())
		}
		end := strings.Index(rest[i:], "</Rule>")
		out.WriteString(rest[:i+len("<Rule>")])
		if end >= 0 && !strings.Contains(rest[i:i+end], "<ID>") {
			out.WriteString("<ID>" + core.RandString(24, core.AlphaNum) + "</ID>")
		}
		rest = rest[i+len("<Rule>"):]
	}
}

func (s *Service) deleteConfig(sub string) handler {
	return func(w http.ResponseWriter, r *http.Request, c *core.Ctx, bucket, _ string) error {
		return s.withBucket(bucket, true, func(b *Bucket) error {
			delete(b.Config, sub)
			if sub == "lifecycle" {
				delete(b.Config, minSizeKey)
			}
			s.journalBucket(b)
			w.WriteHeader(http.StatusNoContent)
			return nil
		})
	}
}

// ---- event notifications ----

type notification struct {
	Queues      []notifyTarget `xml:"QueueConfiguration"`
	Topics      []notifyTarget `xml:"TopicConfiguration"`
	Lambdas     []notifyTarget `xml:"CloudFunctionConfiguration"`
	EventBridge *struct{}      `xml:"EventBridgeConfiguration"`
}

type notifyTarget struct {
	ID     string   `xml:"Id"`
	Queue  string   `xml:"Queue"`
	Topic  string   `xml:"Topic"`
	Lambda string   `xml:"CloudFunction"`
	Events []string `xml:"Event"`
	Rules  []struct {
		Name  string `xml:"Name"`
		Value string `xml:"Value"`
	} `xml:"Filter>S3Key>FilterRule"`
}

func (n notification) targets() []notifyTarget {
	return append(append(append([]notifyTarget{}, n.Queues...), n.Topics...), n.Lambdas...)
}

// validateNotification parses the config and sends the S3 test event to queues,
// as S3 does; unreachable destinations are rejected.
func (s *Service) validateNotification(c *core.Ctx, bucket string, body []byte) error {
	var n notification
	if err := xml.Unmarshal(body, &n); err != nil {
		return core.Errorf(400, "MalformedXML", "The XML you provided was not well-formed or did not validate against our published schema")
	}
	for _, q := range n.Queues {
		test, _ := json.Marshal(map[string]string{"Service": "Amazon S3", "Event": "s3:TestEvent",
			"Time": time.Now().UTC().Format(core.ISO), "Bucket": bucket, "RequestId": c.RequestID, "HostId": c.RequestID})
		if err := s.hub.Deliver(q.Queue, &core.Message{Body: string(test)}); err != nil {
			return withExtra(core.Errorf(400, "InvalidArgument", "Unable to validate the following destination configurations"), "ArgumentName1", q.Queue, "ArgumentValue1", "The destination queue does not exist")
		}
	}
	return nil
}

type pending struct {
	arn string
	msg *core.Message
}

// events builds the notifications an object change triggers (call with the lock held).
func (s *Service) events(b *Bucket, event string, o *Object) []pending {
	return s.eventsFor("", b, event, o)
}

// ebTypes are the EventBridge detail-types of the events that are not object creations or removals.
var ebTypes = map[string]string{"ObjectTagging:Put": "Object Tags Added", "ObjectTagging:Delete": "Object Tags Deleted",
	"ObjectAcl:Put": "Object ACL Updated"}

// ebReasons is detail.reason of an EventBridge event, by the S3 event that caused it.
var ebReasons = map[string]string{"ObjectCreated:Put": "PutObject", "ObjectCreated:Copy": "CopyObject", "ObjectCreated:Post": "POST Object",
	"ObjectCreated:CompleteMultipartUpload": "CompleteMultipartUpload", "ObjectRemoved:Delete": "DeleteObject",
	"ObjectRemoved:DeleteMarkerCreated": "DeleteObject"}

// eventsFor is events for a request whose id (when not empty) the records carry, as S3 does.
func (s *Service) eventsFor(requestID string, b *Bucket, event string, o *Object) []pending {
	if requestID == "" {
		requestID = core.NewID()
	}
	raw := b.Config["notification"]
	if raw == "" || o == nil {
		return nil
	}
	var n notification
	if xml.Unmarshal([]byte(raw), &n) != nil {
		return nil
	}
	var out []pending
	removal := strings.HasPrefix(event, "ObjectRemoved") || strings.HasPrefix(event, "LifecycleExpiration")
	seq := fmt.Sprintf("%016X", time.Now().UnixNano())
	for _, t := range n.targets() {
		if !t.matches(event, o.Key) {
			continue
		}
		obj := map[string]any{"key": eventKey(o.Key), "sequencer": seq}
		if !removal {
			obj["size"], obj["eTag"] = len(o.Data), trimETag(o.ETag)
		}
		if b.Versioning != "" {
			obj["versionId"] = o.VersionID
		}
		rec := map[string]any{
			"eventVersion": "2.1", "eventSource": "aws:s3", "awsRegion": b.Region, "eventTime": time.Now().UTC().Format(core.ISO),
			"eventName": event, "userIdentity": map[string]string{"principalId": "AWS:" + b.Account},
			"requestParameters": map[string]string{"sourceIPAddress": "127.0.0.1"},
			"responseElements":  map[string]string{"x-amz-request-id": requestID, "x-amz-id-2": core.NewID()},
			"s3": map[string]any{"s3SchemaVersion": "1.0", "configurationId": t.ID, "object": obj,
				"bucket": map[string]any{"name": b.Name, "ownerIdentity": map[string]string{"principalId": b.Account}, "arn": core.GlobalARN("s3", b.Region, "", b.Name)}},
		}
		body, _ := json.Marshal(map[string]any{"Records": []any{rec}})
		out = append(out, pending{t.Queue + t.Topic + t.Lambda, &core.Message{Body: string(body), Subject: "Amazon S3 Notification", From: core.GlobalARN("s3", b.Region, "", b.Name)}})
	}
	if n.EventBridge != nil {
		kind := map[bool]string{true: "Object Deleted", false: "Object Created"}[removal]
		if k, ok := ebTypes[event]; ok {
			kind = k
		}
		detail := map[string]any{"version": "0", "bucket": map[string]string{"name": b.Name},
			"object":     map[string]any{"key": o.Key, "size": len(o.Data), "etag": trimETag(o.ETag), "version-id": o.VersionID, "sequencer": seq},
			"request-id": requestID, "requester": b.Account, "source-ip-address": "127.0.0.1", "reason": cmp.Or(ebReasons[event], strings.TrimPrefix(event, "ObjectCreated:"))}
		if removal {
			detail["deletion-type"] = map[bool]string{true: "Delete Marker Created", false: "Permanently Deleted"}[event == "ObjectRemoved:DeleteMarkerCreated"]
		}
		body, _ := json.Marshal(detail)
		out = append(out, pending{core.ARN("events", b.Region, b.Account, "event-bus/default"),
			&core.Message{Body: string(body), Source: "aws.s3", DetailType: kind, From: core.GlobalARN("s3", b.Region, "", b.Name), Resources: []string{core.GlobalARN("s3", b.Region, "", b.Name)}}})
	}
	return out
}

func (t notifyTarget) matches(event, key string) bool {
	ok := false
	for _, e := range t.Events {
		e = strings.TrimPrefix(e, "s3:")
		if e == event || strings.HasSuffix(e, ":*") && strings.HasPrefix(event, strings.TrimSuffix(e, "*")) {
			ok = true
		}
	}
	for _, r := range t.Rules {
		switch strings.ToLower(r.Name) {
		case "prefix":
			ok = ok && strings.HasPrefix(key, r.Value)
		case "suffix":
			ok = ok && strings.HasSuffix(key, r.Value)
		}
	}
	return ok
}

func eventKey(key string) string {
	return strings.ReplaceAll(url.QueryEscape(key), "%2F", "/")
}

// notify delivers pending events outside the S3 lock, in the flow of the request that caused them.
func (s *Service) notify(trace string, ev []pending) {
	for _, p := range ev {
		p.msg.Trace = trace
		if err := s.hub.Deliver(p.arn, p.msg); err != nil {
			s.hub.Log.Warn("s3 notification failed", "target", p.arn, "err", err)
		}
	}
}

// ---- CORS ----

type corsRule struct {
	Origins []string `xml:"AllowedOrigin"`
	Methods []string `xml:"AllowedMethod"`
	Headers []string `xml:"AllowedHeader"`
	Expose  []string `xml:"ExposeHeader"`
	MaxAge  int      `xml:"MaxAgeSeconds"`
}

// cors applies bucket CORS rules; without any, pogi's own policy (core's
// Hub.CORS, which also answers the preflights of APIs that land here, being
// unsigned). It returns true when it answered a preflight.
func (s *Service) cors(w http.ResponseWriter, r *http.Request, bucket string) bool {
	origin, preflight := r.Header.Get("Origin"), r.Method == http.MethodOptions
	method, reqHeaders := r.Method, r.Header.Get("Access-Control-Request-Headers")
	if preflight {
		method = r.Header.Get("Access-Control-Request-Method")
	}
	var raw string
	s.mu.RLock()
	if b := s.st.Buckets[bucket]; b != nil {
		raw = b.Config["cors"]
	}
	s.mu.RUnlock()
	if raw == "" {
		return s.hub.CORS(w, r)
	}
	h := w.Header()
	h.Add("Vary", "Origin")
	var cfg struct {
		Rules []corsRule `xml:"CORSRule"`
	}
	xml.Unmarshal([]byte(raw), &cfg)
	matched := false
	for _, rule := range cfg.Rules {
		if !anyMatch(rule.Origins, origin) || !anyMatch(rule.Methods, method) {
			continue
		}
		allHeaders := true
		for _, rh := range strings.Split(reqHeaders, ",") {
			if rh = strings.TrimSpace(rh); rh != "" && !anyMatch(rule.Headers, strings.ToLower(rh)) {
				allHeaders = false
			}
		}
		if preflight && !allHeaders {
			continue
		}
		matched = true
		if len(rule.Origins) == 1 && rule.Origins[0] == "*" {
			h.Set("Access-Control-Allow-Origin", "*")
		} else { // S3 allows credentials whenever it names the origin
			h.Set("Access-Control-Allow-Origin", origin)
			h.Set("Access-Control-Allow-Credentials", "true")
		}
		h.Set("Access-Control-Allow-Methods", strings.Join(rule.Methods, ", "))
		if reqHeaders != "" {
			h.Set("Access-Control-Allow-Headers", reqHeaders)
		}
		if len(rule.Expose) > 0 {
			h.Set("Access-Control-Expose-Headers", strings.Join(rule.Expose, ", "))
		}
		if rule.MaxAge > 0 {
			h.Set("Access-Control-Max-Age", strconv.Itoa(rule.MaxAge))
		}
		break
	}
	if !matched && preflight {
		writeErr(w, r, core.C(r), bucket, core.Errorf(403, "AccessForbidden", "CORSResponse: This CORS request is not allowed. This is usually because the evalution of Origin, request method / Access-Control-Request-Method or Access-Control-Request-Headers are not whitelisted by the resource's CORS spec."))
		return true
	}
	if preflight {
		w.WriteHeader(http.StatusOK)
	}
	return preflight
}

func anyMatch(patterns []string, s string) bool {
	for _, p := range patterns {
		if p == "*" || strings.EqualFold(p, s) {
			return true
		}
		if ok, _ := path.Match(strings.ToLower(p), strings.ToLower(s)); ok {
			return true
		}
	}
	return false
}

// ---- console API (used by the web UI) ----

// ObjectInfo is a console listing row.
type ObjectInfo = core.ObjectInfo

// Browse lists one "directory" level of a bucket.
func (s *Service) Browse(bucket, prefix string) (dirs []string, objs []ObjectInfo, err error) {
	err = s.withBucket(bucket, false, func(b *Bucket) error {
		seen := map[string]bool{}
		for _, k := range sortedKeys(b.Objects) {
			o := b.latest(k)
			if o == nil || !strings.HasPrefix(k, prefix) {
				continue
			}
			if i := strings.Index(k[len(prefix):], "/"); i >= 0 {
				if d := k[:len(prefix)+i+1]; !seen[d] {
					seen[d] = true
					dirs = append(dirs, d)
				}
				continue
			}
			objs = append(objs, ObjectInfo{Key: k, Size: len(o.Data), Modified: o.Modified, ContentType: o.ContentType})
		}
		return nil
	})
	return
}

// Get returns a copy of the latest version of an object.
func (s *Service) Get(bucket, key string) (Object, error) {
	var o Object
	err := s.withBucket(bucket, false, func(b *Bucket) error {
		p := b.latest(key)
		if p == nil {
			return errNoKey(key)
		}
		o = *p
		return nil
	})
	return o, err
}

// Put stores an object (console upload).
func (s *Service) Put(bucket, key, contentType string, data []byte) error {
	h := http.Header{}
	h.Set("Content-Type", contentType)
	o := newObject(h, key, data)
	var ev []pending
	err := s.withBucket(bucket, true, func(b *Bucket) error {
		b.put(o)
		s.journal(b, key)
		ev = s.events(b, "ObjectCreated:Put", o)
		return nil
	})
	s.notify(core.NewTrace(), ev)
	return err
}

// Delete removes an object (console).
func (s *Service) Delete(bucket, key string) error {
	var ev []pending
	err := s.withBucket(bucket, true, func(b *Bucket) error {
		if res := b.remove(key, ""); res.Event != "" {
			s.journal(b, key)
			ev = s.events(b, res.Event, res.Obj)
		}
		return nil
	})
	s.notify(core.NewTrace(), ev)
	return err
}

// CreateBucket creates a bucket (console).
func (s *Service) CreateBucket(account, region, name string) error {
	if !bucketName.MatchString(name) {
		return core.Errorf(400, "InvalidBucketName", "The specified bucket is not valid: %s", name)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.st.Buckets[name] != nil {
		return core.Errorf(409, "BucketAlreadyExists", "bucket %s already exists", name)
	}
	s.st.Buckets[name] = &Bucket{Name: name, Account: account, Region: region, Created: time.Now().UTC(), Objects: map[string][]*Object{}, Config: defaultConfig()}
	s.journalBucket(s.st.Buckets[name])
	return nil
}

// DeleteBucket removes a bucket and everything in it (console).
func (s *Service) DeleteBucket(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.st.Buckets[name] == nil {
		return errNoBucket(name)
	}
	delete(s.st.Buckets, name)
	s.j.Delete("b/" + name)
	return nil
}

// policyStatus answers GetBucketPolicyStatus. The bucket is public when its policy allows everyone, with no condition.
func (s *Service) policyStatus(w http.ResponseWriter, r *http.Request, c *core.Ctx, bucket, _ string) error {
	public := false
	err := s.withBucket(bucket, false, func(b *Bucket) error {
		if b.Config["policy"] == "" {
			return core.Errorf(404, "NoSuchBucketPolicy", "The bucket policy does not exist")
		}
		public = policyIsPublic(b.Config["policy"])
		return nil
	})
	if err != nil {
		return err
	}
	return writeXML(w, 200, struct {
		XMLName  xml.Name `xml:"PolicyStatus"`
		Xmlns    string   `xml:"xmlns,attr"`
		IsPublic bool     `xml:"IsPublic"`
	}{Xmlns: xmlns, IsPublic: public})
}

// policyIsPublic is true when a statement allows every principal and has no condition.
func policyIsPublic(doc string) bool {
	var p struct {
		Statement json.RawMessage
	}
	if json.Unmarshal([]byte(doc), &p) != nil {
		return false
	}
	var list []struct {
		Effect    string
		Principal json.RawMessage
		Condition json.RawMessage
	}
	if json.Unmarshal(p.Statement, &list) != nil {
		var one struct {
			Effect    string
			Principal json.RawMessage
			Condition json.RawMessage
		}
		if json.Unmarshal(p.Statement, &one) != nil {
			return false
		}
		list = append(list, one)
	}
	for _, st := range list {
		if st.Effect != "Allow" || len(st.Condition) > 2 {
			continue
		}
		pr := strings.ReplaceAll(strings.TrimSpace(string(st.Principal)), " ", "")
		if pr == `"*"` || pr == `{"AWS":"*"}` || pr == `{"AWS":["*"]}` {
			return true
		}
	}
	return false
}
