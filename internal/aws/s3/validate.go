package s3

import (
	"cmp"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// Checks of the configuration documents a bucket accepts, with the error codes and words S3 uses.

func invalidReq(format string, a ...any) error {
	return core.Errorf(400, "InvalidRequest", format, a...)
}

// ---- lifecycle ----

var lifecycleClasses = []string{"STANDARD_IA", "ONEZONE_IA", "INTELLIGENT_TIERING", "GLACIER", "DEEP_ARCHIVE", "GLACIER_IR"}

func lifecycleFilter() rule {
	size := rule{}
	return rule{group: true, kids: kids{"Prefix": prefixRule, "Tag": {group: true, kids: tagRule.kids}, "ObjectSizeGreaterThan": size, "ObjectSizeLessThan": size,
		"And": {group: true, kids: kids{"Prefix": prefixRule, "Tag": tagRule, "ObjectSizeGreaterThan": size, "ObjectSizeLessThan": size}}}}
}

func validateLifecycle(body []byte) error {
	n, err := parseNode(body)
	if err != nil || n.name != "LifecycleConfiguration" {
		return errMalformed()
	}
	for _, r := range n.all("Rule") {
		if f := r.kid("Filter"); f != nil && f.kid("And") != nil && len(f.kid("And").all("Prefix")) > 1 {
			return invalidReq("An And operator may only contain one 'Prefix'.")
		}
	}
	err = conform(n, kids{"Rule": {req: true, many: true, group: true, kids: kids{
		"ID": {}, "Status": {req: true, enum: []string{"Enabled", "Disabled"}}, "Filter": lifecycleFilter(), "Prefix": prefixRule,
		"Expiration":                     {group: true, kids: kids{"Days": {}, "Date": {}, "ExpiredObjectDeleteMarker": {enum: []string{"true", "false"}}}},
		"Transition":                     {many: true, group: true, kids: kids{"Days": {}, "Date": {}, "StorageClass": {enum: append([]string{"STANDARD"}, lifecycleClasses...)}}},
		"NoncurrentVersionExpiration":    {group: true, kids: kids{"NoncurrentDays": {}, "NewerNoncurrentVersions": {}}},
		"NoncurrentVersionTransition":    {many: true, group: true, kids: kids{"NoncurrentDays": {}, "NewerNoncurrentVersions": {}, "StorageClass": {enum: append([]string{"STANDARD"}, lifecycleClasses...)}}},
		"AbortIncompleteMultipartUpload": {group: true, kids: kids{"DaysAfterInitiation": {}}},
	}}})
	if err != nil {
		return err
	}
	ids := map[string]bool{}
	rules := n.all("Rule")
	if len(rules) > 1000 {
		return errMalformed()
	}
	legacy, v2 := false, false
	for _, r := range rules {
		legacy, v2 = legacy || r.kid("Prefix") != nil && r.kid("Filter") == nil, v2 || r.kid("Filter") != nil
	}
	if legacy && v2 {
		return invalidReq("Filter element can only be used in Lifecycle V2.")
	}
	for _, r := range rules {
		if r.kid("Filter") == nil && r.kid("Prefix") == nil { // a rule needs a Filter or the older Prefix
			return errMalformed()
		}
		if r.kid("Filter") != nil && r.kid("Prefix") != nil {
			return errMalformed()
		}
		if f := r.kid("Filter"); f != nil {
			if err := lifecycleFilterCheck(f); err != nil {
				return err
			}
		}
		if err := lifecycleRuleChecks(r); err != nil {
			return err
		}
		for _, t := range r.all("Transition") {
			if (t.kid("Days") != nil) == (t.kid("Date") != nil) { // exactly one of them
				return errMalformed()
			}
			if t.kid("StorageClass") == nil {
				return errMalformed()
			}
			if d := t.val("Days"); d != "" {
				v, err := strconv.Atoi(d)
				if err != nil {
					return errMalformed()
				}
				if v < 0 {
					return argErr("Days", d, "'Days' in Transition action must be nonnegative")
				}
			}
		}
		if e := r.kid("Expiration"); e != nil {
			if d := e.val("Days"); d != "" {
				v, err := strconv.Atoi(d)
				if err != nil {
					return errMalformed()
				}
				if v <= 0 {
					return argErr("Days", d, "'Days' for Expiration action must be a positive integer")
				}
			}
		}
		if id := r.val("ID"); id != "" {
			if len([]rune(id)) > 255 {
				return argErr("ID", id, "ID length should not exceed allowed limit of 255")
			}
			if ids[id] {
				return argErr("ID", id, "Rule ID must be unique. Found same ID for more than one rule")
			}
			ids[id] = true
		}
		if r.kid("Expiration") == nil && r.kid("Transition") == nil && r.kid("NoncurrentVersionExpiration") == nil &&
			r.kid("NoncurrentVersionTransition") == nil && r.kid("AbortIncompleteMultipartUpload") == nil {
			return invalidReq("At least one action needs to be specified in a rule")
		}
	}
	return nil
}

// lifecycleDescribe words a rule's filter the way S3's messages do: (prefix=x) or ().
func lifecycleDescribe(r *node) string {
	p := r.val("Prefix")
	if f := r.kid("Filter"); f != nil {
		p = f.val("Prefix")
		if a := f.kid("And"); a != nil {
			p = a.val("Prefix")
		}
	}
	if p == "" {
		return "()"
	}
	return "(prefix=" + p + ")"
}

// lifecycleRuleChecks holds the rules S3 applies to one rule: tag filters, ordering of days and midnight dates.
func lifecycleRuleChecks(r *node) error {
	if f := r.kid("Filter"); f != nil {
		if a := f.kid("And"); a != nil {
			// And combines two or more predicates; an empty Prefix counts as one
			n := len(a.all("Tag")) + len(a.all("ObjectSizeGreaterThan")) + len(a.all("ObjectSizeLessThan"))
			if a.kid("Prefix") != nil {
				n++
			}
			if n < 2 {
				return errMalformed()
			}
		}
		direct := len(f.all("Tag")) + len(f.all("ObjectSizeGreaterThan")) + len(f.all("ObjectSizeLessThan"))
		if f.kid("Prefix") != nil {
			direct++
		}
		if direct > 1 {
			return errMalformed() // two predicates side by side need an And
		}
		if a := f.kid("And"); a != nil && a.kid("ObjectSizeGreaterThan") != nil && a.kid("ObjectSizeLessThan") != nil {
			lo, e1 := strconv.ParseInt(a.val("ObjectSizeGreaterThan"), 10, 64)
			hi, e2 := strconv.ParseInt(a.val("ObjectSizeLessThan"), 10, 64)
			if e1 == nil && e2 == nil && hi <= lo {
				return invalidReq("'ObjectSizeLessThan' has to be a value greater than 'ObjectSizeGreaterThan'.")
			}
		}
		tagged := len(f.all("Tag")) > 0 || f.kid("And") != nil && len(f.kid("And").all("Tag")) > 0
		if tagged && r.kid("AbortIncompleteMultipartUpload") != nil {
			return invalidReq("AbortIncompleteMultipartUpload cannot be specified with Tags.")
		}
		if e := r.kid("Expiration"); tagged && e != nil && e.kid("ExpiredObjectDeleteMarker") != nil {
			return invalidReq("ExpiredObjectDeleteMarker cannot be specified with Tags.")
		}
	}
	if p := lifecycleDescribe(r); len(p) > 1024+len("(prefix=)") {
		return invalidReq("The maximum size of a prefix is 1024")
	}
	sized := false
	if f := r.kid("Filter"); f != nil {
		sized = f.kid("ObjectSizeGreaterThan") != nil || f.kid("ObjectSizeLessThan") != nil
		if a := f.kid("And"); a != nil {
			sized = sized || a.kid("ObjectSizeGreaterThan") != nil || a.kid("ObjectSizeLessThan") != nil
		}
	}
	if sized && r.kid("AbortIncompleteMultipartUpload") != nil {
		return invalidReq("AbortIncompleteMultipartUpload cannot be specified with Object Size.")
	}
	if e := r.kid("Expiration"); sized && e != nil && e.kid("ExpiredObjectDeleteMarker") != nil {
		return invalidReq("ExpiredObjectDeleteMarker cannot be specified with Object Size.")
	}
	if e := r.kid("Expiration"); e != nil {
		// one timing element only: Date, Days or ExpiredObjectDeleteMarker
		n := 0
		for _, k := range []string{"Date", "Days", "ExpiredObjectDeleteMarker"} {
			if e.kid(k) != nil {
				n++
			}
		}
		if n != 1 {
			return errMalformed()
		}
		if d := e.val("Date"); d != "" {
			if _, err := time.Parse(time.RFC3339, d); err != nil {
				return errMalformed()
			}
		}
	}
	if a := r.kid("AbortIncompleteMultipartUpload"); a != nil {
		if d, err := strconv.Atoi(a.val("DaysAfterInitiation")); err != nil || d <= 0 {
			return argErr("DaysAfterInitiation", a.val("DaysAfterInitiation"), "'DaysAfterInitiation' for AbortIncompleteMultipartUpload action must be a positive integer")
		}
	}
	for _, name := range []string{"NoncurrentVersionExpiration", "NoncurrentVersionTransition"} {
		for _, el := range r.all(name) {
			if el.kid("NewerNoncurrentVersions") == nil {
				continue
			}
			if r.kid("Filter") == nil {
				return invalidReq("NewerNoncurrentVersions element can only be used in Lifecycle V2.")
			}
			if v, err := strconv.Atoi(el.val("NewerNoncurrentVersions")); err != nil || v < 1 || v > 100 {
				return argErr("NewerNoncurrentVersions", el.val("NewerNoncurrentVersions"), "'NewerNoncurrentVersions' for %s action must be a positive integer and not exceed 100", name)
			}
		}
	}
	midnight := func(el *node) error {
		if d := el.val("Date"); d != "" {
			if t, err := time.Parse(time.RFC3339, d); err == nil && (t.UTC().Hour() != 0 || t.UTC().Minute() != 0 || t.UTC().Second() != 0) {
				return argErr("Date", d, "'Date' must be at midnight GMT")
			}
		}
		return nil
	}
	if e := r.kid("Expiration"); e != nil {
		if err := midnight(e); err != nil {
			return err
		}
	}
	filter := lifecycleDescribe(r)
	days := map[string]int{}
	for _, t := range r.all("Transition") {
		if err := midnight(t); err != nil {
			return err
		}
		if t.val("StorageClass") == "STANDARD" {
			return argErr("StorageClass", "STANDARD", "Invalid target Storage class for Transition action")
		}
		if d, err := strconv.Atoi(t.val("Days")); err == nil {
			days[t.val("StorageClass")] = d
		}
	}
	if e := r.kid("Expiration"); e != nil {
		if ed, err := strconv.Atoi(e.val("Days")); err == nil {
			for _, d := range days {
				if ed <= d {
					return argErr("Days", e.val("Days"), "'Days' in the Expiration action for filter '%s' must be greater than 'Days' in the Transition action", filter)
				}
			}
		}
	}
	if err := waterfall(days, "Days", "Transition", filter); err != nil {
		return err
	}
	nc := map[string]int{}
	for _, t := range r.all("NoncurrentVersionTransition") {
		if t.val("StorageClass") == "STANDARD" {
			return argErr("StorageClass", "STANDARD", "Invalid target Storage class for NoncurrentVersionTransition action")
		}
		if d, err := strconv.Atoi(t.val("NoncurrentDays")); err == nil {
			nc[t.val("StorageClass")] = d
		}
	}
	return waterfall(nc, "NoncurrentDays", "NoncurrentVersionTransition", filter)
}

// directoryLifecycle refuses what S3 Express lifecycle rules do not offer: transitions, tag filters, dates, and
// noncurrent version and delete marker expiry. Only expiration by Days and abort of incomplete uploads remain.
func directoryLifecycle(h http.Header, body []byte) error {
	notImpl := func(format string) error { return core.Errorf(501, "NotImplemented", "%s", format) }
	if h.Get(minSizeHeader) != "" {
		return notImpl("A header you provided implies functionality that is not implemented")
	}
	n, err := parseNode(body)
	if err != nil {
		return nil // the common checks answer a bad document
	}
	for _, r := range n.all("Rule") {
		if len(r.all("Transition")) > 0 || len(r.all("NoncurrentVersionTransition")) > 0 {
			return notImpl("Transition rules are not supported in S3 Express lifecycle configurations.")
		}
		if f := r.kid("Filter"); f != nil && (len(f.all("Tag")) > 0 || f.kid("And") != nil && len(f.kid("And").all("Tag")) > 0) {
			return notImpl("Tag filters are not supported in S3 Express lifecycle configurations.")
		}
		if e := r.kid("Expiration"); e != nil && e.kid("Date") != nil {
			return notImpl("Expiration based on Date is not supported in S3 Express lifecycle configurations.")
		}
		if r.kid("NoncurrentVersionExpiration") != nil || r.kid("Expiration") != nil && r.kid("Expiration").kid("ExpiredObjectDeleteMarker") != nil {
			return notImpl("Noncurrent version and delete marker expiration rules are not supported in S3 Express lifecycle configurations.")
		}
	}
	return nil
}

// storageWaterfall is the order objects move down through storage classes; a later class must be scheduled later.
var storageWaterfall = []string{"STANDARD_IA", "INTELLIGENT_TIERING", "ONEZONE_IA", "GLACIER_IR", "GLACIER", "DEEP_ARCHIVE"}

// waterfall checks that each class comes later than the classes above it, with the minimum gaps S3 asks for
// (30 days from STANDARD_IA to GLACIER, 90 from GLACIER to DEEP_ARCHIVE).
func waterfall(days map[string]int, field, action, filter string) error {
	for i, cold := range storageWaterfall {
		cd, ok := days[cold]
		if !ok {
			continue
		}
		for _, warm := range storageWaterfall[:i] {
			wd, ok := days[warm]
			if !ok {
				continue
			}
			gap := 0
			switch {
			case warm == "STANDARD_IA" && cold == "GLACIER":
				gap = 30
			case warm == "GLACIER" && cold == "DEEP_ARCHIVE":
				gap = 90
			}
			if gap > 0 && cd < wd+gap {
				return argErr(field, strconv.Itoa(cd), "'%s' in the '%s' action for StorageClass '%s' for filter '%s' must be %d days more than 'filter '%s'' in the '%s' action for StorageClass '%s'", field, action, cold, filter, gap, filter, action, warm)
			}
			if gap == 0 && cd <= wd {
				return argErr(field, strconv.Itoa(cd), "'%s' in the '%s' action for StorageClass '%s' for filter '%s' must be greater than '%s' in the '%s' action for StorageClass '%s' for filter '%s'", field, action, cold, filter, field, action, warm, filter)
			}
		}
	}
	return nil
}

func lifecycleFilterCheck(f *node) error {
	part := func(p *node) error {
		seen := map[string]bool{}
		for _, t := range p.all("Tag") {
			if k := t.val("Key"); k == "" || len([]rune(k)) > 128 {
				return invalidReq("A Tag's Key must be a length between 1 and 128.")
			} else if seen[k] {
				return invalidReq("Duplicate Tag Keys are not allowed.")
			} else {
				seen[k] = true
			}
			if len([]rune(t.val("Value"))) > 256 {
				return invalidReq("A Tag's Value must be a length between 0 and 256.")
			}
		}
		return nil
	}
	if err := part(f); err != nil {
		return err
	}
	if and := f.kid("And"); and != nil {
		return part(and)
	}
	return nil
}

// ---- notification ----

var notificationEvents = regexp.MustCompile(`^s3:(ObjectCreated:(\*|Put|Post|Copy|CompleteMultipartUpload)|ObjectRemoved:(\*|Delete|DeleteMarkerCreated)|` +
	`ObjectRestore:(\*|Post|Completed|Delete)|ReducedRedundancyLostObject|Replication:(\*|OperationFailedReplication|OperationNotTracked|OperationMissedThreshold|OperationReplicatedAfterThreshold)|` +
	`LifecycleExpiration:(\*|Delete|DeleteMarkerCreated)|LifecycleTransition|IntelligentTiering|ObjectTagging:(\*|Put|Delete)|ObjectAcl:Put)$`)

var lambdaARN = regexp.MustCompile(`^arn:aws[A-Za-z-]*:lambda:[A-Za-z0-9-]+:[0-9]{12}:function:[A-Za-z0-9-_]+(:[A-Za-z0-9-_]+)?$`)

// eventCovers is true when event a also stands for event b (s3:ObjectCreated:* covers s3:ObjectCreated:Put).
func eventCovers(a, b string) bool {
	return a == b || strings.HasSuffix(a, "*") && strings.HasPrefix(b, strings.TrimSuffix(a, "*"))
}

// checkNotification checks the document before it is stored: event names, ARNs, filter rules, ids and overlaps.
func checkNotification(body []byte) error {
	n, err := parseNode(body)
	if err != nil || n.name != "NotificationConfiguration" {
		return errMalformed()
	}
	type target struct {
		events         []string
		prefix, suffix string
	}
	var targets []target
	ids := map[string]bool{}
	for _, k := range n.kids {
		switch k.name {
		case "QueueConfiguration", "TopicConfiguration":
		case "CloudFunctionConfiguration":
			arn := k.val("CloudFunction")
			if !strings.HasPrefix(arn, "arn:") {
				return argErr("CloudFunction", arn, "The ARN could not be parsed")
			}
			if !lambdaARN.MatchString(arn) {
				return argErr("CloudFunction", arn, `The ARN failed to satisfy constraint: Member must satisfy regular expression pattern: ^arn:aws[\p{Alpha}\-]*:lambda:[\p{Alnum}\-]+:[\p{Digit}]{12}:function:[\p{Alnum}-_]+(:(\$LATEST|[a-zA-Z0-9-_]+))?$`)
			}
		case "EventBridgeConfiguration":
			continue
		default:
			return errMalformed()
		}
		var t target
		for _, e := range k.all("Event") {
			ev := strings.TrimSpace(e.text)
			if !notificationEvents.MatchString(ev) {
				return argErr("Event", ev, "The event is not supported for notifications")
			}
			for _, o := range t.events {
				if eventCovers(o, ev) || eventCovers(ev, o) {
					return argErr("Event", o+", "+ev, "Configurations overlap. Configurations on the same bucket cannot share a common event type.")
				}
			}
			t.events = append(t.events, ev)
		}
		if id := k.val("Id"); id != "" {
			if ids[id] {
				return argErr("Id", id, "Same ID used for multiple configurations. IDs must be unique.")
			}
			ids[id] = true
		}
		if f := k.kid("Filter"); f != nil && f.kid("S3Key") != nil {
			seenPrefix, seenSuffix := false, false
			for _, fr := range f.kid("S3Key").all("FilterRule") {
				switch strings.ToLower(fr.val("Name")) {
				case "prefix":
					if seenPrefix {
						return argErr("FilterRule.Name", fr.val("Name"), "Cannot specify more than one prefix rule in a filter.")
					}
					seenPrefix, t.prefix = true, fr.val("Value")
				case "suffix":
					if seenSuffix {
						return argErr("FilterRule.Name", fr.val("Name"), "Cannot specify more than one suffix rule in a filter.")
					}
					seenSuffix, t.suffix = true, fr.val("Value")
				default:
					return argErr("FilterRule.Name", fr.val("Name"), "filter rule name must be either prefix or suffix")
				}
			}
		}
		targets = append(targets, t)
	}
	// Two configurations for the same event type may not both match one key.
	for i, a := range targets {
		for _, b := range targets[:i] {
			shared := false
			for _, ea := range a.events {
				for _, eb := range b.events {
					shared = shared || eventCovers(ea, eb) || eventCovers(eb, ea)
				}
			}
			if shared && (strings.HasPrefix(a.prefix, b.prefix) || strings.HasPrefix(b.prefix, a.prefix)) &&
				(strings.HasSuffix(a.suffix, b.suffix) || strings.HasSuffix(b.suffix, a.suffix)) {
				return withExtra(core.Errorf(400, "InvalidArgument", "Configuration is ambiguously defined. Cannot have overlapping suffixes in two rules if the prefixes are overlapping for the same event type."), "ArgumentName", "FilterRule")
			}
		}
	}
	return nil
}

// ---- website ----

func validateWebsite(body []byte) error {
	n, err := parseNode(body)
	if err != nil || n.name != "WebsiteConfiguration" {
		return errMalformed()
	}
	redirect := kids{"HostName": {}, "Protocol": {}, "ReplaceKeyPrefixWith": {}, "ReplaceKeyWith": {}, "HttpRedirectCode": {}}
	err = conform(n, kids{"IndexDocument": {group: true, kids: kids{"Suffix": {req: true}}}, "ErrorDocument": {group: true, kids: kids{"Key": {req: true}}},
		"RedirectAllRequestsTo": {group: true, kids: kids{"HostName": {req: true}, "Protocol": {}}},
		"RoutingRules": {group: true, kids: kids{"RoutingRule": {req: true, many: true, group: true, kids: kids{
			"Condition": {group: true, kids: kids{"KeyPrefixEquals": {}, "HttpErrorCodeReturnedEquals": {}}}, "Redirect": {req: true, group: true, kids: redirect}}}}}})
	if err != nil {
		return err
	}
	badProto := func(p string) error {
		if p != "" && p != "http" && p != "https" {
			return invalidReq("Invalid protocol, protocol can be http or https. If not defined the protocol will be selected automatically.")
		}
		return nil
	}
	if all := n.kid("RedirectAllRequestsTo"); all != nil {
		if n.kid("IndexDocument") != nil || n.kid("ErrorDocument") != nil || n.kid("RoutingRules") != nil {
			return argErr("RedirectAllRequestsTo", "not null", "RedirectAllRequestsTo cannot be provided in conjunction with other Routing Rules.")
		}
		return badProto(all.val("Protocol"))
	}
	idx := n.kid("IndexDocument")
	if idx == nil {
		return argErr("IndexDocument", "null", "A value for IndexDocument Suffix must be provided if RedirectAllRequestsTo is empty")
	}
	if s := idx.val("Suffix"); s == "" || strings.Contains(s, "/") {
		return argErr("IndexDocument", s, "The IndexDocument Suffix is not well formed")
	}
	if e := n.kid("ErrorDocument"); e != nil && e.val("Key") == "" {
		return argErr("ErrorDocument", "", "The ErrorDocument Key is not well formed")
	}
	if rr := n.kid("RoutingRules"); rr != nil {
		for _, r := range rr.all("RoutingRule") {
			red := r.kid("Redirect")
			if err := badProto(red.val("Protocol")); err != nil {
				return err
			}
			if red.kid("ReplaceKeyWith") != nil && red.kid("ReplaceKeyPrefixWith") != nil {
				return invalidReq("You can only define ReplaceKeyPrefix or ReplaceKey but not both.")
			}
			if c := r.kid("Condition"); c != nil {
				if len(c.kids) == 0 {
					return invalidReq("Condition cannot be empty. To redirect all requests without a condition, the condition element shouldn't be present.")
				}
				if v := c.val("HttpErrorCodeReturnedEquals"); c.kid("HttpErrorCodeReturnedEquals") != nil && !strings.HasPrefix(v, "4") && !strings.HasPrefix(v, "5") {
					return invalidReq("The provided HTTP error code (%s) is not valid. Valid codes are 4XX or 5XX.", v)
				}
			}
			if v := red.val("HttpRedirectCode"); red.kid("HttpRedirectCode") != nil && (!strings.HasPrefix(v, "3") || v == "300") {
				return invalidReq("The provided HTTP redirect code (%s) is not valid. Valid codes are 3XX except 300.", v)
			}
		}
	}
	return nil
}

// ---- bucket policy ----

func malformedPolicy(msg string, detail ...string) error {
	e := core.Errorf(400, "MalformedPolicy", "%s", msg)
	if len(detail) > 0 {
		return withExtra(e, "Detail", detail[0])
	}
	return e
}

var conditionOps = regexp.MustCompile(`^(ForAllValues:|ForAnyValue:)?(StringEquals|StringNotEquals|StringEqualsIgnoreCase|StringNotEqualsIgnoreCase|StringLike|StringNotLike|` +
	`NumericEquals|NumericNotEquals|NumericLessThan|NumericLessThanEquals|NumericGreaterThan|NumericGreaterThanEquals|` +
	`DateEquals|DateNotEquals|DateLessThan|DateLessThanEquals|DateGreaterThan|DateGreaterThanEquals|Bool|BinaryEquals|` +
	`IpAddress|NotIpAddress|ArnEquals|ArnLike|ArnNotEquals|ArnNotLike|Null)(IfExists)?$`)

// validatePolicy checks the shape of a bucket policy: known fields, effect, principal, action, resource and condition operators.
func validatePolicy(body []byte) error {
	if t := strings.TrimLeft(string(body), " \t\r\n"); !strings.HasPrefix(t, "{") {
		return malformedPolicy("Policies must be valid JSON and the first byte must be '{'")
	}
	var doc map[string]json.RawMessage
	if json.Unmarshal(body, &doc) != nil {
		return malformedPolicy("This policy contains invalid Json")
	}
	for k := range doc {
		if !slices.Contains([]string{"Version", "Id", "Statement"}, k) {
			return malformedPolicy("Unknown field " + k)
		}
	}
	if v := string(doc["Version"]); doc["Version"] != nil && v != `"2012-10-17"` && v != `"2008-10-17"` {
		return malformedPolicy("The policy must contain a valid version string")
	}
	var stmts []map[string]json.RawMessage
	if json.Unmarshal(doc["Statement"], &stmts) != nil {
		var one map[string]json.RawMessage
		if json.Unmarshal(doc["Statement"], &one) != nil {
			return malformedPolicy("Syntax errors in policy.")
		}
		stmts = append(stmts, one)
	}
	if len(stmts) == 0 {
		return malformedPolicy("Could not parse the policy: Statement is empty!")
	}
	for i, st := range stmts {
		var effect string
		json.Unmarshal(st["Effect"], &effect)
		if effect != "Allow" && effect != "Deny" {
			return malformedPolicy("Invalid effect: " + effect)
		}
		if st["Principal"] == nil && st["NotPrincipal"] == nil {
			return malformedPolicy("Missing required field Principal")
		}
		if p := st["Principal"]; p != nil && string(p) != `"*"` {
			var m map[string]json.RawMessage
			if json.Unmarshal(p, &m) != nil {
				return malformedPolicy("Invalid principal in policy")
			}
			for k := range m {
				if !slices.Contains([]string{"AWS", "Service", "Federated", "CanonicalUser"}, k) {
					return malformedPolicy("Invalid principal in policy", fmt.Sprintf("%q : %s", k, m[k]))
				}
			}
		}
		for _, f := range []string{"Action", "NotAction"} {
			if raw, ok := st[f]; ok && (string(raw) == "[]" || string(raw) == `""`) {
				return malformedPolicy("Missing required field Action cannot be empty!")
			}
		}
		if st["Action"] == nil && st["NotAction"] == nil {
			return malformedPolicy("Missing required field Action cannot be empty!")
		}
		if st["Resource"] == nil && st["NotResource"] == nil {
			sid := "NO_ID-" + strconv.Itoa(i)
			var s string
			if json.Unmarshal(st["Sid"], &s) == nil && s != "" {
				sid = s
			}
			return malformedPolicy("Statement is missing required element", fmt.Sprintf("Statement %q is missing \"Resource\" element", sid))
		}
		var cond map[string]json.RawMessage
		json.Unmarshal(st["Condition"], &cond)
		for op := range cond {
			if !conditionOps.MatchString(op) {
				return malformedPolicy("Invalid Condition type : " + op)
			}
		}
	}
	return nil
}

// ---- replication ----

func validateReplication(body []byte) error {
	n, err := parseNode(body)
	if err != nil || n.name != "ReplicationConfiguration" {
		return errMalformed()
	}
	enabled := func(vals ...string) rule { return rule{group: true, kids: kids{"Status": {req: true, enum: vals}}} }
	statusRule := rule{req: true, enum: []string{"Enabled", "Disabled"}}
	minutes := rule{group: true, kids: kids{"Minutes": {req: true}}}
	err = conform(n, kids{"Role": {req: true}, "Rule": {req: true, many: true, group: true, kids: kids{
		"ID": {}, "Priority": {}, "Status": statusRule, "Prefix": prefixRule,
		"Filter": {group: true, kids: kids{"Prefix": prefixRule, "Tag": {group: true, kids: tagRule.kids},
			"And": {group: true, kids: kids{"Prefix": prefixRule, "Tag": tagRule}}}},
		"SourceSelectionCriteria":   {group: true, kids: kids{"SseKmsEncryptedObjects": enabled("Enabled", "Disabled"), "ReplicaModifications": enabled("Enabled", "Disabled")}},
		"ExistingObjectReplication": enabled("Enabled"),
		"DeleteMarkerReplication":   enabled("Enabled", "Disabled"),
		"Destination": {req: true, group: true, kids: kids{"Bucket": {req: true}, "Account": {}, "StorageClass": {},
			"AccessControlTranslation": {group: true, kids: kids{"Owner": {req: true, enum: []string{"Destination"}}}},
			"EncryptionConfiguration":  {group: true, kids: kids{"ReplicaKmsKeyID": {}}},
			"ReplicationTime":          {group: true, kids: kids{"Status": {req: true, enum: []string{"Enabled", "Disabled"}}, "Time": minutes}},
			"Metrics":                  {group: true, kids: kids{"Status": {req: true, enum: []string{"Enabled", "Disabled"}}, "EventThreshold": minutes}}}},
	}}})
	if err != nil {
		return err
	}
	priorities := map[string]bool{}
	for _, r := range n.all("Rule") {
		if f := r.kid("Filter"); f != nil && r.kid("Priority") == nil {
			return invalidReq("Priority must be specified for this version of Cross Region Replication configuration schema. Please refer to S3 Developer Guide for more information.")
		}
		if r.kid("Filter") != nil && r.kid("DeleteMarkerReplication") == nil {
			return invalidReq("DeleteMarkerReplication must be specified for this version of Cross Region Replication configuration schema. Please refer to S3 Developer Guide for more information.")
		}
		if p := r.val("Priority"); p != "" {
			if priorities[p] {
				return invalidReq("Found duplicate priority %s.", p)
			}
			priorities[p] = true
		}
		if f := r.kid("Filter"); f != nil {
			if and := f.kid("And"); and != nil {
				seen := map[string]bool{}
				for _, t := range and.all("Tag") {
					if seen[t.val("Key")] {
						return invalidReq("Duplicate Tag Keys are not allowed.")
					}
					seen[t.val("Key")] = true
				}
			}
		}
		d := r.kid("Destination")
		if rt := d.kid("ReplicationTime"); rt != nil && rt.val("Status") == "Enabled" {
			m := d.kid("Metrics")
			if m == nil {
				return invalidReq("Replication destination must contain both ReplicationTime and Metrics or neither.")
			}
			if m.kid("EventThreshold") == nil {
				return withExtra(core.Errorf(400, "InvalidArgument", "ReplicationMetrics must contain an event threshold"), "ArgumentName", "ReplicationMetrics")
			}
		}
		if s := r.kid("SourceSelectionCriteria"); s != nil && s.kid("SseKmsEncryptedObjects") != nil {
			if e := d.kid("EncryptionConfiguration"); e == nil || e.val("ReplicaKmsKeyID") == "" {
				return invalidReq("ReplicaKmsKeyID or UseSourceMultiRegionKey must be specified in EncryptionConfiguration when SseKmsEncryptedObjects is enabled.")
			}
		}
	}
	return nil
}

// ---- tags and CORS ----

var tagChars = regexp.MustCompile(`^[\p{L}\p{Z}\p{N}_.:/=+\-@]*$`)

// checkTags checks the tags of a bucket or object: lengths, allowed characters, the aws: prefix and repeats.
func checkTags(tags [][2]string) error {
	seen := map[string]bool{}
	for _, t := range tags {
		k, v := t[0], t[1]
		if n := len([]rune(k)); n < 1 || n > 128 || !tagChars.MatchString(k) {
			return withExtra(core.Errorf(400, "InvalidTag", "The TagKey you have provided is invalid"), "TagKey", k)
		}
		if len([]rune(v)) > 256 || !tagChars.MatchString(v) {
			return withExtra(core.Errorf(400, "InvalidTag", "The TagValue you have provided is invalid"), "TagKey", k, "TagValue", v)
		}
		if strings.HasPrefix(k, "aws:") {
			return withExtra(core.Errorf(400, "InvalidTag", "System tags cannot be added/updated by requester"), "TagKey", k)
		}
		if strings.HasPrefix(strings.ToLower(k), "aws:") { // another letter case
			return withExtra(core.Errorf(400, "InvalidTag", `Invalid Tag. Tags cannot start with "aws:"(case insensitive) unless they are System Tags that start with "aws:"(case sensitive)`), "TagKey", k)
		}
		if seen[k] {
			return withExtra(core.Errorf(400, "InvalidTag", "Cannot provide multiple Tags with the same key"), "TagKey", k)
		}
		seen[k] = true
	}
	return nil
}

// validateTagging parses a <Tagging> document and checks its tags; max is the most tags allowed.
func validateTagging(body []byte, max int) error {
	n, err := parseNode(body)
	if err != nil || n.name != "Tagging" {
		return errMalformed()
	}
	if err := conform(n, kids{"TagSet": {req: true, group: true, kids: kids{"Tag": {many: true, group: true, kids: tagRule.kids}}}}); err != nil {
		return err
	}
	var tags [][2]string
	for _, t := range n.kid("TagSet").all("Tag") {
		tags = append(tags, [2]string{t.val("Key"), t.val("Value")})
	}
	if len(tags) > max {
		return core.Errorf(400, "BadRequest", "%s tags cannot be greater than %d", map[bool]string{true: "Object", false: "Bucket"}[max == 10], max)
	}
	return checkTags(tags)
}

func validateCORS(body []byte) error {
	n, err := parseNode(body)
	if err != nil || n.name != "CORSConfiguration" {
		return errMalformed()
	}
	err = conform(n, kids{"CORSRule": {req: true, many: true, group: true, kids: kids{"ID": {}, "AllowedMethod": {req: true, many: true},
		"AllowedOrigin": {req: true, many: true}, "AllowedHeader": {many: true}, "ExposeHeader": {many: true}, "MaxAgeSeconds": {}}}})
	if err != nil {
		return err
	}
	rules := n.all("CORSRule")
	if len(rules) > 100 {
		return invalidReq("The number of CORS rules should not exceed allowed limit of 100 rules.")
	}
	for _, r := range rules {
		if len(r.val("ID")) > 255 {
			return invalidReq("CORS rule ID exceeds the maximum length of 255 characters.")
		}
		for _, m := range r.all("AllowedMethod") {
			if !slices.Contains([]string{"GET", "PUT", "POST", "DELETE", "HEAD"}, strings.TrimSpace(m.text)) {
				return invalidReq("Found unsupported HTTP method in CORS config. Unsupported method is %s", strings.TrimSpace(m.text))
			}
		}
		for _, o := range r.all("AllowedOrigin") {
			if strings.Count(o.text, "*") > 1 {
				return invalidReq("AllowedOrigin %q can not have more than one wildcard.", strings.TrimSpace(o.text))
			}
		}
		for _, h := range r.all("AllowedHeader") {
			if strings.Count(h.text, "*") > 1 {
				return invalidReq("AllowedHeader %q can not have more than one wildcard.", strings.TrimSpace(h.text))
			}
		}
		for _, h := range r.all("ExposeHeader") {
			if strings.Contains(h.text, "*") {
				return invalidReq("ExposeHeader %q contains wildcard. We currently do not support wildcard for ExposeHeader.", strings.TrimSpace(h.text))
			}
		}
	}
	return nil
}

// checkPolicyResources refuses a statement whose action cannot apply to any of its resources: an object action
// whose resources are all bucket ARNs, or a bucket action whose resources are all object ARNs.
func checkPolicyResources(body []byte, bucket string) error {
	var doc struct{ Statement json.RawMessage }
	var stmts []struct {
		Sid      string
		Effect   string
		Action   json.RawMessage
		Resource json.RawMessage
	}
	json.Unmarshal(body, &doc)
	if json.Unmarshal(doc.Statement, &stmts) != nil {
		var one struct {
			Sid      string
			Effect   string
			Action   json.RawMessage
			Resource json.RawMessage
		}
		if json.Unmarshal(doc.Statement, &one) != nil {
			return nil
		}
		stmts = append(stmts, one)
	}
	list := func(raw json.RawMessage) []string {
		var many []string
		if json.Unmarshal(raw, &many) != nil {
			var one string
			json.Unmarshal(raw, &one)
			many = []string{one}
		}
		return many
	}
	for i, st := range stmts {
		res := list(st.Resource)
		bucketLevel, objectLevel := len(res) > 0, len(res) > 0
		for _, r := range res {
			rest, ok := strings.CutPrefix(r, "arn:aws:s3:::")
			if !ok || strings.Contains(rest, "*") && !strings.Contains(rest, "/") {
				bucketLevel, objectLevel = false, false
				break
			}
			if strings.Contains(rest, "/") {
				bucketLevel = false
			} else {
				objectLevel = false
			}
		}
		for _, a := range list(st.Action) {
			name, ok := strings.CutPrefix(a, "s3:")
			if !ok || strings.ContainsAny(name, "*?") && !strings.HasPrefix(name, "Get") && !strings.HasPrefix(name, "Put") && !strings.HasPrefix(name, "Delete") {
				continue
			}
			object := objectActions.MatchString(name)
			if object && bucketLevel || !object && objectLevel && bucketActions.MatchString(name) {
				sid := cmp.Or(st.Sid, "NO_ID-"+strconv.Itoa(i))
				return malformedPolicy("Action does not apply to any resource(s) in statement", fmt.Sprintf("Action %q in Statement %q", a, sid))
			}
		}
	}
	return nil
}

var (
	objectActions = regexp.MustCompile(`^(GetObject|PutObject|DeleteObject|AbortMultipartUpload|ListMultipartUploadParts|RestoreObject|BypassGovernanceRetention)([A-Za-z*]*)$`)
	bucketActions = regexp.MustCompile(`^(ListBucket|ListBucketVersions|ListBucketMultipartUploads|GetBucket[A-Za-z*]*|PutBucket[A-Za-z*]*|DeleteBucket[A-Za-z*]*)$`)
)
