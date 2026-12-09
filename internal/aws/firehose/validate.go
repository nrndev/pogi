package firehose

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/nrndev/pogi/internal/core"
)

// verr collects the constraint failures of one request and reports them as Firehose does:
// "N validation error(s) detected: Value at 'path' failed to satisfy constraint: ...".
type verr struct{ msgs []string }

func (v *verr) add(path, constraint string) {
	v.msgs = append(v.msgs, fmt.Sprintf("Value at '%s' failed to satisfy constraint: %s", path, constraint))
}

func (v *verr) err() error {
	switch len(v.msgs) {
	case 0:
		return nil
	case 1:
		return core.Errorf(400, "ValidationException", "1 validation error detected: %s", v.msgs[0])
	}
	return core.Errorf(400, "ValidationException", "%d validation errors detected: %s", len(v.msgs), strings.Join(v.msgs, "; "))
}

// pattern fails path unless val matches re. shown is the pattern as AWS prints it.
func (v *verr) pattern(path, val string, re *regexp.Regexp, shown string) {
	if !re.MatchString(val) {
		v.add(path, "Member must satisfy regular expression pattern: "+shown)
	}
}

// bounds checks a number against its range; ok is false when the member is absent.
func (v *verr) bounds(path string, m map[string]any, key string, lo, hi float64) {
	n, ok := m[key].(float64)
	if !ok {
		return
	}
	if n < lo {
		v.add(path+"."+lower(key), fmt.Sprintf("Member must have value greater than or equal to %g", lo))
	}
	if n > hi {
		v.add(path+"."+lower(key), fmt.Sprintf("Member must have value less than or equal to %g", hi))
	}
}

func (v *verr) required(path string, m map[string]any, key string) bool {
	if m[key] == nil {
		v.add(path+"."+lower(key), "Member must not be null")
		return false
	}
	return true
}

// lower makes a member name the way AWS prints paths: the first letter in lower case (RoleARN → roleARN).
func lower(s string) string {
	if s == "" {
		return s
	}
	return strings.ToLower(s[:1]) + s[1:]
}

func str(m map[string]any, k string) string { s, _ := m[k].(string); return s }

func sub(m map[string]any, k string) map[string]any { x, _ := m[k].(map[string]any); return x }

var (
	nameRe     = regexp.MustCompile(`^[a-zA-Z0-9_.-]+$`)
	bucketRe   = regexp.MustCompile(`^arn:.*:s3:::[\w.\-]{1,255}$`)
	roleRe     = regexp.MustCompile(`^arn:[a-z-]+:iam::\d{12}:role/.+$`)
	kinesisRe  = regexp.MustCompile(`^arn:.*:kinesis:[a-zA-Z0-9\-]+:\d{12}:stream/[a-zA-Z0-9_.-]+$`)
	catalogRe  = regexp.MustCompile(`^arn:.*:glue:.*:\d{12}:catalog(?:(/[a-z0-9_-]+){1,2})?$`)
	tableRe    = regexp.MustCompile(`^[a-zA-Z0-9._]+$`)
	extRe      = regexp.MustCompile(`^(|\.[0-9a-z!\-_.*'()]+)$`)
	httpsRe    = regexp.MustCompile(`^https://.*$`)
	versionRe  = regexp.MustCompile(`^[0-9]+$`)
	tagKeyRe   = regexp.MustCompile(`^[\p{L}\p{Z}\p{N}_.:/=+\-@%]*$`)
	tagValueRe = regexp.MustCompile(`^[\p{L}\p{Z}\p{N}_.:/=+\-@%]*$`)
)

const (
	tagKeyShown   = `^(?!aws:)[\p{L}\p{Z}\p{N}_.:\/=+\-@%]*$`
	compressions  = "[ZIP, ZSTD, HADOOP_SNAPPY, Snappy, GZIP, UNCOMPRESSED]"
	processorEnum = "[Decompression, Lambda, RecordDeAggregation, MetadataExtraction, AppendDelimiterToRecord, CloudWatchLogProcessing]"
)

// checkName checks a delivery stream name the way every operation does.
func (v *verr) checkName(path, name string) {
	switch {
	case name == "":
		v.add(path, "Member must have length greater than or equal to 1")
	default:
		if len(name) > 64 {
			v.add(path, "Member must have length less than or equal to 64")
		}
		v.pattern(path, name, nameRe, "[a-zA-Z0-9_.-]+")
	}
}

// checkS3 checks an S3-shaped configuration (the S3 destination, the extended S3 destination and the
// S3Configuration of the other destinations). full is false for an update, where no member is required.
func (v *verr) checkS3(path string, m map[string]any, full bool) {
	if full {
		v.required(path, m, "RoleARN")
		v.required(path, m, "BucketARN")
	}
	if b := str(m, "BucketARN"); m["BucketARN"] != nil {
		v.pattern(path+".bucketARN", b, bucketRe, `arn:.*:s3:::[\w\.\-]{1,255}`)
	}
	if bh := sub(m, "BufferingHints"); bh != nil {
		v.bounds(path+".bufferingHints", bh, "SizeInMBs", 1, 128)
		v.bounds(path+".bufferingHints", bh, "IntervalInSeconds", 0, 900)
	}
	if c, ok := m["CompressionFormat"].(string); ok && !inSet(compressions, c) {
		v.add(path+".compressionFormat", "Member must satisfy enum value set: "+compressions)
	}
	if e, ok := m["FileExtension"].(string); ok {
		v.pattern(path+".fileExtension", e, extRe, `^(|\.[0-9a-z!\-_.*'()]+)$`)
	}
	v.checkProcessors(path, m)
}

// checkProcessors checks the processor types of a ProcessingConfiguration.
func (v *verr) checkProcessors(path string, m map[string]any) {
	pc := sub(m, "ProcessingConfiguration")
	list, _ := pc["Processors"].([]any)
	for i, p := range list {
		if pm, ok := p.(map[string]any); ok {
			if t := str(pm, "Type"); !inSet(processorEnum, t) {
				v.add(fmt.Sprintf("%s.processingConfiguration.processors.%d.member.type", path, i+1), "Member must satisfy enum value set: "+processorEnum)
			}
		}
	}
}

// checkDestination checks the shape of one destination configuration or update. kind is "ExtendedS3", "Http"…
func (v *verr) checkDestination(kind, member string, m map[string]any, full bool) {
	path := lower(member)
	switch kind {
	case "S3", "ExtendedS3":
		v.checkS3(path, m, full)
	case "HttpEndpoint":
		if ec := sub(m, "EndpointConfiguration"); ec != nil {
			if u, ok := ec["Url"].(string); ok && !localHTTP(u) {
				v.pattern(path+".endpointConfiguration.url", u, httpsRe, "https://.*")
			}
			if n, ok := ec["Name"].(string); ok && (strings.TrimSpace(n) == "") {
				v.add(path+".endpointConfiguration.name", `Member must satisfy regular expression pattern: ^(?!\s*$).+`)
			}
		} else if full {
			v.required(path, m, "EndpointConfiguration")
		}
		if bh := sub(m, "BufferingHints"); bh != nil {
			v.bounds(path+".bufferingHints", bh, "IntervalInSeconds", 0, 900)
		}
		if s3 := sub(m, "S3Configuration"); s3 != nil {
			v.checkS3(path+".s3Configuration", s3, full)
		}
	case "Iceberg":
		if full {
			v.required(path, m, "CatalogConfiguration")
			v.required(path, m, "RoleARN")
			v.required(path, m, "S3Configuration")
		}
		if cc := sub(m, "CatalogConfiguration"); cc != nil {
			if a, ok := cc["CatalogARN"].(string); ok {
				v.pattern(path+".catalogConfiguration.catalogARN", a, catalogRe, `arn:.*:glue:.*:\d{12}:catalog(?:(/[a-z0-9_-]+){1,2})?`)
			}
		}
		if bh := sub(m, "BufferingHints"); bh != nil {
			v.bounds(path+".bufferingHints", bh, "IntervalInSeconds", 0, 900)
		}
		list, _ := m["DestinationTableConfigurationList"].([]any)
		for i, e := range list {
			if em, ok := e.(map[string]any); ok {
				if t, ok := em["DestinationTableName"].(string); ok {
					v.pattern(fmt.Sprintf("%s.destinationTableConfigurationList.%d.member.destinationTableName", path, i+1), t, tableRe, `[a-zA-Z0-9\.\_]+`)
				}
			}
		}
		if s3 := sub(m, "S3Configuration"); s3 != nil {
			v.checkS3(path+".s3Configuration", s3, full)
		}
	case "Splunk":
		if ro := sub(m, "RetryOptions"); ro != nil {
			v.bounds(path+".retryOptions", ro, "DurationInSeconds", 0, 7200)
		}
	}
}

// checkTags checks tags as TagDeliveryStream and CreateDeliveryStream do: at most 50, keys of 1 to 128
// characters from the allowed set, values up to 256. Keys that start with aws: are refused by the caller.
func (v *verr) checkTags(path string, tags []tag) {
	if len(tags) > 50 {
		v.add(path, "Member must have length less than or equal to 50")
	}
	for i, t := range tags {
		p := fmt.Sprintf("%s.%d.member", path, i+1)
		switch {
		case t.Key == "":
			v.add(p+".key", "Member must have length greater than or equal to 1")
		case len(t.Key) > 128:
			v.add(p+".key", "Member must have length less than or equal to 128")
		case !tagKeyRe.MatchString(t.Key) || strings.HasPrefix(t.Key, "aws:"):
			v.add(p+".key", "Member must satisfy regular expression pattern: "+tagKeyShown)
		}
		if len(t.Value) > 256 {
			v.add(p+".value", "Member must have length less than or equal to 256")
		} else if !tagValueRe.MatchString(t.Value) {
			v.add(p+".value", `Member must satisfy regular expression pattern: ^[\p{L}\p{Z}\p{N}_.:\/=+\-@%]*$`)
		}
	}
}

// ---- prefix rules ----

const errType = "!{firehose:error-output-type}"

var exprRe = regexp.MustCompile(`!\{([^}]*)\}`)

const prefixRule = "The supplied prefix(es) do not satisfy the following constraint: "

// checkPrefixes applies Firehose's rules for Prefix and ErrorOutputPrefix of an S3 destination.
func checkPrefixes(prefix, errPrefix string) error {
	for _, p := range []string{prefix, errPrefix} {
		rest := p
		for {
			i := strings.Index(rest, "!{")
			if i < 0 {
				break
			}
			end := strings.Index(rest[i:], "}")
			if end < 0 {
				return invalid("%sInvalid expression usage: %s.Must be of the form !{<namespace>:<value>}", prefixRule, p)
			}
			e := rest[i+2 : i+end]
			ns, _, ok := strings.Cut(e, ":")
			if !ok {
				return invalid("%sInvalid expression usage: %s.Must be of the form !{<namespace>:<value>}", prefixRule, p)
			}
			switch ns {
			case "timestamp", "firehose", "partitionKeyFromQuery", "partitionKeyFromLambda":
			default:
				return invalid("%sNamespace to the left of colon (%s) is an invalid keyword!", prefixRule, ns)
			}
			rest = rest[i+end+1:]
		}
	}
	hasExpr := exprRe.MatchString(prefix) || strings.Contains(prefix, "!{")
	switch {
	case strings.Contains(prefix, errType):
		return invalid("%sPrefix must not contain any occurrence of !{firehose:error-output-type}", prefixRule)
	case hasExpr && errPrefix == "":
		return invalid("%sErrorOutputPrefix cannot be null or empty when Prefix contains expressions", prefixRule)
	case hasExpr && !strings.Contains(errPrefix, errType):
		return invalid("%sErrorOutputPrefix must contain at least one occurrence of !{firehose:error-output-type}", prefixRule)
	case strings.Contains(errPrefix, "!{partitionKeyFrom"):
		return invalid("Dynamic Partitioning Namespaces can't be part of an error prefix expression")
	}
	return nil
}

// ---- defaults ----

// s3Like fills what AWS fills in an S3-shaped configuration. big is the default buffer size in MiB.
func s3Like(m map[string]any, big bool) {
	if m["CompressionFormat"] == nil {
		m["CompressionFormat"] = "UNCOMPRESSED"
	}
	if m["EncryptionConfiguration"] == nil {
		m["EncryptionConfiguration"] = map[string]any{"NoEncryptionConfig": "NoEncryption"}
	}
	if m["CloudWatchLoggingOptions"] == nil {
		m["CloudWatchLoggingOptions"] = map[string]any{"Enabled": false}
	}
	bufferingDefaults(m, big)
}

func bufferingDefaults(m map[string]any, big bool) {
	bh := sub(m, "BufferingHints")
	if bh == nil {
		bh = map[string]any{}
		m["BufferingHints"] = bh
	}
	if bh["SizeInMBs"] == nil {
		if big {
			bh["SizeInMBs"] = 128
		} else {
			bh["SizeInMBs"] = 5
		}
	}
	if bh["IntervalInSeconds"] == nil {
		bh["IntervalInSeconds"] = 300
	}
}

func enabled(m map[string]any, k string) bool {
	e, _ := sub(m, k)["Enabled"].(bool)
	return e
}

// s3Compat is the S3DestinationDescription view of an S3-shaped configuration: the members of the
// original S3 destination only.
func s3Compat(m map[string]any) map[string]any {
	out := map[string]any{}
	for _, k := range []string{"BucketARN", "BufferingHints", "CloudWatchLoggingOptions", "CompressionFormat", "EncryptionConfiguration", "ErrorOutputPrefix", "Prefix", "RoleARN"} {
		if v, ok := m[k]; ok {
			out[k] = v
		}
	}
	return out
}

// normalizeProcessors stamps what Firehose adds to a Lambda processor: its retries, the delivery role and
// the buffer settings, each once.
func normalizeProcessors(m map[string]any) {
	pc := sub(m, "ProcessingConfiguration")
	list, _ := pc["Processors"].([]any)
	for _, p := range list {
		pm, ok := p.(map[string]any)
		if !ok || str(pm, "Type") != "Lambda" {
			continue
		}
		have := map[string]any{}
		var order []string
		params, _ := pm["Parameters"].([]any)
		for _, e := range params {
			if em, ok := e.(map[string]any); ok {
				n := str(em, "ParameterName")
				if _, dup := have[n]; !dup {
					order = append(order, n)
				}
				have[n] = em["ParameterValue"]
			}
		}
		for _, d := range [][2]string{{"NumberOfRetries", "3"}, {"RoleArn", str(m, "RoleARN")}, {"BufferSizeInMBs", "3"}, {"BufferIntervalInSeconds", "60"}} {
			if _, ok := have[d[0]]; !ok {
				have[d[0]] = d[1]
				order = append(order, d[0])
			}
		}
		out := make([]any, 0, len(order))
		for _, n := range order {
			out = append(out, map[string]any{"ParameterName": n, "ParameterValue": have[n]})
		}
		pm["Parameters"] = out
	}
}

// inSet reports whether s is one of the members of an enum printed as "[A, B, C]".
func inSet(set, s string) bool {
	for _, e := range strings.Split(strings.Trim(set, "[]"), ", ") {
		if e == s {
			return true
		}
	}
	return false
}

// localHTTP lets a plain http:// endpoint through when it is on this machine, so a local receiver can be
// tried (AWS needs https and cannot reach one anyway).
func localHTTP(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" {
		return false
	}
	h := u.Hostname()
	return h == "localhost" || h == "127.0.0.1" || h == "::1" || strings.HasSuffix(h, ".localhost")
}
