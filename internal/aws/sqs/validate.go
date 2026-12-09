package sqs

import (
	"encoding/json"
	"fmt"
	"math/big"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/nrndev/pogi/internal/aws/iam"
	"github.com/nrndev/pogi/internal/core"
)

// ---- queue attributes ----

func invalidParam(format string, a ...any) error {
	return core.Errorf(400, "InvalidParameterValueException", format, a...)
}

func invalidAttr(name string) error {
	return core.Errorf(400, "InvalidAttributeValue", "Invalid value for the parameter %s.", name)
}

var intRanges = map[string][2]int{
	"VisibilityTimeout": {0, 43200}, "DelaySeconds": {0, 900}, "MaximumMessageSize": {1024, 1048576},
	"MessageRetentionPeriod": {60, 1209600}, "ReceiveMessageWaitTimeSeconds": {0, 20}, "KmsDataKeyReusePeriodSeconds": {60, 86400},
}

var fifoOnly = map[string]bool{"ContentBasedDeduplication": true, "DeduplicationScope": true, "FifoThroughputLimit": true}

// validateAttrs checks queue attributes as AWS does: every value before any is applied. q is the queue
// being changed (nil on create); fifo says whether the queue is (or will be) a FIFO queue.
func (s *Service) validateAttrs(c *core.Ctx, attrs map[string]string, q *Queue, fifo bool, srcARN string) error {
	keys := make([]string, 0, len(attrs))
	for k := range attrs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if attrs["SqsManagedSseEnabled"] == "true" && attrs["KmsMasterKeyId"] != "" {
		return core.Errorf(400, "InvalidAttributeName", "You can use one type of server-side encryption (SSE) at one time. You can either enable KMS SSE or SQS SSE.")
	}
	for _, k := range keys {
		v := attrs[k]
		if !settable[k] || fifoOnly[k] && !fifo {
			return core.Errorf(400, "InvalidAttributeName", "Unknown Attribute %s.", k)
		}
		if r, ok := intRanges[k]; ok {
			if n, err := strconv.Atoi(v); err != nil || n < r[0] || n > r[1] {
				return invalidAttr(k)
			}
		}
		switch k {
		case "FifoQueue":
			if q != nil && !q.fifo() {
				return core.Errorf(400, "InvalidAttributeName", "Unknown Attribute FifoQueue.")
			}
			if q != nil {
				return core.Errorf(400, "InvalidAttributeValue", "Invalid value for the parameter FifoQueue. Reason: Modifying queue type is not supported.")
			}
			fallthrough
		case "ContentBasedDeduplication", "SqsManagedSseEnabled":
			if v != "true" && v != "false" {
				return invalidAttr(k)
			}
		case "DeduplicationScope":
			if v != "queue" && v != "messageGroup" {
				return invalidAttr(k)
			}
		case "FifoThroughputLimit":
			if v != "perQueue" && v != "perMessageGroupId" {
				return invalidAttr(k)
			}
		case "Policy":
			if v != "" {
				if err := iam.CheckResourcePolicy(v); err != nil {
					return invalidAttr(k)
				}
			}
		case "RedriveAllowPolicy":
			if v != "" {
				if err := checkRedriveAllow(v, c.Region); err != nil {
					return err
				}
			}
		case "RedrivePolicy":
			if v != "" {
				if err := s.checkRedrive(c, v, fifo, srcARN); err != nil {
					return err
				}
			}
		}
	}
	limit, scope := attrs["FifoThroughputLimit"], attrs["DeduplicationScope"]
	if q != nil {
		if limit == "" {
			limit = q.attr("FifoThroughputLimit")
		}
		if scope == "" {
			scope = q.attr("DeduplicationScope")
		}
	}
	if limit == "perMessageGroupId" && scope != "messageGroup" {
		return core.Errorf(400, "InvalidAttributeValue", "Invalid value for the parameter FifoThroughputLimit. Reason: To set FifoThroughputLimit to perMessageGroupId, the DeduplicationScope must be messageGroup.")
	}
	return nil
}

// checkRedrive validates a RedrivePolicy document; lock held.
func (s *Service) checkRedrive(c *core.Ctx, doc string, fifo bool, srcARN string) error {
	var m map[string]any
	if json.Unmarshal([]byte(doc), &m) != nil || m == nil {
		return core.Errorf(400, "InvalidAttributeValue", "Invalid value for the parameter RedrivePolicy. Reason: Redrive policy is not a valid JSON map.")
	}
	bad := func(reason string, a ...any) error {
		return invalidParam("Value %s for parameter RedrivePolicy is invalid. Reason: %s", doc, fmt.Sprintf(reason, a...))
	}
	arn, _ := m["deadLetterTargetArn"].(string)
	if arn == "" {
		return bad("Redrive policy does not contain mandatory attribute: deadLetterTargetArn.")
	}
	if m["maxReceiveCount"] == nil {
		return bad("Redrive policy does not contain mandatory attribute: maxReceiveCount.")
	}
	var rp redrivePolicy
	json.Unmarshal([]byte(doc), &rp)
	if n := rp.max(); n < 1 || n > 1000 {
		return bad("Invalid value for maxReceiveCount: %v, valid values are from 1 to 1000 both inclusive.", m["maxReceiveCount"])
	}
	_, region, _, _, ok := core.ParseARN(arn)
	if ok && region != c.Region {
		return bad("Dead-letter target must be in same region as the source.")
	}
	dlq := s.byARN(arn)
	if dlq == nil {
		return bad("Dead letter target does not exist.")
	}
	if dlq.fifo() != fifo {
		return bad("Dead-letter queue must be same type of queue as the source..")
	}
	if !allowsRedrive(dlq, srcARN) {
		return invalidParam("Value RedrivePolicy(maxReceiveCount=%d, deadLetterTargetArn=%s) for parameter RedrivePolicy is invalid. Reason: The value for the dead-letter queue's RedriveAllowPolicy attribute prevents you from completing this request.", rp.max(), arn)
	}
	return nil
}

// allowsRedrive reports whether the dead-letter queue's RedriveAllowPolicy lets the queue src use it.
func allowsRedrive(dlq *Queue, src string) bool {
	var p struct {
		Permission string   `json:"redrivePermission"`
		Sources    []string `json:"sourceQueueArns"`
	}
	if json.Unmarshal([]byte(dlq.Attrs["RedriveAllowPolicy"]), &p) != nil {
		return true
	}
	switch p.Permission {
	case "denyAll":
		return false
	case "byQueue":
		return slices.Contains(p.Sources, src)
	}
	return true
}

// checkRedriveAllow validates a RedriveAllowPolicy document.
func checkRedriveAllow(doc, region string) error {
	var p struct {
		Permission string   `json:"redrivePermission"`
		Sources    []string `json:"sourceQueueArns"`
	}
	if json.Unmarshal([]byte(doc), &p) != nil || p.Permission != "allowAll" && p.Permission != "denyAll" && p.Permission != "byQueue" {
		return core.Errorf(400, "InvalidAttributeValue", "Invalid value for the parameter RedriveAllowPolicy. Reason: Amazon SQS can't create the redrive allow policy, as it\u2019s in an unsupported format.")
	}
	bad := func(reason string) error {
		return invalidParam("Value %s for parameter RedriveAllowPolicy is invalid. Reason: Amazon SQS can't create the redrive allow policy. %s", doc, reason)
	}
	switch {
	case p.Permission != "byQueue" && len(p.Sources) > 0:
		return bad("To specify one or more source queue ARNs, you must set redrivePermission to byQueue.")
	case p.Permission == "byQueue" && len(p.Sources) == 0:
		return bad("When you specify the byQueue permission type, you must also specify one or more sourceQueueArns values.")
	case len(p.Sources) > 10:
		return bad("The maximum number of source queue ARNs you can specify is 10.")
	}
	for _, a := range p.Sources {
		if _, r, _, _, ok := core.ParseARN(a); ok && r != region {
			return bad("All source queue ARNs must be in the same region as the current SQS queue.")
		}
	}
	return nil
}

// normalizeRedrive rewrites a RedrivePolicy as AWS stores it: compact, with a numeric count.
func normalizeRedrive(doc string) string {
	var rp redrivePolicy
	if json.Unmarshal([]byte(doc), &rp) != nil {
		return doc
	}
	b, _ := json.Marshal(struct {
		Target string `json:"deadLetterTargetArn"`
		Max    int    `json:"maxReceiveCount"`
	}{rp.Target, rp.max()})
	return string(b)
}

// ---- message validation ----

const allowedChars = "#x9 | #xA | #xD | [#x20-#xD7FF] | [#xE000-#xFFFD] | [#x10000-#x10FFFF]"

// badChar is the first character outside the XML 1.0 set, or -1.
func badChar(s string) rune {
	for _, r := range s {
		if !(r == 9 || r == 10 || r == 13 || r >= 0x20 && r <= 0xD7FF || r >= 0xE000 && r <= 0xFFFD || r >= 0x10000 && r <= 0x10FFFF) {
			return r
		}
	}
	return -1
}

var (
	attrNameChars = regexp.MustCompile(`^[A-Za-z0-9_.-]*$`)
	attrType      = regexp.MustCompile(`^(String|Number|Binary)(\.[^ ]+)?$`)
	numberValue   = regexp.MustCompile(`^[+-]?([0-9]+\.?[0-9]*|\.[0-9]+)([eE][+-]?[0-9]+)?$`)
	tokenID       = regexp.MustCompile(`^[A-Za-z0-9!"#$%&'()*+,\-./:;<=>?@\[\\\]^_` + "`" + `{|}~]{1,128}$`)
	traceHeader   = regexp.MustCompile(`^Root=1-[0-9a-f]{8}-[0-9a-f]{24}[-0-9A-Za-z]*(;Parent=[0-9a-f]{16})?(;Sampled=[01])?(;Lineage=[^;]*)?$`)
)

// checkToken refuses a MessageGroupId, MessageDeduplicationId or ReceiveRequestAttemptId that is
// not 1 to 128 letters, digits or punctuation marks.
func checkToken(param, v string) error {
	if !tokenID.MatchString(v) {
		return invalidParam("Value %s for parameter %s is invalid. Reason: %s can only include alphanumeric and punctuation characters. 1 to 128 in length.", v, param, param)
	}
	return nil
}

// checkUserAttrs validates the message attributes and normalises Number values; it returns the size they add.
func checkUserAttrs(attrs map[string]msgAttr) (int, error) {
	if len(attrs) > 10 {
		return 0, invalidParam("Number of message attributes [%d] exceeds the allowed maximum [10].", len(attrs))
	}
	names := make([]string, 0, len(attrs))
	for k := range attrs {
		names = append(names, k)
	}
	sort.Strings(names)
	size := 0
	for _, k := range names {
		v := attrs[k]
		lk := strings.ToLower(k)
		switch {
		case strings.HasPrefix(lk, "aws.") || strings.HasPrefix(lk, "amazon."):
			return 0, invalidParam("You can't use message attribute names beginning with 'AWS.' or 'Amazon'. These strings are reserved for internal use.")
		case len(k) > 256:
			return 0, invalidParam("Message (user) attribute name must be shorter than 256 bytes.")
		case strings.HasPrefix(k, "."):
			return 0, invalidParam("Message (user) attribute name must not begin with character '.'.")
		case strings.HasSuffix(k, "."):
			return 0, invalidParam("Message (user) attribute name must not end with character '.'.")
		case strings.Contains(k, ".."):
			return 0, invalidParam("Message (user) attribute name must not have successive '.' characters.")
		case !attrNameChars.MatchString(k):
			r, _ := utf8.DecodeRuneInString(strings.TrimLeft(k, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-"))
			return 0, invalidParam("Message (user) attribute name contains invalid non-alphanumeric character '#x%X'. You can use only alphanumeric characters, hyphens (-), underscores (_), or periods (.).", r)
		case len(v.DataType) > 256:
			return 0, invalidParam("Message (user) attribute type must be shorter than 256 bytes.")
		case !attrType.MatchString(v.DataType):
			return 0, invalidParam("The type of message (user) attribute '%s' is invalid. You must use only the following supported type prefixes: Binary, Number, String.", k)
		}
		dt := strings.SplitN(v.DataType, ".", 2)[0]
		if dt == "Binary" {
			if len(v.BinaryValue) == 0 {
				if v.StringValue != "" {
					return 0, invalidParam("Message (user) attribute '%s' with type 'Binary' must use field 'Binary'.", k)
				}
				return 0, invalidParam("Message (user) attribute '%s' must contain a non-empty value of type '%s'.", k, v.DataType)
			}
		} else {
			if v.StringValue == "" {
				if len(v.BinaryValue) > 0 {
					return 0, invalidParam("Message (user) attribute '%s' with type '%s' must use field 'String'.", k, dt)
				}
				return 0, invalidParam("Message (user) attribute '%s' must contain a non-empty value of type '%s'.", k, v.DataType)
			}
			if r := badChar(v.StringValue); r >= 0 {
				return 0, invalidParam("Message (user) attribute '%s' value contains invalid binary character '#x%X'. You must use only the following supported characters: %s.", k, r, allowedChars)
			}
			if dt == "Number" {
				if !numberValue.MatchString(v.StringValue) {
					return 0, invalidParam("Can't cast the value of message (user) attribute '%s' to a number.", k)
				}
				if digits(v.StringValue) > 38 {
					return 0, invalidParam("Message (user) attribute '%s' number value [%s] must contain fewer than 38 precision digits.", k, v.StringValue)
				}
				if strings.ContainsAny(v.StringValue, "eE") {
					if f, ok := new(big.Float).SetPrec(200).SetString(v.StringValue); ok {
						v.StringValue = f.Text('f', -1)
						attrs[k] = v
					}
				}
			}
		}
		size += len(k) + len(v.DataType) + len(v.StringValue) + len(v.BinaryValue)
	}
	return size, nil
}

// digits counts the significant digits of a number's mantissa.
func digits(n string) int {
	n = strings.TrimLeft(n, "+-")
	if i := strings.IndexAny(n, "eE"); i >= 0 {
		n = n[:i]
	}
	n = strings.TrimLeft(strings.ReplaceAll(n, ".", ""), "0")
	return len(n)
}

// checkSysAttrs keeps the message system attributes SQS keeps: only a well-formed AWSTraceHeader.
// Others that are the right name but malformed are dropped without a word.
func checkSysAttrs(attrs map[string]msgAttr) (map[string]msgAttr, error) {
	var out map[string]msgAttr
	for k, v := range attrs {
		if k != "AWSTraceHeader" {
			return nil, invalidParam("Message system attribute name '%s' is invalid.", k)
		}
		if v.StringValue == "" && len(v.BinaryValue) == 0 {
			return nil, invalidParam("Message system attribute 'AWSTraceHeader' must contain a non-empty value of type 'String'.")
		}
		if v.DataType == "String" && traceHeader.MatchString(v.StringValue) {
			out = map[string]msgAttr{k: v}
		}
	}
	return out, nil
}

// checkSend validates one send (a SendMessage call or a batch entry) against the queue before it is stored.
func (s *Service) checkSend(q *Queue, in *sendInput) error {
	if in.MessageBody == "" {
		return core.Errorf(400, "MissingRequiredParameterException", "The request must contain the parameter MessageBody.")
	}
	if r := badChar(in.MessageBody); r >= 0 {
		return core.Errorf(400, "InvalidMessageContents", "Invalid binary character '#x%X' was found in the message body, the set of allowed characters is %s.", r, allowedChars)
	}
	size, err := checkUserAttrs(in.MessageAttributes)
	if err != nil {
		return err
	}
	if in.MessageSystemAttributes, err = checkSysAttrs(in.MessageSystemAttributes); err != nil {
		return err
	}
	if max, _ := strconv.Atoi(q.attr("MaximumMessageSize")); len(in.MessageBody)+size > max {
		return invalidParam("One or more parameters are invalid. Reason: Message must be shorter than %d bytes.", max)
	}
	if in.DelaySeconds != nil {
		if q.fifo() && *in.DelaySeconds != 0 {
			return invalidParam("Value %d for parameter DelaySeconds is invalid. Reason: The request include parameter that is not valid for this queue type.", *in.DelaySeconds)
		}
		if *in.DelaySeconds < 0 || *in.DelaySeconds > 900 {
			return invalidParam("Value %d for parameter DelaySeconds is invalid. Reason: DelaySeconds must be >= 0 and <= 900.", *in.DelaySeconds)
		}
	}
	if in.MessageGroupId != nil {
		if err := checkToken("MessageGroupId", *in.MessageGroupId); err != nil {
			return err
		}
	}
	if in.MessageDeduplicationId != nil {
		if !q.fifo() {
			return invalidParam("Value %s for parameter MessageDeduplicationId is invalid. Reason: The request include parameter that is not valid for this queue type.", *in.MessageDeduplicationId)
		}
		if err := checkToken("MessageDeduplicationId", *in.MessageDeduplicationId); err != nil {
			return err
		}
	}
	if q.fifo() {
		if in.MessageGroupId == nil {
			return core.Errorf(400, "MissingRequiredParameterException", "The request must contain the parameter MessageGroupId.")
		}
		if in.MessageDeduplicationId == nil && q.attr("ContentBasedDeduplication") != "true" {
			return invalidParam("The queue should either have ContentBasedDeduplication enabled or MessageDeduplicationId provided explicitly")
		}
	}
	return nil
}

// ---- tags ----

func checkTagKey(k string) error {
	if n := utf8.RuneCountInString(k); n < 1 || n > 128 {
		return invalidParam("Tag keys must be between 1 and 128 characters in length.")
	}
	return nil
}

// checkTags validates tags to add to q (nil for a queue being created): key and value lengths, no system
// prefix, and at most 50 tags in all.
func checkTags(q *Queue, tags map[string]string) error {
	keys := make([]string, 0, len(tags))
	for k := range tags {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if err := checkTagKey(k); err != nil {
			return err
		}
		if utf8.RuneCountInString(tags[k]) > 256 {
			return invalidParam("Tag values must be between 0 and 256 characters in length.")
		}
		if strings.HasPrefix(strings.ToLower(k), "aws:") {
			return invalidParam("Caller is an end user and not allowed to mutate system tags")
		}
	}
	total := len(tags)
	name := ""
	if q != nil {
		name = q.Name
		for k := range q.Tags {
			if _, ok := tags[k]; !ok {
				total++
			}
		}
	}
	if total > 50 {
		return invalidParam("Too many tags added for queue %s.", name)
	}
	return nil
}

// ---- queue policy ----

func overLimit(format string, a ...any) error { return core.Errorf(403, "OverLimit", format, a...) }

// normalizePolicy applies SQS's limits to a queue policy and returns it as stored: a bare account id
// principal becomes the account's root ARN, repeated principals collapse, and one principal reads back as a string.
func normalizePolicy(doc string) (string, error) {
	if len(doc) > 8192 {
		return "", overLimit("Submitted policy is over max allowed size.")
	}
	var p map[string]any
	if json.Unmarshal([]byte(doc), &p) != nil {
		return doc, nil
	}
	stmts, ok := p["Statement"].([]any)
	if !ok {
		return doc, nil
	}
	if len(stmts) > 20 {
		return "", overLimit("%d statements were found in the submitted policy, max allowed is 20", len(stmts))
	}
	for _, x := range stmts {
		st, _ := x.(map[string]any)
		if st == nil {
			continue
		}
		n := 0
		if cond, ok := st["Condition"].(map[string]any); ok {
			for _, ops := range cond {
				if m, ok := ops.(map[string]any); ok {
					n += len(m)
				}
			}
		}
		if n > 10 {
			return "", overLimit("%d conditions were found in a statement from the submitted policy, max allowed is 10", n)
		}
		if acts, ok := st["Action"].([]any); ok && len(acts) > 7 {
			return "", overLimit("%d actions were found in a statement from the submitted policy, max allowed is 7", len(acts))
		}
		pr, ok := st["Principal"].(map[string]any)
		if !ok {
			continue
		}
		var list []string
		switch a := pr["AWS"].(type) {
		case string:
			list = []string{a}
		case []any:
			for _, e := range a {
				if s, ok := e.(string); ok {
					list = append(list, s)
				}
			}
		default:
			continue
		}
		var out []string
		for _, e := range list {
			if accountID.MatchString(e) {
				e = core.GlobalARN("iam", "", e, "root")
			}
			if !slices.Contains(out, e) {
				out = append(out, e)
			}
		}
		if len(out) > 50 {
			return "", core.Errorf(400, "InvalidAttributeValue", "Invalid value for the parameter %d principals were found in a statement from the submitted policy, max allowed is 50.", len(out))
		}
		if len(out) == 1 {
			pr["AWS"] = out[0]
		} else {
			pr["AWS"] = out
		}
	}
	b, _ := json.Marshal(p)
	return string(b), nil
}

// applySSE keeps the two encryption modes apart in a queue's stored attributes after the attributes in given
// were written: a KMS key turns SQS-managed encryption off, clearing the key leaves it off, and turning it on
// again drops the KMS settings.
func applySSE(stored, given map[string]string) {
	if k, ok := given["KmsMasterKeyId"]; ok {
		if k == "" {
			delete(stored, "KmsMasterKeyId")
			delete(stored, "KmsDataKeyReusePeriodSeconds")
		} else if stored["KmsDataKeyReusePeriodSeconds"] == "" {
			stored["KmsDataKeyReusePeriodSeconds"] = "300"
		}
		stored["SqsManagedSseEnabled"] = "false"
	}
	if given["SqsManagedSseEnabled"] == "true" {
		delete(stored, "KmsMasterKeyId")
		delete(stored, "KmsDataKeyReusePeriodSeconds")
	}
}
