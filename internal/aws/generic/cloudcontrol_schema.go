package generic

import (
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strings"

	"github.com/nrndev/pogi/internal/core"
)

// What Cloud Control checks of a request before a handler runs: the DesiredState or the patched properties
// against the resource type's schema (AWS words each failure as its JSON schema library does), and a patch
// against the type's create-only, read-only and write-only properties. pogi has no copy of AWS's schemas: a
// type with an entry here is checked, any other is passed to its handler as it is.

type ccSchema struct {
	closed     bool              // a property the schema does not list is refused
	props      map[string]string // property -> JSON type: string, integer, number, boolean, array, object (or "string|object")
	required   []string
	enum       map[string][]string
	pattern    map[string]string
	createOnly []string
	readOnly   []string
	writeOnly  []string
}

func ccPropTypes(s string) map[string]string {
	m := map[string]string{}
	for _, f := range strings.Fields(s) {
		n, t, _ := strings.Cut(f, ":")
		m[n] = t
	}
	return m
}

var ccSchemas = map[string]*ccSchema{
	"AWS::SQS::Queue": {closed: true,
		props: ccPropTypes(`ContentBasedDeduplication:boolean DeduplicationScope:string DelaySeconds:integer FifoQueue:boolean FifoThroughputLimit:string
			KmsDataKeyReusePeriodSeconds:integer KmsMasterKeyId:string MaximumMessageSize:integer MessageRetentionPeriod:integer QueueName:string
			ReceiveMessageWaitTimeSeconds:integer RedriveAllowPolicy:string|object RedrivePolicy:string|object SqsManagedSseEnabled:boolean
			Tags:array VisibilityTimeout:integer Arn:string QueueUrl:string`),
		createOnly: []string{"FifoQueue", "QueueName"}, readOnly: []string{"Arn", "QueueUrl"}},
	"AWS::SSM::Parameter": {closed: true,
		props:      ccPropTypes(`Name:string Type:string Value:string Description:string AllowedPattern:string Tier:string Policies:string DataType:string Tags:object Arn:string`),
		required:   []string{"Type", "Value"},
		enum:       map[string][]string{"Type": {"String", "StringList"}, "Tier": {"Standard", "Advanced", "Intelligent-Tiering"}, "DataType": {"text", "aws:ec2:image"}},
		createOnly: []string{"Name"}, readOnly: []string{"Arn"}, writeOnly: []string{"Description"}},
	"AWS::Logs::LogGroup": {closed: true,
		props: ccPropTypes(`LogGroupName:string KmsKeyId:string RetentionInDays:integer Tags:array DataProtectionPolicy:object LogGroupClass:string Arn:string
			FieldIndexPolicies:array ResourcePolicyDocument:object BearerTokenAuthenticationEnabled:boolean DeletionProtectionEnabled:boolean`),
		enum:       map[string][]string{"LogGroupClass": {"STANDARD", "INFREQUENT_ACCESS", "DELIVERY"}},
		pattern:    map[string]string{"LogGroupName": `[\.\-_/#A-Za-z0-9]{1,512}`},
		createOnly: []string{"LogGroupName"}, readOnly: []string{"Arn"}},
	"AWS::IAM::Role": {closed: true,
		props: ccPropTypes(`AssumeRolePolicyDocument:object|string Description:string ManagedPolicyArns:array MaxSessionDuration:integer Path:string
			PermissionsBoundary:string Policies:array RoleName:string Tags:array Arn:string RoleId:string`),
		required:   []string{"AssumeRolePolicyDocument"},
		createOnly: []string{"Path", "RoleName"}, readOnly: []string{"Arn", "RoleId"}},
	"AWS::CloudWatch::Alarm": {closed: true,
		props: ccPropTypes(`ActionsEnabled:boolean AlarmActions:array AlarmDescription:string AlarmName:string ComparisonOperator:string DatapointsToAlarm:integer
			Dimensions:array EvaluateLowSampleCountPercentile:string EvaluationPeriods:integer ExtendedStatistic:string InsufficientDataActions:array
			MetricName:string Metrics:array Namespace:string OKActions:array Period:integer Statistic:string Tags:array Threshold:number
			ThresholdMetricId:string TreatMissingData:string Unit:string Arn:string`),
		required:   []string{"ComparisonOperator", "EvaluationPeriods"},
		createOnly: []string{"AlarmName"}, readOnly: []string{"Arn"}},
	"AWS::StepFunctions::StateMachine": {
		createOnly: []string{"StateMachineName", "StateMachineType"}, readOnly: []string{"Arn", "Name", "StateMachineRevisionId"}, writeOnly: []string{"Definition", "DefinitionS3Location", "DefinitionSubstitutions"}},
	"AWS::SNS::Topic": {closed: true,
		props: ccPropTypes(`ArchivePolicy:object|string ContentBasedDeduplication:boolean DataProtectionPolicy:object DeliveryStatusLogging:array DisplayName:string
			FifoThroughputScope:string FifoTopic:boolean KmsMasterKeyId:string SignatureVersion:string Subscription:array Tags:array TopicName:string
			TracingConfig:string TopicArn:string`),
		createOnly: []string{"FifoTopic", "TopicName"}, readOnly: []string{"TopicArn"}},
}

// ccJSONType names a decoded JSON value as the schema library does.
func ccJSONType(v any) string {
	switch x := v.(type) {
	case string:
		return "String"
	case bool:
		return "Boolean"
	case float64:
		if x == math.Trunc(x) && math.Abs(x) < 1<<53 {
			return "Integer"
		}
		return "Double"
	case []any:
		return "JSONArray"
	case map[string]any:
		return "JSONObject"
	}
	return "null"
}

// ccTypeOK says whether a value fits a property type ("string|object" is either).
func ccTypeOK(typ string, v any) bool {
	for _, t := range strings.Split(typ, "|") {
		switch got := ccJSONType(v); t {
		case "string":
			if got == "String" {
				return true
			}
		case "boolean":
			if got == "Boolean" {
				return true
			}
		case "integer":
			if got == "Integer" {
				return true
			}
		case "number":
			if got == "Integer" || got == "Double" {
				return true
			}
		case "array":
			if got == "JSONArray" {
				return true
			}
		case "object":
			if got == "JSONObject" {
				return true
			}
		}
	}
	return false
}

func ccBad(c *Call, format string, a ...any) error {
	return c.Err("ValidationException", "Model validation failed ("+format+")", a...)
}

// ccValidate checks properties against the type's schema; only, when set, limits the check to those properties
// (an update checks what the patch changed, and what is now missing).
func ccValidate(c *Call, typeName string, props map[string]any, only map[string]bool) error {
	sc := ccSchemas[typeName]
	if sc == nil {
		return nil
	}
	for _, k := range core.SortedKeys(props) {
		if sc.props[k] == "" && sc.closed && (only == nil || only[k]) {
			return ccBad(c, "#: extraneous key [%s] is not permitted", k)
		}
	}
	for _, k := range sc.required {
		if _, ok := props[k]; !ok {
			return ccBad(c, "#: required key [%s] not found", k)
		}
	}
	for _, k := range core.SortedKeys(props) {
		typ, v := sc.props[k], props[k]
		if typ == "" || only != nil && !only[k] {
			continue
		}
		if !ccTypeOK(typ, v) {
			want := map[string]string{"string": "String", "integer": "Integer", "number": "Number", "boolean": "Boolean", "array": "JSONArray", "object": "JSONObject"}[strings.Split(typ, "|")[0]]
			extra := ""
			if typ == "integer" && ccJSONType(v) == "String" {
				extra = ". This may occur when a numeric value exceeds 32-bit integer max (2147483647). Consider using 'number' type or ensure value fits in integer range."
			}
			return ccBad(c, "#/%s: expected type: %s, found: %s%s", k, want, ccJSONType(v), extra)
		}
		if en := sc.enum[k]; en != nil {
			if s, _ := v.(string); !slices.Contains(en, s) {
				if k == "Tier" { // a oneOf whose branches are an enum and a plain string
					return ccBad(c, "#/%s: #: only 1 subschema matches out of 2\n#/%s: failed validation constraint for keyword [enum]", k, k)
				}
				return ccBad(c, "#/%s: failed validation constraint for keyword [enum]", k)
			}
		}
		if pat := sc.pattern[k]; pat != "" {
			if s, _ := v.(string); !regexp.MustCompile(`^(?:` + pat + `)$`).MatchString(s) {
				return ccBad(c, "#/%s: failed validation constraint for keyword [pattern]", k)
			}
		}
	}
	return nil
}

// ccParsePatch reads a PatchDocument as AWS's JSON library does and words its failure.
func ccParsePatch(c *Call, text string) ([]map[string]any, error) {
	t := strings.TrimSpace(text)
	if !strings.HasPrefix(t, "[") {
		return nil, c.Err("ValidationException", "Invalid PatchDocument: A JSONArray text must start with '[' at 1 [character 2 line 1]")
	}
	var patch []map[string]any
	if err := json.Unmarshal([]byte(text), &patch); err != nil {
		return nil, c.Err("ValidationException", "Invalid PatchDocument: %v", err)
	}
	return patch, nil
}

// ccCheckPatch refuses a patch that touches a property the type does not let a patch touch.
func ccCheckPatch(c *Call, typeName string, patch []map[string]any) error {
	sc := ccSchemas[typeName]
	if sc == nil {
		return nil
	}
	top := func(p string) string { return strings.SplitN(strings.TrimPrefix(p, "/"), "/", 2)[0] }
	var create, read, write []string
	for _, op := range patch {
		path, name := str(op["path"]), str(op["op"])
		k := top(path)
		switch {
		case slices.Contains(sc.createOnly, k) && name != "test":
			create = append(create, "/properties/"+k)
		case slices.Contains(sc.readOnly, k) && name != "test":
			read = append(read, "/properties/"+k)
		case slices.Contains(sc.writeOnly, k) && (name == "replace" || name == "remove"):
			write = append(write, "/"+k)
		}
	}
	switch {
	case len(create) > 0:
		return c.Err("NotUpdatableException", "Invalid patch update: createOnlyProperties [%s] cannot be updated", strings.Join(create, ", "))
	case len(read) > 0:
		return c.Err("ValidationException", "Invalid patch update: readOnlyProperties [%s] cannot be updated", strings.Join(read, ", "))
	case len(write) > 0:
		return c.Err("ValidationException", "Invalid patch update: writeOnlyProperties [%s] can only be updated using 'add' operation", strings.Join(write, ", "))
	}
	return nil
}

// ccChanged is the properties a patch set, changed or removed.
func ccChanged(before, after map[string]any) map[string]bool {
	out := map[string]bool{}
	for k, v := range after {
		if b, ok := before[k]; !ok || fmt.Sprint(b) != fmt.Sprint(v) {
			out[k] = true
		}
	}
	return out
}
