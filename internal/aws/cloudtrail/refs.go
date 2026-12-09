package cloudtrail

import (
	"cmp"
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/nrndev/pogi/internal/core"
)

var (
	adjacentPunct = regexp.MustCompile(`[._-]{2}`)
	nameChars     = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
)

func alnum(b byte) bool {
	return b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
}

// checkName applies CloudTrail's trail name rules, in AWS's order.
func checkName(n string) error {
	bad := func(format string, a ...any) error { return invalid("InvalidTrailNameException", format, a...) }
	switch {
	case len(n) < 3:
		return bad("Trail name too short. Minimum allowed length: 3 characters. Specified name length: %d characters.", len(n))
	case len(n) > 128:
		return bad("Trail name too long. Maximum allowed length: 128 characters. Specified name length: %d characters.", len(n))
	case !alnum(n[0]):
		return bad("Trail name must start with a letter or number.")
	case !alnum(n[len(n)-1]):
		return bad("Trail name must end with a letter or number.")
	case adjacentPunct.MatchString(n):
		return bad("Trail name or ARN cannot have adjacent periods (.), hyphens (-), or underscores (_).")
	case net.ParseIP(n) != nil:
		return bad("Trail names must not be formatted as an IP address.")
	case !nameChars.MatchString(n):
		return bad("Trail name or ARN can only contain uppercase letters, lowercase letters, numbers, periods (.), hyphens (-), and underscores (_).")
	}
	return nil
}

// trailRef is a trail name or ARN, checked for form.
type trailRef struct {
	given, account, region, name string
	arn                          bool
}

// parseTrailRef splits a trail name or ARN. A bad ARN is CloudTrailARNInvalidException, a bad name InvalidTrailNameException.
func parseTrailRef(c *core.Ctx, ref string) (trailRef, error) {
	r := trailRef{given: ref, account: c.Account, region: c.Region, name: ref}
	if strings.HasPrefix(ref, "arn:") {
		svc, region, account, res, ok := core.ParseARN(ref)
		name, isTrail := strings.CutPrefix(res, "trail/")
		if !ok || svc != "cloudtrail" || !isTrail || name == "" {
			return r, invalid("CloudTrailARNInvalidException", "The ARN %s is invalid.", ref)
		}
		r.account, r.region, r.name, r.arn = account, region, name, true
	}
	return r, checkName(r.name)
}

// full is the trail's ARN.
func (r trailRef) full() string {
	return core.ARN("cloudtrail", r.region, r.account, "trail/"+r.name)
}

var bucketName = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)

// bucket checks a trail's bucket: its name, that it exists, and that its
// policy lets CloudTrail write.
func (s *Service) bucket(c *core.Ctx, name string) error {
	if !bucketName.MatchString(name) || strings.Contains(name, "..") {
		return invalid("InvalidS3BucketNameException", "S3 bucket name %s is not valid", name)
	}
	p := "/" + url.PathEscape(name)
	if status, _, _ := s.hub.Do(c.Account, c.Region, "s3", http.MethodHead, p, nil, nil); status != http.StatusOK {
		return invalid("S3BucketDoesNotExistException", "S3 bucket %s does not exist!", name)
	}
	status, _, body := s.hub.Do(c.Account, c.Region, "s3", http.MethodGet, p+"?policy", nil, nil)
	pol := string(body)
	if status != http.StatusOK || !strings.Contains(pol, "cloudtrail.amazonaws.com") || !strings.Contains(pol, "s3:PutObject") && !strings.Contains(pol, "s3:*") {
		return invalid("InsufficientS3BucketPolicyException", "Incorrect S3 bucket policy is detected for bucket: %s", name)
	}
	return nil
}

// ---- what a trail's settings point at ----

var (
	snsName  = regexp.MustCompile(`^[A-Za-z0-9_-]{1,256}$`)
	uuidLike = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
)

// call sends a request to another pogi service as the caller and returns its status and body.
// A service that is not enabled answers 200 with an empty body: nothing can be checked there.
func (s *Service) call(c *core.Ctx, signing, region, target, form string, body any) (int, string) {
	if s.hub.Service(signing) == nil {
		return http.StatusOK, "cloudtrail.amazonaws.com"
	}
	h := http.Header{}
	var raw []byte
	if form != "" {
		h.Set("Content-Type", "application/x-www-form-urlencoded")
		raw = []byte(form)
	} else {
		h.Set("Content-Type", "application/x-amz-json-1.1")
		h.Set("X-Amz-Target", target)
		raw, _ = json.Marshal(body)
	}
	status, _, out := s.hub.Do(c.Account, region, signing, http.MethodPost, "/", h, raw)
	return status, string(out)
}

// checkTargets validates what a trail's settings refer to, as AWS does before it stores them:
// the KMS key, the SNS topic and the CloudWatch Logs group and role. in holds only the members that were sent.
func (s *Service) checkTargets(c *core.Ctx, in *trailInput, bucket string) error {
	if in.KmsKeyId != nil && *in.KmsKeyId != "" {
		if err := s.checkKey(c, in, bucket); err != nil {
			return err
		}
	}
	if in.SnsTopicName != nil && *in.SnsTopicName != "" {
		name := *in.SnsTopicName
		if strings.HasPrefix(name, "arn:") { // a topic ARN is accepted too
			name = name[strings.LastIndex(name, ":")+1:]
		}
		if !snsName.MatchString(name) {
			return invalid("InvalidSnsTopicNameException", "Invalid SNS topic name: %s is found!", name)
		}
		status, out := s.call(c, "sns", c.Region, "", "Action=GetTopicAttributes&Version=2010-03-31&TopicArn="+url.QueryEscape(c.ARN("sns", name)), nil)
		if status != http.StatusOK || !strings.Contains(out, "cloudtrail.amazonaws.com") {
			return invalid("InsufficientSnsTopicPolicyException", "SNS Topic does not exist or the topic policy is incorrect!")
		}
	}
	group, role := cmp.Or(in.CloudWatchLogsLogGroupArn, new(string)), cmp.Or(in.CloudWatchLogsRoleArn, new(string))
	switch {
	case *group != "" && *role == "":
		return invalid("InvalidCloudWatchLogsRoleArnException", "You must specify a log group and a role ARN.")
	case *group == "" && *role != "":
		return invalid("InvalidCloudWatchLogsLogGroupArnException", "You must specify a log group and a role ARN.")
	case *group != "":
		svc, _, _, res, ok := core.ParseARN(*group)
		name, _, _ := strings.Cut(strings.TrimPrefix(res, "log-group:"), ":")
		if !ok || svc != "logs" || !strings.HasPrefix(res, "log-group:") || name == "" {
			return invalid("InvalidCloudWatchLogsLogGroupArnException", "CloudTrail cannot validate the specified log group ARN.")
		}
		_, rname, _ := strings.Cut(*role, ":role/")
		if status, _ := s.call(c, "iam", "us-east-1", "", "Action=GetRole&Version=2010-05-08&RoleName="+url.QueryEscape(path.Base(rname)), nil); rname == "" || status != http.StatusOK {
			return invalid("InvalidCloudWatchLogsRoleArnException", "Access denied. Verify in IAM that the role has adequate trust relationships.")
		}
		status, out := s.call(c, "logs", c.Region, "Logs_20140328.DescribeLogGroups", "", map[string]any{"logGroupNamePrefix": name})
		if status != http.StatusOK || !strings.Contains(out, `"logGroupName":"`+name+`"`) {
			return invalid("InvalidCloudWatchLogsLogGroupArnException", "You must specify an existing log group.")
		}
	}
	return nil
}

// checkKey validates a trail's KMS key: it must be in the trail's region and its policy must let CloudTrail encrypt.
func (s *Service) checkKey(c *core.Ctx, in *trailInput, bucket string) error {
	id := *in.KmsKeyId
	arn := id
	if !strings.HasPrefix(id, "arn:") {
		arn = c.ARN("kms", map[bool]string{true: id, false: "key/" + id}[strings.HasPrefix(id, "alias/")])
	}
	_, region, _, res, _ := core.ParseARN(arn)
	kid := strings.TrimPrefix(res, "key/")
	notFound := invalid("KmsKeyNotFoundException", "KMS key ID %s does not exist, or s3 bucket %s and key are not in the same region.", arn, bucket)
	if region != c.Region || !strings.HasPrefix(res, "alias/") && !uuidLike.MatchString(kid) {
		return notFound
	}
	status, out := s.call(c, "kms", c.Region, "TrentService.GetKeyPolicy", "", map[string]any{"KeyId": id, "PolicyName": "default"})
	if status != http.StatusOK || !strings.Contains(out, "cloudtrail.amazonaws.com") {
		return invalid("InsufficientEncryptionPolicyException", "Insufficient permissions to access S3 bucket %s or KMS key %s.", bucket, arn)
	}
	return nil
}

// ---- advanced event selectors ----

var dataFields = []string{"eventCategory", "readOnly", "eventName", "resources.type", "resources.ARN", "eventType", "errorCode", "userIdentity.arn", "sessionCredentialFromConsole"}
var managementFields = []string{"eventCategory", "readOnly", "eventSource"}

// resourceTypes are the data resource types a selector may name.
var resourceTypes = []string{"AWS::S3::Object", "AWS::Lambda::Function", "AWS::DynamoDB::Table", "AWS::DynamoDB::Stream", "AWS::S3Outposts::Object",
	"AWS::ManagedBlockchain::Node", "AWS::S3ObjectLambda::AccessPoint", "AWS::EC2::Snapshot", "AWS::S3::AccessPoint", "AWS::Glue::Table",
	"AWS::FinSpace::Environment", "AWS::SageMaker::ExperimentTrialComponent", "AWS::SageMaker::FeatureGroup", "AWS::Cassandra::Table",
	"AWS::CloudTrail::Channel", "AWS::Cognito::IdentityPool", "AWS::EMRWAL::Workspace", "AWS::EventBridge::Archive", "AWS::EventBridge::EventBus",
	"AWS::GreengrassV2::ComponentVersion", "AWS::GreengrassV2::Deployment", "AWS::IoT::Certificate", "AWS::IoT::Thing", "AWS::IoTSiteWise::Asset",
	"AWS::IoTSiteWise::TimeSeries", "AWS::KendraRanking::ExecutionPlan", "AWS::KinesisVideo::Stream", "AWS::MedicalImaging::Datastore",
	"AWS::RDS::DBCluster", "AWS::S3Express::Object", "AWS::SNS::PlatformEndpoint", "AWS::SNS::Topic", "AWS::SQS::Queue", "AWS::StepFunctions::StateMachine",
	"AWS::StepFunctions::Activity", "AWS::Bedrock::AgentAlias", "AWS::Bedrock::KnowledgeBase", "AWS::Bedrock::Guardrail", "AWS::Bedrock::FlowAlias",
	"AWS::Bedrock::Model", "AWS::Bedrock::AsyncInvoke", "AWS::Bedrock::PromptVersion", "AWS::AppConfig::Configuration", "AWS::Backup::BackupVault",
	"AWS::CodeArtifact::Repository", "AWS::DynamoDB::Table"}

// checkAdvanced applies AWS's rules for one advanced event selector.
func checkAdvanced(raw json.RawMessage) error {
	bad := func(format string, a ...any) error { return invalid("InvalidEventSelectorsException", format, a...) }
	var sel struct {
		FieldSelectors []struct {
			Field                                                               string
			Equals, NotEquals, StartsWith, NotStartsWith, EndsWith, NotEndsWith []string
		}
	}
	if err := json.Unmarshal(raw, &sel); err != nil {
		return bad("The advanced event selector is not valid.")
	}
	category := ""
	for _, f := range sel.FieldSelectors {
		if f.Field == "eventCategory" {
			if len(f.Equals) > 1 {
				return bad("There are too many values specified for eventCategory. The eventCategory field can have a maximum of 1 values.")
			}
			if len(f.Equals) == 1 {
				category = f.Equals[0]
			}
		}
	}
	if category == "" {
		return bad("The following fields are required: [eventCategory].")
	}
	allowed := dataFields
	if category == "Management" {
		allowed = managementFields
	}
	for _, f := range sel.FieldSelectors {
		if !slices.Contains(allowed, f.Field) {
			return bad("The following field is not allowed when the eventCategory field value equals %s: %s.", category, f.Field)
		}
		if len(f.Equals)+len(f.NotEquals)+len(f.StartsWith)+len(f.NotStartsWith)+len(f.EndsWith)+len(f.NotEndsWith) == 0 {
			return bad("One or more of the selectors for the %s field is empty.", f.Field)
		}
		if f.Field == "resources.type" {
			for _, v := range append(slices.Clone(f.Equals), f.NotEquals...) {
				if !slices.Contains(resourceTypes, v) {
					return bad("The resources.type field value is not valid.")
				}
			}
		}
	}
	return nil
}
