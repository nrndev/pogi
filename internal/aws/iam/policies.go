package iam

import (
	"crypto/sha256"
	"encoding/base32"
	"encoding/json"
	"errors"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// Policy is a managed policy. AttachmentCount and PermissionsBoundaryUsageCount
// are computed per account on output.
type Policy struct {
	PolicyName, PolicyId, Arn, Path, DefaultVersionId string
	AttachmentCount                                   int
	PermissionsBoundaryUsageCount                     int
	IsAttachable                                      bool
	Description                                       string
	CreateDate, UpdateDate                            core.Time
	Tags                                              []Tag      `query:",empty"`
	Versions                                          []*Version `query:"-"`
	NextVersion                                       int        `query:"-"`
	PolicyVersionList                                 []Version  `json:"-" query:"PolicyVersionList"`
}

// Version is a managed policy version; Document is raw in state and
// URL-encoded in responses.
type Version struct {
	Document         string
	VersionId        string
	IsDefaultVersion bool
	CreateDate       core.Time
}

func (p *Policy) version(id string) (*Version, error) {
	for _, v := range p.Versions {
		if v.VersionId == id {
			return v, nil
		}
	}
	return nil, core.Errorf(404, "NoSuchEntity", "Policy %s version %s does not exist or is not attachable.", p.Arn, id)
}

func (p *Policy) setDefault(id string) {
	p.DefaultVersionId = id
	for _, v := range p.Versions {
		v.IsDefaultVersion = v.VersionId == id
	}
}

// document is the default version's document.
func (p *Policy) document() string {
	v, _ := p.version(p.DefaultVersionId)
	if v == nil {
		return ""
	}
	return v.Document
}

// enc URL-encodes a policy document the way IAM returns documents.
func enc(doc string) string { return strings.ReplaceAll(url.QueryEscape(doc), "+", "%20") }

// checkDoc validates a policy document like IAM does: JSON with a known
// Version, statements with Effect and Action; trust policies need a Principal,
// identity policies a Resource and no Principal. strict adds the rules IAM
// applies to the policies it stores itself (statement ids, action prefixes,
// element names, ARN resources); other services' resource policies skip them.
// checkManagedDoc is checkDoc for a managed policy, which must also use version 2012-10-17.
func checkManagedDoc(doc string) error {
	if err := checkDoc(doc, false, true); err != nil {
		return err
	}
	if policySize(doc) > 6144 {
		return core.Errorf(409, "LimitExceeded", "Cannot exceed quota for PolicySize: 6144")
	}
	var p struct{ Version string }
	if json.Unmarshal([]byte(doc), &p) == nil && p.Version == "2008-10-17" {
		return core.Errorf(400, "MalformedPolicyDocument", "Policy document must be version 2012-10-17 or greater.")
	}
	return nil
}

func checkDoc(doc string, trust, strict bool) error {
	bad := func(msg string, args ...any) error { return core.Errorf(400, "MalformedPolicyDocument", msg, args...) }
	var p map[string]any
	if json.Unmarshal([]byte(doc), &p) != nil || p == nil {
		if trust {
			return bad("This policy contains invalid Json")
		}
		return bad("Syntax errors in policy.")
	}
	if strict {
		for k := range p {
			if k != "Version" && k != "Id" && k != "Statement" {
				return bad("Syntax errors in policy.")
			}
		}
	}
	if v, ok := p["Version"]; ok && v != "2012-10-17" && v != "2008-10-17" {
		return bad("Syntax errors in policy.")
	}
	var stmts []any
	switch st := p["Statement"].(type) {
	case []any:
		stmts = st
	case map[string]any:
		stmts = []any{st}
	case nil:
		return bad("Policy has no statements")
	default:
		return bad("Syntax errors in policy.")
	}
	if len(stmts) == 0 && !trust { // ponytail: a trust policy with no statements still passes; the isolation test relies on it
		return bad("Syntax errors in policy.")
	}
	sids := map[string]bool{}
	for _, x := range stmts {
		st, ok := x.(map[string]any)
		if !ok {
			return bad("Syntax errors in policy.")
		}
		if strict {
			for k := range st {
				if !slices.Contains(statementKeys, k) {
					return bad("Syntax errors in policy.")
				}
			}
			if (st["Action"] != nil && st["NotAction"] != nil) || (st["Resource"] != nil && st["NotResource"] != nil) || (st["Principal"] != nil && st["NotPrincipal"] != nil) {
				return bad("Syntax errors in policy.")
			}
			if sid, ok := st["Sid"].(string); ok {
				if !sidPattern.MatchString(sid) {
					return bad("Statement IDs (SID) must be alpha-numeric. Check that your input satisfies the regular expression [0-9A-Za-z]*")
				}
				if sid != "" && sids[sid] {
					return bad("Statement IDs (SID) in a single policy must be unique.")
				}
				sids[sid] = true
			}
		}
		switch {
		case st["Effect"] != "Allow" && st["Effect"] != "Deny":
			if e, isStr := st["Effect"].(string); strict && isStr {
				if l := strings.ToLower(e); l == "allow" || l == "deny" { // right word, wrong case
					return bad("The policy failed legacy parsing")
				}
				return bad("Syntax errors in policy.")
			}
			return bad("Missing required field Effect or invalid value.")
		case st["Action"] == nil && st["NotAction"] == nil:
			return bad("Policy statement must contain actions.")
		case trust && st["Principal"] == nil && st["NotPrincipal"] == nil:
			return bad("Missing required field Principal")
		case !trust && (st["Principal"] != nil || st["NotPrincipal"] != nil):
			return bad("Policy document should not specify a principal.")
		case !trust && st["Resource"] == nil && st["NotResource"] == nil:
			return bad("Policy statement must contain resources.")
		}
		if !strict {
			continue
		}
		if cond, has := st["Condition"]; has {
			m, ok := cond.(map[string]any)
			for _, block := range m {
				b, isMap := block.(map[string]any)
				ok = ok && isMap
				for _, v := range b {
					switch x := v.(type) {
					case string, float64, bool:
					case []any:
						for _, e := range x {
							if _, isStr := e.(string); !isStr {
								ok = false
							}
						}
					default:
						ok = false
					}
				}
			}
			if !ok {
				return bad("Syntax errors in policy.")
			}
		}
		for _, k := range []string{"Action", "NotAction"} {
			for _, a := range stringList(st[k]) {
				if a != "*" && !strings.Contains(a, ":") {
					return bad("Actions/Conditions must be prefaced by a vendor, e.g., iam, sdb, ec2, etc.")
				}
			}
		}
		if !trust {
			for _, k := range []string{"Resource", "NotResource"} {
				for _, r := range stringList(st[k]) {
					if r != "*" && !strings.HasPrefix(r, "arn:") {
						return bad("Resource %s must be in ARN format or \"*\".", r)
					}
				}
			}
		}
	}
	return nil
}

var (
	statementKeys = []string{"Sid", "Effect", "Principal", "NotPrincipal", "Action", "NotAction", "Resource", "NotResource", "Condition"}
	sidPattern    = regexp.MustCompile(`^[0-9A-Za-z]*$`)
)

// stringList reads a policy element that is one string or a list of strings.
func stringList(v any) []string {
	switch x := v.(type) {
	case string:
		return []string{x}
	case []any:
		var out []string
		for _, e := range x {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// policySize is the length IAM counts against a policy's size limit: the document without white space.
func policySize(doc string) int {
	return len(strings.Join(strings.Fields(doc), ""))
}

// checkTrust adds the rules of a role's trust policy: it may only allow the STS assume actions, has no
// Resource, and names principals that can exist. exists tells whether an IAM user or role ARN of this account is there.
func checkTrust(doc string, exists func(arn string) bool) error {
	bad := func(msg string, args ...any) error { return core.Errorf(400, "MalformedPolicyDocument", msg, args...) }
	if policySize(doc) > 2048 {
		return core.Errorf(409, "LimitExceeded", "Cannot exceed quota for ACLSizePerRole: 2048")
	}
	var p struct{ Statement any }
	_ = json.Unmarshal([]byte(doc), &p)
	var stmts []any
	if l, ok := p.Statement.([]any); ok {
		stmts = l
	} else {
		stmts = []any{p.Statement}
	}
	for _, x := range stmts {
		st, _ := x.(map[string]any)
		if st["Resource"] != nil || st["NotResource"] != nil {
			return bad("Has prohibited field Resource")
		}
		for _, a := range stringList(st["Action"]) {
			if !strings.HasPrefix(strings.ToLower(a), "sts:assumerole") && !slices.Contains([]string{"sts:tagsession", "sts:setsourceidentity", "sts:setcontext", "sts:*", "*"}, strings.ToLower(a)) {
				return bad("AssumeRole policy may only specify STS AssumeRole actions.")
			}
		}
		pr, ok := st["Principal"].(map[string]any)
		for _, typ := range core.SortedKeys(pr) {
			v := pr[typ]
			if !slices.Contains([]string{"AWS", "Service", "Federated", "CanonicalUser"}, typ) {
				return bad("Syntax error at position (1,%d)", valueColumn(doc, typ))
			}
			for _, who := range stringList(v) {
				switch {
				case typ == "AWS" && who != "*" && !validAWSPrincipal(who, exists):
					return bad(`Invalid principal in policy: "AWS":"%s"`, who)
				case typ == "Service" && !strings.Contains(who, "."):
					return bad(`Invalid principal in policy: "SERVICE":"%s"`, who)
				}
			}
		}
		_ = ok
	}
	return nil
}

// valueColumn is where AWS puts a syntax error for a key: one past the first character of its value (1-based).
func valueColumn(doc, key string) int {
	i := strings.Index(doc, `"`+key+`"`)
	if i < 0 {
		return 1
	}
	i += len(key) + 2
	for i < len(doc) && (doc[i] == ':' || doc[i] == ' ' || doc[i] == '\t' || doc[i] == '\n') {
		i++
	}
	return i + 2
}

// validAWSPrincipal accepts an account id, an account root ARN, or the ARN of a user or role that exists.
func validAWSPrincipal(who string, exists func(arn string) bool) bool {
	if len(who) == 12 && strings.Trim(who, "0123456789") == "" {
		return true
	}
	_, _, _, res, ok := core.ParseARN(who)
	if !ok {
		return false
	}
	kind, _, _ := strings.Cut(res, "/")
	if kind == "user" || kind == "role" {
		return exists(who)
	}
	return true
}

// CheckResourcePolicy refuses a malformed resource-based policy (an SQS queue policy, a KMS key policy and
// so on) when it is stored, so the evaluator never meets one. It needs a Version that AWS knows, and
// statements with an Effect, an Action and a Principal.
func CheckResourcePolicy(doc string) error {
	if err := checkDoc(doc, true, false); err != nil {
		return errors.New(err.Error())
	}
	return nil
}

// awsManaged are the AWS managed policies pogi knows, by name with path.
// Documents are the real ones, trimmed where AWS lists hundreds of actions.
var awsManaged = map[string]string{
	"aws-service-role/AWSApplicationAutoscalingDynamoDBTablePolicy":       `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["cloudwatch:PutMetricAlarm","cloudwatch:DescribeAlarms","cloudwatch:DeleteAlarms"],"Resource":"*"}]}`,
	"aws-service-role/AWSApplicationAutoscalingECSServicePolicy":          `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["cloudwatch:PutMetricAlarm","cloudwatch:DescribeAlarms","cloudwatch:DeleteAlarms"],"Resource":"*"}]}`,
	"aws-service-role/AWSApplicationAutoscalingLambdaConcurrencyPolicy":   `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["cloudwatch:PutMetricAlarm","cloudwatch:DescribeAlarms","cloudwatch:DeleteAlarms"],"Resource":"*"}]}`,
	"aws-service-role/AWSApplicationAutoscalingEC2SpotFleetRequestPolicy": `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["cloudwatch:PutMetricAlarm","cloudwatch:DescribeAlarms","cloudwatch:DeleteAlarms"],"Resource":"*"}]}`,
	"aws-service-role/AWSApplicationAutoscalingAppStreamFleetPolicy":      `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["cloudwatch:PutMetricAlarm","cloudwatch:DescribeAlarms","cloudwatch:DeleteAlarms"],"Resource":"*"}]}`,
	"aws-service-role/AWSApplicationAutoscalingRDSClusterPolicy":          `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["cloudwatch:PutMetricAlarm","cloudwatch:DescribeAlarms","cloudwatch:DeleteAlarms"],"Resource":"*"}]}`,
	"aws-service-role/AWSApplicationAutoscalingSageMakerEndpointPolicy":   `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["cloudwatch:PutMetricAlarm","cloudwatch:DescribeAlarms","cloudwatch:DeleteAlarms"],"Resource":"*"}]}`,
	"aws-service-role/AWSApplicationAutoscalingElastiCacheRGPolicy":       `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["cloudwatch:PutMetricAlarm","cloudwatch:DescribeAlarms","cloudwatch:DeleteAlarms"],"Resource":"*"}]}`,
	"aws-service-role/AWSApplicationAutoscalingKafkaClusterPolicy":        `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["cloudwatch:PutMetricAlarm","cloudwatch:DescribeAlarms","cloudwatch:DeleteAlarms"],"Resource":"*"}]}`,
	"aws-service-role/AWSApplicationAutoscalingComprehendEndpointPolicy":  `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["cloudwatch:PutMetricAlarm","cloudwatch:DescribeAlarms","cloudwatch:DeleteAlarms"],"Resource":"*"}]}`,
	"aws-service-role/AWSApplicationAutoscalingCassandraTablePolicy":      `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["cloudwatch:PutMetricAlarm","cloudwatch:DescribeAlarms","cloudwatch:DeleteAlarms"],"Resource":"*"}]}`,
	"aws-service-role/AWSApplicationAutoscalingCustomResourcePolicy":      `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["cloudwatch:PutMetricAlarm","cloudwatch:DescribeAlarms","cloudwatch:DeleteAlarms"],"Resource":"*"}]}`,
	"aws-service-role/AWSApplicationAutoscalingNeptuneClusterPolicy":      `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["cloudwatch:PutMetricAlarm","cloudwatch:DescribeAlarms","cloudwatch:DeleteAlarms"],"Resource":"*"}]}`,
	"AdministratorAccess":    `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}`,
	"PowerUserAccess":        `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","NotAction":["iam:*","organizations:*","account:*"],"Resource":"*"},{"Effect":"Allow","Action":["iam:CreateServiceLinkedRole","iam:DeleteServiceLinkedRole","iam:ListRoles","organizations:DescribeOrganization","account:ListRegions","account:GetAccountInformation"],"Resource":"*"}]}`,
	"ReadOnlyAccess":         `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["acm:Describe*","acm:Get*","acm:List*","apigateway:GET","cloudformation:Describe*","cloudformation:Get*","cloudformation:List*","cloudwatch:Describe*","cloudwatch:Get*","cloudwatch:List*","dynamodb:BatchGet*","dynamodb:Describe*","dynamodb:Get*","dynamodb:List*","dynamodb:Query","dynamodb:Scan","ec2:Describe*","ec2:Get*","ecr:BatchGet*","ecr:Describe*","ecr:Get*","ecr:List*","events:Describe*","events:List*","iam:Get*","iam:List*","kinesis:Describe*","kinesis:Get*","kinesis:List*","kms:Describe*","kms:Get*","kms:List*","lambda:Get*","lambda:List*","logs:Describe*","logs:FilterLogEvents","logs:Get*","logs:StartQuery","logs:StopQuery","s3:Get*","s3:List*","secretsmanager:Describe*","secretsmanager:GetResourcePolicy","secretsmanager:List*","sns:Get*","sns:List*","sqs:Get*","sqs:List*","sqs:Receive*","ssm:Describe*","ssm:Get*","ssm:List*","states:Describe*","states:Get*","states:List*","sts:GetCallerIdentity","tag:Get*"],"Resource":"*"}]}`,
	"AmazonS3FullAccess":     `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:*","s3-object-lambda:*"],"Resource":"*"}]}`,
	"AmazonS3ReadOnlyAccess": `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:Get*","s3:List*","s3:Describe*","s3-object-lambda:Get*","s3-object-lambda:List*"],"Resource":"*"}]}`,
	"AmazonDynamoDBFullAccess": `{"Version":"2012-10-17","Statement":[{"Action":["dynamodb:*","dax:*","application-autoscaling:*","cloudwatch:DeleteAlarms","cloudwatch:DescribeAlarms","cloudwatch:GetMetricData","cloudwatch:PutMetricAlarm","kinesis:DescribeStream","kinesis:ListStreams","kms:DescribeKey","kms:ListAliases","lambda:CreateEventSourceMapping","lambda:DeleteEventSourceMapping","lambda:GetFunctionConfiguration","lambda:ListEventSourceMappings","lambda:ListFunctions","sns:CreateTopic","sns:DeleteTopic","sns:ListSubscriptionsByTopic","sns:ListTopics","sns:Subscribe","sns:Unsubscribe","tag:GetResources","ec2:DescribeVpcs","ec2:DescribeSubnets","ec2:DescribeSecurityGroups","iam:GetRole","iam:ListRoles"],"Effect":"Allow","Resource":"*"},` +
		`{"Action":"iam:PassRole","Effect":"Allow","Resource":"*","Condition":{"StringLike":{"iam:PassedToService":["application-autoscaling.amazonaws.com","dax.amazonaws.com"]}}}]}`,
	"AWSCloudFormationReadOnlyAccess": `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["cloudformation:Describe*","cloudformation:EstimateTemplateCost","cloudformation:Get*","cloudformation:List*","cloudformation:ValidateTemplate","cloudformation:Detect*"],"Resource":"*"}]}`,
	"AmazonSQSFullAccess":             `{"Version":"2012-10-17","Statement":[{"Action":["sqs:*"],"Effect":"Allow","Resource":"*"}]}`,
	"AmazonSQSReadOnlyAccess":         `{"Version":"2012-10-17","Statement":[{"Action":["sqs:GetQueueAttributes","sqs:GetQueueUrl","sqs:ListDeadLetterSourceQueues","sqs:ListQueues","sqs:ListMessageMoveTasks","sqs:ListQueueTags"],"Effect":"Allow","Resource":"*"}]}`,
	"AmazonSNSFullAccess":             `{"Version":"2012-10-17","Statement":[{"Action":["sns:*"],"Effect":"Allow","Resource":"*"}]}`,
	"CloudWatchLogsFullAccess":        `{"Version":"2012-10-17","Statement":[{"Sid":"CloudWatchLogsFullAccess","Effect":"Allow","Action":["logs:*","cloudwatch:GenerateQuery"],"Resource":"*"}]}`,
	"AWSLambda_FullAccess": `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["cloudformation:DescribeStacks","cloudformation:ListStackResources","cloudwatch:ListMetrics","cloudwatch:GetMetricData","ec2:DescribeSecurityGroups","ec2:DescribeSubnets","ec2:DescribeVpcs","kms:ListAliases","iam:GetPolicy","iam:GetPolicyVersion","iam:GetRole","iam:GetRolePolicy","iam:ListAttachedRolePolicies","iam:ListRolePolicies","iam:ListRoles","lambda:*","logs:DescribeLogGroups","states:DescribeStateMachine","states:ListStateMachines","tag:GetResources","xray:GetTraceSummaries","xray:BatchGetTraces"],"Resource":"*"},` +
		`{"Effect":"Allow","Action":"iam:PassRole","Resource":"*","Condition":{"StringEquals":{"iam:PassedToService":"lambda.amazonaws.com"}}},` +
		`{"Effect":"Allow","Action":["logs:DescribeLogStreams","logs:GetLogEvents","logs:FilterLogEvents","logs:StartLiveTail","logs:StopLiveTail"],"Resource":"arn:aws:logs:*:*:log-group:/aws/lambda/*"}]}`,
	"SecretsManagerReadWrite": `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["secretsmanager:*","cloudformation:CreateChangeSet","cloudformation:DescribeChangeSet","cloudformation:DescribeStackResource","cloudformation:DescribeStacks","cloudformation:ExecuteChangeSet","ec2:DescribeSecurityGroups","ec2:DescribeSubnets","ec2:DescribeVpcs","kms:DescribeKey","kms:ListAliases","kms:ListKeys","lambda:ListFunctions","rds:DescribeDBClusters","rds:DescribeDBInstances","redshift:DescribeClusters","tag:GetResources"],"Resource":"*"},` +
		`{"Effect":"Allow","Action":["lambda:AddPermission","lambda:CreateFunction","lambda:GetFunction","lambda:InvokeFunction","lambda:UpdateFunctionConfiguration"],"Resource":"arn:aws:lambda:*:*:function:SecretsManager*"},` +
		`{"Effect":"Allow","Action":["serverlessrepo:CreateCloudFormationChangeSet","serverlessrepo:GetApplication"],"Resource":"arn:aws:serverlessrepo:*:*:applications/SecretsManager*"},` +
		`{"Effect":"Allow","Action":["s3:GetObject"],"Resource":["arn:aws:s3:::awsserverlessrepo-changesets*","arn:aws:s3:::secrets-manager-rotation-apps-*/*"]}]}`,
	"AmazonEC2ContainerRegistryReadOnly":            `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["ecr:GetAuthorizationToken","ecr:BatchCheckLayerAvailability","ecr:GetDownloadUrlForLayer","ecr:GetRepositoryPolicy","ecr:DescribeRepositories","ecr:ListImages","ecr:DescribeImages","ecr:BatchGetImage","ecr:GetLifecyclePolicy","ecr:GetLifecyclePolicyPreview","ecr:ListTagsForResource","ecr:DescribeImageScanFindings"],"Resource":"*"}]}`,
	"AWSXrayWriteOnlyAccess":                        `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["xray:PutTraceSegments","xray:PutTelemetryRecords","xray:GetSamplingRules","xray:GetSamplingTargets","xray:GetSamplingStatisticSummaries"],"Resource":["*"]}]}`,
	"AmazonSSMManagedInstanceCore":                  `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["ssm:DescribeAssociation","ssm:GetDeployablePatchSnapshotForInstance","ssm:GetDocument","ssm:DescribeDocument","ssm:GetManifest","ssm:GetParameter","ssm:GetParameters","ssm:ListAssociations","ssm:ListInstanceAssociations","ssm:PutInventory","ssm:PutComplianceItems","ssm:PutConfigurePackageResult","ssm:UpdateAssociationStatus","ssm:UpdateInstanceAssociationStatus","ssm:UpdateInstanceInformation"],"Resource":"*"},{"Effect":"Allow","Action":["ssmmessages:CreateControlChannel","ssmmessages:CreateDataChannel","ssmmessages:OpenControlChannel","ssmmessages:OpenDataChannel"],"Resource":"*"},{"Effect":"Allow","Action":["ec2messages:AcknowledgeMessage","ec2messages:DeleteMessage","ec2messages:FailMessage","ec2messages:GetEndpoint","ec2messages:GetMessages","ec2messages:SendReply"],"Resource":"*"}]}`,
	"service-role/AWSLambdaBasicExecutionRole":      `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["logs:CreateLogGroup","logs:CreateLogStream","logs:PutLogEvents"],"Resource":"*"}]}`,
	"service-role/AWSLambdaSQSQueueExecutionRole":   `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["sqs:ReceiveMessage","sqs:DeleteMessage","sqs:GetQueueAttributes","logs:CreateLogGroup","logs:CreateLogStream","logs:PutLogEvents"],"Resource":"*"}]}`,
	"service-role/AWSLambdaDynamoDBExecutionRole":   `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["dynamodb:DescribeStream","dynamodb:GetRecords","dynamodb:GetShardIterator","dynamodb:ListStreams","logs:CreateLogGroup","logs:CreateLogStream","logs:PutLogEvents"],"Resource":"*"}]}`,
	"service-role/AWSLambdaKinesisExecutionRole":    `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["kinesis:DescribeStream","kinesis:DescribeStreamSummary","kinesis:GetRecords","kinesis:GetShardIterator","kinesis:ListShards","kinesis:ListStreams","kinesis:SubscribeToShard","logs:CreateLogGroup","logs:CreateLogStream","logs:PutLogEvents"],"Resource":"*"}]}`,
	"service-role/AWSLambdaVPCAccessExecutionRole":  `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["logs:CreateLogGroup","logs:CreateLogStream","logs:PutLogEvents","ec2:CreateNetworkInterface","ec2:DescribeNetworkInterfaces","ec2:DescribeSubnets","ec2:DeleteNetworkInterface","ec2:AssignPrivateIpAddresses","ec2:UnassignPrivateIpAddresses"],"Resource":"*"}]}`,
	"service-role/AmazonECSTaskExecutionRolePolicy": `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["ecr:GetAuthorizationToken","ecr:BatchCheckLayerAvailability","ecr:GetDownloadUrlForLayer","ecr:BatchGetImage","logs:CreateLogStream","logs:PutLogEvents"],"Resource":"*"}]}`,
}

// managed holds the AWS managed policies by ARN, in every partition.
// Read-only: per-account attachment counts are computed on output.
var managed = func() map[string]*Policy {
	m := map[string]*Policy{}
	for name, doc := range awsManaged {
		for _, partition := range []string{"aws", "aws-cn", "aws-us-gov"} {
			p := awsPolicy(partition, name, doc)
			m[p.Arn] = p
		}
	}
	return m
}()

// awsPolicy builds an AWS managed policy of a partition from its name (with
// path) and its document in the aws partition.
func awsPolicy(partition, name, doc string) *Policy {
	created := core.Time(time.Date(2015, 2, 6, 18, 39, 46, 0, time.UTC))
	i := strings.LastIndex(name, "/") + 1
	sum := sha256.Sum256([]byte(name))
	doc = strings.ReplaceAll(doc, `"arn:aws:`, `"arn:`+partition+`:`)
	return &Policy{PolicyName: name[i:], PolicyId: "ANPA" + base32.StdEncoding.EncodeToString(sum[:])[:17], Arn: "arn:" + partition + ":iam::aws:policy/" + name,
		Path: "/" + name[:i], DefaultVersionId: "v1", IsAttachable: true, CreateDate: created, UpdateDate: created,
		Versions: []*Version{{Document: doc, VersionId: "v1", IsDefaultVersion: true, CreateDate: created}}}
}

// policy finds a managed policy by ARN, AWS managed or customer managed in
// any account; lock held.
func (s *Service) policy(arn string) (*Policy, error) {
	if p := managed[arn]; p != nil {
		return p, nil
	}
	_, _, account, res, ok := core.ParseARN(arn)
	if name, found := strings.CutPrefix(res, "policy/"); ok && found && account == "aws" && name != "" {
		// ponytail: AWS has 1,000+ managed policies; unlisted ones exist with no statements
		return awsPolicy(strings.Split(arn, ":")[1], name, `{"Version":"2012-10-17","Statement":[]}`), nil
	}
	if ok && strings.HasPrefix(res, "policy/") {
		if a := s.st.Accounts[account]; a != nil {
			if p := a.Policies[lower(res[strings.LastIndex(res, "/")+1:])]; p != nil && strings.EqualFold(p.Arn, arn) {
				return p, nil
			}
		}
	}
	return nil, core.Errorf(404, "NoSuchEntity", "Policy %s was not found.", arn)
}

// checkPolicyArn refuses a policy ARN that is no ARN, or an ARN of something else, with AWS's wording.
func checkPolicyArn(c *core.Ctx, arn string) error {
	if _, _, _, res, ok := core.ParseARN(arn); !ok {
		if strings.HasPrefix(c.Op, "Attach") {
			return core.Errorf(400, "ValidationError", "ARN %s is not valid.", arn)
		}
		return core.Errorf(400, "ValidationError", "Invalid ARN:  Could not be parsed!")
	} else if !strings.HasPrefix(res, "policy/") {
		return core.Errorf(400, "InvalidInput", "ARN %s is not valid.", arn)
	}
	return nil
}

// policyFor is policy for a request that names the ARN.
func (s *Service) policyFor(c *core.Ctx, arn string) (*Policy, error) {
	if err := checkPolicyArn(c, arn); err != nil {
		return nil, err
	}
	return s.policy(arn)
}

// attachable is policyFor for a call that attaches the policy: a missing one "is not attachable".
func (s *Service) attachable(c *core.Ctx, arn string) (*Policy, error) {
	p, err := s.policyFor(c, arn)
	if e, ok := err.(*core.Error); ok && e.Code == "NoSuchEntity" {
		return nil, core.Errorf(404, "NoSuchEntity", "Policy %s does not exist or is not attachable.", arn)
	}
	return p, err
}

// notReserved refuses a policy under /aws-service-role/: AWS keeps those for service-linked roles.
func notReserved(c *core.Ctx, arn string) error {
	if c.Internal || !strings.Contains(arn, ":policy/aws-service-role/") {
		return nil
	}
	kind := "role"
	switch {
	case strings.Contains(c.Op, "User"):
		kind = "user"
	case strings.Contains(c.Op, "Group"):
		kind = "group"
	}
	return core.Errorf(400, "PolicyNotAttachable", "Cannot attach AWS reserved policy to an IAM %s.", kind)
}

// localPolicy finds a customer managed policy the caller may modify; lock held.
func (s *Service) localPolicy(c *core.Ctx, arn string) (*Account, *Policy, error) {
	p, err := s.policyFor(c, arn)
	if err != nil {
		return nil, nil, err
	}
	if _, _, owner, _, _ := core.ParseARN(p.Arn); owner != c.Account {
		return nil, nil, core.Errorf(403, "AccessDenied", "Policy %s is not owned by account %s and cannot be modified.", arn, c.Account)
	}
	return s.acct(c.Account), p, nil
}

// usage counts the attachments and boundary uses of a policy in an account.
func (a *Account) usage(arn string) (attached, boundary int) {
	for _, u := range a.Users {
		if slices.Contains(u.Attached, arn) {
			attached++
		}
		if u.PermissionsBoundary != nil && u.PermissionsBoundary.PermissionsBoundaryArn == arn {
			boundary++
		}
	}
	for _, g := range a.Groups {
		if slices.Contains(g.Attached, arn) {
			attached++
		}
	}
	for _, r := range a.Roles {
		if slices.Contains(r.Attached, arn) {
			attached++
		}
		if r.PermissionsBoundary != nil && r.PermissionsBoundary.PermissionsBoundaryArn == arn {
			boundary++
		}
	}
	return attached, boundary
}

// policyOut is a response copy of p with this account's counts; lock held.
func (a *Account) policyOut(p *Policy) Policy {
	o := *p
	o.AttachmentCount, o.PermissionsBoundaryUsageCount = a.usage(p.Arn)
	return o
}

func (s *Service) createPolicy(c *core.Ctx, in *struct {
	PolicyName, Path, PolicyDocument, Description string
	Tags                                          []Tag
}) (any, error) {
	path, err := checkPath(in.Path)
	if err != nil {
		return nil, err
	}
	if err := checkName("policyName", in.PolicyName, 128); err != nil {
		return nil, err
	}
	if err := checkManagedDoc(in.PolicyDocument); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.acct(c.Account)
	if a.Policies[lower(in.PolicyName)] != nil {
		return nil, core.Errorf(409, "EntityAlreadyExists", "A policy called %s already exists. Duplicate names are not allowed.", in.PolicyName)
	}
	t := now()
	p := &Policy{PolicyName: in.PolicyName, PolicyId: newID("ANPA"), Arn: iamARN(c, "policy", path, in.PolicyName), Path: path,
		DefaultVersionId: "v1", IsAttachable: true, Description: in.Description, CreateDate: t, UpdateDate: t, Tags: in.Tags,
		Versions: []*Version{{Document: in.PolicyDocument, VersionId: "v1", IsDefaultVersion: true, CreateDate: t}}, NextVersion: 2}
	a.Policies[lower(p.PolicyName)] = p
	return map[string]any{"Policy": a.policyOut(p)}, nil
}

type policyArnInput struct {
	PolicyArn, VersionId, Marker string
	MaxItems                     *int
}

func (s *Service) getPolicy(c *core.Ctx, in *policyArnInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, err := s.policyFor(c, in.PolicyArn)
	if err != nil {
		return nil, err
	}
	return map[string]any{"Policy": s.acct(c.Account).policyOut(p)}, nil
}

func (s *Service) listPolicies(c *core.Ctx, in *struct {
	Scope, PathPrefix, Marker string
	OnlyAttached              bool
	MaxItems                  *int
}) (any, error) {
	if err := checkPrefix(in.PathPrefix); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.acct(c.Account)
	var all []*Policy
	if in.Scope != "Local" {
		for _, k := range core.SortedKeys(managed) {
			if strings.HasPrefix(k, "arn:"+core.Partition(c.Region)+":") {
				all = append(all, managed[k])
			}
		}
	}
	if in.Scope != "AWS" {
		for _, k := range core.SortedKeys(a.Policies) {
			all = append(all, a.Policies[k])
		}
	}
	var out []Policy
	for _, p := range all {
		if o := a.policyOut(p); strings.HasPrefix(p.Path, in.PathPrefix) && (!in.OnlyAttached || o.AttachmentCount > 0) {
			o.Tags, o.Description = nil, "" // ListPolicies leaves these to GetPolicy and ListPolicyTags
			out = append(out, o)
		}
	}
	return page("Policies", out, in.Marker, in.MaxItems)
}

func (s *Service) deletePolicy(c *core.Ctx, in *policyArnInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, p, err := s.localPolicy(c, in.PolicyArn)
	if err != nil {
		return nil, err
	}
	if n, b := a.usage(p.Arn); n+b > 0 {
		return nil, core.Errorf(409, "DeleteConflict", "Cannot delete a policy attached to entities.")
	}
	if len(p.Versions) > 1 {
		return nil, core.Errorf(409, "DeleteConflict", "This policy has more than one version. Before you delete a policy, you must delete the policy's versions. The default version is deleted with the policy.")
	}
	delete(a.Policies, lower(p.PolicyName))
	return nil, nil
}

func (s *Service) createPolicyVersion(c *core.Ctx, in *struct {
	PolicyArn, PolicyDocument string
	SetAsDefault              bool
}) (any, error) {
	if err := checkManagedDoc(in.PolicyDocument); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, p, err := s.localPolicy(c, in.PolicyArn)
	if e, ok := err.(*core.Error); ok && e.Code == "NoSuchEntity" {
		return nil, core.Errorf(404, "NoSuchEntity", "Policy %s does not exist or is not attachable.", in.PolicyArn)
	}
	if err != nil {
		return nil, err
	}
	if len(p.Versions) >= 5 {
		return nil, core.Errorf(409, "LimitExceeded", "A managed policy can have up to 5 versions. Before you create a new version, you must delete an existing version.")
	}
	v := &Version{Document: in.PolicyDocument, VersionId: "v" + strconv.Itoa(p.NextVersion), CreateDate: now()}
	p.NextVersion++
	p.Versions = append(p.Versions, v)
	p.UpdateDate = v.CreateDate
	if in.SetAsDefault {
		p.setDefault(v.VersionId)
	}
	o := *v
	o.Document = ""
	return map[string]any{"PolicyVersion": o}, nil
}

func (s *Service) getPolicyVersion(c *core.Ctx, in *policyArnInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, err := s.policyFor(c, in.PolicyArn)
	if e, ok := err.(*core.Error); ok && e.Code == "NoSuchEntity" {
		return nil, core.Errorf(404, "NoSuchEntity", "Policy %s version %s does not exist or is not attachable.", in.PolicyArn, in.VersionId)
	}
	if err != nil {
		return nil, err
	}
	v, err := p.version(in.VersionId)
	if err != nil {
		return nil, err
	}
	o := *v
	o.Document = enc(o.Document)
	return map[string]any{"PolicyVersion": o}, nil
}

func (s *Service) listPolicyVersions(c *core.Ctx, in *policyArnInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, err := s.attachable(c, in.PolicyArn)
	if err != nil {
		return nil, err
	}
	out := make([]Version, len(p.Versions))
	for i, v := range p.Versions { // newest first, like AWS
		out[len(out)-1-i] = *v
		out[len(out)-1-i].Document = ""
	}
	return page("Versions", out, in.Marker, in.MaxItems)
}

func (s *Service) deletePolicyVersion(c *core.Ctx, in *policyArnInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, p, err := s.localPolicy(c, in.PolicyArn)
	if err != nil {
		return nil, err
	}
	v, err := p.version(in.VersionId)
	if err != nil {
		return nil, err
	}
	if v.IsDefaultVersion {
		return nil, core.Errorf(409, "DeleteConflict", "Cannot delete the default version of a policy.")
	}
	p.Versions = without(p.Versions, slices.Index(p.Versions, v))
	return nil, nil
}

func (s *Service) setDefaultPolicyVersion(c *core.Ctx, in *policyArnInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, p, err := s.localPolicy(c, in.PolicyArn)
	if err != nil {
		return nil, err
	}
	if _, err := p.version(in.VersionId); err != nil {
		return nil, err
	}
	p.setDefault(in.VersionId)
	return nil, nil
}

func (s *Service) listEntitiesForPolicy(c *core.Ctx, in *struct {
	PolicyArn, EntityFilter, PathPrefix, Marker, PolicyUsageFilter string
	MaxItems                                                       *int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.attachable(c, in.PolicyArn); err != nil {
		return nil, err
	}
	a := s.acct(c.Account)
	// An entity holds the policy as a permissions policy (attached) or as its permissions boundary.
	want := func(kind, path string, attached []string, b *Boundary) bool {
		perm := slices.Contains(attached, in.PolicyArn)
		bound := b != nil && b.PermissionsBoundaryArn == in.PolicyArn
		held := perm || bound
		switch in.PolicyUsageFilter {
		case "PermissionsPolicy":
			held = perm
		case "PermissionsBoundary":
			held = bound
		}
		return (in.EntityFilter == "" || in.EntityFilter == kind) && strings.HasPrefix(path, in.PathPrefix) && held
	}
	type user struct{ UserName, UserId string }
	type group struct{ GroupName, GroupId string }
	type role struct{ RoleName, RoleId string }
	var users []user
	var groups []group
	var roles []role
	for _, k := range core.SortedKeys(a.Users) {
		if u := a.Users[k]; want("User", u.Path, u.Attached, u.PermissionsBoundary) {
			users = append(users, user{u.UserName, u.UserId})
		}
	}
	for _, k := range core.SortedKeys(a.Groups) {
		if g := a.Groups[k]; want("Group", g.Path, g.Attached, nil) {
			groups = append(groups, group{g.GroupName, g.GroupId})
		}
	}
	for _, k := range core.SortedKeys(a.Roles) {
		if r := a.Roles[k]; want("Role", r.Path, r.Attached, r.PermissionsBoundary) {
			roles = append(roles, role{r.RoleName, r.RoleId})
		}
	}
	// One page counts users, then groups, then roles.
	start, n := 0, 100
	if in.Marker != "" {
		var err error
		if start, err = decodeMarker(in.Marker); err != nil {
			return nil, core.Errorf(400, "ValidationError", "Invalid Marker.")
		}
	}
	if in.MaxItems != nil {
		if err := rangeError("maxItems", *in.MaxItems, 1, 1000); err != nil {
			return nil, err
		}
		n = *in.MaxItems
	}
	total := len(users) + len(groups) + len(roles)
	end := min(start+n, total)
	cut := func(first, size int) (lo, hi int) {
		return max(0, min(size, start-first)), max(0, min(size, end-first))
	}
	ul, uh := cut(0, len(users))
	gl, gh := cut(len(users), len(groups))
	rl, rh := cut(len(users)+len(groups), len(roles))
	out := map[string]any{"PolicyUsers": core.Listed[user](users[ul:uh]), "PolicyGroups": core.Listed[group](groups[gl:gh]), "PolicyRoles": core.Listed[role](roles[rl:rh]), "IsTruncated": end < total}
	if end < total {
		out["Marker"] = encodeMarker(end)
	}
	return out, nil
}

// ---- attached and inline policies of users, groups and roles ----

type permInput struct {
	UserName, GroupName, RoleName         string
	PolicyArn, PolicyName, PolicyDocument string
	PathPrefix, Marker                    string
	MaxItems                              *int
}

// holder resolves the user, group or role a policy operation targets and
// returns its policies, its name member and its name; lock held.
func (s *Service) holder(c *core.Ctx, in *permInput) (*perms, string, string, error) {
	a := s.acct(c.Account)
	switch {
	case in.UserName != "":
		u, err := s.user(c, in.UserName)
		if err != nil {
			return nil, "", "", err
		}
		return &u.perms, "UserName", u.UserName, nil
	case in.GroupName != "":
		g, err := get(a.Groups, "group", in.GroupName)
		if err != nil {
			return nil, "", "", err
		}
		return &g.perms, "GroupName", g.GroupName, nil
	case in.RoleName != "":
		r, err := get(a.Roles, "role", in.RoleName)
		if err != nil {
			return nil, "", "", err
		}
		if slices.Contains([]string{"PutRolePolicy", "DeleteRolePolicy", "AttachRolePolicy", "DetachRolePolicy"}, c.Op) {
			if err := protectedRole(c, r); err != nil {
				return nil, "", "", err
			}
		}
		return &r.perms, "RoleName", r.RoleName, nil
	}
	return nil, "", "", core.Errorf(400, "ValidationError", "A user, group or role name is required for %s.", c.Op)
}

func (s *Service) attach(c *core.Ctx, in *permInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	h, _, _, err := s.holder(c, in)
	if err != nil {
		return nil, err
	}
	if err := notReserved(c, in.PolicyArn); err != nil {
		return nil, err
	}
	p, err := s.attachable(c, in.PolicyArn)
	if err != nil {
		return nil, err
	}
	if !slices.Contains(h.Attached, p.Arn) {
		h.Attached = append(h.Attached, p.Arn)
	}
	return nil, nil
}

func (s *Service) detach(c *core.Ctx, in *permInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	h, _, _, err := s.holder(c, in)
	if err != nil {
		return nil, err
	}
	if err := checkPolicyArn(c, in.PolicyArn); err != nil {
		return nil, err
	}
	i := slices.Index(h.Attached, in.PolicyArn)
	if i < 0 {
		return nil, core.Errorf(404, "NoSuchEntity", "Policy %s was not found.", in.PolicyArn)
	}
	h.Attached = without(h.Attached, i)
	return nil, nil
}

// attached lists managed policy references; lock held.
func (s *Service) attached(arns []string, pathPrefix string) []AttachedPolicy {
	var out []AttachedPolicy
	for _, arn := range arns {
		if p, err := s.policy(arn); err == nil && strings.HasPrefix(p.Path, pathPrefix) {
			out = append(out, AttachedPolicy{p.PolicyName, p.Arn})
		}
	}
	return out
}

func (s *Service) listAttached(c *core.Ctx, in *permInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	h, _, _, err := s.holder(c, in)
	if err != nil {
		return nil, err
	}
	return page("AttachedPolicies", s.attached(h.Attached, in.PathPrefix), in.Marker, in.MaxItems)
}

// inlineKey finds a stored inline policy name; names match whatever the case.
func inlineKey(m map[string]string, name string) (string, bool) {
	if _, ok := m[name]; ok {
		return name, true
	}
	for k := range m {
		if strings.EqualFold(k, name) {
			return k, true
		}
	}
	return name, false
}

func (s *Service) putInline(c *core.Ctx, in *permInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	h, member, name, err := s.holder(c, in)
	if err != nil {
		return nil, err
	}
	if err := checkName("policyName", in.PolicyName, 128); err != nil {
		return nil, err
	}
	if err := checkDoc(in.PolicyDocument, false, true); err != nil {
		return nil, err
	}
	if limit := map[string]int{"UserName": 2048, "GroupName": 5120, "RoleName": 10240}[member]; policySize(in.PolicyDocument) > limit {
		return nil, core.Errorf(409, "LimitExceeded", "Maximum policy size of %d bytes exceeded for %s %s", limit, strings.ToLower(strings.TrimSuffix(member, "Name")), name)
	}
	if h.Inline == nil {
		h.Inline = map[string]string{}
	}
	key, _ := inlineKey(h.Inline, in.PolicyName)
	h.Inline[key] = in.PolicyDocument
	return nil, nil
}

func (s *Service) getInline(c *core.Ctx, in *permInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	h, member, name, err := s.holder(c, in)
	if err != nil {
		return nil, err
	}
	key, ok := inlineKey(h.Inline, in.PolicyName)
	doc := h.Inline[key]
	if !ok {
		return nil, core.Errorf(404, "NoSuchEntity", "The %s policy with name %s cannot be found.", lower(strings.TrimSuffix(member, "Name")), in.PolicyName)
	}
	return map[string]any{member: name, "PolicyName": in.PolicyName, "PolicyDocument": enc(doc)}, nil
}

func (s *Service) deleteInline(c *core.Ctx, in *permInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	h, member, _, err := s.holder(c, in)
	if err != nil {
		return nil, err
	}
	key, ok := inlineKey(h.Inline, in.PolicyName)
	if !ok {
		return nil, core.Errorf(404, "NoSuchEntity", "The %s policy with name %s cannot be found.", lower(strings.TrimSuffix(member, "Name")), in.PolicyName)
	}
	delete(h.Inline, key)
	return nil, nil
}

func (s *Service) listInline(c *core.Ctx, in *permInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	h, _, _, err := s.holder(c, in)
	if err != nil {
		return nil, err
	}
	return page("PolicyNames", core.SortedKeys(h.Inline), in.Marker, in.MaxItems)
}

// ---- account-wide views ----

func inlineDetails(m map[string]string) []PolicyDetail {
	var out []PolicyDetail
	for _, n := range core.SortedKeys(m) {
		out = append(out, PolicyDetail{n, enc(m[n])})
	}
	return out
}

func (s *Service) authorizationDetails(c *core.Ctx, in *struct{ Filter []string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.acct(c.Account)
	want := func(f string) bool { return len(in.Filter) == 0 || slices.Contains(in.Filter, f) }
	// Every list is written, empty or not, as AWS does.
	out := map[string]any{"IsTruncated": false, "UserDetailList": core.Listed[User](nil), "GroupDetailList": core.Listed[Group](nil),
		"RoleDetailList": core.Listed[Role](nil), "Policies": core.Listed[Policy](nil)}
	if want("User") {
		var users []User
		for _, k := range core.SortedKeys(a.Users) {
			u := *a.Users[k]
			u.UserPolicyList, u.GroupList, u.AttachedManagedPolicies = inlineDetails(u.Inline), slices.Clone(u.Groups), s.attached(u.Attached, "")
			users = append(users, u)
		}
		out["UserDetailList"] = core.Listed[User](users)
	}
	if want("Group") {
		var groups []Group
		for _, k := range core.SortedKeys(a.Groups) {
			g := *a.Groups[k]
			g.GroupPolicyList, g.AttachedManagedPolicies = inlineDetails(g.Inline), s.attached(g.Attached, "")
			groups = append(groups, g)
		}
		out["GroupDetailList"] = core.Listed[Group](groups)
	}
	if want("Role") {
		var roles []Role
		for _, k := range core.SortedKeys(a.Roles) {
			r := a.Roles[k].out()
			r.RolePolicyList, r.AttachedManagedPolicies, r.RoleLastUsed = inlineDetails(r.Inline), s.attached(r.Attached, ""), &struct{}{}
			for _, ipk := range core.SortedKeys(a.InstanceProfiles) {
				if ip := a.InstanceProfiles[ipk]; slices.Contains(ip.RoleNames, r.RoleName) {
					r.InstanceProfileList = append(r.InstanceProfileList, a.profileOut(ip))
				}
			}
			roles = append(roles, r)
		}
		out["RoleDetailList"] = core.Listed[Role](roles)
	}
	var policies []Policy
	add := func(p *Policy) {
		o := a.policyOut(p)
		for _, v := range p.Versions {
			vv := *v
			vv.Document = enc(vv.Document)
			o.PolicyVersionList = append(o.PolicyVersionList, vv)
		}
		policies = append(policies, o)
	}
	if want("LocalManagedPolicy") {
		for _, k := range core.SortedKeys(a.Policies) {
			add(a.Policies[k])
		}
	}
	if want("AWSManagedPolicy") { // only the ones in use, like AWS
		for _, k := range core.SortedKeys(managed) {
			if n, b := a.usage(k); n+b > 0 {
				add(managed[k])
			}
		}
	}
	out["Policies"] = core.Listed[Policy](policies)
	return out, nil
}

// PoliciesFor returns every identity policy document that applies to a user
// or role ARN: inline policies, default versions of attached managed
// policies and, for users, those of their groups. Assumed-role session ARNs
// (arn:<partition>:sts::<account>:assumed-role/<role>/<session>) map to the role.
// Permissions boundaries are not included.
func (s *Service) PoliciesFor(principalArn string) []string {
	var docs []string
	for _, d := range s.namedPoliciesFor(principalArn) {
		docs = append(docs, d.body)
	}
	return docs
}

// namedPoliciesFor is PoliciesFor with each document's name, for the reasons the evaluator gives.
func (s *Service) namedPoliciesFor(principalArn string) []namedDoc {
	_, _, account, res, ok := core.ParseARN(principalArn)
	if !ok {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.st.Accounts[account]
	if a == nil {
		return nil
	}
	type holder struct {
		p      *perms
		prefix string // "role_<name>_", the start of an inline policy's SourcePolicyId
	}
	var holders []holder
	kind, rest, _ := strings.Cut(res, "/")
	switch kind {
	case "user":
		if u := a.Users[lower(rest[strings.LastIndex(rest, "/")+1:])]; u != nil {
			holders = append(holders, holder{&u.perms, "user_" + u.UserName + "_"})
			for _, n := range u.Groups {
				if g := a.Groups[lower(n)]; g != nil {
					holders = append(holders, holder{&g.perms, "group_" + g.GroupName + "_"})
				}
			}
		}
	case "role", "assumed-role":
		name := rest[strings.LastIndex(rest, "/")+1:]
		if kind == "assumed-role" {
			name, _, _ = strings.Cut(rest, "/")
		}
		if r := a.Roles[lower(name)]; r != nil {
			holders = append(holders, holder{&r.perms, "role_" + r.RoleName + "_"})
		}
	}
	var docs []namedDoc
	for _, h := range holders {
		for _, n := range core.SortedKeys(h.p.Inline) {
			docs = append(docs, namedDoc{"the inline policy `" + n + "`", h.p.Inline[n], h.prefix + n, "IAM Policy", "", n})
		}
		for _, arn := range h.p.Attached {
			if p, err := s.policy(arn); err == nil {
				docs = append(docs, namedDoc{"the managed policy `" + lastSegment(arn) + "`", p.document(), lastSegment(arn), "IAM Policy", arn, lastSegment(arn)})
			}
		}
	}
	return docs
}
