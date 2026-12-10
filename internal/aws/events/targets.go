package events

import (
	"encoding/json"
	"strings"

	"github.com/nrndev/pogi/internal/core"
)

// maxTargets is how many targets one rule holds; maxBatch how many one PutTargets or RemoveTargets call takes.
const (
	maxTargets = 5
	maxBatch   = 10
)

// needsRole are the target services that EventBridge cannot call without a role.
var needsRole = map[string]bool{"states": true, "kinesis": true, "firehose": true, "ecs": true, "batch": true, "redshift": true, "sagemaker": true, "ssm": true}

// validTargets checks a PutTargets request the way AWS does after the model rules: duplicate ids, the shape
// of each ARN, and the parameters each kind of target takes. It checks every target before any is stored.
func validTargets(account, rule string, ts []*Target) error {
	if len(ts) > maxBatch {
		return invalid("At most %d targets allowed for each request.", maxBatch)
	}
	seen := map[string]bool{}
	for _, t := range ts {
		if seen[t.Id] {
			return invalid("Parameter targets is not valid. Reason: More than one target with Id '%s' is provided.", t.Id)
		}
		seen[t.Id] = true
	}
	for _, t := range ts {
		if err := t.check(); err != nil {
			return err
		}
		if err := t.params(account, rule); err != nil {
			return err
		}
	}
	return nil
}

func badARN(arn string) error {
	return invalid("Parameter %s is not valid. Reason: Provided Arn is not in correct format.", arn)
}

// params checks the ARN of a target and the parameter blocks that its kind of target takes.
func (t *Target) params(account, rule string) error {
	svc, _, acct, res, ok := core.ParseARN(t.Arn)
	if !ok || svc == "" || (svc == "ecs" && !strings.HasPrefix(res, "cluster/")) {
		return badARN(t.Arn)
	}
	has := func(m json.RawMessage) bool { return len(m) > 0 && string(m) != "null" }
	apiDest := svc == "events" && strings.HasPrefix(res, "api-destination/")
	switch {
	case svc == "ecs" && !has(t.EcsParameters):
		return invalid("Parameter(s) EcsParameters must be specified for target: %s.", t.Id)
	case svc != "ecs" && has(t.EcsParameters):
		return invalid("Parameter(s) EcsParameters not supported for target: %s.", t.Id)
	case svc != "execute-api" && !apiDest && has(t.HttpParameters):
		return invalid("Parameter(s) HttpParameters not supported for target: %s.", t.Id)
	case svc != "ssm" && has(t.RunCommandParameters):
		return invalid("Parameter RunCommandParameters is not valid for target %s.", t.Id)
	case svc != "kinesis" && t.KinesisParameters != nil:
		return invalid("Kinesis Parameters for target %s is invalid.", t.Id)
	case svc == "sns" && strings.HasSuffix(res, ".fifo"):
		return invalid("SNS FIFO is not a supported service for a target.")
	case t.DeadLetterConfig != nil && strings.HasSuffix(t.DeadLetterConfig.Arn, ".fifo"):
		return invalid("SQS FIFO is not supported by Dead Letter Queues.")
	case svc == "kinesis" && t.RoleArn == "":
		return invalid("Rule %s does not have RoleArn assigned to invoke target %s.", rule, t.Arn)
	case (needsRole[svc] || svc == "events" && strings.HasPrefix(res, "event-bus/")) && t.RoleArn == "":
		return invalid("RoleArn is required for target %s.", t.Arn)
	}
	if svc != "ecs" {
		return nil
	}
	if acct != account {
		return core.Errorf(400, "AccessDeniedException", "Access to the resource %s is denied. Reason: Adding cross-account target is not permitted.", t.Arn)
	}
	var p struct {
		TaskDefinitionArn, LaunchType, PlatformVersion string
		TaskCount                                      int
		NetworkConfiguration                           *struct {
			AwsvpcConfiguration *struct {
				Subnets        []string
				AssignPublicIp string
			} `json:"awsvpcConfiguration"`
		}
	}
	if err := json.Unmarshal(t.EcsParameters, &p); err != nil {
		return invalid("Parameter(s) EcsParameters not valid for target: %s.", t.Id)
	}
	_, tdRegion, _, tdRes, ok := core.ParseARN(p.TaskDefinitionArn)
	_, region, _, _, _ := core.ParseARN(t.Arn)
	vpc := p.NetworkConfiguration != nil && p.NetworkConfiguration.AwsvpcConfiguration != nil
	switch {
	case !ok || !strings.HasPrefix(tdRes, "task-definition/"):
		return invalid("Parameter(s) TaskDefinitionArn not valid for target: %s.", t.Id)
	case p.TaskCount > 10:
		return invalid("Parameter(s) TaskCount not valid for target: %s.", t.Id)
	case tdRegion != region:
		return invalid("Region of %s does not match region of %s.", t.Arn, p.TaskDefinitionArn)
	case p.LaunchType == "FARGATE" && !vpc:
		return invalid("Parameter NetworkConfiguration must be specified for target %s when launch type is FARGATE", t.Id)
	case vpc && (len(p.NetworkConfiguration.AwsvpcConfiguration.Subnets) < 1 || len(p.NetworkConfiguration.AwsvpcConfiguration.Subnets) > 16):
		return invalid("Parameter Subnets is not valid. Reason: size must be in between 1 and 16.")
	case p.LaunchType == "EC2" && p.PlatformVersion != "":
		return invalid("Parameter PlatformVersion for target %s is not supported when launch type is EC2", t.Id)
	case p.LaunchType == "EC2" && vpc && p.NetworkConfiguration.AwsvpcConfiguration.AssignPublicIp != "":
		return invalid("Parameter AssignPublicIp for target %s is not supported when launch type is EC2", t.Id)
	}
	return nil
}

// normalize fills in what AWS stores for an ECS target that the request left out: the two flags are false and
// every capacity provider has a base of 0.
func (t *Target) normalize() {
	if len(t.EcsParameters) == 0 {
		return
	}
	var p map[string]any
	if json.Unmarshal(t.EcsParameters, &p) != nil || p == nil {
		return
	}
	for _, k := range []string{"EnableECSManagedTags", "EnableExecuteCommand"} {
		if _, ok := p[k]; !ok {
			p[k] = false
		}
	}
	items, _ := p["CapacityProviderStrategy"].([]any)
	for _, it := range items {
		if m, ok := it.(map[string]any); ok {
			if _, ok := m["base"]; !ok {
				m["base"] = 0
			}
		}
	}
	if b, err := json.Marshal(p); err == nil {
		t.EcsParameters = b
	}
}
