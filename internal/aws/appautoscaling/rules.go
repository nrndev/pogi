package appautoscaling

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/aws/autoscaling"
	"github.com/nrndev/pogi/internal/aws/events"
	"github.com/nrndev/pogi/internal/core"
)

// dimRule is what AWS accepts for one scalable dimension: the shape of the
// resource id, the service-linked role suffix (empty: the caller's role), the
// lowest capacity and the predefined metrics a target tracking policy may use.
type dimRule struct {
	id      *regexp.Regexp
	slr     string
	min     int
	metrics []string
}

const unsupported = "Unsupported service namespace, resource type or scalable dimension"

var dimRules = map[string]dimRule{
	"ecs:service:DesiredCount": {regexp.MustCompile(`^service/[^/]+/[^/]+$`), "ECSService", 0,
		[]string{"ECSServiceAverageCPUUtilization", "ECSServiceAverageMemoryUtilization", "ALBRequestCountPerTarget"}},
	"ec2:spot-fleet-request:TargetCapacity": {regexp.MustCompile(`^spot-fleet-request/sfr-[0-9a-f-]+$`), "EC2SpotFleetRequest", 0,
		[]string{"EC2SpotFleetRequestAverageCPUUtilization", "EC2SpotFleetRequestAverageNetworkIn", "EC2SpotFleetRequestAverageNetworkOut", "ALBRequestCountPerTarget"}},
	"elasticmapreduce:instancegroup:InstanceCount": {regexp.MustCompile(`^instancegroup/j-[A-Z0-9]+/ig-[A-Z0-9]+$`), "", 0, nil},
	"appstream:fleet:DesiredCapacity": {regexp.MustCompile(`^fleet/[^/]+$`), "AppStreamFleet", 0,
		[]string{"AppStreamAverageCapacityUtilization"}},
	"dynamodb:table:ReadCapacityUnits":  {regexp.MustCompile(`^table/[^/]+$`), "DynamoDBTable", 1, []string{"DynamoDBReadCapacityUtilization"}},
	"dynamodb:table:WriteCapacityUnits": {regexp.MustCompile(`^table/[^/]+$`), "DynamoDBTable", 1, []string{"DynamoDBWriteCapacityUtilization"}},
	"dynamodb:index:ReadCapacityUnits":  {regexp.MustCompile(`^table/[^/]+/index/[^/]+$`), "DynamoDBTable", 1, []string{"DynamoDBReadCapacityUtilization"}},
	"dynamodb:index:WriteCapacityUnits": {regexp.MustCompile(`^table/[^/]+/index/[^/]+$`), "DynamoDBTable", 1, []string{"DynamoDBWriteCapacityUtilization"}},
	"rds:cluster:ReadReplicaCount":      {regexp.MustCompile(`^cluster:[^:]+$`), "RDSCluster", 0, []string{"RDSReaderAverageCPUUtilization", "RDSReaderAverageDatabaseConnections"}},
	"sagemaker:variant:DesiredInstanceCount": {regexp.MustCompile(`^endpoint/[^/]+/variant/[^/]+$`), "SageMakerEndpoint", 0,
		[]string{"SageMakerVariantInvocationsPerInstance", "SageMakerInferenceComponentInvocationsPerCopy"}},
	"sagemaker:inference-component:DesiredCopyCount": {regexp.MustCompile(`^inference-component/[^/]+$`), "SageMakerEndpoint", 0,
		[]string{"SageMakerInferenceComponentInvocationsPerCopy"}},
	"custom-resource:ResourceType:Property": {regexp.MustCompile(`^https://.+$`), "CustomResource", 0, nil},
	"comprehend:document-classifier-endpoint:DesiredInferenceUnits": {regexp.MustCompile(`^arn:[a-z-]+:comprehend:[a-z0-9-]+:[0-9]{12}:document-classifier-endpoint/[^/]+$`), "ComprehendEndpoint", 0,
		[]string{"ComprehendInferenceUtilization"}},
	"comprehend:entity-recognizer-endpoint:DesiredInferenceUnits": {regexp.MustCompile(`^arn:[a-z-]+:comprehend:[a-z0-9-]+:[0-9]{12}:entity-recognizer-endpoint/[^/]+$`), "ComprehendEndpoint", 0,
		[]string{"ComprehendInferenceUtilization"}},
	"lambda:function:ProvisionedConcurrency": {regexp.MustCompile(`^function:[^:]+:[^:]+$`), "LambdaConcurrency", 0, []string{"LambdaProvisionedConcurrencyUtilization"}},
	"cassandra:table:ReadCapacityUnits":      {regexp.MustCompile(`^keyspace/[^/]+/table/[^/]+$`), "CassandraTable", 1, []string{"CassandraReadCapacityUtilization"}},
	"cassandra:table:WriteCapacityUnits":     {regexp.MustCompile(`^keyspace/[^/]+/table/[^/]+$`), "CassandraTable", 1, []string{"CassandraWriteCapacityUtilization"}},
	"kafka:broker-storage:VolumeSize":        {regexp.MustCompile(`^arn:[a-z-]+:kafka:[a-z0-9-]+:[0-9]{12}:cluster/.+$`), "KafkaCluster", 0, []string{"KafkaBrokerStorageUtilization"}},
	"elasticache:replication-group:NodeGroups": {regexp.MustCompile(`^replication-group/[^/]+$`), "ElastiCacheRG", 0,
		[]string{"ElastiCachePrimaryEngineCPUUtilization", "ElastiCacheDatabaseMemoryUsageCountedForEvictPercentage", "ElastiCacheDatabaseCapacityUsageCountedForEvictPercentage"}},
	"elasticache:replication-group:Replicas": {regexp.MustCompile(`^replication-group/[^/]+$`), "ElastiCacheRG", 0,
		[]string{"ElastiCacheReplicaEngineCPUUtilization"}},
	"elasticache:cache-cluster:Nodes":               {regexp.MustCompile(`^cache-cluster/[^/]+$`), "ElastiCacheRG", 0, []string{"ElastiCacheEngineCPUUtilization"}},
	"neptune:cluster:ReadReplicaCount":              {regexp.MustCompile(`^cluster:[^:]+$`), "NeptuneCluster", 0, []string{"NeptuneReaderAverageCPUUtilization"}},
	"workspaces:workspacespool:DesiredUserSessions": {regexp.MustCompile(`^workspacespool/[^/]+$`), "", 0, []string{"WorkSpacesAverageUserSessionsCapacityUtilization"}},
}

// roleFor is the role a target of a namespace uses: AWS's service-linked role.
func roleFor(c *core.Ctx, ns, dim string) string {
	r := dimRules[dim]
	if r.slr == "" {
		return ""
	}
	return c.GlobalARN("iam", "role/aws-service-role/"+ns+".application-autoscaling.amazonaws.com/AWSServiceRoleForApplicationAutoScaling_"+r.slr)
}

// ensureRole makes the service-linked role of a namespace, as AWS does on a
// first registration. It is harmless when the role exists.
func (s *Service) ensureRole(c *core.Ctx, ns, dim string) {
	if r := dimRules[dim]; r.slr != "" {
		s.hub.Do(c.Account, c.Region, "iam", http.MethodPost, "/", http.Header{"Content-Type": {"application/x-www-form-urlencoded"}},
			[]byte("Action=CreateServiceLinkedRole&Version=2010-05-08&AWSServiceName="+url.QueryEscape(ns+".application-autoscaling.amazonaws.com")+"&CustomSuffix="+r.slr))
	}
}

// checkBounds checks a pair of capacity bounds. A nil bound is "not given".
func checkBounds(dim string, lo, hi *int, isNew bool) error {
	switch {
	case isNew && lo == nil:
		return validation("Minimum capacity must be specified")
	case isNew && hi == nil:
		return validation("Maximum capacity must be specified")
	case lo != nil && *lo < dimRules[dim].min:
		return validation("Minimum capacity cannot be less than %d", dimRules[dim].min)
	case hi != nil && *hi < 0:
		return validation("Maximum capacity cannot be less than 0")
	case lo != nil && hi != nil && *hi < *lo:
		return validation("Maximum capacity cannot be less than minimum capacity")
	}
	return nil
}

// checkResourceID checks the namespace, dimension and resource id of a registration.
func checkResourceID(ns, id, dim string) error {
	r, ok := dimRules[dim]
	if !ok || !strings.HasPrefix(dim, ns+":") || !r.id.MatchString(id) {
		return validation(unsupported)
	}
	if ns == "lambda" && strings.HasSuffix(id, ":$LATEST") {
		return validation("$LATEST is not a supported qualifier for Auto Scaling")
	}
	return nil
}

// checkExists asks the target's own service whether the resource exists and
// can scale. A service that is not enabled in pogi cannot say: it passes.
func (s *Service) checkExists(c *core.Ctx, ns, id, dim string) error {
	gone := func(err error) bool { return core.AsError(err).Code == "ResourceNotFoundException" }
	switch {
	case strings.HasPrefix(dim, "dynamodb:"):
		var out struct {
			Table struct {
				BillingModeSummary     struct{ BillingMode string }
				GlobalSecondaryIndexes []struct{ IndexName string }
			}
		}
		err := s.hub.Call(c.Account, c.Region, "DynamoDB_20120810", "DescribeTable", map[string]string{"TableName": part(id, "/", 1)}, &out)
		switch {
		case err != nil && gone(err):
			return validation("DynamoDB table does not exist: %s", id)
		case err != nil:
			return nil
		case dim[len("dynamodb:"):len("dynamodb:index")] == "index":
			for _, g := range out.Table.GlobalSecondaryIndexes {
				if g.IndexName == part(id, "/", 3) {
					return nil
				}
			}
			return validation("DynamoDB index does not exist: %s", id)
		case out.Table.BillingModeSummary.BillingMode == "PAY_PER_REQUEST":
			return validation("Validation failed for scalable target. Reason: PAY_PER_REQUEST table mode is not scalable.")
		}
	case dim == "ecs:service:DesiredCount":
		var out struct {
			Services []struct{ ServiceName string }
		}
		err := s.hub.Call(c.Account, c.Region, ecs, "DescribeServices", map[string]any{"cluster": part(id, "/", 1), "services": []string{part(id, "/", 2)}}, &out)
		if err != nil && core.AsError(err).Code == "ServiceNotEnabled" {
			return nil
		}
		if err != nil || len(out.Services) == 0 {
			return validation("ECS service doesn't exist: %s", id)
		}
	case dim == "lambda:function:ProvisionedConcurrency":
		alias := part(id, ":", 2)
		if _, err := strconv.Atoi(alias); err == nil {
			return nil
		}
		st, _, _ := s.hub.Do(c.Account, c.Region, "lambda", http.MethodGet, "/2015-03-31/functions/"+url.PathEscape(part(id, ":", 1))+"/aliases/"+url.PathEscape(alias), nil, nil)
		if st == http.StatusNotFound {
			return validation("Validation failed for resource: %s, scalable dimension: %s. Reason: Cannot find alias arn: %s", id, dim,
				c.ARN("lambda", "function:"+part(id, ":", 1)+":"+alias))
		}
	case strings.HasPrefix(dim, "cassandra:"):
		ks, tb := part(id, "/", 1), part(id, "/", 3)
		var out struct {
			CapacitySpecification struct{ ThroughputMode string }
		}
		err := s.hub.Call(c.Account, c.Region, "KeyspacesService", "GetTable", map[string]string{"keyspaceName": ks, "tableName": tb}, &out)
		switch {
		case err != nil && gone(err):
			return validation("Validation failed for resource: %s, scalable dimension: %s. Reason: Table %s does not exist in keyspace %s", id, dim, tb, ks)
		case err == nil && out.CapacitySpecification.ThroughputMode == "PAY_PER_REQUEST":
			return validation("Validation failed for scalable target. Reason: Table %s must be in PROVISIONED throughput mode", tb)
		}
	}
	return nil
}

// ---- scaling policies ----

var predefined = map[string][2]float64{ // predefined metric type: lowest and highest target value
	"DynamoDBReadCapacityUtilization":         {10, 90},
	"DynamoDBWriteCapacityUtilization":        {10, 90},
	"LambdaProvisionedConcurrencyUtilization": {0.1, 0.9},
	"CassandraReadCapacityUtilization":        {10, 90},
	"CassandraWriteCapacityUtilization":       {10, 90},
}

// pyFloat words a float as Python does, with ".0" on whole numbers.
func pyFloat(f float64) string {
	s := strconv.FormatFloat(f, 'f', -1, 64)
	if !strings.Contains(s, ".") {
		s += ".0"
	}
	return s
}

// checkPolicy checks a policy's configuration against its type and dimension.
func checkPolicy(p *Policy) error {
	conf := map[string]json.RawMessage{"StepScaling": p.StepScalingPolicyConfiguration, "TargetTrackingScaling": p.TargetTrackingScalingPolicyConfiguration,
		"PredictiveScaling": p.PredictiveScalingPolicyConfiguration}
	switch t := p.PolicyType; {
	case t != "StepScaling" && t != "TargetTrackingScaling" && t != "PredictiveScaling":
		return validation("Unsupported policy type %s", t)
	case len(conf[t]) == 0:
		return validation("%s policy configuration must be specified", t)
	case t == "StepScaling":
		return checkSteps(p.step())
	case t == "TargetTrackingScaling":
		return checkTracking(p, p.tracking())
	}
	return nil
}

func checkSteps(c *StepConfig) error {
	if len(c.StepAdjustments) == 0 {
		return validation("There must be at least one step adjustment")
	}
	lo := func(st autoscaling.StepAdjustment) float64 {
		if st.MetricIntervalLowerBound == nil {
			return -1e300
		}
		return *st.MetricIntervalLowerBound
	}
	for _, st := range c.StepAdjustments {
		if st.MetricIntervalLowerBound == nil && st.MetricIntervalUpperBound == nil {
			return validation("Both lower and upper bounds of a step adjustment cannot be left unspecified")
		}
	}
	for i, a := range c.StepAdjustments {
		for _, b := range c.StepAdjustments[i+1:] {
			// two intervals overlap when each starts before the other ends
			if (a.MetricIntervalUpperBound == nil || lo(b) < *a.MetricIntervalUpperBound) && (b.MetricIntervalUpperBound == nil || lo(a) < *b.MetricIntervalUpperBound) {
				return validation("Step adjustment intervals cannot overlap")
			}
		}
	}
	return nil
}

func checkTracking(p *Policy, t *autoscaling.Tracking) error {
	pre, cus := t.PredefinedMetricSpecification, t.CustomizedMetricSpecification
	if pre != nil && cus != nil {
		return validation("Only one of PredefinedMetricSpecification or CustomizedMetricSpecification can be set for target tracking scaling.")
	}
	rule := dimRules[p.ScalableDimension]
	if cus != nil && (strings.HasPrefix(p.ScalableDimension, "dynamodb:") || strings.HasPrefix(p.ScalableDimension, "lambda:") || strings.HasPrefix(p.ScalableDimension, "cassandra:")) {
		return validation("Scalable dimension %s does not support CustomizedMetricSpecification.", p.ScalableDimension)
	}
	if pre == nil {
		return nil
	}
	if len(rule.metrics) > 0 && !contains(rule.metrics, pre.PredefinedMetricType) {
		return validation("Scalable dimension %s only supports the following predefined metric types: %s", p.ScalableDimension, strings.Join(rule.metrics, ", "))
	}
	if pre.PredefinedMetricType == "ALBRequestCountPerTarget" && pre.ResourceLabel == "" {
		return validation("Resource label should be specified for predefined metric type ALBRequestCountPerTarget")
	}
	if r, ok := predefined[pre.PredefinedMetricType]; ok && (t.TargetValue < r[0] || t.TargetValue > r[1]) {
		return validation("For predefined metric type %s, target value must be between '%s' and '%s', but was '%s'.",
			pre.PredefinedMetricType, pyFloat(r[0]), pyFloat(r[1]), pyFloat(t.TargetValue))
	}
	return nil
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// sameMetric says whether two target tracking configurations follow one metric.
func sameMetric(a, b *autoscaling.Tracking) bool {
	switch {
	case a.PredefinedMetricSpecification != nil && b.PredefinedMetricSpecification != nil:
		return *a.PredefinedMetricSpecification == *b.PredefinedMetricSpecification
	case a.CustomizedMetricSpecification != nil && b.CustomizedMetricSpecification != nil:
		x, y := a.CustomizedMetricSpecification, b.CustomizedMetricSpecification
		bx, _ := json.Marshal(x)
		by, _ := json.Marshal(y)
		return string(bx) == string(by)
	}
	return false
}

// ---- scheduled actions ----

const scheduleSyntax = "Invalid schedule expression. Details: Schedule expressions must have the following syntax: rate(<number>\\s?(minutes?|hours?|days?)), cron(<cron_expression>) or at(yyyy-MM-dd'T'HH:mm:ss)."

// checkSchedule checks a schedule expression, wording the error as AWS does.
func checkSchedule(expr string) error {
	if _, err := events.ParseSchedule(expr); err == nil {
		return nil
	}
	if arg, ok := strings.CutPrefix(strings.TrimSpace(expr), "cron("); ok {
		arg = strings.TrimSuffix(arg, ")")
		pos := 0
		for _, f := range strings.Split(arg, " ") {
			if f != "" && strings.IndexFunc(f, func(r rune) bool { return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' }) == 0 && !isName(f) {
				return validation("Invalid schedule expression. Details: Invalid CRON expression: error at position %d, details: Illegal characters for this position: '%s'", pos, strings.ToUpper(f))
			}
			pos += len(f) + 1
		}
	}
	return validation("%s", scheduleSyntax)
}

// isName says whether a cron token is a month or weekday name.
func isName(f string) bool {
	return len(f) >= 3 && strings.Contains("JANFEBMARAPRMAYJUNJULAUGSEPOCTNOVDECSUNMONTUEWEDTHUFRISAT", strings.ToUpper(f[:3]))
}

// checkActionName checks a scheduled action's name the way the model's pattern does.
func checkActionName(n string) error {
	bad := strings.HasPrefix(n, " ") || strings.HasSuffix(n, " ") || strings.ContainsAny(n, ":/|") ||
		strings.IndexFunc(n, func(r rune) bool { return r < 0x20 || r >= 0x7f && r <= 0x9f }) >= 0
	if bad {
		return validation("1 validation error detected: Value '%s' at 'scheduledActionName' failed to satisfy constraint: Member must satisfy regular expression pattern: "+
			`(?!((^[ ]+.*)|(.*([\u0000-\u001f]|[\u007f-\u009f]|[:/|])+.*)|(.*[ ]+$))).+`, n)
	}
	return nil
}

// checkTimezone accepts IANA names spelled as the database spells them.
func checkTimezone(tz string) error {
	if tz == "" {
		return nil
	}
	ok := true
	for _, seg := range strings.Split(tz, "/") {
		if seg == "" || seg[0] < 'A' || seg[0] > 'Z' {
			ok = false
		}
	}
	if _, err := time.LoadLocation(tz); err != nil || !ok {
		return validation("Invalid schedule timezone: %s", tz)
	}
	return nil
}

// ---- paging ----

// page cuts a window of n items from a list; the token is the offset.
func page(total int, max int, token string) (from, to int, next string, err error) {
	if max <= 0 || max > 50 {
		max = 50
	}
	if token != "" {
		b, derr := base64.RawURLEncoding.DecodeString(token)
		n, aerr := strconv.Atoi(strings.TrimPrefix(string(b), "aas:"))
		if derr != nil || aerr != nil || !strings.HasPrefix(string(b), "aas:") || n < 0 || n > total {
			return 0, 0, "", core.Errorf(400, "InvalidNextTokenException", "The NextToken value is not valid")
		}
		from = n
	}
	to = min(from+max, total)
	if to < total {
		next = base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf("aas:%d", to)))
	}
	return
}
