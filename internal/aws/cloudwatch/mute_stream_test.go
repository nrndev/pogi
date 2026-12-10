package cloudwatch_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatch"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatch/types"
	"github.com/aws/smithy-go"
	cw "github.com/nrndev/pogi/internal/aws/cloudwatch"
	"github.com/nrndev/pogi/internal/awstest"
	"github.com/nrndev/pogi/internal/core"
)

func apiCode(err error) (code, msg string) {
	var e smithy.APIError
	if errors.As(err, &e) {
		return e.ErrorCode(), e.ErrorMessage()
	}
	return "", ""
}

func TestMuteRules(t *testing.T) {
	_, base := core.ServeTest(t, func(h *core.Hub) core.Service { return cw.New(h) })
	c := cloudwatch.NewFromConfig(awstest.Config(t, base))
	put := func(name, expr, dur string) error {
		_, err := c.PutAlarmMuteRule(ctx, &cloudwatch.PutAlarmMuteRuleInput{Name: aws.String(name),
			Rule: &types.Rule{Schedule: &types.Schedule{Expression: aws.String(expr), Duration: aws.String(dur)}}})
		return err
	}
	now := time.Now().UTC().Truncate(time.Minute)
	at := func(t time.Time) string { return "at(" + t.Format("2006-01-02T15:04") + ")" }
	for name, tc := range map[string]struct{ expr, status string }{
		"future": {at(now.Add(time.Hour)), "SCHEDULED"},
		"open":   {at(now.Add(-time.Minute)), "ACTIVE"},
		"past":   {at(now.Add(-3 * time.Hour)), "EXPIRED"},
		"daily":  {"cron(* * * * ?)", "ACTIVE"},
	} {
		if err := put(name, tc.expr, "PT1H"); err != nil {
			t.Fatal(name, err)
		}
		if got := must(c.GetAlarmMuteRule(ctx, &cloudwatch.GetAlarmMuteRuleInput{AlarmMuteRuleName: aws.String(name)})); got.Status != types.AlarmMuteRuleStatus(tc.status) {
			t.Errorf("%s status = %s, want %s", name, got.Status, tc.status)
		}
	}
	if code, msg := apiCode(put("bad", "every day", "PT1H")); code != "ValidationError" || msg != "Schedule is malformed." {
		t.Errorf("bad schedule = %q %q", code, msg)
	}
	if code, msg := apiCode(put("long", at(now), "P16D")); code != "ValidationError" || !strings.Contains(msg, "cannot exceed 15 days") {
		t.Errorf("long duration = %q %q", code, msg)
	}
	page := must(c.ListAlarmMuteRules(ctx, &cloudwatch.ListAlarmMuteRulesInput{MaxRecords: aws.Int32(3)}))
	if len(page.AlarmMuteRuleSummaries) != 3 || page.NextToken == nil {
		t.Fatalf("first page = %+v", page)
	}
	if rest := must(c.ListAlarmMuteRules(ctx, &cloudwatch.ListAlarmMuteRulesInput{NextToken: page.NextToken})); len(rest.AlarmMuteRuleSummaries) != 1 || rest.NextToken != nil {
		t.Fatalf("second page = %+v", rest)
	}
	junk, err := c.ListAlarmMuteRules(ctx, &cloudwatch.ListAlarmMuteRulesInput{NextToken: aws.String("junk")}) // AWS reads it as past the end
	if err != nil || len(junk.AlarmMuteRuleSummaries) != 0 {
		t.Errorf("junk token = %v %v", junk, err)
	}
	must(c.DeleteAlarmMuteRule(ctx, &cloudwatch.DeleteAlarmMuteRuleInput{AlarmMuteRuleName: aws.String("open")}))
	_, err = c.GetAlarmMuteRule(ctx, &cloudwatch.GetAlarmMuteRuleInput{AlarmMuteRuleName: aws.String("open")})
	if code, _ := apiCode(err); code != "ResourceNotFoundException" {
		t.Errorf("deleted rule = %v", err)
	}
}

func TestMetricStreams(t *testing.T) {
	_, base := core.ServeTest(t, func(h *core.Hub) core.Service { return cw.New(h) })
	c := cloudwatch.NewFromConfig(awstest.Config(t, base))
	put := func(name, fh string, in, ex []types.MetricStreamFilter) error {
		_, err := c.PutMetricStream(ctx, &cloudwatch.PutMetricStreamInput{Name: aws.String(name), FirehoseArn: aws.String(fh),
			RoleArn: aws.String("arn:aws:iam::000000000000:role/r"), OutputFormat: types.MetricStreamOutputFormatJson, IncludeFilters: in, ExcludeFilters: ex})
		return err
	}
	fh := "arn:aws:firehose:us-east-1:000000000000:deliverystream/d"
	f := []types.MetricStreamFilter{{Namespace: aws.String("AWS/EC2")}}
	if err := put("s1", fh, f, nil); err != nil {
		t.Fatal(err)
	}
	if code, msg := apiCode(put("s2", fh, f, f)); code != "InvalidParameterCombination" && code != "InvalidParameterCombinationException" || !strings.Contains(msg, "cannot both be present") {
		t.Errorf("both filters = %q %q", code, msg)
	}
	if _, msg := apiCode(put("s3", "arn:aws:firehose:eu-west-1:000000000000:deliverystream/d", nil, nil)); !strings.Contains(msg, "same region") {
		t.Errorf("other region = %q", msg)
	}
	must(c.StopMetricStreams(ctx, &cloudwatch.StopMetricStreamsInput{Names: []string{"s1", "nope"}}))
	got := must(c.GetMetricStream(ctx, &cloudwatch.GetMetricStreamInput{Name: aws.String("s1")}))
	if *got.State != "stopped" || len(got.IncludeFilters) != 1 {
		t.Errorf("stream = %+v", got)
	}
	// An update keeps the stopped state.
	if err := put("s1", fh, f, nil); err != nil {
		t.Fatal(err)
	}
	if got := must(c.GetMetricStream(ctx, &cloudwatch.GetMetricStreamInput{Name: aws.String("s1")})); *got.State != "stopped" {
		t.Errorf("state after update = %s", *got.State)
	}
	_, err := c.GetMetricStream(ctx, &cloudwatch.GetMetricStreamInput{Name: aws.String("bad name")})
	if _, msg := apiCode(err); msg != "Invalid Name" {
		t.Errorf("bad name = %v", err)
	}
	must(c.DeleteMetricStream(ctx, &cloudwatch.DeleteMetricStreamInput{Name: aws.String("s1")}))
	if l := must(c.ListMetricStreams(ctx, &cloudwatch.ListMetricStreamsInput{})); len(l.Entries) != 0 {
		t.Errorf("entries after delete = %+v", l.Entries)
	}
}

func TestInsightRulesOTelAndAnomalyDetectors(t *testing.T) {
	_, base := core.ServeTest(t, func(h *core.Hub) core.Service { return cw.New(h) })
	c := cloudwatch.NewFromConfig(awstest.Config(t, base))
	def := `{"Schema":{"Name":"CloudWatchLogRule","Version":1},"LogGroupNames":["/g"],"LogFormat":"JSON","Contribution":{"Keys":["$.ip"],"Filters":[]},"AggregateOn":"Count"}`
	must(c.PutInsightRule(ctx, &cloudwatch.PutInsightRuleInput{RuleName: aws.String("rr"), RuleDefinition: aws.String(def)}))
	_, err := c.PutInsightRule(ctx, &cloudwatch.PutInsightRuleInput{RuleName: aws.String("bad"), RuleDefinition: aws.String(`{"Schema":{"Name":"CloudWatchLogRule","Version":1}}`)})
	if _, msg := apiCode(err); msg != "INVALID_RULE_BODY: MissingKey encountered at Contribution in the RuleBody." {
		t.Errorf("bad rule body = %q", msg)
	}
	must(c.DisableInsightRules(ctx, &cloudwatch.DisableInsightRulesInput{RuleNames: []string{"rr"}}))
	if l := must(c.DescribeInsightRules(ctx, &cloudwatch.DescribeInsightRulesInput{})); len(l.InsightRules) != 1 || *l.InsightRules[0].State != "DISABLED" || *l.InsightRules[0].Schema != "CloudWatchLogRule/1" {
		t.Errorf("rules = %+v", l.InsightRules)
	}
	f := must(c.EnableInsightRules(ctx, &cloudwatch.EnableInsightRulesInput{RuleNames: []string{"missing"}}))
	if len(f.Failures) != 1 || *f.Failures[0].FailureCode != "RULE_NAME" {
		t.Errorf("failures = %+v", f.Failures)
	}
	arn := "arn:aws:ec2:us-east-1:000000000000:vpc-endpoint-service/vpce-svc-1"
	must(c.PutManagedInsightRules(ctx, &cloudwatch.PutManagedInsightRulesInput{ManagedRules: []types.ManagedRule{{TemplateName: aws.String("VpcEndpointService-BytesByEndpointId-v1"), ResourceARN: aws.String(arn)}}}))
	if l := must(c.ListManagedInsightRules(ctx, &cloudwatch.ListManagedInsightRulesInput{ResourceARN: aws.String(arn)})); len(l.ManagedRules) != 4 {
		t.Errorf("managed rules = %d, want 4", len(l.ManagedRules))
	}

	if s := must(c.GetOTelEnrichment(ctx, &cloudwatch.GetOTelEnrichmentInput{})); s.Status != types.OTelEnrichmentStatusStopped {
		t.Errorf("status before start = %s", s.Status)
	}
	_, err = c.UpdateOTelEnrichment(ctx, &cloudwatch.UpdateOTelEnrichmentInput{})
	if code, _ := apiCode(err); code != "ResourceNotFoundException" {
		t.Errorf("update while stopped = %v", err)
	}
	must(c.StartOTelEnrichment(ctx, &cloudwatch.StartOTelEnrichmentInput{IncludeFilters: []types.OTelEnrichmentMetricSelector{{Namespace: aws.String("A")}}}))
	if s := must(c.GetOTelEnrichment(ctx, &cloudwatch.GetOTelEnrichmentInput{})); s.Status != types.OTelEnrichmentStatusRunning || len(s.IncludeFilters) != 1 {
		t.Errorf("after start = %+v", s)
	}

	put := &cloudwatch.PutAnomalyDetectorInput{SingleMetricAnomalyDetector: &types.SingleMetricAnomalyDetector{Namespace: aws.String("N"), MetricName: aws.String("M"), Stat: aws.String("Average")}}
	id := must(c.PutAnomalyDetector(ctx, put)).AnomalyDetectorId
	if l := must(c.DescribeAnomalyDetectors(ctx, &cloudwatch.DescribeAnomalyDetectorsInput{Namespace: aws.String("N")})); len(l.AnomalyDetectors) != 1 || *l.AnomalyDetectors[0].AnomalyDetectorId != *id || l.AnomalyDetectors[0].StateValue != types.AnomalyDetectorStateValuePendingTraining {
		t.Errorf("detectors = %+v", l.AnomalyDetectors)
	}
	_, err = c.DescribeAnomalyDetectors(ctx, &cloudwatch.DescribeAnomalyDetectorsInput{AnomalyDetectorIds: []string{*id}, Namespace: aws.String("N")})
	if code, _ := apiCode(err); code != "InvalidParameterCombination" {
		t.Errorf("ids with filter = %v", err)
	}
	must(c.DeleteAnomalyDetector(ctx, &cloudwatch.DeleteAnomalyDetectorInput{AnomalyDetectorId: id}))
	_, err = c.DeleteAnomalyDetector(ctx, &cloudwatch.DeleteAnomalyDetectorInput{AnomalyDetectorId: id})
	if code, _ := apiCode(err); code != "ResourceNotFoundException" {
		t.Errorf("second delete = %v", err)
	}
}

func TestContributorsAndHistoryDates(t *testing.T) {
	_, base := core.ServeTest(t, func(h *core.Hub) core.Service { return cw.New(h) })
	c := cloudwatch.NewFromConfig(awstest.Config(t, base))
	must(c.PutMetricAlarm(ctx, &cloudwatch.PutMetricAlarmInput{AlarmName: aws.String("plain"), Namespace: aws.String("N"), MetricName: aws.String("M"),
		Statistic: types.StatisticAverage, Period: aws.Int32(60), EvaluationPeriods: aws.Int32(1), Threshold: aws.Float64(1), ComparisonOperator: types.ComparisonOperatorGreaterThanThreshold}))
	_, err := c.DescribeAlarmContributors(ctx, &cloudwatch.DescribeAlarmContributorsInput{AlarmName: aws.String("plain")})
	if _, msg := apiCode(err); msg != "Alarm plain is not a multi time series alarm" {
		t.Errorf("contributors of a plain alarm: %v", err)
	}
	_, err = c.DescribeAlarmHistory(ctx, &cloudwatch.DescribeAlarmHistoryInput{StartDate: aws.Time(time.Now()), EndDate: aws.Time(time.Now().Add(-time.Hour))})
	if _, msg := apiCode(err); !strings.Contains(msg, "must be before end date") {
		t.Errorf("history with start after end: %v", err)
	}
}

func TestChildrenAndParents(t *testing.T) {
	_, base := core.ServeTest(t, func(h *core.Hub) core.Service { return cw.New(h) })
	c := cloudwatch.NewFromConfig(awstest.Config(t, base))
	for _, n := range []string{"c1", "c2"} {
		must(c.PutMetricAlarm(ctx, &cloudwatch.PutMetricAlarmInput{AlarmName: aws.String(n), Namespace: aws.String("N"), MetricName: aws.String("M"),
			Statistic: types.StatisticAverage, Period: aws.Int32(60), EvaluationPeriods: aws.Int32(1), Threshold: aws.Float64(1), ComparisonOperator: types.ComparisonOperatorGreaterThanThreshold}))
	}
	must(c.PutCompositeAlarm(ctx, &cloudwatch.PutCompositeAlarmInput{AlarmName: aws.String("top"), AlarmRule: aws.String(`ALARM("c1") OR ALARM("c2")`)}))
	kids := must(c.DescribeAlarms(ctx, &cloudwatch.DescribeAlarmsInput{ChildrenOfAlarmName: aws.String("top")}))
	if len(kids.MetricAlarms) != 2 || len(kids.CompositeAlarms) != 0 {
		t.Errorf("children = %d metric, %d composite", len(kids.MetricAlarms), len(kids.CompositeAlarms))
	}
	up := must(c.DescribeAlarms(ctx, &cloudwatch.DescribeAlarmsInput{ParentsOfAlarmName: aws.String("c1")}))
	if len(up.CompositeAlarms) != 1 || len(up.MetricAlarms) != 0 {
		t.Errorf("parents = %d metric, %d composite", len(up.MetricAlarms), len(up.CompositeAlarms))
	}
}

func TestDashboardTags(t *testing.T) {
	_, base := core.ServeTest(t, func(h *core.Hub) core.Service { return cw.New(h) })
	c := cloudwatch.NewFromConfig(awstest.Config(t, base))
	must(c.PutDashboard(ctx, &cloudwatch.PutDashboardInput{DashboardName: aws.String("d"), DashboardBody: aws.String(`{ "widgets": [] }`)}))
	arn := must(c.GetDashboard(ctx, &cloudwatch.GetDashboardInput{DashboardName: aws.String("d")})).DashboardArn
	must(c.TagResource(ctx, &cloudwatch.TagResourceInput{ResourceARN: arn, Tags: []types.Tag{{Key: aws.String("k"), Value: aws.String("v")}}}))
	if got := must(c.ListTagsForResource(ctx, &cloudwatch.ListTagsForResourceInput{ResourceARN: arn})); len(got.Tags) != 1 {
		t.Errorf("tags = %v", got.Tags)
	}
	_, err := c.ListTagsForResource(ctx, &cloudwatch.ListTagsForResourceInput{ResourceARN: aws.String("not-an-arn")})
	if code, _ := apiCode(err); code != "InvalidParameterValue" {
		t.Errorf("bad ARN = %v", err)
	}
}
