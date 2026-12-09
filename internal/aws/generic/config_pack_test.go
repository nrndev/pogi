package generic_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	cfg "github.com/aws/aws-sdk-go-v2/service/configservice"
	"github.com/aws/aws-sdk-go-v2/service/configservice/types"
	"github.com/nrndev/pogi/internal/awstest"
)

const packTemplate = "Resources:\n  R:\n    Type: AWS::Config::ConfigRule\n    Properties:\n      ConfigRuleName: r1\n      Source:\n        Owner: AWS\n        SourceIdentifier: IAM_PASSWORD_POLICY\n"

func TestConfigConformancePack(t *testing.T) {
	_, url := start(t, "config")
	ctx := context.Background()
	c := cfg.NewFromConfig(awstest.Config(t, url))
	put := func(name, body string) error {
		_, err := c.PutConformancePack(ctx, &cfg.PutConformancePackInput{ConformancePackName: aws.String(name), TemplateBody: aws.String(body)})
		return err
	}
	status := func(name string) types.ConformancePackStatusDetail {
		st, err := c.DescribeConformancePackStatus(ctx, &cfg.DescribeConformancePackStatusInput{ConformancePackNames: []string{name}})
		if err != nil || len(st.ConformancePackStatusDetails) != 1 {
			t.Fatalf("status: %v %+v", err, st)
		}
		return st.ConformancePackStatusDetails[0]
	}

	// a bad template is refused, and leaves nothing
	var bad *types.ConformancePackTemplateValidationException
	if err := put("p", "not a template"); !errors.As(err, &bad) {
		t.Fatalf("bad template: %T %v", err, err)
	}
	if err := put("p", "Resources:\n  B:\n    Type: AWS::S3::Bucket\n"); !errors.As(err, &bad) || !strings.Contains(err.Error(), "Unsupported resource type") {
		t.Fatalf("bucket template: %T %v", err, err)
	}

	// no recorder: the pack fails, after its workflow; while it runs, a second put is refused
	if err := put("p", packTemplate); err != nil {
		t.Fatal(err)
	}
	var busy *types.ResourceInUseException
	if err := put("p", packTemplate); !errors.As(err, &busy) {
		t.Fatalf("put during the workflow: %T %v", err, err)
	}
	if s := status("p"); s.ConformancePackState != types.ConformancePackStateCreateInProgress {
		t.Fatalf("state: %+v", s)
	}
	time.Sleep(3200 * time.Millisecond)
	if s := status("p"); s.ConformancePackState != types.ConformancePackStateCreateFailed || !strings.Contains(aws.ToString(s.ConformancePackStatusReason), "NoAvailableConfigurationRecorder") {
		t.Fatalf("state without a recorder: %+v", s)
	}
	if _, err := c.DeleteConformancePack(ctx, &cfg.DeleteConformancePackInput{ConformancePackName: aws.String("p")}); err != nil {
		t.Fatal(err)
	}

	// with a recorder it completes, and its rule exists under a name that ends in the pack's id
	if _, err := c.PutConfigurationRecorder(ctx, &cfg.PutConfigurationRecorderInput{ConfigurationRecorder: &types.ConfigurationRecorder{Name: aws.String("rec"), RoleARN: aws.String("arn:aws:iam::000000000000:role/r")}}); err != nil {
		t.Fatal(err)
	}
	if err := put("p", packTemplate); err != nil {
		t.Fatal(err)
	}
	time.Sleep(3200 * time.Millisecond)
	s := status("p")
	if s.ConformancePackState != types.ConformancePackStateCreateComplete || aws.ToString(s.StackArn) == "" {
		t.Fatalf("state with a recorder: %+v", s)
	}
	rs, err := c.DescribeConfigRules(ctx, &cfg.DescribeConfigRulesInput{})
	if err != nil || len(rs.ConfigRules) != 1 || aws.ToString(rs.ConfigRules[0].ConfigRuleName) != "r1-"+aws.ToString(s.ConformancePackId) {
		t.Fatalf("pack rules: %v %+v", err, rs)
	}
	rule := aws.ToString(rs.ConfigRules[0].ConfigRuleName)
	if _, err := c.GetConformancePackComplianceDetails(ctx, &cfg.GetConformancePackComplianceDetailsInput{ConformancePackName: aws.String("p"), Filters: &types.ConformancePackEvaluationFilters{ConfigRuleNames: []string{"nope"}}}); err == nil {
		t.Fatal("a rule outside the pack was accepted")
	}
	dc, err := c.DescribeConformancePackCompliance(ctx, &cfg.DescribeConformancePackComplianceInput{ConformancePackName: aws.String("p")})
	if err != nil || len(dc.ConformancePackRuleComplianceList) != 1 || aws.ToString(dc.ConformancePackRuleComplianceList[0].ConfigRuleName) != rule {
		t.Fatalf("compliance: %v %+v", err, dc)
	}
	if _, err := c.DeleteConformancePack(ctx, &cfg.DeleteConformancePackInput{ConformancePackName: aws.String("p")}); err != nil {
		t.Fatal(err)
	}
	if rs, _ := c.DescribeConfigRules(ctx, &cfg.DescribeConfigRulesInput{}); len(rs.ConfigRules) != 0 {
		t.Fatalf("pack rules left behind: %+v", rs)
	}
}

func TestConfigResourceEvaluation(t *testing.T) {
	_, url := start(t, "config")
	ctx := context.Background()
	c := cfg.NewFromConfig(awstest.Config(t, url))
	details := &types.ResourceDetails{ResourceId: aws.String("b"), ResourceType: aws.String("AWS::S3::Bucket"), ResourceConfiguration: aws.String(`{"BucketName":"b"}`)}
	tok := strings.Repeat("t", 64)
	in := &cfg.StartResourceEvaluationInput{ResourceDetails: details, EvaluationMode: types.EvaluationModeProactive, ClientToken: aws.String(tok),
		EvaluationContext: &types.EvaluationContext{EvaluationContextIdentifier: aws.String("ctx")}}
	a, err := c.StartResourceEvaluation(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	if b, err := c.StartResourceEvaluation(ctx, in); err != nil || aws.ToString(b.ResourceEvaluationId) != aws.ToString(a.ResourceEvaluationId) {
		t.Fatalf("replay: %v %+v", err, b)
	}
	other := *in
	other.ResourceDetails = &types.ResourceDetails{ResourceId: aws.String("x"), ResourceType: aws.String("AWS::S3::Bucket"), ResourceConfiguration: aws.String("{}")}
	if _, err := c.StartResourceEvaluation(ctx, &other); err == nil || !strings.Contains(err.Error(), "IdempotentParameterMismatch") {
		t.Fatalf("changed replay: %v", err)
	}
	// no rule runs in proactive mode: the evaluation fails at once, for AWS's reason
	sm, err := c.GetResourceEvaluationSummary(ctx, &cfg.GetResourceEvaluationSummaryInput{ResourceEvaluationId: a.ResourceEvaluationId})
	if err != nil || sm.EvaluationStatus.Status != types.ResourceEvaluationStatusFailed || !strings.Contains(aws.ToString(sm.EvaluationStatus.FailureReason), "No Config rule is enabled in proactive mode") {
		t.Fatalf("summary: %v %+v", err, sm)
	}
	ls, err := c.ListResourceEvaluations(ctx, &cfg.ListResourceEvaluationsInput{Filters: &types.ResourceEvaluationFilters{EvaluationContextIdentifier: aws.String("ctx")}})
	if err != nil || len(ls.ResourceEvaluations) != 1 {
		t.Fatalf("list: %v %+v", err, ls)
	}
	now := time.Now()
	_, err = c.ListResourceEvaluations(ctx, &cfg.ListResourceEvaluationsInput{Filters: &types.ResourceEvaluationFilters{TimeWindow: &types.TimeWindow{StartTime: aws.Time(now), EndTime: aws.Time(now.Add(-time.Hour))}}})
	var tr *types.InvalidTimeRangeException
	if !errors.As(err, &tr) {
		t.Fatalf("inverted window: %T %v", err, err)
	}
	if _, err := c.StartResourceEvaluation(ctx, &cfg.StartResourceEvaluationInput{ResourceDetails: details, EvaluationMode: types.EvaluationModeDetective}); err == nil {
		t.Fatal("detective mode was accepted")
	}
}
