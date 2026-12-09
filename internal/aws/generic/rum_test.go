package generic_test

import (
	"context"
	"errors"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/rum"
	"github.com/aws/aws-sdk-go-v2/service/rum/types"
	"github.com/nrndev/pogi/internal/awstest"
)

func TestRUM(t *testing.T) {
	_, url := start(t, "rum")
	ctx := context.Background()
	c := rum.NewFromConfig(awstest.Config(t, url))

	cr, err := c.CreateAppMonitor(ctx, &rum.CreateAppMonitorInput{Name: aws.String("web"), Domain: aws.String("example.com"), Tags: map[string]string{"env": "dev"}})
	if err != nil || aws.ToString(cr.Id) == "" {
		t.Fatalf("create: %v %+v", err, cr)
	}
	if _, err := c.CreateAppMonitor(ctx, &rum.CreateAppMonitorInput{Name: aws.String("web"), Domain: aws.String("example.com")}); err == nil {
		t.Fatal("a second monitor with the same name")
	}
	g, err := c.GetAppMonitor(ctx, &rum.GetAppMonitorInput{Name: aws.String("web")})
	if err != nil {
		t.Fatal(err)
	}
	m := g.AppMonitor
	if aws.ToString(m.Name) != "web" || aws.ToString(m.Domain) != "example.com" || aws.ToString(m.Id) != aws.ToString(cr.Id) || m.State != types.StateEnum("CREATED") ||
		m.Tags["env"] != "dev" || aws.ToString(m.Created) == "" {
		t.Fatalf("monitor: %+v", m)
	}
	if _, err := c.UpdateAppMonitor(ctx, &rum.UpdateAppMonitorInput{Name: aws.String("web"), Domain: aws.String("example.org"), AppMonitorConfiguration: &types.AppMonitorConfiguration{SessionSampleRate: 0.5}}); err != nil {
		t.Fatal(err)
	}
	g, _ = c.GetAppMonitor(ctx, &rum.GetAppMonitorInput{Name: aws.String("web")})
	if aws.ToString(g.AppMonitor.Domain) != "example.org" || g.AppMonitor.AppMonitorConfiguration == nil || g.AppMonitor.AppMonitorConfiguration.SessionSampleRate != 0.5 {
		t.Fatalf("updated: %+v", g.AppMonitor)
	}
	l, err := c.ListAppMonitors(ctx, &rum.ListAppMonitorsInput{})
	if err != nil || len(l.AppMonitorSummaries) != 1 || aws.ToString(l.AppMonitorSummaries[0].Name) != "web" {
		t.Fatalf("list: %v %+v", err, l)
	}
	arn := "arn:aws:rum:us-east-1:000000000000:appmonitor/web"
	if _, err := c.TagResource(ctx, &rum.TagResourceInput{ResourceArn: aws.String(arn), Tags: map[string]string{"a": "b"}}); err != nil {
		t.Fatal(err)
	}
	tg, err := c.ListTagsForResource(ctx, &rum.ListTagsForResourceInput{ResourceArn: aws.String(arn)})
	if err != nil || tg.Tags["a"] != "b" || tg.Tags["env"] != "dev" {
		t.Fatalf("tags: %v %+v", err, tg)
	}
	if _, err := c.UntagResource(ctx, &rum.UntagResourceInput{ResourceArn: aws.String(arn), TagKeys: []string{"env"}}); err != nil {
		t.Fatal(err)
	}
	if tg, _ = c.ListTagsForResource(ctx, &rum.ListTagsForResourceInput{ResourceArn: aws.String(arn)}); len(tg.Tags) != 1 {
		t.Fatalf("tags after untag: %+v", tg.Tags)
	}
	if _, err := c.DeleteAppMonitor(ctx, &rum.DeleteAppMonitorInput{Name: aws.String("web")}); err != nil {
		t.Fatal(err)
	}
	var nf *types.ResourceNotFoundException
	if _, err = c.GetAppMonitor(ctx, &rum.GetAppMonitorInput{Name: aws.String("web")}); !errors.As(err, &nf) {
		t.Fatalf("not found: %T %v", err, err)
	}
}

func TestRUMPolicyAndMetrics(t *testing.T) {
	_, url := start(t, "rum")
	ctx := context.Background()
	c := rum.NewFromConfig(awstest.Config(t, url))
	if _, err := c.CreateAppMonitor(ctx, &rum.CreateAppMonitorInput{Name: aws.String("m"), Domain: aws.String("example.com")}); err != nil {
		t.Fatal(err)
	}
	var bad *types.ValidationException
	if _, err := c.CreateAppMonitor(ctx, &rum.CreateAppMonitorInput{Name: aws.String("x"), Domain: aws.String("http://example.com")}); !errors.As(err, &bad) {
		t.Fatalf("bad domain: %T %v", err, err)
	}
	doc := `{ "Version": "2012-10-17", "Statement": [] }`
	p1, err := c.PutResourcePolicy(ctx, &rum.PutResourcePolicyInput{Name: aws.String("m"), PolicyDocument: aws.String(doc)})
	if err != nil || aws.ToString(p1.PolicyDocument) != `{"Version":"2012-10-17","Statement":[]}` || aws.ToString(p1.PolicyRevisionId) != "1" {
		t.Fatalf("put policy: %v %+v", err, p1)
	}
	var stale *types.InvalidPolicyRevisionIdException
	if _, err := c.PutResourcePolicy(ctx, &rum.PutResourcePolicyInput{Name: aws.String("m"), PolicyDocument: aws.String(doc), PolicyRevisionId: aws.String("9")}); !errors.As(err, &stale) {
		t.Fatalf("stale revision: %T %v", err, err)
	}
	if _, err := c.DeleteResourcePolicy(ctx, &rum.DeleteResourcePolicyInput{Name: aws.String("m")}); err != nil {
		t.Fatal(err)
	}
	var none *types.PolicyNotFoundException
	if _, err := c.GetResourcePolicy(ctx, &rum.GetResourcePolicyInput{Name: aws.String("m")}); !errors.As(err, &none) {
		t.Fatalf("policy after delete: %T %v", err, err)
	}

	if _, err := c.PutRumMetricsDestination(ctx, &rum.PutRumMetricsDestinationInput{AppMonitorName: aws.String("m"), Destination: types.MetricDestinationCloudWatch}); err != nil {
		t.Fatal(err)
	}
	def := types.MetricDefinitionRequest{Name: aws.String("Custom"), Namespace: aws.String("My/Ns"), EventPattern: aws.String(`{"event_type":["x"]}`)}
	in := &rum.BatchCreateRumMetricDefinitionsInput{AppMonitorName: aws.String("m"), Destination: types.MetricDestinationCloudWatch, MetricDefinitions: []types.MetricDefinitionRequest{def}}
	if o, err := c.BatchCreateRumMetricDefinitions(ctx, in); err != nil || len(o.Errors) != 0 {
		t.Fatalf("create: %v %+v", err, o)
	}
	if o, err := c.BatchCreateRumMetricDefinitions(ctx, in); err != nil || len(o.Errors) != 1 || aws.ToString(o.Errors[0].ErrorCode) != "ConflictException" {
		t.Fatalf("duplicate: %v %+v", err, o)
	}
	g, err := c.BatchGetRumMetricDefinitions(ctx, &rum.BatchGetRumMetricDefinitionsInput{AppMonitorName: aws.String("m"), Destination: types.MetricDestinationCloudWatch})
	if err != nil || len(g.MetricDefinitions) != 1 || aws.ToString(g.MetricDefinitions[0].MetricDefinitionId) == "" {
		t.Fatalf("get: %v %+v", err, g)
	}
	// A custom metric may not use the reserved AWS/RUM namespace.
	in.MetricDefinitions = []types.MetricDefinitionRequest{{Name: aws.String("Bad"), EventPattern: def.EventPattern}}
	if _, err := c.BatchCreateRumMetricDefinitions(ctx, in); !errors.As(err, &bad) {
		t.Fatalf("reserved namespace: %T %v", err, err)
	}
}
