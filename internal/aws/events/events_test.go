package events_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/eventbridge"
	"github.com/aws/aws-sdk-go-v2/service/eventbridge/types"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/aws-sdk-go-v2/service/sfn"
	"github.com/aws/aws-sdk-go-v2/service/sqs"
	"github.com/aws/smithy-go"
	"github.com/nrndev/pogi/internal/aws/events"
	s3svc "github.com/nrndev/pogi/internal/aws/s3"
	sqssvc "github.com/nrndev/pogi/internal/aws/sqs"
	sfnsvc "github.com/nrndev/pogi/internal/aws/stepfunctions"
	"github.com/nrndev/pogi/internal/awstest"
	"github.com/nrndev/pogi/internal/core"
)

var ctx = context.Background()

const defaultBus = "arn:aws:events:us-east-1:000000000000:event-bus/default"

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

type env struct {
	hub *core.Hub
	svc *events.Service
	eb  *eventbridge.Client
	sq  *sqs.Client
}

func setup(t *testing.T) *env {
	e := &env{}
	h, url := core.ServeTest(t, func(h *core.Hub) core.Service { e.svc = events.New(h); return e.svc },
		func(h *core.Hub) core.Service { return sqssvc.New(h) })
	cfg := awstest.Config(t, url)
	e.hub, e.eb, e.sq = h, eventbridge.NewFromConfig(cfg), sqs.NewFromConfig(cfg)
	return e
}

// queue creates a queue and returns its URL and ARN.
func (e *env) queue(name string) (string, string) {
	q := must(e.sq.CreateQueue(ctx, &sqs.CreateQueueInput{QueueName: aws.String(name)}))
	return *q.QueueUrl, "arn:aws:sqs:us-east-1:000000000000:" + name
}

// bodies receives what arrived in a queue since the last call.
func (e *env) bodies(url string) []string {
	r := must(e.sq.ReceiveMessage(ctx, &sqs.ReceiveMessageInput{QueueUrl: aws.String(url), MaxNumberOfMessages: 10}))
	var out []string
	for _, m := range r.Messages {
		out = append(out, *m.Body)
	}
	return out
}

func (e *env) rule(name, pattern string, targets ...types.Target) {
	must(e.eb.PutRule(ctx, &eventbridge.PutRuleInput{Name: aws.String(name), EventPattern: aws.String(pattern)}))
	must(e.eb.PutTargets(ctx, &eventbridge.PutTargetsInput{Rule: aws.String(name), Targets: targets}))
}

func (e *env) put(entries ...types.PutEventsRequestEntry) *eventbridge.PutEventsOutput {
	return must(e.eb.PutEvents(ctx, &eventbridge.PutEventsInput{Entries: entries}))
}

func entry(source, detail string) types.PutEventsRequestEntry {
	return types.PutEventsRequestEntry{Source: aws.String(source), DetailType: aws.String("Test"), Detail: aws.String(detail)}
}

func target(id, arn string) types.Target {
	t := types.Target{Id: aws.String(id), Arn: aws.String(arn)}
	if strings.Contains(arn, ":event-bus/") { // AWS wants a role on a bus target
		t.RoleArn = aws.String("arn:aws:iam::000000000000:role/fwd")
	}
	return t
}

func code(err error) string {
	var ae smithy.APIError
	if errors.As(err, &ae) {
		return ae.ErrorCode()
	}
	return ""
}

func TestRuleDeliversMatchingEvents(t *testing.T) {
	e := setup(t)
	url, arn := e.queue("orders")
	e.rule("big", `{"source":["shop"],"detail":{"total":[{"numeric":[">",100]}]}}`, target("q", arn))
	big := entry("shop", `{"total": 150}`)
	big.Resources = []string{"order/1"}
	out := e.put(big, entry("shop", `{"total": 5}`), entry("shop", `{not json`))
	if out.FailedEntryCount != 1 || out.Entries[0].EventId == nil || *out.Entries[2].ErrorCode != "MalformedDetail" {
		t.Fatalf("PutEvents = %+v", out.Entries)
	}
	got := e.bodies(url)
	if len(got) != 1 || !strings.HasPrefix(got[0], `{"version":"0","id":"`+*out.Entries[0].EventId+`","detail-type":"Test","source":"shop",`) {
		t.Fatalf("delivered %q", got)
	}
	var ev struct {
		Account, Region, Time string
		Resources             []string
		Detail                struct{ Total int }
	}
	json.Unmarshal([]byte(got[0]), &ev)
	if _, err := time.Parse(time.RFC3339, ev.Time); err != nil || ev.Account != "000000000000" || ev.Region != "us-east-1" ||
		ev.Detail.Total != 150 || len(ev.Resources) != 1 {
		t.Fatalf("envelope = %s", got[0])
	}

	_, err := e.eb.DeleteRule(ctx, &eventbridge.DeleteRuleInput{Name: aws.String("big")})
	if code(err) != "ValidationException" {
		t.Fatalf("deleting a rule with targets: %v", err)
	}
	names := must(e.eb.ListRuleNamesByTarget(ctx, &eventbridge.ListRuleNamesByTargetInput{TargetArn: aws.String(arn)}))
	if len(names.RuleNames) != 1 || names.RuleNames[0] != "big" {
		t.Fatalf("rule names = %v", names.RuleNames)
	}
	must(e.eb.DisableRule(ctx, &eventbridge.DisableRuleInput{Name: aws.String("big")}))
	e.put(big)
	if got := e.bodies(url); len(got) != 0 {
		t.Fatalf("disabled rule delivered %q", got)
	}
	must(e.eb.RemoveTargets(ctx, &eventbridge.RemoveTargetsInput{Rule: aws.String("big"), Ids: []string{"q"}}))
	must(e.eb.DeleteRule(ctx, &eventbridge.DeleteRuleInput{Name: aws.String("big")}))
	var nf *types.ResourceNotFoundException
	if _, err := e.eb.DescribeRule(ctx, &eventbridge.DescribeRuleInput{Name: aws.String("big")}); !errors.As(err, &nf) {
		t.Fatalf("describe deleted rule: %v", err)
	}
}

func TestInputTransformation(t *testing.T) {
	e := setup(t)
	pathURL, pathARN := e.queue("path")
	tplURL, tplARN := e.queue("tpl")
	constURL, constARN := e.queue("const")
	tpl := target("tpl", tplARN)
	tpl.InputTransformer = &types.InputTransformer{
		InputPathsMap: map[string]string{"id": "$.detail.order.id", "first": "$.detail.order.items[0]", "src": "$.source", "order": "$.detail.order"},
		InputTemplate: aws.String(`{"id": <id>, "msg": "order <id> from <src>, first item <first>", "order": <order>, "rule": <aws.events.rule-name>}`),
	}
	path, fixed := target("path", pathARN), target("const", constARN)
	path.InputPath, fixed.Input = aws.String("$.detail.order"), aws.String(`{"fixed":true}`)
	e.rule("orders", `{"source":["shop"]}`, path, tpl, fixed)
	e.put(entry("shop", `{"order": {"id": "o-1", "items": [7, 8]}}`))
	for url, want := range map[string]string{
		pathURL:  `{"id":"o-1","items":[7,8]}`,
		tplURL:   `{"id": "o-1", "msg": "order o-1 from shop, first item 7", "order": {"id":"o-1","items":[7,8]}, "rule": "orders"}`,
		constURL: `{"fixed":true}`,
	} {
		if got := e.bodies(url); len(got) != 1 || got[0] != want {
			t.Errorf("got %q\nwant %q", got, want)
		}
	}
	ts := must(e.eb.ListTargetsByRule(ctx, &eventbridge.ListTargetsByRuleInput{Rule: aws.String("orders")}))
	if len(ts.Targets) != 3 || ts.Targets[2].InputTransformer.InputPathsMap["first"] != "$.detail.order.items[0]" {
		t.Fatalf("targets = %+v", ts.Targets)
	}
}

func TestBusesPatternsAndPermissions(t *testing.T) {
	e := setup(t)
	url, arn := e.queue("audit")
	bus := must(e.eb.CreateEventBus(ctx, &eventbridge.CreateEventBusInput{Name: aws.String("audit"),
		Tags: []types.Tag{{Key: aws.String("team"), Value: aws.String("ops")}}}))
	var dup *types.ResourceAlreadyExistsException
	if _, err := e.eb.CreateEventBus(ctx, &eventbridge.CreateEventBusInput{Name: aws.String("audit")}); !errors.As(err, &dup) {
		t.Fatalf("duplicate bus: %v", err)
	}
	d := must(e.eb.DescribeEventBus(ctx, &eventbridge.DescribeEventBusInput{Name: aws.String("audit")}))
	if *d.Arn != "arn:aws:events:us-east-1:000000000000:event-bus/audit" || *d.Arn != *bus.EventBusArn || *d.Name != "audit" {
		t.Fatalf("describe = %+v", d)
	}
	if l := must(e.eb.ListEventBuses(ctx, &eventbridge.ListEventBusesInput{})); len(l.EventBuses) != 2 {
		t.Fatalf("buses = %d", len(l.EventBuses))
	}

	// The default bus forwards app.billing to the audit bus, whose rule takes every app.* event.
	must(e.eb.PutRule(ctx, &eventbridge.PutRuleInput{Name: aws.String("apps"), EventBusName: bus.EventBusArn, EventPattern: aws.String(`{"source":[{"prefix":"app."}]}`)}))
	must(e.eb.PutTargets(ctx, &eventbridge.PutTargetsInput{Rule: aws.String("apps"), EventBusName: aws.String("audit"), Targets: []types.Target{target("q", arn)}}))
	e.rule("to-audit", `{"source":["app.billing"]}`, types.Target{Id: aws.String("bus"), Arn: bus.EventBusArn, RoleArn: aws.String("arn:aws:iam::000000000000:role/fwd")})
	onAudit := entry("app.users", `{}`)
	onAudit.EventBusName = aws.String("audit")
	e.put(entry("app.billing", `{}`), onAudit, entry("app.other", `{}`))
	if got := e.bodies(url); len(got) != 2 {
		t.Fatalf("audit queue got %q", got)
	}

	for n, want := range map[string]bool{"10": true, "9": false} {
		ev := `{"id":"1","source":"x","detail-type":"y","account":"000000000000","region":"us-east-1","time":"2026-01-01T00:00:00Z","resources":[],"detail":{"n":` + n + `}}`
		r := must(e.eb.TestEventPattern(ctx, &eventbridge.TestEventPatternInput{EventPattern: aws.String(`{"detail":{"n":[{"numeric":[">=",10]}]}}`), Event: aws.String(ev)}))
		if r.Result != want {
			t.Errorf("TestEventPattern with n=%s = %v", n, r.Result)
		}
	}
	var badPattern *types.InvalidEventPatternException
	if _, err := e.eb.PutRule(ctx, &eventbridge.PutRuleInput{Name: aws.String("bad"), EventPattern: aws.String(`{"source":"not-a-list"}`)}); !errors.As(err, &badPattern) {
		t.Fatalf("invalid pattern: %v", err)
	}
	if _, err := e.eb.PutRule(ctx, &eventbridge.PutRuleInput{Name: aws.String("tick"), EventBusName: aws.String("audit"), ScheduleExpression: aws.String("rate(5 minutes)")}); code(err) != "ValidationException" {
		t.Fatalf("schedule on a custom bus: %v", err)
	}
	if _, err := e.eb.DeleteEventBus(ctx, &eventbridge.DeleteEventBusInput{Name: aws.String("default")}); code(err) != "ValidationException" {
		t.Fatalf("delete default bus: %v", err)
	}

	tags := must(e.eb.ListTagsForResource(ctx, &eventbridge.ListTagsForResourceInput{ResourceARN: bus.EventBusArn}))
	if len(tags.Tags) != 1 || *tags.Tags[0].Value != "ops" {
		t.Fatalf("tags = %+v", tags.Tags)
	}
	must(e.eb.PutPermission(ctx, &eventbridge.PutPermissionInput{EventBusName: aws.String("audit"), Action: aws.String("events:PutEvents"),
		Principal: aws.String("111122223333"), StatementId: aws.String("partner")}))
	if d := must(e.eb.DescribeEventBus(ctx, &eventbridge.DescribeEventBusInput{Name: aws.String("audit")})); !strings.Contains(aws.ToString(d.Policy), `"Sid":"partner"`) {
		t.Fatalf("policy = %v", aws.ToString(d.Policy))
	}
	must(e.eb.RemovePermission(ctx, &eventbridge.RemovePermissionInput{EventBusName: aws.String("audit"), StatementId: aws.String("partner")}))
	if d := must(e.eb.DescribeEventBus(ctx, &eventbridge.DescribeEventBusInput{Name: aws.String("audit")})); d.Policy != nil {
		t.Fatalf("policy after removal = %v", *d.Policy)
	}
}

func TestArchiveAndReplay(t *testing.T) {
	e := setup(t)
	url, arn := e.queue("orders")
	e.rule("orders", `{"source":["shop"]}`, target("q", arn))
	a := must(e.eb.CreateArchive(ctx, &eventbridge.CreateArchiveInput{ArchiveName: aws.String("shop"),
		EventSourceArn: aws.String(defaultBus), EventPattern: aws.String(`{"source":["shop"]}`)}))
	start := time.Now().Add(-time.Minute)
	e.put(entry("shop", `{"n":1}`), entry("elsewhere", `{"n":2}`))
	if got := e.bodies(url); len(got) != 1 {
		t.Fatalf("live delivery = %q", got)
	}
	if d := must(e.eb.DescribeArchive(ctx, &eventbridge.DescribeArchiveInput{ArchiveName: aws.String("shop")})); d.EventCount != 1 || d.State != types.ArchiveStateEnabled {
		t.Fatalf("archive = %+v", d)
	}
	must(e.eb.StartReplay(ctx, &eventbridge.StartReplayInput{ReplayName: aws.String("again"), EventSourceArn: a.ArchiveArn,
		EventStartTime: aws.Time(start), EventEndTime: aws.Time(time.Now().Add(time.Minute)), Destination: &types.ReplayDestination{Arn: aws.String(defaultBus)}}))
	if got := e.bodies(url); len(got) != 1 || !strings.Contains(got[0], `"detail":{"n":1},"replay-name":"again"`) {
		t.Fatalf("replayed = %q", got)
	}
	if r := must(e.eb.DescribeReplay(ctx, &eventbridge.DescribeReplayInput{ReplayName: aws.String("again")})); r.State != types.ReplayStateCompleted {
		t.Fatalf("replay = %+v", r)
	}
	var ill *types.IllegalStatusException
	if _, err := e.eb.CancelReplay(ctx, &eventbridge.CancelReplayInput{ReplayName: aws.String("again")}); !errors.As(err, &ill) {
		t.Fatalf("cancel finished replay: %v", err)
	}
	if d := must(e.eb.DescribeArchive(ctx, &eventbridge.DescribeArchiveInput{ArchiveName: aws.String("shop")})); d.EventCount != 1 {
		t.Fatalf("replayed events were archived again: %d", d.EventCount)
	}
}

func TestScheduledRule(t *testing.T) {
	e := setup(t)
	url, arn := e.queue("ticks")
	must(e.eb.PutRule(ctx, &eventbridge.PutRuleInput{Name: aws.String("every5"), ScheduleExpression: aws.String("rate(5 minutes)")}))
	must(e.eb.PutTargets(ctx, &eventbridge.PutTargetsInput{Rule: aws.String("every5"), Targets: []types.Target{target("q", arn)}}))
	now := time.Now()
	e.svc.Tick(now.Add(4 * time.Minute))
	if got := e.bodies(url); len(got) != 0 {
		t.Fatalf("fired early: %q", got)
	}
	e.svc.Tick(now.Add(6 * time.Minute))
	got := e.bodies(url)
	if len(got) != 1 || !strings.Contains(got[0], `"detail-type":"Scheduled Event","source":"aws.events"`) ||
		!strings.Contains(got[0], `"resources":["arn:aws:events:us-east-1:000000000000:rule/every5"],"detail":{}`) {
		t.Fatalf("scheduled event = %q", got)
	}
	e.svc.Tick(now.Add(6 * time.Minute))
	e.svc.Tick(now.Add(11 * time.Minute))
	if got := e.bodies(url); len(got) != 1 {
		t.Fatalf("second period delivered %d", len(got))
	}
	if _, err := e.eb.PutRule(ctx, &eventbridge.PutRuleInput{Name: aws.String("bad"), ScheduleExpression: aws.String("rate(5 minute)")}); code(err) != "ValidationException" {
		t.Fatalf("bad schedule: %v", err)
	}
}

// Rules survive a snapshot (patterns are recompiled lazily); the console can publish and inspect.
func TestPersistenceAndConsole(t *testing.T) {
	e := setup(t)
	url, arn := e.queue("kept")
	tgt := target("q", arn)
	tgt.RetryPolicy = &types.RetryPolicy{MaximumRetryAttempts: aws.Int32(3)}
	e.rule("kept", `{"source":["console"]}`, tgt)
	snap := must(e.svc.Save())
	e.svc.Reset()
	if err := e.svc.Load(snap); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.PutEvent("000000000000", "us-east-1", "default", "console", "Manual", `{"ok":true}`); err != nil {
		t.Fatal(err)
	}
	if got := e.bodies(url); len(got) != 1 || !strings.Contains(got[0], `"detail-type":"Manual"`) {
		t.Fatalf("after load delivered %q", got)
	}
	ts := must(e.eb.ListTargetsByRule(ctx, &eventbridge.ListTargetsByRuleInput{Rule: aws.String("kept")}))
	if len(ts.Targets) != 1 || ts.Targets[0].RetryPolicy == nil || *ts.Targets[0].RetryPolicy.MaximumRetryAttempts != 3 {
		t.Fatalf("targets after load = %+v", ts.Targets)
	}
	tables := e.svc.Resources()
	if len(tables) != 2 || len(tables[1].Rows) != 1 || tables[1].Rows[0][0] != "kept" || e.svc.Inspect("Rules", "kept") == nil {
		t.Fatalf("console tables = %+v", tables)
	}
}

// S3 (and Scheduler) publish through the hub with Source and DetailType set.
func TestEventsFromOtherServices(t *testing.T) {
	e := setup(t)
	url, arn := e.queue("uploads")
	e.rule("uploads", `{"source":["aws.s3"],"detail-type":["Object Created"],"detail":{"bucket":{"name":["photos"]}}}`, target("q", arn))
	err := e.hub.Deliver(defaultBus, &core.Message{Source: "aws.s3", DetailType: "Object Created",
		Body: `{"bucket":{"name":"photos"},"object":{"key":"cat.jpg"}}`, Resources: []string{"arn:aws:s3:::photos"}})
	if err != nil {
		t.Fatal(err)
	}
	if got := e.bodies(url); len(got) != 1 || !strings.Contains(got[0], `"resources":["arn:aws:s3:::photos"],"detail":{"bucket":{"name":"photos"},"object":{"key":"cat.jpg"}}`) {
		t.Fatalf("delivered %q", got)
	}
}

func TestAPIDestination(t *testing.T) {
	e := setup(t)
	type call struct{ method, key, body string }
	calls := make(chan call, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		calls <- call{r.Method, r.Header.Get("X-Api-Key"), string(b)}
	}))
	defer srv.Close()
	conn := must(e.eb.CreateConnection(ctx, &eventbridge.CreateConnectionInput{Name: aws.String("hook"), AuthorizationType: types.ConnectionAuthorizationTypeApiKey,
		AuthParameters: &types.CreateConnectionAuthRequestParameters{ApiKeyAuthParameters: &types.CreateConnectionApiKeyAuthRequestParameters{
			ApiKeyName: aws.String("X-Api-Key"), ApiKeyValue: aws.String("s3cret")}}}))
	if dc := must(e.eb.DescribeConnection(ctx, &eventbridge.DescribeConnectionInput{Name: aws.String("hook")})); dc.ConnectionState != types.ConnectionStateAuthorized ||
		*dc.AuthParameters.ApiKeyAuthParameters.ApiKeyName != "X-Api-Key" {
		t.Fatalf("connection = %+v", dc)
	}
	dest := must(e.eb.CreateApiDestination(ctx, &eventbridge.CreateApiDestinationInput{Name: aws.String("hook"), ConnectionArn: conn.ConnectionArn,
		InvocationEndpoint: aws.String(srv.URL + "/hook"), HttpMethod: types.ApiDestinationHttpMethodPut}))
	api := target("api", *dest.ApiDestinationArn)
	api.Input = aws.String(`{"ping":1}`)
	e.rule("hook", `{"source":["shop"]}`, api)
	e.put(entry("shop", `{}`))
	select {
	case c := <-calls:
		if c != (call{"PUT", "s3cret", `{"ping":1}`}) {
			t.Fatalf("call = %+v", c)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("API destination was not called")
	}
}

func TestParseSchedule(t *testing.T) {
	at := func(s string) time.Time { v, _ := time.Parse(time.RFC3339, s); return v }
	ny, _ := time.LoadLocation("America/New_York")
	for _, c := range []struct {
		expr  string
		after time.Time
		want  string // UTC, "" for never
	}{
		{"rate(5 minutes)", at("2026-10-11T10:00:00Z"), "2026-10-11T10:05:00Z"},
		{"rate(1 day)", at("2026-10-11T10:00:00Z"), "2026-10-12T10:00:00Z"},
		{"cron(0 12 * * ? *)", at("2026-10-11T13:00:00Z"), "2026-10-12T12:00:00Z"},
		{"cron(0/15 * * * ? *)", at("2026-10-11T10:07:00Z"), "2026-10-11T10:15:00Z"},
		{"cron(0 18 ? * MON-FRI *)", at("2026-10-09T19:00:00Z"), "2026-10-12T18:00:00Z"}, // Friday evening → Monday
		{"cron(0 0 L * ? *)", at("2026-02-10T00:00:00Z"), "2026-02-28T00:00:00Z"},
		{"cron(30 9 1 jan,JUL ? 2027)", at("2026-10-11T00:00:00Z"), "2027-01-01T09:30:00Z"},
		{"cron(0 9 * * ? *)", time.Date(2026, 10, 11, 10, 0, 0, 0, ny), "2026-10-12T13:00:00Z"}, // in the caller's zone
		{"cron(30 2 * * ? *)", time.Date(2026, 3, 7, 3, 0, 0, 0, ny), "2026-03-09T06:30:00Z"},   // 02:30 does not exist on 8 March
		{"cron(0 0 1 1 ? 1999)", at("2026-01-01T00:00:00Z"), ""},
		{"at(2026-10-12T08:00:00)", at("2026-10-11T00:00:00Z"), "2026-10-12T08:00:00Z"},
		{"at(2026-10-12T08:00:00)", at("2026-10-13T00:00:00Z"), ""},
	} {
		s, err := events.ParseSchedule(c.expr)
		if err != nil {
			t.Errorf("%s: %v", c.expr, err)
			continue
		}
		got := ""
		if n := s.Next(c.after); !n.IsZero() {
			got = n.UTC().Format(time.RFC3339)
		}
		if got != c.want {
			t.Errorf("%s after %v = %q, want %q", c.expr, c.after, got, c.want)
		}
	}
	for _, bad := range []string{"rate(5 minute)", "rate(1 minutes)", "rate(0 minutes)", "rate(2 weeks)", "cron(0 12 * * * *)",
		"cron(0 12 ? * ? *)", "cron(0 12 ? * 2#9 *)", "cron(60 * * * ? *)", "cron(0 12 * *)", "at(2026-10-12)", "every(5 minutes)"} {
		if _, err := events.ParseSchedule(bad); err == nil {
			t.Errorf("%s should not parse", bad)
		}
	}
}

// PutTargets refuses what AWS refuses before it stores anything: the whole batch is rejected.
func TestPutTargetsRefusals(t *testing.T) {
	e := setup(t)
	_, qarn := e.queue("tq")
	must(e.eb.PutRule(ctx, &eventbridge.PutRuleInput{Name: aws.String("r"), EventPattern: aws.String(`{"source":["x"]}`)}))
	put := func(ts ...types.Target) error {
		_, err := e.eb.PutTargets(ctx, &eventbridge.PutTargetsInput{Rule: aws.String("r"), Targets: ts})
		return err
	}
	ok := types.Target{Id: aws.String("ok"), Arn: aws.String(qarn)}
	for name, c := range map[string]struct {
		targets []types.Target
		want    string
	}{
		"duplicate id":      {[]types.Target{ok, ok}, "More than one target with Id 'ok' is provided."},
		"bad arn":           {[]types.Target{ok, {Id: aws.String("b"), Arn: aws.String("nope")}}, "Parameter nope is not valid. Reason: Provided Arn is not in correct format."},
		"ecs params on sqs": {[]types.Target{{Id: aws.String("b"), Arn: aws.String(qarn), EcsParameters: &types.EcsParameters{TaskDefinitionArn: aws.String("arn:aws:ecs:us-east-1:000000000000:task-definition/t:1")}}}, "Parameter(s) EcsParameters not supported for target: b."},
		"role needed":       {[]types.Target{{Id: aws.String("b"), Arn: aws.String("arn:aws:states:us-east-1:000000000000:stateMachine:m")}}, "RoleArn is required for target arn:aws:states:us-east-1:000000000000:stateMachine:m."},
	} {
		err := put(c.targets...)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want %q", name, err, c.want)
		}
	}
	if got := must(e.eb.ListTargetsByRule(ctx, &eventbridge.ListTargetsByRuleInput{Rule: aws.String("r")})); len(got.Targets) != 0 {
		t.Errorf("a refused batch stored %d targets", len(got.Targets))
	}
	// A rule holds five targets.
	for i := range 5 {
		must(e.eb.PutTargets(ctx, &eventbridge.PutTargetsInput{Rule: aws.String("r"), Targets: []types.Target{{Id: aws.String(string(rune('a' + i))), Arn: aws.String(qarn)}}}))
	}
	if err := put(types.Target{Id: aws.String("z"), Arn: aws.String(qarn)}); err == nil || !strings.Contains(err.Error(), "LimitExceededException") {
		t.Errorf("sixth target: %v", err)
	}
}

func TestPartnerSourcesAndEndpoints(t *testing.T) {
	e := setup(t)
	_, err := e.eb.CreatePartnerEventSource(ctx, &eventbridge.CreatePartnerEventSourceInput{Name: aws.String("aws.partner/acme.com/x"), Account: aws.String("000000000000")})
	if err == nil || !strings.Contains(err.Error(), "not whitelisted for the event source partner namespace aws.partner/acme.com") {
		t.Errorf("partner source: %v", err)
	}
	_, err = e.eb.DescribeEndpoint(ctx, &eventbridge.DescribeEndpointInput{Name: aws.String("nope")})
	if err == nil || !strings.Contains(err.Error(), "Endpoint nope does not exist in region") {
		t.Errorf("describe endpoint: %v", err)
	}
	if out := must(e.eb.ListEndpoints(ctx, &eventbridge.ListEndpointsInput{})); len(out.Endpoints) != 0 {
		t.Errorf("endpoints: %v", out.Endpoints)
	}
}

func TestCronSpecials(t *testing.T) {
	from := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for expr, want := range map[string]string{
		"cron(0 12 L * ? *)":      "2026-01-31 12:00",
		"cron(0 12 LW * ? *)":     "2026-01-30 12:00", // 31 Jan 2026 is a Saturday
		"cron(0 12 3W * ? *)":     "2026-01-02 12:00", // 3 Jan is a Saturday, so the Friday
		"cron(15 10 ? * 6L *)":    "2026-01-30 10:15", // last Friday
		"cron(0 12 ? * L *)":      "2026-01-03 12:00", // L alone: every Saturday, not only the month's last
		"cron(0 12 ? * 3#2 *)":    "2026-01-13 12:00", // second Tuesday
		"cron(0/30 20-2 ? * * *)": "2026-01-01 00:00", // the hour range wraps past midnight
	} {
		s, err := events.ParseSchedule(expr)
		if err != nil {
			t.Errorf("%s: %v", expr, err)
			continue
		}
		if got := s.Next(from.Add(-time.Minute)).Format("2006-01-02 15:04"); got != want {
			t.Errorf("%s: next %s, want %s", expr, got, want)
		}
	}
}

func TestForgedTokenAndReservedBusName(t *testing.T) {
	e := setup(t)
	_, err := e.eb.ListEventBuses(ctx, &eventbridge.ListEventBusesInput{NextToken: aws.String("not-issued")})
	if err == nil || !strings.Contains(err.Error(), "Parameter NextToken is not valid.") {
		t.Errorf("forged token: %v", err)
	}
	_, err = e.eb.CreateEventBus(ctx, &eventbridge.CreateEventBusInput{Name: aws.String("aws.mine")})
	if err == nil || !strings.Contains(err.Error(), "starting with 'aws.' is not valid") {
		t.Errorf("reserved name: %v", err)
	}
}

func TestArchiveManagedRuleAndBusDelete(t *testing.T) {
	e := setup(t)
	must(e.eb.CreateEventBus(ctx, &eventbridge.CreateEventBusInput{Name: aws.String("b1")}))
	bus := "arn:aws:events:us-east-1:000000000000:event-bus/b1"
	must(e.eb.CreateArchive(ctx, &eventbridge.CreateArchiveInput{ArchiveName: aws.String("ar"), EventSourceArn: aws.String(bus)}))
	_, err := e.eb.DisableRule(ctx, &eventbridge.DisableRuleInput{Name: aws.String("Events-Archive-ar"), EventBusName: aws.String("b1")})
	if err == nil || !strings.Contains(err.Error(), "Events-Archive-ar is a managed rule.") {
		t.Errorf("disable managed rule: %v", err)
	}
	_, err = e.eb.DeleteEventBus(ctx, &eventbridge.DeleteEventBusInput{Name: aws.String("b1")})
	if err == nil || !strings.Contains(err.Error(), "EventBus can't be deleted since it has rules.") {
		t.Errorf("delete bus with an archive: %v", err)
	}
	must(e.eb.DeleteArchive(ctx, &eventbridge.DeleteArchiveInput{ArchiveName: aws.String("ar")}))
	must(e.eb.DeleteEventBus(ctx, &eventbridge.DeleteEventBusInput{Name: aws.String("b1")}))
}

// A Standard Step Functions execution puts a status-change event on the default bus at its start and end.
func TestStepFunctionsStatusEvents(t *testing.T) {
	e := &env{}
	h, url := core.ServeTest(t, func(h *core.Hub) core.Service { e.svc = events.New(h); return e.svc },
		func(h *core.Hub) core.Service { return sqssvc.New(h) }, func(h *core.Hub) core.Service { return sfnsvc.New(h) })
	cfg := awstest.Config(t, url)
	e.hub, e.eb, e.sq = h, eventbridge.NewFromConfig(cfg), sqs.NewFromConfig(cfg)
	qurl, qarn := e.queue("states")
	e.rule("sfn", `{"source":["aws.states"],"detail":{"status":["SUCCEEDED"]}}`, target("q", qarn))
	sf := sfn.NewFromConfig(cfg)
	m := must(sf.CreateStateMachine(ctx, &sfn.CreateStateMachineInput{Name: aws.String("m"), RoleArn: aws.String("arn:aws:iam::000000000000:role/r"),
		Definition: aws.String(`{"StartAt":"P","States":{"P":{"Type":"Pass","End":true}}}`)}))
	ex := must(sf.StartExecution(ctx, &sfn.StartExecutionInput{StateMachineArn: m.StateMachineArn}))
	for i := 0; i < 50; i++ {
		if got := e.bodies(qurl); len(got) == 1 {
			if !strings.Contains(got[0], *ex.ExecutionArn) || !strings.Contains(got[0], `"status":"SUCCEEDED"`) {
				t.Fatalf("event = %s", got[0])
			}
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("no status-change event reached the queue")
}

// Tagging an object puts an "Object Tags Added" event on the default bus when the bucket sends events to EventBridge.
func TestS3TaggingEvent(t *testing.T) {
	e := &env{}
	h, url := core.ServeTest(t, func(h *core.Hub) core.Service { e.svc = events.New(h); return e.svc },
		func(h *core.Hub) core.Service { return sqssvc.New(h) }, func(h *core.Hub) core.Service { return s3svc.New(h) })
	cfg := awstest.Config(t, url)
	e.hub, e.eb, e.sq = h, eventbridge.NewFromConfig(cfg), sqs.NewFromConfig(cfg)
	s := s3.NewFromConfig(cfg, func(o *s3.Options) { o.UsePathStyle = true })
	qurl, qarn := e.queue("s3q")
	e.rule("s3", `{"source":["aws.s3"],"detail-type":["Object Tags Added"]}`, target("q", qarn))
	must(s.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: aws.String("tag-bucket")}))
	must(s.PutBucketNotificationConfiguration(ctx, &s3.PutBucketNotificationConfigurationInput{Bucket: aws.String("tag-bucket"),
		NotificationConfiguration: &s3types.NotificationConfiguration{EventBridgeConfiguration: &s3types.EventBridgeConfiguration{}}}))
	must(s.PutObject(ctx, &s3.PutObjectInput{Bucket: aws.String("tag-bucket"), Key: aws.String("k"), Body: strings.NewReader("x")}))
	must(s.PutObjectTagging(ctx, &s3.PutObjectTaggingInput{Bucket: aws.String("tag-bucket"), Key: aws.String("k"),
		Tagging: &s3types.Tagging{TagSet: []s3types.Tag{{Key: aws.String("a"), Value: aws.String("b")}}}}))
	if got := e.bodies(qurl); len(got) != 1 || !strings.Contains(got[0], `"detail-type":"Object Tags Added"`) {
		t.Fatalf("events = %q", got)
	}
}

// A deleted state machine goes away once its executions end, also when their status events are being delivered.
func TestStateMachineDeleteWithStatusEvents(t *testing.T) {
	e := &env{}
	h, url := core.ServeTest(t, func(h *core.Hub) core.Service { e.svc = events.New(h); return e.svc },
		func(h *core.Hub) core.Service { return sqssvc.New(h) }, func(h *core.Hub) core.Service { return sfnsvc.New(h) })
	cfg := awstest.Config(t, url)
	e.hub, e.eb, e.sq = h, eventbridge.NewFromConfig(cfg), sqs.NewFromConfig(cfg)
	_, qarn := e.queue("states")
	e.rule("sfn", `{"source":["aws.states"]}`, target("q", qarn))
	sf := sfn.NewFromConfig(cfg)
	m := must(sf.CreateStateMachine(ctx, &sfn.CreateStateMachineInput{Name: aws.String("m"), RoleArn: aws.String("arn:aws:iam::000000000000:role/r"),
		Definition: aws.String(`{"StartAt":"W","States":{"W":{"Type":"Wait","Seconds":1,"Next":"P"},"P":{"Type":"Pass","End":true}}}`)}))
	must(sf.StartExecution(ctx, &sfn.StartExecutionInput{StateMachineArn: m.StateMachineArn}))
	must(sf.DeleteStateMachine(ctx, &sfn.DeleteStateMachineInput{StateMachineArn: m.StateMachineArn}))
	for i := 0; i < 100; i++ {
		if _, err := sf.DescribeStateMachine(ctx, &sfn.DescribeStateMachineInput{StateMachineArn: m.StateMachineArn}); err != nil {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("the deleted state machine is still described after its execution ended")
}

// Inside a string, EventBridge writes an object with its quotes stripped; Pipes keeps the object's own JSON.
func TestRenderObjectInString(t *testing.T) {
	lookup := func(string) (json.RawMessage, bool) { return json.RawMessage(`{"key":"value"}`), true }
	if got := events.Render(`{"a": "x <o>"}`, true, lookup); got != `{"a": "x {key:value}"}` {
		t.Fatalf("EventBridge: %s", got)
	}
	if got := events.Render(`{"a": "x <o>"}`, false, lookup); got != `{"a": "x {"key":"value"}"}` {
		t.Fatalf("Pipes: %s", got)
	}
}
