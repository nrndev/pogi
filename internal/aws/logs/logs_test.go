package logs_test

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatch"
	cwtypes "github.com/aws/aws-sdk-go-v2/service/cloudwatch/types"
	cwl "github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs/types"
	"github.com/aws/aws-sdk-go-v2/service/lambda"
	lambdatypes "github.com/aws/aws-sdk-go-v2/service/lambda/types"
	"github.com/aws/smithy-go/middleware"
	smithyhttp "github.com/aws/smithy-go/transport/http"
	cwsvc "github.com/nrndev/pogi/internal/aws/cloudwatch"
	lambdasvc "github.com/nrndev/pogi/internal/aws/lambda"
	logssvc "github.com/nrndev/pogi/internal/aws/logs"
	"github.com/nrndev/pogi/internal/awstest"
	"github.com/nrndev/pogi/internal/core"
)

var ctx = context.Background()

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func setup(t *testing.T) (*cwl.Client, *logssvc.Service) {
	var svc *logssvc.Service
	_, url := core.ServeTest(t, func(h *core.Hub) core.Service { svc = logssvc.New(h); return svc })
	return cwl.NewFromConfig(awstest.Config(t, url)), svc
}

func put(c *cwl.Client, group, stream string, ts int64, msgs ...string) *cwl.PutLogEventsOutput {
	var evs []types.InputLogEvent
	for i, m := range msgs {
		evs = append(evs, types.InputLogEvent{Timestamp: aws.Int64(ts + int64(i)), Message: aws.String(m)})
	}
	return must(c.PutLogEvents(ctx, &cwl.PutLogEventsInput{LogGroupName: aws.String(group), LogStreamName: aws.String(stream), LogEvents: evs}))
}

func messages[T any](evs []T, msg func(T) *string) string {
	var out []string
	for _, e := range evs {
		out = append(out, aws.ToString(msg(e)))
	}
	return strings.Join(out, ",")
}

func TestGroupsStreamsAndEvents(t *testing.T) {
	c, svc := setup(t)
	must(c.CreateLogGroup(ctx, &cwl.CreateLogGroupInput{LogGroupName: aws.String("/app/api"), Tags: map[string]string{"team": "web"}}))
	must(c.CreateLogGroup(ctx, &cwl.CreateLogGroupInput{LogGroupName: aws.String("/app/worker")}))
	must(c.CreateLogGroup(ctx, &cwl.CreateLogGroupInput{LogGroupName: aws.String("other")}))
	var exists *types.ResourceAlreadyExistsException
	if _, err := c.CreateLogGroup(ctx, &cwl.CreateLogGroupInput{LogGroupName: aws.String("/app/api")}); !errors.As(err, &exists) {
		t.Fatalf("want ResourceAlreadyExistsException, got %v", err)
	}
	prefixed := must(c.DescribeLogGroups(ctx, &cwl.DescribeLogGroupsInput{LogGroupNamePrefix: aws.String("/app"), Limit: aws.Int32(1)}))
	if len(prefixed.LogGroups) != 1 || prefixed.NextToken == nil || aws.ToString(prefixed.LogGroups[0].LogGroupName) != "/app/api" ||
		aws.ToString(prefixed.LogGroups[0].Arn) != "arn:aws:logs:us-east-1:000000000000:log-group:/app/api:*" ||
		aws.ToString(prefixed.LogGroups[0].LogGroupArn) != "arn:aws:logs:us-east-1:000000000000:log-group:/app/api" ||
		aws.ToInt64(prefixed.LogGroups[0].CreationTime) < 1e12 || prefixed.LogGroups[0].LogGroupClass != types.LogGroupClassStandard {
		t.Fatalf("describe groups = %+v", prefixed.LogGroups)
	}
	rest := must(c.DescribeLogGroups(ctx, &cwl.DescribeLogGroupsInput{LogGroupNamePrefix: aws.String("/app"), NextToken: prefixed.NextToken}))
	if len(rest.LogGroups) != 1 || aws.ToString(rest.LogGroups[0].LogGroupName) != "/app/worker" || rest.NextToken != nil {
		t.Fatalf("second page = %+v", rest.LogGroups)
	}
	if p := must(c.DescribeLogGroups(ctx, &cwl.DescribeLogGroupsInput{LogGroupNamePattern: aws.String("work")})); len(p.LogGroups) != 1 {
		t.Fatalf("pattern = %d groups", len(p.LogGroups))
	}

	must(c.CreateLogStream(ctx, &cwl.CreateLogStreamInput{LogGroupName: aws.String("/app/api"), LogStreamName: aws.String("a")}))
	must(c.CreateLogStream(ctx, &cwl.CreateLogStreamInput{LogGroupName: aws.String("/app/api"), LogStreamName: aws.String("b")}))
	var nf *types.ResourceNotFoundException
	if _, err := c.CreateLogStream(ctx, &cwl.CreateLogStreamInput{LogGroupName: aws.String("/nope"), LogStreamName: aws.String("a")}); !errors.As(err, &nf) {
		t.Fatalf("stream in a missing group: %v", err)
	}
	if _, err := c.PutLogEvents(ctx, &cwl.PutLogEventsInput{LogGroupName: aws.String("/app/api"), LogStreamName: aws.String("zzz"),
		LogEvents: []types.InputLogEvent{{Timestamp: aws.Int64(1), Message: aws.String("x")}}}); !errors.As(err, &nf) {
		t.Fatalf("put to a missing stream: %v", err)
	}

	base := time.Now().Add(-time.Minute).UnixMilli()
	// AWS refuses a batch that is not in time order.
	if _, err := c.PutLogEvents(ctx, &cwl.PutLogEventsInput{LogGroupName: aws.String("/app/api"), LogStreamName: aws.String("a"), LogEvents: []types.InputLogEvent{
		{Timestamp: aws.Int64(base + 2), Message: aws.String("m2")}, {Timestamp: aws.Int64(base), Message: aws.String("m0")}}}); err == nil || !strings.Contains(err.Error(), "chronological order") {
		t.Fatalf("out-of-order put: %v", err)
	}
	out := must(c.PutLogEvents(ctx, &cwl.PutLogEventsInput{LogGroupName: aws.String("/app/api"), LogStreamName: aws.String("a"), LogEvents: []types.InputLogEvent{
		{Timestamp: aws.Int64(base), Message: aws.String("m0")}, {Timestamp: aws.Int64(base + 1), Message: aws.String("m1")},
		{Timestamp: aws.Int64(base + 2), Message: aws.String("m2")}}}))
	if out.NextSequenceToken == nil || out.RejectedLogEventsInfo != nil {
		t.Fatalf("put = %+v", out)
	}
	put(c, "/app/api", "a", base+3, "m3", "m4")
	put(c, "/app/api", "b", base+10, "other")

	streams := must(c.DescribeLogStreams(ctx, &cwl.DescribeLogStreamsInput{LogGroupName: aws.String("/app/api"), OrderBy: types.OrderByLastEventTime, Descending: aws.Bool(true)}))
	if len(streams.LogStreams) != 2 || aws.ToString(streams.LogStreams[0].LogStreamName) != "b" || aws.ToInt64(streams.LogStreams[1].FirstEventTimestamp) != base ||
		aws.ToInt64(streams.LogStreams[1].LastEventTimestamp) != base+4 || streams.LogStreams[1].LastIngestionTime == nil {
		t.Fatalf("streams = %+v", streams.LogStreams)
	}

	if err := svc.Load(must(svc.Save())); err != nil { // state survives a snapshot round trip
		t.Fatal(err)
	}
	get := func(in *cwl.GetLogEventsInput) *cwl.GetLogEventsOutput {
		in.LogGroupName, in.LogStreamName = aws.String("/app/api"), aws.String("a")
		return must(c.GetLogEvents(ctx, in))
	}
	msg := func(e types.OutputLogEvent) *string { return e.Message }
	first := get(&cwl.GetLogEventsInput{StartFromHead: aws.Bool(true), Limit: aws.Int32(2)})
	second := get(&cwl.GetLogEventsInput{NextToken: first.NextForwardToken, Limit: aws.Int32(2)})
	third := get(&cwl.GetLogEventsInput{NextToken: second.NextForwardToken, Limit: aws.Int32(2)})
	end := get(&cwl.GetLogEventsInput{NextToken: third.NextForwardToken, Limit: aws.Int32(2)})
	back := get(&cwl.GetLogEventsInput{NextToken: third.NextBackwardToken, Limit: aws.Int32(2)})
	if messages(first.Events, msg) != "m0,m1" || messages(second.Events, msg) != "m2,m3" || messages(third.Events, msg) != "m4" ||
		len(end.Events) != 0 || *end.NextForwardToken != *third.NextForwardToken || messages(back.Events, msg) != "m2,m3" ||
		!strings.HasPrefix(*first.NextForwardToken, "f/") || !strings.HasPrefix(*first.NextBackwardToken, "b/") {
		t.Fatalf("pages = %q %q %q %q back %q", messages(first.Events, msg), messages(second.Events, msg), messages(third.Events, msg), messages(end.Events, msg), messages(back.Events, msg))
	}
	if latest := get(&cwl.GetLogEventsInput{Limit: aws.Int32(2)}); messages(latest.Events, msg) != "m3,m4" {
		t.Fatalf("latest = %s", messages(latest.Events, msg))
	}
	if window := get(&cwl.GetLogEventsInput{StartTime: aws.Int64(base + 1), EndTime: aws.Int64(base + 3), StartFromHead: aws.Bool(true)}); messages(window.Events, msg) != "m1,m2" {
		t.Fatalf("window = %s", messages(window.Events, msg))
	}
	var all []string
	pager := cwl.NewGetLogEventsPaginator(c, &cwl.GetLogEventsInput{LogGroupName: aws.String("/app/api"), LogStreamName: aws.String("a"), StartFromHead: aws.Bool(true), Limit: aws.Int32(2)},
		func(o *cwl.GetLogEventsPaginatorOptions) { o.StopOnDuplicateToken = true })
	for pager.HasMorePages() {
		all = append(all, messages(must(pager.NextPage(ctx)).Events, msg))
	}
	if strings.Join(all, "|") != "m0,m1|m2,m3|m4|" {
		t.Fatalf("paginator = %q", all)
	}
	if tail := svc.Tail("000000000000", "us-east-1", "/app/api", base+3, 2); len(tail) != 2 || tail[0].Message != "m4" || tail[1].Stream != "b" {
		t.Fatalf("tail = %+v", tail)
	}

	// Too old and too new events are rejected; retention drops what is past it.
	now := time.Now().UnixMilli()
	if r := put(c, "/app/api", "b", now-15*24*3600*1000, "ancient").RejectedLogEventsInfo; r == nil || aws.ToInt32(r.TooOldLogEventEndIndex) != 1 {
		t.Fatalf("too old = %+v", r)
	}
	rej := must(c.PutLogEvents(ctx, &cwl.PutLogEventsInput{LogGroupName: aws.String("/app/api"), LogStreamName: aws.String("b"), LogEvents: []types.InputLogEvent{
		{Timestamp: aws.Int64(now), Message: aws.String("ok")}, {Timestamp: aws.Int64(now + 3*3600*1000), Message: aws.String("future")}}}))
	if r := rej.RejectedLogEventsInfo; r == nil || aws.ToInt32(r.TooNewLogEventStartIndex) != 1 || r.TooOldLogEventEndIndex != nil {
		t.Fatalf("too new = %+v", r)
	}
	if _, err := c.PutLogEvents(ctx, &cwl.PutLogEventsInput{LogGroupName: aws.String("/app/api"), LogStreamName: aws.String("b"), LogEvents: []types.InputLogEvent{
		{Timestamp: aws.Int64(now - 25*3600*1000), Message: aws.String("a")}, {Timestamp: aws.Int64(now), Message: aws.String("b")}}}); err == nil {
		t.Fatal("a batch spanning more than 24 hours must fail")
	}
	must(c.CreateLogStream(ctx, &cwl.CreateLogStreamInput{LogGroupName: aws.String("other"), LogStreamName: aws.String("s")}))
	put(c, "other", "s", now-3*24*3600*1000, "three days old")
	put(c, "other", "s", now, "fresh")
	if _, err := c.PutRetentionPolicy(ctx, &cwl.PutRetentionPolicyInput{LogGroupName: aws.String("other"), RetentionInDays: aws.Int32(2)}); err == nil {
		t.Fatal("2 days is not a valid retention")
	}
	must(c.PutRetentionPolicy(ctx, &cwl.PutRetentionPolicyInput{LogGroupName: aws.String("other"), RetentionInDays: aws.Int32(1)}))
	kept := must(c.GetLogEvents(ctx, &cwl.GetLogEventsInput{LogGroupName: aws.String("other"), LogStreamName: aws.String("s")}))
	if messages(kept.Events, msg) != "fresh" {
		t.Fatalf("after retention = %s", messages(kept.Events, msg))
	}
	if g := must(c.DescribeLogGroups(ctx, &cwl.DescribeLogGroupsInput{LogGroupNamePrefix: aws.String("other")})).LogGroups[0]; aws.ToInt32(g.RetentionInDays) != 1 || aws.ToInt64(g.StoredBytes) != 0 { // AWS fills in the size about an hour after the group is made
		t.Fatalf("group after retention = %+v", g)
	}
	must(c.DeleteRetentionPolicy(ctx, &cwl.DeleteRetentionPolicyInput{LogGroupName: aws.String("other")}))

	must(c.TagLogGroup(ctx, &cwl.TagLogGroupInput{LogGroupName: aws.String("/app/api"), Tags: map[string]string{"env": "dev"}}))
	must(c.TagResource(ctx, &cwl.TagResourceInput{ResourceArn: aws.String("arn:aws:logs:us-east-1:000000000000:log-group:/app/api"), Tags: map[string]string{"x": "1"}}))
	must(c.UntagResource(ctx, &cwl.UntagResourceInput{ResourceArn: aws.String("arn:aws:logs:us-east-1:000000000000:log-group:/app/api"), TagKeys: []string{"x"}}))
	must(c.UntagLogGroup(ctx, &cwl.UntagLogGroupInput{LogGroupName: aws.String("/app/api"), Tags: []string{"team"}}))
	if tags := must(c.ListTagsForResource(ctx, &cwl.ListTagsForResourceInput{ResourceArn: aws.String("arn:aws:logs:us-east-1:000000000000:log-group:/app/api")})).Tags; len(tags) != 1 || tags["env"] != "dev" {
		t.Fatalf("tags = %v", tags)
	}
	if tags := must(c.ListTagsLogGroup(ctx, &cwl.ListTagsLogGroupInput{LogGroupName: aws.String("/app/api")})).Tags; len(tags) != 1 {
		t.Fatalf("legacy tags = %v", tags)
	}

	must(c.DeleteLogStream(ctx, &cwl.DeleteLogStreamInput{LogGroupName: aws.String("/app/api"), LogStreamName: aws.String("a")}))
	if _, err := c.GetLogEvents(ctx, &cwl.GetLogEventsInput{LogGroupName: aws.String("/app/api"), LogStreamName: aws.String("a")}); !errors.As(err, &nf) {
		t.Fatalf("deleted stream: %v", err)
	}
	must(c.DeleteLogGroup(ctx, &cwl.DeleteLogGroupInput{LogGroupName: aws.String("/app/api")}))
	if _, err := c.DeleteLogGroup(ctx, &cwl.DeleteLogGroupInput{LogGroupName: aws.String("/app/api")}); !errors.As(err, &nf) {
		t.Fatalf("deleted group: %v", err)
	}
}

func TestFilterPatterns(t *testing.T) {
	c, _ := setup(t)
	must(c.CreateLogGroup(ctx, &cwl.CreateLogGroupInput{LogGroupName: aws.String("app")}))
	for _, s := range []string{"one", "two"} {
		must(c.CreateLogStream(ctx, &cwl.CreateLogStreamInput{LogGroupName: aws.String("app"), LogStreamName: aws.String(s)}))
	}
	base := time.Now().Add(-time.Minute).UnixMilli()
	put(c, "app", "one", base, "ERROR timeout talking to db", "INFO all good", "WARN connection reset by peer",
		`{"level":"error","latency":250,"user":{"id":7},"tags":["a","b"],"msg":"UpdateUser"}`)
	put(c, "app", "two", base+1, "ERROR disk full", `{"level":"warn","latency":50,"msg":"Create"}`, `{"level":"error","latency":20,"ok":true}`)

	filter := func(pattern string, in *cwl.FilterLogEventsInput) string {
		in.LogGroupName, in.FilterPattern = aws.String("app"), aws.String(pattern)
		var out []string
		for _, e := range must(c.FilterLogEvents(ctx, in)).Events {
			out = append(out, aws.ToString(e.LogStreamName)+":"+strings.Fields(aws.ToString(e.Message))[0])
		}
		return strings.Join(out, " ")
	}
	for _, tc := range []struct{ pattern, want string }{
		{"", `one:ERROR one:INFO two:ERROR one:WARN two:{"level":"warn","latency":50,"msg":"Create"} one:{"level":"error","latency":250,"user":{"id":7},"tags":["a","b"],"msg":"UpdateUser"} two:{"level":"error","latency":20,"ok":true}`},
		{"ERROR", "one:ERROR two:ERROR"},
		{"ERROR timeout", "one:ERROR"},
		{`"connection reset"`, "one:WARN"},
		{"ERROR -disk", "one:ERROR"},
		{"?WARN ?INFO", "one:INFO one:WARN"},
		{"%time.ut%", "one:ERROR"},
		{`{ $.level = "error" }`, `one:{"level":"error","latency":250,"user":{"id":7},"tags":["a","b"],"msg":"UpdateUser"} two:{"level":"error","latency":20,"ok":true}`},
		{`{ $.latency > 100 }`, `one:{"level":"error","latency":250,"user":{"id":7},"tags":["a","b"],"msg":"UpdateUser"}`},
		{`{ ($.level = "error") && ($.latency < 100) }`, `two:{"level":"error","latency":20,"ok":true}`},
		{`{ $.user.id = 7 || $.level = warn }`, `two:{"level":"warn","latency":50,"msg":"Create"} one:{"level":"error","latency":250,"user":{"id":7},"tags":["a","b"],"msg":"UpdateUser"}`},
		{`{ $.tags[1] = "b" }`, `one:{"level":"error","latency":250,"user":{"id":7},"tags":["a","b"],"msg":"UpdateUser"}`},
		{`{ $.msg = "Update*" }`, `one:{"level":"error","latency":250,"user":{"id":7},"tags":["a","b"],"msg":"UpdateUser"}`},
		{`{ $.ok IS TRUE }`, `two:{"level":"error","latency":20,"ok":true}`},
		{`{ $.msg NOT EXISTS }`, `two:{"level":"error","latency":20,"ok":true}`},
	} {
		if got := filter(tc.pattern, &cwl.FilterLogEventsInput{}); got != tc.want {
			t.Errorf("pattern %s:\n got %s\nwant %s", tc.pattern, got, tc.want)
		}
	}
	if got := filter("ERROR", &cwl.FilterLogEventsInput{LogStreamNames: []string{"two"}}); got != "two:ERROR" {
		t.Errorf("stream names = %s", got)
	}
	if got := filter("", &cwl.FilterLogEventsInput{StartTime: aws.Int64(base + 2), EndTime: aws.Int64(base + 2)}); got != `one:WARN two:{"level":"warn","latency":50,"msg":"Create"}` {
		t.Errorf("time window = %s", got)
	}
	page := must(c.FilterLogEvents(ctx, &cwl.FilterLogEventsInput{LogGroupName: aws.String("app"), Limit: aws.Int32(4)}))
	next := must(c.FilterLogEvents(ctx, &cwl.FilterLogEventsInput{LogGroupName: aws.String("app"), Limit: aws.Int32(4), NextToken: page.NextToken}))
	// Like AWS, a search that found events answers with a token; the token after the last event leads to an empty page.
	last := must(c.FilterLogEvents(ctx, &cwl.FilterLogEventsInput{LogGroupName: aws.String("app"), Limit: aws.Int32(4), NextToken: next.NextToken}))
	if len(page.Events) != 4 || page.NextToken == nil || len(next.Events) != 3 || next.NextToken == nil || len(last.Events) != 0 || last.NextToken != nil || len(aws.ToString(page.Events[0].EventId)) != 56 {
		t.Fatalf("pagination = %d %v / %d %v / %d", len(page.Events), page.NextToken, len(next.Events), next.NextToken, len(last.Events))
	}
	var bad *types.InvalidParameterException
	if _, err := c.FilterLogEvents(ctx, &cwl.FilterLogEventsInput{LogGroupName: aws.String("app"), FilterPattern: aws.String(`{ $.level = }`)}); !errors.As(err, &bad) {
		t.Fatalf("bad pattern: %v", err)
	}
}

func TestInsightsAndFilters(t *testing.T) {
	c, svc := setup(t)
	must(c.CreateLogGroup(ctx, &cwl.CreateLogGroupInput{LogGroupName: aws.String("svc")}))
	must(c.CreateLogStream(ctx, &cwl.CreateLogStreamInput{LogGroupName: aws.String("svc"), LogStreamName: aws.String("s")}))
	now := time.Now()
	put(c, "svc", "s", now.Add(-time.Minute).UnixMilli(), "ERROR first", "INFO ok", "ERROR second", `{"level":"warn","ms":300}`, `{"level":"info","ms":5}`)

	run := func(q string) *cwl.GetQueryResultsOutput {
		id := must(c.StartQuery(ctx, &cwl.StartQueryInput{LogGroupName: aws.String("svc"), QueryString: aws.String(q),
			StartTime: aws.Int64(now.Add(-time.Hour).Unix()), EndTime: aws.Int64(now.Unix())})).QueryId
		return must(c.GetQueryResults(ctx, &cwl.GetQueryResultsInput{QueryId: id}))
	}
	field := func(row []types.ResultField, name string) string {
		for _, f := range row {
			if aws.ToString(f.Field) == name {
				return aws.ToString(f.Value)
			}
		}
		return ""
	}
	r := run("fields @timestamp, @message | filter @message like /ERROR/ | sort @timestamp desc | limit 1")
	if r.Status != types.QueryStatusComplete || len(r.Results) != 1 || field(r.Results[0], "@message") != "ERROR second" ||
		len(field(r.Results[0], "@timestamp")) != len("2006-01-02 15:04:05.000") || r.Statistics.RecordsMatched != 2 || r.Statistics.RecordsScanned != 5 {
		t.Fatalf("query = %+v", r)
	}
	r = run(`fields level, ms | filter ms > 10 and level = "warn"`)
	if len(r.Results) != 1 || field(r.Results[0], "ms") != "300" || field(r.Results[0], "level") != "warn" {
		t.Fatalf("json fields = %+v", r.Results)
	}
	r = run(`filter @message not like "ERROR" | sort @timestamp asc`)
	if len(r.Results) != 3 || field(r.Results[0], "@message") != "INFO ok" {
		t.Fatalf("not like = %+v", r.Results)
	}
	var malformed *types.MalformedQueryException
	if _, err := c.StartQuery(ctx, &cwl.StartQueryInput{LogGroupName: aws.String("svc"), QueryString: aws.String("nosuchcmd x"),
		StartTime: aws.Int64(0), EndTime: aws.Int64(now.Unix())}); !errors.As(err, &malformed) {
		t.Fatalf("unsupported query: %v", err)
	}

	must(c.PutMetricFilter(ctx, &cwl.PutMetricFilterInput{LogGroupName: aws.String("svc"), FilterName: aws.String("errors"), FilterPattern: aws.String("ERROR"),
		MetricTransformations: []types.MetricTransformation{{MetricName: aws.String("Errors"), MetricNamespace: aws.String("App"), MetricValue: aws.String("1")}}}))
	mf := must(c.DescribeMetricFilters(ctx, &cwl.DescribeMetricFiltersInput{MetricName: aws.String("Errors"), MetricNamespace: aws.String("App")}))
	if len(mf.MetricFilters) != 1 || aws.ToString(mf.MetricFilters[0].LogGroupName) != "svc" || aws.ToString(mf.MetricFilters[0].MetricTransformations[0].MetricValue) != "1" {
		t.Fatalf("metric filters = %+v", mf.MetricFilters)
	}
	if g := must(c.DescribeLogGroups(ctx, &cwl.DescribeLogGroupsInput{})).LogGroups[0]; aws.ToInt32(g.MetricFilterCount) != 1 {
		t.Fatalf("metricFilterCount = %v", g.MetricFilterCount)
	}
	must(c.DeleteMetricFilter(ctx, &cwl.DeleteMetricFilterInput{LogGroupName: aws.String("svc"), FilterName: aws.String("errors")}))

	for _, name := range []string{"one", "two"} {
		must(c.PutSubscriptionFilter(ctx, &cwl.PutSubscriptionFilterInput{LogGroupName: aws.String("svc"), FilterName: aws.String(name), FilterPattern: aws.String(""),
			DestinationArn: aws.String("arn:aws:lambda:us-east-1:000000000000:function:nowhere")}))
	}
	var limit *types.LimitExceededException
	if _, err := c.PutSubscriptionFilter(ctx, &cwl.PutSubscriptionFilterInput{LogGroupName: aws.String("svc"), FilterName: aws.String("three"), FilterPattern: aws.String(""),
		DestinationArn: aws.String("arn:aws:lambda:us-east-1:000000000000:function:nowhere")}); !errors.As(err, &limit) {
		t.Fatalf("third subscription filter: %v", err)
	}
	sf := must(c.DescribeSubscriptionFilters(ctx, &cwl.DescribeSubscriptionFiltersInput{LogGroupName: aws.String("svc")}))
	if len(sf.SubscriptionFilters) != 2 || sf.SubscriptionFilters[0].Distribution != types.DistributionByLogStream || aws.ToString(sf.SubscriptionFilters[0].LogGroupName) != "svc" {
		t.Fatalf("subscription filters = %+v", sf.SubscriptionFilters)
	}
	if err := svc.Load(must(svc.Save())); err != nil {
		t.Fatal(err)
	}
	put(c, "svc", "s", now.UnixMilli(), "delivered nowhere, logged and dropped")
	must(c.DeleteSubscriptionFilter(ctx, &cwl.DeleteSubscriptionFilterInput{LogGroupName: aws.String("svc"), FilterName: aws.String("one")}))
}

func zipped(name, code string) []byte {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, _ := zw.Create(name)
	w.Write([]byte(code))
	zw.Close()
	return buf.Bytes()
}

// sink decodes subscription deliveries the way log-shipping Lambdas do.
const sink = `
import base64, gzip, json

def handler(event, context):
    data = json.loads(gzip.decompress(base64.b64decode(event["awslogs"]["data"])))
    for e in data["logEvents"]:
        print("got", data["logGroup"], data["logStream"], data["subscriptionFilters"][0], e["message"], e["id"])
`

func TestLambdaLogsAndSubscriptions(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not installed")
	}
	_, url := core.ServeTest(t,
		func(h *core.Hub) core.Service { return lambdasvc.New(h) },
		func(h *core.Hub) core.Service { return logssvc.New(h) })
	cfg := awstest.Config(t, url)
	c, l := cwl.NewFromConfig(cfg), lambda.NewFromConfig(cfg)
	create := func(name, code string) *string {
		return must(l.CreateFunction(ctx, &lambda.CreateFunctionInput{FunctionName: aws.String(name), Runtime: lambdatypes.RuntimePython312,
			Handler: aws.String("app.handler"), Role: aws.String("arn:aws:iam::000000000000:role/r"),
			Code: &lambdatypes.FunctionCode{ZipFile: zipped("app.py", code)}})).FunctionArn
	}
	// waitFor polls FilterLogEvents until the pattern matches, as log delivery is asynchronous.
	waitFor := func(group, pattern string) []types.FilteredLogEvent {
		t.Helper()
		for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
			out, err := c.FilterLogEvents(ctx, &cwl.FilterLogEventsInput{LogGroupName: aws.String(group), FilterPattern: aws.String(pattern)})
			if err == nil && len(out.Events) > 0 {
				return out.Events
			}
		}
		t.Fatalf("no events matching %s in %s", pattern, group)
		return nil
	}

	create("hello", "def handler(event, context):\n    print('hello from lambda', event['n'])\n    return {}\n")
	must(l.Invoke(ctx, &lambda.InvokeInput{FunctionName: aws.String("hello"), Payload: []byte(`{"n":42}`)}))
	evs := waitFor("/aws/lambda/hello", `"hello from lambda 42"`)
	if !strings.Contains(aws.ToString(evs[0].LogStreamName), "[$LATEST]") {
		t.Fatalf("lambda log stream = %s", aws.ToString(evs[0].LogStreamName))
	}
	waitFor("/aws/lambda/hello", "REPORT RequestId")

	sinkARN := create("sink", sink)
	must(c.CreateLogGroup(ctx, &cwl.CreateLogGroupInput{LogGroupName: aws.String("app")}))
	must(c.CreateLogStream(ctx, &cwl.CreateLogStreamInput{LogGroupName: aws.String("app"), LogStreamName: aws.String("s")}))
	must(c.PutSubscriptionFilter(ctx, &cwl.PutSubscriptionFilterInput{LogGroupName: aws.String("app"), FilterName: aws.String("ship"),
		FilterPattern: aws.String("ERROR"), DestinationArn: sinkARN}))
	put(c, "app", "s", time.Now().UnixMilli(), "INFO fine", "ERROR boom")
	got := waitFor("/aws/lambda/sink", `"got app"`)
	// The delivered event carries the id the stored event has, so a consumer can match the two.
	stored := waitFor("app", `"ERROR boom"`)
	if len(got) != 1 || !strings.Contains(aws.ToString(got[0].Message), "got app s ship ERROR boom "+aws.ToString(stored[0].EventId)) {
		t.Fatalf("sink saw %+v, stored event %+v", got, stored)
	}
}

// A metric filter publishes its metric for matching events, so an alarm on it fires.
func TestMetricFilterPublishesMetrics(t *testing.T) {
	var cw *cwsvc.Service
	_, url := core.ServeTest(t,
		func(h *core.Hub) core.Service { return logssvc.New(h) },
		func(h *core.Hub) core.Service { cw = cwsvc.New(h); return cw })
	cfg := awstest.Config(t, url)
	c, m := cwl.NewFromConfig(cfg), cloudwatch.NewFromConfig(cfg)
	must(c.CreateLogGroup(ctx, &cwl.CreateLogGroupInput{LogGroupName: aws.String("svc")}))
	must(c.CreateLogStream(ctx, &cwl.CreateLogStreamInput{LogGroupName: aws.String("svc"), LogStreamName: aws.String("s")}))
	must(c.PutMetricFilter(ctx, &cwl.PutMetricFilterInput{LogGroupName: aws.String("svc"), FilterName: aws.String("errors"), FilterPattern: aws.String("ERROR"),
		MetricTransformations: []types.MetricTransformation{{MetricName: aws.String("Errors"), MetricNamespace: aws.String("App"),
			MetricValue: aws.String("1"), DefaultValue: aws.Float64(0), Unit: types.StandardUnitCount}}}))
	must(c.PutMetricFilter(ctx, &cwl.PutMetricFilterInput{LogGroupName: aws.String("svc"), FilterName: aws.String("slow"), FilterPattern: aws.String(`{ $.ms > 0 }`),
		MetricTransformations: []types.MetricTransformation{{MetricName: aws.String("Latency"), MetricNamespace: aws.String("App"),
			MetricValue: aws.String("$.ms"), Dimensions: map[string]string{"Route": "$.route"}}}}))
	now := time.Now().UnixMilli() - 10_000 // in the past, so the alarm window below includes it
	put(c, "svc", "s", now, "ERROR one", "INFO fine", "ERROR two", `{"ms": 40, "route": "/a"}`, `{"ms": 60, "route": "/a"}`, `{"ms": 9}`)
	put(c, "svc", "s", now+10, "INFO only") // no match: the default value (0) is published

	errs := must(m.GetMetricData(ctx, &cloudwatch.GetMetricDataInput{StartTime: aws.Time(time.Now().Add(-5 * time.Minute)), EndTime: aws.Time(time.Now().Add(time.Minute)),
		MetricDataQueries: []cwtypes.MetricDataQuery{
			{Id: aws.String("e"), MetricStat: &cwtypes.MetricStat{Period: aws.Int32(3600), Stat: aws.String("Sum"), Metric: &cwtypes.Metric{Namespace: aws.String("App"), MetricName: aws.String("Errors")}}},
			{Id: aws.String("n"), MetricStat: &cwtypes.MetricStat{Period: aws.Int32(3600), Stat: aws.String("SampleCount"), Metric: &cwtypes.Metric{Namespace: aws.String("App"), MetricName: aws.String("Errors")}}},
			{Id: aws.String("l"), MetricStat: &cwtypes.MetricStat{Period: aws.Int32(3600), Stat: aws.String("Sum"), Metric: &cwtypes.Metric{Namespace: aws.String("App"), MetricName: aws.String("Latency"),
				Dimensions: []cwtypes.Dimension{{Name: aws.String("Route"), Value: aws.String("/a")}}}}},
		}}))
	got := map[string]float64{}
	for _, r := range errs.MetricDataResults {
		for _, v := range r.Values { // the events may straddle an hour boundary
			got[*r.Id] += v
		}
	}
	// two matches (1 each) plus one default 0; the {"ms": 9} event has no route, so it publishes no latency.
	if got["e"] != 2 || got["n"] != 3 || got["l"] != 100 {
		t.Fatalf("metrics = %v", got)
	}

	must(m.PutMetricAlarm(ctx, &cloudwatch.PutMetricAlarmInput{AlarmName: aws.String("errors-high"), Namespace: aws.String("App"), MetricName: aws.String("Errors"),
		Statistic: cwtypes.StatisticSum, Period: aws.Int32(3600), EvaluationPeriods: aws.Int32(1), Threshold: aws.Float64(1),
		ComparisonOperator: cwtypes.ComparisonOperatorGreaterThanThreshold}))
	cw.Evaluate(time.Now().Add(time.Hour)) // the hour with the data is over
	a := must(m.DescribeAlarms(ctx, &cloudwatch.DescribeAlarmsInput{AlarmNames: []string{"errors-high"}})).MetricAlarms[0]
	if a.StateValue != cwtypes.StateValueAlarm {
		t.Fatalf("alarm = %s", aws.ToString(a.StateReason))
	}
}

func TestDeliveryPipeline(t *testing.T) {
	c, _ := setup(t)
	must(c.PutDeliverySource(ctx, &cwl.PutDeliverySourceInput{Name: aws.String("src"), LogType: aws.String("S3_SERVER_ACCESS_LOGS"), ResourceArn: aws.String("arn:aws:s3:::b")}))
	dd := must(c.PutDeliveryDestination(ctx, &cwl.PutDeliveryDestinationInput{Name: aws.String("dst"),
		DeliveryDestinationConfiguration: &types.DeliveryDestinationConfiguration{DestinationResourceArn: aws.String("arn:aws:logs:us-east-1:000000000000:log-group:g")}}))
	d := must(c.CreateDelivery(ctx, &cwl.CreateDeliveryInput{DeliverySourceName: aws.String("src"), DeliveryDestinationArn: dd.DeliveryDestination.Arn})).Delivery
	if len(d.RecordFields) == 0 {
		t.Fatal("a delivery of S3 access logs carries the default fields")
	}
	// a source in use cannot go
	if _, err := c.DeleteDeliverySource(ctx, &cwl.DeleteDeliverySourceInput{Name: aws.String("src")}); err == nil || !strings.Contains(err.Error(), "ConflictException") {
		t.Fatalf("delete of a source in use: %v", err)
	}
	// a field the log type does not have is refused
	if _, err := c.CreateDelivery(ctx, &cwl.CreateDeliveryInput{DeliverySourceName: aws.String("src"), DeliveryDestinationArn: dd.DeliveryDestination.Arn, RecordFields: []string{"nope"}}); err == nil {
		t.Fatal("a bad record field was accepted")
	}
	must(c.DeleteDelivery(ctx, &cwl.DeleteDeliveryInput{Id: d.Id}))
	must(c.DeleteDeliverySource(ctx, &cwl.DeleteDeliverySourceInput{Name: aws.String("src")}))
	if _, err := c.GetDelivery(ctx, &cwl.GetDeliveryInput{Id: d.Id}); err == nil {
		t.Fatal("a deleted delivery was found")
	}
}

func TestTransformerRunsProcessors(t *testing.T) {
	c, _ := setup(t)
	out := must(c.TestTransformer(ctx, &cwl.TestTransformerInput{
		TransformerConfig: []types.Processor{
			{ParseJSON: &types.ParseJSON{}},
			{UpperCaseString: &types.UpperCaseString{WithKeys: []string{"level"}}},
			{AddKeys: &types.AddKeys{Entries: []types.AddKeyEntry{{Key: aws.String("env"), Value: aws.String("x")}}}},
		},
		LogEventMessages: []string{`{"level":"info","n":1}`},
	}))
	if got := aws.ToString(out.TransformedLogs[0].TransformedEventMessage); got != `{"level":"INFO","n":1,"env":"x"}` {
		t.Fatalf("transformed message %s", got)
	}
	// a transformer must start with a parser
	_, err := c.TestTransformer(ctx, &cwl.TestTransformerInput{
		TransformerConfig: []types.Processor{{UpperCaseString: &types.UpperCaseString{WithKeys: []string{"a"}}}},
		LogEventMessages:  []string{"{}"}})
	if err == nil || !strings.Contains(err.Error(), "should begin with parser") {
		t.Fatalf("no parser first: %v", err)
	}
}

func TestScheduledQueryLifecycle(t *testing.T) {
	c, _ := setup(t)
	must(c.CreateLogGroup(ctx, &cwl.CreateLogGroupInput{LogGroupName: aws.String("sq")}))
	in := &cwl.CreateScheduledQueryInput{Name: aws.String("q"), QueryLanguage: types.QueryLanguageCwli, QueryString: aws.String("fields @message"),
		LogGroupIdentifiers: []string{"sq"}, ScheduleExpression: aws.String("cron(0 * * * ? *)"), StartTimeOffset: aws.Int64(3600),
		ExecutionRoleArn: aws.String("arn:aws:iam::000000000000:role/r")}
	created := must(c.CreateScheduledQuery(ctx, in))
	if created.State != types.ScheduledQueryStateEnabled {
		t.Fatalf("state %v", created.State)
	}
	if _, err := c.CreateScheduledQuery(ctx, in); err == nil || !strings.Contains(err.Error(), "ConflictException") {
		t.Fatalf("a second query of that name: %v", err)
	}
	// the query is found by name and by ARN
	must(c.GetScheduledQuery(ctx, &cwl.GetScheduledQueryInput{Identifier: aws.String("q")}))
	must(c.DeleteScheduledQuery(ctx, &cwl.DeleteScheduledQueryInput{Identifier: created.ScheduledQueryArn}))
	if _, err := c.GetScheduledQuery(ctx, &cwl.GetScheduledQueryInput{Identifier: aws.String("q")}); err == nil {
		t.Fatal("a deleted query was found")
	}
	// a log group that does not exist is refused
	in.Name, in.LogGroupIdentifiers = aws.String("q2"), []string{"nope"}
	if _, err := c.CreateScheduledQuery(ctx, in); err == nil || !strings.Contains(err.Error(), "ResourceNotFoundException") {
		t.Fatalf("missing log group: %v", err)
	}
}

func TestAnomalyDetectorLifecycle(t *testing.T) {
	c, _ := setup(t)
	must(c.CreateLogGroup(ctx, &cwl.CreateLogGroupInput{LogGroupName: aws.String("ad")}))
	g := must(c.DescribeLogGroups(ctx, &cwl.DescribeLogGroupsInput{})).LogGroups[0]
	d := must(c.CreateLogAnomalyDetector(ctx, &cwl.CreateLogAnomalyDetectorInput{LogGroupArnList: []string{aws.ToString(g.LogGroupArn)}}))
	got := must(c.GetLogAnomalyDetector(ctx, &cwl.GetLogAnomalyDetectorInput{AnomalyDetectorArn: d.AnomalyDetectorArn}))
	if got.EvaluationFrequency != types.EvaluationFrequencyFiveMin || aws.ToInt64(got.AnomalyVisibilityTime) != 7 {
		t.Fatalf("defaults: %v %v", got.EvaluationFrequency, aws.ToInt64(got.AnomalyVisibilityTime))
	}
	must(c.UpdateLogAnomalyDetector(ctx, &cwl.UpdateLogAnomalyDetectorInput{AnomalyDetectorArn: d.AnomalyDetectorArn, Enabled: aws.Bool(false)}))
	if s := must(c.GetLogAnomalyDetector(ctx, &cwl.GetLogAnomalyDetectorInput{AnomalyDetectorArn: d.AnomalyDetectorArn})).AnomalyDetectorStatus; s != types.AnomalyDetectorStatusPaused {
		t.Fatalf("status %v", s)
	}
	if _, err := c.GetLogAnomalyDetector(ctx, &cwl.GetLogAnomalyDetectorInput{AnomalyDetectorArn: aws.String("x")}); err == nil || !strings.Contains(err.Error(), "Invalid ARN") {
		t.Fatalf("a bad ARN: %v", err)
	}
	must(c.DeleteLogAnomalyDetector(ctx, &cwl.DeleteLogAnomalyDetectorInput{AnomalyDetectorArn: d.AnomalyDetectorArn}))
	if _, err := c.DeleteLogAnomalyDetector(ctx, &cwl.DeleteLogAnomalyDetectorInput{AnomalyDetectorArn: d.AnomalyDetectorArn}); err == nil {
		t.Fatal("a second delete worked")
	}
}

func TestSyslogAndIntegrationsAnswerNothingThere(t *testing.T) {
	c, _ := setup(t)
	must(c.CreateLogGroup(ctx, &cwl.CreateLogGroupInput{LogGroupName: aws.String("sys")}))
	if _, err := c.PutSyslogConfiguration(ctx, &cwl.PutSyslogConfigurationInput{LogGroupIdentifier: aws.String("sys"), VpcEndpointId: aws.String("vpce-0abc")}); err == nil || !strings.Contains(err.Error(), "failed validation") {
		t.Fatalf("syslog put: %v", err)
	}
	if _, err := c.DeleteSyslogConfiguration(ctx, &cwl.DeleteSyslogConfigurationInput{LogGroupIdentifier: aws.String("sys"), VpcEndpointId: aws.String("vpce-0abc")}); err == nil || !strings.Contains(err.Error(), "is not associated") {
		t.Fatalf("syslog delete: %v", err)
	}
	if _, err := c.GetIntegration(ctx, &cwl.GetIntegrationInput{IntegrationName: aws.String("none")}); err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Fatalf("get integration: %v", err)
	}
	if got := must(c.ListIntegrations(ctx, &cwl.ListIntegrationsInput{})); len(got.IntegrationSummaries) != 0 {
		t.Fatalf("integrations: %v", got.IntegrationSummaries)
	}
}

func TestKmsBearerExportAndRecords(t *testing.T) {
	c, _ := setup(t)
	g := aws.String("/app/kms")
	must(c.CreateLogGroup(ctx, &cwl.CreateLogGroupInput{LogGroupName: g}))
	// No key service here, so a well-formed key ARN is refused as AWS refuses a key it cannot use.
	_, err := c.AssociateKmsKey(ctx, &cwl.AssociateKmsKeyInput{LogGroupName: g, KmsKeyId: aws.String("arn:aws:kms:us-east-1:000000000000:key/0")})
	if err == nil || !strings.Contains(err.Error(), "AccessDeniedException") {
		t.Fatalf("associate: %v", err)
	}
	_, err = c.AssociateKmsKey(ctx, &cwl.AssociateKmsKeyInput{LogGroupName: g, KmsKeyId: aws.String("not-an-arn")})
	if err == nil || !strings.Contains(err.Error(), "The specified KMS Key Id could not be found.") {
		t.Fatalf("associate bad id: %v", err)
	}
	must(c.PutBearerTokenAuthentication(ctx, &cwl.PutBearerTokenAuthenticationInput{LogGroupIdentifier: g, BearerTokenAuthenticationEnabled: aws.Bool(true)}))
	d := must(c.DescribeLogGroups(ctx, &cwl.DescribeLogGroupsInput{LogGroupNamePrefix: g}))
	if !aws.ToBool(d.LogGroups[0].BearerTokenAuthenticationEnabled) {
		t.Fatal("bearer token switch not kept")
	}
	// A missing bucket is refused before any task exists, and an unknown task cannot be cancelled.
	_, err = c.CreateExportTask(ctx, &cwl.CreateExportTaskInput{LogGroupName: g, From: aws.Int64(0), To: aws.Int64(10), Destination: aws.String("nobucket")})
	if err == nil || !strings.Contains(err.Error(), "The given bucket does not exist") {
		t.Fatalf("export: %v", err)
	}
	if _, err = c.CancelExportTask(ctx, &cwl.CancelExportTaskInput{TaskId: aws.String("nope")}); err == nil || !strings.Contains(err.Error(), "ResourceNotFoundException") {
		t.Fatalf("cancel: %v", err)
	}
	if _, err = c.CancelImportTask(ctx, &cwl.CancelImportTaskInput{ImportId: aws.String("not-a-uuid")}); err == nil || !strings.Contains(err.Error(), "ImportId must be a valid UUID format") {
		t.Fatalf("cancel import: %v", err)
	}
	// A pointer from an Insights result gives back its event.
	must(c.CreateLogStream(ctx, &cwl.CreateLogStreamInput{LogGroupName: g, LogStreamName: aws.String("s")}))
	now := time.Now()
	put(c, "/app/kms", "s", now.Add(-time.Minute).UnixMilli(), `{"action":"login"}`)
	id := must(c.StartQuery(ctx, &cwl.StartQueryInput{LogGroupName: g, QueryString: aws.String("fields @ptr, @message"),
		StartTime: aws.Int64(now.Add(-time.Hour).Unix()), EndTime: aws.Int64(now.Unix())})).QueryId
	res := must(c.GetQueryResults(ctx, &cwl.GetQueryResultsInput{QueryId: id}))
	var ptr string
	for _, f := range res.Results[0] {
		if aws.ToString(f.Field) == "@ptr" {
			ptr = aws.ToString(f.Value)
		}
	}
	rec := must(c.GetLogRecord(ctx, &cwl.GetLogRecordInput{LogRecordPointer: aws.String(ptr)}))
	if rec.LogRecord["action"] != "login" || rec.LogRecord["@logStream"] != "s" {
		t.Fatalf("record = %v", rec.LogRecord)
	}
	if _, err = c.GetLogRecord(ctx, &cwl.GetLogRecordInput{LogRecordPointer: aws.String("bogus")}); err == nil || !strings.Contains(err.Error(), "Unable to deserialize token") {
		t.Fatalf("bogus pointer: %v", err)
	}
}

func TestEmbeddedMetricsAndIncomingUsage(t *testing.T) {
	_, url := core.ServeTest(t,
		func(h *core.Hub) core.Service { return logssvc.New(h) },
		func(h *core.Hub) core.Service { return cwsvc.New(h) })
	cfg := awstest.Config(t, url)
	c, m := cwl.NewFromConfig(cfg), cloudwatch.NewFromConfig(cfg)
	must(c.CreateLogGroup(ctx, &cwl.CreateLogGroupInput{LogGroupName: aws.String("emf")}))
	must(c.CreateLogStream(ctx, &cwl.CreateLogStreamInput{LogGroupName: aws.String("emf"), LogStreamName: aws.String("s")}))
	line := `{"_aws":{"CloudWatchMetrics":[{"Namespace":"Emf/App","Dimensions":[["Svc"]],"Metrics":[{"Name":"Hits","Unit":"Count"}]}]},"Svc":"web","Hits":7}`
	put(c, "emf", "s", time.Now().UnixMilli(), line, "plain")
	sum := func(ns, name string, dims ...cwtypes.Dimension) float64 {
		q := must(m.GetMetricData(ctx, &cloudwatch.GetMetricDataInput{StartTime: aws.Time(time.Now().Add(-5 * time.Minute)), EndTime: aws.Time(time.Now().Add(time.Minute)),
			MetricDataQueries: []cwtypes.MetricDataQuery{{Id: aws.String("q"), MetricStat: &cwtypes.MetricStat{Period: aws.Int32(3600), Stat: aws.String("Sum"),
				Metric: &cwtypes.Metric{Namespace: aws.String(ns), MetricName: aws.String(name), Dimensions: dims}}}}}))
		var total float64
		for _, v := range q.MetricDataResults[0].Values {
			total += v
		}
		return total
	}
	web := cwtypes.Dimension{Name: aws.String("Svc"), Value: aws.String("web")}
	grp := cwtypes.Dimension{Name: aws.String("LogGroupName"), Value: aws.String("emf")}
	if got := sum("Emf/App", "Hits", web); got != 7 {
		t.Fatalf("EMF Hits = %v", got)
	}
	if got := sum("AWS/Logs", "IncomingLogEvents", grp); got != 2 {
		t.Fatalf("IncomingLogEvents = %v", got)
	}
}

// noPrefix stops the SDK adding "stream-" to the test host name.
func noPrefix(o *cwl.Options) {
	o.APIOptions = append(o.APIOptions, func(st *middleware.Stack) error {
		return st.Initialize.Add(middleware.InitializeMiddlewareFunc("noHostPrefix", func(ctx context.Context, in middleware.InitializeInput, next middleware.InitializeHandler) (middleware.InitializeOutput, middleware.Metadata, error) {
			return next.HandleInitialize(smithyhttp.DisableEndpointHostPrefix(ctx, true), in)
		}), middleware.Before)
	})
}

func TestLiveTailStreamsNewEventsAndRefusesBadCalls(t *testing.T) {
	c, _ := setup(t)
	must(c.CreateLogGroup(ctx, &cwl.CreateLogGroupInput{LogGroupName: aws.String("tail")}))
	must(c.CreateLogStream(ctx, &cwl.CreateLogStreamInput{LogGroupName: aws.String("tail"), LogStreamName: aws.String("s")}))
	arn := "arn:aws:logs:us-east-1:000000000000:log-group:tail"
	put(c, "tail", "s", time.Now().UnixMilli(), "before")

	_, err := c.StartLiveTail(ctx, &cwl.StartLiveTailInput{LogGroupIdentifiers: []string{arn + "x"}}, noPrefix)
	if err == nil || !strings.Contains(err.Error(), "Provided LogGroup doesn't exist.") {
		t.Fatalf("missing group: %v", err)
	}
	_, err = c.StartLiveTail(ctx, &cwl.StartLiveTailInput{LogGroupIdentifiers: []string{arn}, LogStreamNames: []string{"s"}, LogStreamNamePrefixes: []string{"s"}}, noPrefix)
	if err == nil || !strings.Contains(err.Error(), "LogStreamNames provided with LogStreamPrefixes") {
		t.Fatalf("names with prefixes: %v", err)
	}

	tctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	out := must(c.StartLiveTail(tctx, &cwl.StartLiveTailInput{LogGroupIdentifiers: []string{arn}, LogEventFilterPattern: aws.String("keep")}, noPrefix))
	stream := out.GetStream()
	defer stream.Close()
	ev := <-stream.Events()
	if s, ok := ev.(*types.StartLiveTailResponseStreamMemberSessionStart); !ok || s.Value.LogGroupIdentifiers[0] != arn {
		t.Fatalf("first event: %#v", ev)
	}
	put(c, "tail", "s", time.Now().UnixMilli(), "drop this", "keep this")
	for ev := range stream.Events() {
		if u, ok := ev.(*types.StartLiveTailResponseStreamMemberSessionUpdate); ok && len(u.Value.SessionResults) > 0 {
			if n := len(u.Value.SessionResults); n != 1 || aws.ToString(u.Value.SessionResults[0].Message) != "keep this" {
				t.Fatalf("results: %#v", u.Value.SessionResults)
			}
			return
		}
	}
	t.Fatalf("no update with the event: %v", stream.Err())
}

func TestInsightsJsonPathsLimitAndPages(t *testing.T) {
	c, _ := setup(t)
	must(c.CreateLogGroup(ctx, &cwl.CreateLogGroupInput{LogGroupName: aws.String("q")}))
	must(c.CreateLogStream(ctx, &cwl.CreateLogStreamInput{LogGroupName: aws.String("q"), LogStreamName: aws.String("s")}))
	now := time.Now().UnixMilli()
	put(c, "q", "s", now, `{"n":1,"raw":"{\"a\":{\"l\":[{\"k\":\"x\"}]},\"u.v\":\"w\"}"}`, `{"n":2,"raw":"plain"}`, `{"n":3,"raw":"[5]"}`)
	run := func(q string, limit *int32) *cwl.GetQueryResultsOutput {
		id := must(c.StartQuery(ctx, &cwl.StartQueryInput{LogGroupName: aws.String("q"), StartTime: aws.Int64(now/1000 - 60), EndTime: aws.Int64(now/1000 + 60), QueryString: aws.String(q), Limit: limit})).QueryId
		return must(c.GetQueryResults(ctx, &cwl.GetQueryResultsInput{QueryId: id}))
	}
	out := run("fields n, jsonParse(raw) as d | fields n, d.a.l[0].k as k, d.`u.v` as u, d[0] as h | sort n asc | display n, k, u, h", nil)
	var cells []string
	for _, row := range out.Results {
		for _, f := range row {
			cells = append(cells, aws.ToString(f.Field)+"="+aws.ToString(f.Value))
		}
	}
	if got := strings.Join(cells, ","); !strings.Contains(got, "k=x") || !strings.Contains(got, "u=w") || !strings.Contains(got, "h=5") || strings.Count(got, "k=") != 1 {
		t.Fatalf("json paths: %s", got)
	}
	if n := len(run("fields n | sort n asc | limit 1", aws.Int32(2)).Results); n != 2 { // the parameter replaces the command
		t.Fatalf("limit parameter gave %d rows", n)
	}
	id := must(c.StartQuery(ctx, &cwl.StartQueryInput{LogGroupName: aws.String("q"), StartTime: aws.Int64(now/1000 - 60), EndTime: aws.Int64(now/1000 + 60), QueryString: aws.String("fields n | sort n asc")})).QueryId
	first := must(c.GetQueryResults(ctx, &cwl.GetQueryResultsInput{QueryId: id, MaxItems: aws.Int32(2)}))
	rest := must(c.GetQueryResults(ctx, &cwl.GetQueryResultsInput{QueryId: id, MaxItems: aws.Int32(2), NextToken: first.NextToken}))
	if len(first.Results) != 2 || len(rest.Results) != 1 || rest.NextToken != nil {
		t.Fatalf("pages: %d, %d, %v", len(first.Results), len(rest.Results), rest.NextToken)
	}
}

func TestGrokCapturesAndLimits(t *testing.T) {
	c, _ := setup(t)
	try := func(match, msg string) (string, error) {
		out, err := c.TestTransformer(ctx, &cwl.TestTransformerInput{
			TransformerConfig: []types.Processor{{Grok: &types.Grok{Match: aws.String(match)}}}, LogEventMessages: []string{msg}})
		if err != nil {
			return "", err
		}
		return aws.ToString(out.TransformedLogs[0].TransformedEventMessage), nil
	}
	if got, err := try("%{IP:ip} %{WORD:verb} %{URIHOST:host}", "10.0.0.1 GET a.io:8080"); err != nil || got != `{"ip":"10.0.0.1","verb":"GET","host":"a.io:8080","port":"8080"}` {
		t.Fatalf("captures: %s %v", got, err)
	}
	if _, err := try("%{WORD:w}", "two words"); err == nil || !strings.Contains(err.Error(), "unable to capture any fields") {
		t.Fatalf("no match: %v", err)
	}
	many := strings.Repeat("%{WORD:w} ", 21)
	if _, err := try(many, "x"); err == nil || !strings.Contains(err.Error(), "maximum of 20 patterns") {
		t.Fatalf("21 patterns: %v", err)
	}
	if _, err := try(strings.Repeat("%{DATA:d} ", 6), "x"); err == nil || !strings.Contains(err.Error(), "Pattern 'DATA' is used more than the allowed limit of 5 times") {
		t.Fatalf("6 DATA: %v", err)
	}
}
