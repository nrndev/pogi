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

// code reads the error code of an API error; "" means no error.
func code(err error) string {
	var ae smithy.APIError
	if errors.As(err, &ae) {
		return ae.ErrorCode()
	}
	return ""
}

func TestDashboardAndTagRules(t *testing.T) {
	_, base := core.ServeTest(t, func(h *core.Hub) core.Service { return cw.New(h) })
	c := cloudwatch.NewFromConfig(awstest.Config(t, base))

	// A bad name is refused with AWS's wording; a metric widget with no metrics is refused too.
	_, err := c.PutDashboard(ctx, &cloudwatch.PutDashboardInput{DashboardName: aws.String("bad name!"), DashboardBody: aws.String(`{"widgets":[]}`)})
	var ae smithy.APIError
	if !errors.As(err, &ae) || ae.ErrorCode() != "InvalidParameterValue" || !strings.Contains(ae.ErrorMessage(), "contains invalid characters") {
		t.Fatalf("bad name: %v", err)
	}
	_, err = c.PutDashboard(ctx, &cloudwatch.PutDashboardInput{DashboardName: aws.String("d"), DashboardBody: aws.String(`{"widgets":[{"type":"metric","properties":{}}]}`)})
	if code(err) != "InvalidParameterInput" {
		t.Fatalf("metric widget without metrics: %v", err)
	}
	// An unknown widget type is accepted with a warning.
	out, err := c.PutDashboard(ctx, &cloudwatch.PutDashboardInput{DashboardName: aws.String("d"), DashboardBody: aws.String(`{"widgets":[{"type":"zzz"}]}`)})
	if err != nil || len(out.DashboardValidationMessages) != 1 {
		t.Fatalf("unknown widget: %v %+v", err, out)
	}
	// An empty or oversized delete list is refused; an unknown name is ignored.
	if _, err = c.DeleteDashboards(ctx, &cloudwatch.DeleteDashboardsInput{DashboardNames: []string{}}); code(err) != "InvalidParameterValue" {
		t.Fatalf("empty delete: %v", err)
	}
	if _, err = c.DeleteDashboards(ctx, &cloudwatch.DeleteDashboardsInput{DashboardNames: []string{"nope"}}); err != nil {
		t.Fatalf("unknown name: %v", err)
	}
	// An unknown ARN has no message.
	_, err = c.ListTagsForResource(ctx, &cloudwatch.ListTagsForResourceInput{ResourceARN: aws.String("arn:aws:cloudwatch::000000000000:dashboard/zz")})
	if !errors.As(err, &ae) || ae.ErrorCode() != "ResourceNotFoundException" || ae.ErrorMessage() != "" {
		t.Fatalf("unknown arn: %v", err)
	}
}

func TestPutMetricDataRules(t *testing.T) {
	_, base := core.ServeTest(t, func(h *core.Hub) core.Service { return cw.New(h) })
	c := cloudwatch.NewFromConfig(awstest.Config(t, base))
	put := func(ns string, d ...types.MetricDatum) error {
		_, err := c.PutMetricData(ctx, &cloudwatch.PutMetricDataInput{Namespace: aws.String(ns), MetricData: d})
		return err
	}
	ok := types.MetricDatum{MetricName: aws.String("m"), Value: aws.Float64(1)}
	msg := func(err error) string {
		var ae smithy.APIError
		if errors.As(err, &ae) {
			return ae.ErrorMessage()
		}
		return ""
	}
	for name, tc := range map[string]struct {
		ns, want string
		d        types.MetricDatum
	}{
		"lower-case reserved namespace": {"aws/x", "The value AWS/ for parameter Namespace is invalid.", ok},
		"timestamp too far ahead": {"n", "The parameter MetricData.member.1.Timestamp must specify a time no more than two hours in the future.",
			types.MetricDatum{MetricName: aws.String("m"), Value: aws.Float64(1), Timestamp: aws.Time(time.Now().Add(3 * time.Hour))}},
		"dimension name with colon": {"n", "The value : for parameter MetricData.member.1.Dimensions.member.1.Name is invalid.",
			types.MetricDatum{MetricName: aws.String("m"), Value: aws.Float64(1), Dimensions: []types.Dimension{{Name: aws.String(":x"), Value: aws.String("v")}}}},
		"dimension value not ASCII": {"n", "The value for parameter MetricData.member.1.Dimensions.member.1.Value contains non-ASCII characters.",
			types.MetricDatum{MetricName: aws.String("m"), Value: aws.Float64(1), Dimensions: []types.Dimension{{Name: aws.String("x"), Value: aws.String("é")}}}},
		"value over 2^360": {"n", "The value 4.6970851655476665E108 for parameter MetricData.member.1.Value is invalid.",
			types.MetricDatum{MetricName: aws.String("m"), Value: aws.Float64(4.6970851655476665e+108)}},
	} {
		if err := put(tc.ns, tc.d); msg(err) != tc.want {
			t.Errorf("%s: got %v, want %q", name, err, tc.want)
		}
	}
	if err := put("n"); msg(err) != "At least one MetricDatum object must be present in the request." {
		t.Errorf("empty list: %v", err)
	}
	if err := put("n", types.MetricDatum{MetricName: aws.String("m"), Value: aws.Float64(2.3485425827738332e+108)}); err != nil {
		t.Errorf("2^360 must be accepted: %v", err)
	}
}

// A standard-resolution datum reads at its minute in a sub-minute query, and only when the whole minute is
// inside the window. A bad ListMetrics token is InvalidParameterValue, as on AWS.
func TestStandardDatumAtSubMinutePeriod(t *testing.T) {
	_, base := core.ServeTest(t, func(h *core.Hub) core.Service { return cw.New(h) })
	c := cloudwatch.NewFromConfig(awstest.Config(t, base))

	minute := time.Now().UTC().Truncate(time.Minute).Add(-2 * time.Minute)
	ts := minute.Add(27 * time.Second)
	if _, err := c.PutMetricData(ctx, &cloudwatch.PutMetricDataInput{Namespace: aws.String("ns"), MetricData: []types.MetricDatum{
		{MetricName: aws.String("std"), Timestamp: aws.Time(ts), Value: aws.Float64(77)},
	}}); err != nil {
		t.Fatal(err)
	}
	read := func(start, end time.Time, period int32) []types.Datapoint {
		out, err := c.GetMetricStatistics(ctx, &cloudwatch.GetMetricStatisticsInput{Namespace: aws.String("ns"), MetricName: aws.String("std"),
			StartTime: aws.Time(start), EndTime: aws.Time(end), Period: aws.Int32(period), Statistics: []types.Statistic{types.StatisticSum}})
		if err != nil {
			t.Fatal(err)
		}
		return out.Datapoints
	}
	if got := read(ts.Add(-2*time.Minute), ts.Add(2*time.Minute), 10); len(got) != 1 || !got[0].Timestamp.Equal(minute) || *got[0].Sum != 77 {
		t.Fatalf("Period=10 over the whole minute: %+v", got)
	}
	if got := read(ts.Add(-30*time.Second), ts.Add(30*time.Second), 1); len(got) != 0 {
		t.Fatalf("Period=1 over part of the minute: %+v", got)
	}
	_, err := c.ListMetrics(ctx, &cloudwatch.ListMetricsInput{NextToken: aws.String("not-a-token")})
	var ae smithy.APIError
	if !errors.As(err, &ae) || ae.ErrorCode() != "InvalidParameterValue" || ae.ErrorMessage() != "Request parameter NextToken is invalid" {
		t.Fatalf("bad ListMetrics token: %v", err)
	}
}
