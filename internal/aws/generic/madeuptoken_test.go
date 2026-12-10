package generic_test

import (
	"context"
	"errors"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/configservice"
	"github.com/aws/aws-sdk-go-v2/service/pricing"
	"github.com/aws/aws-sdk-go-v2/service/transcribe"
	"github.com/aws/smithy-go"
	"github.com/nrndev/pogi/internal/awstest"
)

// A page token pogi never issued (not a number, or negative) is refused with the service's
// error, not read as page 1. A token past the end gives an empty last page: the list shrank. Pricing and Config are recorded in the suite.
func TestMadeUpPageTokenRefused(t *testing.T) {
	_, url := start(t, "pricing", "config", "transcribe")
	ctx := context.Background()
	cfg := awstest.Config(t, url)
	want := func(err error, code string) {
		t.Helper()
		var ae smithy.APIError
		if !errors.As(err, &ae) || ae.ErrorCode() != code {
			t.Errorf("got %v, want %s", err, code)
		}
	}
	for _, tok := range []string{"!!", "bm90LWEtbnVtYmVy", "LTE"} { // not base64, "not-a-number", "-1"
		_, err := pricing.NewFromConfig(cfg).DescribeServices(ctx, &pricing.DescribeServicesInput{NextToken: aws.String(tok)})
		want(err, "InvalidNextTokenException")
	}
	for _, tok := range []string{"abc", "-1"} {
		_, err := configservice.NewFromConfig(cfg).DescribeConfigRules(ctx, &configservice.DescribeConfigRulesInput{NextToken: aws.String(tok)})
		want(err, "InvalidNextTokenException")
		_, err = transcribe.NewFromConfig(cfg).ListTranscriptionJobs(ctx, &transcribe.ListTranscriptionJobsInput{NextToken: aws.String(tok)})
		if err == nil {
			t.Errorf("transcribe accepted token %q", tok)
		}
	}
	out, err := pricing.NewFromConfig(cfg).DescribeServices(ctx, &pricing.DescribeServicesInput{NextToken: aws.String("OTk5OTk")}) // "99999"
	if err != nil || len(out.Services) != 0 || out.NextToken != nil {
		t.Errorf("past the end: %v %v", out, err)
	}
}
