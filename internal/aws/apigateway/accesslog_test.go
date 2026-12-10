package apigateway_test

import (
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/apigateway"
	"github.com/aws/aws-sdk-go-v2/service/apigateway/types"
	cwl "github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"
	apigw "github.com/nrndev/pogi/internal/aws/apigateway"
	logssvc "github.com/nrndev/pogi/internal/aws/logs"
	"github.com/nrndev/pogi/internal/awstest"
	"github.com/nrndev/pogi/internal/core"
)

// A stage with accessLogSettings writes one line per call to its log group, in the stage's format.
func TestAccessLog(t *testing.T) {
	h, url := core.ServeTest(t, func(h *core.Hub) core.Service { return apigw.New(h) }, func(h *core.Hub) core.Service { return logssvc.New(h) })
	cfg := awstest.Config(t, url)
	e := &env{hub: h, gw: apigateway.NewFromConfig(cfg), url: url}
	logs := cwl.NewFromConfig(cfg)
	id := e.mockAPI(t, "al", "pets", "NONE", "dev", `{}`)
	must(logs.CreateLogGroup(ctx, &cwl.CreateLogGroupInput{LogGroupName: aws.String("/apigw/dev")}))
	must(e.gw.UpdateStage(ctx, &apigateway.UpdateStageInput{RestApiId: id, StageName: aws.String("dev"), PatchOperations: []types.PatchOperation{
		{Op: types.OpReplace, Path: aws.String("/accessLogSettings/destinationArn"), Value: aws.String("arn:aws:logs:us-east-1:000000000000:log-group:/apigw/dev")},
		{Op: types.OpReplace, Path: aws.String("/accessLogSettings/format"), Value: aws.String(`{"stage":"$context.stage","status":"$context.status","path":"$context.resourcePath"}`)}}}))
	call(t, "GET", e.url+"/_aws/execute-api/"+*id+"/dev/pets", "", nil)
	ev := must(logs.FilterLogEvents(ctx, &cwl.FilterLogEventsInput{LogGroupName: aws.String("/apigw/dev")}))
	if len(ev.Events) != 1 || !strings.Contains(*ev.Events[0].Message, `"status":"200"`) || !strings.Contains(*ev.Events[0].Message, `"stage":"dev"`) {
		t.Fatalf("events = %+v", ev.Events)
	}
}
