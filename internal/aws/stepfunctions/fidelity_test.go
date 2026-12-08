package stepfunctions_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sfn"
	"github.com/aws/aws-sdk-go-v2/service/sfn/types"
	"github.com/aws/smithy-go"
)

// errMsg returns the message of an API error, or fails.
func errMsg(t *testing.T, err error) string {
	t.Helper()
	var api smithy.APIError
	if !errors.As(err, &api) {
		t.Fatalf("want an API error, got %v", err)
	}
	return api.ErrorMessage()
}

const wait600 = `{"StartAt": "W", "States": {"W": {"Type": "Wait", "Seconds": 600, "End": true}}}`

func TestARNWordingAndDescribeFields(t *testing.T) {
	e := setup(t)
	sm := e.machine(t, "fields", `{"StartAt": "P", "States": {"P": {"Type": "Pass", "End": true}}}`)
	for arn, want := range map[string]string{
		"not-an-arn": "Invalid Arn: 'Invalid ARN prefix: not-an-arn'",
		strings.Replace(sm, "us-east-1", "eu-west-1", 1):   "Invalid Arn: 'Expected the ARN " + strings.Replace(sm, "us-east-1", "eu-west-1", 1) + " to be within region (us-east-1).'",
		strings.Replace(sm, "stateMachine", "activity", 1): "Invalid Arn: 'Resource type not valid in this context: activity'",
	} {
		_, err := e.sfn.DescribeStateMachine(ctx, &sfn.DescribeStateMachineInput{StateMachineArn: aws.String(arn)})
		if got := errMsg(t, err); got != want {
			t.Errorf("%s: got %q, want %q", arn, got, want)
		}
	}
	d := must(e.sfn.DescribeStateMachine(ctx, &sfn.DescribeStateMachineInput{StateMachineArn: aws.String(sm)}))
	if d.EncryptionConfiguration == nil || d.EncryptionConfiguration.Type != types.EncryptionTypeAwsOwnedKey || d.RevisionId != nil {
		t.Fatalf("new machine: encryption %v, revision %v", d.EncryptionConfiguration, d.RevisionId)
	}
	must(e.sfn.UpdateStateMachine(ctx, &sfn.UpdateStateMachineInput{StateMachineArn: aws.String(sm), RoleArn: aws.String(role + "2")}))
	if d := must(e.sfn.DescribeStateMachine(ctx, &sfn.DescribeStateMachineInput{StateMachineArn: aws.String(sm)})); d.RevisionId == nil {
		t.Fatal("an updated machine shows its revision")
	}
	_, err := e.sfn.CreateStateMachine(ctx, &sfn.CreateStateMachineInput{Name: aws.String("kms"), Definition: aws.String(wait600), RoleArn: aws.String(role),
		EncryptionConfiguration: &types.EncryptionConfiguration{Type: types.EncryptionTypeCustomerManagedKmsKey}})
	if got := errMsg(t, err); got != "Invalid Encryption Configuration: Must set a valid kmsKeyId." {
		t.Fatalf("customer key without id: %q", got)
	}

	ex := e.wait(t, e.start(t, sm, `{}`))
	if aws.ToInt32(ex.RedriveCount) != 0 || ex.RedriveStatus != types.ExecutionRedriveStatusNotRedrivable ||
		aws.ToString(ex.RedriveStatusReason) != "Execution is SUCCEEDED and cannot be redriven" {
		t.Fatalf("redrive fields: %d %s %q", aws.ToInt32(ex.RedriveCount), ex.RedriveStatus, aws.ToString(ex.RedriveStatusReason))
	}
}

func TestPageTokens(t *testing.T) {
	e := setup(t)
	for _, n := range []string{"a", "b", "c"} {
		e.machine(t, n, wait600)
	}
	p1 := must(e.sfn.ListStateMachines(ctx, &sfn.ListStateMachinesInput{MaxResults: 2}))
	if len(p1.StateMachines) != 2 || len(aws.ToString(p1.NextToken)) < 40 {
		t.Fatalf("first page: %d items, token %q", len(p1.StateMachines), aws.ToString(p1.NextToken))
	}
	if p2 := must(e.sfn.ListStateMachines(ctx, &sfn.ListStateMachinesInput{MaxResults: 2, NextToken: p1.NextToken})); len(p2.StateMachines) != 1 || p2.NextToken != nil {
		t.Fatalf("second page: %d items, token %v", len(p2.StateMachines), p2.NextToken)
	}
	_, err := e.sfn.ListStateMachines(ctx, &sfn.ListStateMachinesInput{NextToken: aws.String("not-a-token")})
	if got := errMsg(t, err); got != "Invalid Token: 'Invalid token'" {
		t.Fatalf("bad token: %q", got)
	}
}

func TestRoutingErrorsAndDeletingMachine(t *testing.T) {
	e := setup(t)
	sm := e.machine(t, "routed", wait600)
	v1 := aws.ToString(must(e.sfn.PublishStateMachineVersion(ctx, &sfn.PublishStateMachineVersionInput{StateMachineArn: aws.String(sm)})).StateMachineVersionArn)
	alias := func(rc ...types.RoutingConfigurationListItem) error {
		_, err := e.sfn.CreateStateMachineAlias(ctx, &sfn.CreateStateMachineAliasInput{Name: aws.String("live"), RoutingConfiguration: rc})
		return err
	}
	if got := errMsg(t, alias(types.RoutingConfigurationListItem{StateMachineVersionArn: aws.String(v1), Weight: 42})); got != "Sum of routing configuration weights must equal 100. Received: [42]" {
		t.Fatalf("weights: %q", got)
	}
	if got := errMsg(t, alias(types.RoutingConfigurationListItem{StateMachineVersionArn: aws.String(sm), Weight: 100})); got != "Routing configuration must contain state machine version ARNs. Received: ["+sm+"]" {
		t.Fatalf("unqualified: %q", got)
	}
	if err := alias(types.RoutingConfigurationListItem{StateMachineVersionArn: aws.String(v1), Weight: 100}); err != nil {
		t.Fatal(err)
	}
	_, err := e.sfn.DeleteStateMachineVersion(ctx, &sfn.DeleteStateMachineVersionInput{StateMachineVersionArn: aws.String(v1)})
	if got := errMsg(t, err); !strings.HasSuffix(got, "referencing this version: [live]") {
		t.Fatalf("delete referenced version: %q", got)
	}

	// A machine deleted while an execution runs shows DELETING, refuses new work, and goes once the run ends.
	must(e.sfn.DeleteStateMachineAlias(ctx, &sfn.DeleteStateMachineAliasInput{StateMachineAliasArn: aws.String(sm + ":live")}))
	run := e.start(t, sm, `{}`)
	must(e.sfn.DeleteStateMachine(ctx, &sfn.DeleteStateMachineInput{StateMachineArn: aws.String(sm)}))
	if d := must(e.sfn.DescribeStateMachine(ctx, &sfn.DescribeStateMachineInput{StateMachineArn: aws.String(sm)})); d.Status != types.StateMachineStatusDeleting {
		t.Fatalf("status %s, want DELETING", d.Status)
	}
	_, err = e.sfn.StartExecution(ctx, &sfn.StartExecutionInput{StateMachineArn: aws.String(sm)})
	var deleting *types.StateMachineDeleting
	if !errors.As(err, &deleting) {
		t.Fatalf("start while deleting: %v", err)
	}
	must(e.sfn.StopExecution(ctx, &sfn.StopExecutionInput{ExecutionArn: aws.String(run)}))
	time.Sleep(2500 * time.Millisecond) // the machine stays DELETING for a moment even when nothing runs
	_, err = e.sfn.DescribeStateMachine(ctx, &sfn.DescribeStateMachineInput{StateMachineArn: aws.String(sm)})
	var gone *types.StateMachineDoesNotExist
	if !errors.As(err, &gone) {
		t.Fatalf("after the last run stopped: %v", err)
	}
}

func TestDefinitionDiagnosticsWording(t *testing.T) {
	e := setup(t)
	const src = `[Source: (String)"{"StartAt": "A""`
	eofLoc, startLoc := src+"; line: 1, column: 16]", src+"; line: 1, column: 1]"
	for def, want := range map[string][]string{
		`{"Comment": "x"}`: {"SCHEMA_VALIDATION_FAILED / These fields are required: [States, StartAt]"},
		`{"StartAt": "A", "States": {"A": {"Type": "Pass", "Next": "B", "End": true}, "B": {"Type": "Pass", "End": true}}}`: {
			"SCHEMA_VALIDATION_FAILED /States/A There should only be one of the following fields: [Next, End]"},
		`{"StartAt": "C", "States": {"C": {"Type": "Choice", "Choices": [{"Variable": "$.x", "BooleanEquals": true}], "Default": "C"}}}`: {
			"SCHEMA_VALIDATION_FAILED /States/C/Choices[0] These fields are required: [Next]",
			"MISSING_TRANSITION_TARGET /States/C/Choices[0]/Next Missing transition pointer",
			"MISSING_END_STATE  Workflow has no terminal state"},
		`{"StartAt": "A", "States": {"A": {"Type": "Task", "Resource": "arn:aws:lambda:us-east-1:000000000000:function:f", "End": true, "Retry": [{"ErrorEquals": ["X"], "BackoffRate": 0.5}]}}}`: {
			"SCHEMA_VALIDATION_FAILED /States/A/Retry[0]/BackoffRate Minimum value is 1.0"},
		`{"StartAt": "A", "States": {"A": {"Type": "Pass", "Retry": [{"ErrorEquals": ["X"]}], "End": true}}}`: {
			"SCHEMA_VALIDATION_FAILED /States/A Field 'Retry' is not supported"},
		`{not json`:       {"INVALID_JSON_DESCRIPTION [Source: (String)\"{not json\"; line: 1, column: 2] Unexpected character ('n' (code 110)): was expecting double-quote to start field name\n at [Source: (String)\"{not json\"; line: 1, column: 2]"},
		`{"StartAt": "A"`: {"INVALID_JSON_DESCRIPTION " + eofLoc + " Unexpected end-of-input: expected close marker for Object (start marker at " + startLoc + ")\n at " + eofLoc},
	} {
		out := must(e.sfn.ValidateStateMachineDefinition(ctx, &sfn.ValidateStateMachineDefinitionInput{Definition: aws.String(def)}))
		var got []string
		for _, d := range out.Diagnostics {
			got = append(got, aws.ToString(d.Code)+" "+aws.ToString(d.Location)+" "+aws.ToString(d.Message))
		}
		if strings.Join(got, "|") != strings.Join(want, "|") {
			t.Errorf("%s:\n got  %q\n want %q", def, got, want)
		}
	}
}

func TestDistributedMapRun(t *testing.T) {
	e := setup(t)
	def := func(tolerate string) string {
		return `{"StartAt": "M", "States": {"M": {"Type": "Map", "ItemsPath": "$.items", "MaxConcurrency": 1,` + tolerate + `
		  "ItemProcessor": {"ProcessorConfig": {"Mode": "DISTRIBUTED", "ExecutionType": "STANDARD"}, "StartAt": "C", "States": {
		    "C": {"Type": "Choice", "Choices": [{"Variable": "$.ok", "BooleanEquals": false, "Next": "F"}], "Default": "S"},
		    "S": {"Type": "Succeed"}, "F": {"Type": "Fail", "Error": "Bad"}}}, "End": true}}}`
	}
	items := `{"items": [{"ok": true}, {"ok": false}, {"ok": true}]}`
	runOf := func(exec string) *sfn.DescribeMapRunOutput {
		list := must(e.sfn.ListMapRuns(ctx, &sfn.ListMapRunsInput{ExecutionArn: aws.String(exec)}))
		if len(list.MapRuns) != 1 {
			t.Fatalf("%d map runs, want 1", len(list.MapRuns))
		}
		return must(e.sfn.DescribeMapRun(ctx, &sfn.DescribeMapRunInput{MapRunArn: list.MapRuns[0].MapRunArn}))
	}

	strict := e.wait(t, e.start(t, e.machine(t, "strict", def("")), items))
	if strict.Status != types.ExecutionStatusFailed || aws.ToString(strict.Error) != "States.ExceedToleratedFailureThreshold" {
		t.Fatalf("strict run: %s %s", strict.Status, aws.ToString(strict.Error))
	}
	run := runOf(aws.ToString(strict.ExecutionArn))
	if run.Status != types.MapRunStatusFailed || run.ItemCounts.Failed != 1 || run.ItemCounts.Succeeded != 1 || run.ItemCounts.Pending != 1 || run.MaxConcurrency != 1 {
		t.Fatalf("strict map run: %s %+v", run.Status, run.ItemCounts)
	}

	loose := e.wait(t, e.start(t, e.machine(t, "loose", def(`"ToleratedFailureCount": 1,`)), items))
	if loose.Status != types.ExecutionStatusSucceeded {
		t.Fatalf("tolerant run: %s %s", loose.Status, aws.ToString(loose.Error))
	}
	run = runOf(aws.ToString(loose.ExecutionArn))
	if run.Status != types.MapRunStatusSucceeded || run.ItemCounts.Total != 3 || run.ItemCounts.Succeeded != 2 || run.ItemCounts.Failed != 1 {
		t.Fatalf("tolerant map run: %s %+v", run.Status, run.ItemCounts)
	}
	kids := must(e.sfn.ListExecutions(ctx, &sfn.ListExecutionsInput{MapRunArn: run.MapRunArn}))
	if len(kids.Executions) != 3 {
		t.Fatalf("%d child executions, want 3", len(kids.Executions))
	}
	_, err := e.sfn.UpdateMapRun(ctx, &sfn.UpdateMapRunInput{MapRunArn: run.MapRunArn, MaxConcurrency: aws.Int32(5)})
	if got := errMsg(t, err); got != "Cannot update completed MapRun "+aws.ToString(run.MapRunArn) {
		t.Fatalf("update of a finished run: %q", got)
	}
	_, err = e.sfn.DescribeMapRun(ctx, &sfn.DescribeMapRunInput{MapRunArn: aws.String(aws.ToString(run.MapRunArn) + "0")})
	if got := errMsg(t, err); !strings.HasPrefix(got, "Resource not found: ") {
		t.Fatalf("unknown map run: %q", got)
	}
}

func TestRedriveResumesAtTheFailedState(t *testing.T) {
	e := setup(t)
	sm := e.machine(t, "redrive", `{"StartAt": "First", "States": {"First": {"Type": "Pass", "Next": "Second"}, "Second": {"Type": "Fail", "Error": "Nope"}}}`)
	run := e.start(t, sm, `{}`)
	if d := e.wait(t, run); d.RedriveStatus != types.ExecutionRedriveStatusRedrivable {
		t.Fatalf("failed run: %s", d.RedriveStatus)
	}
	out := must(e.sfn.RedriveExecution(ctx, &sfn.RedriveExecutionInput{ExecutionArn: aws.String(run), ClientToken: aws.String("tok")}))
	again := must(e.sfn.RedriveExecution(ctx, &sfn.RedriveExecutionInput{ExecutionArn: aws.String(run), ClientToken: aws.String("tok")}))
	if !out.RedriveDate.Equal(*again.RedriveDate) {
		t.Fatal("the same client token must return the same redrive date")
	}
	d := e.wait(t, run)
	if aws.ToInt32(d.RedriveCount) != 1 || d.Status != types.ExecutionStatusFailed {
		t.Fatalf("after redrive: %s, count %d", d.Status, aws.ToInt32(d.RedriveCount))
	}
	ev := e.history(t, run)
	if count(ev, types.HistoryEventTypeExecutionRedriven) != 1 || count(ev, types.HistoryEventTypePassStateEntered) != 1 || count(ev, types.HistoryEventTypeFailStateEntered) != 1 || count(ev, types.HistoryEventTypeExecutionFailed) != 2 {
		t.Fatalf("history after redrive: redriven %d, first entered %d, fail entered %d", count(ev, types.HistoryEventTypeExecutionRedriven),
			count(ev, types.HistoryEventTypePassStateEntered), count(ev, types.HistoryEventTypeFailStateEntered))
	}
	ok := e.wait(t, e.start(t, e.machine(t, "fine", `{"StartAt": "P", "States": {"P": {"Type": "Pass", "End": true}}}`), `{}`))
	_, err := e.sfn.RedriveExecution(ctx, &sfn.RedriveExecutionInput{ExecutionArn: ok.ExecutionArn})
	if got := errMsg(t, err); got != "Execution "+aws.ToString(ok.ExecutionArn)+" invalid for redrive as: Execution is SUCCEEDED and cannot be redriven" {
		t.Fatalf("redrive of a finished run: %q", got)
	}
}

func TestTestStateMocks(t *testing.T) {
	e := setup(t)
	task := `{"Type": "Task", "Resource": "arn:aws:states:::lambda:invoke", "Parameters": {"FunctionName": "f"},
		"Retry": [{"ErrorEquals": ["Busy"], "IntervalSeconds": 3, "MaxAttempts": 2}], "Catch": [{"ErrorEquals": ["States.ALL"], "Next": "Fix"}], "Next": "Done"}`
	run := func(def string, mock *types.MockInput, cfg *types.TestStateConfiguration) (*sfn.TestStateOutput, error) {
		return e.sfn.TestState(ctx, &sfn.TestStateInput{Definition: aws.String(def), RoleArn: aws.String(role), Input: aws.String(`{}`), Mock: mock, StateConfiguration: cfg})
	}
	out := must(run(task, &types.MockInput{Result: aws.String(`{"Payload": "x"}`)}, nil))
	if out.Status != types.TestExecutionStatusSucceeded || aws.ToString(out.NextState) != "Done" {
		t.Fatalf("mocked result: %s next %s", out.Status, aws.ToString(out.NextState))
	}
	_, err := run(task, &types.MockInput{Result: aws.String(`{"Payload": {"a": 1}}`)}, nil)
	if got := errMsg(t, err); got != "Mock result schema validation error: Field 'Payload' must be a string" {
		t.Fatalf("bad payload: %q", got)
	}
	busy := &types.MockInput{ErrorOutput: &types.MockErrorOutput{Error: aws.String("Busy"), Cause: aws.String("later")}}
	if out = must(run(task, busy, nil)); out.Status != types.TestExecutionStatusRetriable {
		t.Fatalf("first failure: %s", out.Status)
	}
	if out = must(run(task, busy, &types.TestStateConfiguration{RetrierRetryCount: aws.Int32(2)})); out.Status != types.TestExecutionStatusCaughtError || aws.ToString(out.NextState) != "Fix" {
		t.Fatalf("retries used up: %s", out.Status)
	}
	par := `{"Type": "Parallel", "Branches": [{"StartAt": "A", "States": {"A": {"Type": "Pass", "End": true}}}, {"StartAt": "B", "States": {"B": {"Type": "Pass", "End": true}}}], "End": true}`
	_, err = run(par, &types.MockInput{Result: aws.String(`[1]`)}, nil)
	if got := errMsg(t, err); got != "Mocked result must contain the same number of items as number of Parallel branches." {
		t.Fatalf("parallel count: %q", got)
	}
}

func TestHeartbeatTimeoutThenTaskTimedOut(t *testing.T) {
	e := setup(t)
	act := *must(e.sfn.CreateActivity(ctx, &sfn.CreateActivityInput{Name: aws.String("beat")})).ActivityArn
	sm := e.machine(t, "beats", `{"StartAt": "W", "States": {"W": {"Type": "Task", "Resource": "`+act+`", "TimeoutSeconds": 30, "HeartbeatSeconds": 1, "End": true}}}`)
	run := e.start(t, sm, `{}`)
	task := must(e.sfn.GetActivityTask(ctx, &sfn.GetActivityTaskInput{ActivityArn: aws.String(act), WorkerName: aws.String("w")}))
	must(e.sfn.SendTaskHeartbeat(ctx, &sfn.SendTaskHeartbeatInput{TaskToken: task.TaskToken}))
	begin := time.Now()
	d := e.wait(t, run)
	if d.Status != types.ExecutionStatusFailed || time.Since(begin) > 10*time.Second {
		t.Fatalf("a silent worker: %s after %s", d.Status, time.Since(begin))
	}
	_, err := e.sfn.SendTaskHeartbeat(ctx, &sfn.SendTaskHeartbeatInput{TaskToken: task.TaskToken})
	if got := errMsg(t, err); got != "Task Timed Out: '"+act+"'" {
		t.Fatalf("heartbeat after the timeout: %q", got)
	}
	_, err = e.sfn.SendTaskSuccess(ctx, &sfn.SendTaskSuccessInput{TaskToken: task.TaskToken, Output: aws.String(`{}`)})
	if got := errMsg(t, err); got != "Task Timed Out: '"+act+"'" {
		t.Fatalf("success after the timeout: %q", got)
	}
}
