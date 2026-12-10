package ssm_test

import (
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
	"github.com/aws/aws-sdk-go-v2/service/ssm/types"
)

// run starts a runbook and waits for its end.
func runBook(t *testing.T, c *ssm.Client, content string, params map[string][]string) *types.AutomationExecution {
	t.Helper()
	must(c.CreateDocument(ctx, &ssm.CreateDocumentInput{Name: aws.String("book"), Content: aws.String(content), DocumentType: types.DocumentTypeAutomation, DocumentFormat: types.DocumentFormatJson}))
	id := must(c.StartAutomationExecution(ctx, &ssm.StartAutomationExecutionInput{DocumentName: aws.String("book"), Parameters: params})).AutomationExecutionId
	for range 100 {
		e := must(c.GetAutomationExecution(ctx, &ssm.GetAutomationExecutionInput{AutomationExecutionId: id})).AutomationExecution
		switch e.AutomationExecutionStatus {
		case types.AutomationExecutionStatusSuccess, types.AutomationExecutionStatusFailed, types.AutomationExecutionStatusTimedout:
			return e
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("the runbook did not end")
	return nil
}

func TestRunbookAPISteps(t *testing.T) {
	c, _ := setup(t)
	put(c, "/src", "hello", types.ParameterTypeString)
	e := runBook(t, c, `{"schemaVersion":"0.3","parameters":{"Src":{"type":"String"}},"outputs":["read.V"],"mainSteps":[
{"name":"read","action":"aws:executeAwsApi","inputs":{"Service":"ssm","Api":"GetParameter","Name":"{{Src}}"},"outputs":[{"Name":"V","Selector":"$.Parameter.Value","Type":"String"}]},
{"name":"write","action":"aws:executeAwsApi","isEnd":true,"inputs":{"Service":"ssm","Api":"PutParameter","Name":"/dst","Value":"{{read.V}}-x","Type":"String"}}]}`, map[string][]string{"Src": {"/src"}})
	if e.AutomationExecutionStatus != types.AutomationExecutionStatusSuccess || e.Outputs["read.V"][0] != "hello" {
		t.Fatalf("run = %v / %v", e.AutomationExecutionStatus, e.Outputs)
	}
	if got := get(t, c, "/dst").Value; aws.ToString(got) != "hello-x" {
		t.Fatalf("written value = %q", aws.ToString(got))
	}
}

func TestRunbookFailureAndBranch(t *testing.T) {
	c, _ := setup(t)
	e := runBook(t, c, `{"schemaVersion":"0.3","mainSteps":[
{"name":"read","action":"aws:executeAwsApi","inputs":{"Service":"ssm","Api":"GetParameter","Name":"/missing"}},
{"name":"never","action":"aws:sleep","inputs":{"Duration":"PT1S"}}]}`, nil)
	if e.AutomationExecutionStatus != types.AutomationExecutionStatusFailed || e.StepExecutions[1].StepStatus != "Pending" {
		t.Fatalf("a failed step must fail the run and leave the next step Pending: %v %v", e.AutomationExecutionStatus, e.StepExecutions)
	}
}

func TestRunbookStepTimeout(t *testing.T) {
	c, _ := setup(t)
	e := runBook(t, c, `{"schemaVersion":"0.3","parameters":{"Pause":{"type":"String"}},"mainSteps":[{"name":"slow","action":"aws:sleep","timeoutSeconds":1,"inputs":{"Duration":"{{ Pause }}"}}]}`, map[string][]string{"Pause": {"PT60S"}})
	if e.AutomationExecutionStatus != types.AutomationExecutionStatusTimedout || e.StepExecutions[0].StepStatus != "TimedOut" {
		t.Fatalf("run = %v %v", e.AutomationExecutionStatus, e.StepExecutions)
	}
}

func TestInteractiveStartStep(t *testing.T) {
	c, _ := setup(t)
	must(c.CreateDocument(ctx, &ssm.CreateDocumentInput{Name: aws.String("ibook"), Content: aws.String("schemaVersion: \"0.3\"\nmainSteps:\n  - name: sleepStep\n    action: aws:sleep\n    inputs:\n      Duration: PT2M\n"), DocumentType: types.DocumentTypeAutomation, DocumentFormat: types.DocumentFormatYaml}))
	id := must(c.StartAutomationExecution(ctx, &ssm.StartAutomationExecutionInput{DocumentName: aws.String("ibook"), Mode: types.ExecutionModeInteractive})).AutomationExecutionId
	must(c.SendAutomationSignal(ctx, &ssm.SendAutomationSignalInput{AutomationExecutionId: id, SignalType: types.SignalTypeStartStep, Payload: map[string][]string{"StepName": {"sleepStep"}}}))
	for range 40 {
		e := must(c.GetAutomationExecution(ctx, &ssm.GetAutomationExecutionInput{AutomationExecutionId: id})).AutomationExecution
		if len(e.StepExecutions) == 1 && e.StepExecutions[0].StepStatus == "InProgress" {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("the started step never showed InProgress")
}

// A deleted OpsItem still reads at first, then is gone (the wire teardown polls for the not-found).
func TestOpsItemGoneAfterDelete(t *testing.T) {
	c, svc := setup(t)
	id := must(c.CreateOpsItem(ctx, &ssm.CreateOpsItemInput{Title: aws.String("t"), Description: aws.String("d"), Source: aws.String("s")})).OpsItemId
	must(c.DeleteOpsItem(ctx, &ssm.DeleteOpsItemInput{OpsItemId: id}))
	if _, err := c.GetOpsItem(ctx, &ssm.GetOpsItemInput{OpsItemId: id}); err != nil {
		t.Fatalf("item should still read right after delete: %v", err)
	}
	svc.AgeDeletedOps(11 * time.Second)
	if _, err := c.GetOpsItem(ctx, &ssm.GetOpsItemInput{OpsItemId: id}); err == nil {
		t.Fatal("item should be gone after the delete has run")
	}
}
