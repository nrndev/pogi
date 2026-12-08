package generic_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/bedrockagentruntime"
	rttypes "github.com/aws/aws-sdk-go-v2/service/bedrockagentruntime/types"
	"github.com/nrndev/pogi"
)

// A session lives ACTIVE until it is ended; invocations and steps hang off it, newest step first; only an ended
// session can be deleted; its tags go with it.
func TestBedrockRuntimeSessions(t *testing.T) {
	ctx := context.Background()
	rt := bedrockagentruntime.NewFromConfig(aiStart(t, pogi.Config{}))
	s, err := rt.CreateSession(ctx, &bedrockagentruntime.CreateSessionInput{Tags: map[string]string{"a": "b"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rt.DeleteSession(ctx, &bedrockagentruntime.DeleteSessionInput{SessionIdentifier: s.SessionId}); err == nil || !strings.Contains(err.Error(), "Cannot delete session in ACTIVE state") {
		t.Fatalf("delete of an active session: %v", err)
	}
	inv, err := rt.CreateInvocation(ctx, &bedrockagentruntime.CreateInvocationInput{SessionIdentifier: s.SessionId})
	if err != nil {
		t.Fatal(err)
	}
	for i, ts := range []string{"2024-03-01T00:00:00Z", "2024-03-01T00:00:01.123456Z"} {
		tm, _ := time.Parse(time.RFC3339Nano, ts)
		if _, err := rt.PutInvocationStep(ctx, &bedrockagentruntime.PutInvocationStepInput{SessionIdentifier: s.SessionId, InvocationIdentifier: inv.InvocationId, InvocationStepTime: aws.Time(tm),
			Payload: &rttypes.InvocationStepPayloadMemberContentBlocks{Value: []rttypes.BedrockSessionContentBlock{&rttypes.BedrockSessionContentBlockMemberText{Value: ts}}}}); err != nil {
			t.Fatalf("step %d: %v", i, err)
		}
	}
	l, err := rt.ListInvocationSteps(ctx, &bedrockagentruntime.ListInvocationStepsInput{SessionIdentifier: s.SessionId, MaxResults: aws.Int32(1)})
	if err != nil || len(l.InvocationStepSummaries) != 1 || l.NextToken == nil || l.InvocationStepSummaries[0].InvocationStepTime.Second() != 1 {
		t.Fatalf("first page: %v %+v", err, l)
	}
	if _, err := rt.ListInvocations(ctx, &bedrockagentruntime.ListInvocationsInput{SessionIdentifier: aws.String("00000000-0000-0000-0000-000000000000")}); err == nil || !strings.Contains(err.Error(), "Session with ID 00000000-0000-0000-0000-000000000000 not found") {
		t.Fatalf("unknown session: %v", err)
	}
	if e, err := rt.EndSession(ctx, &bedrockagentruntime.EndSessionInput{SessionIdentifier: s.SessionId}); err != nil || e.SessionStatus != rttypes.SessionStatusEnded {
		t.Fatalf("end: %v %+v", err, e)
	}
	if _, err := rt.UpdateSession(ctx, &bedrockagentruntime.UpdateSessionInput{SessionIdentifier: s.SessionId}); err == nil || !strings.Contains(err.Error(), "terminal state") {
		t.Fatalf("update of an ended session: %v", err)
	}
	if _, err := rt.DeleteSession(ctx, &bedrockagentruntime.DeleteSessionInput{SessionIdentifier: s.SessionId}); err != nil {
		t.Fatal(err)
	}
	if _, err := rt.ListTagsForResource(ctx, &bedrockagentruntime.ListTagsForResourceInput{ResourceArn: s.SessionArn}); err == nil || !strings.Contains(err.Error(), "Session resource not found.") {
		t.Fatalf("tags of a deleted session: %v", err)
	}
}
