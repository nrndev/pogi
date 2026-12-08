package generic_test

import (
	"context"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/bedrockagentruntime"
	rttypes "github.com/aws/aws-sdk-go-v2/service/bedrockagentruntime/types"
	"github.com/nrndev/pogi"
)

func textDoc(s string) rttypes.RerankSource {
	return rttypes.RerankSource{Type: rttypes.RerankSourceTypeInline, InlineDocumentSource: &rttypes.RerankDocument{Type: rttypes.RerankDocumentTypeText,
		TextDocument: &rttypes.RerankTextDocument{Text: aws.String(s)}}}
}

// Rerank puts the source that shares most words with the query first, and refuses what AWS refuses.
func TestBedrockRuntimeRerank(t *testing.T) {
	ctx := context.Background()
	rt := bedrockagentruntime.NewFromConfig(aiStart(t, pogi.Config{}))
	cfg := func(arn string, n int32) *rttypes.RerankingConfiguration {
		return &rttypes.RerankingConfiguration{Type: rttypes.RerankingConfigurationTypeBedrockRerankingModel, BedrockRerankingConfiguration: &rttypes.BedrockRerankingConfiguration{
			NumberOfResults: aws.Int32(n), ModelConfiguration: &rttypes.BedrockRerankingModelConfiguration{ModelArn: aws.String(arn)}}}
	}
	q := []rttypes.RerankQuery{{Type: rttypes.RerankQueryContentTypeText, TextQuery: &rttypes.RerankTextDocument{Text: aws.String("which metal is liquid")}}}
	src := []rttypes.RerankSource{textDoc("a haiku is a poem"), textDoc("mercury is a metal that is liquid")}
	arn := "arn:aws:bedrock:us-east-1::foundation-model/amazon.rerank-v1:0"
	out, err := rt.Rerank(ctx, &bedrockagentruntime.RerankInput{Queries: q, Sources: src, RerankingConfiguration: cfg(arn, 2)})
	if err != nil || len(out.Results) != 2 || aws.ToInt32(out.Results[0].Index) != 1 {
		t.Fatalf("rerank: %v %+v", err, out)
	}
	if _, err := rt.Rerank(ctx, &bedrockagentruntime.RerankInput{Queries: q, Sources: src, RerankingConfiguration: cfg(arn, 3)}); err == nil || !strings.Contains(err.Error(), "exceeds the number of sources") {
		t.Fatalf("too many results: %v", err)
	}
	if _, err := rt.Rerank(ctx, &bedrockagentruntime.RerankInput{Queries: q, Sources: src, RerankingConfiguration: cfg("cohere.rerank-v3-5:0", 1)}); err == nil || !strings.Contains(err.Error(), "model ARN for reranking is invalid") {
		t.Fatalf("bare model id: %v", err)
	}
}

// A knowledge base or flow that does not exist is refused in AWS's words; a stream call says so inside its stream.
func TestBedrockRuntimeMissing(t *testing.T) {
	ctx := context.Background()
	rt := bedrockagentruntime.NewFromConfig(aiStart(t, pogi.Config{}))
	if _, err := rt.Retrieve(ctx, &bedrockagentruntime.RetrieveInput{KnowledgeBaseId: aws.String("KBNOTFND01"), RetrievalQuery: &rttypes.KnowledgeBaseQuery{Text: aws.String("x")}}); err == nil || !strings.Contains(err.Error(), "Knowledge Base with id KBNOTFND01 does not exist") {
		t.Fatalf("retrieve: %v", err)
	}
	if _, err := rt.GetAgentMemory(ctx, &bedrockagentruntime.GetAgentMemoryInput{AgentId: aws.String("NOTFOUND1"), AgentAliasId: aws.String("ALIASNTF1"), MemoryId: aws.String("mem-1"), MemoryType: rttypes.MemoryTypeSessionSummary}); err == nil || !strings.Contains(err.Error(), "Agent or Alias not found.") {
		t.Fatalf("memory: %v", err)
	}
	out, err := rt.InvokeFlow(ctx, &bedrockagentruntime.InvokeFlowInput{FlowIdentifier: aws.String("87a0ac3c9a"), FlowAliasIdentifier: aws.String("7d6b5868c5"),
		Inputs: []rttypes.FlowInput{{NodeName: aws.String("FlowInputNode"), NodeOutputName: aws.String("document"), Content: &rttypes.FlowInputContentMemberDocument{}}}})
	if err != nil {
		t.Fatal(err)
	}
	for range out.GetStream().Events() {
	}
	if err := out.GetStream().Err(); err == nil || !strings.Contains(err.Error(), "Resource not found, type: Flow") {
		t.Fatalf("flow stream: %v", err)
	}
}
