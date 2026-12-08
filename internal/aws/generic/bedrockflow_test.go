package generic_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/bedrockagent"
	"github.com/aws/aws-sdk-go-v2/service/bedrockagent/document"
	"github.com/aws/aws-sdk-go-v2/service/bedrockagent/types"
	"github.com/nrndev/pogi"
)

func flowDef() *types.FlowDefinition {
	return &types.FlowDefinition{
		Nodes: []types.FlowNode{
			{Name: aws.String("FlowInputNode"), Type: types.FlowNodeTypeInput, Outputs: []types.FlowNodeOutput{{Name: aws.String("document"), Type: types.FlowNodeIODataTypeString}},
				Configuration: &types.FlowNodeConfigurationMemberInput{}},
			{Name: aws.String("FlowOutputNode"), Type: types.FlowNodeTypeOutput, Inputs: []types.FlowNodeInput{{Name: aws.String("document"), Type: types.FlowNodeIODataTypeString, Expression: aws.String("$.data")}},
				Configuration: &types.FlowNodeConfigurationMemberOutput{}},
		},
		Connections: []types.FlowConnection{{Name: aws.String("c"), Type: types.FlowConnectionTypeData, Source: aws.String("FlowInputNode"), Target: aws.String("FlowOutputNode"),
			Configuration: &types.FlowConnectionConfigurationMemberData{Value: types.FlowDataConnectionConfiguration{SourceOutput: aws.String("document"), TargetInput: aws.String("document")}}}},
	}
}

func TestBedrockFlowVersionsAndAliases(t *testing.T) {
	ctx := context.Background()
	c := bedrockagent.NewFromConfig(aiStart(t, pogi.Config{}))
	f, err := c.CreateFlow(ctx, &bedrockagent.CreateFlowInput{Name: aws.String("f1"), ExecutionRoleArn: aws.String(agentRole), Definition: flowDef()})
	if err != nil || f.Status != types.FlowStatusNotPrepared || aws.ToString(f.Version) != "DRAFT" {
		t.Fatalf("create: %v %+v", err, f)
	}
	// a version needs a prepared flow
	var conflict *types.ConflictException
	if _, err := c.CreateFlowVersion(ctx, &bedrockagent.CreateFlowVersionInput{FlowIdentifier: f.Id}); !errors.As(err, &conflict) || !strings.Contains(err.Error(), "currently in status NotPrepared") {
		t.Fatalf("version of unprepared flow: %v", err)
	}
	if p, err := c.PrepareFlow(ctx, &bedrockagent.PrepareFlowInput{FlowIdentifier: f.Id}); err != nil || p.Status != types.FlowStatusPreparing {
		t.Fatalf("prepare: %v %+v", err, p)
	}
	if g, _ := c.GetFlow(ctx, &bedrockagent.GetFlowInput{FlowIdentifier: f.Id}); g.Status != types.FlowStatusPrepared {
		t.Fatalf("after prepare: %+v", g)
	}
	v, err := c.CreateFlowVersion(ctx, &bedrockagent.CreateFlowVersionInput{FlowIdentifier: f.Id})
	if err != nil || aws.ToString(v.Version) != "1" {
		t.Fatalf("version: %v %+v", err, v)
	}
	// the version is frozen: changing the draft leaves it alone
	if _, err := c.UpdateFlow(ctx, &bedrockagent.UpdateFlowInput{FlowIdentifier: f.Id, Name: aws.String("f1"), ExecutionRoleArn: aws.String(agentRole), Description: aws.String("changed")}); err != nil {
		t.Fatal(err)
	}
	if g, _ := c.GetFlowVersion(ctx, &bedrockagent.GetFlowVersionInput{FlowIdentifier: f.Id, FlowVersion: aws.String("1")}); g == nil || g.Description != nil {
		t.Fatalf("version changed with the draft: %+v", g)
	}
	// an alias holds its version: deleting the version or the flow is refused
	a, err := c.CreateFlowAlias(ctx, &bedrockagent.CreateFlowAliasInput{FlowIdentifier: f.Id, Name: aws.String("live"),
		RoutingConfiguration: []types.FlowAliasRoutingConfigurationListItem{{FlowVersion: aws.String("1")}}})
	if err != nil || aws.ToString(a.FlowId) != aws.ToString(f.Id) {
		t.Fatalf("alias: %v %+v", err, a)
	}
	if _, err := c.CreateFlowAlias(ctx, &bedrockagent.CreateFlowAliasInput{FlowIdentifier: f.Id, Name: aws.String("live"),
		RoutingConfiguration: []types.FlowAliasRoutingConfigurationListItem{{FlowVersion: aws.String("1")}}}); !errors.As(err, &conflict) {
		t.Fatalf("same alias name twice: %v", err)
	}
	if _, err := c.DeleteFlow(ctx, &bedrockagent.DeleteFlowInput{FlowIdentifier: f.Id}); !errors.As(err, &conflict) {
		t.Fatalf("delete flow in use: %v", err)
	}
	if _, err := c.DeleteFlowAlias(ctx, &bedrockagent.DeleteFlowAliasInput{FlowIdentifier: f.Id, AliasIdentifier: a.Id}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.DeleteFlow(ctx, &bedrockagent.DeleteFlowInput{FlowIdentifier: f.Id}); err != nil {
		t.Fatal(err)
	}
	var nf *types.ResourceNotFoundException
	if _, err := c.GetFlow(ctx, &bedrockagent.GetFlowInput{FlowIdentifier: f.Id}); !errors.As(err, &nf) || !strings.Contains(err.Error(), "Failed to retrieve resource type Flow because it doesn't exist") {
		t.Fatalf("get deleted flow: %v", err)
	}
}

func TestBedrockFlowValidation(t *testing.T) {
	ctx := context.Background()
	c := bedrockagent.NewFromConfig(aiStart(t, pogi.Config{}))
	def := flowDef()
	if r, err := c.ValidateFlowDefinition(ctx, &bedrockagent.ValidateFlowDefinitionInput{Definition: def}); err != nil || len(r.Validations) != 0 {
		t.Fatalf("valid flow: %v %+v", err, r)
	}
	def.Connections[0].Target = aws.String("Nowhere")
	r, err := c.ValidateFlowDefinition(ctx, &bedrockagent.ValidateFlowDefinitionInput{Definition: def})
	if err != nil || len(r.Validations) != 3 || r.Validations[1].Type != types.FlowValidationTypeUnknownConnectionTarget || r.Validations[1].Severity != types.FlowValidationSeverityError {
		t.Fatalf("broken flow: %v %+v", err, r)
	}
	// a flow with an error fails to prepare
	f, _ := c.CreateFlow(ctx, &bedrockagent.CreateFlowInput{Name: aws.String("bad"), ExecutionRoleArn: aws.String(agentRole), Definition: def})
	c.PrepareFlow(ctx, &bedrockagent.PrepareFlowInput{FlowIdentifier: f.Id})
	if g, _ := c.GetFlow(ctx, &bedrockagent.GetFlowInput{FlowIdentifier: f.Id}); g.Status != types.FlowStatusFailed || len(g.Validations) == 0 {
		t.Fatalf("bad flow: %+v", g)
	}
}

func TestBedrockPromptVersions(t *testing.T) {
	ctx := context.Background()
	c := bedrockagent.NewFromConfig(aiStart(t, pogi.Config{}))
	variant := types.PromptVariant{Name: aws.String("v1"), TemplateType: types.PromptTemplateTypeText,
		TemplateConfiguration: &types.PromptTemplateConfigurationMemberText{Value: types.TextPromptTemplateConfiguration{Text: aws.String("Hi {{name}}")}}}
	if _, err := c.CreatePrompt(ctx, &bedrockagent.CreatePromptInput{Name: aws.String("bad name!"), Variants: []types.PromptVariant{variant}}); err == nil {
		t.Fatal("a name that breaks the pattern was accepted")
	}
	if _, err := c.CreatePrompt(ctx, &bedrockagent.CreatePromptInput{Name: aws.String("p1"), DefaultVariant: aws.String("other"), Variants: []types.PromptVariant{variant}}); err == nil ||
		!strings.Contains(err.Error(), "Default variant must be present in the variants list") {
		t.Fatalf("default variant outside the list: %v", err)
	}
	p, err := c.CreatePrompt(ctx, &bedrockagent.CreatePromptInput{Name: aws.String("p1"), DefaultVariant: aws.String("v1"), Variants: []types.PromptVariant{variant}})
	if err != nil || aws.ToString(p.Version) != "DRAFT" {
		t.Fatalf("create: %v %+v", err, p)
	}
	v1, err := c.CreatePromptVersion(ctx, &bedrockagent.CreatePromptVersionInput{PromptIdentifier: p.Id})
	if err != nil || aws.ToString(v1.Version) != "1" || aws.ToString(v1.Arn) != aws.ToString(p.Arn)+":1" {
		t.Fatalf("version: %v %+v", err, v1)
	}
	// an update through the version's ARN lands on the draft; the version keeps its name
	if _, err := c.UpdatePrompt(ctx, &bedrockagent.UpdatePromptInput{PromptIdentifier: v1.Arn, Name: aws.String("p2"), DefaultVariant: aws.String("v1"), Variants: []types.PromptVariant{variant}}); err != nil {
		t.Fatal(err)
	}
	if g, _ := c.GetPrompt(ctx, &bedrockagent.GetPromptInput{PromptIdentifier: p.Id, PromptVersion: aws.String("1")}); aws.ToString(g.Name) != "p1" {
		t.Fatalf("version renamed: %+v", g)
	}
	if g, _ := c.GetPrompt(ctx, &bedrockagent.GetPromptInput{PromptIdentifier: p.Id}); aws.ToString(g.Name) != "p2" {
		t.Fatalf("draft not renamed: %+v", g)
	}
	if l, _ := c.ListPrompts(ctx, &bedrockagent.ListPromptsInput{PromptIdentifier: p.Id}); len(l.PromptSummaries) != 2 {
		t.Fatalf("list: %+v", l)
	}
	if _, err := c.GetPrompt(ctx, &bedrockagent.GetPromptInput{PromptIdentifier: p.Id, PromptVersion: aws.String("7")}); err == nil ||
		!strings.Contains(err.Error(), "resource type PromptVersion because it doesn't exist") {
		t.Fatalf("missing version: %v", err)
	}
}

func TestBedrockKnowledgeBaseStatesAndDocuments(t *testing.T) {
	ctx := context.Background()
	c := bedrockagent.NewFromConfig(aiStart(t, pogi.Config{}))
	kb, err := c.CreateKnowledgeBase(ctx, &bedrockagent.CreateKnowledgeBaseInput{Name: aws.String("m"), RoleArn: aws.String(agentRole),
		KnowledgeBaseConfiguration: &types.KnowledgeBaseConfiguration{Type: types.KnowledgeBaseTypeManaged,
			ManagedKnowledgeBaseConfiguration: &types.ManagedKnowledgeBaseConfiguration{EmbeddingModelType: types.EmbeddingModelTypeManaged}}})
	if err != nil || kb.KnowledgeBase.Status != types.KnowledgeBaseStatusCreating {
		t.Fatalf("create: %v %+v", err, kb)
	}
	id := kb.KnowledgeBase.KnowledgeBaseId
	if g, _ := c.GetKnowledgeBase(ctx, &bedrockagent.GetKnowledgeBaseInput{KnowledgeBaseId: id}); g.KnowledgeBase.Status != types.KnowledgeBaseStatusActive {
		t.Fatalf("get: %+v", g)
	}
	if _, err := c.ListDataSources(ctx, &bedrockagent.ListDataSourcesInput{KnowledgeBaseId: aws.String("NOSUCHKB01")}); err == nil || !strings.Contains(err.Error(), "KnowledgeBase with id NOSUCHKB01 is not found.") {
		t.Fatalf("data sources of a missing knowledge base: %v", err)
	}
	ds, err := c.CreateDataSource(ctx, &bedrockagent.CreateDataSourceInput{KnowledgeBaseId: id, Name: aws.String("d"), DataSourceConfiguration: &types.DataSourceConfiguration{
		Type: types.DataSourceTypeManagedKnowledgeBaseConnector,
		ManagedKnowledgeBaseConnectorConfiguration: &types.ManagedKnowledgeBaseConnectorConfiguration{ConnectorParameters: document.NewLazyDocument(map[string]any{"type": "CUSTOM", "version": "1", "aclEnabled": false})}}})
	if err != nil || ds.DataSource.DataDeletionPolicy != types.DataDeletionPolicyDelete || ds.DataSource.Status != types.DataSourceStatusAvailable {
		t.Fatalf("data source: %v %+v", err, ds)
	}
	custom := func(name string) types.KnowledgeBaseDocument {
		return types.KnowledgeBaseDocument{Content: &types.DocumentContent{DataSourceType: types.ContentDataSourceTypeCustom, Custom: &types.CustomContent{
			CustomDocumentIdentifier: &types.CustomDocumentIdentifier{Id: aws.String(name)}, SourceType: types.CustomSourceTypeInLine,
			InlineContent: &types.InlineContent{Type: types.InlineContentTypeText, TextContent: &types.TextContentDoc{Data: aws.String("hello")}}}}}
	}
	dsID := ds.DataSource.DataSourceId
	in, err := c.IngestKnowledgeBaseDocuments(ctx, &bedrockagent.IngestKnowledgeBaseDocumentsInput{KnowledgeBaseId: id, DataSourceId: dsID, Documents: []types.KnowledgeBaseDocument{custom("a")}})
	if err != nil || len(in.DocumentDetails) != 1 || in.DocumentDetails[0].Status != types.DocumentStatusStarting {
		t.Fatalf("ingest: %v %+v", err, in)
	}
	idf := types.DocumentIdentifier{DataSourceType: types.ContentDataSourceTypeCustom, Custom: &types.CustomDocumentIdentifier{Id: aws.String("a")}}
	if g, _ := c.GetKnowledgeBaseDocuments(ctx, &bedrockagent.GetKnowledgeBaseDocumentsInput{KnowledgeBaseId: id, DataSourceId: dsID, DocumentIdentifiers: []types.DocumentIdentifier{idf}}); g.DocumentDetails[0].Status != types.DocumentStatusIndexed {
		t.Fatalf("get documents: %+v", g)
	}
	eleven := make([]types.KnowledgeBaseDocument, 11)
	for i := range eleven {
		eleven[i] = custom("x")
	}
	if _, err := c.IngestKnowledgeBaseDocuments(ctx, &bedrockagent.IngestKnowledgeBaseDocumentsInput{KnowledgeBaseId: id, DataSourceId: dsID, Documents: eleven}); err == nil ||
		!strings.Contains(err.Error(), "The number of documents (11) exceeds the maximum allowed (10) for MANAGED knowledge base type.") {
		t.Fatalf("eleven documents: %v", err)
	}
	if _, err := c.StartIngestionJob(ctx, &bedrockagent.StartIngestionJobInput{KnowledgeBaseId: id, DataSourceId: dsID}); err == nil || !strings.Contains(err.Error(), "CUSTOM data sources don't support the StartIngestionJob operation.") {
		t.Fatalf("ingestion job on a custom source: %v", err)
	}
	if d, err := c.DeleteKnowledgeBase(ctx, &bedrockagent.DeleteKnowledgeBaseInput{KnowledgeBaseId: id}); err != nil || d.Status != types.KnowledgeBaseStatusDeleting {
		t.Fatalf("delete: %v %+v", err, d)
	}
}
