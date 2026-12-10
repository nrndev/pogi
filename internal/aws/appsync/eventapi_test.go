package appsync_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/appsync"
	"github.com/aws/aws-sdk-go-v2/service/appsync/types"
)

func iamModes() []types.AuthMode { return []types.AuthMode{{AuthType: types.AuthenticationTypeAwsIam}} }

func eventCfg() *types.EventConfig {
	return &types.EventConfig{AuthProviders: []types.AuthProvider{{AuthType: types.AuthenticationTypeAwsIam}},
		ConnectionAuthModes: iamModes(), DefaultPublishAuthModes: iamModes(), DefaultSubscribeAuthModes: iamModes()}
}

func TestEventAPILifecycle(t *testing.T) {
	e := setup(t)
	api := must(e.as.CreateApi(ctx, &appsync.CreateApiInput{Name: aws.String("evt"), EventConfig: eventCfg()})).Api
	id := aws.ToString(api.ApiId)
	if api.Tags == nil || api.Dns["HTTP"] == "" {
		t.Fatalf("api %+v", api)
	}
	// a GraphQL API's id is not an Event API's
	g := e.api(&appsync.CreateGraphqlApiInput{Name: aws.String("g"), AuthenticationType: types.AuthenticationTypeApiKey}, "type Query { a: String }")
	if _, err := e.as.GetApi(ctx, &appsync.GetApiInput{ApiId: &g}); err == nil || !strings.Contains(err.Error(), "NotFoundException") {
		t.Fatalf("GetApi on a GraphQL id: %v", err)
	}
	ns := must(e.as.CreateChannelNamespace(ctx, &appsync.CreateChannelNamespaceInput{ApiId: &id, Name: aws.String("chat")})).ChannelNamespace
	if aws.ToString(ns.ChannelNamespaceArn) != aws.ToString(api.ApiArn)+"/channelNamespace/chat" {
		t.Fatalf("namespace arn %s", aws.ToString(ns.ChannelNamespaceArn))
	}
	if _, err := e.as.CreateChannelNamespace(ctx, &appsync.CreateChannelNamespaceInput{ApiId: &id, Name: aws.String("chat")}); err == nil || !strings.Contains(err.Error(), "Channel namespace already exists.") {
		t.Fatalf("duplicate: %v", err)
	}
	// an Event API takes data sources through the same calls
	must(e.as.CreateDataSource(ctx, &appsync.CreateDataSourceInput{ApiId: &id, Name: aws.String("none"), Type: types.DataSourceTypeNone}))
	if got := must(e.as.ListDataSources(ctx, &appsync.ListDataSourcesInput{ApiId: &id})).DataSources; len(got) != 1 {
		t.Fatalf("event data sources %+v", got)
	}
	// tags work on both ARNs and fail alike for a reserved key
	must(e.as.TagResource(ctx, &appsync.TagResourceInput{ResourceArn: ns.ChannelNamespaceArn, Tags: map[string]string{"Env": "x"}}))
	if got := must(e.as.ListTagsForResource(ctx, &appsync.ListTagsForResourceInput{ResourceArn: ns.ChannelNamespaceArn})).Tags; got["Env"] != "x" {
		t.Fatalf("tags %v", got)
	}
	if _, err := e.as.TagResource(ctx, &appsync.TagResourceInput{ResourceArn: api.ApiArn, Tags: map[string]string{"aws:x": "y"}}); err == nil || !strings.Contains(err.Error(), "Invalid tag key") {
		t.Fatalf("reserved key: %v", err)
	}
	// a mode that no auth provider declares is refused
	bad := eventCfg()
	bad.ConnectionAuthModes = []types.AuthMode{{AuthType: types.AuthenticationTypeApiKey}}
	if _, err := e.as.UpdateApi(ctx, &appsync.UpdateApiInput{ApiId: &id, Name: aws.String("evt"), EventConfig: bad}); err == nil || !strings.Contains(err.Error(), "connect auth contains an invalid auth type") {
		t.Fatalf("update: %v", err)
	}
	if _, err := e.as.CreateApi(ctx, &appsync.CreateApiInput{Name: aws.String(strings.Repeat("n", 51)), EventConfig: eventCfg()}); err == nil || !strings.Contains(err.Error(), "less than or equal to 50") {
		t.Fatalf("long name: %v", err)
	}
	must(e.as.DeleteApi(ctx, &appsync.DeleteApiInput{ApiId: &id}))
	if _, err := e.as.GetChannelNamespace(ctx, &appsync.GetChannelNamespaceInput{ApiId: &id, Name: aws.String("chat")}); err == nil {
		t.Fatal("namespace outlived its API")
	}
}

// A tag key that starts with aws: is refused when the API is created, as TagResource refuses it.
func TestCreateGraphqlApiRefusesAWSTagKey(t *testing.T) {
	e := setup(t)
	_, err := e.as.CreateGraphqlApi(ctx, &appsync.CreateGraphqlApiInput{Name: aws.String("t"), AuthenticationType: types.AuthenticationTypeApiKey, Tags: map[string]string{"AWS:x": "y"}})
	var bad *types.BadRequestException
	if !errors.As(err, &bad) {
		t.Fatalf("got %v, want BadRequestException", err)
	}
}

func TestTypesAndAssociations(t *testing.T) {
	e := setup(t)
	g := aws.ToString(must(e.as.CreateGraphqlApi(ctx, &appsync.CreateGraphqlApiInput{Name: aws.String("g"), AuthenticationType: types.AuthenticationTypeApiKey})).GraphqlApi.ApiId)
	mk := func(def string) {
		t.Helper()
		must(e.as.CreateType(ctx, &appsync.CreateTypeInput{ApiId: &g, Definition: aws.String(def), Format: types.TypeDefinitionFormatSdl}))
	}
	mk("type Blog { id: ID! title: String }")
	mk("type Post { id: ID! blog: Blog }")
	if _, err := e.as.CreateType(ctx, &appsync.CreateTypeInput{ApiId: &g, Definition: aws.String("type Blog { id: ID }"), Format: types.TypeDefinitionFormatSdl}); err == nil || !strings.Contains(err.Error(), "Type with name Blog already exists.") {
		t.Fatalf("duplicate type: %v", err)
	}
	must(e.as.UpdateType(ctx, &appsync.UpdateTypeInput{ApiId: &g, TypeName: aws.String("Blog"), Definition: aws.String("type Blog { id: ID! body: String }"), Format: types.TypeDefinitionFormatSdl}))
	got := must(e.as.GetType(ctx, &appsync.GetTypeInput{ApiId: &g, TypeName: aws.String("Blog"), Format: types.TypeDefinitionFormatSdl})).Type
	if want := "type Blog\n\n{\nid: ID!\n\n\nbody: String\n\n}\n"; aws.ToString(got.Definition) != want {
		t.Fatalf("SDL %q", aws.ToString(got.Definition))
	}
	if n := len(must(e.as.ListTypes(ctx, &appsync.ListTypesInput{ApiId: &g, Format: types.TypeDefinitionFormatSdl})).Types); n != 2 {
		t.Fatalf("%d types", n)
	}
	// a source API with a type merges; one without fails
	role := "arn:aws:iam::000000000000:role/m"
	m := aws.ToString(must(e.as.CreateGraphqlApi(ctx, &appsync.CreateGraphqlApiInput{Name: aws.String("m"), AuthenticationType: types.AuthenticationTypeApiKey, ApiType: types.GraphQLApiTypeMerged, MergedApiExecutionRoleArn: &role})).GraphqlApi.ApiId)
	as := must(e.as.AssociateSourceGraphqlApi(ctx, &appsync.AssociateSourceGraphqlApiInput{MergedApiIdentifier: &m, SourceApiIdentifier: &g})).SourceApiAssociation
	if as.SourceApiAssociationStatus != types.SourceApiAssociationStatusMergeScheduled {
		t.Fatalf("status %s", as.SourceApiAssociationStatus)
	}
	got2 := must(e.as.GetSourceApiAssociation(ctx, &appsync.GetSourceApiAssociationInput{MergedApiIdentifier: &m, AssociationId: as.AssociationId})).SourceApiAssociation
	if got2.SourceApiAssociationStatus != types.SourceApiAssociationStatusMergeSuccess {
		t.Fatalf("status %s", got2.SourceApiAssociationStatus)
	}
	if _, err := e.as.DeleteGraphqlApi(ctx, &appsync.DeleteGraphqlApiInput{ApiId: &g}); err == nil || !strings.Contains(err.Error(), "associated to a Merged API") {
		t.Fatalf("delete source: %v", err)
	}
	must(e.as.DisassociateSourceGraphqlApi(ctx, &appsync.DisassociateSourceGraphqlApiInput{MergedApiIdentifier: &m, AssociationId: as.AssociationId}))
	must(e.as.DeleteType(ctx, &appsync.DeleteTypeInput{ApiId: &g, TypeName: aws.String("Post")}))
	if got := must(e.as.ListTypes(ctx, &appsync.ListTypesInput{ApiId: &g, Format: types.TypeDefinitionFormatJson})).Types; len(got) != 1 || !strings.HasPrefix(aws.ToString(got[0].Definition), `{"name":"Blog","kind":"OBJECT","fields":`) {
		t.Fatalf("types after delete: %+v", got)
	}
}

func TestCacheEnvAndIntrospection(t *testing.T) {
	e := setup(t)
	g := aws.ToString(must(e.as.CreateGraphqlApi(ctx, &appsync.CreateGraphqlApiInput{Name: aws.String("g"), AuthenticationType: types.AuthenticationTypeApiKey})).GraphqlApi.ApiId)
	if _, err := e.as.GetApiCache(ctx, &appsync.GetApiCacheInput{ApiId: &g}); err == nil || !strings.Contains(err.Error(), "Unable to get the cache as it doesn't exist") {
		t.Fatalf("no cache: %v", err)
	}
	in := &appsync.CreateApiCacheInput{ApiId: &g, Ttl: 300, ApiCachingBehavior: types.ApiCachingBehaviorFullRequestCaching, Type: types.ApiCacheTypeSmall}
	if c := must(e.as.CreateApiCache(ctx, in)).ApiCache; c.Status != types.ApiCacheStatusCreating {
		t.Fatalf("status %s", c.Status)
	}
	if _, err := e.as.CreateApiCache(ctx, in); err == nil || !strings.Contains(err.Error(), "already enabled caching") {
		t.Fatalf("second create: %v", err)
	}
	if _, err := e.as.UpdateApiCache(ctx, &appsync.UpdateApiCacheInput{ApiId: &g, Ttl: 7200, ApiCachingBehavior: in.ApiCachingBehavior, Type: in.Type}); err == nil || !strings.Contains(err.Error(), "TTL value cannot be smaller") {
		t.Fatalf("ttl: %v", err)
	}
	// environment variables: a map is stored whole, a bad key is refused and changes nothing
	must(e.as.PutGraphqlApiEnvironmentVariables(ctx, &appsync.PutGraphqlApiEnvironmentVariablesInput{ApiId: &g, EnvironmentVariables: map[string]string{"STAGE": "dev"}}))
	if _, err := e.as.PutGraphqlApiEnvironmentVariables(ctx, &appsync.PutGraphqlApiEnvironmentVariablesInput{ApiId: &g, EnvironmentVariables: map[string]string{"1_BAD": "x"}}); err == nil || !strings.Contains(err.Error(), "Map keys must satisfy constraint") {
		t.Fatalf("bad key: %v", err)
	}
	if got := must(e.as.GetGraphqlApiEnvironmentVariables(ctx, &appsync.GetGraphqlApiEnvironmentVariablesInput{ApiId: &g})).EnvironmentVariables; got["STAGE"] != "dev" || len(got) != 1 {
		t.Fatalf("env %v", got)
	}
	// introspection of a cluster pogi cannot reach fails; an unknown id is not found
	rds := &types.RdsDataApiConfig{ResourceArn: aws.String("arn:aws:rds:us-east-1:000000000000:cluster:c"), SecretArn: aws.String("arn:aws:secretsmanager:us-east-1:000000000000:secret:s"), DatabaseName: aws.String("db")}
	id := must(e.as.StartDataSourceIntrospection(ctx, &appsync.StartDataSourceIntrospectionInput{RdsDataApiConfig: rds})).IntrospectionId
	if st := must(e.as.GetDataSourceIntrospection(ctx, &appsync.GetDataSourceIntrospectionInput{IntrospectionId: id})); st.IntrospectionStatus != types.DataSourceIntrospectionStatusFailed {
		t.Fatalf("introspection %s", st.IntrospectionStatus)
	}
	if _, err := e.as.GetDataSourceIntrospection(ctx, &appsync.GetDataSourceIntrospectionInput{IntrospectionId: aws.String("nope")}); err == nil || !strings.Contains(err.Error(), "No introspection was found") {
		t.Fatalf("unknown id: %v", err)
	}
}
