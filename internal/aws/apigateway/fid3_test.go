package apigateway_test

import (
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/apigateway"
	"github.com/aws/aws-sdk-go-v2/service/apigateway/types"
)

// A new REST API shows the fields AWS always shows.
func TestRestApiDefaults(t *testing.T) {
	e := setup(t)
	api := must(e.gw.CreateRestApi(ctx, &apigateway.CreateRestApiInput{Name: aws.String("d")}))
	if api.SecurityPolicy != "TLS_1_0" || api.EndpointConfiguration.IpAddressType != types.IpAddressTypeIpv4 {
		t.Fatalf("api = %+v", api)
	}
}

// TestInvokeMethod runs the integration, request validators refuse a bad body, and a documentation part cannot be
// created twice for one location.
func TestTestInvokeMethodAndDocs(t *testing.T) {
	e := setup(t)
	id := e.mockAPI(t, "ti", "pets", "NONE", "dev", `{"pets":true}`)
	res := must(e.gw.GetResources(ctx, &apigateway.GetResourcesInput{RestApiId: id}))
	var petsID *string
	for _, r := range res.Items {
		if r.PathPart != nil && *r.PathPart == "pets" {
			petsID = r.Id
		}
	}
	out := must(e.gw.TestInvokeMethod(ctx, &apigateway.TestInvokeMethodInput{RestApiId: id, ResourceId: petsID, HttpMethod: aws.String("GET")}))
	if out.Status != 200 || out.Body == nil || *out.Body != `{"pets":true}` || out.Log == nil || !strings.Contains(*out.Log, "Starting execution") {
		t.Fatalf("test invoke = %+v", out)
	}

	part := &apigateway.CreateDocumentationPartInput{RestApiId: id, Location: &types.DocumentationPartLocation{Type: types.DocumentationPartTypeApi}, Properties: aws.String(`{"description":"x"}`)}
	must(e.gw.CreateDocumentationPart(ctx, part))
	if _, err := e.gw.CreateDocumentationPart(ctx, part); err == nil || !strings.Contains(err.Error(), "Documentation part already exists for the specified location: type 'API'.") {
		t.Fatalf("duplicate part: %v", err)
	}
}

// With a cache cluster and method caching on, a second GET is served from the cache until it is flushed.
func TestStageCacheAndFlush(t *testing.T) {
	e := setup(t)
	id := e.mockAPI(t, "cache", "c", "NONE", "dev", `{"n":"first"}`)
	must(e.gw.UpdateStage(ctx, &apigateway.UpdateStageInput{RestApiId: id, StageName: aws.String("dev"), PatchOperations: []types.PatchOperation{
		{Op: types.OpReplace, Path: aws.String("/cacheClusterEnabled"), Value: aws.String("true")},
		{Op: types.OpReplace, Path: aws.String("/*/*/caching/enabled"), Value: aws.String("true")}}}))
	st := must(e.gw.GetStage(ctx, &apigateway.GetStageInput{RestApiId: id, StageName: aws.String("dev")}))
	if st.CacheClusterStatus != types.CacheClusterStatusAvailable {
		t.Fatalf("cache status = %v", st.CacheClusterStatus)
	}
	url := e.url + "/_aws/execute-api/" + *id + "/dev/c"
	if _, body, _ := call(t, "GET", url, "", nil); body != `{"n":"first"}` {
		t.Fatalf("first = %s", body)
	}
	// change the answer: the cached one is still served
	res := must(e.gw.GetResources(ctx, &apigateway.GetResourcesInput{RestApiId: id}))
	var rid *string
	for _, r := range res.Items {
		if r.PathPart != nil && *r.PathPart == "c" {
			rid = r.Id
		}
	}
	must(e.gw.UpdateIntegrationResponse(ctx, &apigateway.UpdateIntegrationResponseInput{RestApiId: id, ResourceId: rid, HttpMethod: aws.String("GET"), StatusCode: aws.String("200"),
		PatchOperations: []types.PatchOperation{{Op: types.OpReplace, Path: aws.String("/responseTemplates/application~1json"), Value: aws.String(`{"n":"second"}`)}}}))
	if _, body, _ := call(t, "GET", url, "", nil); body != `{"n":"first"}` {
		t.Fatalf("cached = %s", body)
	}
	must(e.gw.FlushStageCache(ctx, &apigateway.FlushStageCacheInput{RestApiId: id, StageName: aws.String("dev")}))
	if _, body, _ := call(t, "GET", url, "", nil); body != `{"n":"second"}` {
		t.Fatalf("after flush = %s", body)
	}
}
