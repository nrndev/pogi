package apigateway

import (
	"net/http/httptest"
	"testing"
)

func TestBodyMatchesDraft04(t *testing.T) {
	sc := `{"$schema": "http://json-schema.org/draft-04/schema#", "type": "object", "required": ["name"], "properties": {"name": {"type": "string"}}}`
	if !bodyMatches(sc, []byte(`{"name":"w"}`)) || bodyMatches(sc, []byte(`{"nope":1}`)) {
		t.Fatal("a draft-04 model must accept a good body and refuse a bad one")
	}
}

func TestJSONToYAML(t *testing.T) {
	out, err := jsonToYAML([]byte(`{"openapi":"3.0.1","servers":[{"url":"u","variables":{"b":{"default":"p"}}}],"paths":{"/pets":{"get":{"responses":{"200":{"content":{}}}}}},"l":[]}`))
	want := "openapi: \"3.0.1\"\nservers:\n- url: \"u\"\n  variables:\n    b:\n      default: \"p\"\npaths:\n  /pets:\n    get:\n      responses:\n        \"200\":\n          content: {}\nl: []\n"
	if err != nil || string(out) != want {
		t.Fatalf("%v\n%s", err, out)
	}
}

func TestJacksonPretty(t *testing.T) {
	got := jacksonPretty(`{"a":"x","b":[1,2],"c":{"d":true},"e":{},"f":[]}`)
	want := "{\n  \"a\" : \"x\",\n  \"b\" : [ 1, 2 ],\n  \"c\" : {\n    \"d\" : true\n  },\n  \"e\" : { },\n  \"f\" : [ ]\n}"
	if got != want {
		t.Fatalf("got\n%s", got)
	}
	if jacksonPretty("not json") != "not json" {
		t.Fatal("text that is not JSON is kept as it came")
	}
}

func TestDocPagePosition(t *testing.T) {
	parts := []*DocPart{{Location: DocLocation{Type: "RESOURCE", Path: "/widgets"}}, {Location: DocLocation{Type: "API"}}, {Location: DocLocation{Type: "MODEL", Name: "W"}}}
	out, err := docPage(httptest.NewRequest("GET", "/?limit=2", nil), parts)
	if err != nil || out["position"] != "RESOURCE::/widgets::" {
		t.Fatalf("%v %v", out, err)
	}
	out, _ = docPage(httptest.NewRequest("GET", "/?position=garbage", nil), parts)
	if n := len(out["item"].([]*DocPart)); n != 0 || out["position"] != nil {
		t.Fatal("a position past every key is an empty last page")
	}
}

func TestAuthorizerResultCache(t *testing.T) {
	s := &Service{}
	ttl := 60
	x := &call{apiID: "a", stage: "s", authz: &Authorizer{ID: "z", AuthorizerResultTtlInSeconds: &ttl}}
	runs := 0
	fn := func() (map[string]any, error) { runs++; return map[string]any{"n": runs}, nil }
	s.authorize(x, []string{"tok"}, fn)
	s.authorize(x, []string{"tok"}, fn)
	s.authorize(x, []string{"other"}, fn)
	if runs != 2 {
		t.Fatalf("the same identity must be served from the cache: %d runs", runs)
	}
	s.flushAuthorizers("a", "s")
	s.authorize(x, []string{"tok"}, fn)
	if runs != 3 {
		t.Fatalf("a flush must empty the cache: %d runs", runs)
	}
	zero := 0
	x.authz.AuthorizerResultTtlInSeconds = &zero
	s.authorize(x, []string{"tok"}, fn)
	s.authorize(x, []string{"tok"}, fn)
	if runs != 5 {
		t.Fatalf("a TTL of 0 turns the cache off: %d runs", runs)
	}
}
