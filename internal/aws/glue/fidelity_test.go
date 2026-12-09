package glue

import "testing"

func TestJacksonPretty(t *testing.T) {
	got, err := jacksonPretty(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["a","b"],"Tag":{}}]}`)
	want := "{\n  \"Version\" : \"2012-10-17\",\n  \"Statement\" : [ {\n    \"Effect\" : \"Allow\",\n    \"Action\" : [ \"a\", \"b\" ],\n    \"Tag\" : { }\n  } ]\n}"
	if err != nil || got != want {
		t.Fatalf("got %q, %v", got, err)
	}
	if _, err := jacksonPretty("not json"); err == nil {
		t.Fatal("bad JSON passed")
	}
}

func TestNormalizeJob(t *testing.T) {
	// A job sized by capacity only shows that many G.1X workers; one with no version is a legacy job.
	j := obj{"Command": obj{"Name": "glueetl"}, "MaxCapacity": float64(2)}
	if err := normalizeJob(j); err != nil || j["NumberOfWorkers"] != 2 || j["WorkerType"] != "G.1X" || j["Timeout"] != 480 || j["GlueVersion"] != "0.9" {
		t.Fatalf("%v %v", j, err)
	}
	if err := normalizeJob(obj{"GlueVersion": "9.9"}); err == nil {
		t.Fatal("a Glue version that does not exist passed")
	}
}
