package apigateway

import (
	"encoding/json"
	"errors"
	"regexp"

	"github.com/google/jsonschema-go/jsonschema"
)

// bodyMatches reports whether the JSON body satisfies the model's JSON schema. A schema that cannot be read, or a
// body that is not JSON, counts as not matching, like API Gateway's request validator.
func bodyMatches(schema string, body []byte) bool { return bodyIssue(schema, body) == nil }

var errBadModel = errors.New("the model or the body is not valid JSON")

// bodyIssue is why body does not satisfy the schema, or nil when it does.
func bodyIssue(schema string, body []byte) error {
	// API Gateway models are draft-04; the library resolves $schema and refuses that draft, so it is left out
	var raw map[string]any
	if json.Unmarshal([]byte(schema), &raw) != nil {
		return errBadModel
	}
	delete(raw, "$schema")
	clean, _ := json.Marshal(raw)
	var s jsonschema.Schema
	if json.Unmarshal(clean, &s) != nil {
		return errBadModel
	}
	rs, err := s.Resolve(nil)
	if err != nil {
		return errBadModel
	}
	var v any
	if json.Unmarshal(body, &v) != nil {
		return errBadModel
	}
	return rs.Validate(v)
}

// bodyMatchesRe is true when s matches the whole of pattern.
func bodyMatchesRe(pattern, s string) bool {
	ok, _ := regexp.MatchString("^(?:"+pattern+")$", s)
	return ok
}
