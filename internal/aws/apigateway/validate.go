package apigateway

import (
	"encoding/json"
	"regexp"

	"github.com/google/jsonschema-go/jsonschema"
)

// bodyMatches reports whether the JSON body satisfies the model's JSON schema. A schema that cannot be read, or a
// body that is not JSON, counts as not matching, like API Gateway's request validator.
func bodyMatches(schema string, body []byte) bool {
	var s jsonschema.Schema
	if json.Unmarshal([]byte(schema), &s) != nil {
		return false
	}
	rs, err := s.Resolve(nil)
	if err != nil {
		return false
	}
	var v any
	if json.Unmarshal(body, &v) != nil {
		return false
	}
	return rs.Validate(v) == nil
}

// bodyMatchesRe is true when s matches the whole of pattern.
func bodyMatchesRe(pattern, s string) bool {
	ok, _ := regexp.MatchString("^(?:"+pattern+")$", s)
	return ok
}
