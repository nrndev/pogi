package appsync

import (
	"bytes"
	"encoding/json"
	"maps"
	"net/http"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/nrndev/pogi/internal/core"
)

var envKeyRE = regexp.MustCompile(`^[A-Za-z]+\w*$`)

// orderedMap reads the members of the JSON object under key, in the order the client sent them.
func orderedMap(body []byte, key string) (keys []string, vals map[string]string, err error) {
	var top map[string]json.RawMessage
	if err = json.Unmarshal(body, &top); err != nil {
		return nil, nil, badRequest("Invalid request body: %v", err)
	}
	raw := top[key]
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil, nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, nil, badRequest("Invalid request body: %s must be an object", key)
	}
	vals = map[string]string{}
	for dec.More() {
		k, err := dec.Token()
		if err != nil {
			return nil, nil, badRequest("Invalid request body: %v", err)
		}
		var v string
		if err := dec.Decode(&v); err != nil {
			return nil, nil, badRequest("Invalid request body: %v", err)
		}
		keys = append(keys, k.(string))
		vals[k.(string)] = v
	}
	return keys, vals, nil
}

func (s *Service) putEnv(r *http.Request, c *core.Ctx) (any, error) {
	a, err := s.api(r, c)
	if err != nil {
		return nil, err
	}
	keys, vals, err := orderedMap(core.Body(r), "environmentVariables")
	if err != nil {
		return nil, err
	}
	var parts []string
	for _, k := range keys {
		parts = append(parts, k+"="+vals[k])
	}
	shown := "{" + strings.Join(parts, ", ") + "}"
	fail := func(rule string) error {
		return badRequest("1 validation error detected: Value '%s' at 'environmentVariables' failed to satisfy constraint: %s", shown, rule)
	}
	if len(keys) > 50 {
		return nil, fail("Member must have length less than or equal to 50")
	}
	for _, k := range keys {
		if n := utf8.RuneCountInString(k); n < 2 || n > 64 || !envKeyRE.MatchString(k) {
			return nil, fail(`Map keys must satisfy constraint: [Member must have length less than or equal to 64, Member must have length greater than or equal to 2, Member must satisfy regular expression pattern: ^[A-Za-z]+\w*$]`)
		}
	}
	for _, k := range keys {
		if utf8.RuneCountInString(vals[k]) > 512 {
			return nil, fail("Map value must satisfy constraint: [Member must have length less than or equal to 512, Member must have length greater than or equal to 0]")
		}
	}
	a.EnvVars = vals
	return map[string]any{"environmentVariables": envOut(vals)}, nil
}

func envOut(m map[string]string) map[string]string { return maps.Clone(orEmpty(m)) }

func orEmpty(m map[string]string) map[string]string {
	if m == nil {
		return map[string]string{}
	}
	return m
}

func (s *Service) getEnv(r *http.Request, c *core.Ctx) (any, error) {
	a, err := s.api(r, c)
	if err != nil {
		return nil, err
	}
	return map[string]any{"environmentVariables": envOut(a.EnvVars)}, nil
}
