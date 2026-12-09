package appconfig

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

const flagsHelper = "Error invoking extension AppConfig Feature Flags Helper: Invalid 'Content' data"

// flagType names the JSON type of v as feature flag constraints do.
func flagType(v any) string {
	switch v.(type) {
	case string:
		return "string"
	case float64:
		return "number"
	case bool:
		return "boolean"
	case []any:
		return "array"
	}
	return "other"
}

// checkConstraint says whether v satisfies a flag attribute's constraints.
func checkConstraint(c map[string]any, v any) error {
	t, _ := c["type"].(string)
	if t != "" && flagType(v) != t {
		return fmt.Errorf("not a %s", t)
	}
	if e, ok := c["enum"].([]any); ok {
		found := false
		for _, x := range e {
			found = found || fmt.Sprint(x) == fmt.Sprint(v)
		}
		if !found {
			return fmt.Errorf("not in the enum")
		}
	}
	switch v := v.(type) {
	case string:
		if p, ok := c["pattern"].(string); ok {
			if re, err := regexp.Compile(p); err == nil && !re.MatchString(v) {
				return fmt.Errorf("does not match the pattern")
			}
		}
		if m, ok := c["minLength"].(float64); ok && float64(utf8.RuneCountInString(v)) < m {
			return fmt.Errorf("too short")
		}
		if m, ok := c["maxLength"].(float64); ok && float64(utf8.RuneCountInString(v)) > m {
			return fmt.Errorf("too long")
		}
	case float64:
		if m, ok := c["minimum"].(float64); ok && v < m {
			return fmt.Errorf("under the minimum")
		}
		if m, ok := c["maximum"].(float64); ok && v > m {
			return fmt.Errorf("over the maximum")
		}
	case []any:
		if el, ok := c["elements"].(map[string]any); ok {
			for _, x := range v {
				if err := checkConstraint(el, x); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// storeFlags checks a feature flag document the way AWS's Feature Flags extension does and returns
// what is stored: the document with _createdAt and _updatedAt on every flag and value.
func storeFlags(content []byte, at time.Time) ([]byte, error) {
	bad := badRequest("%s", flagsHelper)
	var doc map[string]any
	if json.Unmarshal(content, &doc) != nil {
		return nil, badRequest("%s", flagsHelper)
	}
	if v, ok := doc["version"].(string); !ok || v != "1" {
		return nil, bad
	}
	flags, ok := doc["flags"].(map[string]any)
	if !ok {
		return nil, bad
	}
	values, _ := doc["values"].(map[string]any)
	if doc["values"] != nil && values == nil {
		return nil, bad
	}
	stamp := at.Format("2006-01-02T15:04:05.000Z")
	for name, f := range flags {
		fl, ok := f.(map[string]any)
		if !ok {
			return nil, bad
		}
		if n, ok := fl["name"].(string); !ok || n == "" {
			return nil, bad
		}
		fl["_createdAt"], fl["_updatedAt"] = stamp, stamp
		attrs, _ := fl["attributes"].(map[string]any)
		val, present := values[name].(map[string]any)
		if !present {
			continue
		}
		if _, ok := val["enabled"].(bool); !ok {
			return nil, bad
		}
		for k, x := range val {
			if k == "enabled" || strings.HasPrefix(k, "_") {
				continue
			}
			a, declared := attrs[k].(map[string]any)
			if !declared {
				return nil, bad
			}
			if c, ok := a["constraints"].(map[string]any); ok && checkConstraint(c, x) != nil {
				return nil, bad
			}
		}
		val["_createdAt"], val["_updatedAt"] = stamp, stamp
	}
	for name := range values {
		if _, ok := flags[name]; !ok {
			return nil, bad
		}
	}
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(doc); err != nil {
		return nil, bad
	}
	return bytes.TrimRight(out.Bytes(), "\n"), nil
}
