package dynamodb

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strconv"
	"strings"

	"github.com/nrndev/pogi/internal/core"
)

// shapeError is a request member of the wrong JSON type. Its text is what DynamoDB's
// SerializationException says; some wrong types get no text at all.
type shapeError string

func (e shapeError) Error() string { return string(e) }

// checkShape finds the first member of body whose JSON type does not fit the field of v it is decoded
// into, and says so the way DynamoDB does. A body that is not valid JSON, or that fits, gives nil: the
// normal decode handles it.
//
// DynamoDB is lenient in two places: a string in a boolean member reads as true or false, and a decimal in
// an integer member is cut to its whole part. checkShape rewrites the body that way (nil when nothing changed).
func checkShape(body []byte, v any) (fixed []byte, err error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var doc any
	if dec.Decode(&doc) != nil {
		return nil, nil
	}
	changed := false
	if err := walk(doc, reflect.TypeOf(v), "field", func(x any) { changed = true }); err != nil || !changed {
		return nil, err
	}
	fixed, _ = json.Marshal(doc)
	return fixed, nil
}

// walk compares a decoded JSON value with the Go type that receives it. where says what holds the value:
// "field" (a member of a structure) or "element" (an entry of a map or list).
// set replaces the value in its parent; walk calls it for a value it coerces.
func walk(v any, t reflect.Type, where string, set func(any)) error {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if v == nil || t.Kind() == reflect.Interface {
		return nil
	}
	_, isObj := v.(map[string]any)
	_, isList := v.([]any)
	switch t.Kind() {
	case reflect.Struct, reflect.Map, reflect.Slice:
		if t.Kind() == reflect.Slice && t.Elem().Kind() == reflect.Uint8 { // binary: a base64 string
			if _, ok := v.(string); ok {
				return nil
			}
		}
		switch {
		case isList && t.Kind() == reflect.Slice:
			l := v.([]any)
			for i, e := range l {
				if err := walk(e, t.Elem(), "element", func(x any) { l[i] = x; set(x) }); err != nil {
					return err
				}
			}
			return nil
		case isObj && t.Kind() == reflect.Slice:
			return shapeError("Start of structure or map found where not expected")
		case isObj:
			return walkObject(v.(map[string]any), t, set)
		case isList:
			return shapeError("")
		case where == "element":
			return shapeError("Unexpected value type in payload")
		}
		return shapeError("Unexpected field type")
	}
	// A scalar target: string, bool or number.
	switch {
	case isObj:
		return shapeError("Start of structure or map found where not expected")
	case isList:
		return shapeError("")
	}
	var have string // DynamoDB's name for the JSON token
	switch x := v.(type) {
	case string:
		have = "STRING_VALUE"
	case bool:
		have = map[bool]string{true: "TRUE_VALUE", false: "FALSE_VALUE"}[x]
	case json.Number:
		have = "NUMBER_VALUE"
		if strings.ContainsAny(string(x), ".eE") {
			have = "DECIMAL_VALUE"
		}
	}
	want := ""
	switch t.Kind() {
	case reflect.String:
		if have == "STRING_VALUE" {
			return nil
		}
		want = "String"
	case reflect.Bool:
		if have == "TRUE_VALUE" || have == "FALSE_VALUE" {
			return nil
		}
		if have == "STRING_VALUE" {
			set(strings.EqualFold(v.(string), "true"))
			return nil
		}
		want = "Boolean"
	case reflect.Int64, reflect.Int, reflect.Int32:
		if have == "NUMBER_VALUE" {
			return nil
		}
		if have == "DECIMAL_VALUE" {
			f, _ := v.(json.Number).Float64()
			set(json.Number(strconv.FormatInt(int64(f), 10)))
			return nil
		}
		want = map[reflect.Kind]string{reflect.Int64: "Long", reflect.Int: "Integer", reflect.Int32: "Integer"}[t.Kind()]
	case reflect.Float32, reflect.Float64:
		if have == "NUMBER_VALUE" || have == "DECIMAL_VALUE" {
			return nil
		}
		want = "Double"
	default:
		return nil
	}
	return shapeError(have + " cannot be converted to " + want)
}

func walkObject(o map[string]any, t reflect.Type, set func(any)) error {
	if t.Kind() == reflect.Map {
		for _, k := range core.SortedKeys(o) {
			if err := walk(o[k], t.Elem(), "element", func(x any) { o[k] = x; set(x) }); err != nil {
				return err
			}
		}
		return nil
	}
	for _, k := range core.SortedKeys(o) {
		for i := range t.NumField() {
			if f := t.Field(i); f.IsExported() && strings.EqualFold(f.Name, k) {
				if err := walk(o[k], f.Type, "field", func(x any) { o[k] = x; set(x) }); err != nil {
					return err
				}
				break
			}
		}
	}
	return nil
}

// emptyExpression refuses a request that carries an expression member (ProjectionExpression, ...) holding
// "": DynamoDB does not read it as absent. Any depth counts, so the items of a batch or transaction do too.
func emptyExpression(body []byte) error {
	var doc any
	if json.Unmarshal(body, &doc) != nil {
		return nil
	}
	var walk func(v any) error
	walk = func(v any) error {
		switch x := v.(type) {
		case map[string]any:
			// the name and value maps are checked first, so leave their errors to the later check
			names, _ := x["ExpressionAttributeNames"].(map[string]any)
			_, vals := x["ExpressionAttributeValues"]
			skip := vals || (names != nil && len(names) == 0)
			for _, k := range core.SortedKeys(x) {
				if s, ok := x[k].(string); ok && s == "" && !skip && strings.HasSuffix(k, "Expression") {
					return errVal("Invalid %s: The expression can not be empty;", k)
				}
				if err := walk(x[k]); err != nil {
					return err
				}
			}
		case []any:
			for _, e := range x {
				if err := walk(e); err != nil {
					return err
				}
			}
		}
		return nil
	}
	return walk(doc)
}
