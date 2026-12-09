package dynamodb

import (
	"bytes"
	"encoding/json"
	"reflect"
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
func checkShape(body []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var doc any
	if dec.Decode(&doc) != nil {
		return nil
	}
	return walk(doc, reflect.TypeOf(v), "field")
}

// walk compares a decoded JSON value with the Go type that receives it. where says what holds the value:
// "field" (a member of a structure) or "element" (an entry of a map or list).
func walk(v any, t reflect.Type, where string) error {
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
			for _, e := range v.([]any) {
				if err := walk(e, t.Elem(), "element"); err != nil {
					return err
				}
			}
			return nil
		case isObj && t.Kind() == reflect.Slice:
			return shapeError("Start of structure or map found where not expected")
		case isObj:
			return walkObject(v.(map[string]any), t)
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
		want = "Boolean"
	case reflect.Int64:
		if have == "NUMBER_VALUE" {
			return nil
		}
		want = "Long"
	case reflect.Int, reflect.Int32:
		if have == "NUMBER_VALUE" {
			return nil
		}
		want = "Integer"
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

func walkObject(o map[string]any, t reflect.Type) error {
	if t.Kind() == reflect.Map {
		for _, k := range core.SortedKeys(o) {
			if err := walk(o[k], t.Elem(), "element"); err != nil {
				return err
			}
		}
		return nil
	}
	for _, k := range core.SortedKeys(o) {
		for i := range t.NumField() {
			if f := t.Field(i); f.IsExported() && strings.EqualFold(f.Name, k) {
				if err := walk(o[k], f.Type, "field"); err != nil {
					return err
				}
				break
			}
		}
	}
	return nil
}
