package cloudtrail

import (
	"encoding/json"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

// opaque are members whose keys the caller chose: CloudTrail leaves them as they are.
var opaque = map[string]bool{"Item": true, "Key": true, "Tags": true, "Attributes": true, "ExpressionAttributeNames": true,
	"ExpressionAttributeValues": true, "Variables": true, "Metadata": true, "Properties": true, "MessageAttributes": true}

// hidden is what CloudTrail writes in place of a secret.
const hidden = "HIDDEN_DUE_TO_SECURITY_REASONS"

func secret(k string) bool {
	k = strings.ToLower(k)
	return strings.Contains(k, "password") || k == "secretaccesskey" || k == "clientsecret" || k == "secretstring" || k == "secretbinary"
}

// lowerFirst makes a member name lowerCamel, as CloudTrail does: "UserName" is "userName", "IAMRole" is "iAMRole".
func lowerFirst(k string) string {
	if k == "" {
		return k
	}
	r := []rune(k)
	r[0] = unicode.ToLower(r[0])
	return string(r)
}

// camel converts a decoded request or response to CloudTrail's key style and hides secrets.
func camel(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, e := range x {
			switch {
			case secret(k):
				out[lowerFirst(k)] = hidden
			case opaque[k]:
				out[lowerFirst(k)] = e
			default:
				out[lowerFirst(k)] = camel(e)
			}
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = camel(e)
		}
		return out
	}
	return v
}

// formParams reads a Query request body (Action=X&Name.member.1=v) as nested members.
func formParams(body string) map[string]any {
	form, err := url.ParseQuery(body)
	if err != nil || form.Get("Action") == "" {
		return nil
	}
	root := map[string]any{}
	keys := make([]string, 0, len(form))
	for k := range form {
		if k != "Action" && k != "Version" {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		node := root
		parts := strings.Split(k, ".")
		for i, p := range parts {
			if p == "member" {
				continue
			}
			if i == len(parts)-1 {
				node[p] = form.Get(k)
			} else {
				next, _ := node[p].(map[string]any)
				if next == nil {
					next = map[string]any{}
					node[p] = next
				}
				node = next
			}
		}
	}
	return lists(root).(map[string]any)
}

// lists turns the maps whose keys are all numbers into lists, in numeric order.
func lists(v any) any {
	m, ok := v.(map[string]any)
	if !ok {
		return v
	}
	nums := len(m) > 0
	for k, e := range m {
		m[k] = lists(e)
		if _, err := strconv.Atoi(k); err != nil {
			nums = false
		}
	}
	if !nums {
		return m
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { a, _ := strconv.Atoi(keys[i]); b, _ := strconv.Atoi(keys[j]); return a < b })
	out := make([]any, len(keys))
	for i, k := range keys {
		out[i] = m[k]
	}
	return out
}

// requestParams is a call's requestParameters member: a JSON body or a Query body, in CloudTrail's key style.
func requestParams(body string) (json.RawMessage, map[string]any) {
	var params map[string]any
	if json.Unmarshal([]byte(body), &params) != nil || params == nil {
		if params = formParams(body); params == nil {
			return nil, nil
		}
	}
	out := camel(params).(map[string]any)
	raw, _ := json.Marshal(out)
	return raw, out
}
