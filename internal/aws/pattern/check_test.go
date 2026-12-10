package pattern

import "testing"

// The patterns and reasons are the ones AWS answered with (the suite's recorded exchanges).
func TestCheck(t *testing.T) {
	for _, c := range []struct{ pat, want string }{
		{"{ bad json", "Unexpected character ('b' (code 98)): was expecting double-quote to start field name\n at [Source: (String)\"{ bad json\"; line: 1, column: 3]"},
		{"{ this is not valid json", "Unexpected character ('t' (code 116)): was expecting double-quote to start field name\n at [Source: (String)\"{ this is not valid json\"; line: 1, column: 3]"},
		{"{\"detail\": {\"group\": [{\"prefix\": 5}]}}", "prefix match pattern must be a string\n at [Source: (String)\"{\"detail\": {\"group\": [{\"prefix\": 5}]}}\"; line: 1, column: 35]"},
		{"{\"detail\": {\"stopCode\": [{\"anything-but\": {\"prefix\": 5}}]}}", "prefix/suffix match pattern must be a string\n at [Source: (String)\"{\"detail\": {\"stopCode\": [{\"anything-but\": {\"prefix\": 5}}]}}\"; line: 1, column: 55]"},
		{"{\"detail\": {\"stopCode\": [{\"anything_but\": \"UserInitiated\"}]}}", "Unrecognized match type anything_but\n at [Source: (String)\"{\"detail\": {\"stopCode\": [{\"anything_but\": \"UserInitiated\"}]}}\"; line: 1, column: 44]"},
		{"{\"source\": \"aws.ecs\"}", "\"source\" must be an object or an array\n at [Source: (String)\"{\"source\": \"aws.ecs\"}\"; line: 1, column: 13]"},
		{"{\"detail\": {\"lastStatus\": []}}", "Empty arrays are not allowed\n at [Source: (String)\"{\"detail\": {\"lastStatus\": []}}\"; line: 1, column: 29]"},
		{"{\"detail\": {\"n\": [{\"numeric\": [\"=\", 9007199254740993]}]}}", "Cannot compare number : 9007199254740993\n at [Source: (String)\"{\"detail\": {\"n\": [{\"numeric\": [\"=\", 9007199254740993]}]}}\"; line: 1, column: 54]"},
		{"{\"detail\": {\"n\": [{\"numeric\": [\"=\", -9007199254740993]}]}}", "Cannot compare number : -9007199254740993\n at [Source: (String)\"{\"detail\": {\"n\": [{\"numeric\": [\"=\", -9007199254740993]}]}}\"; line: 1, column: 55]"},
		{"{\"detail\": {\"n\": [{\"numeric\": [\"=\", Infinity]}]}}", "Non-standard token 'Infinity': enable `JsonReadFeature.ALLOW_NON_NUMERIC_NUMBERS` to allow\n at [Source: (String)\"{\"detail\": {\"n\": [{\"numeric\": [\"=\", Infinity]}]}}\"; line: 1, column: 45]"},
		{"{\"detail\": {\"n\": [{\"numeric\": [\"=\", -Infinity]}]}}", "Non-standard token '-Infinity': enable `JsonReadFeature.ALLOW_NON_NUMERIC_NUMBERS` to allow\n at [Source: (String)\"{\"detail\": {\"n\": [{\"numeric\": [\"=\", -Infinity]}]}}\"; line: 1, column: 46]"},
		{"{\"detail\": {\"n\": [{\"numeric\": [\"=\", NaN]}]}}", "Non-standard token 'NaN': enable `JsonReadFeature.ALLOW_NON_NUMERIC_NUMBERS` to allow\n at [Source: (String)\"{\"detail\": {\"n\": [{\"numeric\": [\"=\", NaN]}]}}\"; line: 1, column: 40]"},
		{"{\"detail\": {\"metric\": [{\"numeric\": [\">=\", 0, \"<\", 9007199254740993]}]}}", "Cannot compare number : 9007199254740993\n at [Source: (String)\"{\"detail\": {\"metric\": [{\"numeric\": [\">=\", 0, \"<\", 9007199254740993]}]}}\"; line: 1, column: 68]"},
		{"{\"detail\": {\"metric\": [{\"numeric\": [\">\", 9007199254740993]}]}}", "Cannot compare number : 9007199254740993\n at [Source: (String)\"{\"detail\": {\"metric\": [{\"numeric\": [\">\", 9007199254740993]}]}}\"; line: 1, column: 59]"},
		{"{ not valid", "Unexpected character ('n' (code 110)): was expecting double-quote to start field name\n at [Source: (String)\"{ not valid\"; line: 1, column: 3]"},
		{"{\"source\": \"aws.health\"}", "\"source\" must be an object or an array\n at [Source: (String)\"{\"source\": \"aws.health\"}\"; line: 1, column: 13]"},
		{"{\"detail\": {\"s\": [{\"anything-but\": {\"prefix\": [\"a\", 1]}}]}}", "prefix/suffix match pattern must be a string\n at [Source: (String)\"{\"detail\": {\"s\": [{\"anything-but\": {\"prefix\": [\"a\", 1]}}]}}\"; line: 1, column: 54]\n at [Source: (String)\"{\"detail\": {\"s\": [{\"anything-but\": {\"prefix\": [\"a\", 1]}}]}}\"; line: 1, column: 54]"},
		{"{\"detail\": {\"s\": [{\"anything-but\": {\"suffix\": {\"x\": \"y\"}}}]}}", "Value of anything-but must be an array or single string/number value.\n at [Source: (String)\"{\"detail\": {\"s\": [{\"anything-but\": {\"suffix\": {\"x\": \"y\"}}}]}}\"; line: 1, column: 48]"},
		{"{\"detail\": {\"s\": [{\"anything-but\": {\"wildcard\": [\"a**b\"]}}]}}", "Consecutive wildcard characters at pos 2\n at [Source: (String)\"{\"detail\": {\"s\": [{\"anything-but\": {\"wildcard\": [\"a**b\"]}}]}}\"; line: 1, column: 57]"},
		{"{\"detail\": {\"s\": [{\"anything-but\": {\"equals-ignore-case\": [\"a\", 1]}}]}}", "Inside anything-but/equals-ignore-case list, number|start|null|boolean is not supported.\n at [Source: (String)\"{\"detail\": {\"s\": [{\"anything-but\": {\"equals-ignore-case\": [\"a\", 1]}}]}}\"; line: 1, column: 66]\n at [Source: (String)\"{\"detail\": {\"s\": [{\"anything-but\": {\"equals-ignore-case\": [\"a\", 1]}}]}}\"; line: 1, column: 66]"},
		{"{\"source\": [{\"bogus-op\": \"x\"}]}", "Unrecognized match type bogus-op\n at [Source: (String)\"{\"source\": [{\"bogus-op\": \"x\"}]}\"; line: 1, column: 27]"},
		{"{\"detail\": {\"n\": [{\"numeric\": [\"bogus\", 1]}]}}", "Unrecognized numeric range operator: bogus\n at [Source: (String)\"{\"detail\": {\"n\": [{\"numeric\": [\"bogus\", 1]}]}}\"; line: 1, column: 42]"},
		{"{\"detail\": {\"s\": [{\"wildcard\": \"***\"}]}}", "Consecutive wildcard characters at pos 1\n at [Source: (String)\"{\"detail\": {\"s\": [{\"wildcard\": \"***\"}]}}\"; line: 1, column: 37]"},
		{"{\"detail\": {\"s\": [{\"equals-ignore-case\": 5}]}}", "equals-ignore-case match pattern must be a string\n at [Source: (String)\"{\"detail\": {\"s\": [{\"equals-ignore-case\": 5}]}}\"; line: 1, column: 43]"},
		{"{\"detail\": {\"s\": [{\"wildcard\": 5}]}}", "wildcard match pattern must be a string\n at [Source: (String)\"{\"detail\": {\"s\": [{\"wildcard\": 5}]}}\"; line: 1, column: 33]"},
		{"{\"detail\": {\"s\": [{\"suffix\": 5}]}}", "suffix match pattern must be a string\n at [Source: (String)\"{\"detail\": {\"s\": [{\"suffix\": 5}]}}\"; line: 1, column: 31]"},
		{"{\"detail\": {\"s\": [{\"cidr\": 5}]}}", "prefix match pattern must be a string\n at [Source: (String)\"{\"detail\": {\"s\": [{\"cidr\": 5}]}}\"; line: 1, column: 29]"},
		{"{\"detail\": {\"s\": [{\"cidr\": \"abc\"}]}}", "Malformed CIDR, one '/' required"},
		{"{\"detail\": {\"s\": [{\"numeric\": [\">\", \"5\"]}]}}", "Value of > must be numeric\n at [Source: (String)\"{\"detail\": {\"s\": [{\"numeric\": [\">\", \"5\"]}]}}\"; line: 1, column: 38]"},
		{"{\"detail\": {\"s\": [{\"prefix\": {\"equals-ignore-case\": 5}}]}}", "equals-ignore-case match pattern must be a string\n at [Source: (String)\"{\"detail\": {\"s\": [{\"prefix\": {\"equals-ignore-case\": 5}}]}}\"; line: 1, column: 54]"},
		{"{\"detail\": {\"s\": [{\"suffix\": {\"equals-ignore-case\": 5}}]}}", "equals-ignore-case match pattern must be a string\n at [Source: (String)\"{\"detail\": {\"s\": [{\"suffix\": {\"equals-ignore-case\": 5}}]}}\"; line: 1, column: 54]"},
		{"{\"$or\": [{\"source\": [\"sim2real.probe\"]}]}", "There must have at least 2 Objects in $or relationship.\n at [Source: (String)\"{\"$or\": [{\"source\": [\"sim2real.probe\"]}]}\"; line: 1, column: 41]"},
		{"{\"detail\": {\"q\": [{\"numeric\": [\"=\", 9007199254740993]}]}}", "Cannot compare number : 9007199254740993\n at [Source: (String)\"{\"detail\": {\"q\": [{\"numeric\": [\"=\", 9007199254740993]}]}}\"; line: 1, column: 54]"},
		{"{\"detail\": {\"q\": [{\"anything-but\": 9007199254740993}]}}", "Cannot compare number : 9007199254740993"},
		{"{\"detail\": {\"q\": [{\"anything-but\": [9007199254740993, 9007199254740995]}]}}", "Cannot compare number : 9007199254740993\n at [Source: (String)\"{\"detail\": {\"q\": [{\"anything-but\": [9007199254740993, 9007199254740995]}]}}\"; line: 1, column: 53]"},
		{"{\"detail\": {\"n\": [{\"numeric\": [\">\", 9007199254740995]}]}}", "Cannot compare number : 9007199254740995\n at [Source: (String)\"{\"detail\": {\"n\": [{\"numeric\": [\">\", 9007199254740995]}]}}\"; line: 1, column: 54]"},
		{"{\"detail\": {\"n\": [{\"numeric\": [\"<=\", -9007199254740993]}]}}", "Cannot compare number : -9007199254740993\n at [Source: (String)\"{\"detail\": {\"n\": [{\"numeric\": [\"<=\", -9007199254740993]}]}}\"; line: 1, column: 56]"},
		{"{\"detail\": {\"n\": [{\"numeric\": [\"=\", 1111111111111111111111111111111111111111]}]}}", "Cannot compare number : 1111111111111111111111111111111111111111\n at [Source: (String)\"{\"detail\": {\"n\": [{\"numeric\": [\"=\", 1111111111111111111111111111111111111111]}]}}\"; line: 1, column: 78]"},
		{"{\"detail\": {\"s\": [{\"wildcard\": \"a\\\\b\"}]}}", "Invalid escape character at pos 2\n at [Source: (String)\"{\"detail\": {\"s\": [{\"wildcard\": \"a\\\\b\"}]}}\"; line: 1, column: 38]"},
		{"{\"detail\": {\"s\": [{\"wildcard\": \"a**b\"}]}}", "Consecutive wildcard characters at pos 2\n at [Source: (String)\"{\"detail\": {\"s\": [{\"wildcard\": \"a**b\"}]}}\"; line: 1, column: 38]"},
		{"{\"detail\": {\"s\": [{\"anything-but\": {\"wildcard\": [\"a\\\\b\"]}}]}}", "Invalid escape character at pos 2\n at [Source: (String)\"{\"detail\": {\"s\": [{\"anything-but\": {\"wildcard\": [\"a\\\\b\"]}}]}}\"; line: 1, column: 57]"},
	} {
		err := Check(c.pat)
		if err == nil || err.Error() != c.want {
			t.Errorf("%s:\n got %v\nwant %q", c.pat, err, c.want)
		}
	}
	for _, ok := range []string{`{"source": ["a"], "detail": {"n": [{"numeric": [">", 0, "<=", 9007199254740992]}]}}`, `{"a": [{"anything-but": ["x", "y"]}], "$or": [{"b": [1]}, {"c": [true]}]}`} {
		if err := Check(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
}
