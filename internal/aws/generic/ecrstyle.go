package generic

import (
	"regexp"
	"strings"
)

// ECR words a bad input as "Invalid parameter at 'path' failed to satisfy constraint: 'Member must ...'",
// names the first problem only, and answers InvalidParameterException (not ValidationException).
var ecrFirstError = regexp.MustCompile(`Value (?:'[^']*' )?at '([^']*)' failed to satisfy constraint: (.*)`)

// ecrStyle rewrites the message of validate() into ECR's words.
func ecrStyle(msg string) string {
	m := ecrFirstError.FindStringSubmatch(msg)
	if m == nil {
		return msg
	}
	what, _, _ := strings.Cut(m[2], "; Value ")
	return "Invalid parameter at '" + m[1] + "' failed to satisfy constraint: '" + what + "'"
}
