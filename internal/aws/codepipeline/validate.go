package codepipeline

import (
	"encoding/base64"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Wording of "pipeline not found", which differs by operation. %[1]s is the
// account and %[2]s the pipeline name.
const (
	notFoundGet   = "Account '%[1]s' does not have a pipeline with name '%[2]s'" // GetPipeline, GetPipelineState, transitions, PutActionRevision
	notFoundExec  = "The account with id '%[1]s' does not include a pipeline with the name '%[2]s'"
	notFoundList  = "The account with AWS account ID '%[1]s' does not include a pipeline named '%[2]s'"
	notFoundStart = "Pipeline with name %[2]s does not exist in account %[1]s."
	notFoundAppr  = "%[2]s was not found in account %[1]s. Make sure you are using the correct name for the pipeline, and then try again."
	notFoundRoll  = "Pipeline '%[2]s' does not exist."
)

const (
	patName   = `[A-Za-z0-9.@\-_]+`
	patTagArn = `arn:aws(-[\w]+)*:codepipeline:.+:[0-9]{12}:.+`
	patUUID   = `[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`
)

var (
	reName   = regexp.MustCompile("^" + patName + "$")
	reUUID   = regexp.MustCompile("^" + patUUID + "$")
	reVar    = regexp.MustCompile(`^[A-Za-z0-9@\-_]+$`)
	reTagArn = regexp.MustCompile("^" + patTagArn + "$")
)

// verrs collects the problems of one request, as AWS lists them together.
type verrs []string

func (v *verrs) add(field, what string) {
	*v = append(*v, fmt.Sprintf("Value at '%s' failed to satisfy constraint: Member must %s", field, what))
}

// name checks a name field: set, pattern and length up to max.
func (v *verrs) name(field, val string, max int) {
	if val == "" {
		return
	}
	if !reName.MatchString(val) {
		v.add(field, "satisfy regular expression pattern: "+patName)
	}
	if len(val) > max {
		v.add(field, fmt.Sprintf("have length less than or equal to %d", max))
	}
}

func (v *verrs) uuid(field, val string) {
	if val != "" && !reUUID.MatchString(val) {
		v.add(field, "satisfy regular expression pattern: "+patUUID)
	}
}

// token is an approval token: a UUID of exactly 36 characters.
func (v *verrs) token(field, val string) {
	if val == "" {
		return
	}
	v.uuid(field, val)
	if len(val) < 36 {
		v.add(field, "have length greater than or equal to 36")
	}
}

func (v *verrs) between(field, val string, min, max int) {
	if len(val) < min {
		v.add(field, fmt.Sprintf("have length greater than or equal to %d", min))
	}
	if len(val) > max {
		v.add(field, fmt.Sprintf("have length less than or equal to %d", max))
	}
}

func (v verrs) err() error {
	switch len(v) {
	case 0:
		return nil
	case 1:
		return invalid("ValidationException", "1 validation error detected: %s", v[0])
	}
	return invalid("ValidationException", "%d validation errors detected: %s", len(v), strings.Join(v, "; "))
}

// page cuts one page out of list. The token is the offset of the next page,
// base64-coded; a token that is not one is refused as AWS refuses it.
func page[T any](list []T, token string, max, def int) ([]T, string, error) {
	start := 0
	if token != "" {
		b, err := base64.RawURLEncoding.DecodeString(token)
		n, err2 := strconv.Atoi(string(b))
		if err != nil || err2 != nil || n < 0 {
			return nil, "", invalid("InvalidNextTokenException", "The nextToken value '%s' is not valid. Specify a valid nextToken value, and then try again.", token)
		}
		n = min(n, len(list)) // past the end: the list shrank since pogi issued the token
		start = n
	}
	if max <= 0 {
		max = def
	}
	end := min(start+max, len(list))
	next := ""
	if end < len(list) {
		next = base64.RawURLEncoding.EncodeToString([]byte(strconv.Itoa(end)))
	}
	return list[start:end], next, nil
}
