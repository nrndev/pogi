package autoscaling

import (
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"

	"github.com/nrndev/pogi/internal/core"
)

// pageOf cuts one page out of total items. maxRecords is nil when the caller sent none; def is the page size then,
// and limit the biggest size AWS accepts. badToken is the wording of the InvalidNextToken error (it differs by operation);
// an empty badToken means a ValidationError "NextToken: <token>" (DescribeTags).
// A next token is the base64 of "pogi:<offset>".
func pageOf(total int, maxRecords *int, token string, def, limit int, badToken string) (from, to int, next string, err error) {
	size := def
	if maxRecords != nil {
		size = *maxRecords
		switch {
		case size < 1:
			return 0, 0, "", invalid("1 validation error detected: Value '%d' at 'maxRecords' failed to satisfy constraint: Member must have value greater than or equal to 1", size)
		case size > limit:
			return 0, 0, "", invalid("1 validation error detected: Value '%d' at 'maxRecords' failed to satisfy constraint: Member must have value less than or equal to %d", size, limit)
		}
	}
	if token != "" {
		b, derr := base64.RawURLEncoding.DecodeString(token)
		n, cerr := strconv.Atoi(strings.TrimPrefix(string(b), "pogi:"))
		if derr != nil || cerr != nil || !strings.HasPrefix(string(b), "pogi:") || n < 0 || n > total {
			if badToken == "" {
				return 0, 0, "", invalid("NextToken: %s", token)
			}
			return 0, 0, "", core.Errorf(400, "InvalidNextToken", badToken, token)
		}
		from = n
	}
	to = min(from+size, total)
	if to < total {
		next = base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf("pogi:%d", to)))
	}
	return from, to, next, nil
}

// page applies pageOf to a list and returns the output map for a Describe call.
func page[T any](list []T, field string, maxRecords *int, token string, def, limit int, badToken string) (map[string]any, error) {
	from, to, next, err := pageOf(len(list), maxRecords, token, def, limit, badToken)
	if err != nil {
		return nil, err
	}
	out := map[string]any{field: core.Listed[T](list[from:to])}
	if next != "" {
		out["NextToken"] = next
	}
	return out, nil
}

// tooMany is the error DescribeAutoScalingInstances gives for a page size above 50.
func tooMany(maxRecords *int) error {
	if maxRecords != nil && *maxRecords > 50 {
		return invalid("The number of records returned is limited to 50")
	}
	return nil
}
