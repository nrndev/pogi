package apigateway

import (
	"encoding/base64"
	"net/http"
	"strconv"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// pageOf answers a v1 list call: the items from the request's position, at most limit of them (default 25, at
// most 500, below 1 is 1). When more follow, the answer also carries limit and the position to continue from.
func pageOf[T any](r *http.Request, all []T) (map[string]any, error) {
	limit, err := pageLimit(r)
	if err != nil {
		return nil, err
	}
	start := 0
	if v := r.URL.Query().Get("position"); v != "" {
		b, err := base64.RawURLEncoding.DecodeString(v)
		n, err2 := strconv.Atoi(string(b))
		if err != nil || err2 != nil || n < 0 {
			return nil, badRequest("Invalid position parameter")
		}
		n = min(n, len(all)) // past the end: the list shrank since pogi issued the token
		start = n
	}
	end := min(start+limit, len(all))
	out := map[string]any{"item": append([]T{}, all[start:end]...)}
	if end < len(all) {
		out["limit"] = limit
		out["position"] = base64.RawURLEncoding.EncodeToString([]byte(strconv.Itoa(end)))
	}
	return out, nil
}

// pageLimit reads ?limit: default 25, at most 500, below 1 is 1.
func pageLimit(r *http.Request) (int, error) {
	limit := 25
	if v := r.URL.Query().Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return 0, badRequest("Invalid limit parameter")
		}
		limit = min(max(n, 1), 500)
	}
	return limit, nil
}

// Time is a v1 timestamp: API Gateway shows whole epoch seconds.
type Time time.Time

func (t Time) MarshalJSON() ([]byte, error) {
	return []byte(strconv.FormatInt(time.Time(t).Unix(), 10)), nil
}

func (t *Time) UnmarshalJSON(b []byte) error {
	return (*core.Time)(t).UnmarshalJSON(b)
}
