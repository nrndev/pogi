package apigateway

import (
	"fmt"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

var (
	errTooMany = core.Errorf(429, "TooManyRequestsException", "Too Many Requests")
	errQuota   = core.Errorf(429, "LimitExceededException", "Limit Exceeded")
)

// bucket is a token bucket: it holds up to burst tokens and refills at rate per second.
type bucket struct {
	tokens float64
	last   time.Time
}

// usage counts the requests of one key in one usage plan within the current quota period.
type usage struct {
	period string
	n      int
	bonus  int // calls UpdateUsage added to (or took from) the quota
}

// number reads a JSON number that may also be written as a string.
func number(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case string:
		var f float64
		_, err := fmt.Sscanf(n, "%g", &f)
		return f, err == nil
	}
	return 0, false
}

// take spends one token from the bucket named key; false when it is empty. Lock held.
func (s *Service) take(key string, rate, burst float64) bool {
	if s.buckets == nil {
		s.buckets = map[string]*bucket{}
	}
	now := time.Now()
	b := s.buckets[key]
	if b == nil {
		b = &bucket{tokens: burst, last: now}
		s.buckets[key] = b
	}
	b.tokens = min(burst, b.tokens+now.Sub(b.last).Seconds()*rate)
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// admit applies the stage's method throttle and the key's usage plan throttle and quota to a call; lock held.
// ponytail: quota periods restart at UTC midnight, Monday and the first of the month; the plan's offset is ignored.
func (s *Service) admit(a *restAPI, x *call, st *Stage, planID string) error {
	for _, k := range []string{methodKey(x.resource + "/" + x.r.Method), "*/*"} {
		ms, _ := st.MethodSettings[k].(map[string]any)
		rate, ok := number(ms["throttlingRateLimit"])
		if !ok || rate < 0 {
			continue
		}
		burst, ok := number(ms["throttlingBurstLimit"])
		if !ok {
			burst = rate
		}
		if !s.take(a.ID+"|"+x.stage+"|"+k, rate, burst) {
			return errTooMany
		}
		break
	}
	p := s.st.Plans[planID]
	if p == nil {
		return nil
	}
	if th, ok := p.Throttle.(map[string]any); ok {
		if rate, ok := number(th["rateLimit"]); ok {
			burst, hasBurst := number(th["burstLimit"])
			if !hasBurst {
				burst = rate
			}
			if !s.take("plan|"+planID+"|"+x.keyID, rate, burst) {
				return errTooMany
			}
		}
	}
	if q, ok := p.Quota.(map[string]any); ok {
		limit, ok := number(q["limit"])
		if !ok {
			return nil
		}
		period := quotaPeriod(q)
		if s.usage == nil {
			s.usage = map[string]*usage{}
		}
		u := s.usage[planID+"|"+x.keyID]
		if u == nil || u.period != period {
			u = &usage{period: period}
			s.usage[planID+"|"+x.keyID] = u
		}
		if float64(u.n-u.bonus) >= limit {
			return errQuota
		}
		u.n++
	}
	return nil
}

// quotaPeriod names the day, week or month a quota is being counted in now.
func quotaPeriod(q map[string]any) string {
	now := time.Now().UTC()
	switch q["period"] {
	case "WEEK":
		y, w := now.ISOWeek()
		return fmt.Sprintf("%d-W%d", y, w)
	case "MONTH":
		return now.Format("2006-01")
	}
	return now.Format("2006-01-02")
}
