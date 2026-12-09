package logs

import (
	"maps"
	"regexp"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// Scheduled queries: Insights queries that CloudWatch Logs runs on a schedule. pogi keeps the
// definition and answers as AWS does; it never runs one, so the trigger history is always empty.

type SchedQ struct {
	Name    string         `json:"name"`
	ID      string         `json:"id"`     // the ARN names the query by this id, not by its name
	Fields  map[string]any `json:"fields"` // what the caller sent, bar the identifier and tags
	Created int64          `json:"created"`
	Updated int64          `json:"updated"`
}

func (q *SchedQ) arn(c *core.Ctx) string {
	return core.ARN("logs", c.Region, c.Account, "scheduled-query:"+q.ID)
}

func (q *SchedQ) get(c *core.Ctx) map[string]any {
	m := map[string]any{"endTimeOffset": 0, "state": "ENABLED"}
	maps.Copy(m, q.Fields)
	m["name"], m["scheduledQueryArn"], m["scheduleType"] = q.Name, q.arn(c), "CUSTOMER_MANAGED"
	m["creationTime"], m["lastUpdatedTime"] = q.Created, q.Updated
	return m
}

var roleArnRe = regexp.MustCompile(`^arn:(?:aws|aws-cn|aws-us-gov|aws-iso-{0,1}[a-z]{0,1}):iam::([0-9]{12}):role/(.+)$`)

// checkSchedule checks what the shared input check cannot: the role ARN pattern (the model has none)
// and the earliest start time.
func checkSchedule(f map[string]any) error {
	if r, ok := f["executionRoleArn"].(string); ok && r != "" && !roleArnRe.MatchString(r) {
		return validation("1 validation error detected: Value at 'executionRoleArn' failed to satisfy constraint: Member must satisfy regular expression pattern: arn:(?:aws|aws-cn|aws-us-gov|aws-iso-{0,1}[a-z]{0,1}):iam::([0-9]{12}):role\\/(.+)")
	}
	if st, ok := f["scheduleStartTime"].(float64); ok && int64(st) < time.Now().Add(-5*time.Minute).Unix() {
		return validation("1 validation errors detected: ScheduleStartTime cannot be earlier than 5 minutes ago")
	}
	return nil
}

func noSchedQ(ident string) error {
	return core.Errorf(400, "ResourceNotFoundException", "Scheduled query with identifier %s not found", ident)
}

// schedQ finds a scheduled query by name or ARN. Lock held.
func (s *Service) schedQ(c *core.Ctx, ident string) (*SchedQ, error) {
	a := s.acct(c)
	if _, _, _, res, ok := core.ParseARN(ident); ok {
		for _, q := range a.SchedQs {
			if q.ID == strings.TrimPrefix(res, "scheduled-query:") {
				return q, nil
			}
		}
		return nil, noSchedQ(ident)
	}
	if q := a.SchedQs[ident]; q != nil {
		return q, nil
	}
	return nil, noSchedQ(ident)
}

// checkGroups makes sure each log group a scheduled query reads exists. Lock held.
func (s *Service) checkGroups(c *core.Ctx, in map[string]any) error {
	l, _ := in["logGroupIdentifiers"].([]any)
	for _, x := range l {
		ref, _ := x.(string)
		if _, err := s.group(c, ref, ""); err != nil {
			name := ref
			if _, _, _, res, ok := core.ParseARN(ref); ok {
				name = strings.TrimSuffix(strings.TrimPrefix(res, "log-group:"), ":*")
			}
			return queryErr("ResourceNotFoundException", "Log group '%s' does not exist for account ID '%s'", name, c.Account)
		}
	}
	return nil
}

func (s *Service) createScheduledQuery(c *core.Ctx, in *map[string]any) (any, error) {
	f := maps.Clone(*in)
	name, _ := f["name"].(string)
	tags, _ := f["tags"].(map[string]any)
	delete(f, "name")
	delete(f, "tags")
	if err := checkSchedule(f); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.acct(c)
	if a.SchedQs[name] != nil {
		return nil, core.Errorf(400, "ConflictException", "Scheduled query with identifier %s already exists", name)
	}
	if err := s.checkGroups(c, f); err != nil {
		return nil, err
	}
	now := time.Now().UnixMilli()
	q := &SchedQ{Name: name, ID: core.UUID(), Fields: f, Created: now, Updated: now}
	a.SchedQs[name] = q
	tm := map[string]string{}
	for k, v := range tags {
		tm[k], _ = v.(string)
	}
	a.setTags(q.arn(c), tm)
	return map[string]any{"scheduledQueryArn": q.arn(c), "state": q.get(c)["state"]}, nil
}

func (s *Service) getScheduledQuery(c *core.Ctx, in *struct{ Identifier string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	q, err := s.schedQ(c, in.Identifier)
	if err != nil {
		return nil, err
	}
	return q.get(c), nil
}

func (s *Service) updateScheduledQuery(c *core.Ctx, in *map[string]any) (any, error) {
	f := maps.Clone(*in)
	ident, _ := f["identifier"].(string)
	delete(f, "identifier")
	if err := checkSchedule(f); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkGroups(c, f); err != nil { // AWS looks at the groups before the query
		return nil, err
	}
	q, err := s.schedQ(c, ident)
	if err != nil {
		return nil, err
	}
	q.Fields, q.Updated = f, time.Now().UnixMilli() // an update replaces the definition
	return q.get(c), nil
}

func (s *Service) deleteScheduledQuery(c *core.Ctx, in *struct{ Identifier string }) (any, error) {
	// AWS names this member scheduledQueryName in its error, so the shared check skips it (see limitSkip).
	if n := len(in.Identifier); n == 0 || n > 300 {
		return nil, validation("1 validation error detected: Value at 'scheduledQueryName' failed to satisfy constraint: Member must have length %s",
			map[bool]string{true: "greater than or equal to 1", false: "less than or equal to 300"}[n == 0])
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	q, err := s.schedQ(c, in.Identifier)
	if err != nil {
		return nil, err
	}
	a := s.acct(c)
	delete(a.Tags, q.arn(c))
	delete(a.SchedQs, q.Name)
	return map[string]any{}, nil
}

func (s *Service) listScheduledQueries(c *core.Ctx, in *struct {
	NextToken, State, ScheduleType string
	MaxResults                     int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	all := []map[string]any{}
	a := s.acct(c)
	for _, n := range core.SortedKeys(a.SchedQs) {
		g := a.SchedQs[n].get(c)
		if in.State != "" && g["state"] != in.State || in.ScheduleType != "" && in.ScheduleType != "CUSTOMER_MANAGED" {
			continue
		}
		m := map[string]any{}
		for _, k := range []string{"name", "scheduledQueryArn", "state", "scheduleType", "scheduleExpression", "creationTime", "lastUpdatedTime", "destinationConfiguration", "lastTriggeredTime", "lastExecutionStatus"} {
			if v, ok := g[k]; ok {
				m[k] = v
			}
		}
		all = append(all, m)
	}
	start, end, next, err := page(len(all), in.NextToken, in.MaxResults, 50)
	if err != nil {
		return nil, validation("Invalid Next Token.")
	}
	res := map[string]any{"scheduledQueries": all[start:end]}
	if next != "" {
		res["nextToken"] = next
	}
	return res, nil
}

func (s *Service) getScheduledQueryHistory(c *core.Ctx, in *struct{ Identifier string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	q, err := s.schedQ(c, in.Identifier)
	if err != nil {
		return nil, err
	}
	return map[string]any{"name": q.Name, "scheduledQueryArn": q.arn(c), "triggerHistory": []any{}}, nil
}
