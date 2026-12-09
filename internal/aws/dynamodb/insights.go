package dynamodb

import (
	"fmt"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// Contributor Insights: pogi keeps the setting and the names of the rules AWS would create. It does not
// count requests, so it never reports the most accessed keys.

// insight is the setting of the table (key "") or of one index.
type insight struct {
	Mode    string    `json:"mode"`
	On      bool      `json:"on"`
	Updated time.Time `json:"updated"`
	Stamp   int64     `json:"stamp"` // the milliseconds in the rule names, from when it was enabled
}

// rules are the names of the CloudWatch rules: PK (and SK for a table with a range key) times C for the
// most accessed and T for the most throttled keys.
func (t *Table) rules(index string, in *insight) []string {
	var out []string
	keys := []string{"PK"}
	if len(t.Keys) > 1 {
		keys = append(keys, "SK")
	}
	for _, k := range keys {
		for _, kind := range []string{"C", "T"} {
			if kind == "C" && in.Mode == "THROTTLED_KEYS" {
				continue
			}
			name := t.Name
			if index != "" {
				name += "-" + index
			}
			out = append(out, fmt.Sprintf("DynamoDBContributorInsights-%s%s-%s-%d", k, kind, name, in.Stamp))
		}
	}
	return out
}

// insightTarget finds the table and checks the index name.
func (s *Service) insightTarget(c *core.Ctx, table, index string) (*Table, error) {
	t, err := s.table(c, table)
	if err != nil {
		return nil, err
	}
	if index == "" {
		return t, nil
	}
	if len(index) < 3 || len(index) > 255 {
		return nil, errVal("IndexName must be at least 3 characters long and at most 255 characters long")
	}
	if ix, _ := t.index(index); ix == nil {
		return nil, core.Errorf(400, "ResourceNotFoundException", "Requested resource not found: Index: %s not found for table: %s", index, t.Name)
	}
	return t, nil
}

func (s *Service) updateInsights(c *core.Ctx, in *struct{ TableName, IndexName, ContributorInsightsAction, ContributorInsightsMode string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, err := s.insightTarget(c, in.TableName, in.IndexName)
	if err != nil {
		return nil, err
	}
	cur := t.Insights[in.IndexName]
	if cur == nil {
		cur = &insight{Mode: "ACCESSED_AND_THROTTLED_KEYS"}
	}
	enable := in.ContributorInsightsAction == "ENABLE"
	if m := in.ContributorInsightsMode; m != "" && enable {
		cur.Mode = m
	}
	status := map[bool]string{true: "ENABLING", false: "DISABLING"}[enable]
	switch {
	case enable && cur.On && in.ContributorInsightsMode == "":
		status = "ENABLED"
	case !enable && !cur.On:
		status = "DISABLED"
	default:
		if enable && !cur.On {
			cur.Stamp = time.Now().UnixMilli()
		}
		cur.On, cur.Updated = enable, time.Now().UTC()
	}
	if t.Insights == nil {
		t.Insights = map[string]*insight{}
	}
	t.Insights[in.IndexName] = cur
	s.journalTable(t)
	out := map[string]any{"TableName": t.Name, "ContributorInsightsStatus": status, "ContributorInsightsMode": cur.Mode}
	if in.IndexName != "" {
		out["IndexName"] = in.IndexName
	}
	return out, nil
}

func (cur *insight) status() string {
	if cur != nil && cur.On {
		return "ENABLED"
	}
	return "DISABLED"
}

func (s *Service) describeInsights(c *core.Ctx, in *struct{ TableName, IndexName string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, err := s.insightTarget(c, in.TableName, in.IndexName)
	if err != nil {
		return nil, err
	}
	cur := t.Insights[in.IndexName]
	out := map[string]any{"TableName": t.Name, "ContributorInsightsStatus": cur.status(), "ContributorInsightsMode": "ACCESSED_AND_THROTTLED_KEYS"}
	if in.IndexName != "" {
		out["IndexName"] = in.IndexName
	}
	if cur != nil {
		out["ContributorInsightsMode"], out["LastUpdateDateTime"] = cur.Mode, core.Unix(cur.Updated)
		if cur.On {
			out["ContributorInsightsRuleList"] = t.rules(in.IndexName, cur)
		}
	}
	return out, nil
}

func (s *Service) listInsights(c *core.Ctx, in *struct {
	TableName, NextToken string
	MaxResults           int
}) (any, error) {
	name := in.TableName
	if _, _, _, res, ok := core.ParseARN(name); ok {
		name = strings.TrimPrefix(res, "table/")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sums := []map[string]any{}
	for _, k := range core.SortedKeys(s.st.Tables) {
		t := s.st.Tables[k]
		if t.Account != c.Account || t.Region != c.Region || name != "" && t.Name != name {
			continue
		}
		for _, ix := range core.SortedKeys(t.Insights) {
			cur := t.Insights[ix]
			d := map[string]any{"TableName": t.Name, "ContributorInsightsStatus": cur.status(), "ContributorInsightsMode": cur.Mode}
			if ix != "" {
				d["IndexName"] = ix
			}
			sums = append(sums, d)
		}
	}
	return map[string]any{"ContributorInsightsSummaries": sums}, nil
}

// Replica auto scaling belongs to global tables, which pogi keeps as replicas of one table. A table
// that has none gets AWS's answer.
func (s *Service) replicaScaling(c *core.Ctx, in *struct{ TableName string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, err := s.table(c, in.TableName)
	if err != nil {
		return nil, err
	}
	if len(t.Replicas) == 0 {
		return nil, core.Errorf(400, "ResourceNotFoundException", "Global table with name: '%s' does not exist.", t.Name)
	}
	return map[string]any{"TableAutoScalingDescription": map[string]any{"TableName": t.Name, "TableStatus": "ACTIVE", "Replicas": []any{}}}, nil
}
