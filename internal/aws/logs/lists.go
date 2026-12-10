package logs

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// nameMatch reads a log group name pattern the way AWS lists them: alternatives split by |, each one a
// "contains" match, or a "starts with" match after a ^; * stands for any text.
// listPatternRe is the pattern ListLogGroups takes: up to five names of 3 to 24 characters joined by "|", or one of up to 512.
// An empty pattern means none.
var listPatternRe = regexp.MustCompile(`^(?:|\^?[.\-_/#A-Za-z0-9]{3,512}|\^?[.\-_/#A-Za-z0-9]{3,24}(?:\|\^?[.\-_/#A-Za-z0-9]{3,24}){0,4})$`)

func nameMatch(pattern string) func(string) bool {
	if pattern == "" {
		return func(string) bool { return true }
	}
	var res []*regexp.Regexp
	for _, alt := range strings.Split(pattern, "|") {
		anchored := strings.HasPrefix(alt, "^")
		parts := strings.Split(strings.TrimPrefix(alt, "^"), "*")
		for i, p := range parts {
			parts[i] = regexp.QuoteMeta(p)
		}
		expr := strings.Join(parts, ".*")
		if anchored {
			expr = "^" + expr
		}
		res = append(res, regexp.MustCompile(expr))
	}
	return func(name string) bool {
		return slices.ContainsFunc(res, func(re *regexp.Regexp) bool { return re.MatchString(name) })
	}
}

// ---- ListLogGroups and its summary ----

func (s *Service) listLogGroups(c *core.Ctx, in *struct {
	LogGroupNamePattern, LogGroupClass, NextToken string
	DataSources                                   []map[string]string
	FieldIndexNames                               []string
	LogGroupTags                                  []struct {
		Key    string
		Values []string
	}
	AccountIdentifiers []string
	Limit              int
}) (any, error) {
	if !listPatternRe.MatchString(in.LogGroupNamePattern) {
		return nil, invalidParam(`1 validation error detected: Value at 'logGroupNamePattern' failed to satisfy constraint: Member must satisfy regular expression pattern: (\^?[\.\-_\/#A-Za-z0-9]{3,512})|(\^?[\.\-_\/#A-Za-z0-9]{3,24})(\|\^?[\.\-_\/#A-Za-z0-9]{3,24}){0,4}`)
	}
	match := nameMatch(in.LogGroupNamePattern)
	s.mu.Lock()
	defer s.mu.Unlock()
	var all []map[string]string
	for _, g := range s.groups(c) {
		if !match(g.Name) || in.LogGroupClass != "" && g.Class != in.LogGroupClass || len(in.DataSources) > 0 || len(in.FieldIndexNames) > 0 {
			continue // ponytail: groups carry no data source or field index, so a filter on either finds none
		}
		ok := true
		for _, t := range in.LogGroupTags {
			if v, has := g.Tags[t.Key]; !has || len(t.Values) > 0 && !slices.Contains(t.Values, v) {
				ok = false
			}
		}
		if ok {
			all = append(all, map[string]string{"logGroupName": g.Name, "logGroupArn": g.arn(), "logGroupClass": g.Class})
		}
	}
	start, end, next, err := page(len(all), in.NextToken, in.Limit, 50)
	if err != nil {
		return nil, err
	}
	if next == "" && end > start {
		next = pageToken(end) // AWS answers a list that found groups with a token to go on
	}
	return &struct {
		LogGroups []map[string]string `json:"logGroups"`
		NextToken string              `json:"nextToken,omitempty"`
	}{append([]map[string]string{}, all[start:end]...), next}, nil
}

const aggregatePattern = `(\^?[\.\-_\/#A-Za-z0-9]{3,512})|(\^?[\.\-_\/#A-Za-z0-9]{3,24})(\|\^?[\.\-_\/#A-Za-z0-9]{3,24}){0,4}`

var aggregatePatternRe = regexp.MustCompile(`^(?:` + aggregatePattern + `)$`)

func (s *Service) listAggregateLogGroupSummaries(c *core.Ctx, in *struct {
	GroupBy, LogGroupNamePattern, LogGroupClass, NextToken string
	DataSources                                            []map[string]string
	AccountIdentifiers                                     []string
	Limit                                                  *int
}) (any, error) {
	// The shared input check skips these members (see limitSkip): AWS allows a limit above 50 and a longer
	// pattern than the model says, and words the pattern error in its own way.
	if in.Limit != nil && *in.Limit < 1 {
		return nil, invalidParam("1 validation error detected: Value at 'limit' failed to satisfy constraint: Member must have value greater than or equal to 1")
	}
	if in.DataSources != nil && len(in.DataSources) == 0 {
		return nil, invalidParam("1 validation error detected: Value at 'dataSources' failed to satisfy constraint: Member must have length greater than or equal to 1")
	}
	if p := in.LogGroupNamePattern; p != "" && !aggregatePatternRe.MatchString(p) {
		return nil, invalidParam("1 validation error detected: Value at 'logGroupNamePattern' failed to satisfy constraint: Member must satisfy regular expression pattern: %s", aggregatePattern)
	}
	match := nameMatch(in.LogGroupNamePattern)
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, g := range s.groups(c) {
		if match(g.Name) && (in.LogGroupClass == "" || g.Class == in.LogGroupClass) && len(in.DataSources) == 0 {
			n++ // ponytail: no group has a data source, so all of them fall under "Unknown"
		}
	}
	out := []map[string]any{}
	if n > 0 {
		ids := []map[string]string{{"key": "dataSource.Name", "value": "Unknown"}, {"key": "dataSource.Type", "value": "Unknown"}}
		if in.GroupBy == "DATA_SOURCE_NAME_TYPE_AND_FORMAT" {
			ids = append(ids, map[string]string{"key": "dataSource.Format", "value": "Unknown"})
		}
		out = append(out, map[string]any{"groupingIdentifiers": ids, "logGroupCount": n})
	}
	res := map[string]any{"aggregateLogGroupSummaries": out}
	if n > 0 {
		res["nextToken"] = pageToken(1)
	}
	return res, nil
}

// ---- fields ----

var standardFields = []struct{ name, typ string }{{"@timestamp", "timestamp"}, {"@message", "string"}, {"@ingestionTime", "timestamp"}, {"@logStream", "string"},
	{"@logStreamId", "string"}, {"@log", "string"}, {"@aws.account", "string"}, {"@aws.region", "string"}, {"@source.log", "string"}, {"@data_format", "string"},
	{"@data_source_name", "string"}, {"@data_source_type", "string"}, {"@logGroupId", "string"}}

func (s *Service) getLogFields(c *core.Ctx, in *struct{ DataSourceName, DataSourceType string }) (any, error) {
	if in.DataSourceType == "" || in.DataSourceName == "" {
		return nil, invalidParam("Invalid data source parameters")
	}
	out := []map[string]any{}
	for _, f := range standardFields {
		out = append(out, map[string]any{"logFieldName": f.name, "logFieldType": map[string]string{"type": f.typ}})
	}
	return map[string]any{"logFields": out}, nil
}

// getLogGroupFields lists the fields of the events a group took in the 15 minutes up to time (epoch
// seconds, default now), with the share of events that hold each one. An empty window gives no fields.
func (s *Service) getLogGroupFields(c *core.Ctx, in *struct {
	LogGroupName, LogGroupIdentifier string
	Time                             int64
}) (any, error) {
	if err := target(in.LogGroupName, in.LogGroupIdentifier); err != nil {
		return nil, err
	}
	if _, region, _, _, ok := core.ParseARN(in.LogGroupIdentifier); ok && region != c.Region {
		return nil, validation("Invalid LogGroup ARN. Cross-region requests are not supported. Region must be: %s", c.Region)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	g, err := s.group(c, in.LogGroupName, in.LogGroupIdentifier)
	if err != nil { // AWS answers a group it does not know with no fields
		return map[string]any{"logGroupFields": []any{}}, nil
	}
	end := time.Now().UnixMilli()
	if in.Time > 0 {
		end = in.Time * 1000
	}
	total, seen := 0, map[string]int{}
	for _, st := range g.Streams {
		for _, e := range st.Events {
			if e.T <= end && e.T > end-15*60*1000 {
				total++
				var doc map[string]any
				if json.Unmarshal([]byte(e.M), &doc) == nil {
					for k := range doc {
						seen[k]++
					}
				}
			}
		}
	}
	out := []map[string]any{}
	if total > 0 {
		for _, f := range []string{"@timestamp", "@message", "@logStream", "@ingestionTime", "@data_source_type", "@data_source_name", "@data_format", "@aws.region", "@aws.account"} {
			out = append(out, map[string]any{"name": f, "percent": 100})
		}
		for _, k := range core.SortedKeys(seen) {
			out = append(out, map[string]any{"name": k, "percent": seen[k] * 100 / total})
		}
	}
	return map[string]any{"logGroupFields": out}, nil
}

func (s *Service) listLogGroupsForQuery(c *core.Ctx, in *struct {
	QueryId, NextToken string
	MaxResults         int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	q, err := s.query(in.QueryId)
	if err != nil {
		return nil, core.Errorf(400, "AccessDeniedException", "")
	}
	return map[string]any{"logGroupIdentifiers": q.names}, nil
}

// ---- TestMetricFilter ----

func (s *Service) testMetricFilter(c *core.Ctx, in *struct {
	FilterPattern    string
	LogEventMessages []string
}) (any, error) {
	match, err := compile(in.FilterPattern)
	if err != nil {
		return nil, err
	}
	out := []map[string]any{}
	for i, m := range in.LogEventMessages {
		if match(m) {
			out = append(out, map[string]any{"eventNumber": i + 1, "eventMessage": m, "extractedValues": map[string]string{}})
		}
	}
	return map[string]any{"matches": out}, nil
}
