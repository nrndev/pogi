package cloudwatch

import (
	"regexp"
	"strconv"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// Metric streams: a stored configuration, a running or stopped state, and a
// Firehose delivery stream that receives the metrics while it runs.

type streamFilter struct {
	Namespace   string
	MetricNames []string `json:",omitempty"`
}

var (
	percentileStat = regexp.MustCompile(`^p(\d{1,2}(\.\d+)?)$`)
	trimmedStat    = regexp.MustCompile(`^((TM|WM|TS)\(\d+(\.\d+)?%?:\d+(\.\d+)?%?\)|PR\(\d+(\.\d+)?:\d+(\.\d+)?\)|IQM)$`)
)

// streamStatistic reports whether a stream may add the statistic: a percentile strictly between 0 and
// 100 anywhere, and the trimmed, winsorized and range statistics only for the json format.
func streamStatistic(stat, format string) bool {
	if m := percentileStat.FindStringSubmatch(stat); m != nil {
		v, _ := strconv.ParseFloat(m[1], 64)
		return v > 0 && v < 100
	}
	return format == "json" && trimmedStat.MatchString(stat)
}

type statsConfig struct {
	IncludeMetrics       []struct{ Namespace, MetricName string }
	AdditionalStatistics []string
}

type metricStream struct {
	Name, Account, Region, FirehoseArn, RoleArn, OutputFormat, State string
	Include, Exclude                                                 []streamFilter
	Stats                                                            []statsConfig
	LinkedAccounts                                                   bool
	Created, Updated                                                 time.Time
	Tags                                                             map[string]string
}

var streamName = regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)

func invalidName() error { return core.Errorf(400, "InvalidParameterValueException", "Invalid Name") }

func checkStreamName(n string) error {
	switch {
	case n == "":
		return validation("1 validation error detected: Value '' at 'name' failed to satisfy constraint: Member must have length greater than or equal to 1")
	case len(n) > 255:
		return validation("1 validation error detected: Value '%s' at 'name' failed to satisfy constraint: Member must have length less than or equal to 255", n)
	case !streamName.MatchString(n):
		return invalidName()
	}
	return nil
}

func streamARN(c *core.Ctx, name string) string { return c.ARN("cloudwatch", "metric-stream/"+name) }

func (s *Service) putMetricStream(c *core.Ctx, in *struct {
	Name                         string
	IncludeFilters               []streamFilter
	ExcludeFilters               []streamFilter
	FirehoseArn, RoleArn         string
	OutputFormat                 string
	Tags                         []Tag
	StatisticsConfigurations     []statsConfig
	IncludeLinkedAccountsMetrics bool
}) (any, error) {
	if in.Name == "" {
		return nil, validation("1 validation error detected: Value null at 'name' failed to satisfy constraint: Member must not be null")
	}
	if in.OutputFormat == "" {
		return nil, validation("1 validation error detected: Value null at 'outputFormat' failed to satisfy constraint: Member must not be null")
	}
	if err := checkStreamName(in.Name); err != nil {
		return nil, err
	}
	if _, _, _, _, ok := core.ParseARN(in.RoleArn); !ok {
		return nil, invalid("Invalid Role ARN")
	}
	svc, region, account, _, ok := core.ParseARN(in.FirehoseArn)
	switch {
	case !ok || svc != "firehose":
		return nil, invalid("Invalid Firehose ARN")
	case region != c.Region:
		return nil, invalid("FirehoseArn must be in the same region and AWS partition as the Metric Stream")
	case account != c.Account:
		return nil, invalid("FirehoseArn must be in the same account as the Metric Stream")
	case len(in.IncludeFilters) > 0 && len(in.ExcludeFilters) > 0:
		return nil, combination("IncludeFilters and ExcludeFilters cannot both be present")
	}
	switch in.OutputFormat { // AWS checks the ARNs first
	case "json", "opentelemetry0.7", "opentelemetry1.0":
	default:
		return nil, validation("1 validation error detected: Value '%s' at 'outputFormat' failed to satisfy constraint: Member must satisfy enum value set: [opentelemetry1.0, json, opentelemetry0.7]", in.OutputFormat)
	}
	for _, f := range []struct {
		name string
		fs   []streamFilter
	}{{"IncludeFilters", in.IncludeFilters}, {"ExcludeFilters", in.ExcludeFilters}} {
		for i, x := range f.fs {
			if x.Namespace == "" {
				return nil, invalid("Value null at '%s.%d.member.Namespace' failed to satisfy constraint: Member must not be null", f.name, i)
			}
		}
	}
	for _, f := range []struct {
		name string
		fs   []streamFilter
	}{{"IncludeFilters", in.IncludeFilters}, {"ExcludeFilters", in.ExcludeFilters}} {
		n := len(f.fs) // a filter and each metric name under it count against the same budget
		for _, x := range f.fs {
			n += len(x.MetricNames)
		}
		if n > 1000 {
			return nil, invalid("%s greater than 1,000", f.name)
		}
	}
	for _, sc := range in.StatisticsConfigurations {
		if len(sc.AdditionalStatistics) < 1 {
			return nil, invalid("AdditionalStatistics less than 1")
		}
		for _, stat := range sc.AdditionalStatistics {
			if !streamStatistic(stat, in.OutputFormat) {
				return nil, invalid("Unsupported statistic %s for selected OutputFormat", stat)
			}
		}
	}
	now := time.Now().UTC()
	st := &metricStream{Name: in.Name, Account: c.Account, Region: c.Region, FirehoseArn: in.FirehoseArn, RoleArn: in.RoleArn, OutputFormat: in.OutputFormat,
		State: "running", Include: in.IncludeFilters, Exclude: in.ExcludeFilters, Stats: in.StatisticsConfigurations,
		LinkedAccounts: in.IncludeLinkedAccountsMetrics, Created: now, Updated: now, Tags: tagMap(in.Tags)}
	s.mu.Lock()
	defer s.mu.Unlock()
	k := scope(c) + in.Name
	if old := s.st.Streams[k]; old != nil { // an update keeps the creation time, the state and the tags
		st.Created, st.State = old.Created, old.State
		st.Tags = old.Tags // tags only apply when the call creates the stream
	}
	s.st.Streams[k] = st
	return &struct{ Arn string }{streamARN(c, in.Name)}, nil
}

type streamEntry struct {
	Arn                      string
	CreationDate             core.Time
	LastUpdateDate           core.Time
	Name, FirehoseArn, State string
	OutputFormat             string
}

func entry(c *core.Ctx, m *metricStream) streamEntry {
	return streamEntry{streamARN(c, m.Name), core.Time(m.Created), core.Time(m.Updated), m.Name, m.FirehoseArn, m.State, m.OutputFormat}
}

func (s *Service) getMetricStream(c *core.Ctx, in *struct{ Name string }) (any, error) {
	if in.Name == "" {
		return nil, validation("1 validation error detected: Value null at 'name' failed to satisfy constraint: Member must not be null")
	}
	if err := checkStreamName(in.Name); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.st.Streams[scope(c)+in.Name]
	if m == nil {
		return nil, noMute()
	}
	e := entry(c, m)
	return &struct {
		Arn                          string
		CreationDate, LastUpdateDate core.Time
		Name, FirehoseArn, State     string
		OutputFormat, RoleArn        string
		IncludeFilters               []streamFilter `json:",omitempty"`
		ExcludeFilters               []streamFilter `json:",omitempty"`
		StatisticsConfigurations     []statsConfig  `json:",omitempty"`
		IncludeLinkedAccountsMetrics bool
	}{e.Arn, e.CreationDate, e.LastUpdateDate, e.Name, e.FirehoseArn, e.State, e.OutputFormat, m.RoleArn, m.Include, m.Exclude, m.Stats, m.LinkedAccounts}, nil
}

func (s *Service) listMetricStreams(c *core.Ctx, in *struct {
	NextToken  string
	MaxResults *int
}) (any, error) {
	max := 500
	if in.MaxResults != nil {
		max = *in.MaxResults
		if max < 1 {
			return nil, validation("1 validation error detected: Value '%d' at 'maxResults' failed to satisfy constraint: Member must have value greater than or equal to 1", max)
		}
		if max > 500 {
			return nil, validation("1 validation error detected: Value '%d' at 'maxResults' failed to satisfy constraint: Member must have value less than or equal to 500", max)
		}
	}
	start := 0
	if in.NextToken != "" {
		var ok bool
		if start, ok = decodeToken(in.NextToken); !ok {
			return nil, core.Errorf(400, "InvalidNextToken", "Invalid NextToken")
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var all []streamEntry
	for _, k := range core.SortedKeys(s.st.Streams) {
		if m := s.st.Streams[k]; m.Account == c.Account && m.Region == c.Region {
			all = append(all, entry(c, m))
		}
	}
	out := struct {
		Entries   []streamEntry
		NextToken string `json:",omitempty"`
	}{Entries: []streamEntry{}}
	if start < len(all) {
		end := min(start+max, len(all))
		out.Entries = all[start:end]
		if end < len(all) {
			out.NextToken = encodeToken(end)
		}
	}
	return out, nil
}

func (s *Service) deleteMetricStream(c *core.Ctx, in *struct{ Name string }) (any, error) {
	if in.Name == "" {
		return nil, validation("1 validation error detected: Value null at 'name' failed to satisfy constraint: Member must not be null")
	}
	if err := checkStreamName(in.Name); err != nil && streamName.MatchString(in.Name) { // an odd name only means there is nothing to delete
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.st.Streams, scope(c)+in.Name)
	return struct{}{}, nil
}

// setStreams starts or stops streams; names that do not exist are ignored.
func (s *Service) setStreams(state string) func(*core.Ctx, *struct{ Names []string }) (any, error) {
	return func(c *core.Ctx, in *struct{ Names []string }) (any, error) {
		if in.Names == nil {
			return nil, validation("1 validation error detected: Value null at 'names' failed to satisfy constraint: Member must not be null")
		}
		for _, n := range in.Names {
			if err := checkStreamName(n); err != nil {
				return nil, err
			}
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		for _, n := range in.Names {
			if m := s.st.Streams[scope(c)+n]; m != nil && m.State != state {
				m.State, m.Updated = state, time.Now().UTC()
			}
		}
		return struct{}{}, nil
	}
}
