package cloudwatch

import (
	"crypto/md5"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/nrndev/pogi/internal/core"
)

// Anomaly detectors are stored and listed; the band they describe is not modelled.

// statPattern is the pattern AWS gives for a statistic name.
const statPattern = `(SampleCount|Average|Sum|Minimum|Maximum|IQM|(p|tc|tm|ts|wm)(\d{1,2}(\.\d{0,10})?|100)|[ou]\d+(\.\d*)?)(_E|_L|_H)?|(TM|TC|TS|WM)\(((((\d{1,2})(\.\d{0,10})?|100(\.0{0,10})?)%)?:((\d{1,2})(\.\d{0,10})?|100(\.0{0,10})?)%|((\d{1,2})(\.\d{0,10})?|100(\.0{0,10})?)%:(((\d{1,2})(\.\d{0,10})?|100(\.0{0,10})?)%)?)\)|(TM|TC|TS|WM|PR)\(((\d+(\.\d{0,10})?|(\d+(\.\d{0,10})?[Ee][+-]?\d+)):((\d+(\.\d{0,10})?|(\d+(\.\d{0,10})?[Ee][+-]?\d+)))?|((\d+(\.\d{0,10})?|(\d+(\.\d{0,10})?[Ee][+-]?\d+)))?:(\d+(\.\d{0,10})?|(\d+(\.\d{0,10})?[Ee][+-]?\d+)))\)`

var statRE = regexp.MustCompile("^(?:" + statPattern + ")$")

type anomalyConfig struct {
	ExcludedTimeRanges       []struct{ StartTime, EndTime core.Time }
	MetricTimezone           string `json:",omitempty"`
	AdaptationSpeed          string `json:",omitempty"`
	OutlierFilteringStrength string `json:",omitempty"`
}

type singleMetric struct {
	AccountId, Namespace, MetricName string
	Dimensions                       []Dimension
	Stat                             string
}

type anomalyDetector struct {
	Id, Account, Region string
	Single              *singleMetric
	Math                []query
	Config              anomalyConfig
	Characteristics     *struct{ PeriodicSpikes bool }
}

// detectorTarget is the identification part of the Put and Delete inputs.
type detectorTarget struct {
	Namespace, MetricName, Stat string
	Dimensions                  []Dimension
	SingleMetricAnomalyDetector *singleMetric
	MetricMathAnomalyDetector   *struct{ MetricDataQueries []query }
}

// identify reads which of the three ways to name a detector the caller used.
func (t *detectorTarget) identify() (*singleMetric, []query, error) {
	var found []string
	if t.Namespace != "" || t.MetricName != "" || t.Stat != "" || len(t.Dimensions) > 0 {
		found = append(found, "single metric attributes")
	}
	if t.SingleMetricAnomalyDetector != nil {
		found = append(found, "SingleMetricAnomalyDetector")
	}
	if t.MetricMathAnomalyDetector != nil {
		found = append(found, "MetricMathAnomalyDetector")
	}
	if len(found) > 1 {
		return nil, nil, combination("Either single metric attributes, SingleMetricAnomalyDetector or MetricMathAnomalyDetector can be set, found %s.", strings.Join(found, ", "))
	}
	switch {
	case t.MetricMathAnomalyDetector != nil:
		return nil, t.MetricMathAnomalyDetector.MetricDataQueries, nil
	case t.SingleMetricAnomalyDetector != nil:
		return t.SingleMetricAnomalyDetector, nil, nil
	case len(found) == 1:
		return &singleMetric{Namespace: t.Namespace, MetricName: t.MetricName, Dimensions: t.Dimensions, Stat: t.Stat}, nil, nil
	}
	return nil, nil, nil
}

func detectorID(sm *singleMetric, math []query) string {
	h := md5.New()
	if sm != nil {
		fmt.Fprint(h, sm.Namespace, "\x00", sm.MetricName)
		for _, d := range sortDims(sm.Dimensions) {
			fmt.Fprint(h, "\x00", d.Name, "=", d.Value)
		}
		return strings.ToUpper(fmt.Sprintf("%x", h.Sum(nil))) + "-" + sm.Stat + "-60-None"
	}
	for _, q := range math {
		fmt.Fprint(h, q.Id, "\x00", q.Expression)
	}
	return strings.ToUpper(fmt.Sprintf("%x", h.Sum(nil))) + "-math"
}

func (s *Service) putAnomalyDetector(c *core.Ctx, in *struct {
	detectorTarget
	Configuration         *anomalyConfig
	MetricCharacteristics *struct{ PeriodicSpikes bool }
}) (any, error) {
	sm, math, err := in.identify()
	if err != nil {
		return nil, err
	}
	if sm == nil && math == nil {
		return nil, core.Errorf(400, "MissingRequiredParameterException", "Input missing required parameter.")
	}
	if sm != nil {
		if sm.Namespace == "" || sm.MetricName == "" {
			return nil, core.Errorf(400, "MissingRequiredParameterException", "Input missing required parameter.")
		}
		if sm.Stat == "" {
			sm.Stat = "Average"
		}
		if !statRE.MatchString(sm.Stat) {
			return nil, validation("1 validation error detected: Value '%s' at 'stat' failed to satisfy constraint: Member must satisfy regular expression pattern: %s", sm.Stat, statPattern)
		}
		sm.AccountId = c.Account
	}
	d := &anomalyDetector{Id: detectorID(sm, math), Account: c.Account, Region: c.Region, Single: sm, Math: math, Characteristics: in.MetricCharacteristics}
	if in.Configuration != nil {
		d.Config = *in.Configuration
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.st.Detectors[scope(c)+d.Id] = d
	return struct{ AnomalyDetectorId string }{d.Id}, nil
}

func (s *Service) deleteAnomalyDetector(c *core.Ctx, in *struct {
	AnomalyDetectorId string
	detectorTarget
}) (any, error) {
	sm, math, err := in.identify()
	if err != nil {
		return nil, err
	}
	id := in.AnomalyDetectorId
	switch {
	case id == "" && sm == nil && math == nil:
		return nil, core.Errorf(400, "MissingRequiredParameterException", "Either an AnomalyDetectorId or a metric definition must be provided to identify the anomaly detector to delete.")
	case id == "":
		if sm != nil && sm.Stat == "" {
			sm.Stat = "Average"
		}
		id = detectorID(sm, math)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.st.Detectors[scope(c)+id] == nil {
		return nil, core.Errorf(404, "ResourceNotFoundException", "Anomaly detector not found")
	}
	delete(s.st.Detectors, scope(c)+id)
	return struct{}{}, nil
}

func (s *Service) describeAnomalyDetectors(c *core.Ctx, in *struct {
	AnomalyDetectorIds    []string
	NextToken             string
	MaxResults            *int
	Namespace, MetricName string
	Dimensions            []Dimension
	AnomalyDetectorTypes  []string
}) (any, error) {
	if len(in.AnomalyDetectorIds) > 0 && (in.Namespace != "" || in.MetricName != "" || len(in.Dimensions) > 0 || len(in.AnomalyDetectorTypes) > 0) {
		return nil, combination("AnomalyDetectorIds cannot be combined with metric filters (Namespace, MetricName, Dimensions, AnomalyDetectorTypes, or AnomalyDetectorSearchTerms). Provide either AnomalyDetectorIds for a direct lookup, or metric filters to list, but not both.")
	}
	max := 100
	if in.MaxResults != nil {
		if max = *in.MaxResults; max < 1 {
			return nil, validation("1 validation error detected: Value '%d' at 'maxResults' failed to satisfy constraint: Member must have value greater than or equal to 1", max)
		}
	}
	start, err := pageStart(in.NextToken)
	if err != nil {
		return nil, core.Errorf(400, "InvalidNextToken", "nextToken = %s, accountId = %s.", in.NextToken, c.Account)
	}
	type view struct {
		AnomalyDetectorId, Namespace, MetricName, Stat, StateValue string
		Dimensions                                                 []Dimension
		Configuration                                              anomalyConfig
		SingleMetricAnomalyDetector                                *singleMetric                        `json:",omitempty"`
		MetricMathAnomalyDetector                                  *struct{ MetricDataQueries []query } `json:",omitempty"`
		MetricCharacteristics                                      *struct{ PeriodicSpikes bool }       `json:",omitempty"`
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var all []view
	for _, k := range core.SortedKeys(s.st.Detectors) {
		d := s.st.Detectors[k]
		if d.Account != c.Account || d.Region != c.Region {
			continue
		}
		kind := "SINGLE_METRIC"
		if d.Single == nil {
			kind = "METRIC_MATH"
		}
		if len(in.AnomalyDetectorIds) > 0 && !slices.Contains(in.AnomalyDetectorIds, d.Id) || len(in.AnomalyDetectorTypes) > 0 && !slices.Contains(in.AnomalyDetectorTypes, kind) {
			continue
		}
		v := view{AnomalyDetectorId: d.Id, StateValue: "PENDING_TRAINING", Dimensions: []Dimension{}, Configuration: d.Config, MetricCharacteristics: d.Characteristics}
		if d.Config.ExcludedTimeRanges == nil {
			v.Configuration.ExcludedTimeRanges = []struct{ StartTime, EndTime core.Time }{}
		}
		if sm := d.Single; sm != nil {
			if in.Namespace != "" && sm.Namespace != in.Namespace || in.MetricName != "" && sm.MetricName != in.MetricName ||
				len(in.Dimensions) > 0 && metricKey("", "", metricID{"", "", in.Dimensions}) != metricKey("", "", metricID{"", "", sm.Dimensions}) {
				continue
			}
			cp := *sm
			if cp.Dimensions == nil {
				cp.Dimensions = []Dimension{}
			}
			v.Namespace, v.MetricName, v.Stat, v.SingleMetricAnomalyDetector = sm.Namespace, sm.MetricName, sm.Stat, &cp
			v.Dimensions = cp.Dimensions
		} else {
			if in.Namespace != "" || in.MetricName != "" {
				continue
			}
			v.MetricMathAnomalyDetector = &struct{ MetricDataQueries []query }{d.Math}
		}
		all = append(all, v)
	}
	out := struct {
		AnomalyDetectors []view
		NextToken        string `json:",omitempty"`
	}{AnomalyDetectors: []view{}}
	if start < len(all) {
		end := min(start+max, len(all))
		out.AnomalyDetectors = all[start:end]
		if end < len(all) {
			out.NextToken = encodeToken(end)
		}
	}
	return out, nil
}
