// Package cloudwatch emulates Amazon CloudWatch metrics, alarms and
// dashboards over every protocol its SDKs speak: RPCv2-CBOR (Go, Java),
// JSON 1.0 (Python, JS, CLI) and the legacy Query protocol. Metric alarms are
// evaluated in the background and fire their actions through the hub.
package cloudwatch

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

const (
	retention  = 15 * 24 * time.Hour // CloudWatch keeps high-resolution data for 15 days at most
	maxPoints  = 100_000             // per metric
	maxHistory = 100                 // per alarm
	tick       = 10 * time.Second
)

// Service is the CloudWatch emulator.
type Service struct {
	hub  *core.Hub
	rpc  *core.RPC
	mu   sync.Mutex
	st   state
	stop chan struct{}
	once sync.Once
}

type state struct {
	Metrics     map[string]*Metric          `json:"metrics"`     // account/region/namespace/name/dims
	Alarms      map[string]*stored          `json:"alarms"`      // account/region/name
	Dashboards  map[string]*Dashboard       `json:"dashboards"`  // account/name (dashboards are global)
	Mutes       map[string]*muteRule        `json:"mutes"`       // account/region/name
	Streams     map[string]*metricStream    `json:"streams"`     // account/region/name
	Insights    map[string]*insightRule     `json:"insights"`    // account/region/name
	Applied     map[string]bool             `json:"applied"`     // account/region/resource|template: a managed rule was applied once
	Detectors   map[string]*anomalyDetector `json:"detectors"`   // account/region/id
	OTel        map[string]*otelConfig      `json:"otel"`        // account/region
	DatasetKeys map[string]string           `json:"datasetKeys"` // account/region: the KMS key ARN of the default dataset
}

// Dimension is a metric dimension.
type Dimension struct {
	Name  string
	Value string
}

// Tag is a CloudWatch resource tag.
type Tag struct {
	Key   string
	Value string
}

// Metric is one time series.
type Metric struct {
	Account    string      `json:"account"`
	Region     string      `json:"region"`
	Namespace  string      `json:"namespace"`
	Name       string      `json:"name"`
	Dimensions []Dimension `json:"dimensions,omitempty"`
	Points     []Point     `json:"points"`
}

// Point is one datum: a value, values with counts, or a statistic set.
type Point struct {
	T      time.Time `json:"t"`
	N      float64   `json:"n"`
	Sum    float64   `json:"sum"`
	Min    float64   `json:"min"`
	Max    float64   `json:"max"`
	Values []float64 `json:"values,omitempty"` // samples of a Values/Counts datum, for percentiles
	Counts []float64 `json:"counts,omitempty"`
	Unit   string    `json:"unit,omitempty"`
}

// Alarm is a metric or composite alarm in its MetricAlarm/CompositeAlarm wire
// shape; composite alarms set AlarmRule.
type Alarm struct {
	AlarmName                          string
	AlarmArn                           string
	CreationId                         string `json:",omitempty"`
	AlarmDescription                   string `json:",omitempty"`
	AlarmConfigurationUpdatedTimestamp core.Time
	ActionsEnabled                     bool
	OKActions                          []string `query:",empty"`
	AlarmActions                       []string `query:",empty"`
	InsufficientDataActions            []string `query:",empty"`
	StateValue                         string
	StateReason                        string `json:",omitempty"`
	StateReasonData                    string `json:",omitempty"`
	StateUpdatedTimestamp              core.Time
	StateTransitionedTimestamp         core.Time
	MetricName                         string      `json:",omitempty"`
	Namespace                          string      `json:",omitempty"`
	Statistic                          string      `json:",omitempty"`
	ExtendedStatistic                  string      `json:",omitempty"`
	Dimensions                         []Dimension `query:",empty"`
	Period                             int         `json:",omitempty"`
	Unit                               string      `json:",omitempty"`
	EvaluationPeriods                  int         `json:",omitempty"`
	DatapointsToAlarm                  int         `json:",omitempty"`
	Threshold                          *float64    `json:",omitempty" query:",double"`
	ComparisonOperator                 string      `json:",omitempty"`
	TreatMissingData                   string      `json:",omitempty"`
	EvaluateLowSampleCountPercentile   string      `json:",omitempty"`
	Metrics                            []query     `json:",omitempty"`
	ThresholdMetricId                  string      `json:",omitempty"`
	AlarmRule                          string      `json:",omitempty"`
}

// stored is an alarm with what the API does not return inline.
type stored struct {
	Alarm
	Account string            `json:"account"`
	Region  string            `json:"region"`
	Tags    map[string]string `json:"tags,omitempty"`
	History []HistoryItem     `json:"history,omitempty"`
	hold    time.Time         // SetAlarmState holds the forced state until here; then evaluation takes over again
}

// forcedHold is how long a state set with SetAlarmState lasts before the next
// evaluation may replace it: one default alarm period.
const forcedHold = time.Minute

// HistoryItem is one DescribeAlarmHistory entry.
type HistoryItem struct {
	AlarmName       string
	AlarmType       string
	Timestamp       core.Time
	HistoryItemType string
	HistorySummary  string
	HistoryData     string
}

// Dashboard is a stored dashboard.
type Dashboard struct {
	Name     string            `json:"name"`
	Account  string            `json:"account"`
	Body     string            `json:"body"`
	Modified time.Time         `json:"modified"`
	Tags     map[string]string `json:"tags,omitempty"`
}

type metricID struct {
	Namespace  string
	MetricName string
	Dimensions []Dimension `json:",omitempty"`
}

type metricStat struct {
	Metric metricID
	Period int
	Stat   string
	Unit   string `json:",omitempty"`
}

// query is a MetricDataQuery (GetMetricData and metric-math alarms).
type query struct {
	Id         string
	MetricStat *metricStat `json:",omitempty"`
	Expression string      `json:",omitempty"`
	Label      string      `json:",omitempty"`
	ReturnData *bool       `json:",omitempty"`
	Period     int         `json:",omitempty"`
	AccountId  string      `json:",omitempty"`
}

// New creates the CloudWatch service and starts alarm evaluation.
func New(hub *core.Hub) *Service {
	s := &Service{hub: hub, stop: make(chan struct{})}
	s.Reset()
	s.rpc = &core.RPC{JSONVersion: "1.0", XMLNS: "http://monitoring.amazonaws.com/doc/2010-08-01/", QueryCodes: queryCodes, Ops: map[string]core.Handler{
		"PutMetricData":             core.H(s.putMetricData),
		"GetMetricData":             core.H(s.getMetricData),
		"GetMetricStatistics":       core.H(s.getMetricStatistics),
		"ListMetrics":               core.H(s.listMetrics),
		"PutMetricAlarm":            core.H(s.putMetricAlarm),
		"PutCompositeAlarm":         core.H(s.putCompositeAlarm),
		"DescribeAlarms":            core.H(s.describeAlarms),
		"DescribeAlarmsForMetric":   core.H(s.describeAlarmsForMetric),
		"DeleteAlarms":              core.H(s.deleteAlarms),
		"SetAlarmState":             core.H(s.setAlarmState),
		"EnableAlarmActions":        core.H(s.enableActions(true)),
		"DisableAlarmActions":       core.H(s.enableActions(false)),
		"DescribeAlarmHistory":      core.H(s.describeAlarmHistory),
		"DescribeAlarmContributors": core.H(s.describeAlarmContributors),
		"PutAlarmMuteRule":          core.H(s.putAlarmMuteRule),
		"GetAlarmMuteRule":          core.H(s.getAlarmMuteRule),
		"ListAlarmMuteRules":        core.H(s.listAlarmMuteRules),
		"DeleteAlarmMuteRule":       core.H(s.deleteAlarmMuteRule),
		"PutMetricStream":           core.H(s.putMetricStream),
		"GetMetricStream":           core.H(s.getMetricStream),
		"ListMetricStreams":         core.H(s.listMetricStreams),
		"DeleteMetricStream":        core.H(s.deleteMetricStream),
		"StartMetricStreams":        core.H(s.setStreams("running")),
		"StopMetricStreams":         core.H(s.setStreams("stopped")),
		"PutInsightRule":            core.H(s.putInsightRule),
		"DescribeInsightRules":      core.H(s.describeInsightRules),
		"EnableInsightRules":        core.H(s.setInsightState("ENABLED")),
		"DisableInsightRules":       core.H(s.setInsightState("DISABLED")),
		"DeleteInsightRules":        core.H(s.deleteInsightRules),
		"GetInsightRuleReport":      core.H(s.getInsightRuleReport),
		"PutManagedInsightRules":    core.H(s.putManagedInsightRules),
		"ListManagedInsightRules":   core.H(s.listManagedInsightRules),
		"StartOTelEnrichment":       core.H(s.startOTelEnrichment),
		"UpdateOTelEnrichment":      core.H(s.updateOTelEnrichment),
		"StopOTelEnrichment":        core.H(s.stopOTelEnrichment),
		"GetOTelEnrichment":         core.H(s.getOTelEnrichment),
		"GetDataset":                core.H(s.getDataset),
		"AssociateDatasetKmsKey":    core.H(s.associateDatasetKmsKey),
		"DisassociateDatasetKmsKey": core.H(s.disassociateDatasetKmsKey),
		"PutAnomalyDetector":        core.H(s.putAnomalyDetector),
		"DeleteAnomalyDetector":     core.H(s.deleteAnomalyDetector),
		"DescribeAnomalyDetectors":  core.H(s.describeAnomalyDetectors),
		"PutDashboard":              core.H(s.putDashboard),
		"GetDashboard":              core.H(s.getDashboard),
		"ListDashboards":            core.H(s.listDashboards),
		"DeleteDashboards":          core.H(s.deleteDashboards),
		"TagResource":               core.H(s.tagResource),
		"UntagResource":             core.H(s.untagResource),
		"ListTagsForResource":       core.H(s.listTagsForResource),
	}}
	core.Go("cloudwatch.loop", func() { s.loop() })
	return s
}

// queryCodes maps error shapes to the legacy codes of this awsQueryCompatible service.
var queryCodes = map[string]string{
	"InvalidParameterValueException":       "InvalidParameterValue;Sender",
	"InvalidParameterCombinationException": "InvalidParameterCombination;Sender",
	"MissingRequiredParameterException":    "MissingParameter;Sender",
	"DashboardNotFoundError":               "ResourceNotFound;Sender",
	"DashboardInvalidInputError":           "InvalidParameterInput;Sender",
	"InvalidFormatFault":                   "InvalidFormat;Sender",
	"ValidationException":                  "ValidationError;Sender",
	"AccessDenied":                         "AccessDenied;Sender",
}

func (s *Service) Info() core.Info {
	return core.Info{Name: "cloudwatch", Cloud: core.AWS, Title: "CloudWatch", Targets: []string{"GraniteServiceVersion20100801"},
		Signing: []string{"monitoring"}, Protocol: "json"}
}

func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) { s.rpc.ServeHTTP(w, r) }

func newState() state {
	return state{Metrics: map[string]*Metric{}, Alarms: map[string]*stored{}, Dashboards: map[string]*Dashboard{}, Mutes: map[string]*muteRule{}, Streams: map[string]*metricStream{}, Insights: map[string]*insightRule{}, Applied: map[string]bool{}, Detectors: map[string]*anomalyDetector{}, OTel: map[string]*otelConfig{}, DatasetKeys: map[string]string{}}
}

func (s *Service) Reset() {
	s.mu.Lock()
	s.st = newState()
	s.mu.Unlock()
}

func (s *Service) Save() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return json.Marshal(s.st)
}

func (s *Service) Load(b []byte) error {
	st := newState()
	if err := json.Unmarshal(b, &st); err != nil {
		return err
	}
	s.mu.Lock()
	s.st = st
	s.mu.Unlock()
	return nil
}

// Close stops alarm evaluation; the hub may call it more than once.
func (s *Service) Close() error {
	s.once.Do(func() { close(s.stop) })
	return nil
}

func (s *Service) loop() {
	t := time.NewTicker(tick)
	defer t.Stop()
	for {
		select {
		case <-s.stop:
			return
		case now := <-t.C:
			func() { defer core.Recover("cloudwatch.evaluate"); s.Evaluate(now) }() // a panic skips one tick
		}
	}
}

func invalid(format string, a ...any) error {
	return core.Errorf(400, "InvalidParameterValueException", format, a...)
}

// enumError is AWS's message for a value outside an enum.
func enumError(value, field string, set ...string) error {
	return validation("1 validation error detected: Value '%s' at '%s' failed to satisfy constraint: Member must satisfy enum value set: [%s]", value, field, strings.Join(set, ", "))
}

var (
	alarmStates = []string{"INSUFFICIENT_DATA", "ALARM", "OK"}
	basicStats  = []string{"SampleCount", "Average", "Sum", "Minimum", "Maximum"}
	units       = []string{"Megabits", "Terabits", "Gigabits", "Count", "Bytes", "Gigabytes", "Gigabytes/Second", "Kilobytes", "Kilobits/Second", "Terabytes",
		"Terabits/Second", "Bytes/Second", "Percent", "Megabytes", "Megabits/Second", "Milliseconds", "Microseconds", "Kilobytes/Second", "Gigabits/Second",
		"Megabytes/Second", "Bits", "Bits/Second", "Count/Second", "Seconds", "Kilobits", "Terabytes/Second", "None"}
)

func missing(name string) error {
	return core.Errorf(400, "MissingRequiredParameterException", "The parameter %s is required.", name)
}

func combination(format string, a ...any) error {
	return core.Errorf(400, "InvalidParameterCombinationException", format, a...)
}

func noAlarm(name string) error {
	return core.Errorf(404, "ResourceNotFound", "Alarm %s not found", name)
}

func scope(c *core.Ctx) string { return c.Account + "/" + c.Region + "/" }

// metricKey identifies a time series; dimensions are order-insensitive.
func metricKey(account, region string, id metricID) string {
	k := account + "/" + region + "/" + id.Namespace + "\x00" + id.MetricName
	for _, d := range sortDims(id.Dimensions) {
		k += "\x00" + d.Name + "=" + d.Value
	}
	return k
}

func sortDims(d []Dimension) []Dimension {
	d = slices.Clone(d)
	sort.Slice(d, func(i, j int) bool { return d[i].Name < d[j].Name })
	return d
}

// ---- metrics ----

type datum struct {
	MetricName        string
	Dimensions        []Dimension
	Timestamp         *core.Time
	Value             *float64
	StatisticValues   *struct{ SampleCount, Sum, Minimum, Maximum float64 }
	Values            []float64
	Counts            []float64
	Unit              string
	StorageResolution *int
}

func (s *Service) putMetricData(c *core.Ctx, in *struct {
	Namespace        string
	MetricData       []datum
	EntityMetricData []struct {
		Entity     struct{ KeyAttributes map[string]string }
		MetricData []datum
	}
	StrictEntityValidation *bool
}) (any, error) {
	if in.Namespace == "" {
		return nil, missing("Namespace")
	}
	if strings.HasPrefix(in.Namespace, "AWS/") && !c.Internal { // only pogi's own services publish AWS/ metrics
		return nil, invalid("The value AWS/ for parameter Namespace is invalid.")
	}
	data := in.MetricData
	if len(in.EntityMetricData) > 0 && in.StrictEntityValidation == nil {
		return nil, combination("Field StrictEntityValidation is required when setting EntityMetricData")
	}
	for _, e := range in.EntityMetricData {
		if t, ok := e.Entity.KeyAttributes["Type"]; ok && t == "Service" && e.Entity.KeyAttributes["Name"] == "" && in.StrictEntityValidation != nil && *in.StrictEntityValidation {
			return nil, invalid("MissingRequiredFields: Missing required key attribute Name for entity of type Service")
		}
		data = append(data, e.MetricData...)
	}
	points := make([]Point, len(data))
	for i, d := range data {
		p, err := toPoint(d, fmt.Sprintf("MetricData.member.%d.", i+1))
		if err != nil {
			return nil, err
		}
		points[i] = p
	}
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, d := range data {
		id := metricID{in.Namespace, d.MetricName, sortDims(d.Dimensions)}
		k := metricKey(c.Account, c.Region, id)
		m := s.st.Metrics[k]
		if m == nil {
			m = &Metric{Account: c.Account, Region: c.Region, Namespace: id.Namespace, Name: id.MetricName, Dimensions: id.Dimensions}
			s.st.Metrics[k] = m
		}
		m.Points = append(m.Points, points[i])
		m.trim(now)
	}
	return nil, nil
}

func toPoint(d datum, f string) (Point, error) {
	p := Point{T: time.Now().UTC(), Unit: d.Unit}
	if d.MetricName == "" {
		return p, missing(f + "MetricName")
	}
	if d.Timestamp != nil {
		p.T = time.Time(*d.Timestamp).UTC()
		if p.T.Before(time.Now().Add(-14 * 24 * time.Hour)) {
			return p, invalid("The parameter %sTimestamp must specify a time within the past two weeks.", f)
		}
	}
	switch {
	case len(d.Dimensions) > 30:
		return p, invalid("The collection %sDimensions must not have a size greater than 30.", f)
	case slices.ContainsFunc(d.Dimensions, func(x Dimension) bool { return x.Value == "" }):
		return p, missing(fmt.Sprintf("%sDimensions.member.%d.Value", f, 1+slices.IndexFunc(d.Dimensions, func(x Dimension) bool { return x.Value == "" })))
	case len(d.Values) > 150:
		return p, invalid("The collection %sValues must not have a size greater than 150.", f)
	case d.Unit != "" && !slices.Contains(units, d.Unit):
		return p, invalid("The parameter %sUnit must be a value in the set [ %s ].", f, strings.Join(units, ", "))
	case d.StorageResolution != nil && *d.StorageResolution != 1 && *d.StorageResolution != 60:
		return p, invalid("The parameter %sStorageResolution must be a value in the set [ 1, 60 ].", f)
	}
	if sv := d.StatisticValues; sv != nil && sv.SampleCount <= 0 {
		return p, invalid("The parameter %sStatisticValues.SampleCount must be greater than 0.", f)
	}
	if sv := d.StatisticValues; sv != nil && sv.Maximum < sv.Minimum {
		return p, invalid("The parameter %sStatisticValues.Maximum must be greater than %sStatisticValues.Minimum.", f, f)
	}
	for _, c := range d.Counts {
		if c < 0 {
			return p, invalid("The parameter %sCounts must contain only values 0 or greater.", f)
		}
	}
	vals := slices.Clone(d.Values)
	if d.Value != nil {
		vals = append(vals, *d.Value)
	}
	for _, v := range vals {
		if a := math.Abs(v); a != a || a > 1.174271e+108 || a != 0 && a < 8.515920e-109 {
			return p, invalid("The value %s for parameter %sValue is invalid.", strings.Replace(strconv.FormatFloat(v, 'E', -1, 64), "E+", "E", 1), f)
		}
	}
	n := 0
	for _, set := range []bool{d.Value != nil, len(d.Values) > 0, d.StatisticValues != nil} {
		if set {
			n++
		}
	}
	switch {
	case d.Value != nil && d.StatisticValues != nil && n == 2:
		return p, combination("The parameters %sValue and %sStatisticValues are mutually exclusive and you have specified both.", f, f)
	case n > 1:
		return p, combination("The parameters %sValue, %sValues and %sStatisticValues are mutually exclusive and you have specified more than one.", f, f, f)
	case d.Value != nil:
		p.N, p.Sum, p.Min, p.Max = 1, *d.Value, *d.Value, *d.Value
	case len(d.Values) > 0:
		if len(d.Counts) > 0 && len(d.Counts) != len(d.Values) {
			return p, invalid("The parameters %sValues and %sCounts must be of the same size.", f, f)
		}
		p.Values, p.Counts, p.Min, p.Max = d.Values, d.Counts, math.Inf(1), math.Inf(-1)
		for i, v := range d.Values {
			c := 1.0
			if len(d.Counts) > 0 {
				c = d.Counts[i]
			}
			p.N, p.Sum, p.Min, p.Max = p.N+c, p.Sum+v*c, min(p.Min, v), max(p.Max, v)
		}
	case d.StatisticValues != nil:
		v := d.StatisticValues
		p.N, p.Sum, p.Min, p.Max = v.SampleCount, v.Sum, v.Minimum, v.Maximum
	default:
		return p, combination("At least one of the parameters %sValue, %sValues or %sStatisticValues must be specified.", f, f, f)
	}
	return p, nil
}

// trim drops points past retention or over the cap; appends are roughly in
// time order, so old points sit at the front. Lock held.
func (m *Metric) trim(now time.Time) {
	cut := 0
	for cut < len(m.Points) && now.Sub(m.Points[cut].T) > retention {
		cut++
	}
	if n := len(m.Points) - cut; n > maxPoints {
		cut += n - maxPoints
	}
	m.Points = m.Points[cut:]
}

// agg accumulates the points of one bucket.
type agg struct {
	n, sum, min, max float64
	vals, cnts       []float64 // samples for percentiles
	unit             string
}

func (a *agg) add(p *Point) {
	a.n, a.sum, a.min, a.max = a.n+p.N, a.sum+p.Sum, min(a.min, p.Min), max(a.max, p.Max)
	if a.unit == "" {
		a.unit = unitOf(p)
	}
	switch {
	case len(p.Values) > 0:
		a.vals = append(a.vals, p.Values...)
		for i := range p.Values {
			c := 1.0
			if len(p.Counts) > 0 {
				c = p.Counts[i]
			}
			a.cnts = append(a.cnts, c)
		}
	case p.N == 1:
		a.vals, a.cnts = append(a.vals, p.Min), append(a.cnts, 1)
	}
}

func unitOf(p *Point) string {
	if p.Unit == "" {
		return "None"
	}
	return p.Unit
}

// stat computes Sum, Average, Minimum, Maximum, SampleCount or pNN.N.
func (a *agg) stat(name string) (float64, bool) {
	switch name {
	case "SampleCount":
		return a.n, true
	case "Sum":
		return a.sum, true
	case "Average":
		return a.sum / a.n, a.n > 0
	case "Minimum":
		return a.min, true
	case "Maximum":
		return a.max, true
	}
	pct, err := strconv.ParseFloat(strings.TrimPrefix(name, "p"), 64)
	if !strings.HasPrefix(name, "p") || err != nil || len(a.vals) == 0 {
		return 0, false // ponytail: other extended statistics (TM, WM, IQM…) yield no data
	}
	idx := make([]int, len(a.vals))
	total := 0.0
	for i := range idx {
		idx[i], total = i, total+a.cnts[i]
	}
	sort.Slice(idx, func(i, j int) bool { return a.vals[idx[i]] < a.vals[idx[j]] })
	seen := 0.0
	for _, i := range idx {
		if seen += a.cnts[i]; seen >= pct/100*total {
			return a.vals[i], true
		}
	}
	return a.vals[idx[len(idx)-1]], true
}

// bucketFn maps a datapoint time to its bucket for a period; ok=false skips it.
type bucketFn func(t time.Time, period int64) (key int64, ok bool)

// aligned buckets [start, end) into period windows keyed by their epoch start.
func aligned(start, end time.Time) bucketFn {
	return func(t time.Time, period int64) (int64, bool) {
		u := t.Unix()
		return u - u%period, !t.Before(start) && t.Before(end)
	}
}

// windows buckets the n periods ending at now, keyed 0 (newest) to n-1, the
// way alarms evaluate.
func windows(now time.Time, n int64) bucketFn {
	return func(t time.Time, period int64) (int64, bool) {
		k := int64(now.Sub(t) / (time.Duration(period) * time.Second))
		return k, !t.After(now) && k < n
	}
}

func (m *Metric) aggregate(unit string, period int64, bucket bucketFn) map[int64]*agg {
	out := map[int64]*agg{}
	if period <= 0 {
		return out
	}
	for i := range m.Points {
		p := &m.Points[i]
		k, ok := bucket(p.T, period)
		if !ok || unit != "" && unit != unitOf(p) {
			continue
		}
		a := out[k]
		if a == nil {
			a = &agg{min: math.Inf(1), max: math.Inf(-1)}
			out[k] = a
		}
		a.add(p)
	}
	return out
}

// evalQueries computes the series of every query: metric stats first, then
// expressions. It returns id → bucket → value and per-id problems. Lock held.
func (s *Service) evalQueries(account, region string, qs []query, bucket bucketFn) (map[string]map[int64]float64, map[string]string) {
	series, problems := map[string]map[int64]float64{}, map[string]string{}
	var stats []string
	for _, q := range qs {
		if q.MetricStat == nil {
			continue
		}
		out := map[int64]float64{}
		if m := s.st.Metrics[metricKey(account, region, q.MetricStat.Metric)]; m != nil {
			for k, a := range m.aggregate(q.MetricStat.Unit, int64(q.MetricStat.Period), bucket) {
				if v, ok := a.stat(q.MetricStat.Stat); ok {
					out[k] = v
				}
			}
		}
		series[q.Id] = out
		stats = append(stats, q.Id)
	}
	for _, q := range qs {
		if q.MetricStat == nil && q.Expression != "" {
			if v, ok := expr(q.Expression, series, stats); ok {
				series[q.Id] = v
			} else {
				problems[q.Id] = "pogi evaluates only SUM/AVG/MIN/MAX(METRICS()), ids and 'a op b' arithmetic"
			}
		}
	}
	return series, problems
}

var (
	aggExpr = regexp.MustCompile(`^(SUM|AVG|MIN|MAX)\(METRICS\(\)\)$`)
	binExpr = regexp.MustCompile(`^([\w.]+)\s*([-+*/])\s*([\w.]+)$`)
)

// expr evaluates the metric math pogi supports.
func expr(e string, series map[string]map[int64]float64, stats []string) (map[int64]float64, bool) {
	e = strings.TrimSpace(e)
	if v, ok := series[e]; ok {
		return v, true
	}
	if m := aggExpr.FindStringSubmatch(e); m != nil {
		out, n := map[int64]float64{}, map[int64]float64{}
		for _, id := range stats {
			for k, v := range series[id] {
				switch old, seen := out[k], n[k] > 0; {
				case !seen:
					out[k] = v
				case m[1] == "MIN":
					out[k] = min(old, v)
				case m[1] == "MAX":
					out[k] = max(old, v)
				default:
					out[k] = old + v
				}
				n[k]++
			}
		}
		if m[1] == "AVG" {
			for k := range out {
				out[k] /= n[k]
			}
		}
		return out, true
	}
	m := binExpr.FindStringSubmatch(e)
	if m == nil {
		return nil, false
	}
	l, lc, ok1 := operand(m[1], series)
	r, rc, ok2 := operand(m[3], series)
	if !ok1 || !ok2 || l == nil && r == nil {
		return nil, false
	}
	keys := l
	if keys == nil {
		keys = r
	}
	out := map[int64]float64{}
	for k := range keys {
		x, y, ok := lc, rc, true
		if l != nil {
			x, ok = l[k]
		}
		if r != nil && ok {
			y, ok = r[k]
		}
		switch {
		case !ok:
		case m[2] == "+":
			out[k] = x + y
		case m[2] == "-":
			out[k] = x - y
		case m[2] == "*":
			out[k] = x * y
		case y != 0:
			out[k] = x / y
		}
	}
	return out, true
}

func operand(s string, series map[string]map[int64]float64) (map[int64]float64, float64, bool) {
	if v, ok := series[s]; ok {
		return v, 0, true
	}
	f, err := strconv.ParseFloat(s, 64)
	return nil, f, err == nil
}

var metricQueryID = regexp.MustCompile(`^[a-z][a-zA-Z0-9_]*$`)

type message struct{ Code, Value string }

type dataResult struct {
	Id         string
	Label      string
	Timestamps []core.Time
	Values     []float64
	StatusCode string
	Messages   []message `json:",omitempty"`
}

func (s *Service) getMetricData(c *core.Ctx, in *struct {
	MetricDataQueries []query
	StartTime         core.Time
	EndTime           core.Time
	ScanBy            string
}) (any, error) {
	start, end := time.Time(in.StartTime), time.Time(in.EndTime)
	if len(in.MetricDataQueries) == 0 {
		return nil, missing("MetricDataQueries")
	}
	if start.Equal(end) {
		return nil, validation("The parameter StartTime must not equal parameter EndTime.\n")
	}
	if !start.Before(end) {
		return nil, invalid("The parameter StartTime must be less than the parameter EndTime.")
	}
	ids := map[string]bool{}
	for _, q := range in.MetricDataQueries {
		if ids[q.Id] {
			return nil, validation("The values for parameter id in MetricDataQueries are not unique.\n")
		}
		ids[q.Id] = true
	}
	for i, q := range in.MetricDataQueries {
		if !metricQueryID.MatchString(q.Id) {
			return nil, validation("The value for parameter MetricDataQueries.member.%d.Id is not matching the expected pattern ^[a-z][a-zA-Z0-9_]*$.\n", i+1)
		}
		if q.MetricStat != nil && !statRE.MatchString(q.MetricStat.Stat) {
			return nil, validation("The value for parameter MetricDataQueries.member.%d.MetricStat.Stat is not a valid statistic.\n", i+1)
		}
		if q.MetricStat != nil && q.Expression != "" {
			return nil, validation("The parameters MetricDataQueries.member.%d.Expression and MetricDataQueries.member.%d.MetricStat are mutually exclusive and you have specified both.\n", i+1, i+1)
		}
		if q.MetricStat == nil && q.Expression == "" {
			return nil, validation("The parameter MetricDataQueries.member.%d.MetricStat is required.\n", i+1)
		}
		if f := unknownFunction(q.Expression); f != "" {
			return nil, validation("Error in expression '%s': Function '%s' not found", q.Id, f)
		}
		if q.MetricStat != nil && q.MetricStat.Period == 0 {
			return nil, validation("1 validation error detected: Value at 'metricDataQueries.%d.member.metricStat.period' failed to satisfy constraint: Member must not be null", i+1)
		}
		if q.MetricStat != nil && q.MetricStat.Period < 0 {
			return nil, validation("1 validation error detected: Value at 'metricDataQueries.%d.member.metricStat.period' failed to satisfy constraint: Member must have value greater than or equal to 1", i+1)
		}
	}
	s.mu.Lock()
	series, problems := s.evalQueries(c.Account, c.Region, in.MetricDataQueries, aligned(start, end))
	s.mu.Unlock()
	out := &struct {
		MetricDataResults []dataResult
		Messages          []message
	}{[]dataResult{}, []message{}}
	for _, q := range in.MetricDataQueries {
		if q.ReturnData != nil && !*q.ReturnData {
			continue
		}
		r := dataResult{Id: q.Id, Label: q.Label, StatusCode: "Complete", Timestamps: []core.Time{}, Values: []float64{}}
		if r.Label == "" {
			r.Label = q.Id
			if q.MetricStat != nil {
				r.Label = q.MetricStat.Metric.MetricName
			}
		}
		keys := slices.Sorted(maps.Keys(series[q.Id]))
		if in.ScanBy != "TimestampAscending" {
			slices.Reverse(keys)
		}
		for _, k := range keys {
			r.Timestamps = append(r.Timestamps, core.Time(time.Unix(k, 0).UTC()))
			r.Values = append(r.Values, series[q.Id][k])
		}
		if p, ok := problems[q.Id]; ok {
			r.Messages = []message{{"Unsupported", p}}
		}
		out.MetricDataResults = append(out.MetricDataResults, r)
	}
	return out, nil
}

type datapoint struct {
	Timestamp          core.Time
	SampleCount        *float64           `json:",omitempty"`
	Average            *float64           `json:",omitempty"`
	Sum                *float64           `json:",omitempty"`
	Minimum            *float64           `json:",omitempty"`
	Maximum            *float64           `json:",omitempty"`
	Unit               string             `json:",omitempty"`
	ExtendedStatistics map[string]float64 `json:",omitempty"`
}

func (s *Service) getMetricStatistics(c *core.Ctx, in *struct {
	Namespace          string
	MetricName         string
	Dimensions         []Dimension
	StartTime          core.Time
	EndTime            core.Time
	Period             int
	Statistics         []string
	ExtendedStatistics []string
	Unit               string
}) (any, error) {
	start, end := time.Time(in.StartTime), time.Time(in.EndTime)
	switch {
	case in.Namespace == "":
		return nil, missing("Namespace")
	case in.MetricName == "":
		return nil, missing("MetricName")
	case in.Period <= 0:
		return nil, invalid("The parameter Period must be greater than 0.")
	case in.Period < 60 && !slices.Contains([]int{1, 5, 10, 20, 30}, in.Period):
		return nil, invalid("The parameter Period must be a value in the set [1, 5, 10, 20, 30].")
	case in.Period > 60 && in.Period%60 != 0:
		return nil, invalid("The parameter Period must be a multiple of 60.")
	case len(in.Dimensions) > 30:
		return nil, invalid("The collection Dimensions must not have a size greater than 30.")
	case len(in.Statistics) > 5:
		return nil, invalid("The collection Statistics must not have a size greater than 5.")
	case len(in.Statistics) == 0 && len(in.ExtendedStatistics) == 0:
		return nil, combination("At least one of the parameters Statistics and ExtendedStatistics must be specified.")
	case !start.Before(end):
		return nil, invalid("The parameter StartTime must be less than the parameter EndTime.")
	}
	for i, d := range in.Dimensions {
		if d.Value == "" {
			return nil, missing(fmt.Sprintf("Dimensions.member.%d.Value", i+1))
		}
	}
	if in.Unit != "" && !slices.Contains(units, in.Unit) {
		return nil, invalid("The parameter Unit must be a value in the set [ %s ].", strings.Join(units, ", "))
	}
	if n := math.Ceil(end.Sub(start).Seconds() / float64(in.Period)); n > 1440 {
		return nil, combination("You have requested up to %d datapoints, which exceeds the limit of 1440. You may reduce the datapoints requested by increasing Period, or decreasing the time range.", int(n))
	}
	for i, st := range in.Statistics {
		if !slices.Contains(basicStats, st) {
			return nil, invalid("The parameter Statistics.member.%d.<list element> must be a value in the set [%s].", i+1, strings.Join(basicStats, ", "))
		}
	}
	for i, st := range in.ExtendedStatistics {
		if !regexp.MustCompile(`^p(\d{1,2}(\.\d{0,10})?|100)$`).MatchString(st) {
			return nil, invalid("The value %s for parameter ExtendedStatistics.member.%d.<list element> is not supported.", st, i+1)
		}
	}
	s.mu.Lock()
	var aggs map[int64]*agg
	if m := s.st.Metrics[metricKey(c.Account, c.Region, metricID{in.Namespace, in.MetricName, in.Dimensions})]; m != nil {
		aggs = m.aggregate(in.Unit, int64(in.Period), aligned(start, end))
	}
	s.mu.Unlock()
	out := &struct {
		Label      string
		Datapoints []datapoint
	}{in.MetricName, []datapoint{}}
	for _, k := range slices.Sorted(maps.Keys(aggs)) {
		a := aggs[k]
		dp := datapoint{Timestamp: core.Time(time.Unix(k, 0).UTC()), Unit: a.unit}
		fields := map[string]**float64{"SampleCount": &dp.SampleCount, "Average": &dp.Average, "Sum": &dp.Sum, "Minimum": &dp.Minimum, "Maximum": &dp.Maximum}
		for _, st := range in.Statistics {
			if v, ok := a.stat(st); ok && fields[st] != nil {
				*fields[st] = &v
			}
		}
		for _, st := range in.ExtendedStatistics {
			if v, ok := a.stat(st); ok {
				if dp.ExtendedStatistics == nil {
					dp.ExtendedStatistics = map[string]float64{}
				}
				dp.ExtendedStatistics[st] = v
			}
		}
		out.Datapoints = append(out.Datapoints, dp)
	}
	return out, nil
}

func (s *Service) listMetrics(c *core.Ctx, in *struct {
	Namespace      string
	MetricName     string
	Dimensions     []struct{ Name, Value string }
	RecentlyActive string
	NextToken      string
}) (any, error) {
	if in.NextToken != "" { // pogi never returns a token, so none is valid
		return nil, invalid("Request parameter NextToken is invalid")
	}
	for i, d := range in.Dimensions {
		if d.Name == "" {
			return nil, missing(fmt.Sprintf("Dimensions.member.%d.Name", i+1))
		}
	}
	if in.RecentlyActive != "" && in.RecentlyActive != "PT3H" {
		return nil, invalid("Request parameter recentlyActive value is invalid")
	}
	since := time.Time{}
	if in.RecentlyActive != "" {
		since = time.Now().Add(-3 * time.Hour) // PT3H is the only accepted value
	}
	out := &struct{ Metrics []metricID }{[]metricID{}}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range core.SortedKeys(s.st.Metrics) {
		m := s.st.Metrics[k]
		if m.Account != c.Account || m.Region != c.Region || in.Namespace != "" && m.Namespace != in.Namespace ||
			in.MetricName != "" && m.Name != in.MetricName || len(m.Points) == 0 || m.Points[len(m.Points)-1].T.Before(since) {
			continue
		}
		ok := true
		for _, f := range in.Dimensions {
			ok = ok && slices.ContainsFunc(m.Dimensions, func(d Dimension) bool { return d.Name == f.Name && (f.Value == "" || d.Value == f.Value) })
		}
		if ok {
			out.Metrics = append(out.Metrics, metricID{m.Namespace, m.Name, m.Dimensions})
		}
	}
	return out, nil
}

// ---- alarms ----

func (s *Service) putMetricAlarm(c *core.Ctx, in *struct {
	AlarmName                        string
	AlarmDescription                 string
	ActionsEnabled                   *bool
	OKActions                        []string
	AlarmActions                     []string
	InsufficientDataActions          []string
	MetricName                       string
	Namespace                        string
	Statistic                        string
	ExtendedStatistic                string
	Dimensions                       []Dimension
	Period                           int
	Unit                             string
	EvaluationPeriods                int
	DatapointsToAlarm                int
	Threshold                        *float64
	ComparisonOperator               string
	TreatMissingData                 string
	EvaluateLowSampleCountPercentile string
	Metrics                          []query
	Tags                             []Tag
	ThresholdMetricId                string
}) (any, error) {
	s.mu.Lock()
	other := s.st.Alarms[scope(c)+in.AlarmName]
	s.mu.Unlock()
	if other != nil && other.AlarmRule != "" {
		return nil, validation("AlarmName [%s] is already used by another alarm of a different type", in.AlarmName)
	}
	for _, l := range []struct {
		field   string
		actions []string
	}{{"okActions", in.OKActions}, {"alarmActions", in.AlarmActions}, {"insufficientDataActions", in.InsufficientDataActions}} {
		for _, a := range l.actions {
			if !strings.HasPrefix(a, "arn:") || strings.Count(a, ":") < 5 {
				return nil, validation("Invalid arn syntax: %s", a)
			}
		}
		if len(l.actions) > 5 {
			return nil, validation("1 validation error detected: Value '[%s]' at '%s' failed to satisfy constraint: Member must have length less than or equal to 5", strings.Join(l.actions, ", "), l.field)
		}
	}
	switch {
	case in.AlarmName == "":
		return nil, missing("AlarmName")
	case in.ComparisonOperator == "":
		return nil, validation("ComparisonOperator must be one of GreaterThanOrEqualToThreshold, GreaterThanThreshold, LessThanThreshold, LessThanOrEqualToThreshold")
	case !slices.Contains(comparisonOperators, in.ComparisonOperator):
		return nil, enumError(in.ComparisonOperator, "comparisonOperator", comparisonOperators...)
	case in.Threshold != nil && in.ThresholdMetricId != "":
		return nil, validation("Threshold and ThresholdMetricId cannot both be set")
	case strings.Contains(in.ComparisonOperator, "Upper") && in.ThresholdMetricId == "":
		return nil, validation("ComparisonOperators for ranges require ThresholdMetricId to be set")
	case in.TreatMissingData != "" && !slices.Contains(treatMissing, in.TreatMissingData):
		return nil, validation("The value %s is not supported for TreatMissingData parameter. Supported values are [%s].", in.TreatMissingData, strings.Join(treatMissing, ", "))
	case len(in.Metrics) > 0 && len(in.Dimensions) > 0:
		return nil, validation("Dimensions should not be set if list of Metrics is set.")
	case len(in.Metrics) > 0 && returnsData(in.Metrics) != 1:
		return nil, validation("Exactly one element of the metrics list should return data.")
	case in.MetricName == "" && len(in.Metrics) == 0:
		return nil, validation("MetricName must not be blank")
	case in.EvaluationPeriods < 1:
		return nil, invalid("The parameter EvaluationPeriods must be greater than or equal to 1.")
	case in.DatapointsToAlarm > in.EvaluationPeriods:
		return nil, validation("DatapointsToAlarm must be less than or equal to EvaluationPeriods")
	case in.MetricName != "" && len(in.Metrics) > 0:
		return nil, combination("Exactly one of MetricName and Metrics must be specified.")
	case in.Statistic != "" && in.ExtendedStatistic != "":
		return nil, validation("PutMetricAlarm request can not be made with both Statistic and ExtendedStatistic parameters. Only one of them should be present")
	case in.MetricName != "" && in.Statistic == "" && in.ExtendedStatistic == "":
		return nil, combination("Exactly one of Statistic and ExtendedStatistic must be specified.")
	case in.MetricName != "" && in.Period > 0 && in.Period%60 != 0 && !slices.Contains([]int{10, 20, 30}, in.Period):
		return nil, validation("Period must be 10, 20, 30 or a multiple of 60")
	case in.EvaluateLowSampleCountPercentile != "" && in.EvaluateLowSampleCountPercentile != "evaluate" && in.EvaluateLowSampleCountPercentile != "ignore":
		return nil, validation("Option %s is not supported. Supported options for parameter EvaluateLowSampleCountPercentile are evaluate and ignore.", in.EvaluateLowSampleCountPercentile)
	case in.EvaluateLowSampleCountPercentile != "" && in.Statistic != "":
		return nil, validation("Option evaluateLowSampleCountPercentile can not be applied with statistic %s. This option is enabled only for percentile statistics.", in.Statistic)
	case in.MetricName != "" && in.Period <= 0:
		return nil, missing("Period")
	case in.Threshold == nil && in.ThresholdMetricId == "":
		return nil, missing("Threshold")
	}
	s.upsert(c, Alarm{
		AlarmName: in.AlarmName, AlarmDescription: in.AlarmDescription, ActionsEnabled: in.ActionsEnabled == nil || *in.ActionsEnabled,
		OKActions: in.OKActions, AlarmActions: in.AlarmActions, InsufficientDataActions: in.InsufficientDataActions,
		MetricName: in.MetricName, Namespace: in.Namespace, Statistic: in.Statistic, ExtendedStatistic: in.ExtendedStatistic,
		Dimensions: in.Dimensions, Period: in.Period, Unit: in.Unit, EvaluationPeriods: in.EvaluationPeriods,
		DatapointsToAlarm: in.DatapointsToAlarm, Threshold: in.Threshold, ComparisonOperator: in.ComparisonOperator,
		TreatMissingData: in.TreatMissingData, EvaluateLowSampleCountPercentile: in.EvaluateLowSampleCountPercentile,
		Metrics: in.Metrics, ThresholdMetricId: in.ThresholdMetricId,
	}, in.Tags)
	return nil, nil
}

func (s *Service) putCompositeAlarm(c *core.Ctx, in *struct {
	AlarmName               string
	AlarmRule               string
	AlarmDescription        string
	ActionsEnabled          *bool
	AlarmActions            []string
	OKActions               []string
	InsufficientDataActions []string
	Tags                    []Tag
}) (any, error) {
	if in.AlarmName == "" {
		return nil, missing("AlarmName")
	}
	if in.AlarmRule == "" {
		return nil, missing("AlarmRule")
	}
	s.mu.Lock()
	_, missingNames, err := s.parseRule(c.Account, c.Region, in.AlarmRule)
	other := s.st.Alarms[scope(c)+in.AlarmName]
	s.mu.Unlock()
	switch {
	case other != nil && other.AlarmRule == "":
		return nil, validation("AlarmName [%s] is already used by another alarm of a different type", in.AlarmName)
	case len(missingNames) > 0:
		return nil, validation("Could not save the composite alarm as alarms [%s] in the alarm rule do not exist", strings.Join(missingNames, ", "))
	case err != nil:
		return nil, validation("%s", err.Error())
	}
	s.upsert(c, Alarm{AlarmName: in.AlarmName, AlarmRule: in.AlarmRule, AlarmDescription: in.AlarmDescription,
		ActionsEnabled: in.ActionsEnabled == nil || *in.ActionsEnabled, AlarmActions: in.AlarmActions,
		OKActions: in.OKActions, InsufficientDataActions: in.InsufficientDataActions}, in.Tags)
	s.mu.Lock()
	out := s.cascade(time.Now().UTC())
	s.mu.Unlock()
	s.fire(out)
	return nil, nil
}

var historyTypes = []string{"AlarmContributorAction", "AlarmContributorStateUpdate", "Action", "StateUpdate", "ConfigurationUpdate"}

var (
	comparisonOperators = []string{"GreaterThanUpperThreshold", "LessThanLowerThreshold", "GreaterThanThreshold", "LessThanThreshold", "LessThanOrEqualToThreshold",
		"LessThanLowerOrGreaterThanUpperThreshold", "GreaterThanOrEqualToThreshold"}
	treatMissing = []string{"breaching", "notBreaching", "ignore", "missing"}
)

// returnsData counts the queries of a metric-math alarm that return data (ReturnData defaults to true).
func returnsData(qs []query) (n int) {
	for _, q := range qs {
		if q.ReturnData == nil || *q.ReturnData {
			n++
		}
	}
	return n
}

// metricView is a metric alarm as the API returns it: the action lists and
// Dimensions are always there, even when empty.
func metricView(a Alarm) Alarm {
	for _, l := range []*[]string{&a.OKActions, &a.AlarmActions, &a.InsufficientDataActions} {
		*l = append([]string{}, *l...)
	}
	if a.Dimensions == nil {
		a.Dimensions = []Dimension{}
	}
	return a
}

// compositeAlarm is the part of an alarm that a composite alarm has.
type compositeAlarm struct {
	ActionsEnabled                                    bool
	AlarmActions                                      []string
	AlarmArn, AlarmDescription, AlarmName, AlarmRule  string
	AlarmConfigurationUpdatedTimestamp                core.Time
	InsufficientDataActions, OKActions                []string
	StateReason, StateReasonData                      string
	StateUpdatedTimestamp, StateTransitionedTimestamp core.Time
	StateValue                                        string
}

func compositeView(a Alarm) compositeAlarm {
	nz := func(l []string) []string { return append([]string{}, l...) }
	return compositeAlarm{a.ActionsEnabled, nz(a.AlarmActions), a.AlarmArn, a.AlarmDescription, a.AlarmName, a.AlarmRule, a.AlarmConfigurationUpdatedTimestamp,
		nz(a.InsufficientDataActions), nz(a.OKActions), a.StateReason, a.StateReasonData, a.StateUpdatedTimestamp, a.StateTransitionedTimestamp, a.StateValue}
}

// upsert creates an alarm, or replaces its configuration and keeps its state
// (and tags) as PutMetricAlarm does.
func (s *Service) upsert(c *core.Ctx, cfg Alarm, tags []Tag) {
	now := core.Time(time.Now().UTC())
	s.mu.Lock()
	defer s.mu.Unlock()
	k := scope(c) + cfg.AlarmName
	a, verb := s.st.Alarms[k], "updated"
	if a == nil {
		a, verb = &stored{Account: c.Account, Region: c.Region, Tags: tagMap(tags)}, "created"
		a.CreationId = core.UUID() + "/" + strconv.FormatInt(time.Now().UnixMilli(), 10)
		a.StateValue, a.StateReason, a.StateUpdatedTimestamp, a.StateTransitionedTimestamp = "INSUFFICIENT_DATA", "Unchecked: Initial alarm creation", now, now
		s.st.Alarms[k] = a
	}
	cfg.CreationId = a.CreationId
	cfg.StateValue, cfg.StateReason, cfg.StateReasonData = a.StateValue, a.StateReason, a.StateReasonData
	cfg.StateUpdatedTimestamp, cfg.StateTransitionedTimestamp = a.StateUpdatedTimestamp, a.StateTransitionedTimestamp
	cfg.AlarmArn, cfg.AlarmConfigurationUpdatedTimestamp = c.ARN("cloudwatch", "alarm:"+cfg.AlarmName), now
	prev := a.Alarm
	a.Alarm = cfg
	var before *Alarm
	if verb == "updated" {
		before = &prev
	}
	a.record("ConfigurationUpdate", fmt.Sprintf("Alarm %q %s", cfg.AlarmName, verb), configHistory(cfg, before))
}

func tagMap(tags []Tag) map[string]string {
	m := map[string]string{}
	for _, t := range tags {
		m[t.Key] = t.Value
	}
	return m
}

func (a *stored) kind() string {
	if a.AlarmRule != "" {
		return "CompositeAlarm"
	}
	return "MetricAlarm"
}

func (a *stored) record(typ, summary string, data any) {
	b, ok := []byte(nil), false
	if str, isStr := data.(string); isStr { // a document that is already written
		b, ok = []byte(str), true
	}
	if !ok {
		b, _ = json.Marshal(data)
	}
	a.History = append(a.History, HistoryItem{AlarmName: a.AlarmName, AlarmType: a.kind(), Timestamp: core.Time(time.Now().UTC()),
		HistoryItemType: typ, HistorySummary: summary, HistoryData: string(b)})
	if len(a.History) > maxHistory {
		a.History = a.History[len(a.History)-maxHistory:]
	}
}

func (s *Service) describeAlarms(c *core.Ctx, in *struct {
	AlarmNames          []string
	AlarmNamePrefix     string
	AlarmTypes          []string
	StateValue          string
	ActionPrefix        string
	ChildrenOfAlarmName string
	ParentsOfAlarmName  string
	MaxRecords          *int
	NextToken           string
}) (any, error) {
	if in.StateValue != "" && !slices.Contains(alarmStates, in.StateValue) {
		return nil, enumError(in.StateValue, "stateValue", alarmStates...)
	}
	if len(in.AlarmNames) > 100 {
		return nil, validation("The number of alarms must be smaller or equal to 100")
	}
	for _, t := range in.AlarmTypes {
		if t != "MetricAlarm" && t != "CompositeAlarm" && t != "LogAlarm" {
			return nil, validation("1 validation error detected: Value '[%s]' at 'alarmTypes' failed to satisfy constraint: Member must satisfy constraint: [Member must satisfy enum value set: [MetricAlarm, CompositeAlarm]]", strings.Join(in.AlarmTypes, ", "))
		}
	}
	types := in.AlarmTypes
	if len(types) == 0 {
		types = []string{"MetricAlarm"} // AWS returns only metric alarms by default
		if in.ChildrenOfAlarmName != "" || in.ParentsOfAlarmName != "" {
			types = []string{"MetricAlarm", "CompositeAlarm"}
		}
	}
	out := &struct {
		MetricAlarms    []any  `query:",empty"`
		CompositeAlarms []any  `query:",empty"`
		LogAlarms       []any  `query:",empty"`
		NextToken       string `json:",omitempty"`
	}{[]any{}, []any{}, []any{}, ""}
	limit, skip := 50, 0
	if in.MaxRecords != nil {
		limit = *in.MaxRecords
	}
	if in.NextToken != "" && len(in.AlarmNames) == 0 { // a lookup by name ignores the token
		var ok bool
		if skip, ok = decodeToken(in.NextToken); !ok {
			return out, nil // AWS reads an unknown token as past the end
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	seen := 0
	var children []string // the alarms the rule of ChildrenOfAlarmName names
	if p := s.st.Alarms[scope(c)+in.ChildrenOfAlarmName]; in.ChildrenOfAlarmName != "" && p != nil && p.AlarmRule != "" {
		children = s.ruleRefs(c.Account, c.Region, p.AlarmRule)
	}
	for _, k := range core.SortedKeys(s.st.Alarms) {
		a := s.st.Alarms[k]
		if in.ChildrenOfAlarmName != "" && !slices.ContainsFunc(children, func(r string) bool { return r == a.AlarmName || strings.HasSuffix(r, ":alarm:"+a.AlarmName) }) ||
			in.ParentsOfAlarmName != "" && (a.AlarmRule == "" || !slices.ContainsFunc(s.ruleRefs(c.Account, c.Region, a.AlarmRule), func(r string) bool {
				return r == in.ParentsOfAlarmName || strings.HasSuffix(r, ":alarm:"+in.ParentsOfAlarmName)
			})) {
			continue
		}
		actions := slices.Concat(a.AlarmActions, a.OKActions, a.InsufficientDataActions)
		if a.Account != c.Account || a.Region != c.Region || !slices.Contains(types, a.kind()) ||
			len(in.AlarmNames) > 0 && !slices.Contains(in.AlarmNames, a.AlarmName) || !strings.HasPrefix(a.AlarmName, in.AlarmNamePrefix) ||
			in.StateValue != "" && a.StateValue != in.StateValue ||
			in.ActionPrefix != "" && !slices.ContainsFunc(actions, func(x string) bool { return strings.HasPrefix(x, in.ActionPrefix) }) {
			continue
		}
		seen++
		if seen <= skip {
			continue
		}
		if seen > skip+limit { // one more match than the page holds: there is a next page
			out.NextToken = encodeToken(skip + limit)
			break
		}
		if a.AlarmRule != "" {
			out.CompositeAlarms = append(out.CompositeAlarms, compositeView(a.Alarm))
		} else {
			out.MetricAlarms = append(out.MetricAlarms, metricView(a.Alarm))
		}
	}
	return out, nil
}

func (s *Service) describeAlarmsForMetric(c *core.Ctx, in *struct {
	MetricName        string
	Namespace         string
	Statistic         string
	ExtendedStatistic string
	Dimensions        []Dimension
	Period            int
	Unit              string
}) (any, error) {
	if in.Statistic != "" && in.ExtendedStatistic != "" {
		return nil, validation("DescribeAlarmsForMetric request can not be made with both Statistic and ExtendedStatistic parameters. No more than one of them should be present")
	}
	if in.Namespace != "" && in.Namespace[0] == ':' {
		return nil, validation("1 validation error detected: Value '%s' at 'namespace' failed to satisfy constraint: Member must satisfy regular expression pattern: [^:].*", in.Namespace)
	}
	if in.Statistic != "" && !slices.Contains(basicStats, in.Statistic) {
		return nil, enumError(in.Statistic, "statistic", "Maximum", "SampleCount", "Sum", "Minimum", "Average")
	}
	out := &struct {
		MetricAlarms []Alarm `query:",empty"`
	}{[]Alarm{}}
	want := metricKey(c.Account, c.Region, metricID{in.Namespace, in.MetricName, in.Dimensions})
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range core.SortedKeys(s.st.Alarms) {
		a := s.st.Alarms[k]
		if a.MetricName == "" || a.Namespace != in.Namespace || a.MetricName != in.MetricName ||
			len(in.Dimensions) > 0 && metricKey(a.Account, a.Region, metricID{a.Namespace, a.MetricName, a.Dimensions}) != want ||
			a.Account != c.Account || a.Region != c.Region || in.Statistic != "" && a.Statistic != in.Statistic ||
			in.ExtendedStatistic != "" && a.ExtendedStatistic != in.ExtendedStatistic || in.Period != 0 && a.Period != in.Period ||
			in.Unit != "" && a.Unit != in.Unit {
			continue
		}
		out.MetricAlarms = append(out.MetricAlarms, metricView(a.Alarm))
	}
	return out, nil
}

func (s *Service) deleteAlarms(c *core.Ctx, in *struct{ AlarmNames []string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	// A composite alarm's rule must not be left naming an alarm that is gone.
	for _, k := range core.SortedKeys(s.st.Alarms) {
		a := s.st.Alarms[k]
		if a.AlarmRule == "" || a.Account != c.Account || a.Region != c.Region || slices.Contains(in.AlarmNames, a.AlarmName) {
			continue
		}
		for _, ref := range s.ruleRefs(a.Account, a.Region, a.AlarmRule) {
			if slices.Contains(in.AlarmNames, ref) {
				return nil, validation("Cannot delete %s as there are composite alarm(s) depending on it.", ref)
			}
		}
	}
	for _, n := range in.AlarmNames {
		delete(s.st.Alarms, scope(c)+n)
	}
	return nil, nil
}

func (s *Service) enableActions(on bool) func(*core.Ctx, *struct{ AlarmNames []string }) (any, error) {
	return func(c *core.Ctx, in *struct{ AlarmNames []string }) (any, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		for _, n := range in.AlarmNames {
			if a := s.st.Alarms[scope(c)+n]; a != nil {
				a.ActionsEnabled = on
			}
		}
		return nil, nil
	}
}

func (s *Service) setAlarmState(c *core.Ctx, in *struct {
	AlarmName       string
	StateValue      string
	StateReason     string
	StateReasonData string
}) (any, error) {
	if !slices.Contains(alarmStates, in.StateValue) {
		return nil, enumError(in.StateValue, "stateValue", alarmStates...)
	}
	if in.StateReasonData != "" && !json.Valid([]byte(in.StateReasonData)) {
		return nil, core.Errorf(400, "InvalidFormatFault", "Data was not syntactically valid JSON")
	}
	s.mu.Lock()
	a := s.st.Alarms[scope(c)+in.AlarmName]
	if a == nil {
		s.mu.Unlock()
		return nil, noAlarm(in.AlarmName)
	}
	now := time.Now().UTC()
	a.hold = now.Add(forcedHold)
	out := append(s.transition(a, in.StateValue, in.StateReason, in.StateReasonData, now), s.cascade(now)...)
	s.mu.Unlock()
	s.fire(out)
	return nil, nil
}

// describeAlarmContributors: only an alarm on a Metrics Insights query with GROUP BY has contributors,
// and pogi does not evaluate those, so the list is empty.
func (s *Service) describeAlarmContributors(c *core.Ctx, in *struct{ AlarmName string }) (any, error) {
	s.mu.Lock()
	a := s.st.Alarms[scope(c)+in.AlarmName]
	s.mu.Unlock()
	if a == nil {
		return nil, noAlarm(in.AlarmName)
	}
	if !slices.ContainsFunc(a.Metrics, func(q query) bool { return strings.Contains(strings.ToUpper(q.Expression), "GROUP BY") }) {
		return nil, validation("Alarm %s is not a multi time series alarm", in.AlarmName)
	}
	return &struct {
		AlarmContributors []any
		NextToken         string `json:",omitempty"`
	}{[]any{}, ""}, nil
}

func (s *Service) describeAlarmHistory(c *core.Ctx, in *struct {
	AlarmName       string
	AlarmTypes      []string
	HistoryItemType string
	StartDate       *core.Time
	EndDate         *core.Time
	MaxRecords      int
	NextToken       string
	ScanBy          string
}) (any, error) {
	if in.HistoryItemType != "" && !slices.Contains(historyTypes, in.HistoryItemType) {
		return nil, enumError(in.HistoryItemType, "historyItemType", historyTypes...)
	}
	if in.ScanBy != "" && in.ScanBy != "TimestampAscending" && in.ScanBy != "TimestampDescending" {
		return nil, enumError(in.ScanBy, "scanBy", "TimestampAscending", "TimestampDescending")
	}
	if in.StartDate != nil && in.EndDate != nil && time.Time(*in.StartDate).After(time.Time(*in.EndDate)) {
		const javaDate = "Mon Jan 02 15:04:05 MST 2006"
		return nil, invalid("Start date %s must be before end date %s", time.Time(*in.StartDate).UTC().Format(javaDate), time.Time(*in.EndDate).UTC().Format(javaDate))
	}
	start := 0
	if in.NextToken != "" {
		var ok bool
		if start, ok = decodeToken(in.NextToken); !ok {
			return nil, core.Errorf(400, "InvalidNextToken", "Invalid NextToken : %s", in.NextToken)
		}
	}
	items := []HistoryItem{}
	s.mu.Lock()
	for _, a := range s.st.Alarms {
		if a.Account != c.Account || a.Region != c.Region || in.AlarmName != "" && a.AlarmName != in.AlarmName ||
			len(in.AlarmTypes) > 0 && !slices.Contains(in.AlarmTypes, a.kind()) {
			continue
		}
		for _, h := range a.History {
			t := time.Time(h.Timestamp)
			if in.HistoryItemType != "" && h.HistoryItemType != in.HistoryItemType ||
				in.StartDate != nil && t.Before(time.Time(*in.StartDate)) || in.EndDate != nil && t.After(time.Time(*in.EndDate)) {
				continue
			}
			items = append(items, h)
		}
	}
	s.mu.Unlock()
	if in.ScanBy != "TimestampAscending" {
		slices.Reverse(items) // newest first among items with the same timestamp
	}
	sort.SliceStable(items, func(i, j int) bool {
		ti, tj := time.Time(items[i].Timestamp), time.Time(items[j].Timestamp)
		if in.ScanBy == "TimestampAscending" {
			return ti.Before(tj)
		}
		return ti.After(tj)
	})
	out := &struct {
		AlarmHistoryItems []HistoryItem
		NextToken         string `json:",omitempty"`
	}{items[min(start, len(items)):], ""}
	if in.MaxRecords > 0 && len(out.AlarmHistoryItems) > in.MaxRecords {
		out.AlarmHistoryItems = out.AlarmHistoryItems[:in.MaxRecords]
		out.NextToken = encodeToken(start + in.MaxRecords)
	}
	return out, nil
}

type delivery struct {
	arn string
	msg *core.Message
}

// transition sets an alarm's state and returns the actions to run when the
// state changed; lock held.
func (s *Service) transition(a *stored, state, reason, data string, now time.Time) []delivery {
	old, oldReason := a.StateValue, a.StateReason
	a.StateReason, a.StateReasonData, a.StateUpdatedTimestamp = reason, data, core.Time(now)
	if state == old {
		return nil
	}
	a.StateValue, a.StateTransitionedTimestamp = state, core.Time(now)
	a.record("StateUpdate", fmt.Sprintf("Alarm updated from %s to %s", old, state), stateHistory(old, oldReason, state, reason, data))
	if !a.ActionsEnabled {
		return nil
	}
	if rule := s.mutedBy(a, now); rule != "" {
		a.record("Action", fmt.Sprintf("Actions suppressed by alarm mute rule %s", rule), map[string]string{"actionState": "Suppressed", "alarmMuteRule": rule})
		return nil
	}
	arns := a.InsufficientDataActions
	switch state {
	case "ALARM":
		arns = a.AlarmActions
	case "OK":
		arns = a.OKActions
	}
	var out []delivery
	for _, arn := range arns {
		out = append(out, delivery{arn, notification(&a.Alarm, old, arn, now)})
		a.record("Action", "Published a notification to "+arn, map[string]string{"actionState": "Succeeded", "notificationResource": arn})
	}
	return out
}

// notification builds what an alarm action receives: the alarm event for
// Lambda, the SNS alarm message (as JSON) for everything else.
func notification(a *Alarm, old, target string, now time.Time) *core.Message {
	_, region, account, _, _ := core.ParseARN(a.AlarmArn)
	ts := now.UTC().Format("2006-01-02T15:04:05.000-0700")
	if svc, _, _, _, _ := core.ParseARN(target); svc == "lambda" {
		b, _ := json.Marshal(map[string]any{"source": "aws.cloudwatch", "alarmArn": a.AlarmArn, "accountId": account, "time": ts, "region": region,
			"alarmData": map[string]any{"alarmName": a.AlarmName,
				"state":         map[string]any{"value": a.StateValue, "reason": a.StateReason, "reasonData": a.StateReasonData, "timestamp": ts},
				"previousState": map[string]any{"value": old},
				"configuration": map[string]any{"description": a.AlarmDescription, "metrics": a.Metrics}}})
		return &core.Message{Body: string(b)}
	}
	dims := []map[string]string{}
	for _, d := range a.Dimensions {
		dims = append(dims, map[string]string{"name": d.Name, "value": d.Value})
	}
	b, _ := json.Marshal(map[string]any{"AlarmName": a.AlarmName, "AlarmDescription": a.AlarmDescription, "AWSAccountId": account,
		"AlarmConfigurationUpdatedTimestamp": time.Time(a.AlarmConfigurationUpdatedTimestamp).UTC().Format("2006-01-02T15:04:05.000-0700"),
		"NewStateValue":                      a.StateValue, "NewStateReason": a.StateReason, "StateChangeTime": ts, "Region": region, "AlarmArn": a.AlarmArn,
		"OldStateValue": old, "OKActions": a.OKActions, "AlarmActions": a.AlarmActions, "InsufficientDataActions": a.InsufficientDataActions,
		"Trigger": map[string]any{"MetricName": a.MetricName, "Namespace": a.Namespace, "StatisticType": "Statistic",
			"Statistic": strings.ToUpper(a.Statistic), "Dimensions": dims, "Period": a.Period, "EvaluationPeriods": a.EvaluationPeriods,
			"DatapointsToAlarm": a.DatapointsToAlarm, "ComparisonOperator": a.ComparisonOperator, "Threshold": a.Threshold,
			"TreatMissingData": a.TreatMissingData}})
	subject := fmt.Sprintf("%s: %q in %s", a.StateValue, a.AlarmName, region)
	return &core.Message{Body: string(b), Subject: subject[:min(len(subject), 99)]} // SNS subjects stay under 100 characters
}

func (s *Service) fire(ds []delivery) {
	for _, d := range ds {
		if err := s.hub.Deliver(d.arn, d.msg); err != nil {
			s.hub.Log.Warn("cloudwatch alarm action failed", "target", d.arn, "err", err)
		}
	}
}

// cascade re-evaluates the composite alarms at once after a state change, so
// a composite does not wait for the next tick (it may lose the children's
// state by then). A composite can be the child of another: repeat until
// nothing changes. Lock held.
func (s *Service) cascade(now time.Time) (out []delivery) {
	for range 10 { // a rule cannot loop back to itself, but stop anyway
		changed := false
		for _, k := range core.SortedKeys(s.st.Alarms) {
			a := s.st.Alarms[k]
			if a.AlarmRule == "" {
				continue
			}
			if state, reason, data := s.evaluate(a, now); state != a.StateValue {
				out, changed = append(out, s.transition(a, state, reason, data, now)...), true
			}
		}
		if !changed {
			break
		}
	}
	return out
}

// Evaluate evaluates every metric alarm at now and runs the actions of the
// alarms that change state. The background loop calls it every 10 seconds.
func (s *Service) Evaluate(now time.Time) {
	var out []delivery
	changed := false
	s.mu.Lock()
	for _, k := range core.SortedKeys(s.st.Alarms) {
		a := s.st.Alarms[k]
		if a.AlarmRule != "" {
			continue
		}
		if state, reason, data := s.evaluate(a, now); state != "" && state != a.StateValue {
			out, changed = append(out, s.transition(a, state, reason, data, now)...), true
		}
	}
	out = append(out, s.cascade(now)...)
	s.mu.Unlock()
	if changed || len(out) > 0 {
		s.hub.MarkDirty() // background changes are not requests; persist them too
	}
	s.fire(out)
}

// evaluate computes an alarm's state over its last EvaluationPeriods periods;
// "" leaves the state alone. Lock held.
func (s *Service) evaluate(a *stored, now time.Time) (state, reason, data string) {
	if a.AlarmRule != "" {
		return s.evalComposite(a)
	}
	if now.Before(a.hold) {
		return "", "", ""
	}
	if a.Threshold == nil || a.Period <= 0 && len(a.Metrics) == 0 {
		return "", "", "" // ponytail: anomaly-band alarms are not evaluated
	}
	n := a.EvaluationPeriods
	qs, id, stat, period := a.Metrics, "", a.Statistic+a.ExtendedStatistic, a.Period
	if a.MetricName != "" {
		qs = []query{{Id: "m", MetricStat: &metricStat{metricID{a.Namespace, a.MetricName, a.Dimensions}, a.Period, stat, a.Unit}}}
	}
	for _, q := range qs {
		if q.MetricStat != nil && period == 0 { // a metric-math alarm has no Period of its own
			period = q.MetricStat.Period
		}
		if id == "" || q.ReturnData != nil && *q.ReturnData {
			id = q.Id
		}
	}
	series, _ := s.evalQueries(a.Account, a.Region, qs, windows(now, int64(n)))
	thr, recent := *a.Threshold, []float64{}
	breaching, unknown := 0, 0
	for k := range n {
		v, ok := series[id][int64(k)]
		if !ok {
			unknown++
			continue
		}
		recent = append(recent, v)
		if breaches(a.ComparisonOperator, v, thr) {
			breaching++
		}
	}
	// AWS's wording: "1 period ... 1 missing datapoint was", "3 periods ... 3 missing datapoints were".
	noun, dp, verb := "period", "datapoint", "was"
	if n > 1 {
		noun, dp, verb = "periods", "datapoints", "were"
	}
	switch a.TreatMissingData {
	case "breaching":
		breaching += unknown
	case "notBreaching":
	case "ignore":
		if unknown == n {
			return "", "", ""
		}
	default:
		if unknown == n {
			if n == 1 {
				return "INSUFFICIENT_DATA", "Insufficient Data: 1 datapoint was unknown.", stateData(now, stat, period, *a.Threshold, recent, 0)
			}
			return "INSUFFICIENT_DATA", fmt.Sprintf("Insufficient Data: %d datapoints were unknown.", n), stateData(now, stat, period, *a.Threshold, recent, 0)
		}
	}
	m := a.DatapointsToAlarm
	if m == 0 {
		m = n
	}
	state = "OK"
	if breaching >= m {
		state = "ALARM"
	}
	data = stateData(now, stat, period, thr, recent, 0)
	if unknown == n { // treated as breaching or not breaching: no datapoint at all
		treated := map[string]string{"breaching": "Breaching", "notBreaching": "NonBreaching"}[a.TreatMissingData]
		return state, fmt.Sprintf("Threshold Crossed: no datapoints were received for %d %s and %d missing %s %s treated as [%s].",
			n, noun, n, dp, verb, treated), stateData(now, stat, period, thr, recent, n)
	}
	return state, fmt.Sprintf("Threshold Crossed: %d out of the last %d datapoints %v breached the threshold (%s %g).",
		breaching, n, recent, a.ComparisonOperator, thr), data
}

func breaches(op string, v, t float64) bool {
	switch op {
	case "GreaterThanThreshold":
		return v > t
	case "GreaterThanOrEqualToThreshold":
		return v >= t
	case "LessThanThreshold":
		return v < t
	case "LessThanOrEqualToThreshold":
		return v <= t
	}
	return false
}

// ---- dashboards ----

func dashboardARN(c *core.Ctx, name string) string {
	return c.GlobalARN("cloudwatch", "dashboard/"+name)
}

func noDashboard(name string) error {
	return core.Errorf(404, "DashboardNotFoundError", "Dashboard %s does not exist", name)
}

func (s *Service) putDashboard(c *core.Ctx, in *struct{ DashboardName, DashboardBody string }) (any, error) {
	if in.DashboardName == "" {
		return nil, missing("DashboardName")
	}
	var body map[string]any
	if json.Unmarshal([]byte(in.DashboardBody), &body) != nil {
		return nil, core.Errorf(400, "DashboardInvalidInputError", "The field DashboardBody must be a valid JSON object")
	}
	var compact bytes.Buffer // AWS keeps the body without the whitespace the caller put in
	json.Compact(&compact, []byte(in.DashboardBody))
	s.mu.Lock()
	d := &Dashboard{Name: in.DashboardName, Account: c.Account, Body: compact.String(), Modified: time.Now().UTC()}
	if old := s.st.Dashboards[c.Account+"/"+in.DashboardName]; old != nil {
		d.Tags = old.Tags // an update keeps the tags
	}
	s.st.Dashboards[c.Account+"/"+in.DashboardName] = d
	s.mu.Unlock()
	return map[string]any{"DashboardValidationMessages": []any{}}, nil
}

func (s *Service) getDashboard(c *core.Ctx, in *struct{ DashboardName string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.st.Dashboards[c.Account+"/"+in.DashboardName]
	if d == nil {
		return nil, noDashboard(in.DashboardName)
	}
	return map[string]string{"DashboardArn": dashboardARN(c, d.Name), "DashboardBody": d.Body, "DashboardName": d.Name}, nil
}

type dashboardEntry struct {
	DashboardName string
	DashboardArn  string
	LastModified  core.Time
	Size          int
}

// dashboardOverhead is what AWS adds to the body's length in a dashboard's Size.
const dashboardOverhead = 37

func (s *Service) listDashboards(c *core.Ctx, in *struct{ DashboardNamePrefix string }) (any, error) {
	out := &struct{ DashboardEntries []dashboardEntry }{[]dashboardEntry{}}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range core.SortedKeys(s.st.Dashboards) {
		if d := s.st.Dashboards[k]; d.Account == c.Account && strings.HasPrefix(d.Name, in.DashboardNamePrefix) {
			out.DashboardEntries = append(out.DashboardEntries, dashboardEntry{d.Name, dashboardARN(c, d.Name), core.Time(d.Modified), len(d.Body) + dashboardOverhead})
		}
	}
	return out, nil
}

func (s *Service) deleteDashboards(c *core.Ctx, in *struct{ DashboardNames []string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, n := range in.DashboardNames {
		if s.st.Dashboards[c.Account+"/"+n] == nil {
			return nil, noDashboard(n)
		}
	}
	for _, n := range in.DashboardNames {
		delete(s.st.Dashboards, c.Account+"/"+n)
	}
	return nil, nil
}

// ---- tags ----

// tagsByARN finds the tags of an alarm, a dashboard or a metric stream; lock held.
func (s *Service) tagsByARN(arn string) (*map[string]string, error) {
	_, region, account, res, ok := core.ParseARN(arn)
	if svc, _, _, _, _ := core.ParseARN(arn); !ok || svc != "cloudwatch" {
		return nil, invalid("ResourceARN must be valid and belong to a CloudWatch resource: %s", arn)
	}
	switch kind, name, _ := strings.Cut(res, ":"); {
	case kind == "alarm":
		if a := s.st.Alarms[account+"/"+region+"/"+name]; a != nil {
			return &a.Tags, nil
		}
	case strings.HasPrefix(res, "dashboard/"):
		if d := s.st.Dashboards[account+"/"+strings.TrimPrefix(res, "dashboard/")]; d != nil {
			return &d.Tags, nil
		}
	case strings.HasPrefix(res, "metric-stream/"):
		if m := s.st.Streams[account+"/"+region+"/"+strings.TrimPrefix(res, "metric-stream/")]; m != nil {
			return &m.Tags, nil
		}
	}
	return nil, core.Errorf(404, "ResourceNotFoundException", "Resource %s not found", arn)
}

func (s *Service) tagResource(c *core.Ctx, in *struct {
	ResourceARN string
	Tags        []Tag
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	tags, err := s.tagsByARN(in.ResourceARN)
	if err != nil {
		return nil, err
	}
	if *tags == nil {
		*tags = map[string]string{}
	}
	maps.Copy(*tags, tagMap(in.Tags))
	return nil, nil
}

func (s *Service) untagResource(c *core.Ctx, in *struct {
	ResourceARN string
	TagKeys     []string
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	tags, err := s.tagsByARN(in.ResourceARN)
	if err != nil {
		return nil, err
	}
	for _, k := range in.TagKeys {
		delete(*tags, k)
	}
	return nil, nil
}

func (s *Service) listTagsForResource(c *core.Ctx, in *struct{ ResourceARN string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	tags, err := s.tagsByARN(in.ResourceARN)
	if err != nil {
		return nil, err
	}
	out := &struct{ Tags []Tag }{[]Tag{}}
	for _, k := range core.SortedKeys(*tags) {
		out.Tags = append(out.Tags, Tag{k, (*tags)[k]})
	}
	return out, nil
}

// TaggedResources lists alarms (ARN → tags) for the tagging API and Resource Explorer.
func (s *Service) TaggedResources(account, region string) map[string]map[string]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]map[string]string{}
	for _, a := range s.st.Alarms {
		if a.Account == account && a.Region == region {
			out[a.AlarmArn] = maps.Clone(a.Tags)
		}
	}
	return out
}

// ---- console ----

// Resources lists metrics and alarms.
func (s *Service) Resources() []core.Table {
	s.mu.Lock()
	defer s.mu.Unlock()
	mt := core.Table{Name: "Metrics", Columns: []string{"Namespace", "Name", "Dimensions", "Points", "Account"}}
	for _, k := range core.SortedKeys(s.st.Metrics) {
		m := s.st.Metrics[k]
		var dims []string
		for _, d := range m.Dimensions {
			dims = append(dims, d.Name+"="+d.Value)
		}
		mt.Rows = append(mt.Rows, []string{m.Namespace, m.Name, strings.Join(dims, ","), strconv.Itoa(len(m.Points)), strings.Split(k, "/")[0]})
	}
	at := core.Table{Name: "Alarms", Columns: []string{"Name", "State", "Metric", "Threshold", "Account"}}
	for _, k := range core.SortedKeys(s.st.Alarms) {
		a := s.st.Alarms[k]
		metric, thr := a.Namespace+" "+a.MetricName, ""
		switch {
		case a.AlarmRule != "":
			metric = a.AlarmRule
		case a.MetricName == "":
			metric = "metric math"
		}
		if a.Threshold != nil {
			thr = a.ComparisonOperator + " " + strconv.FormatFloat(*a.Threshold, 'g', -1, 64)
		}
		at.Rows = append(at.Rows, []string{a.AlarmName, a.StateValue, metric, thr, strings.Split(k, "/")[0]})
	}
	return []core.Table{mt, at}
}

// Inspect returns an alarm (by name) or the metrics of a namespace with their recent points.
func (s *Service) Inspect(table, id string) any {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch table {
	case "Alarms":
		for _, k := range core.SortedKeys(s.st.Alarms) {
			if a := s.st.Alarms[k]; a.AlarmName == id {
				return map[string]any{"alarm": a.Alarm, "tags": maps.Clone(a.Tags), "history": slices.Clone(a.History)}
			}
		}
	case "Metrics":
		var out []map[string]any
		for _, k := range core.SortedKeys(s.st.Metrics) {
			if m := s.st.Metrics[k]; m.Namespace == id {
				out = append(out, map[string]any{"name": m.Name, "dimensions": m.Dimensions, "points": slices.Clone(m.Points[max(0, len(m.Points)-100):])})
			}
		}
		if out != nil {
			return out
		}
	}
	return nil
}

// metricMathFunctions are the functions a metric-math expression may call.
var metricMathFunctions = map[string]bool{"ABS": true, "ANOMALY_DETECTION_BAND": true, "AVG": true, "CEIL": true, "DATAPOINT_COUNT": true, "DAY": true,
	"DAYOFMONTH": true, "DAYOFWEEK": true, "DIFF": true, "DIFF_TIME": true, "EPOCH": true, "FILL": true, "FIRST": true, "FLOOR": true, "HOUR": true,
	"IF": true, "INSIGHT_RULE_METRIC": true, "LAST": true, "LOG": true, "LOG10": true, "MAX": true, "METRICS": true, "METRIC_COUNT": true, "MIN": true,
	"MINUTE": true, "MONTH": true, "PERCENTILE": true, "PERIOD": true, "RATE": true, "REMOVE_EMPTY": true, "REPEAT": true, "RUNNING_SUM": true,
	"SEARCH": true, "SELECT": true, "SERIES_SUM": true, "SLICE": true, "SORT": true, "SQRT": true, "STDDEV": true, "SUM": true, "TIME_SERIES": true,
	"TIMESTAMP": true, "VARIANCE": true, "YEAR": true}

var callRE = regexp.MustCompile(`([A-Za-z_][A-Za-z0-9_]*)\s*\(`)

// unknownFunction names the first function in an expression that metric math does not have, or "".
func unknownFunction(expr string) string {
	if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(expr)), "SELECT") {
		return "" // a Metrics Insights query has its own grammar
	}
	for _, m := range callRE.FindAllStringSubmatch(expr, -1) {
		if !metricMathFunctions[strings.ToUpper(m[1])] {
			return m[1]
		}
	}
	return ""
}
