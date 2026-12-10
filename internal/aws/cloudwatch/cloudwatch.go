// Package cloudwatch emulates Amazon CloudWatch metrics, alarms and
// dashboards over every protocol its SDKs speak: RPCv2-CBOR (Go, Java),
// JSON 1.0 (Python, JS, CLI) and the legacy Query protocol. Metric alarms are
// evaluated in the background and fire their actions through the hub.
package cloudwatch

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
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
	dsVer map[string]int // dataset key changes seen so far, for AssociateDatasetKmsKey races
	hub   *core.Hub
	rpc   *core.RPC
	mu    sync.Mutex
	st    state
	stop  chan struct{}
	once  sync.Once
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
	Retired     map[string][]HistoryItem    `json:"retired"`     // account/region/name: the history of a deleted alarm, kept for reads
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
	Published  time.Time   `json:"published,omitempty"` // when data last arrived, whatever its timestamps say
}

// Pub is when the metric last received data; ListMetrics' RecentlyActive reads it, not the datapoint times.
func (m *Metric) Pub() time.Time {
	if m.Published.IsZero() && len(m.Points) > 0 {
		return m.Points[len(m.Points)-1].T
	}
	return m.Published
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
	Hi     bool      `json:"hi,omitempty"` // published with StorageResolution=1: kept to the second; standard data reads at its minute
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
	MetricName                         string          `json:",omitempty"`
	Namespace                          string          `json:",omitempty"`
	Statistic                          string          `json:",omitempty"`
	ExtendedStatistic                  string          `json:",omitempty"`
	Dimensions                         []Dimension     `query:",empty"`
	Period                             int             `json:",omitempty"`
	Unit                               string          `json:",omitempty"`
	EvaluationPeriods                  int             `json:",omitempty"`
	DatapointsToAlarm                  int             `json:",omitempty"`
	Threshold                          *float64        `json:",omitempty" query:",double"`
	ComparisonOperator                 string          `json:",omitempty"`
	TreatMissingData                   string          `json:",omitempty"`
	EvaluateLowSampleCountPercentile   string          `json:",omitempty"`
	Metrics                            []query         `json:",omitempty"`
	ThresholdMetricId                  string          `json:",omitempty"`
	AlarmRule                          string          `json:",omitempty"`
	ActionsSuppressor                  string          `json:",omitempty"`
	ActionsSuppressorWaitPeriod        int             `json:",omitempty"`
	ActionsSuppressorExtensionPeriod   int             `json:",omitempty"`
	ScheduledQueryConfiguration        *scheduledQuery `json:",omitempty"`
	QueryResultsToEvaluate             int             `json:",omitempty"`
	QueryResultsToAlarm                int             `json:",omitempty"`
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
	Dimensions []Dimension `query:",empty"`
}

// MarshalJSON always lists Dimensions, as AWS does, even when there are none.
func (m metricID) MarshalJSON() ([]byte, error) {
	type plain metricID
	if m.Dimensions == nil {
		m.Dimensions = []Dimension{}
	}
	return json.Marshal(plain(m))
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
	s.rpc = &core.RPC{JSONVersion: "1.0", XMLNS: "http://monitoring.amazonaws.com/doc/2010-08-01/", QueryCodes: queryCodes, NoXMLDecl: true, Ops: map[string]core.Handler{
		"PutMetricData":             core.H(s.putMetricData),
		"GetMetricData":             core.H(s.getMetricData),
		"GetMetricStatistics":       core.H(s.getMetricStatistics),
		"ListMetrics":               core.H(s.listMetrics),
		"PutMetricAlarm":            core.H(s.putMetricAlarm),
		"PutCompositeAlarm":         core.H(s.putCompositeAlarm),
		"PutLogAlarm":               core.H(s.putLogAlarm),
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
	"LimitExceededFault":                   "LimitExceeded;Sender",
	"AccessDenied":                         "AccessDenied;Sender",
}

func (s *Service) Info() core.Info {
	return core.Info{Name: "cloudwatch", Cloud: core.AWS, Title: "CloudWatch", Targets: []string{"GraniteServiceVersion20100801"},
		Signing: []string{"monitoring"}, Protocol: "json"}
}

// putLimit is the largest PutMetricData body AWS takes, before compression.
const putLimit = 5 << 20

func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.ContentLength > putLimit && r.Header.Get("Content-Encoding") == "" && strings.HasSuffix(r.Header.Get("X-Amz-Target"), ".PutMetricData") {
		core.WriteJSONError(w, core.C(r), "1.0", core.Errorf(http.StatusRequestEntityTooLarge, "RequestEntityTooLarge", "Request size %d exceeded %d bytes", r.ContentLength, putLimit))
		return
	}
	s.rpc.ServeHTTP(w, r)
}

func newState() state {
	return state{Metrics: map[string]*Metric{}, Alarms: map[string]*stored{}, Dashboards: map[string]*Dashboard{}, Mutes: map[string]*muteRule{}, Streams: map[string]*metricStream{}, Insights: map[string]*insightRule{}, Applied: map[string]bool{}, Detectors: map[string]*anomalyDetector{}, OTel: map[string]*otelConfig{}, DatasetKeys: map[string]string{}, Retired: map[string][]HistoryItem{}}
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

// noAlarm is SetAlarmState's answer for an unknown alarm: the short code, and no message at all.
func noAlarm(string) error {
	return core.Errorf(404, "ResourceNotFound", "")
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

// UnmarshalJSON reads a datum whose Value or Values hold the strings "NaN", "Infinity" or "-Infinity", as
// the SDKs write those numbers; toPoint then refuses them in AWS's words.
func (d *datum) UnmarshalJSON(b []byte) error {
	type plain datum
	var raw struct {
		plain
		Value  any
		Values []any
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	*d = datum(raw.plain)
	num := func(v any) (float64, error) {
		switch x := v.(type) {
		case float64:
			return x, nil
		case string:
			switch x {
			case "NaN":
				return math.NaN(), nil
			case "Infinity":
				return math.Inf(1), nil
			case "-Infinity":
				return math.Inf(-1), nil
			}
		}
		return 0, fmt.Errorf("Value must be a number")
	}
	if raw.Value != nil {
		v, err := num(raw.Value)
		if err != nil {
			return err
		}
		d.Value = &v
	}
	for _, x := range raw.Values {
		v, err := num(x)
		if err != nil {
			return err
		}
		d.Values = append(d.Values, v)
	}
	return nil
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
	if strings.HasPrefix(strings.ToUpper(in.Namespace), "AWS/") && !c.Internal { // only pogi's own services publish AWS/ metrics, in any letter case
		return nil, invalid("The value AWS/ for parameter Namespace is invalid.")
	}
	data := in.MetricData
	if len(data) == 0 && len(in.EntityMetricData) == 0 {
		return nil, core.Errorf(400, "MissingRequiredParameterException", "At least one MetricDatum object must be present in the request.")
	}
	if len(data) > 1000 {
		return nil, invalid("The collection MetricData must not have a size greater than 1000.")
	}
	if len(in.EntityMetricData) > 0 && in.StrictEntityValidation == nil {
		return nil, combination("Field StrictEntityValidation is required when setting EntityMetricData")
	}
	fail, why := "", ""
	if len(in.EntityMetricData) > 2 { // the model sets no bound; the service allows two
		fail, why = "EntitySizeTooLarge", "The total number of EntityMetricData elements must be shorter than 2"
	}
	for _, e := range in.EntityMetricData {
		kind, ok := e.Entity.KeyAttributes["Type"]
		switch {
		case fail != "":
		case ok && kind != "Service" && kind != "AWS::Resource":
			fail, why = "InvalidTypeValue", "Unknown entity type"
		case ok && kind == "Service" && e.Entity.KeyAttributes["Name"] == "":
			fail, why = "MissingRequiredFields", "Missing required key attribute Name for entity of type Service"
		}
		data = append(data, e.MetricData...)
	}
	if len(data) > 1000 { // plain and entity metrics share one budget, strict or not
		return nil, invalid("The collection MetricData must not have a size greater than 1000.")
	}
	if fail != "" {
		if in.StrictEntityValidation != nil && *in.StrictEntityValidation {
			return nil, invalid("%s: %s", fail, why)
		}
		c.RespHeader = map[string]string{"x-amz-failure-message": fail} // lenient: ingest, and say so in a header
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
		m.Published = time.Now().UTC()
		m.trim(now)
	}
	return nil, nil
}

// printable is true when s holds only the ASCII characters from space to tilde.
// maxMagnitude is 2^360: a Value may lie between its inverse and itself.
var maxMagnitude = math.Ldexp(1, 360)

func printable(s string) bool {
	for _, r := range s {
		if r < 0x20 || r > 0x7e {
			return false
		}
	}
	return true
}

// metricNumber writes a number the way AWS's messages do: NaN, Infinity, or E notation.
func metricNumber(v float64) string {
	switch {
	case math.IsNaN(v):
		return "NaN"
	case math.IsInf(v, 1):
		return "Infinity"
	case math.IsInf(v, -1):
		return "-Infinity"
	}
	return strings.Replace(strconv.FormatFloat(v, 'E', -1, 64), "E+", "E", 1)
}

func toPoint(d datum, f string) (Point, error) {
	p := Point{T: time.Now().UTC().Truncate(time.Minute), Unit: d.Unit}
	if d.StorageResolution != nil && *d.StorageResolution == 1 {
		p.T = time.Now().UTC() // high resolution keeps its second
		p.Hi = true
	}
	if d.MetricName == "" {
		return p, missing(f + "MetricName")
	}
	if d.Timestamp != nil {
		p.T = time.Time(*d.Timestamp).UTC()
		if d.StorageResolution == nil || *d.StorageResolution != 1 {
			p.T = p.T.Truncate(time.Minute) // standard resolution is stored by the minute
		}
		if p.T.Before(time.Now().Add(-14 * 24 * time.Hour)) {
			return p, invalid("The parameter %sTimestamp must specify a time within the past two weeks.", f)
		}
		if p.T.After(time.Now().Add(2 * time.Hour)) {
			return p, invalid("The parameter %sTimestamp must specify a time no more than two hours in the future.", f)
		}
	}
	switch {
	case len(d.Dimensions) > 30:
		return p, invalid("The collection %sDimensions must not have a size greater than 30.", f)
	case slices.ContainsFunc(d.Dimensions, func(x Dimension) bool { return strings.HasPrefix(x.Name, ":") }):
		return p, invalid("The value : for parameter %sDimensions.member.%d.Name is invalid.", f, 1+slices.IndexFunc(d.Dimensions, func(x Dimension) bool { return strings.HasPrefix(x.Name, ":") }))
	case slices.ContainsFunc(d.Dimensions, func(x Dimension) bool { return !printable(x.Value) }):
		return p, invalid("The value for parameter %sDimensions.member.%d.Value contains non-ASCII characters.", f, 1+slices.IndexFunc(d.Dimensions, func(x Dimension) bool { return !printable(x.Value) }))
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
			return p, invalid("The parameter %sCounts must contain only values greater than 0.", f)
		}
	}
	vals := slices.Clone(d.Values)
	if d.Value != nil {
		vals = append(vals, *d.Value)
	}
	for _, v := range vals {
		if a := math.Abs(v); a != a || a > maxMagnitude || a != 0 && a < 1/maxMagnitude {
			return p, invalid("The value %s for parameter %sValue is invalid.", metricNumber(v), f)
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
	case d.Value != nil && len(d.Values) > 0 && n == 2:
		return p, combination("The parameters %sValue and %sValues are mutually exclusive and you have specified both.", f, f)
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
	case p.N > 1 && p.Min == p.Max && p.Sum == p.Min*p.N: // a statistic set of one repeated value still has a distribution
		a.vals, a.cnts = append(a.vals, p.Min), append(a.cnts, p.N)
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
	if len(a.vals) == 0 || a.min < 0 { // percentiles and trimmed means are withheld once a value is negative
		return 0, false
	}
	idx := make([]int, len(a.vals))
	total := 0.0
	for i := range idx {
		idx[i], total = i, total+a.cnts[i]
	}
	sort.Slice(idx, func(i, j int) bool { return a.vals[idx[i]] < a.vals[idx[j]] })
	pctVal := func(pct float64) float64 {
		seen := 0.0
		for _, i := range idx {
			if seen += a.cnts[i]; seen >= pct/100*total {
				return a.vals[i]
			}
		}
		return a.vals[idx[len(idx)-1]]
	}
	if pct, err := strconv.ParseFloat(strings.TrimPrefix(name, "p"), 64); strings.HasPrefix(name, "p") && err == nil {
		return pctVal(pct), true
	}
	// tm90 (values up to p90), IQM, and the ranged forms TM, WM, TC, TS and PR over (low:high), where a
	// bound with % is a percentile and one without is a value.
	kind, lo, hi := "", math.Inf(-1), math.Inf(1)
	if name == "IQM" {
		kind, lo, hi = "TM", pctVal(25), pctVal(75)
	} else if m := shortTrimRE.FindStringSubmatch(name); m != nil {
		kind, hi = strings.ToUpper(m[1]), pctVal(num(m[2]))
	} else if m := rangeStatRE.FindStringSubmatch(name); m != nil {
		kind = m[1]
		bound := func(v, pct string, def float64) float64 {
			switch {
			case v == "":
				return def
			case pct == "%":
				return pctVal(num(v))
			}
			return num(v)
		}
		lo, hi = bound(m[2], m[3], lo), bound(m[4], m[5], hi)
	} else {
		return 0, false
	}
	sum, w := 0.0, 0.0
	for _, i := range idx {
		v := a.vals[i]
		switch {
		case kind == "WM":
			v = math.Min(math.Max(v, lo), hi)
		case v < lo || v > hi:
			continue
		}
		sum, w = sum+v*a.cnts[i], w+a.cnts[i]
	}
	switch kind {
	case "TC":
		return w, true
	case "TS":
		return sum, true
	case "PR":
		return w / total * 100, true
	}
	return sum / w, w > 0
}

var (
	shortTrimRE = regexp.MustCompile(`^(?i:(tm|wm))([0-9.]+)$`)
	rangeStatRE = regexp.MustCompile(`^(TM|WM|TC|TS|PR)\(\s*([0-9.]*)(%?)\s*:\s*([0-9.]*)(%?)\s*\)$`)
)

func num(s string) float64 { f, _ := strconv.ParseFloat(s, 64); return f }

// bucketFn maps a datapoint time to its bucket for a period; ok=false skips it.
type bucketFn func(t time.Time, period int64) (key int64, ok bool)

// windowStart is where the first bucket of a query begins: StartTime rounded down to the minute, or to the
// 5-minute clock when it is over 15 days old, or to the hour when it is over 63 days old.
func windowStart(start, now time.Time) time.Time {
	switch age := now.Sub(start); {
	case age > 63*24*time.Hour:
		return start.Truncate(time.Hour)
	case age > 15*24*time.Hour:
		return start.Truncate(5 * time.Minute)
	}
	return start.Truncate(time.Minute)
}

// alignedToPeriod buckets [start, end) on the period clock, so a StartTime inside a period still gets the
// whole bucket, stamped at the period boundary.
func alignedToPeriod(start, end time.Time) bucketFn {
	now := time.Now()
	return func(t time.Time, period int64) (int64, bool) {
		u := t.Unix()
		if u < start.Unix()/period*period || !t.Before(end) || period < 60 && now.Sub(start) > 3*time.Hour {
			return 0, false
		}
		return u / period * period, true
	}
}

// anchorFor is windowStart, except that a sub-minute period starts its buckets on its own clock.
func anchorFor(start, now time.Time, period int64) time.Time {
	if period < 60 {
		return start.Truncate(time.Duration(period) * time.Second)
	}
	return windowStart(start, now)
}

// aligned buckets [start, end) into period windows that begin at the rounded start. Data finer than a minute
// is kept for 3 hours only.
func aligned(start, end time.Time) bucketFn {
	now := time.Now()
	return func(t time.Time, period int64) (int64, bool) {
		u, anchor := t.Unix(), anchorFor(start, now, period).Unix()
		if u < anchor || !t.Before(end) || period < 60 && now.Sub(start) > 3*time.Hour {
			return 0, false
		}
		return anchor + (u-anchor)/period*period, true
	}
}

// windows buckets the n periods ending at now, keyed 0 (newest) to n-1; periods sit on the period clock. The
// way alarms evaluate.
func windows(now time.Time, n int64) bucketFn {
	return func(t time.Time, period int64) (int64, bool) {
		p := time.Duration(period) * time.Second
		k := int64(now.Truncate(p).Sub(t.Truncate(p)) / p)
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
		t := p.T
		if period < 60 && !p.Hi {
			// A standard-resolution datum lives at the start of its minute. A sub-minute read stamps it
			// there, and sees it only when that whole minute lies inside the window.
			t = t.Truncate(time.Minute)
			if _, ok := bucket(t.Add(59*time.Second), period); !ok {
				continue
			}
		}
		k, ok := bucket(t, period)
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

// evalQueries computes the series of every query for an alarm: metric stats first, then expressions. It
// returns id → bucket → value and per-id problems. Lock held.
func (s *Service) evalQueries(account, region string, qs []query, bucket bucketFn) (map[string]map[int64]float64, map[string]string) {
	e, errs, _ := s.runQueries(account, region, qs, bucket, nil)
	series, problems := map[string]map[int64]float64{}, map[string]string{}
	for _, q := range qs {
		if err := errs[q.Id]; err != nil {
			problems[q.Id] = err.Error()
		} else if v, ok := e.vals[q.Id]; ok && len(v.list) > 0 {
			series[q.Id] = v.list[0].pts
		}
	}
	return series, problems
}

// runQueries evaluates the queries: every MetricStat first, then each expression, which may read the others.
// grid gives the bucket keys of the window for FILL; an alarm has none. Lock held.
func (s *Service) runQueries(account, region string, qs []query, bucket bucketFn, grid func(int64) []int64) (*menv, map[string]error, map[string]bool) {
	e := &menv{vals: map[string]mval{}, exprs: map[string]string{}, busy: map[string]bool{}, grid: grid}
	errs, drops := map[string]error{}, map[string]bool{}
	e.search = func(spec, stat string, period int64) []*mser {
		return s.searchSeries(account, region, spec, stat, period, bucket)
	}
	for _, q := range qs {
		if q.MetricStat == nil {
			continue
		}
		ms := q.MetricStat
		pts := map[int64]float64{}
		if m := s.st.Metrics[metricKey(account, region, ms.Metric)]; m != nil {
			for k, a := range m.aggregate(ms.Unit, int64(ms.Period), bucket) {
				if v, ok := a.stat(ms.Stat); ok {
					pts[k] = v
				}
			}
		}
		prop := map[string]string{"MetricName": ms.Metric.MetricName, "Namespace": ms.Metric.Namespace, "Stat": ms.Stat,
			"Period": strconv.Itoa(ms.Period), "Region": region, "AccountId": account}
		for _, d := range ms.Metric.Dimensions {
			prop["Dim."+d.Name] = d.Value
		}
		e.vals[q.Id] = mval{list: []*mser{{label: ms.Metric.MetricName, pts: pts, period: int64(ms.Period), prop: prop}}}
		e.order = append(e.order, q.Id)
	}
	for _, q := range qs {
		if q.MetricStat == nil && q.Expression != "" {
			e.exprs[q.Id] = q.Expression
		}
	}
	for _, q := range qs {
		if q.MetricStat != nil || q.Expression == "" {
			continue
		}
		if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(q.Expression)), "SELECT") {
			errs[q.Id] = mathErr("pogi does not evaluate Metrics Insights queries")
			continue
		}
		e.dropped = false
		v, err := e.ref(q.Id)
		if err == nil && v.isNum {
			err = mathErr("The return value of the expression must be TimeSeries or Array[TimeSeries]")
		}
		if err != nil {
			errs[q.Id] = err
		}
		drops[q.Id] = e.dropped
	}
	return e, errs, drops
}

// searchSeries finds the series a SEARCH expression names. Lock held.
func (s *Service) searchSeries(account, region, spec, stat string, period int64, bucket bucketFn) []*mser {
	sp, err := parseSearch(spec)
	if err != nil {
		return nil
	}
	if stat == "" {
		stat = "Average"
	}
	var out []*mser
	for _, k := range core.SortedKeys(s.st.Metrics) {
		m := s.st.Metrics[k]
		if m.Account != account || m.Region != region || !sp.match(m) {
			continue
		}
		if sp.schema {
			names := []string{}
			for _, d := range m.Dimensions {
				names = append(names, d.Name)
			}
			slices.Sort(names)
			want := slices.Clone(sp.dims)
			slices.Sort(want)
			if m.Namespace != sp.ns || !slices.Equal(names, want) {
				continue
			}
		}
		pts := map[int64]float64{}
		for b, a := range m.aggregate("", period, bucket) {
			if v, ok := a.stat(stat); ok {
				pts[b] = v
			}
		}
		if len(pts) == 0 {
			continue
		}
		label, prop := m.Name, map[string]string{"MetricName": m.Name, "Namespace": m.Namespace, "Stat": stat, "Period": strconv.FormatInt(period, 10), "Region": region, "AccountId": account}
		for _, d := range sortDims(m.Dimensions) {
			label += " " + d.Value
			prop["Dim."+d.Name] = d.Value
		}
		out = append(out, &mser{label: label, pts: pts, period: period, prop: prop})
	}
	return out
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

const arithDropped = "One or more data-points have been dropped due to non-numeric values (NaN, -Infinite, +Infinite)"

func (s *Service) getMetricData(c *core.Ctx, in *struct {
	MetricDataQueries []query
	StartTime         core.Time
	EndTime           core.Time
	ScanBy            string
	MaxDatapoints     *int
	NextToken         string
	LabelOptions      struct{ Timezone string }
}) (any, error) {
	start, end := time.Time(in.StartTime), time.Time(in.EndTime)
	if len(in.MetricDataQueries) == 0 {
		return nil, missing("MetricDataQueries")
	}
	if in.ScanBy != "" && in.ScanBy != "TimestampAscending" && in.ScanBy != "TimestampDescending" {
		return nil, validation("1 validation error detected: Value at 'scanBy' failed to satisfy constraint: Member must satisfy enum value set: [TimestampAscending, TimestampDescending]")
	}
	if len(in.MetricDataQueries) > 500 {
		return nil, validation("The collection MetricDataQueries must not have a size greater than 500.\n")
	}
	if start.Equal(end) {
		return nil, validation("The parameter StartTime must not equal parameter EndTime.\n")
	}
	if !start.Before(end) {
		return nil, validation("The parameter EndTime must be greater than StartTime.\n")
	}
	budget := 100800 // GetMetricData's default and largest page, in Period slots
	if in.MaxDatapoints != nil {
		if *in.MaxDatapoints == 0 {
			return nil, validation("The parameter MaxDatapoints must not equal 0.\n")
		}
		if *in.MaxDatapoints < 0 {
			return nil, validation("The parameter MaxDatapoints must be greater than 0.\n")
		}
		budget = min(budget, *in.MaxDatapoints)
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
		if q.MetricStat != nil && q.MetricStat.Period > 0 {
			if p := q.MetricStat.Period; p < 60 && !slices.Contains([]int{1, 5, 10, 20, 30}, p) {
				return nil, validation("The parameter MetricDataQueries.member.%d.MetricStat.Period must be a value in the set [ 1, 5, 10, 20, 30 ].\n", i+1)
			} else if p >= 60 && p%60 != 0 {
				return nil, validation("The parameter MetricDataQueries.member.%d.MetricStat.Period must be a multiple of 60.\n", i+1)
			}
		}
		if q.MetricStat != nil && q.MetricStat.Period < 0 {
			return nil, validation("1 validation error detected: Value at 'metricDataQueries.%d.member.metricStat.period' failed to satisfy constraint: Member must have value greater than or equal to 1", i+1)
		}
	}
	grid := func(period int64) []int64 {
		var keys []int64
		for t := anchorFor(start, time.Now(), period).Unix(); t < end.Unix() && len(keys) < 100_000; t += period {
			keys = append(keys, t)
		}
		return keys
	}
	s.mu.Lock()
	e, errs, drops := s.runQueries(c.Account, c.Region, in.MetricDataQueries, aligned(start, end), grid)
	s.mu.Unlock()
	for _, q := range in.MetricDataQueries { // a request-level fault: the first bad expression names itself
		if err := errs[q.Id]; err != nil && !strings.HasPrefix(err.Error(), "pogi ") && !strings.Contains(err.Error(), "is not supported") {
			if strings.HasPrefix(err.Error(), "Circular") {
				return nil, validation("%s", err.Error())
			}
			return nil, validation("Error in expression '%s': %s", q.Id, err.Error())
		}
	}
	out := &struct {
		MetricDataResults []dataResult
		Messages          []message
		NextToken         string `json:",omitempty"`
	}{[]dataResult{}, []message{}, ""}
	defPeriod := int64(0) // an expression is read at the finest period of the stats in the request
	for _, q := range in.MetricDataQueries {
		if q.MetricStat != nil && (defPeriod == 0 || int64(q.MetricStat.Period) < defPeriod) {
			defPeriod = int64(q.MetricStat.Period)
		}
	}
	if defPeriod <= 0 {
		defPeriod = 60
	}
	type unit struct {
		r      dataResult
		period int64
	}
	var units []unit
	for _, q := range in.MetricDataQueries {
		if q.ReturnData != nil && !*q.ReturnData {
			continue
		}
		period := defPeriod
		if q.MetricStat != nil {
			period = int64(q.MetricStat.Period)
		}
		if q.AccountId != "" && q.AccountId != c.Account { // only the caller's own account is linked
			label := q.Label
			if label == "" && q.MetricStat != nil {
				label = q.MetricStat.Metric.MetricName
			}
			units = append(units, unit{dataResult{Id: q.Id, Label: label, StatusCode: "Forbidden", Timestamps: []core.Time{}, Values: []float64{},
				Messages: []message{{"Forbidden", "Access denied when getting data - please check that this account and the requested metric account are linked"}}}, period})
			continue
		}
		var list []*mser
		var msgs []message
		if err := errs[q.Id]; err != nil {
			list, msgs = []*mser{{label: q.Id, pts: map[int64]float64{}}}, []message{{"Unsupported", err.Error()}}
		} else {
			list = e.vals[q.Id].list
			if drops[q.Id] {
				msgs = []message{{"ArithmeticError", arithDropped}}
			}
		}
		if len(list) == 0 && q.MetricStat == nil && e.vals[q.Id].isList {
			list = []*mser{{label: q.Id, pts: map[int64]float64{}}} // an empty selection is still one result
		}
		for _, ser := range list {
			def := ser.label
			if q.MetricStat == nil && !e.vals[q.Id].isList {
				def = q.Id
			}
			r := dataResult{Id: q.Id, StatusCode: "Complete", Timestamps: []core.Time{}, Values: []float64{}, Messages: msgs}
			keys := slices.Sorted(maps.Keys(ser.pts))
			if in.ScanBy != "TimestampAscending" {
				slices.Reverse(keys)
			}
			for _, k := range keys {
				r.Timestamps = append(r.Timestamps, core.Time(time.Unix(k, 0).UTC()))
				r.Values = append(r.Values, ser.pts[k])
			}
			r.Label = def
			if q.Label != "" {
				r.Label = dynamicLabel(q.Label, def, ser, in.LabelOptions.Timezone)
			}
			units = append(units, unit{r, period})
		}
	}
	// Page by Period slots of the window, empty ones included, in scan order. The token holds the
	// position in the slots of all results laid end to end, and is tied to the queries and window.
	qj, _ := json.Marshal(in.MetricDataQueries)
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%d|%d|%s", qj, start.Unix(), end.Unix(), in.ScanBy)))
	tag := hex.EncodeToString(sum[:6])
	off := 0
	if in.NextToken != "" {
		raw, _ := base64.RawURLEncoding.DecodeString(in.NextToken)
		t, n, ok := strings.Cut(string(raw), "|")
		o, err := strconv.Atoi(n)
		if !ok || t != tag || err != nil || o < 0 {
			return nil, core.Errorf(400, "InvalidNextToken", "")
		}
		off = o
	}
	now := time.Now()
	slots := func(period int64) int { // the window's end counts to the minute
		an := anchorFor(start, now, period).Unix()
		return int((max(end.Unix()/60*60, an+60) - an + period - 1) / period)
	}
	total, pos := 0, 0
	for _, u := range units {
		total += slots(u.period)
	}
	for _, u := range units {
		n := slots(u.period)
		lo, hi := max(off, pos), min(off+budget, pos+n)
		first := pos
		pos += n
		if lo >= hi {
			continue
		}
		r := u.r
		r.Timestamps, r.Values = []core.Time{}, []float64{}
		for i, ts := range u.r.Timestamps {
			slot := int((time.Time(ts).Unix() - anchorFor(start, now, u.period).Unix()) / u.period)
			if slot < 0 || slot >= n {
				continue
			}
			if in.ScanBy != "TimestampAscending" {
				slot = n - 1 - slot
			}
			if slot+first >= lo && slot+first < hi {
				r.Timestamps = append(r.Timestamps, ts)
				r.Values = append(r.Values, u.r.Values[i])
			}
		}
		if hi < first+n {
			r.StatusCode = "PartialData"
		}
		out.MetricDataResults = append(out.MetricDataResults, r)
	}
	if off+budget < total {
		out.NextToken = base64.RawURLEncoding.EncodeToString([]byte(tag + "|" + strconv.Itoa(off+budget)))
	}
	return out, nil
}

// dynamicLabel fills the ${...} placeholders of a label from the series it describes.
func dynamicLabel(tmpl, def string, ser *mser, tz string) string {
	keys := slices.Sorted(maps.Keys(ser.pts))
	var xs []float64
	for _, k := range keys {
		xs = append(xs, ser.pts[k])
	}
	num := func(f float64) string { return strconv.FormatFloat(math.Round(f*100)/100, 'f', -1, 64) }
	loc := time.UTC
	if len(tz) == 5 && (tz[0] == '+' || tz[0] == '-') {
		h, _ := strconv.Atoi(tz[1:3])
		m, _ := strconv.Atoi(tz[3:5])
		off := (h*60 + m) * 60
		if tz[0] == '-' {
			off = -off
		}
		loc = time.FixedZone(tz, off)
	}
	at := func(k int64) string { return time.Unix(k, 0).In(loc).Format("2006-01-02T15:04:05-0700") }
	return placeholder.ReplaceAllStringFunc(tmpl, func(m string) string {
		name := m[2 : len(m)-1]
		if strings.HasPrefix(name, "PROP(") {
			return ser.prop[strings.Trim(strings.TrimSuffix(strings.TrimPrefix(name, "PROP("), ")"), `'"`)]
		}
		if len(xs) == 0 && name != "LABEL" && name != "DATAPOINT_COUNT" {
			return ""
		}
		switch name {
		case "LABEL":
			return def
		case "DATAPOINT_COUNT":
			return strconv.Itoa(len(xs))
		case "AVG", "SUM", "MIN", "MAX":
			return num(aggregate(name, xs))
		case "LAST":
			return num(xs[len(xs)-1])
		case "FIRST":
			return num(xs[0])
		case "MIN_MAX_RANGE":
			return num(aggregate("MAX", xs) - aggregate("MIN", xs))
		case "FIRST_LAST_RANGE":
			return num(xs[len(xs)-1] - xs[0])
		case "MAX_TIME", "MIN_TIME":
			best := 0
			for i, x := range xs {
				if name == "MAX_TIME" && x > xs[best] || name == "MIN_TIME" && x < xs[best] {
					best = i
				}
			}
			return at(keys[best])
		case "FIRST_TIME":
			return at(keys[0])
		case "LAST_TIME":
			return at(keys[len(keys)-1])
		case "LAST_TIME_RELATIVE":
			return (time.Since(time.Unix(keys[len(keys)-1], 0)).Round(time.Minute)).String() + " ago"
		case "FIRST_LAST_TIME_RANGE":
			return (time.Duration(keys[len(keys)-1]-keys[0]) * time.Second).String()
		}
		return m
	})
}

var placeholder = regexp.MustCompile(`\$\{[^}]*\}`)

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
	Period             *int
	Statistics         []string
	ExtendedStatistics []string
	Unit               string
}) (any, error) {
	start, end := time.Time(in.StartTime), time.Time(in.EndTime)
	if in.Period == nil {
		return nil, missing("Period")
	}
	period := *in.Period
	switch {
	case in.Namespace == "":
		return nil, missing("Namespace")
	case in.MetricName == "":
		return nil, missing("MetricName")
	case period <= 0:
		return nil, invalid("The parameter Period must be greater than 0.")
	case period < 60 && !slices.Contains([]int{1, 5, 10, 20, 30}, period):
		return nil, invalid("The parameter Period must be a value in the set [1, 5, 10, 20, 30].")
	case period > 60 && period%60 != 0:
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
	if n := math.Ceil(end.Sub(start).Seconds() / float64(period)); n > 1440 {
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
	type row struct {
		k int64
		a *agg
	}
	var rows []row
	s.mu.Lock()
	if m := s.st.Metrics[metricKey(c.Account, c.Region, metricID{in.Namespace, in.MetricName, in.Dimensions})]; m != nil {
		units := []string{in.Unit}
		if in.Unit == "" { // without a Unit, each unit the metric was published in is read on its own
			units = nil
			for i := range m.Points {
				if u := unitOf(&m.Points[i]); !slices.Contains(units, u) {
					units = append(units, u)
				}
			}
			slices.Sort(units)
		}
		for _, u := range units {
			for k, a := range m.aggregate(u, int64(period), alignedToPeriod(start, end)) {
				rows = append(rows, row{k, a})
			}
		}
	}
	s.mu.Unlock()
	slices.SortStableFunc(rows, func(x, y row) int { return cmp.Compare(x.k, y.k) })
	out := &struct {
		Label      string
		Datapoints []datapoint
	}{in.MetricName, []datapoint{}}
	for _, r := range rows {
		k, a := r.k, r.a
		dp := datapoint{Timestamp: core.Time(time.Unix(k, 0).UTC()), Unit: a.unit}
		fields := map[string]**float64{"SampleCount": &dp.SampleCount, "Average": &dp.Average, "Sum": &dp.Sum, "Minimum": &dp.Minimum, "Maximum": &dp.Maximum}
		got := 0
		for _, st := range in.Statistics {
			if v, ok := a.stat(st); ok && fields[st] != nil {
				*fields[st] = &v
				got++
			}
		}
		for _, st := range in.ExtendedStatistics {
			if v, ok := a.stat(st); ok {
				got++
				if dp.ExtendedStatistics == nil {
					dp.ExtendedStatistics = map[string]float64{}
				}
				dp.ExtendedStatistics[st] = v
			}
		}
		if got > 0 { // a bucket where none of the asked statistics exists has no datapoint
			out.Datapoints = append(out.Datapoints, dp)
		}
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
	start := 0
	if in.NextToken != "" {
		n, ok := decodeToken(in.NextToken)
		if !ok { // AWS answers a bad ListMetrics token with InvalidParameterValue, not InvalidNextToken
			return nil, invalid("Request parameter NextToken is invalid")
		}
		start = n
	}
	if len(in.Dimensions) > 30 {
		return nil, invalid("The collection Dimensions must not have a size greater than 30.")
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
	out := &struct {
		Metrics   []metricID
		NextToken string `json:",omitempty"`
	}{Metrics: []metricID{}}
	s.mu.Lock()
	defer s.mu.Unlock()
	seen := 0
	for _, k := range core.SortedKeys(s.st.Metrics) {
		m := s.st.Metrics[k]
		if m.Account != c.Account || m.Region != c.Region || in.Namespace != "" && m.Namespace != in.Namespace ||
			in.MetricName != "" && m.Name != in.MetricName || len(m.Points) == 0 || m.Pub().Before(since) {
			continue
		}
		ok := true
		for _, f := range in.Dimensions {
			ok = ok && slices.ContainsFunc(m.Dimensions, func(d Dimension) bool { return d.Name == f.Name && (f.Value == "" || d.Value == f.Value) })
		}
		if !ok {
			continue
		}
		if seen++; seen <= start {
			continue
		}
		if len(out.Metrics) == 500 { // a page holds 500; the token says where the next one starts
			out.NextToken = encodeToken(seen - 1)
			break
		}
		out.Metrics = append(out.Metrics, metricID{m.Namespace, m.Name, m.Dimensions})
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
	if other != nil && other.kind() != "MetricAlarm" {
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
	case len(in.Metrics) > 0 && in.MetricName != "":
		return nil, validation("MetricName should not be set if list of Metrics is set.")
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
	case in.ExtendedStatistic != "" && !extendedStat.MatchString(in.ExtendedStatistic):
		return nil, invalid("The value %s for parameter ExtendedStatistic is not supported.", in.ExtendedStatistic)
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
	if err := s.checkMetricAlarm(c, in.AlarmName, in.Period, in.EvaluationPeriods, in.Metrics); err != nil {
		return nil, err
	}
	for i := range in.Metrics {
		if in.Metrics[i].MetricStat != nil && in.Metrics[i].MetricStat.Metric.Dimensions == nil {
			in.Metrics[i].MetricStat.Metric.Dimensions = []Dimension{}
		}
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

var extendedStat = regexp.MustCompile(`^p(\d{1,2}(\.\d{0,10})?|100)$`)

// insightsLimit is how many Metrics Insights alarms an account may hold in a region.
const insightsLimit = 200

// exprRef finds the query ids an expression uses: a lower-case word that is not a function and not in quotes.
var exprRef = regexp.MustCompile(`\b[a-z][a-zA-Z0-9_]*\b(\s*\()?`)
var quoted = regexp.MustCompile(`'[^']*'|"[^"]*"`)

func isInsights(qs []query) bool {
	return slices.ContainsFunc(qs, func(q query) bool {
		return strings.HasPrefix(strings.ToUpper(strings.TrimSpace(q.Expression)), "SELECT ")
	})
}

// checkMetricAlarm holds the rules that look at the whole request: how far back the alarm looks, SEARCH and
// unknown ids in an expression, and the Metrics Insights quota.
func (s *Service) checkMetricAlarm(c *core.Ctx, name string, period, evals int, qs []query) error {
	for _, q := range qs {
		if q.MetricStat != nil && q.MetricStat.Period > period {
			period = q.MetricStat.Period
		}
		if q.Period > period {
			period = q.Period
		}
	}
	switch {
	case period > 0 && period < 3600 && period*evals > 86400:
		return validation("Metrics cannot be checked across more than a day (EvaluationPeriods * Period must be <= 86400) for alarms using period < 3600")
	case period >= 3600 && period*evals > 604800:
		return validation("Metrics cannot be checked across more than a week (EvaluationPeriods * Period must be <= 604800) for alarms using period >= 3600")
	}
	ids := map[string]bool{}
	for _, q := range qs {
		ids[q.Id] = true
	}
	for _, q := range qs {
		if q.Expression == "" || isInsights(qs) {
			continue
		}
		if strings.Contains(strings.ToUpper(q.Expression), "SEARCH(") {
			return validation("SEARCH is not supported on Metric Alarms.")
		}
		for _, m := range exprRef.FindAllStringSubmatch(quoted.ReplaceAllString(q.Expression, ""), -1) {
			if id := strings.TrimSpace(strings.TrimRight(strings.TrimSpace(m[0]), "(")); m[1] == "" && !ids[id] {
				return validation("Error in expression '%s': ID '%s' not found (Service: AmazonCloudWatch; Status Code: 400; Error Code: ValidationException; Request ID: %s; Proxy: null)", q.Id, id, c.RequestID)
			}
		}
	}
	if isInsights(qs) {
		s.mu.Lock()
		defer s.mu.Unlock()
		n := 0
		for _, a := range s.st.Alarms {
			if a.Account == c.Account && a.Region == c.Region && a.AlarmName != name && isInsights(a.Metrics) {
				n++
			}
		}
		if n >= insightsLimit {
			return core.Errorf(400, "LimitExceededFault", "The maximum limit of %d metrics insights alarms would be exceeded.", insightsLimit)
		}
	}
	return nil
}

// maxParents is how many composite alarms one alarm may be a child of.
const maxParents = 150

// crowdedChild returns the ARN of a child in rule that already has maxParents other parents, or "". Lock held.
func (s *Service) crowdedChild(c *core.Ctx, name, rule string) string {
	for _, ref := range s.ruleRefs(c.Account, c.Region, rule) {
		child := s.st.Alarms[scope(c)+ref]
		if child == nil {
			continue
		}
		n := 0
		for _, a := range s.st.Alarms {
			if a.AlarmRule != "" && a.AlarmName != name && a.Account == c.Account && a.Region == c.Region &&
				slices.Contains(s.ruleRefs(c.Account, c.Region, a.AlarmRule), ref) {
				n++
			}
		}
		if n >= maxParents {
			return child.AlarmArn
		}
	}
	return ""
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

	ActionsSuppressor                string
	ActionsSuppressorWaitPeriod      int
	ActionsSuppressorExtensionPeriod int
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
	tooMany := s.crowdedChild(c, in.AlarmName, in.AlarmRule)
	s.mu.Unlock()
	switch {
	case other != nil && other.kind() != "CompositeAlarm":
		return nil, validation("AlarmName [%s] is already used by another alarm of a different type", in.AlarmName)
	case len(missingNames) > 0:
		return nil, validation("Could not save the composite alarm as alarms [%s] in the alarm rule do not exist", strings.Join(missingNames, ", "))
	case err != nil:
		return nil, validation("%s", err.Error())
	case tooMany != "":
		return nil, validation("Alarm %s references too many parents. Maximum allowed referenced parent count is %d per alarm.", tooMany, maxParents)
	}
	s.upsert(c, Alarm{ActionsSuppressor: in.ActionsSuppressor, ActionsSuppressorWaitPeriod: in.ActionsSuppressorWaitPeriod,
		ActionsSuppressorExtensionPeriod: in.ActionsSuppressorExtensionPeriod, AlarmName: in.AlarmName, AlarmRule: in.AlarmRule, AlarmDescription: in.AlarmDescription,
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
	ActionsSuppressor                                 string `json:",omitempty"`
	ActionsSuppressorWaitPeriod                       int    `json:",omitempty"`
	ActionsSuppressorExtensionPeriod                  int    `json:",omitempty"`
}

func compositeView(a Alarm) compositeAlarm {
	nz := func(l []string) []string { return append([]string{}, l...) }
	return compositeAlarm{a.ActionsEnabled, nz(a.AlarmActions), a.AlarmArn, a.AlarmDescription, a.AlarmName, a.AlarmRule, a.AlarmConfigurationUpdatedTimestamp,
		nz(a.InsufficientDataActions), nz(a.OKActions), a.StateReason, a.StateReasonData, a.StateUpdatedTimestamp, a.StateTransitionedTimestamp, a.StateValue,
		a.ActionsSuppressor, a.ActionsSuppressorWaitPeriod, a.ActionsSuppressorExtensionPeriod}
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
	if a.ScheduledQueryConfiguration != nil {
		return "LogAlarm"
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
		} else if a.kind() == "LogAlarm" {
			out.LogAlarms = append(out.LogAlarms, logView(a.Alarm))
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
	composites := 0
	for _, n := range slices.Compact(slices.Sorted(slices.Values(in.AlarmNames))) {
		if a := s.st.Alarms[scope(c)+n]; a != nil && a.AlarmRule != "" {
			composites++
		}
	}
	if composites > 1 {
		return nil, validation("Cannot delete [%d] Composite Alarms as only one composite alarm delete is allowed in single request", composites)
	}
	// A composite alarm's rule or suppressor must not be left naming an alarm that is gone.
	for _, k := range core.SortedKeys(s.st.Alarms) {
		a := s.st.Alarms[k]
		if a.AlarmRule == "" || a.Account != c.Account || a.Region != c.Region || slices.Contains(in.AlarmNames, a.AlarmName) {
			continue
		}
		refs := append(s.ruleRefs(a.Account, a.Region, a.AlarmRule), a.ActionsSuppressor)
		for _, ref := range refs {
			if ref != "" && slices.ContainsFunc(in.AlarmNames, func(n string) bool { return n == ref || strings.HasSuffix(ref, ":alarm:"+n) }) {
				return nil, validation("Cannot delete %s as there are composite alarm(s) depending on it.", ref)
			}
		}
	}
	for _, n := range in.AlarmNames {
		if a := s.st.Alarms[scope(c)+n]; a != nil {
			s.st.Retired[scope(c)+n] = append(s.st.Retired[scope(c)+n], a.History...)
		}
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
		return nil, core.Errorf(400, "InvalidFormatFault", "")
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
func (s *Service) describeAlarmContributors(c *core.Ctx, in *struct{ AlarmName, NextToken string }) (any, error) {
	s.mu.Lock()
	a := s.st.Alarms[scope(c)+in.AlarmName]
	s.mu.Unlock()
	if a == nil {
		return nil, core.Errorf(404, "ResourceNotFoundException", "No alarm for name %s was found", in.AlarmName)
	}
	if in.NextToken != "" { // pogi never issues a token, so any given one is bad
		return nil, core.Errorf(400, "InvalidNextToken", "Invalid NextToken : %s", in.NextToken)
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
	types := in.AlarmTypes
	if len(types) == 0 {
		types = []string{"MetricAlarm"} // AWS lists metric alarms only unless told otherwise, even for a composite's name
	}
	s.mu.Lock()
	kept := map[string][]HistoryItem{}
	for k, h := range s.st.Retired { // a deleted alarm's history stays readable
		if strings.HasPrefix(k, scope(c)) {
			kept[k] = h
		}
	}
	for _, a := range s.st.Alarms {
		if a.Account == c.Account && a.Region == c.Region {
			kept[scope(c)+a.AlarmName+"\x00"] = append(kept[scope(c)+a.AlarmName+"\x00"], a.History...)
		}
	}
	for _, hs := range kept {
		for _, h := range hs {
			if in.AlarmName != "" && h.AlarmName != in.AlarmName || !slices.Contains(types, h.AlarmType) {
				continue
			}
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
	old, oldReason, oldData := a.StateValue, a.StateReason, a.StateReasonData
	a.StateReason, a.StateReasonData, a.StateUpdatedTimestamp = reason, data, core.Time(now)
	if state == old {
		return nil
	}
	a.StateValue, a.StateTransitionedTimestamp = state, core.Time(now)
	a.record("StateUpdate", fmt.Sprintf("Alarm updated from %s to %s", old, state), stateHistory(old, oldReason, oldData, state, reason, data))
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
	// The alarm reads the last n periods that are over: the one in progress is not counted.
	at := now.Truncate(time.Duration(period) * time.Second).Add(-time.Nanosecond)
	series, _ := s.evalQueries(a.Account, a.Region, qs, windows(at, int64(n)))
	var counts map[int64]float64 // sample counts, for a plain metric alarm
	if a.MetricName != "" {
		cq := []query{{Id: "c", MetricStat: &metricStat{metricID{a.Namespace, a.MetricName, a.Dimensions}, a.Period, "SampleCount", a.Unit}}}
		cs, _ := s.evalQueries(a.Account, a.Region, cq, windows(at, int64(n)))
		counts = cs["c"]
	}
	thr := *a.Threshold
	var seen, hit, miss []datapointAt // chronological: oldest first
	unknown := 0
	clock := at.Truncate(time.Duration(period) * time.Second)
	for k := int64(n) - 1; k >= 0; k-- {
		v, ok := series[id][k]
		if !ok {
			unknown++
			continue
		}
		d := datapointAt{clock.Add(-time.Duration(k*int64(period)) * time.Second), v, nil}
		if c, ok := counts[k]; ok {
			d.count = &c
		}
		seen = append(seen, d)
		if breaches(a.ComparisonOperator, v, thr) {
			hit = append(hit, d)
		} else {
			miss = append(miss, d)
		}
	}
	breaching := len(hit)
	recent := make([]float64, len(seen))
	for i, d := range seen {
		recent[i] = d.v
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
	if unknown == n { // treated as breaching or not breaching: no datapoint at all
		treated := map[string]string{"breaching": "Breaching", "notBreaching": "NonBreaching"}[a.TreatMissingData]
		return state, fmt.Sprintf("Threshold Crossed: no datapoints were received for %d %s and %d missing %s %s treated as [%s].",
			n, noun, n, dp, verb, treated), stateData(now, stat, period, thr, recent, n)
	}
	// The reason cites the datapoints that decided it, newest first: every breaching one for ALARM, and
	// as many non-breaching ones as it takes to rule out ALARM for OK.
	cited, need, from, to, not := hit, m, "OK", "ALARM", ""
	if state == "OK" {
		cited, need, from, to, not = miss, n-m+1, "ALARM", "OK", "not "
		if len(cited) > need {
			cited = cited[len(cited)-need:]
		}
		if len(cited) == 0 { // only missing data decided it
			cited, not = hit, ""
		}
	}
	rel := map[string]string{"GreaterThanThreshold": "greater than", "GreaterThanOrEqualToThreshold": "greater than or equal to",
		"LessThanThreshold": "less than", "LessThanOrEqualToThreshold": "less than or equal to"}[a.ComparisonOperator]
	var words []string
	for i := len(cited) - 1; i >= 0; i-- {
		words = append(words, fmt.Sprintf("%s (%s)", double(cited[i].v), cited[i].t.UTC().Format("02/01/06 15:04:05")))
	}
	was, mdp := "was", "datapoint"
	if len(cited) != 1 {
		was = "were"
	}
	if need != 1 {
		mdp = "datapoints"
	}
	reason = fmt.Sprintf("Threshold Crossed: %d out of the last %d datapoints [%s] %s %s%s the threshold (%s) (minimum %d %s for %s -> %s transition).",
		len(cited), n, strings.Join(words, ", "), was, not, rel, double(thr), need, mdp, from, to)
	return state, reason, stateDataCited(now, clock.Add(-time.Duration((n-1)*period)*time.Second), stat, period, thr, recent, cited)
}

// datapointAt is one evaluated period of an alarm: where it starts, its value, and its sample count if known.
type datapointAt struct {
	t     time.Time
	v     float64
	count *float64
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

var dashNameRe = regexp.MustCompile(`^[-_a-zA-Z0-9]*$`)

// dashName checks a dashboard name (or a ListDashboards prefix) as AWS does, one line for each fault.
func dashName(field, v string, limit int) error {
	var msg string
	if !dashNameRe.MatchString(v) {
		msg += "The value for field " + field + " contains invalid characters. It can only contain alphanumerics, dash (-) and underscore (_).\n"
	}
	if len(v) > limit {
		msg += fmt.Sprintf("The value for field %s is too long. It must have length less than or equal to %d.\n", field, limit)
	}
	if msg == "" {
		return nil
	}
	return core.Errorf(400, "InvalidParameterValueException", "%s", msg)
}

type dashWarning struct{ DataPath, Message string }

// checkDashboard reads a parsed body's widgets: a metric widget with neither metrics nor annotations is
// refused with the problems AWS lists, and a widget type AWS does not know is accepted with a warning.
func checkDashboard(body map[string]any) ([]dashWarning, error) {
	widgets, _ := body["widgets"].([]any)
	var warn []dashWarning
	var bad []dashWarning
	for i, w := range widgets {
		wm, _ := w.(map[string]any)
		typ, _ := wm["type"].(string)
		path := fmt.Sprintf("/widgets/%d", i)
		switch typ {
		case "metric":
			props, _ := wm["properties"].(map[string]any)
			_, hasMetrics := props["metrics"]
			_, hasNotes := props["annotations"]
			if !hasMetrics && !hasNotes {
				bad = append(bad, dashWarning{path + "/properties", "Should have required property 'metrics'"},
					dashWarning{path + "/properties", "The metric widget should have specified a region and a data source or an alarm annotation"},
					dashWarning{path + "/properties", "Should have required property 'annotations'"})
			}
		case "text", "log", "alarm", "explorer", "custom":
		default:
			warn = append(warn, dashWarning{path + "/type", fmt.Sprintf("Unknown widget type '%s'", typ)})
		}
	}
	if len(bad) > 0 {
		j, _ := json.MarshalIndent(bad, "", "  ")
		js := strings.NewReplacer(`"DataPath"`, `"dataPath"`, `"Message"`, `"message"`).Replace(string(j))
		return nil, core.Errorf(400, "DashboardInvalidInputError", "The dashboard body is invalid, there are %d validation errors:\n%s", len(bad), js)
	}
	return warn, nil
}

func (s *Service) putDashboard(c *core.Ctx, in *struct {
	DashboardName, DashboardBody string
	Tags                         []Tag
}) (any, error) {
	if in.DashboardName == "" {
		return nil, missing("DashboardName")
	}
	if err := dashName("DashboardName", in.DashboardName, 255); err != nil {
		return nil, err
	}
	var body map[string]any
	if json.Unmarshal([]byte(in.DashboardBody), &body) != nil {
		return nil, core.Errorf(400, "DashboardInvalidInputError", "The field DashboardBody must be a valid JSON object")
	}
	warn, err := checkDashboard(body)
	if err != nil {
		return nil, err
	}
	var compact bytes.Buffer // AWS keeps the body without the whitespace the caller put in
	json.Compact(&compact, []byte(in.DashboardBody))
	s.mu.Lock()
	d := &Dashboard{Name: in.DashboardName, Account: c.Account, Body: compact.String(), Modified: time.Now().UTC()}
	if old := s.st.Dashboards[c.Account+"/"+in.DashboardName]; old != nil {
		d.Tags = old.Tags // an update keeps the tags, and ignores any the call carries
	} else if len(in.Tags) > 0 {
		d.Tags = tagMap(in.Tags)
	}
	s.st.Dashboards[c.Account+"/"+in.DashboardName] = d
	s.mu.Unlock()
	if warn == nil {
		warn = []dashWarning{}
	}
	return map[string]any{"DashboardValidationMessages": warn}, nil
}

func (s *Service) getDashboard(c *core.Ctx, in *struct{ DashboardName string }) (any, error) {
	if err := dashName("DashboardName", in.DashboardName, 255); err != nil {
		return nil, err
	}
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

// dashboardPage is how many dashboards ListDashboards returns at most.
const dashboardPage = 500

func (s *Service) listDashboards(c *core.Ctx, in *struct{ DashboardNamePrefix, NextToken string }) (any, error) {
	if err := dashName("DashboardNamePrefix", in.DashboardNamePrefix, 255); err != nil {
		return nil, err
	}
	start := 0
	if in.NextToken != "" {
		var ok bool
		if start, ok = decodeToken(in.NextToken); !ok {
			return nil, core.Errorf(400, "InvalidNextToken", "Invalid NextToken")
		}
	}
	out := &struct {
		DashboardEntries []dashboardEntry
		NextToken        string `json:",omitempty"`
	}{DashboardEntries: []dashboardEntry{}}
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, k := range core.SortedKeys(s.st.Dashboards) {
		d := s.st.Dashboards[k]
		if d.Account != c.Account || !strings.HasPrefix(d.Name, in.DashboardNamePrefix) {
			continue
		}
		n++
		if n <= start {
			continue
		}
		if len(out.DashboardEntries) == dashboardPage {
			out.NextToken = encodeToken(start + dashboardPage)
			break
		}
		out.DashboardEntries = append(out.DashboardEntries, dashboardEntry{d.Name, dashboardARN(c, d.Name), core.Time(d.Modified), len(d.Body) + dashboardOverhead})
	}
	return out, nil
}

// deleteDashboards removes the names it finds; AWS ignores a name that does not exist.
func (s *Service) deleteDashboards(c *core.Ctx, in *struct{ DashboardNames []string }) (any, error) {
	if len(in.DashboardNames) == 0 {
		return nil, invalid("Field DashboardNames is required and has to contain at least 1 element.\n")
	}
	if len(in.DashboardNames) > 100 {
		return nil, invalid("Field DashboardNames can contain up to 100 elements.\n")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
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
	return nil, core.Errorf(404, "ResourceNotFoundException", "")
}

// tagKeyRe is the allowed set for a tag key: 1 to 128 letters, digits, spaces and _ . : / = + - @
var tagKeyRe = regexp.MustCompile(`^[\p{L}\p{Z}\p{N}_.:/=+\-@]{1,128}$`)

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
	for _, t := range in.Tags {
		if strings.HasPrefix(strings.ToLower(t.Key), "aws:") {
			return nil, core.Errorf(400, "AccessDenied", `The provided tag keys must not start with any case of "aws:"`)
		}
		if !tagKeyRe.MatchString(t.Key) || len(t.Value) > 256 {
			return nil, core.Errorf(400, "InvalidParameterValueException", "")
		}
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
var metricMathFunctions = map[string]bool{"ABS": true, "DATE": true, "SAMPLE_COUNT": true, "ANOMALY_DETECTION_BAND": true, "AVG": true, "CEIL": true, "DATAPOINT_COUNT": true, "DAY": true,
	"DAYOFMONTH": true, "DAYOFWEEK": true, "DIFF": true, "DIFF_TIME": true, "EPOCH": true, "FILL": true, "FIRST": true, "FLOOR": true, "HOUR": true,
	"IF": true, "INSIGHT_RULE_METRIC": true, "LAST": true, "LOG": true, "LOG10": true, "MAX": true, "METRICS": true, "METRIC_COUNT": true, "MIN": true,
	"MINUTE": true, "MONTH": true, "PERCENTILE": true, "PERIOD": true, "RATE": true, "REMOVE_EMPTY": true, "REPEAT": true, "RUNNING_SUM": true,
	"SEARCH": true, "SELECT": true, "SERIES_SUM": true, "SLICE": true, "SORT": true, "SQRT": true, "STDDEV": true, "SUM": true, "TIME_SERIES": true,
	"TIMESTAMP": true, "VARIANCE": true, "YEAR": true}

var quotedRE = regexp.MustCompile(`'[^']*'|"[^"]*"`)

var callRE = regexp.MustCompile(`([A-Za-z_][A-Za-z0-9_]*)\s*\(`)

// unknownFunction names the first function in an expression that metric math does not have, or "".
func unknownFunction(expr string) string {
	if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(expr)), "SELECT") {
		return "" // a Metrics Insights query has its own grammar
	}
	expr = quotedRE.ReplaceAllString(expr, `""`) // text inside quotes is not a call
	for _, m := range callRE.FindAllStringSubmatch(expr, -1) {
		if !metricMathFunctions[strings.ToUpper(m[1])] {
			return m[1]
		}
	}
	return ""
}
