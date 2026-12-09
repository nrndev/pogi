package cloudtrail

// Operations beyond trails and event data stores: Insights reads, digest
// keys, resource policies, event configuration and channels.

import (
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// validation is a ValidationException (its message is lower-case, as errkeys.go says).
func validation(format string, a ...any) error { return invalid("ValidationException", format, a...) }

// ---- digest public keys ----

type publicKey struct {
	Fingerprint, Value                 string
	ValidityStartTime, ValidityEndTime core.Time
}

var (
	keysOnce sync.Once
	keyBase  []publicKey
)

// publicKeys are the digest keys: four past ones with the fingerprints and
// windows AWS published, and one that is valid now. Their values are RSA
// keys made at first use (pogi signs no digests, so no private half is kept).
// ponytail: the current key's window follows the clock, AWS rotates every 30 days.
func publicKeys() []publicKey {
	keysOnce.Do(func() {
		for _, k := range []struct {
			fp         string
			start, end int64
		}{{"b55a1d48a635eaf6fe19e86747f1c8af", 1703797626, 1706389626}, {"5d6afd740efeabd819d3b0abb1a371ac", 1703797625, 1706389625},
			{"0b08851f16f34d0c3bf49a056916bb20", 1702069644, 1704661644}, {"67c9eec0da173c4474a56ec25842e7e1", 1702069643, 1704661643}, {"", 0, 0}} {
			priv, err := rsa.GenerateKey(rand.Reader, 2048)
			if err != nil {
				continue
			}
			der := x509.MarshalPKCS1PublicKey(&priv.PublicKey)
			p := publicKey{Fingerprint: k.fp, Value: base64.StdEncoding.EncodeToString(der),
				ValidityStartTime: core.Time(time.Unix(k.start, 0)), ValidityEndTime: core.Time(time.Unix(k.end, 0))}
			if k.fp == "" {
				sum := md5.Sum(der)
				p.Fingerprint = hex.EncodeToString(sum[:])
			}
			keyBase = append(keyBase, p)
		}
	})
	return keyBase
}

func (s *Service) listPublicKeys(c *core.Ctx, in *struct {
	StartTime, EndTime *core.Time
	NextToken          string
}) (any, error) {
	from, to := time.Time{}, time.Now()
	if in.StartTime != nil {
		from = time.Time(*in.StartTime)
	}
	if in.EndTime != nil {
		to = time.Time(*in.EndTime)
	}
	if from.After(to) {
		return nil, invalid("InvalidTimeRangeException", "Invalid input parameter! Start time is after end time")
	}
	if in.NextToken != "" {
		return nil, invalid("InvalidTokenException", "Invalid token: %s", in.NextToken)
	}
	list := []publicKey{}
	now := time.Now()
	for i, k := range publicKeys() {
		if i == 4 { // the current key
			k.ValidityStartTime, k.ValidityEndTime = core.Time(now.AddDate(0, 0, -15)), core.Time(now.AddDate(0, 0, 15))
		}
		if !time.Time(k.ValidityStartTime).After(to) && !time.Time(k.ValidityEndTime).Before(from) {
			list = append(list, k)
		}
	}
	return map[string]any{"PublicKeyList": list}, nil
}

// ---- Insights ----

var (
	trailARNPat = regexp.MustCompile(`^arn:aws[a-z-]*:cloudtrail:[a-z0-9-]+:\d{12}:trail/.+$`)
	eventSource = regexp.MustCompile(`^[a-z0-9_-]+\.amazonaws\.com$`)
)

// trailExists is whether this ARN names a trail of the account; lock held.
func (s *Service) trailExists(arn string) bool {
	for _, t := range s.st.Trails {
		if t.TrailARN == arn {
			return true
		}
	}
	return false
}

func (s *Service) listInsightsData(c *core.Ctx, in *struct {
	InsightSource, DataType string
	Dimensions              map[string]string
	StartTime, EndTime      *core.Time
	MaxResults              *int
	NextToken               string
}) (any, error) {
	if in.DataType != "InsightsEvents" {
		return nil, validation("1 validation error detected: Value at 'dataType' failed to satisfy constraint: Member must satisfy enum value set: [InsightsEvents]")
	}
	for _, k := range core.SortedKeys(in.Dimensions) {
		if !slices.Contains([]string{"EventName", "EventSource", "EventId"}, k) {
			return nil, validation("1 validation error detected: Value at 'dimensions' failed to satisfy constraint: Map keys must satisfy constraint: [Member must satisfy enum value set: [EventName, EventSource, EventId]]")
		}
	}
	s.mu.Lock()
	ok := s.trailExists(in.InsightSource)
	s.mu.Unlock()
	if !ok {
		return nil, validation("The Insight source %s is not a valid trail ARN.", in.InsightSource)
	}
	if in.StartTime != nil && in.EndTime != nil && time.Time(*in.StartTime).After(time.Time(*in.EndTime)) {
		return nil, validation("The start time must be before the end time.")
	}
	// pogi detects no anomalies, so there are no Insights events.
	return map[string]any{"Events": []any{}}, nil
}

func (s *Service) listInsightsMetricData(c *core.Ctx, in *struct {
	EventSource, EventName, InsightType, ErrorCode, TrailName string
	StartTime, EndTime                                        *core.Time
	Period                                                    *int
	DataType                                                  string
	MaxResults                                                *int
	NextToken                                                 string
}) (any, error) {
	if !eventSource.MatchString(in.EventSource) {
		return nil, validation("1 validation error detected: Value at 'eventSource' failed to satisfy constraint: Member must satisfy regular expression pattern: ^[a-z0-9_-]+\\.amazonaws\\.com$")
	}
	param := func(format string, a ...any) error { return invalid("InvalidParameterException", format, a...) }
	switch {
	case in.InsightType == "ApiErrorRateInsight" && in.ErrorCode == "":
		return nil, param("ErrorCode must be provided with the InsightType ApiErrorRateInsight.")
	case in.InsightType == "ApiCallRateInsight" && in.ErrorCode != "":
		return nil, param("ErrorCode must be empty with the InsightType ApiCallRateInsight.")
	}
	out := map[string]any{"EventSource": in.EventSource, "EventName": in.EventName, "InsightType": in.InsightType}
	if in.ErrorCode != "" {
		out["ErrorCode"] = in.ErrorCode
	}
	if in.TrailName != "" {
		r, err := parseTrailRef(c, in.TrailName)
		if err != nil {
			return nil, err
		}
		s.mu.Lock()
		t := s.st.Trails[key(r.account, r.region, r.name)]
		s.mu.Unlock()
		if t == nil {
			return nil, param("The TrailName %s is not a valid trail name or ARN.", in.TrailName)
		}
		out["TrailARN"] = t.TrailARN
	}
	period := 60
	if in.Period != nil {
		period = *in.Period
	}
	if !slices.Contains([]int{60, 300, 3600}, period) {
		return nil, param("Period must be 60, 300 or 3600 seconds.")
	}
	end := time.Now().Truncate(time.Second)
	if in.EndTime != nil {
		end = time.Time(*in.EndTime)
	}
	start := end.Add(-time.Hour)
	if in.StartTime != nil {
		start = time.Time(*in.StartTime)
	}
	if start.Before(time.Now().AddDate(0, 0, -90)) {
		return nil, param("The start time cannot be greater than 90 days in the past.")
	}
	if start.After(end) {
		return nil, param("The start time must be before the end time.")
	}
	offset := 0
	if in.NextToken != "" {
		raw, err := base64.RawURLEncoding.DecodeString(in.NextToken)
		n, perr := strconv.Atoi(string(raw))
		if err != nil || perr != nil || n < 0 {
			return nil, param("NextToken could not be deserialized: %s", in.NextToken)
		}
		offset = n
	}
	stamps, values := []core.Time{}, []float64{}
	if in.DataType == "FillWithZeros" { // pogi sees no anomalies, so only FillWithZeros has points (NonZeroData is the default)
		n := int(end.Sub(start) / (time.Duration(period) * time.Second))
		limit := 1000
		if in.MaxResults != nil && *in.MaxResults > 0 {
			limit = min(*in.MaxResults, 1000)
		}
		last := min(n, offset+limit)
		for k := offset; k < last; k++ {
			stamps = append(stamps, core.Time(start.Add(time.Duration(k*period)*time.Second)))
			values = append(values, 0)
		}
		if last < n {
			out["NextToken"] = base64.RawURLEncoding.EncodeToString([]byte(strconv.Itoa(last)))
		}
	}
	out["Timestamps"], out["Values"] = stamps, values
	return out, nil
}

// ---- resource policies ----

var arnChars = regexp.MustCompile(`^[a-zA-Z0-9._/\-:]+$`)

// policyTarget checks a resource ARN for the resource policy operations and returns its kind; lock held.
func (s *Service) policyTarget(arn string) error {
	if !arnChars.MatchString(arn) {
		return validation("1 validation error detected: Value at 'resourceArn' failed to satisfy constraint: Member must satisfy regular expression pattern: ^[a-zA-Z0-9._/\\-:]+$")
	}
	svc, _, _, res, ok := core.ParseARN(arn)
	kind, id, _ := strings.Cut(res, "/")
	if !ok || svc != "cloudtrail" || id == "" {
		return invalid("ResourceARNNotValidException", "The format of the resource ARN %s is not valid.", arn)
	}
	switch kind {
	case "eventdatastore":
		if s.st.Stores[arn] == nil {
			return invalid("ResourceNotFoundException", "The event data store %s was not found.", arn)
		}
	case "channel":
		if s.st.Channels[arn] == nil {
			return invalid("ResourceNotFoundException", "The channel %s was not found.", arn)
		}
	case "dashboard": // pogi has no dashboards
		return invalid("ResourceNotFoundException", "The dashboard was not found.")
	case "trail":
		return invalid("ResourceTypeNotSupportedException", "Resource policies are not supported for the resource: trail.")
	default:
		return invalid("ResourceARNNotValidException", "The format of the resource ARN %s is not valid.", arn)
	}
	return nil
}

func (s *Service) putResourcePolicy(c *core.Ctx, in *struct{ ResourceArn, ResourcePolicy string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.policyTarget(in.ResourceArn); err != nil {
		return nil, err
	}
	var doc struct{ Statement json.RawMessage }
	if json.Unmarshal([]byte(in.ResourcePolicy), &doc) != nil || len(doc.Statement) == 0 {
		return nil, invalid("ResourcePolicyNotValidException", "The resource policy is not valid.")
	}
	s.st.Policies[in.ResourceArn] = in.ResourcePolicy
	return map[string]any{"ResourceArn": in.ResourceArn, "ResourcePolicy": in.ResourcePolicy}, nil
}

func (s *Service) getResourcePolicy(c *core.Ctx, in *struct{ ResourceArn string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.policyTarget(in.ResourceArn); err != nil {
		return nil, err
	}
	p, ok := s.st.Policies[in.ResourceArn]
	if !ok {
		return nil, invalid("ResourcePolicyNotFoundException", "Resource policy not found for %s.", in.ResourceArn)
	}
	return map[string]any{"ResourceArn": in.ResourceArn, "ResourcePolicy": p}, nil
}

func (s *Service) deleteResourcePolicy(c *core.Ctx, in *struct{ ResourceArn string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.policyTarget(in.ResourceArn); err != nil {
		return nil, err
	}
	if _, ok := s.st.Policies[in.ResourceArn]; !ok {
		return nil, invalid("ResourcePolicyNotFoundException", "Resource policy not found for %s.", in.ResourceArn)
	}
	delete(s.st.Policies, in.ResourceArn)
	return nil, nil
}

// ---- event configuration ----

// EventConfig is the event size, context keys and aggregation of a trail or event data store.
type EventConfig struct {
	MaxEventSize              string          `json:",omitempty"`
	ContextKeySelectors       json.RawMessage `json:",omitempty"`
	AggregationConfigurations json.RawMessage `json:",omitempty"`
}

type configInput struct {
	TrailName, EventDataStore string
	MaxEventSize              string
	ContextKeySelectors       json.RawMessage
	AggregationConfigurations json.RawMessage
}

// configTarget finds the trail or event data store of an event configuration call; lock held.
func (s *Service) configTarget(c *core.Ctx, in *configInput) (arn, member string, err error) {
	if in.TrailName != "" == (in.EventDataStore != "") {
		return "", "", invalid("InvalidParameterCombinationException", "You must specify either a trail or an event data store.")
	}
	if in.EventDataStore != "" {
		st, err := s.store(c, in.EventDataStore)
		if err != nil {
			return "", "", invalid("EventDataStoreNotFoundException", "The event data store %s was not found.", in.EventDataStore)
		}
		return st.EventDataStoreArn, "EventDataStoreArn", nil
	}
	t, err := s.trail(c, in.TrailName, false)
	if err != nil {
		return "", "", err
	}
	return t.TrailARN, "TrailARN", nil
}

func (s *Service) getEventConfiguration(c *core.Ctx, in *configInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	arn, member, err := s.configTarget(c, in)
	if err != nil {
		return nil, err
	}
	cfg := s.st.Configs[arn]
	if cfg == nil {
		cfg = &EventConfig{MaxEventSize: "Standard", ContextKeySelectors: json.RawMessage(`[]`)}
	}
	return map[string]any{member: arn, "MaxEventSize": cfg.MaxEventSize, "ContextKeySelectors": cfg.ContextKeySelectors,
		"AggregationConfigurations": cfg.AggregationConfigurations}, nil
}

func (s *Service) putEventConfiguration(c *core.Ctx, in *configInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	// a store needs the size and the context keys together; a trail takes aggregation
	if in.EventDataStore != "" && (in.MaxEventSize == "") != (in.ContextKeySelectors == nil) {
		return nil, validation("You must specify the maximum event size and context key selectors.")
	}
	arn, member, err := s.configTarget(c, in)
	if err != nil {
		return nil, err
	}
	cfg := s.st.Configs[arn]
	if cfg == nil {
		cfg = &EventConfig{MaxEventSize: "Standard", ContextKeySelectors: json.RawMessage(`[]`)}
	}
	if in.MaxEventSize != "" {
		cfg.MaxEventSize, cfg.ContextKeySelectors = in.MaxEventSize, in.ContextKeySelectors
	}
	if in.AggregationConfigurations != nil {
		cfg.AggregationConfigurations = in.AggregationConfigurations
	}
	s.st.Configs[arn] = cfg
	return map[string]any{member: arn, "MaxEventSize": cfg.MaxEventSize, "ContextKeySelectors": cfg.ContextKeySelectors,
		"AggregationConfigurations": cfg.AggregationConfigurations}, nil
}

// ---- channels ----

// Destination is where a channel delivers events.
type Destination struct{ Type, Location string }

// Channel is a CloudTrail channel for events from outside AWS or from AWS services.
type Channel struct {
	ChannelArn   string
	Name         string
	Source       string
	Destinations []Destination
}

var (
	channelARN = regexp.MustCompile(`^arn:aws[a-z-]*:cloudtrail:[a-z0-9-]+:\d{12}:channel/[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	locationOK = regexp.MustCompile(`^[a-zA-Z0-9._/\-:*]+$`)
)

// channel finds a channel by ARN; lock held.
func (s *Service) channel(ref string) (*Channel, error) {
	if !channelARN.MatchString(ref) {
		return nil, invalid("ChannelARNInvalidException", "The format of the channel ARN %s is not valid.", ref)
	}
	if ch := s.st.Channels[ref]; ch != nil {
		return ch, nil
	}
	return nil, invalid("ChannelNotFoundException", "The channel %s was not found.", ref)
}

type channelInput struct {
	Channel, Name, Source string
	Destinations          []Destination
	Tags                  []Tag
}

// destinations checks a channel's destinations; lock held.
func (s *Service) destinations(c *core.Ctx, ds []Destination) error {
	for i, d := range ds {
		if !locationOK.MatchString(d.Location) {
			return validation("1 validation error detected: Value at 'destinations.%d.member.location' failed to satisfy constraint: Member must satisfy regular expression pattern: ^[a-zA-Z0-9._/\\-:*]+$", i+1)
		}
		if d.Type == "EVENT_DATA_STORE" {
			if _, err := s.store(c, d.Location); err != nil {
				return invalid("EventDataStoreNotFoundException", "The event data store %s was not found.", d.Location)
			}
		}
	}
	return nil
}

func (s *Service) createChannel(c *core.Ctx, in *channelInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.destinations(c, in.Destinations); err != nil {
		return nil, err
	}
	for _, ch := range s.st.Channels {
		if ch.Name == in.Name && strings.Contains(ch.ChannelArn, ":"+c.Account+":") {
			return nil, invalid("ChannelAlreadyExistsException", "Channel %s already exists.", in.Name)
		}
	}
	ch := &Channel{ChannelArn: c.ARN("cloudtrail", "channel/"+core.UUID()), Name: in.Name, Source: in.Source, Destinations: in.Destinations}
	s.st.Channels[ch.ChannelArn] = ch
	if len(in.Tags) > 0 {
		s.st.Tags[ch.ChannelArn] = in.Tags
	}
	return map[string]any{"ChannelArn": ch.ChannelArn, "Name": ch.Name, "Source": ch.Source, "Destinations": ch.Destinations, "Tags": in.Tags}, nil
}

func (s *Service) getChannel(c *core.Ctx, in *channelInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ch, err := s.channel(in.Channel)
	if err != nil {
		return nil, err
	}
	return map[string]any{"ChannelArn": ch.ChannelArn, "Name": ch.Name, "Source": ch.Source, "Destinations": ch.Destinations,
		"IngestionStatus": map[string]any{}}, nil
}

func (s *Service) listChannels(c *core.Ctx, _ *struct {
	MaxResults *int
	NextToken  string
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	list := []map[string]string{}
	for _, arn := range core.SortedKeys(s.st.Channels) {
		if ch := s.st.Channels[arn]; strings.Contains(arn, ":"+c.Account+":") {
			list = append(list, map[string]string{"ChannelArn": ch.ChannelArn, "Name": ch.Name})
		}
	}
	return map[string]any{"Channels": list}, nil
}

func (s *Service) updateChannel(c *core.Ctx, in *channelInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ch, err := s.channel(in.Channel)
	if err != nil {
		return nil, err
	}
	if err := s.destinations(c, in.Destinations); err != nil {
		return nil, err
	}
	if in.Name != "" {
		ch.Name = in.Name
	}
	if in.Destinations != nil {
		ch.Destinations = in.Destinations
	}
	return map[string]any{"ChannelArn": ch.ChannelArn, "Name": ch.Name, "Source": ch.Source, "Destinations": ch.Destinations}, nil
}

func (s *Service) deleteChannel(c *core.Ctx, in *channelInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ch, err := s.channel(in.Channel)
	if err != nil {
		return nil, err
	}
	delete(s.st.Channels, ch.ChannelArn)
	delete(s.st.Tags, ch.ChannelArn)
	delete(s.st.Policies, ch.ChannelArn)
	return nil, nil
}
