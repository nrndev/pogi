package kinesis

import (
	"cmp"
	"encoding/base64"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// Channel delivers a stream's records to S3 or S3 Tables. pogi keeps the
// channel's configuration and state; it does not deliver the records.
type Channel struct {
	Name     string            `json:"name"`
	ID       string            `json:"id"`
	Account  string            `json:"account"`
	Region   string            `json:"region"`
	Created  time.Time         `json:"created"`
	Role     string            `json:"role"`
	Streams  []map[string]any  `json:"streams"`
	S3       map[string]any    `json:"s3,omitempty"`
	S3Tables map[string]any    `json:"s3Tables,omitempty"`
	Encrypt  map[string]any    `json:"encrypt,omitempty"`
	Logging  map[string]any    `json:"logging"`
	Tags     map[string]string `json:"tags,omitempty"`
}

func (ch *Channel) arn() string { return core.ARN("kinesis", ch.Region, ch.Account, "channel/"+ch.ID) }

func (ch *Channel) kind() string {
	if ch.S3 != nil {
		return "S3"
	}
	return "S3_TABLES"
}

// description is the ChannelDescription AWS returns.
func (ch *Channel) description() map[string]any {
	d := map[string]any{"ChannelName": ch.Name, "ChannelARN": ch.arn(), "ChannelId": ch.ID, "ChannelStatus": "ACTIVE",
		"ChannelCreationTimestamp": core.Unix(ch.Created), "ServiceExecutionRoleARN": ch.Role,
		"StreamConfigurationList": ch.Streams, "LoggingConfiguration": ch.Logging}
	if ch.S3 != nil {
		d["S3DestinationConfiguration"] = ch.S3
	}
	if ch.S3Tables != nil {
		d["S3TablesDestinationConfiguration"] = ch.S3Tables
	}
	if ch.Encrypt != nil {
		d["EncryptionConfiguration"] = ch.Encrypt
	}
	return d
}

func (ch *Channel) summary() map[string]any {
	ids := []map[string]any{}
	for _, sc := range ch.Streams {
		ids = append(ids, map[string]any{"StreamARN": sc["StreamARN"], "StreamCreationTimestamp": sc["StreamCreationTimestamp"]})
	}
	return map[string]any{"ChannelName": ch.Name, "ChannelARN": ch.arn(), "ChannelId": ch.ID, "ChannelStatus": "ACTIVE",
		"ChannelCreationTimestamp": core.Unix(ch.Created), "ChannelDestinationType": ch.kind(), "Streams": ids}
}

const channelLimit = 100

var (
	channelARNRe = regexp.MustCompile(`^arn:aws.*:kinesis:.*:\d{12}:channel/\S+$`)
	roleARNRe    = regexp.MustCompile(`^arn:aws[-a-z0-9]*:iam::\d{12}:role/.+$`)
)

const channelARNPat = `arn:aws.*:kinesis:.*:\d{12}:channel/\S+`

// channelCount counts the channels reading from a stream; lock held.
func (s *Service) channelCount(st *Stream) int {
	n := 0
	for _, ch := range s.st.Channels {
		for _, sc := range ch.Streams {
			if sc["StreamARN"] == st.arn() {
				n++
			}
		}
	}
	return n
}

// channelByARN checks a ChannelARN and finds its channel; lock held.
func (s *Service) channelByARN(c *core.Ctx, arn string) (*Channel, error) {
	switch {
	case len(arn) > 2048:
		return nil, validation("1 validation error detected: Value at 'channelARN' failed to satisfy constraint: Member must have length less than or equal to 2048")
	case !channelARNRe.MatchString(arn):
		return nil, validation("1 validation error detected: Value at 'channelARN' failed to satisfy constraint: Member must satisfy regular expression pattern: %s", channelARNPat)
	}
	_, region, acct, res, ok := core.ParseARN(arn)
	id := strings.TrimPrefix(res, "channel/")
	if !ok || strings.Contains(id, "/") {
		return nil, validation("The format of the channel ARN is invalid.")
	}
	for _, ch := range s.st.Channels {
		if ch.ID == id && ch.Account == acct && ch.Region == region {
			return ch, nil
		}
	}
	return nil, core.Errorf(400, "ResourceNotFoundException", "Channel %s under account %s not found.", id, acct)
}

type channelIn struct {
	ChannelName                      string
	ServiceExecutionRoleARN          string
	StreamConfigurationList          []map[string]any
	S3DestinationConfiguration       map[string]any
	S3TablesDestinationConfiguration map[string]any
	EncryptionConfiguration          map[string]any
	Tags                             map[string]string
	LoggingConfiguration             map[string]any
}

// dlqError checks a destination's dead-letter prefix length.
func dlqError(field string, dest map[string]any) error {
	dlq, _ := dest["DeadLetterQueueS3Configuration"].(map[string]any)
	if p, _ := dlq["ErrorOutputPrefix"].(string); len(p) > 512 {
		return validation("1 validation error detected: Value at '%s.deadLetterQueueS3Configuration.errorOutputPrefix' failed to satisfy constraint: Member must have length less than or equal to 512", field)
	}
	return nil
}

func (s *Service) createChannel(c *core.Ctx, in *channelIn) (any, error) {
	if len(in.ChannelName) < 1 || len(in.ChannelName) > 128 || !streamName.MatchString(in.ChannelName) {
		return nil, validation("1 validation error detected: Value at 'channelName' failed to satisfy constraint: Member must satisfy regular expression pattern: %s", namePat)
	}
	if !roleARNRe.MatchString(in.ServiceExecutionRoleARN) {
		return nil, validation("1 validation error detected: Value at 'serviceExecutionRoleARN' failed to satisfy constraint: Member must satisfy regular expression pattern: arn:aws[-a-z0-9]*:iam::\\d{12}:role/.+")
	}
	if len(in.StreamConfigurationList) < 1 {
		return nil, validation("1 validation error detected: Value at 'streamConfigurationList' failed to satisfy constraint: Member must have length greater than or equal to 1")
	}
	if (in.S3DestinationConfiguration == nil) == (in.S3TablesDestinationConfiguration == nil) {
		return nil, validation("Exactly one of S3DestinationConfiguration or S3TablesDestinationConfiguration is required.")
	}
	if in.S3DestinationConfiguration != nil {
		if len(in.StreamConfigurationList) != 1 {
			return nil, validation("StreamConfigurationList should contain exactly 1 stream.")
		}
		if err := dlqError("s3DestinationConfiguration", in.S3DestinationConfiguration); err != nil {
			return nil, err
		}
	} else {
		if l, _ := in.S3TablesDestinationConfiguration["S3TablesConfigurationList"].([]any); len(l) != 1 {
			return nil, validation("S3TablesConfigurationList should contain exactly 1 table configuration.")
		}
		if err := dlqError("s3TablesDestinationConfiguration", in.S3TablesDestinationConfiguration); err != nil {
			return nil, err
		}
	}
	if len(in.Tags) > maxTags {
		return nil, invalid("Failed to add tags to channel because a given resource cannot have more than %d tags associated with it.", maxTags)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, ch := range s.st.Channels {
		if ch.Name == in.ChannelName && ch.Account == c.Account && ch.Region == c.Region {
			return nil, core.Errorf(400, "ResourceInUseException", "Channel %s under account %s already exists.", in.ChannelName, c.Account)
		}
	}
	streams := []map[string]any{}
	for _, sc := range in.StreamConfigurationList {
		arn, _ := sc["StreamARN"].(string)
		st, err := s.stream(c, ref{StreamARN: arn})
		if err != nil {
			return nil, err
		}
		if in.S3DestinationConfiguration != nil {
			for _, o := range s.st.Channels {
				if o.S3 != nil && o.Streams[0]["StreamARN"] == st.arn() {
					return nil, core.Errorf(400, "LimitExceededException", "This request exceeds the limit on the number of channels with destination type S3 that can be associated with stream %s. Limit: 1.", st.arn())
				}
			}
		}
		streams = append(streams, map[string]any{"StreamARN": st.arn(), "StreamCreationTimestamp": core.Unix(st.Created), "RecordConfiguration": sc["RecordConfiguration"]})
	}
	n := 0
	for _, ch := range s.st.Channels {
		if ch.Account == c.Account && ch.Region == c.Region {
			n++
		}
	}
	if n >= channelLimit {
		return nil, core.Errorf(400, "LimitExceededException", "This request would exceed the channel limit for the account %s in %s. Limit: %d.", c.Account, c.Region, channelLimit)
	}
	ch := &Channel{Name: in.ChannelName, ID: strings.ReplaceAll(core.UUID(), "-", ""), Account: c.Account, Region: c.Region, Created: time.Now().UTC(),
		Role: in.ServiceExecutionRoleARN, Streams: streams, S3: withDefaults(in.S3DestinationConfiguration), S3Tables: withDefaults(in.S3TablesDestinationConfiguration),
		Encrypt: in.EncryptionConfiguration, Tags: in.Tags, Logging: in.LoggingConfiguration}
	if ch.Logging == nil {
		ch.Logging = map[string]any{"CloudWatchLogs": map[string]any{"Enabled": false}}
	}
	if s.st.Channels == nil {
		s.st.Channels = map[string]*Channel{}
	}
	s.st.Channels[key(c.Account, c.Region, ch.ID)] = ch
	return map[string]any{"ChannelDescription": ch.description()}, nil
}

// withDefaults fills the destination members AWS always reports.
func withDefaults(d map[string]any) map[string]any {
	if d == nil {
		return nil
	}
	if _, ok := d["DataFreshnessInSeconds"]; !ok {
		d["DataFreshnessInSeconds"] = 300
	}
	return d
}

func (s *Service) describeChannel(c *core.Ctx, in *struct{ ChannelARN string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ch, err := s.channelByARN(c, in.ChannelARN)
	if err != nil {
		return nil, err
	}
	return map[string]any{"ChannelDescription": ch.description()}, nil
}

func (s *Service) updateChannel(c *core.Ctx, in *struct {
	ChannelARN                       string
	S3DestinationConfiguration       map[string]any
	S3TablesDestinationConfiguration map[string]any
	LoggingConfiguration             map[string]any
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ch, err := s.channelByARN(c, in.ChannelARN)
	if err != nil {
		return nil, err
	}
	if in.S3DestinationConfiguration != nil && in.S3TablesDestinationConfiguration != nil {
		return nil, validation("Exactly one of S3DestinationConfiguration or S3TablesDestinationConfiguration is required.")
	}
	if in.S3DestinationConfiguration != nil && ch.S3 == nil || in.S3TablesDestinationConfiguration != nil && ch.S3Tables == nil {
		return nil, validation("The destination type of the update does not match the channel's destination type.")
	}
	for dest, upd := range map[*map[string]any]map[string]any{&ch.S3: in.S3DestinationConfiguration, &ch.S3Tables: in.S3TablesDestinationConfiguration} {
		if upd != nil {
			(*dest)["DataFreshnessInSeconds"] = upd["DataFreshnessInSeconds"]
		}
	}
	if in.LoggingConfiguration != nil {
		ch.Logging = in.LoggingConfiguration
	}
	return map[string]any{"ChannelDescription": ch.description()}, nil
}

func (s *Service) deleteChannel(c *core.Ctx, in *struct{ ChannelARN string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ch, err := s.channelByARN(c, in.ChannelARN)
	if err != nil {
		return nil, err
	}
	delete(s.st.Channels, key(ch.Account, ch.Region, ch.ID))
	return nil, nil
}

func (s *Service) listChannels(c *core.Ctx, in *struct {
	StreamFilter []map[string]any
	MaxResults   int
	NextToken    string
}) (any, error) {
	if in.StreamFilter != nil && len(in.StreamFilter) < 1 {
		return nil, validation("1 validation error detected: Value at 'streamFilter' failed to satisfy constraint: Member must have length greater than or equal to 1")
	}
	if len(in.StreamFilter) > 1 {
		return nil, validation("StreamFilter must contain at most one element.")
	}
	if in.MaxResults != 0 {
		if err := rangeError("maxResults", in.MaxResults, 1, 10000); err != nil {
			return nil, err
		}
	}
	after := ""
	if in.NextToken != "" {
		b, err := base64.StdEncoding.DecodeString(in.NextToken)
		if err != nil || len(b) == 0 {
			return nil, validation("Invalid NextToken.")
		}
		after = string(b)
	}
	want := ""
	if len(in.StreamFilter) == 1 {
		want, _ = in.StreamFilter[0]["StreamARN"].(string)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var mine []*Channel
	for _, k := range core.SortedKeys(s.st.Channels) {
		ch := s.st.Channels[k]
		if ch.Account != c.Account || ch.Region != c.Region {
			continue
		}
		if want != "" && !slices.ContainsFunc(ch.Streams, func(sc map[string]any) bool { return sc["StreamARN"] == want }) {
			continue
		}
		mine = append(mine, ch)
	}
	got, more := page(mine, func(ch *Channel) string { return ch.ID }, after, cmp.Or(in.MaxResults, 10000))
	sums := []map[string]any{}
	for _, ch := range got {
		sums = append(sums, ch.summary())
	}
	out := map[string]any{"ChannelSummaries": sums}
	if more {
		out["NextToken"] = base64.StdEncoding.EncodeToString([]byte(got[len(got)-1].ID))
	}
	return out, nil
}
