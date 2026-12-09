// Package kinesis emulates Amazon Kinesis Data Streams over JSON 1.1: streams
// and shards, records routed by the MD5 of their partition key, sequence
// numbers, shard iterators, retention, resharding, consumers with
// SubscribeToShard event streams, tags and resource policies. Every operation accepts StreamName or StreamARN.
//
// The Java SDK (and so the KCL) talks legacy CBOR (application/x-amz-cbor-1.1)
// to Kinesis by default; core.RPC decodes it. If a Java client misreads a
// response, disable CBOR: -Daws.cborEnabled=false (SDK v2).
package kinesis

import (
	"cmp"
	"crypto/md5"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"math/big"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/nrndev/pogi/internal/core"
)

// Service is the Kinesis Data Streams emulator.
type Service struct {
	hub *core.Hub
	rpc *core.RPC
	mu  sync.Mutex
	st  state

	subs map[string][]*sub // open SubscribeToShard streams by consumer and shard
}

type state struct {
	Streams  map[string]*Stream     `json:"streams"`            // account/region/name
	Channels map[string]*Channel    `json:"channels,omitempty"` // account/region/name
	Billing  map[string]*commitment `json:"billing,omitempty"`  // account/region
	Seq      uint64                 `json:"seq"`                // last sequence number issued, shared by all shards
}

// Stream is one data stream.
type Stream struct {
	Name      string            `json:"name"`
	Account   string            `json:"account"`
	Region    string            `json:"region"`
	Created   time.Time         `json:"created"`
	Mode      string            `json:"mode"`      // PROVISIONED | ON_DEMAND
	Retention int               `json:"retention"` // hours
	Shards    []*Shard          `json:"shards"`
	NextShard int               `json:"nextShard"`
	Metrics   []string          `json:"metrics,omitempty"` // enhanced shard-level metrics
	KeyID     string            `json:"keyId,omitempty"`   // KMS key while encrypted
	Tags      map[string]string `json:"tags,omitempty"`
	Policy    string            `json:"policy,omitempty"`
	Consumers []*Consumer       `json:"consumers,omitempty"`
	MaxKiB    int               `json:"maxKiB,omitempty"`   // max record size; 0 means 1024
	Strategy  string            `json:"strategy,omitempty"` // on-demand record distribution
	Warm      int               `json:"warm,omitempty"`     // warm throughput, MiB/s
	Switches  []time.Time       `json:"switches,omitempty"` // recent capacity mode changes
	BusyTill  time.Time         `json:"-"`                  // CREATING or UPDATING until then
	Busy      string            `json:"-"`
	rr        int               // next shard for the AUTO record distribution strategy
}

// Shard owns an inclusive hash key range; resharding closes it (EndSeq set).
type Shard struct {
	ID       string    `json:"id"`
	Parent   string    `json:"parent,omitempty"`
	Adjacent string    `json:"adjacent,omitempty"`
	Start    string    `json:"start"` // decimal hash keys
	End      string    `json:"end"`
	StartSeq string    `json:"startSeq"`
	EndSeq   string    `json:"endSeq,omitempty"`
	Created  time.Time `json:"created"`
	Closed   time.Time `json:"closed,omitzero"`
	Records  []*Record `json:"records,omitempty"`
	lim      limits
}

// Record is one stored record.
type Record struct {
	Seq  string    `json:"seq"`
	Key  string    `json:"key"`
	Data []byte    `json:"data"`
	At   time.Time `json:"at"`
	Enc  bool      `json:"enc,omitempty"` // the stream was encrypted when it was written
}

// Consumer is a registered enhanced fan-out consumer.
type Consumer struct {
	Name    string            `json:"name"`
	ARN     string            `json:"arn"`
	Created time.Time         `json:"created"`
	Tags    map[string]string `json:"tags,omitempty"`
	Policy  string            `json:"policy,omitempty"`
}

const shardLimit = 500 // per account and region, as in us-east-1

// New creates the Kinesis service.
func New(hub *core.Hub) *Service {
	s := &Service{hub: hub}
	s.Reset()
	s.rpc = &core.RPC{JSONVersion: "1.1", Ops: map[string]core.Handler{
		"CreateStream":                           core.H(s.createStream),
		"DescribeStream":                         core.H(s.describeStream),
		"DescribeStreamSummary":                  core.H(s.describeStreamSummary),
		"ListStreams":                            core.H(s.listStreams),
		"DeleteStream":                           core.H(s.deleteStream),
		"PutRecord":                              core.H(s.putRecord),
		"PutRecords":                             core.H(s.putRecords),
		"GetShardIterator":                       core.H(s.getShardIterator),
		"GetRecords":                             core.H(s.getRecords),
		"ListShards":                             core.H(s.listShards),
		"UpdateShardCount":                       core.H(s.updateShardCount),
		"CreateChannel":                          core.H(s.createChannel),
		"DescribeChannel":                        core.H(s.describeChannel),
		"UpdateChannel":                          core.H(s.updateChannel),
		"DeleteChannel":                          core.H(s.deleteChannel),
		"ListChannels":                           core.H(s.listChannels),
		"DescribeAccountSettings":                core.H(s.describeAccountSettings),
		"UpdateAccountSettings":                  core.H(s.updateAccountSettings),
		"UpdateMaxRecordSize":                    core.H(s.updateMaxRecordSize),
		"UpdateStreamRecordDistributionStrategy": core.H(s.updateStrategy),
		"UpdateStreamWarmThroughput":             core.H(s.updateWarmThroughput),
		"SplitShard":                             core.H(s.splitShard),
		"MergeShards":                            core.H(s.mergeShards),
		"UpdateStreamMode":                       core.H(s.updateStreamMode),
		"IncreaseStreamRetentionPeriod":          core.H(s.retention),
		"DecreaseStreamRetentionPeriod":          core.H(s.retention),
		"EnableEnhancedMonitoring":               core.H(s.monitoring),
		"DisableEnhancedMonitoring":              core.H(s.monitoring),
		"StartStreamEncryption":                  core.H(s.encryption),
		"StopStreamEncryption":                   core.H(s.encryption),
		"AddTagsToStream":                        core.H(s.tags),
		"RemoveTagsFromStream":                   core.H(s.tags),
		"ListTagsForStream":                      core.H(s.tags),
		"TagResource":                            core.H(s.tags),
		"UntagResource":                          core.H(s.tags),
		"ListTagsForResource":                    core.H(s.tags),
		"RegisterStreamConsumer":                 core.H(s.registerConsumer),
		"DescribeStreamConsumer":                 core.H(s.describeConsumer),
		"ListStreamConsumers":                    core.H(s.listConsumers),
		"DeregisterStreamConsumer":               core.H(s.deregisterConsumer),
		"PutResourcePolicy":                      core.H(s.policy),
		"GetResourcePolicy":                      core.H(s.policy),
		"DeleteResourcePolicy":                   core.H(s.policy),
		"DescribeLimits":                         core.H(s.describeLimits),
	}}
	if hub != nil {
		hub.OnDeliver("kinesis", s.deliver)
	}
	return s
}

func (s *Service) Info() core.Info {
	return core.Info{Name: "kinesis", Cloud: core.AWS, Title: "Kinesis Data Streams", Targets: []string{"Kinesis_20131202"}, Signing: []string{"kinesis"}, Protocol: "json"}
}

// ServeHTTP serves JSON and, through core.RPC, the Java SDK's legacy CBOR.
// SubscribeToShard answers with an event stream, which RPC cannot send.
func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if strings.HasSuffix(r.Header.Get("X-Amz-Target"), ".SubscribeToShard") {
		s.subscribe(w, r)
		return
	}
	s.rpc.ServeHTTP(w, r)
}

func (s *Service) Reset() {
	s.mu.Lock()
	s.st = state{Streams: map[string]*Stream{}}
	s.mu.Unlock()
}

func (s *Service) Save() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return json.Marshal(s.st)
}

func (s *Service) Load(b []byte) error {
	var st state
	if err := json.Unmarshal(b, &st); err != nil {
		return err
	}
	if st.Streams == nil {
		st.Streams = map[string]*Stream{}
	}
	s.mu.Lock()
	s.st = st
	s.mu.Unlock()
	return nil
}

// ---- helpers ----

func invalid(format string, a ...any) error {
	return core.Errorf(400, "InvalidArgumentException", format, a...)
}

func validation(format string, a ...any) error {
	return core.Errorf(400, "ValidationException", format, a...)
}

func key(account, region, name string) string { return account + "/" + region + "/" + name }

func (st *Stream) arn() string { return core.ARN("kinesis", st.Region, st.Account, "stream/"+st.Name) }

// A stream is ACTIVE as soon as it is created (AWS shows CREATING for a few
// seconds first; pogi skips that so scripts need not wait). After a reshard
// or a capacity mode change it is UPDATING for a moment, long enough that a
// second change sent right behind the first is refused, as in AWS.
const updateWindow = 500 * time.Millisecond

func (st *Stream) status() string {
	if time.Now().Before(st.BusyTill) {
		return st.Busy
	}
	return "ACTIVE"
}

func (st *Stream) busyFor(state string, d time.Duration) {
	st.Busy, st.BusyTill = state, time.Now().Add(d)
}

// ready refuses a change to a stream that is not ACTIVE.
func (st *Stream) ready() error {
	if state := st.status(); state != "ACTIVE" {
		return core.Errorf(400, "ResourceInUseException", "Stream %s under account %s not ACTIVE, instead in state %s", st.Name, st.Account, state)
	}
	return nil
}

func (st *Stream) encType() string {
	if st.KeyID != "" {
		return "KMS"
	}
	return "NONE"
}

func (st *Stream) open() []*Shard {
	var out []*Shard
	for _, sh := range st.Shards {
		if sh.EndSeq == "" {
			out = append(out, sh)
		}
	}
	return out
}

func (st *Stream) shard(id string) (*Shard, error) {
	for _, sh := range st.Shards {
		if sh.ID == id {
			return sh, nil
		}
	}
	return nil, core.Errorf(400, "ResourceNotFoundException", "Could not find shard %s in stream %s under account %s.", id, st.Name, st.Account)
}

// seqNum formats sequence numbers like AWS: 56 digits starting 4959. Fixed
// width keeps them ordered as strings.
func seqNum(n uint64) string { return fmt.Sprintf("4959%052d", n) }

// cmpSeq orders decimal sequence numbers; "" sorts first.
func cmpSeq(a, b string) int { return cmp.Or(cmp.Compare(len(a), len(b)), strings.Compare(a, b)) }

// page keeps the sorted items whose id is after `after`, at most limit (0: all),
// and reports whether more remain.
func page[T any](items []T, id func(T) string, after string, limit int) ([]T, bool) {
	out := []T{}
	for _, it := range items {
		if id(it) <= after {
			continue
		}
		if limit > 0 && len(out) == limit {
			return out, true
		}
		out = append(out, it)
	}
	return out, false
}

type ref struct {
	StreamName *string
	StreamARN  string
}

const (
	namePat = "[a-zA-Z0-9_.-]+"
	arnPat  = `arn:aws.*:kinesis:.*:\d{12}:stream/\S+`
)

var streamARNRe = regexp.MustCompile(`^arn:aws.*:kinesis:.*:\d{12}:stream/\S+$`)

// nameErrors lists how a name breaks the 1 to max length and the name pattern, in AWS's order.
func nameErrors(field, v string, max int) []string {
	var errs []string
	if !streamName.MatchString(v) && len(v) <= max {
		errs = append(errs, fmt.Sprintf("Value '%s' at '%s' failed to satisfy constraint: Member must satisfy regular expression pattern: %s", v, field, namePat))
	}
	switch {
	case len(v) > max:
		errs = append(errs, fmt.Sprintf("Value '%s' at '%s' failed to satisfy constraint: Member must have length less than or equal to %d", v, field, max))
	case v == "":
		errs = append(errs, fmt.Sprintf("Value '%s' at '%s' failed to satisfy constraint: Member must have length greater than or equal to 1", v, field))
	}
	return errs
}

// invalidFields turns the collected field errors into one ValidationException (nil if none).
func invalidFields(errs ...string) error {
	switch len(errs) {
	case 0:
		return nil
	case 1:
		return validation("1 validation error detected: %s", errs[0])
	}
	return validation("%d validation errors detected: %s", len(errs), strings.Join(errs, "; "))
}

// stream resolves a StreamName (caller's account and region) or StreamARN; lock held.
func (s *Service) stream(c *core.Ctx, r ref) (*Stream, error) {
	account, region, name := c.Account, c.Region, ""
	if r.StreamName != nil {
		name = *r.StreamName
		if err := invalidFields(nameErrors("streamName", name, 128)...); err != nil {
			return nil, err
		}
	}
	if r.StreamARN != "" {
		_, rg, acct, res, ok := core.ParseARN(r.StreamARN)
		if !streamARNRe.MatchString(r.StreamARN) || !ok || !strings.HasPrefix(res, "stream/") {
			return nil, validation("1 validation error detected: Value '%s' at 'streamARN' failed to satisfy constraint: Member must satisfy regular expression pattern: %s", r.StreamARN, arnPat)
		}
		inferred := strings.TrimPrefix(res, "stream/")
		if r.StreamName != nil && name != inferred {
			return nil, invalid("Input stream name %s doesn't match the inferred name in stream arn %s", name, inferred)
		}
		account, region, name = acct, rg, inferred
	} else if r.StreamName == nil {
		return nil, invalid("Stream arn and stream name can't be empty at the same time")
	}
	if st := s.st.Streams[key(account, region, name)]; st != nil {
		return st, nil
	}
	return nil, core.Errorf(400, "ResourceNotFoundException", "Stream %s under account %s not found.", name, account)
}

// consumer finds a consumer by ARN, or by stream ARN and name; lock held.
func (s *Service) consumer(c *core.Ctx, streamARN, name, arn string) (*Stream, *Consumer, error) {
	if arn != "" {
		streamARN, _, _ = strings.Cut(arn, "/consumer/")
	}
	st, err := s.stream(c, ref{StreamARN: streamARN})
	if err != nil {
		return nil, nil, err
	}
	for _, con := range st.Consumers {
		if arn != "" && con.ARN == arn || arn == "" && con.Name == name {
			return st, con, nil
		}
	}
	if arn != "" {
		name = consumerName(arn)
	}
	return nil, nil, core.Errorf(400, "ResourceNotFoundException", "Consumer %s under stream: %s, account %s not found.", name, st.Name, st.Account)
}

// consumerName reads the name out of a consumer ARN (…/consumer/NAME:TIMESTAMP).
func consumerName(arn string) string {
	_, rest, _ := strings.Cut(arn, "/consumer/")
	name, _, _ := strings.Cut(rest, ":")
	return name
}

// resource resolves a stream or consumer ARN, or else the stream in r; lock held.
func (s *Service) resource(c *core.Ctx, r ref, arn string) (*Stream, *Consumer, error) {
	if strings.Contains(arn, "/consumer/") {
		return s.consumer(c, "", "", arn)
	}
	if arn != "" {
		r = ref{StreamARN: arn}
	}
	st, err := s.stream(c, r)
	return st, nil, err
}

// usage counts open shards and on-demand streams in an account and region; lock held.
func (s *Service) usage(account, region string) (open, onDemand int) {
	for _, st := range s.st.Streams {
		if st.Account == account && st.Region == region {
			open += len(st.open())
			if st.Mode == "ON_DEMAND" {
				onDemand++
			}
		}
	}
	return open, onDemand
}

// ---- shards and hash keys ----

var hashSpace = new(big.Int).Lsh(big.NewInt(1), 128)

// addShards opens n shards splitting the hash space evenly. Each new shard's
// parents are the replaced shards owning the two ends of its range; lock held.
// ponytail: a new shard spanning three old ones records only two parents (AWS
// reshards by split/merge chains); fine unless KCL ordering across reshards matters.
func (s *Service) addShards(st *Stream, n int, replaced []*Shard) {
	now := time.Now().UTC()
	bound := func(i int) *big.Int {
		return new(big.Int).Div(new(big.Int).Mul(hashSpace, big.NewInt(int64(i))), big.NewInt(int64(n)))
	}
	for i := range n {
		lo, hi := bound(i), bound(i+1)
		hi.Sub(hi, big.NewInt(1))
		sh := &Shard{ID: shardName(st.NextShard), Start: lo.String(), End: hi.String(), StartSeq: seqNum(s.st.Seq + 1), Created: now}
		st.NextShard++
		if p := owner(replaced, lo); p != nil {
			sh.Parent = p.ID
		}
		if a := owner(replaced, hi); a != nil && a.ID != sh.Parent {
			sh.Adjacent = a.ID
		}
		st.Shards = append(st.Shards, sh)
	}
}

// owner returns the shard whose hash key range holds h.
func owner(shards []*Shard, h *big.Int) *Shard {
	for _, sh := range shards {
		lo, _ := new(big.Int).SetString(sh.Start, 10)
		hi, _ := new(big.Int).SetString(sh.End, 10)
		if h.Cmp(lo) >= 0 && h.Cmp(hi) <= 0 {
			return sh
		}
	}
	return nil
}

var (
	hashKeyRe = regexp.MustCompile(`^(0|([1-9]\d{0,38}))$`)
	seqRe     = regexp.MustCompile(`^(0|([1-9]\d{0,128}))$`)
)

// hashKey validates a record and returns its 128-bit hash key: the explicit
// one, or the MD5 of the partition key read as a big-endian integer. prefix
// names the field path in errors ("records.2.member." inside PutRecords);
// maxData is the stream's record size limit.
func hashKey(prefix string, e putEntry, maxData int) (*big.Int, error) {
	var errs []string
	if e.Data == nil { // Data is required; an empty blob ("") decodes to a non-nil slice
		errs = append(errs, fmt.Sprintf("Value null at '%sdata' failed to satisfy constraint: Member must not be null", prefix))
	} else if len(e.Data) > maxData {
		errs = append(errs, fmt.Sprintf("Value at '%sdata' failed to satisfy constraint: Member must have length less than or equal to %d", prefix, maxData))
	}
	switch n := utf8.RuneCountInString(e.PartitionKey); {
	case n < 1:
		errs = append(errs, fmt.Sprintf("Value '%s' at '%spartitionKey' failed to satisfy constraint: Member must have length greater than or equal to 1", e.PartitionKey, prefix))
	case n > 256:
		errs = append(errs, fmt.Sprintf("Value '%s' at '%spartitionKey' failed to satisfy constraint: Member must have length less than or equal to 256", e.PartitionKey, prefix))
	}
	if e.ExplicitHashKey != "" && !hashKeyRe.MatchString(e.ExplicitHashKey) {
		errs = append(errs, fmt.Sprintf("Value '%s' at '%sexplicitHashKey' failed to satisfy constraint: Member must satisfy regular expression pattern: %s", e.ExplicitHashKey, prefix, hashKeyRe))
	}
	if e.SequenceNumberForOrdering != "" && !seqRe.MatchString(e.SequenceNumberForOrdering) {
		errs = append(errs, fmt.Sprintf("Value '%s' at '%ssequenceNumberForOrdering' failed to satisfy constraint: Member must satisfy regular expression pattern: %s", e.SequenceNumberForOrdering, prefix, seqRe))
	}
	if err := invalidFields(errs...); err != nil {
		return nil, err
	}
	if e.ExplicitHashKey == "" {
		sum := md5.Sum([]byte(e.PartitionKey))
		return new(big.Int).SetBytes(sum[:]), nil
	}
	h, _ := new(big.Int).SetString(e.ExplicitHashKey, 10)
	if h.Cmp(hashSpace) >= 0 {
		return nil, invalid("Invalid ExplicitHashKey. ExplicitHashKey must be in the range: [0, 2^128-1]. Specified value was %s", e.ExplicitHashKey)
	}
	return h, nil
}

// route sends a record to the next open shard in turn on a stream whose
// strategy is AUTO (the partition key is then ignored); else keeps its hash key.
func (st *Stream) route(e putEntry, h *big.Int) *big.Int {
	if st.Strategy != "AUTO" || e.ExplicitHashKey != "" {
		return h
	}
	open := st.open()
	st.rr++
	return mustInt(open[st.rr%len(open)].Start)
}

// store appends a validated record to the open shard owning h; lock held.
func (s *Service) store(st *Stream, h *big.Int, partitionKey string, data []byte) (*Shard, *Record) {
	sh := owner(st.open(), h)
	st.trim(sh)
	if data == nil {
		data = []byte{}
	}
	s.st.Seq++
	r := &Record{Seq: seqNum(s.st.Seq), Key: partitionKey, Data: data, At: time.Now().UTC(), Enc: st.KeyID != ""}
	sh.Records = append(sh.Records, r)
	return sh, r
}

// trim drops records older than the retention period; lock held.
func (st *Stream) trim(sh *Shard) {
	cut := time.Now().Add(-time.Duration(st.Retention) * time.Hour)
	i := sort.Search(len(sh.Records), func(i int) bool { return sh.Records[i].At.After(cut) })
	clear(sh.Records[:i])
	sh.Records = sh.Records[i:]
}

type hashRange struct{ StartingHashKey, EndingHashKey string }

type shardOut struct {
	ShardId               string
	ParentShardId         string `json:",omitempty"`
	AdjacentParentShardId string `json:",omitempty"`
	HashKeyRange          hashRange
	SequenceNumberRange   struct {
		StartingSequenceNumber string
		EndingSequenceNumber   string `json:",omitempty"`
	}
}

func outShards(shards []*Shard) []shardOut {
	out := []shardOut{}
	for _, sh := range shards {
		o := shardOut{ShardId: sh.ID, ParentShardId: sh.Parent, AdjacentParentShardId: sh.Adjacent, HashKeyRange: hashRange{sh.Start, sh.End}}
		o.SequenceNumberRange.StartingSequenceNumber, o.SequenceNumberRange.EndingSequenceNumber = sh.StartSeq, sh.EndSeq
		out = append(out, o)
	}
	return out
}

func shardID(sh *Shard) string { return sh.ID }

func shardName(n int) string { return fmt.Sprintf("shardId-%012d", n) }

// ---- streams ----

var streamName = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,128}$`)

type modeDetails struct{ StreamMode string }

const maxTags = 50

func tagLimit(arn, account string) error {
	return invalid("Failed to add tags to resource %s under account %s because a given resource cannot have more than %d tags associated with it.", arn, account, maxTags)
}

func (st *Stream) maxBytes() int { return cmp.Or(st.MaxKiB, 1024) * 1024 }

func rangeError(field string, v, lo, hi int) error {
	switch {
	case v < lo:
		return validation("1 validation error detected: Value '%d' at '%s' failed to satisfy constraint: Member must have value greater than or equal to %d", v, field, lo)
	case v > hi:
		return validation("1 validation error detected: Value '%d' at '%s' failed to satisfy constraint: Member must have value less than or equal to %d", v, field, hi)
	}
	return nil
}

func checkStrategy(v string) error {
	if v != "" && v != "AUTO" && v != "USER_PARTITION_KEY" {
		return validation("1 validation error detected: Value '%s' at 'recordDistributionStrategy' failed to satisfy constraint: Member must satisfy enum value set: [AUTO, USER_PARTITION_KEY]", v)
	}
	return nil
}

func (s *Service) createStream(c *core.Ctx, in *struct {
	StreamName                 string
	ShardCount                 *int
	StreamModeDetails          *modeDetails
	Tags                       map[string]string
	MaxRecordSizeInKiB         *int
	RecordDistributionStrategy string
}) (any, error) {
	if err := invalidFields(nameErrors("streamName", in.StreamName, 128)...); err != nil {
		return nil, err
	}
	mode := "PROVISIONED"
	if in.StreamModeDetails != nil {
		if mode = in.StreamModeDetails.StreamMode; mode != "PROVISIONED" && mode != "ON_DEMAND" {
			return nil, validation("1 validation error detected: Value '%s' at 'streamModeDetails.streamMode' failed to satisfy constraint: Member must satisfy enum value set: [ON_DEMAND, PROVISIONED]", mode)
		}
	}
	if err := checkStrategy(in.RecordDistributionStrategy); err != nil {
		return nil, err
	}
	if in.MaxRecordSizeInKiB != nil {
		if err := rangeError("maxRecordSizeInKiB", *in.MaxRecordSizeInKiB, 1024, 10240); err != nil {
			return nil, err
		}
	}
	n := 4 // on-demand streams start with four shards
	switch {
	case mode == "ON_DEMAND" && in.ShardCount != nil:
		return nil, invalid("ShardCount cannot be set while creating stream in On-Demand StreamMode")
	case mode == "PROVISIONED" && in.ShardCount == nil:
		return nil, invalid("ShardCount cannot be null when creating stream in PROVISIONED StreamMode")
	case mode == "PROVISIONED" && in.RecordDistributionStrategy != "":
		return nil, invalid("RecordDistributionStrategy can only be set for On-Demand streams")
	case mode == "PROVISIONED":
		n = *in.ShardCount
	}
	if n < 1 {
		return nil, validation("1 validation error detected: Value '%d' at 'shardCount' failed to satisfy constraint: Member must have value greater than or equal to 1", n)
	}
	arn := core.ARN("kinesis", c.Region, c.Account, "stream/"+in.StreamName)
	if len(in.Tags) > maxTags {
		return nil, tagLimit(arn, c.Account)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	k := key(c.Account, c.Region, in.StreamName)
	if s.st.Streams[k] != nil {
		return nil, core.Errorf(400, "ResourceInUseException", "Stream %s under account %s already exists.", in.StreamName, c.Account)
	}
	if open, _ := s.usage(c.Account, c.Region); open+n > shardLimit {
		return nil, core.Errorf(400, "LimitExceededException", "This request would exceed the shard limit for the account %s in %s. Current shard count for the account: %d. Limit: %d. Number of additional shards that would have resulted from this request: %d.", c.Account, c.Region, open, shardLimit, n)
	}
	st := &Stream{Name: in.StreamName, Account: c.Account, Region: c.Region, Created: time.Now().UTC(), Mode: mode, Retention: 24, Tags: in.Tags, Strategy: in.RecordDistributionStrategy}
	if in.MaxRecordSizeInKiB != nil {
		st.MaxKiB = *in.MaxRecordSizeInKiB
	}
	if mode == "ON_DEMAND" {
		st.Strategy = cmp.Or(st.Strategy, "USER_PARTITION_KEY")
	}
	s.addShards(st, n, nil)
	s.st.Streams[k] = st
	return nil, nil
}

// describe is what DescribeStream and DescribeStreamSummary share.
func (st *Stream) describe() map[string]any {
	d := map[string]any{
		"StreamName": st.Name, "StreamARN": st.arn(), "StreamStatus": st.status(), "StreamModeDetails": modeDetails{st.Mode},
		"RetentionPeriodHours": st.Retention, "StreamCreationTimestamp": core.Unix(st.Created), "EncryptionType": st.encType(),
		"EnhancedMonitoring": []any{map[string]any{"ShardLevelMetrics": append([]string{}, st.Metrics...)}},
	}
	if st.KeyID != "" {
		d["KeyId"] = st.KeyID
	}
	return d
}

func (s *Service) describeStream(c *core.Ctx, in *struct {
	ref
	ExclusiveStartShardId *string
	Limit                 int
}) (any, error) {
	after := ""
	if in.ExclusiveStartShardId != nil {
		after = *in.ExclusiveStartShardId
		if err := invalidFields(nameErrors("exclusiveStartShardId", after, 128)...); err != nil {
			return nil, err
		}
	}
	limit := cmp.Or(in.Limit, 100)
	if limit < 1 || limit > 10000 {
		return nil, invalid("Limit must be between 1 and 10000.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st, err := s.stream(c, in.ref)
	if err != nil {
		return nil, err
	}
	shards, more := page(st.Shards, shardID, after, limit)
	d := st.describe()
	d["Shards"], d["HasMoreShards"] = outShards(shards), more
	return map[string]any{"StreamDescription": d}, nil
}

func (s *Service) describeStreamSummary(c *core.Ctx, in *ref) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, err := s.stream(c, *in)
	if err != nil {
		return nil, err
	}
	d := st.describe()
	d["OpenShardCount"], d["ConsumerCount"] = len(st.open()), len(st.Consumers)
	d["MaxRecordSizeInKiB"], d["ChannelCount"], d["QueueCount"] = st.maxBytes()/1024, s.channelCount(st), 0
	if st.Mode == "ON_DEMAND" {
		d["RecordDistributionStrategy"] = cmp.Or(st.Strategy, "USER_PARTITION_KEY")
		if st.Warm > 0 {
			d["WarmThroughput"] = map[string]int{"TargetMiBps": st.Warm, "CurrentMiBps": st.Warm}
		}
	}
	return map[string]any{"StreamDescriptionSummary": d}, nil
}

func (s *Service) listStreams(c *core.Ctx, in *struct {
	ExclusiveStartStreamName string
	Limit                    int
	NextToken                string
}) (any, error) {
	after := in.ExclusiveStartStreamName
	if in.NextToken != "" {
		b, err := base64.StdEncoding.DecodeString(in.NextToken)
		if err != nil || len(b) == 0 {
			return nil, invalid("Invalid NextToken.")
		}
		after = string(b)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var mine []*Stream
	for _, k := range core.SortedKeys(s.st.Streams) {
		if st := s.st.Streams[k]; st.Account == c.Account && st.Region == c.Region {
			mine = append(mine, st)
		}
	}
	got, more := page(mine, func(st *Stream) string { return st.Name }, after, min(cmp.Or(in.Limit, 100), 100))
	names, sums := []string{}, []map[string]any{}
	for _, st := range got {
		names = append(names, st.Name)
		sums = append(sums, map[string]any{"StreamName": st.Name, "StreamARN": st.arn(), "StreamStatus": st.status(),
			"StreamModeDetails": modeDetails{st.Mode}, "StreamCreationTimestamp": core.Unix(st.Created)})
	}
	out := map[string]any{"StreamNames": names, "StreamSummaries": sums, "HasMoreStreams": more}
	if more {
		out["NextToken"] = base64.StdEncoding.EncodeToString([]byte(names[len(names)-1]))
	}
	return out, nil
}

func (s *Service) deleteStream(c *core.Ctx, in *struct {
	ref
	EnforceConsumerDeletion bool
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, err := s.stream(c, in.ref)
	if err != nil {
		return nil, err
	}
	if len(st.Consumers) > 0 && !in.EnforceConsumerDeletion {
		return nil, core.Errorf(400, "ResourceInUseException", "DeleteStream can’t delete %s:%s because there are consumers associated with this data stream. To delete %s anyway, set the EnforceConsumerDeletion parameter to true to force the deletion of all the consumers that are associated with it.", st.Account, st.Name, st.Name)
	}
	if s.channelCount(st) > 0 {
		return nil, core.Errorf(400, "ResourceInUseException", "Stream %s under account %s cannot be deleted because it is associated with one or more channels. Delete all associated channels before deleting the stream.", st.Name, st.Account)
	}
	delete(s.st.Streams, key(st.Account, st.Region, st.Name))
	return nil, nil
}

// ---- records ----

type putEntry struct {
	PartitionKey              string
	ExplicitHashKey           string
	Data                      []byte
	SequenceNumberForOrdering string
}

// encField is the EncryptionType a write reports: absent on an unencrypted stream.
func (st *Stream) encField() string {
	if st.KeyID == "" {
		return ""
	}
	return "KMS"
}

func (s *Service) putRecord(c *core.Ctx, in *struct {
	ref
	putEntry
	DryRun bool
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, err := s.stream(c, in.ref)
	if err != nil {
		return nil, err
	}
	h, err := hashKey("", in.putEntry, st.maxBytes())
	if err != nil {
		return nil, err
	}
	if in.DryRun {
		return nil, dryRun(c)
	}
	h = st.route(in.putEntry, h)
	if sh := owner(st.open(), h); !st.admitWrite(sh, len(in.Data)+len(in.PartitionKey)) {
		return nil, st.throttled(sh)
	}
	sh, r := s.store(st, h, in.PartitionKey, in.Data)
	out := map[string]string{"ShardId": sh.ID, "SequenceNumber": r.Seq}
	if e := st.encField(); e != "" {
		out["EncryptionType"] = e
	}
	return out, nil
}

// javaEntries renders a batch the way AWS echoes it in its "too many records" error.
func javaEntries(es []putEntry) string {
	parts := make([]string, len(es))
	for i, e := range es {
		ehk := "null"
		if e.ExplicitHashKey != "" {
			ehk = e.ExplicitHashKey
		}
		parts[i] = fmt.Sprintf("PutRecordsRequestEntry(data=java.nio.HeapByteBuffer[pos=0 lim=%d cap=%d], explicitHashKey=%s, partitionKey=%s)", len(e.Data), len(e.Data), ehk, e.PartitionKey)
	}
	return strings.Join(parts, ", ")
}

func (s *Service) putRecords(c *core.Ctx, in *struct {
	ref
	Records []putEntry
	DryRun  bool
}) (any, error) {
	switch n := len(in.Records); {
	case n < 1:
		return nil, validation("1 validation error detected: Value '[]' at 'records' failed to satisfy constraint: Member must have length greater than or equal to 1")
	case n > 500:
		return nil, validation("1 validation error detected: Value '[%s]' at 'records' failed to satisfy constraint: Member must have length less than or equal to 500", javaEntries(in.Records))
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st, err := s.stream(c, in.ref)
	if err != nil {
		return nil, err
	}
	hs := make([]*big.Int, len(in.Records))
	for i, r := range in.Records { // a bad record fails the whole call, before anything is stored
		var err error
		if hs[i], err = hashKey(fmt.Sprintf("records.%d.member.", i+1), r, st.maxBytes()); err != nil {
			return nil, err
		}
	}
	if in.DryRun {
		return nil, dryRun(c)
	}
	res, failed := []map[string]string{}, 0
	for i, r := range in.Records {
		hs[i] = st.route(r, hs[i])
		if sh := owner(st.open(), hs[i]); !st.admitWrite(sh, len(r.Data)+len(r.PartitionKey)) {
			failed++
			res = append(res, map[string]string{"ErrorCode": "ProvisionedThroughputExceededException", "ErrorMessage": core.AsError(st.throttled(sh)).Msg})
			continue
		}
		sh, rec := s.store(st, hs[i], r.PartitionKey, r.Data)
		res = append(res, map[string]string{"ShardId": sh.ID, "SequenceNumber": rec.Seq})
	}
	out := map[string]any{"FailedRecordCount": failed, "Records": res}
	if e := st.encField(); e != "" {
		out["EncryptionType"] = e
	}
	return out, nil
}

// deliver puts a record from another service (EventBridge, SNS, Pipes…) onto a stream.
func (s *Service) deliver(arn string, m *core.Message) error {
	pk := cmp.Or(m.GroupID, core.UUID())
	h, err := hashKey("", putEntry{PartitionKey: pk, Data: []byte(m.Body)}, 10240*1024)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st, err := s.stream(&core.Ctx{}, ref{StreamARN: arn})
	if err != nil {
		return err
	}
	s.store(st, h, pk, []byte(m.Body))
	return nil
}

// iterator is the decoded form of an opaque shard iterator.
type iterator struct {
	Stream string `json:"s"` // stream ARN
	Shard  string `json:"h"`
	After  string `json:"a,omitempty"` // read records with a greater sequence number…
	At     bool   `json:"i,omitempty"` // …or an equal one (AT_SEQUENCE_NUMBER)
	Issued int64  `json:"t"`           // unix millis; GetRecords rejects it after 5 minutes
	Born   int64  `json:"b,omitempty"` // creation time of the stream, so a reused name is told apart
}

// encode issues the iterator now.
func (it iterator) encode() string {
	it.Issued = time.Now().UnixMilli()
	b, _ := json.Marshal(it)
	return base64.StdEncoding.EncodeToString(b)
}

// millis reads an epoch-seconds timestamp (JSON number) to the millisecond.
func millis(sec float64) int64 { return int64(math.Round(sec * 1000)) }

func (s *Service) getShardIterator(c *core.Ctx, in *struct {
	ref
	ShardId                *string
	ShardIteratorType      string
	StartingSequenceNumber *string
	Timestamp              *float64
	DryRun                 bool
}) (any, error) {
	var errs []string
	shardID := ""
	if in.ShardId != nil {
		shardID = *in.ShardId
	}
	errs = append(errs, nameErrors("shardId", shardID, 128)...)
	if !slices.Contains(iteratorTypes, in.ShardIteratorType) {
		errs = append(errs, fmt.Sprintf("Value '%s' at 'shardIteratorType' failed to satisfy constraint: Member must satisfy enum value set: [AFTER_SEQUENCE_NUMBER, LATEST, AT_TIMESTAMP, AT_SEQUENCE_NUMBER, TRIM_HORIZON]", in.ShardIteratorType))
	}
	seq := ""
	if in.StartingSequenceNumber != nil {
		if seq = *in.StartingSequenceNumber; !seqRe.MatchString(seq) {
			errs = append(errs, fmt.Sprintf("Value '%s' at 'startingSequenceNumber' failed to satisfy constraint: Member must satisfy regular expression pattern: %s", seq, seqRe))
		}
	}
	if err := invalidFields(errs...); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st, err := s.stream(c, in.ref)
	if err != nil {
		if core.AsError(err).Code == "ResourceNotFoundException" && in.ref.StreamARN == "" {
			return nil, core.Errorf(400, "ResourceNotFoundException", "Shard %s in stream %s under account %s does not exist", shardID, *in.StreamName, c.Account)
		}
		return nil, err
	}
	sh, err := st.shard(shardID)
	if err != nil {
		return nil, err
	}
	if in.DryRun {
		return nil, dryRun(c)
	}
	it, err := st.position(sh, in.ShardIteratorType, seq, in.Timestamp)
	if err != nil {
		return nil, err
	}
	if !st.admitRead(sh, &sh.lim.iters) {
		return nil, st.throttled(sh)
	}
	return map[string]string{"ShardIterator": it.encode()}, nil
}

var iteratorTypes = []string{"AT_SEQUENCE_NUMBER", "AFTER_SEQUENCE_NUMBER", "TRIM_HORIZON", "LATEST", "AT_TIMESTAMP"}

// dryRun is the answer to a DryRun request that would have succeeded.
func dryRun(c *core.Ctx) error {
	return core.Errorf(400, "DryRunOperationException", "DryRunOperation validation succeeded while calling %s operation.: Request would have succeeded, but DryRun flag is set.", c.Op)
}

// position is the iterator for a GetShardIterator or SubscribeToShard
// starting position; lock held.
func (st *Stream) position(sh *Shard, typ, seq string, ts *float64) (iterator, error) {
	st.trim(sh)
	it := iterator{Stream: st.arn(), Shard: sh.ID, Born: st.Created.UnixNano()}
	switch typ {
	case "TRIM_HORIZON":
	case "LATEST":
		if n := len(sh.Records); n > 0 {
			it.After = sh.Records[n-1].Seq
		}
	case "AT_SEQUENCE_NUMBER", "AFTER_SEQUENCE_NUMBER":
		if seq == "" {
			return it, invalid("Must either specify (1) AT_SEQUENCE_NUMBER or AFTER_SEQUENCE_NUMBER and StartingSequenceNumber or (2) TRIM_HORIZON or LATEST and no StartingSequenceNumber. Request specified %s and no StartingSequenceNumber.", typ)
		}
		for _, other := range st.Shards {
			if other != sh && other.hasSeq(seq) {
				return it, invalid("Invalid StartingSequenceNumber. It encodes %s, while it was used in a call to a shard with %s", other.ID, sh.ID)
			}
		}
		if cmpSeq(seq, sh.StartSeq) < 0 || sh.EndSeq != "" && cmpSeq(seq, sh.EndSeq) > 0 {
			return it, invalid("StartingSequenceNumber %s used in GetShardIterator on shard %s in stream %s under account %s is invalid because it did not come from this stream.", seq, sh.ID, st.Name, st.Account)
		}
		it.After, it.At = seq, typ == "AT_SEQUENCE_NUMBER"
	case "AT_TIMESTAMP":
		if ts == nil {
			return it, invalid("Must specify timestampInMillis parameter for iterator of type AT_TIMESTAMP. Current request has no timestamp parameter.")
		}
		for _, r := range sh.Records {
			if r.At.UnixMilli() >= millis(*ts) {
				break
			}
			it.After = r.Seq
		}
	default:
		return it, validation("1 validation error detected: Value '%s' at 'shardIteratorType' failed to satisfy constraint: Member must satisfy enum value set: [AT_SEQUENCE_NUMBER, AFTER_SEQUENCE_NUMBER, TRIM_HORIZON, LATEST, AT_TIMESTAMP]", typ)
	}
	return it, nil
}

// hasSeq reports whether the shard holds a record with this sequence number.
func (sh *Shard) hasSeq(seq string) bool {
	i := sort.Search(len(sh.Records), func(i int) bool { return cmpSeq(sh.Records[i].Seq, seq) >= 0 })
	return i < len(sh.Records) && sh.Records[i].Seq == seq
}

// after returns the records the iterator has not read yet.
func (sh *Shard) after(it iterator) []*Record {
	i := sort.Search(len(sh.Records), func(i int) bool {
		d := cmpSeq(sh.Records[i].Seq, it.After)
		return d > 0 || d == 0 && it.At
	})
	return sh.Records[i:]
}

type outRecord struct {
	SequenceNumber              string
	ApproximateArrivalTimestamp float64
	Data                        []byte
	PartitionKey                string
	EncryptionType              string `json:",omitempty"`
}

func (s *Service) getRecords(c *core.Ctx, in *struct {
	ShardIterator string
	Limit         int
	DryRun        bool
}) (any, error) {
	limit := cmp.Or(in.Limit, 10000)
	if limit < 1 || limit > 10000 {
		return nil, invalid("Limit must be between 1 and 10000.")
	}
	var it iterator
	b, err := base64.StdEncoding.DecodeString(in.ShardIterator)
	if err != nil || json.Unmarshal(b, &it) != nil || it.Stream == "" {
		return nil, invalid("Invalid ShardIterator.")
	}
	if issued := time.UnixMilli(it.Issued); time.Since(issued) > 5*time.Minute {
		return nil, core.Errorf(400, "ExpiredIteratorException", "Iterator expired. The iterator was created at time %s while right now it is %s which is further in the future than the tolerated delay of 300000 milliseconds.",
			issued.UTC().Format(time.UnixDate), time.Now().UTC().Format(time.UnixDate))
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st, err := s.stream(c, ref{StreamARN: it.Stream})
	if err != nil {
		_, _, acct, res, _ := core.ParseARN(it.Stream)
		return nil, core.Errorf(400, "ResourceNotFoundException", "Shard %s in stream %s under account %s does not exist", it.Shard, strings.TrimPrefix(res, "stream/"), acct)
	}
	if it.Born != 0 && it.Born != st.Created.UnixNano() {
		return nil, invalid("StartingSequenceNumber used in GetRecords on shard %s in stream %s under account %s is invalid because it did not come from this stream.", it.Shard, st.Name, st.Account)
	}
	sh, err := st.shard(it.Shard)
	if err != nil {
		return nil, err
	}
	if in.DryRun {
		return nil, dryRun(c)
	}
	if !st.admitRead(sh, &sh.lim.reads) {
		return nil, st.throttled(sh)
	}
	st.trim(sh)
	unread := sh.after(it)
	batch := unread[:min(limit, len(unread))]
	rest := unread[len(batch):]
	recs := []outRecord{}
	for _, r := range batch {
		enc := ""
		if r.Enc {
			enc = "KMS"
		}
		recs = append(recs, outRecord{r.Seq, core.Unix(r.At), r.Data, r.Key, enc})
	}
	out := map[string]any{"Records": recs, "MillisBehindLatest": 0}
	if len(batch) > 0 {
		it.After, it.At = batch[len(batch)-1].Seq, false
	}
	if len(rest) > 0 {
		out["MillisBehindLatest"] = time.Since(rest[0].At).Milliseconds()
	} else if sh.EndSeq != "" { // a closed shard read to its end: point at its children
		out["ChildShards"] = st.children(sh)
		return out, nil
	}
	out["NextShardIterator"] = it.encode()
	return out, nil
}

// children lists the shards that replaced sh.
func (st *Stream) children(sh *Shard) []map[string]any {
	out := []map[string]any{}
	for _, ch := range st.Shards {
		if ch.Parent == sh.ID || ch.Adjacent == sh.ID {
			parents := slices.DeleteFunc([]string{ch.Parent, ch.Adjacent}, func(p string) bool { return p == "" })
			out = append(out, map[string]any{"ShardId": ch.ID, "ParentShards": parents, "HashKeyRange": hashRange{ch.Start, ch.End}})
		}
	}
	return out
}

// ---- shards ----

type shardFilter struct {
	Type      string
	ShardId   *string
	Timestamp *float64
}

// keep applies a ListShards ShardFilter. Shards never expire here, so the
// trim horizon is the stream's original shards.
func (f *shardFilter) keep(sh *Shard) bool {
	if f == nil {
		return true
	}
	var t time.Time
	if f.Timestamp != nil {
		t = time.UnixMilli(millis(*f.Timestamp))
	}
	openAt := sh.EndSeq == "" || sh.Closed.After(t)
	switch f.Type {
	case "AFTER_SHARD_ID":
		return f.ShardId != nil && sh.ID > *f.ShardId
	case "AT_TRIM_HORIZON":
		return sh.Parent == ""
	case "AT_LATEST":
		return sh.EndSeq == ""
	case "AT_TIMESTAMP":
		return openAt && (!sh.Created.After(t) || sh.Parent == "")
	case "FROM_TIMESTAMP":
		return openAt
	}
	return true // FROM_TRIM_HORIZON
}

func (s *Service) listShards(c *core.Ctx, in *struct {
	ref
	NextToken               string
	ExclusiveStartShardId   *string
	MaxResults              int
	ShardFilter             *shardFilter
	StreamCreationTimestamp *float64
}) (any, error) {
	after := ""
	var errs []string
	if in.ExclusiveStartShardId != nil {
		after = *in.ExclusiveStartShardId
		errs = append(errs, nameErrors("exclusiveStartShardId", after, 128)...)
	}
	if f := in.ShardFilter; f != nil {
		if !slices.Contains([]string{"AFTER_SHARD_ID", "AT_TRIM_HORIZON", "FROM_TRIM_HORIZON", "AT_LATEST", "AT_TIMESTAMP", "FROM_TIMESTAMP"}, f.Type) {
			errs = append(errs, fmt.Sprintf("Value '%s' at 'shardFilter.type' failed to satisfy constraint: Member must satisfy enum value set: [FROM_TIMESTAMP, AT_TIMESTAMP, AT_TRIM_HORIZON, AT_LATEST, FROM_TRIM_HORIZON, AFTER_SHARD_ID]", f.Type))
		}
		if f.ShardId != nil {
			errs = append(errs, nameErrors("shardFilter.shardId", *f.ShardId, 128)...)
		}
	}
	if err := invalidFields(errs...); err != nil {
		return nil, err
	}
	if f := in.ShardFilter; f != nil {
		switch {
		case f.Type == "AFTER_SHARD_ID" && f.ShardId == nil:
			return nil, invalid("ShardId must be provided when the ShardFilter Type is AFTER_SHARD_ID.")
		case (f.Type == "AT_TIMESTAMP" || f.Type == "FROM_TIMESTAMP") && f.Timestamp == nil:
			return nil, invalid("Timestamp must be provided when the ShardFilter Type is AT_TIMESTAMP or FROM_TIMESTAMP.")
		}
	}
	if in.NextToken != "" {
		b, _ := base64.StdEncoding.DecodeString(in.NextToken)
		arn, last, ok := strings.Cut(string(b), "|")
		if !ok {
			return nil, invalid("Invalid NextToken.")
		}
		_, _, _, res, _ := core.ParseARN(arn)
		if in.StreamName != nil && *in.StreamName != strings.TrimPrefix(res, "stream/") {
			return nil, invalid("NextToken does not match the provided StreamName.")
		}
		if in.StreamARN != "" && in.StreamARN != arn {
			return nil, invalid("NextToken does not match the provided StreamARN.")
		}
		in.StreamName, in.StreamARN, after = nil, arn, last
	}
	limit := cmp.Or(in.MaxResults, 1000)
	if limit < 1 || limit > 10000 {
		return nil, invalid("MaxResults must be between 1 and 10000.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st, err := s.stream(c, in.ref)
	if err != nil {
		return nil, err
	}
	if t := in.StreamCreationTimestamp; t != nil && st.Created.Unix() != int64(*t) {
		return nil, core.Errorf(400, "ResourceNotFoundException", "Stream %s under account %s with creation time %s not found.", st.Name, st.Account, time.Unix(int64(*t), 0).UTC().Format("2006-01-02T15:04:05Z"))
	}
	shards, more := page(slices.DeleteFunc(slices.Clone(st.Shards), func(sh *Shard) bool { return !in.ShardFilter.keep(sh) }), shardID, after, limit)
	out := map[string]any{"Shards": outShards(shards)}
	if more {
		out["NextToken"] = base64.StdEncoding.EncodeToString([]byte(st.arn() + "|" + shards[len(shards)-1].ID))
	}
	return out, nil
}

func (s *Service) updateShardCount(c *core.Ctx, in *struct {
	ref
	TargetShardCount int
	ScalingType      string
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, err := s.stream(c, in.ref)
	if err != nil {
		return nil, err
	}
	if err := st.onDemand(); err != nil {
		return nil, err
	}
	open, n := st.open(), in.TargetShardCount
	switch total, _ := s.usage(st.Account, st.Region); {
	case n < 1:
		return nil, validation("1 validation error detected: Value '%d' at 'targetShardCount' failed to satisfy constraint: Member must have value greater than or equal to 1", n)
	case n > 2*len(open):
		return nil, invalid("UpdateShardCount cannot scale up over double your current open shard count. Current open shard count: %d Target shard count: %d", len(open), n)
	case 2*n < len(open):
		return nil, invalid("UpdateShardCount cannot scale down below half your current open shard count. Current open shard count: %d Target shard count: %d", len(open), n)
	case total-len(open)+n > shardLimit:
		return nil, core.Errorf(400, "LimitExceededException", "This request would exceed the shard limit for the account %s in %s. Limit: %d.", st.Account, st.Region, shardLimit)
	}
	if err := st.ready(); err != nil {
		return nil, err
	}
	if n != len(open) {
		for _, sh := range open {
			s.closeShard(sh)
		}
		s.addShards(st, n, open)
		st.busyFor("UPDATING", updateWindow)
	}
	return map[string]any{"StreamName": st.Name, "StreamARN": st.arn(), "CurrentShardCount": len(open), "TargetShardCount": n}, nil
}

func (s *Service) updateStreamMode(c *core.Ctx, in *struct {
	ref
	StreamModeDetails modeDetails
}) (any, error) {
	if m := in.StreamModeDetails.StreamMode; m != "PROVISIONED" && m != "ON_DEMAND" {
		return nil, validation("1 validation error detected: Value '%s' at 'streamModeDetails.streamMode' failed to satisfy constraint: Member must satisfy enum value set: [ON_DEMAND, PROVISIONED]", m)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st, err := s.stream(c, in.ref)
	if err != nil {
		return nil, err
	}
	// AWS allows two capacity mode changes in 24 hours; this is checked before the busy state.
	st.Switches = slices.DeleteFunc(st.Switches, func(t time.Time) bool { return time.Since(t) > 24*time.Hour })
	if in.StreamModeDetails.StreamMode != st.Mode && len(st.Switches) >= 2 {
		return nil, core.Errorf(400, "LimitExceededException", "Rate exceeded for stream %s under account %s.", st.Name, st.Account)
	}
	if err := st.ready(); err != nil {
		return nil, err
	}
	if m := in.StreamModeDetails.StreamMode; m != st.Mode {
		st.busyFor("UPDATING", updateWindow)
		st.Switches = append(st.Switches, time.Now())
		st.Mode = m
		if m == "PROVISIONED" {
			st.Strategy = ""
		}
	}
	return nil, nil
}

// ---- settings: retention, monitoring, encryption ----

func (s *Service) retention(c *core.Ctx, in *struct {
	ref
	RetentionPeriodHours *int
}) (any, error) {
	if in.RetentionPeriodHours == nil {
		return nil, validation("1 validation error detected: Value null at 'retentionPeriodHours' failed to satisfy constraint: Member must not be null")
	}
	h := *in.RetentionPeriodHours
	s.mu.Lock()
	defer s.mu.Unlock()
	st, err := s.stream(c, in.ref)
	if err != nil {
		return nil, err
	}
	switch up := c.Op == "IncreaseStreamRetentionPeriod"; {
	case h < 24:
		return nil, invalid("Minimum allowed retention period is 24 hours. Requested retention period (%d hours) is too short.", h)
	case h > 8760:
		return nil, invalid("Maximum allowed retention period is 8760 hours. Requested retention period (%d hours) is too long.", h)
	case up && h < st.Retention:
		return nil, invalid("Requested retention period (%d hours) for stream %s can not be shorter than existing retention period (%d hours). Use DecreaseRetentionPeriod API.", h, st.Name, st.Retention)
	case !up && h > st.Retention:
		return nil, invalid("Requested retention period (%d hours) for stream %s can not be longer than existing retention period (%d hours). Use IncreaseRetentionPeriod API.", h, st.Name, st.Retention)
	}
	st.Retention = h
	return nil, nil
}

var allMetrics = []string{"IncomingBytes", "IncomingRecords", "OutgoingBytes", "OutgoingRecords",
	"WriteProvisionedThroughputExceeded", "ReadProvisionedThroughputExceeded", "IteratorAgeMilliseconds"}

// monitoring records enhanced shard-level metrics; pogi emits none.
func (s *Service) monitoring(c *core.Ctx, in *struct {
	ref
	ShardLevelMetrics []string
}) (any, error) {
	want := in.ShardLevelMetrics
	render := "[" + strings.Join(want, ", ") + "]"
	switch {
	case len(want) < 1:
		return nil, validation("1 validation error detected: Value '%s' at 'shardLevelMetrics' failed to satisfy constraint: Member must have length greater than or equal to 1", render)
	case len(want) > 7:
		return nil, validation("1 validation error detected: Value '%s' at 'shardLevelMetrics' failed to satisfy constraint: Member must have length less than or equal to 7", render)
	}
	for _, m := range want {
		if m != "ALL" && !slices.Contains(allMetrics, m) {
			return nil, validation("1 validation error detected: Value '%s' at 'shardLevelMetrics' failed to satisfy constraint: Member must satisfy constraint: [Member must satisfy enum value set: [ALL, IteratorAgeMilliseconds, IncomingBytes, WriteProvisionedThroughputExceeded, OutgoingRecords, ReadProvisionedThroughputExceeded, IncomingRecords, OutgoingBytes]]", render)
		}
	}
	if slices.Contains(want, "ALL") {
		want = allMetrics
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st, err := s.stream(c, in.ref)
	if err != nil {
		return nil, err
	}
	before := append([]string{}, st.Metrics...)
	on := map[string]bool{}
	for _, m := range st.Metrics {
		on[m] = true
	}
	for _, m := range want {
		on[m] = c.Op == "EnableEnhancedMonitoring"
	}
	st.Metrics = nil
	for _, m := range allMetrics {
		if on[m] {
			st.Metrics = append(st.Metrics, m)
		}
	}
	return map[string]any{"StreamName": st.Name, "StreamARN": st.arn(), "CurrentShardLevelMetrics": before,
		"DesiredShardLevelMetrics": append([]string{}, st.Metrics...)}, nil
}

// kmsKey checks a KMS key reference against the KMS service (the AWS managed
// Kinesis key always exists); lock not held.
func (s *Service) kmsKey(c *core.Ctx, id string) error {
	if s.hub == nil || id == "alias/aws/kinesis" || id == "" {
		return nil
	}
	var out struct{ KeyMetadata struct{ Arn string } }
	if err := s.hub.Call(c.Account, c.Region, "TrentService", "DescribeKey", map[string]string{"KeyId": id}, &out); err != nil {
		if e := core.AsError(err); e.Code == "NotFoundException" {
			return core.Errorf(400, "KMSNotFoundException", "%s", e.Msg)
		}
	}
	return nil
}

// encryption records server-side encryption; records are stored as sent and
// remember whether the stream was encrypted when they were written.
func (s *Service) encryption(c *core.Ctx, in *struct {
	ref
	EncryptionType string
	KeyId          string
}) (any, error) {
	start := c.Op == "StartStreamEncryption"
	var errs []string
	if in.EncryptionType != "KMS" && in.EncryptionType != "NONE" {
		errs = append(errs, fmt.Sprintf("Value '%s' at 'encryptionType' failed to satisfy constraint: Member must satisfy enum value set: [KMS, NONE]", in.EncryptionType))
	}
	switch n := len(in.KeyId); {
	case n < 1:
		errs = append(errs, fmt.Sprintf("Value '%s' at 'keyId' failed to satisfy constraint: Member must have length greater than or equal to 1", in.KeyId))
	case n > 2048:
		errs = append(errs, fmt.Sprintf("Value '%s' at 'keyId' failed to satisfy constraint: Member must have length less than or equal to 2048", in.KeyId))
	}
	if err := invalidFields(errs...); err != nil {
		return nil, err
	}
	if start {
		if err := s.kmsKey(c, in.KeyId); err != nil {
			return nil, err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st, err := s.stream(c, in.ref)
	if err != nil {
		return nil, err
	}
	if start {
		st.KeyID = in.KeyId
		return nil, nil
	}
	if st.KeyID == "" {
		return nil, invalid("Cannot stop encrypting an unencrypted stream.")
	}
	if in.KeyId != st.KeyID {
		return nil, invalid("Invalid keyId.")
	}
	st.KeyID = ""
	return nil, nil
}

// ---- tags, consumers, policies, limits ----

// ---- tags ----

var resourceARNRe = regexp.MustCompile(`^arn:aws.*:kinesis:.*:\d{12}:.*(stream|channel|queue)/\S+$`)

const resourceARNPat = `arn:aws.*:kinesis:.*:\d{12}:.*(stream|channel|queue)/\S+`

// checkTags validates a tag map to AWS's limits, rendering errors as AWS does.
func checkTags(tags map[string]string, listed bool) error {
	keys := core.SortedKeys(tags)
	render := make([]string, len(keys))
	for i, k := range keys {
		render[i] = k + "=" + tags[k]
	}
	r := "{" + strings.Join(render, ", ") + "}"
	switch {
	case len(tags) < 1:
		return validation("1 validation error detected: Value '{}' at 'tags' failed to satisfy constraint: Member must have length greater than or equal to 1")
	case len(tags) > 200:
		return validation("1 validation error detected: Value '%s' at 'tags' failed to satisfy constraint: Member must have length less than or equal to 200", r)
	}
	for _, k := range keys {
		if n := utf8.RuneCountInString(k); n < 1 || n > 128 {
			return validation("1 validation error detected: Value '%s' at 'tags' failed to satisfy constraint: Map keys must satisfy constraint: [Member must have length less than or equal to 128, Member must have length greater than or equal to 1]", r)
		}
		if utf8.RuneCountInString(tags[k]) > 256 {
			return validation("1 validation error detected: Value '%s' at 'tags' failed to satisfy constraint: Map value must satisfy constraint: [Member must have length less than or equal to 256, Member must have length greater than or equal to 0]", r)
		}
	}
	for _, k := range keys {
		if strings.HasPrefix(strings.ToLower(k), "aws:") {
			return invalid("Some tag keys in the request started with 'aws:'. System tags cannot be modified.")
		}
	}
	return nil
}

// tagTarget resolves the tags of a stream, consumer or channel; lock held.
func (s *Service) tagTarget(c *core.Ctx, r ref, arn string) (*map[string]string, string, string, error) {
	if arn != "" {
		switch n := utf8.RuneCountInString(arn); {
		case n > 2048:
			return nil, "", "", validation("1 validation error detected: Value '%s' at 'resourceARN' failed to satisfy constraint: Member must have length less than or equal to 2048", arn)
		case !resourceARNRe.MatchString(arn):
			return nil, "", "", validation("1 validation error detected: Value '%s' at 'resourceARN' failed to satisfy constraint: Member must satisfy regular expression pattern: %s", arn, resourceARNPat)
		}
		_, _, _, res, _ := core.ParseARN(arn)
		if strings.HasPrefix(res, "channel/") {
			ch, err := s.channelByARN(c, arn)
			if err != nil {
				return nil, "", "", err
			}
			return &ch.Tags, ch.arn(), ch.Account, nil
		}
		if !strings.Contains(res, "/consumer/") && !streamARNRe.MatchString(arn) || len(strings.TrimPrefix(res, "stream/")) > 128 && !strings.Contains(res, "/consumer/") {
			return nil, "", "", invalid("The format of the resource ARN is invalid.")
		}
	}
	st, con, err := s.resource(c, r, arn)
	if err != nil {
		return nil, "", "", err
	}
	if con != nil {
		return &con.Tags, con.ARN, st.Account, nil
	}
	return &st.Tags, st.arn(), st.Account, nil
}

// tags serves the stream (…Stream) and ARN-addressed (…Resource) tag operations.
func (s *Service) tags(c *core.Ctx, in *struct {
	ref
	ResourceARN          string
	Tags                 map[string]string
	TagKeys              []string
	ExclusiveStartTagKey string
	Limit                int
}) (any, error) {
	adding, removing := c.Op == "AddTagsToStream" || c.Op == "TagResource", c.Op == "RemoveTagsFromStream" || c.Op == "UntagResource"
	if adding {
		if err := checkTags(in.Tags, true); err != nil {
			return nil, err
		}
	}
	if removing {
		bad := len(in.TagKeys) == 0
		for _, k := range in.TagKeys {
			if n := utf8.RuneCountInString(k); n < 1 || n > 128 {
				bad = true
			}
		}
		if bad {
			return nil, validation("1 validation error detected: Value '[%s]' at 'tagKeys' failed to satisfy constraint: Member must satisfy constraint: [Member must have length less than or equal to 128, Member must have length greater than or equal to 1]", strings.Join(in.TagKeys, ", "))
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	tags, arn, account, err := s.tagTarget(c, in.ref, in.ResourceARN)
	if err != nil {
		return nil, err
	}
	switch {
	case adding:
		merged := map[string]string{}
		maps.Copy(merged, *tags)
		maps.Copy(merged, in.Tags)
		if len(merged) > maxTags {
			return nil, tagLimit(arn, account)
		}
		*tags = merged
		return nil, nil
	case removing:
		for _, k := range in.TagKeys {
			delete(*tags, k)
		}
		return nil, nil
	}
	keys, more := page(core.SortedKeys(*tags), func(k string) string { return k }, in.ExclusiveStartTagKey, in.Limit)
	list := []map[string]string{}
	for _, k := range keys {
		list = append(list, map[string]string{"Key": k, "Value": (*tags)[k]})
	}
	if c.Op == "ListTagsForResource" {
		return map[string]any{"Tags": list}, nil
	}
	return map[string]any{"Tags": list, "HasMoreTags": more}, nil
}

type consumerInput struct {
	StreamARN    string
	ConsumerName string
	ConsumerARN  string
	Tags         map[string]string
	MaxResults   int
	NextToken    string
}

var consumerARNRe = regexp.MustCompile(`^(arn):aws.*:kinesis:.*:\d{12}:.*stream/[a-zA-Z0-9_.-]+/consumer/[a-zA-Z0-9_.-]+:[0-9]+$`)

const consumerARNPat = `^(arn):aws.*:kinesis:.*:\d{12}:.*stream\/[a-zA-Z0-9_.-]+\/consumer\/[a-zA-Z0-9_.-]+:[0-9]+`

// checkConsumerARN validates a ConsumerARN's length, pattern and name lengths.
func checkConsumerARN(arn string) error {
	switch {
	case utf8.RuneCountInString(arn) > 2048:
		return validation("1 validation error detected: Value '%s' at 'consumerARN' failed to satisfy constraint: Member must have length less than or equal to 2048", arn)
	case !consumerARNRe.MatchString(arn):
		return validation("1 validation error detected: Value '%s' at 'consumerARN' failed to satisfy constraint: Member must satisfy regular expression pattern: %s", arn, consumerARNPat)
	}
	stream, _, _ := strings.Cut(arn, "/consumer/")
	if len(stream[strings.LastIndex(stream, "/")+1:]) > 128 || len(consumerName(arn)) > 128 {
		return invalid("The format of the consumer ARN is invalid.")
	}
	return nil
}

func (con *Consumer) out() map[string]any {
	return map[string]any{"ConsumerName": con.Name, "ConsumerARN": con.ARN, "ConsumerStatus": "ACTIVE", "ConsumerCreationTimestamp": core.Unix(con.Created)}
}

func (s *Service) registerConsumer(c *core.Ctx, in *consumerInput) (any, error) {
	if err := invalidFields(nameErrors("consumerName", in.ConsumerName, 128)...); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st, err := s.stream(c, ref{StreamARN: in.StreamARN})
	if err != nil {
		return nil, err
	}
	if slices.ContainsFunc(st.Consumers, func(x *Consumer) bool { return x.Name == in.ConsumerName }) {
		return nil, core.Errorf(400, "ResourceInUseException", "Consumer %s under stream %s already exists for account %s.", in.ConsumerName, st.Name, st.Account)
	}
	now := time.Now().UTC()
	con := &Consumer{Name: in.ConsumerName, ARN: fmt.Sprintf("%s/consumer/%s:%d", st.arn(), in.ConsumerName, now.Unix()), Created: now, Tags: in.Tags}
	st.Consumers = append(st.Consumers, con)
	return map[string]any{"Consumer": con.out()}, nil
}

func (s *Service) describeConsumer(c *core.Ctx, in *consumerInput) (any, error) {
	if in.ConsumerARN != "" {
		if err := checkConsumerARN(in.ConsumerARN); err != nil {
			return nil, err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st, con, err := s.consumer(c, in.StreamARN, in.ConsumerName, in.ConsumerARN)
	if err != nil {
		return nil, err
	}
	d := con.out()
	d["StreamARN"] = st.arn()
	return map[string]any{"ConsumerDescription": d}, nil
}

// listConsumers pages through a stream's consumers in registration order.
// A NextToken is the base64 of the index to resume at.
func (s *Service) listConsumers(c *core.Ctx, in *consumerInput) (any, error) {
	if in.MaxResults != 0 {
		if err := rangeError("maxResults", in.MaxResults, 1, 10000); err != nil {
			return nil, err
		}
	}
	from := 0
	if in.NextToken != "" {
		b, err := base64.StdEncoding.DecodeString(in.NextToken)
		if err == nil {
			from, err = strconv.Atoi(string(b))
		}
		if err != nil || from < 0 || base64.StdEncoding.EncodeToString(b) != in.NextToken {
			return nil, invalid("Invalid NextToken.")
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st, err := s.stream(c, ref{StreamARN: in.StreamARN})
	if err != nil {
		return nil, err
	}
	limit := cmp.Or(in.MaxResults, 100)
	list := []map[string]any{}
	for i := from; i < len(st.Consumers) && len(list) < limit; i++ {
		list = append(list, st.Consumers[i].out())
	}
	out := map[string]any{"Consumers": list}
	if next := from + len(list); next < len(st.Consumers) {
		out["NextToken"] = base64.StdEncoding.EncodeToString([]byte(strconv.Itoa(next)))
	}
	return out, nil
}

func (s *Service) deregisterConsumer(c *core.Ctx, in *consumerInput) (any, error) {
	if in.ConsumerARN != "" {
		if err := checkConsumerARN(in.ConsumerARN); err != nil {
			return nil, err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st, con, err := s.consumer(c, in.StreamARN, in.ConsumerName, in.ConsumerARN)
	if err != nil {
		return nil, err
	}
	st.Consumers = slices.DeleteFunc(st.Consumers, func(x *Consumer) bool { return x == con })
	return nil, nil
}

// policy stores resource policies on streams and consumers; nothing enforces them.
func (s *Service) policy(c *core.Ctx, in *struct {
	ResourceARN string
	Policy      string
}) (any, error) {
	if n := utf8.RuneCountInString(in.ResourceARN); n > 2048 {
		return nil, validation("1 validation error detected: Value '%s' at 'resourceARN' failed to satisfy constraint: Member must have length less than or equal to 2048", in.ResourceARN)
	} else if !resourceARNRe.MatchString(in.ResourceARN) {
		return nil, validation("1 validation error detected: Value '%s' at 'resourceARN' failed to satisfy constraint: Member must satisfy regular expression pattern: %s", in.ResourceARN, resourceARNPat)
	}
	if c.Op == "PutResourcePolicy" {
		if err := checkPolicy(in.Policy); err != nil {
			return nil, err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st, con, err := s.resource(c, ref{}, in.ResourceARN)
	if err != nil {
		return nil, err
	}
	p := &st.Policy
	if con != nil {
		p = &con.Policy
	}
	switch c.Op {
	case "PutResourcePolicy":
		*p = in.Policy
	case "DeleteResourcePolicy":
		*p = ""
	default:
		return map[string]string{"Policy": cmp.Or(*p, "{}")}, nil
	}
	return nil, nil
}

// checkPolicy refuses a policy that is not JSON, or has an Effect other than Allow or Deny.
func checkPolicy(doc string) error {
	var p struct{ Statement any }
	if json.Unmarshal([]byte(doc), &p) != nil {
		return invalid("Policy validation error: This policy contains invalid Json")
	}
	stmts, ok := p.Statement.([]any)
	if m, isMap := p.Statement.(map[string]any); isMap {
		stmts, ok = []any{m}, true
	}
	for _, x := range stmts {
		if m, _ := x.(map[string]any); ok && m != nil {
			if e, _ := m["Effect"].(string); e != "Allow" && e != "Deny" {
				return invalid("Policy validation error: Invalid effect: %s", e)
			}
		}
	}
	return nil
}

func (s *Service) describeLimits(c *core.Ctx, _ *struct{}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	open, onDemand := s.usage(c.Account, c.Region)
	channels := 0
	for _, ch := range s.st.Channels {
		if ch.Account == c.Account && ch.Region == c.Region {
			channels++
		}
	}
	return map[string]int{"ShardLimit": shardLimit, "OpenShardCount": open, "OnDemandStreamCount": onDemand, "OnDemandStreamCountLimit": 50,
		"ChannelCount": channels, "ChannelCountLimit": channelLimit}, nil
}

// ---- console ----

// Resources lists streams for the console.
func (s *Service) Resources() []core.Table {
	s.mu.Lock()
	defer s.mu.Unlock()
	t := core.Table{Name: "Streams", Columns: []string{"Name", "Region", "Account", "Shards", "Records", "Mode"}}
	for _, k := range core.SortedKeys(s.st.Streams) {
		st := s.st.Streams[k]
		n := 0
		for _, sh := range st.Shards {
			n += len(sh.Records)
		}
		t.Rows = append(t.Rows, []string{st.Name, st.Region, st.Account, strconv.Itoa(len(st.open())), strconv.Itoa(n), st.Mode})
	}
	return []core.Table{t}
}

// Inspect returns a stream's description, shards with record counts, tags and consumers.
func (s *Service) Inspect(table, id string) any {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range core.SortedKeys(s.st.Streams) {
		st := s.st.Streams[k]
		if st.Name != id {
			continue
		}
		d := st.describe()
		var shards []map[string]any
		for i, o := range outShards(st.Shards) {
			shards = append(shards, map[string]any{"Shard": o, "Records": len(st.Shards[i].Records)})
		}
		var consumers []map[string]any
		for _, con := range st.Consumers {
			consumers = append(consumers, con.out())
		}
		d["Shards"], d["Tags"], d["Consumers"] = shards, st.Tags, consumers
		return d
	}
	return nil
}
