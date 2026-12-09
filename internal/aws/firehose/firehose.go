// Package firehose emulates Amazon Data Firehose over JSON 1.1. Direct PUT
// and Kinesis-sourced streams buffer records by size and interval, then
// deliver them to S3 (concatenated as-is, optionally gzipped) or to HTTP
// endpoints. Other destinations (Redshift, OpenSearch, Splunk, Snowflake,
// Iceberg…) are stored and described, but their records are dropped.
package firehose

import (
	"bytes"
	"cmp"
	"compress/gzip"
	crand "crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nrndev/pogi/internal/aws/s3"
	"github.com/nrndev/pogi/internal/core"
)

// Service is the Data Firehose emulator.
type Service struct {
	stop func()
	hub  *core.Hub
	rpc  *core.RPC
	mu   sync.Mutex // guards st; never held while delivering
	work sync.Mutex // serializes polling and delivery, so Flush returns once data is out
	st   state
}

type state struct {
	Streams map[string]*Stream `json:"streams"` // account/region/name
}

// Stream is one Firehose stream and its unflushed buffer.
type Stream struct {
	Name       string            `json:"name"`
	Account    string            `json:"account"`
	Region     string            `json:"region"`
	Type       string            `json:"type"` // DirectPut | KinesisStreamAsSource
	Source     *source           `json:"source,omitempty"`
	Kind       string            `json:"kind"` // destination: S3, ExtendedS3, HttpEndpoint, Redshift…
	Dest       map[string]any    `json:"dest"` // its configuration as sent, plus defaults
	Version    int               `json:"version"`
	Created    time.Time         `json:"created"`
	Deleted    time.Time         `json:"deleted,omitzero"` // set by DeleteDeliveryStream: the stream reads DELETING for a moment
	Updated    time.Time         `json:"updated,omitzero"`
	Tags       map[string]string `json:"tags,omitempty"`
	KeyType    string            `json:"keyType,omitempty"` // set while server-side encryption is on
	KeyARN     string            `json:"keyArn,omitempty"`
	KeyAt      time.Time         `json:"keyAt,omitzero"` // when encryption was last started: it reads ENABLING for a moment
	Buf        [][]byte          `json:"buf,omitempty"`
	BufSize    int               `json:"bufSize,omitempty"`
	BufAt      time.Time         `json:"bufAt,omitzero"`       // arrival of the oldest buffered record
	Checkpoint map[string]string `json:"checkpoint,omitempty"` // Kinesis source: shard → last sequence number read
}

type source struct {
	KinesisStreamARN string
	RoleARN          string `json:",omitempty"`
}

type tag struct {
	Key   string
	Value string
}

type encryption struct{ KeyARN, KeyType string }

// New creates the Firehose service and starts its delivery loop.
func New(hub *core.Hub) *Service {
	s := &Service{hub: hub}
	s.Reset()
	s.rpc = &core.RPC{JSONVersion: "1.1", Ops: map[string]core.Handler{
		"CreateDeliveryStream":          core.H(s.createDeliveryStream),
		"DescribeDeliveryStream":        core.H(s.describeDeliveryStream),
		"ListDeliveryStreams":           core.H(s.listDeliveryStreams),
		"DeleteDeliveryStream":          core.H(s.deleteDeliveryStream),
		"UpdateDestination":             core.H(s.updateDestination),
		"PutRecord":                     core.H(s.putRecord),
		"PutRecordBatch":                core.H(s.putRecordBatch),
		"TagDeliveryStream":             core.H(s.tags),
		"UntagDeliveryStream":           core.H(s.tags),
		"ListTagsForDeliveryStream":     core.H(s.tags),
		"StartDeliveryStreamEncryption": core.H(s.encryption),
		"StopDeliveryStreamEncryption":  core.H(s.encryption),
	}}
	hub.OnDeliver("firehose", s.deliver)
	s.stop = core.Every(time.Second, func(time.Time) { s.work.Lock(); s.poll(); s.flush(false); s.work.Unlock() })
	return s
}

// Close stops the delivery loop and delivers what is still buffered.
func (s *Service) Close() error {
	s.stop()
	s.Flush()
	return nil
}

func (s *Service) Info() core.Info {
	return core.Info{Name: "firehose", Cloud: core.AWS, Title: "Data Firehose", Targets: []string{"Firehose_20150804"}, Signing: []string{"firehose"}, Protocol: "json"}
}

func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) { s.rpc.ServeHTTP(w, r) }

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

func key(account, region, name string) string { return account + "/" + region + "/" + name }

func (ds *Stream) key() string { return key(ds.Account, ds.Region, ds.Name) }

func (ds *Stream) arn() string {
	return core.ARN("firehose", ds.Region, ds.Account, "deliverystream/"+ds.Name)
}

// A new stream reads CREATING for this long, and a deleted one DELETING, as in AWS (which takes tens of
// seconds; a few are enough for a caller to see the state).
var (
	creatingFor = 5 * time.Second
	deletingFor = 3 * time.Second
)

// encStatus is ENABLING for a moment after encryption starts, then ENABLED.
func (ds *Stream) encStatus() string {
	if time.Since(ds.KeyAt) < creatingFor {
		return "ENABLING"
	}
	return "ENABLED"
}

func (ds *Stream) status() string {
	switch {
	case !ds.Deleted.IsZero():
		return "DELETING"
	case time.Since(ds.Created) < creatingFor:
		return "CREATING"
	}
	return "ACTIVE"
}

// stream finds the caller's stream; lock held. Operations that name the stream in the request say "Firehose
// under account N not found."; put says "Firehose not found under account N." (putMsg).
func (s *Service) stream(c *core.Ctx, name string) (*Stream, error) {
	return s.find(c, name, "Firehose under account %s not found.")
}

func (s *Service) find(c *core.Ctx, name, msg string) (*Stream, error) {
	if ds := s.st.Streams[key(c.Account, c.Region, name)]; ds != nil {
		if ds.Deleted.IsZero() || time.Since(ds.Deleted) < deletingFor {
			return ds, nil
		}
		delete(s.st.Streams, ds.key())
	}
	return nil, core.Errorf(400, "ResourceNotFoundException", msg, c.Account)
}

func (ds *Stream) encrypt(e *encryption) {
	ds.KeyType, ds.KeyARN, ds.KeyAt = "", "", time.Time{}
	if e != nil {
		ds.KeyType, ds.KeyARN, ds.KeyAt = cmp.Or(e.KeyType, "AWS_OWNED_CMK"), e.KeyARN, time.Now()
	}
}

// add buffers records; lock held.
func (ds *Stream) add(recs [][]byte) {
	if len(recs) == 0 {
		return
	}
	if len(ds.Buf) == 0 {
		ds.BufAt = time.Now().UTC()
	}
	for _, r := range recs {
		ds.Buf = append(ds.Buf, r)
		ds.BufSize += len(r)
	}
}

// target is what delivery needs from a destination configuration.
type target struct {
	BucketARN             string
	Prefix                string
	CompressionFormat     string
	FileExtension         string
	CustomTimeZone        string
	BufferingHints        struct{ SizeInMBs, IntervalInSeconds int }
	EndpointConfiguration struct{ Url, AccessKey string }
}

func parse(cfg map[string]any) (t target) {
	b, _ := json.Marshal(cfg)
	json.Unmarshal(b, &t)
	return t
}

func bucket(arn string) string { return arn[strings.LastIndex(arn, ":")+1:] }

// ---- destinations ----

// streamInput is the CreateDeliveryStream and UpdateDestination input. raw
// keeps every member so the one destination (…Configuration or …Update) can
// be stored generically.
type streamInput struct {
	DeliveryStreamName                         string
	DeliveryStreamType                         string
	KinesisStreamSourceConfiguration           *source
	DeliveryStreamEncryptionConfigurationInput *encryption
	Tags                                       []tag
	CurrentDeliveryStreamVersionId             string
	DestinationId                              string
	raw                                        map[string]any
}

func (in *streamInput) UnmarshalJSON(b []byte) error {
	type plain streamInput
	if err := json.Unmarshal(b, (*plain)(in)); err != nil {
		return err
	}
	return json.Unmarshal(b, &in.raw)
}

// destination finds the request's single "<Kind><suffix>" member and says which member it was.
func destination(raw map[string]any, suffix string) (kind, member string, cfg map[string]any, err error) {
	var kinds []string
	for k, v := range raw {
		if m, ok := v.(map[string]any); ok && strings.HasSuffix(k, suffix) {
			kind, member, cfg = strings.TrimSuffix(k, suffix), k, m
			kinds = append(kinds, kind)
		}
	}
	switch {
	case len(kinds) == 2 && slices.Contains(kinds, "S3") && slices.Contains(kinds, "ExtendedS3"):
		return "", "", nil, invalid("Exactly one of S3%s or ExtendedS3%s must be specified.", suffix, suffix)
	case len(kinds) != 1:
		return "", "", nil, invalid("Exactly one destination %s is supported for a Firehose", strings.ToLower(strings.TrimPrefix(suffix, "Destination")))
	}
	return kind, member, cfg, nil
}

// fill adds what AWS fills in a destination: buffering hints, compression, logging and encryption options, retry
// options and the backup mode. Only GZIP compression is applied on delivery; other formats are stored as given.
func fill(kind string, cfg map[string]any) {
	switch kind {
	case "S3", "ExtendedS3":
		s3Like(cfg, enabled(cfg, "DynamicPartitioningConfiguration") || enabled(cfg, "DataFormatConversionConfiguration"))
		if kind == "ExtendedS3" {
			if cfg["S3BackupMode"] == nil {
				cfg["S3BackupMode"] = "Disabled"
			}
			if dp := sub(cfg, "DynamicPartitioningConfiguration"); dp != nil && dp["Enabled"] == true && dp["RetryOptions"] == nil {
				dp["RetryOptions"] = map[string]any{"DurationInSeconds": 300}
			}
			normalizeProcessors(cfg)
		}
		if bk := sub(cfg, "S3BackupConfiguration"); bk != nil {
			s3Like(bk, false)
		}
	case "HttpEndpoint", "Iceberg":
		bufferingDefaults(cfg, false)
		if cfg["CloudWatchLoggingOptions"] == nil {
			cfg["CloudWatchLoggingOptions"] = map[string]any{"Enabled": false}
		}
		if cfg["RetryOptions"] == nil {
			cfg["RetryOptions"] = map[string]any{"DurationInSeconds": 300}
		}
		if cfg["S3BackupMode"] == nil {
			cfg["S3BackupMode"] = "FailedDataOnly"
		}
		if kind == "Iceberg" && cfg["AppendOnly"] == nil {
			cfg["AppendOnly"] = false
		}
		if kind == "HttpEndpoint" {
			rc := sub(cfg, "RequestConfiguration")
			if rc == nil {
				rc = map[string]any{}
				cfg["RequestConfiguration"] = rc
			}
			if rc["ContentEncoding"] == nil {
				rc["ContentEncoding"] = "NONE"
			}
			if rc["CommonAttributes"] == nil {
				rc["CommonAttributes"] = []any{}
			}
		}
		if s3 := sub(cfg, "S3Configuration"); s3 != nil {
			s3Like(s3, false)
		}
	}
}

// merge copies src into dst recursively, renaming …Update members to the
// stored names (S3Update → S3Configuration). Lists replace what was there.
func merge(dst, src map[string]any) {
	for k, v := range src {
		switch k {
		case "S3Update":
			k = "S3Configuration"
		case "S3BackupUpdate":
			k = "S3BackupConfiguration"
		}
		m, ok := v.(map[string]any)
		if !ok {
			dst[k] = v
			continue
		}
		d, ok := dst[k].(map[string]any)
		if !ok {
			d = map[string]any{}
			dst[k] = d
		}
		merge(d, m)
	}
}

// asDescription turns a stored configuration into its …Description shape,
// leaving out secrets as DescribeDeliveryStream does.
func asDescription(cfg map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range cfg {
		switch k {
		case "AccessKey", "Password", "PrivateKey", "KeyPassphrase":
			continue
		case "S3Configuration":
			k = "S3DestinationDescription"
			if m, ok := v.(map[string]any); ok {
				v = s3Compat(m)
			}
		case "S3BackupConfiguration":
			k = "S3BackupDescription"
		}
		if m, ok := v.(map[string]any); ok {
			v = asDescription(m)
		}
		out[k] = v
	}
	return out
}

func (ds *Stream) describe() map[string]any {
	desc := asDescription(ds.Dest)
	dest := map[string]any{"DestinationId": destinationID, ds.Kind + "DestinationDescription": desc}
	if ds.Kind == "S3" || ds.Kind == "ExtendedS3" { // AWS reports S3 destinations in both shapes
		ext := maps.Clone(desc)
		if _, set := ext["S3BackupMode"]; !set && ds.Kind == "ExtendedS3" {
			ext["S3BackupMode"] = "Disabled"
		}
		dest["S3DestinationDescription"], dest["ExtendedS3DestinationDescription"] = s3Compat(desc), ext
	}
	enc := map[string]any{"Status": "DISABLED"}
	if ds.KeyType != "" {
		enc = map[string]any{"Status": ds.encStatus(), "KeyType": ds.KeyType}
		if ds.KeyARN != "" {
			enc["KeyARN"] = ds.KeyARN
		}
	}
	d := map[string]any{
		"DeliveryStreamName": ds.Name, "DeliveryStreamARN": ds.arn(), "DeliveryStreamStatus": ds.status(), "DeliveryStreamType": ds.Type,
		"VersionId": strconv.Itoa(ds.Version), "CreateTimestamp": core.Unix(ds.Created), "Destinations": []any{dest},
		"HasMoreDestinations": false,
	}
	if ds.Source == nil { // encryption belongs to the direct put path: a Kinesis-sourced stream reports none
		d["DeliveryStreamEncryptionConfiguration"] = enc
	}
	if !ds.Updated.IsZero() {
		d["LastUpdateTimestamp"] = core.Unix(ds.Updated)
	}
	if ds.Source != nil {
		d["Source"] = map[string]any{"KinesisStreamSourceDescription": map[string]any{
			"KinesisStreamARN": ds.Source.KinesisStreamARN, "RoleARN": ds.Source.RoleARN, "DeliveryStartTimestamp": core.Unix(ds.Created)}}
	}
	return d
}

// destinationID is the id of a stream's one destination; AWS keeps it across updates.
const destinationID = "destinationId-000000000001"

// ---- operations ----

func checkNameOnly(name string) error {
	v := &verr{}
	v.checkName("deliveryStreamName", name)
	return v.err()
}

// iamRoles is what IAM offers: a role's trust policy.
type iamRoles interface {
	RoleTrust(account, name string) (trust string, maxSession int, ok bool)
}

// checkRole refuses a role Firehose cannot assume: a malformed ARN, a role that does not exist, or one whose
// trust policy does not name firehose.amazonaws.com. Without IAM in the emulator it accepts any role.
func (s *Service) checkRole(arn string) error {
	if !roleRe.MatchString(arn) {
		return core.Errorf(400, "InvalidParameterValueException", "Invalid role ARN.")
	}
	r, ok := s.hub.Service("iam").(iamRoles)
	if !ok {
		return nil
	}
	_, _, account, res, _ := core.ParseARN(arn)
	trust, _, found := r.RoleTrust(account, res[strings.LastIndex(res, "/")+1:])
	if !found || !strings.Contains(trust, "firehose.amazonaws.com") {
		return invalid("Firehose is unable to assume role %s. Please check the role provided.", arn)
	}
	return nil
}

// checkEncryption checks a server-side encryption request.
func (s *Service) checkEncryption(e *encryption) error {
	if e == nil {
		return nil
	}
	switch e.KeyType {
	case "CUSTOMER_MANAGED_CMK":
		if e.KeyARN == "" {
			return invalid("KeyARN has to be specified when KeyType is CUSTOMER_MANAGED_CMK")
		}
		if k, ok := s.hub.Service("kms").(interface{ KeyEnabled(string) (bool, bool) }); ok {
			if exists, on := k.KeyEnabled(e.KeyARN); !exists || !on {
				return core.Errorf(400, "InvalidKMSResourceException", "AccessDenied by KMS while using the CMK. Check the key policy to ensure that the KMS grant related apis are allowed. Try again after the key policy has the right permissions.")
			}
		}
	case "AWS_OWNED_CMK":
		if e.KeyARN != "" {
			return invalid("KeyARN must not be specified when KeyType is AWS_OWNED_CMK")
		}
	}
	return nil
}

// checkDest applies the rules AWS enforces on a destination beyond its shape; roles lists the role ARNs to
// try to assume. create is false for an update, whose cfg is the merged result and old the stored one.
func (s *Service) checkDest(c *core.Ctx, kind string, raw, cfg map[string]any) error {
	switch kind {
	case "S3", "ExtendedS3":
		if err := checkPrefixes(str(cfg, "Prefix"), str(cfg, "ErrorOutputPrefix")); err != nil {
			return err
		}
		if enabled(cfg, "DynamicPartitioningConfiguration") {
			bh := sub(cfg, "BufferingHints")
			if n, ok := bh["SizeInMBs"].(float64); ok && n < 64 {
				return invalid("BufferingHints.SizeInMBs must be at least 64 when Dynamic Partitioning is enabled.")
			}
			if n, ok := bh["IntervalInSeconds"].(float64); ok && n < 60 {
				return invalid("BufferingHints.IntervalInSeconds must be at least 60 seconds when Dynamic Partitioning is enabled.")
			}
		}
		if cf, _ := raw["CompressionFormat"].(string); enabled(cfg, "DataFormatConversionConfiguration") && cf != "" && cf != "UNCOMPRESSED" {
			return invalid("The S3 destination's compression format must be set to UNCOMPRESSED when data format conversion is enabled. To enable compression within the converted output format, set the appropriate serialization option in the output format configuration.")
		}
	}
	if list, _ := sub(cfg, "ProcessingConfiguration")["Processors"].([]any); len(list) > 0 {
		for _, p := range list {
			pm, _ := p.(map[string]any)
			if str(pm, "Type") != "Lambda" {
				continue
			}
			params, _ := pm["Parameters"].([]any)
			if !slices.ContainsFunc(params, func(e any) bool { return str(e.(map[string]any), "ParameterName") == "LambdaArn" }) {
				return invalid("LambdaArn is required when Lambda processor is used.")
			}
		}
	}
	switch kind {
	case "Iceberg":
		if str(cfg, "S3BackupMode") == "AllData" {
			return invalid("S3BackupMode.AllData is not supported for Iceberg as destination.")
		}
		list, _ := cfg["DestinationTableConfigurationList"].([]any)
		if len(list) != 1 && !hasProcessor(cfg, "Lambda", "MetadataExtraction") {
			return invalid("A single default destination table configuration must be provided when both Lambda and MetadataExtraction processors are not provided")
		}
	}
	return nil
}

func hasProcessor(cfg map[string]any, types ...string) bool {
	list, _ := sub(cfg, "ProcessingConfiguration")["Processors"].([]any)
	for _, p := range list {
		if pm, ok := p.(map[string]any); ok && slices.Contains(types, str(pm, "Type")) {
			return true
		}
	}
	return false
}

// checkIceberg makes sure every table an Iceberg destination writes to exists in Glue (when Glue runs).
func (s *Service) checkIceberg(c *core.Ctx, cfg map[string]any) error {
	role := str(cfg, "RoleARN")
	deny := invalid("Role %s is not authorized to perform: glue:GetTable for the given table or the table does not exist.", role)
	_, region, _, _, _ := core.ParseARN(str(sub(cfg, "CatalogConfiguration"), "CatalogARN"))
	if region != "" && region != c.Region {
		return deny
	}
	list, _ := cfg["DestinationTableConfigurationList"].([]any)
	for _, e := range list {
		em, _ := e.(map[string]any)
		in := map[string]any{"DatabaseName": str(em, "DestinationDatabaseName"), "Name": str(em, "DestinationTableName")}
		if err := s.hub.Call(c.Account, c.Region, "AWSGlue", "GetTable", in, nil); err != nil {
			var ce *core.Error
			if errors.As(err, &ce) && ce.Code == "ServiceNotEnabled" {
				return nil
			}
			return deny
		}
	}
	return nil
}

func (s *Service) createDeliveryStream(c *core.Ctx, in *streamInput) (any, error) {
	typ := cmp.Or(in.DeliveryStreamType, "DirectPut")
	v := &verr{}
	v.checkName("deliveryStreamName", in.DeliveryStreamName)
	if !inSet("[DirectPut, KinesisStreamAsSource, MSKAsSource, DatabaseAsSource]", typ) { // AWS words this one without the count
		return nil, core.Errorf(400, "ValidationException", "Value at 'deliveryStreamType' failed to satisfy constraint: Member must satisfy enum value set: [DirectPut, KinesisStreamAsSource, MSKAsSource, DatabaseAsSource]")
	}
	if src := in.KinesisStreamSourceConfiguration; src != nil && typ == "KinesisStreamAsSource" {
		v.pattern("kinesisStreamSourceConfiguration.kinesisStreamARN", src.KinesisStreamARN, kinesisRe, `arn:.*:kinesis:[a-zA-Z0-9\-]+:\d{12}:stream/[a-zA-Z0-9_.-]+`)
	}
	var userTags []tag
	for _, t := range in.Tags {
		if !strings.HasPrefix(t.Key, "aws:") {
			userTags = append(userTags, t)
		}
	}
	v.checkTags("tags", userTags)
	kind, member, cfg, derr := destination(in.raw, "DestinationConfiguration")
	if derr == nil {
		v.checkDestination(kind, member, cfg, true)
	}
	if err := v.err(); err != nil {
		return nil, err
	}
	if typ == "KinesisStreamAsSource" && (in.KinesisStreamSourceConfiguration == nil || in.KinesisStreamSourceConfiguration.KinesisStreamARN == "") {
		return nil, invalid("KinesisSourceStreamConfig is mandatory for KinesisStreamAsSource stream type.")
	}
	if derr != nil {
		return nil, derr
	}
	if len(userTags) != len(in.Tags) {
		return nil, invalid("Some tag keys in the request started with 'aws:'. System tags cannot be modified.")
	}
	if err := s.checkDest(c, kind, cfg, cfg); err != nil {
		return nil, err
	}
	// The roles Firehose must assume: the destination's, its S3 configuration's and the Kinesis source's.
	roles := []string{str(cfg, "RoleARN"), str(sub(cfg, "S3Configuration"), "RoleARN")}
	if typ == "KinesisStreamAsSource" {
		roles = append(roles, in.KinesisStreamSourceConfiguration.RoleARN)
	}
	for _, r := range roles {
		if r == "" {
			continue
		}
		if err := s.checkRole(r); err != nil {
			return nil, err
		}
	}
	if err := s.checkEncryption(in.DeliveryStreamEncryptionConfigurationInput); err != nil {
		return nil, err
	}
	if typ == "KinesisStreamAsSource" {
		arn := in.KinesisStreamSourceConfiguration.KinesisStreamARN
		_, region, account, res, _ := core.ParseARN(arn)
		err := s.hub.Call(account, region, "Kinesis_20131202", "DescribeStreamSummary", map[string]any{"StreamARN": arn}, nil)
		var ce *core.Error
		if errors.As(err, &ce) && ce.Code == "ResourceNotFoundException" {
			return nil, invalid("Stream %s under account %s not found.", strings.TrimPrefix(res, "stream/"), account)
		}
	}
	if kind == "Iceberg" {
		if err := s.checkIceberg(c, cfg); err != nil {
			return nil, err
		}
	}
	fill(kind, cfg)
	ds := &Stream{Name: in.DeliveryStreamName, Account: c.Account, Region: c.Region, Type: typ,
		Kind: kind, Dest: cfg, Version: 1, Created: time.Now().UTC(), Tags: map[string]string{}}
	if typ == "KinesisStreamAsSource" {
		ds.Source = in.KinesisStreamSourceConfiguration
	}
	ds.encrypt(in.DeliveryStreamEncryptionConfigurationInput)
	for _, t := range in.Tags {
		ds.Tags[t.Key] = t.Value
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if old := s.st.Streams[ds.key()]; old != nil && (old.Deleted.IsZero() || time.Since(old.Deleted) < deletingFor) {
		return nil, core.Errorf(400, "ResourceInUseException", "Firehose %s under accountId %s already exists", ds.Name, ds.Account)
	}
	s.st.Streams[ds.key()] = ds
	return map[string]string{"DeliveryStreamARN": ds.arn()}, nil
}

func (s *Service) describeDeliveryStream(c *core.Ctx, in *struct{ DeliveryStreamName string }) (any, error) {
	if err := checkNameOnly(in.DeliveryStreamName); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	ds, err := s.stream(c, in.DeliveryStreamName)
	if err != nil {
		return nil, err
	}
	return map[string]any{"DeliveryStreamDescription": ds.describe()}, nil
}

func (s *Service) listDeliveryStreams(c *core.Ctx, in *struct {
	DeliveryStreamType               string
	ExclusiveStartDeliveryStreamName string
	Limit                            *int
}) (any, error) {
	v := &verr{}
	if in.ExclusiveStartDeliveryStreamName != "" {
		v.checkName("exclusiveStartDeliveryStreamName", in.ExclusiveStartDeliveryStreamName)
	}
	if in.Limit != nil {
		if *in.Limit < 1 {
			v.add("limit", "Member must have value greater than or equal to 1")
		}
		if *in.Limit > 10000 {
			v.add("limit", "Member must have value less than or equal to 10000")
		}
	}
	if err := v.err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	names := []string{}
	for _, ds := range s.st.Streams {
		if ds.Account == c.Account && ds.Region == c.Region && ds.Name > in.ExclusiveStartDeliveryStreamName &&
			(ds.Deleted.IsZero() || time.Since(ds.Deleted) < deletingFor) &&
			(in.DeliveryStreamType == "" || in.DeliveryStreamType == ds.Type) {
			names = append(names, ds.Name)
		}
	}
	sort.Strings(names)
	limit := 10
	if in.Limit != nil {
		limit = *in.Limit
	}
	more := len(names) > limit
	return map[string]any{"DeliveryStreamNames": names[:min(len(names), limit)], "HasMoreDeliveryStreams": more}, nil
}

func (s *Service) deleteDeliveryStream(c *core.Ctx, in *struct{ DeliveryStreamName string }) (any, error) {
	if err := checkNameOnly(in.DeliveryStreamName); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	ds, err := s.stream(c, in.DeliveryStreamName)
	if err != nil {
		return nil, err
	}
	if st := ds.status(); st == "CREATING" {
		return nil, core.Errorf(400, "ResourceInUseException", "Firehose %s under account %s cannot be deleted in %s state", ds.Name, c.Account, st)
	}
	// The stream reads DELETING for a moment, then goes. Unflushed records go with it, as AWS gives no guarantee.
	ds.Deleted, ds.Buf, ds.BufSize = time.Now().UTC(), nil, 0
	return nil, nil
}

// esKinds are the destinations that cannot be switched to or from another type.
var esKinds = []string{"Elasticsearch", "Amazonopensearchservice", "AmazonOpenSearchServerless"}

// updateDestination merges into the current destination when the type is the
// same (S3 and ExtendedS3 count as one) and replaces it otherwise.
func (s *Service) updateDestination(c *core.Ctx, in *streamInput) (any, error) {
	v := &verr{}
	v.checkName("deliveryStreamName", in.DeliveryStreamName)
	v.pattern("currentDeliveryStreamVersionId", in.CurrentDeliveryStreamVersionId, versionRe, "[0-9]+")
	kind, member, upd, derr := destination(in.raw, "DestinationUpdate")
	if derr == nil {
		v.checkDestination(kind, member, upd, false)
	}
	if err := v.err(); err != nil {
		return nil, err
	}
	if derr != nil {
		return nil, derr
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	ds, err := s.stream(c, in.DeliveryStreamName)
	if err != nil {
		return nil, err
	}
	if st := ds.status(); st != "ACTIVE" {
		return nil, core.Errorf(400, "ResourceInUseException", "Cannot update firehose: %s when it is in %s status", ds.Name, st)
	}
	if in.CurrentDeliveryStreamVersionId != strconv.Itoa(ds.Version) {
		return nil, core.Errorf(400, "ConcurrentModificationException", "Cannot update firehose: %s since the current version id: %d and specified version id: %s do not match", ds.Name, ds.Version, in.CurrentDeliveryStreamVersionId)
	}
	if in.DestinationId != destinationID {
		return nil, invalid("Destination Id %s not found", in.DestinationId)
	}
	isS3 := func(k string) bool { return k == "S3" || k == "ExtendedS3" }
	same := kind == ds.Kind || isS3(kind) && isS3(ds.Kind)
	switch {
	case same:
	case slices.Contains(esKinds, kind) || slices.Contains(esKinds, ds.Kind):
		return nil, invalid("Changing the destination type to/from Elasticsearch/Amazonopensearchservice/AmazonOpenSearchServerless from/to other destinations is not supported at this time.")
	case kind == "HttpEndpoint" || ds.Kind == "HttpEndpoint":
		return nil, invalid("Changing the destination type to or from HttpEndpoint is not supported at this time.")
	case kind == "Iceberg" || ds.Kind == "Iceberg":
		return nil, invalid("Changing the destination type to or from Iceberg is not supported at this time.")
	}
	dest := map[string]any{}
	if same {
		merge(dest, ds.Dest) // deep copy, so a failed update leaves the stream alone
		if kind != ds.Kind {
			kind = "ExtendedS3"
		}
		if dp, ok := sub(upd, "DynamicPartitioningConfiguration")["Enabled"].(bool); ok && dp != enabled(ds.Dest, "DynamicPartitioningConfiguration") {
			return nil, invalid("Enabling or disabling Dynamic Partitioning is not supported at the moment")
		}
		if str(upd, "S3BackupMode") == "Disabled" && str(ds.Dest, "S3BackupMode") == "Enabled" {
			return nil, invalid("Disabling S3 backup is not currently supported.")
		}
	}
	merge(dest, upd)
	if pc := sub(upd, "ProcessingConfiguration"); pc != nil && pc["Processors"] == nil { // an update that names no processors clears them
		sub(dest, "ProcessingConfiguration")["Processors"] = []any{}
	}
	if err := s.checkDest(c, kind, upd, dest); err != nil {
		return nil, err
	}
	for _, r := range []string{str(upd, "RoleARN"), str(sub(upd, "S3Update"), "RoleARN")} {
		if r == "" {
			continue
		}
		if err := s.checkRole(r); err != nil {
			return nil, err
		}
	}
	if kind == "Iceberg" {
		if err := s.checkIceberg(c, dest); err != nil {
			return nil, err
		}
	}
	fill(kind, dest)
	ds.Kind, ds.Dest = kind, dest
	ds.Version++
	ds.Updated = time.Now().UTC()
	return nil, nil
}

func (s *Service) putRecord(c *core.Ctx, in *struct {
	DeliveryStreamName string
	Record             *struct{ Data []byte }
}) (any, error) {
	v := &verr{}
	v.checkName("deliveryStreamName", in.DeliveryStreamName)
	if in.Record == nil {
		v.add("record", "Member must not be null")
	} else if len(in.Record.Data) > maxRecord {
		v.add("record.data", "Member must have length less than or equal to 1024000")
	}
	if err := v.err(); err != nil {
		return nil, err
	}
	ids, enc, err := s.put(c, in.DeliveryStreamName, [][]byte{in.Record.Data}, true)
	if err != nil {
		return nil, err
	}
	return map[string]any{"RecordId": ids[0], "Encrypted": enc}, nil
}

const (
	maxRecord = 1000 << 10 // 1,024,000 bytes: Firehose's record size limit
	maxBatch  = 4 << 20    // PutRecordBatch's total size limit
)

func (s *Service) putRecordBatch(c *core.Ctx, in *struct {
	DeliveryStreamName string
	Records            []struct{ Data []byte }
}) (any, error) {
	v := &verr{}
	v.checkName("deliveryStreamName", in.DeliveryStreamName)
	switch {
	case len(in.Records) < 1:
		v.add("records", "Member must have length greater than or equal to 1")
	case len(in.Records) > 500:
		v.add("records", "Member must have length less than or equal to 500")
	}
	total := 0
	recs := make([][]byte, len(in.Records))
	for i, r := range in.Records {
		recs[i] = r.Data
		total += len(r.Data)
		if len(r.Data) > maxRecord {
			v.add(fmt.Sprintf("records.%d.member.data", i+1), "Member must have length less than or equal to 1024000")
		}
	}
	if err := v.err(); err != nil {
		return nil, err
	}
	if total > maxBatch {
		return nil, invalid("Records size exceeds 4 MB limit")
	}
	ids, enc, err := s.put(c, in.DeliveryStreamName, recs, true)
	if err != nil {
		return nil, err
	}
	res := make([]map[string]string, len(ids))
	for i, id := range ids {
		res[i] = map[string]string{"RecordId": id}
	}
	return map[string]any{"FailedPutCount": 0, "Encrypted": enc, "RequestResponses": res}, nil
}

// put buffers records on a Direct PUT stream. api is true for a PutRecord call from a client; records
// another service hands over (EventBridge, SNS, CloudWatch Logs…) skip the checks made on clients.
func (s *Service) put(c *core.Ctx, name string, recs [][]byte, api bool) (ids []string, encrypted bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ds, err := s.find(c, name, "Firehose not found under account %s.")
	if err != nil {
		return nil, false, err
	}
	if api {
		if ds.status() == "CREATING" {
			return nil, false, core.Errorf(400, "ResourceNotFoundException", "Firehose %s is not active in %s account.", ds.Name, c.Account)
		}
		if ds.Type == "KinesisStreamAsSource" {
			return nil, false, invalid("This operation is not permitted on KinesisStreamAsSource delivery stream type.")
		}
		if hasProcessor(ds.Dest, "Decompression") && enabled(ds.Dest, "ProcessingConfiguration") {
			return nil, false, core.Errorf(400, "InvalidSourceException", "Put to Firehose failed for AccountId: %s, FirehoseName: %s because the request is not originating from CloudWatch.", c.Account, ds.Name)
		}
	}
	ds.add(recs)
	for range recs {
		ids = append(ids, recordID())
	}
	return ids, ds.KeyType != "", nil
}

// recordID is an opaque id like AWS's: 64 random bytes in standard base64.
func recordID() string {
	b := make([]byte, 64)
	crand.Read(b)
	return base64.StdEncoding.EncodeToString(b)
}

// deliver takes one record from another service (EventBridge, SNS, IoT…).
func (s *Service) deliver(arn string, m *core.Message) error {
	_, region, account, res, _ := core.ParseARN(arn)
	_, _, err := s.put(&core.Ctx{Account: account, Region: region}, strings.TrimPrefix(res, "deliverystream/"), [][]byte{[]byte(m.Body)}, false)
	return err
}

func (s *Service) tags(c *core.Ctx, in *struct {
	DeliveryStreamName   string
	Tags                 []tag
	TagKeys              []string
	ExclusiveStartTagKey string
	Limit                *int
}) (any, error) {
	v := &verr{}
	v.checkName("deliveryStreamName", in.DeliveryStreamName)
	switch c.Op {
	case "TagDeliveryStream":
		if in.Tags == nil {
			v.add("tags", "Member must not be null")
		}
		v.checkTags("tags", in.Tags)
	case "UntagDeliveryStream":
		if len(in.TagKeys) > 50 {
			v.add("tagKeys", "Member must have length less than or equal to 50")
		}
		for _, k := range in.TagKeys {
			if k == "" || len(k) > 128 || !tagKeyRe.MatchString(k) || strings.HasPrefix(k, "aws:") {
				v.add("tagKeys", "Member must satisfy constraint: [Member must have length less than or equal to 128, Member must have length greater than or equal to 1, Member must satisfy regular expression pattern: "+tagKeyShown+"]")
				break
			}
		}
	default:
		if in.Limit != nil {
			if *in.Limit < 1 {
				v.add("limit", "Member must have value greater than or equal to 1")
			}
			if *in.Limit > 50 {
				v.add("limit", "Member must have value less than or equal to 50")
			}
		}
	}
	if err := v.err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	ds, err := s.stream(c, in.DeliveryStreamName)
	if err != nil {
		return nil, err
	}
	switch c.Op {
	case "TagDeliveryStream":
		if ds.Tags == nil {
			ds.Tags = map[string]string{}
		}
		if len(ds.Tags) > 50 || len(ds.Tags)+len(in.Tags) > 50 {
			n := 0
			for _, t := range in.Tags {
				if _, have := ds.Tags[t.Key]; !have {
					n++
				}
			}
			if len(ds.Tags)+n > 50 {
				return nil, core.Errorf(400, "LimitExceededException", "You have exceeded the limit of 50 tags per delivery stream.")
			}
		}
		for _, t := range in.Tags {
			ds.Tags[t.Key] = t.Value
		}
		return nil, nil
	case "UntagDeliveryStream":
		for _, k := range in.TagKeys {
			delete(ds.Tags, k)
		}
		return nil, nil
	}
	list := []tag{}
	for _, k := range core.SortedKeys(ds.Tags) {
		if k > in.ExclusiveStartTagKey {
			list = append(list, tag{k, ds.Tags[k]})
		}
	}
	limit := 50
	if in.Limit != nil {
		limit = *in.Limit
	}
	return map[string]any{"Tags": list[:min(len(list), limit)], "HasMoreTags": len(list) > limit}, nil
}

// encryption records server-side encryption; records are stored as sent.
func (s *Service) encryption(c *core.Ctx, in *struct {
	DeliveryStreamName                         string
	DeliveryStreamEncryptionConfigurationInput *encryption
}) (any, error) {
	if err := checkNameOnly(in.DeliveryStreamName); err != nil {
		return nil, err
	}
	start := c.Op == "StartDeliveryStreamEncryption"
	if start {
		if err := s.checkEncryption(in.DeliveryStreamEncryptionConfigurationInput); err != nil {
			return nil, err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	ds, err := s.find(c, in.DeliveryStreamName, "Firehose under accountId %s not found")
	if err != nil {
		return nil, err
	}
	if start && ds.Source != nil {
		return nil, invalid("Cannot enable encryption for a delivery stream %s with delivery stream type KinesisStreamAsSource", ds.Name)
	}
	verb := map[bool]string{true: "enable", false: "disable"}[start]
	if st := ds.status(); st != "ACTIVE" {
		return nil, core.Errorf(400, "ResourceInUseException", "Cannot %s encryption on firehose: %s when it is in %s status", verb, ds.Name, st)
	}
	if ds.KeyType != "" && ds.encStatus() == "ENABLING" {
		return nil, core.Errorf(400, "ResourceInUseException", "Cannot %s encryption on firehose: %s when encryption is in ENABLING status", verb, ds.Name)
	}
	if !start {
		if ds.KeyType == "" {
			return nil, invalid("Cannot disable encryption on firehose: %s when encryption is already disabled", ds.Name)
		}
		ds.encrypt(nil)
	} else {
		ds.encrypt(cmp.Or(in.DeliveryStreamEncryptionConfigurationInput, &encryption{}))
	}
	return nil, nil
}

// ---- delivery ----

// Flush reads what Kinesis sources have pending and delivers every buffer
// now, whatever its buffering hints say. It returns once delivery is done.
func (s *Service) Flush() {
	s.work.Lock()
	defer s.work.Unlock()
	s.poll()
	s.flush(true)
}

type batch struct {
	ds      *Stream
	name    string
	arn     string
	kind    string
	version int
	t       target
	recs    [][]byte
	size    int
	at      time.Time
}

// flush delivers the buffers that are due (all of them when force) without
// holding s.mu; a failed batch goes back to the front of its buffer.
func (s *Service) flush(force bool) {
	var due []*batch
	s.mu.Lock()
	for _, ds := range s.st.Streams {
		if len(ds.Buf) == 0 {
			continue
		}
		t := parse(ds.Dest)
		if !force && ds.BufSize < t.BufferingHints.SizeInMBs<<20 && time.Since(ds.BufAt) < time.Duration(t.BufferingHints.IntervalInSeconds)*time.Second {
			continue
		}
		due = append(due, &batch{ds, ds.Name, ds.arn(), ds.Kind, ds.Version, t, ds.Buf, ds.BufSize, ds.BufAt})
		ds.Buf, ds.BufSize, ds.BufAt = nil, 0, time.Time{}
	}
	s.mu.Unlock()
	for _, b := range due {
		err := s.send(b)
		if err == nil {
			continue
		}
		s.hub.Log.Warn("firehose delivery failed, will retry", "stream", b.name, "records", len(b.recs), "err", err)
		s.mu.Lock()
		if s.st.Streams[b.ds.key()] == b.ds {
			b.ds.Buf = append(b.recs, b.ds.Buf...)
			b.ds.BufSize += b.size
			b.ds.BufAt = time.Now().UTC() // retry after another buffering interval
		}
		s.mu.Unlock()
	}
}

func (s *Service) send(b *batch) error {
	switch b.kind {
	case "S3", "ExtendedS3":
		return s.toS3(b)
	case "HttpEndpoint":
		return toHTTP(b)
	}
	s.hub.Log.Debug("firehose destination not emulated, records dropped", "stream", b.name, "destination", b.kind, "records", len(b.recs))
	return nil
}

// javaFormat formats t with the Java DateTimeFormatter pattern of !{timestamp:…}: runs of the letters
// y M d D H h m s S a E, and 'quoted text' copied as it is (” is one quote). Other letters stay as written.
func javaFormat(layout string, t time.Time) string {
	var out strings.Builder
	rs := []rune(layout)
	for i := 0; i < len(rs); {
		c := rs[i]
		if c == '\'' {
			i++
			if i < len(rs) && rs[i] == '\'' {
				out.WriteRune('\'')
				i++
				continue
			}
			for i < len(rs) {
				if rs[i] == '\'' {
					if i+1 < len(rs) && rs[i+1] == '\'' {
						out.WriteRune('\'')
						i += 2
						continue
					}
					i++
					break
				}
				out.WriteRune(rs[i])
				i++
			}
			continue
		}
		n := 1
		for i+n < len(rs) && rs[i+n] == c {
			n++
		}
		i += n
		num := func(v int) string { return fmt.Sprintf("%0*d", n, v) }
		switch c {
		case 'y', 'u':
			if n == 2 {
				out.WriteString(fmt.Sprintf("%02d", t.Year()%100))
			} else {
				out.WriteString(num(t.Year()))
			}
		case 'M':
			switch {
			case n == 3:
				out.WriteString(t.Month().String()[:3])
			case n >= 4:
				out.WriteString(t.Month().String())
			default:
				out.WriteString(num(int(t.Month())))
			}
		case 'd':
			out.WriteString(num(t.Day()))
		case 'D':
			out.WriteString(num(t.YearDay()))
		case 'H':
			out.WriteString(num(t.Hour()))
		case 'h':
			out.WriteString(num((t.Hour()+11)%12 + 1))
		case 'm':
			out.WriteString(num(t.Minute()))
		case 's':
			out.WriteString(num(t.Second()))
		case 'S':
			out.WriteString(fmt.Sprintf("%09d", t.Nanosecond())[:min(n, 9)])
		case 'a':
			out.WriteString(t.Format("PM"))
		case 'E':
			if n <= 3 {
				out.WriteString(t.Weekday().String()[:3])
			} else {
				out.WriteString(t.Weekday().String())
			}
		default:
			out.WriteString(strings.Repeat(string(c), n))
		}
	}
	return out.String()
}

var prefixExpr = regexp.MustCompile(`!\{(timestamp:[^}]*|firehose:random-string)\}`)

// expandPrefix fills in !{timestamp:yyyy/MM/dd} and !{firehose:random-string}. A prefix that uses an
// expression gets no automatic YYYY/MM/DD/HH/ after it, as in AWS.
// ponytail: partitionKeyFromQuery and other expressions are left as written.
func expandPrefix(prefix string, at time.Time) (string, bool) {
	if !prefixExpr.MatchString(prefix) {
		return prefix, false
	}
	return prefixExpr.ReplaceAllStringFunc(prefix, func(e string) string {
		if layout, ok := strings.CutPrefix(e[2:len(e)-1], "timestamp:"); ok {
			return javaFormat(layout, at)
		}
		const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
		r := make([]byte, 11)
		for i := range r {
			r[i] = alphabet[rand.IntN(len(alphabet))]
		}
		return string(r)
	}), true
}

// toS3 writes one object: Prefix + YYYY/MM/DD/HH/ + name-version-timestamp-uuid.
func (s *Service) toS3(b *batch) error {
	s3svc, _ := s.hub.Service("s3").(*s3.Service)
	if s3svc == nil {
		return errors.New("s3 is not enabled")
	}
	data, ext := bytes.Join(b.recs, nil), b.t.FileExtension
	if b.t.CompressionFormat == "GZIP" {
		var buf bytes.Buffer
		zw := gzip.NewWriter(&buf)
		zw.Write(data)
		zw.Close()
		data, ext = buf.Bytes(), cmp.Or(ext, ".gz")
	}
	at := b.at.UTC()
	if tz := b.t.CustomTimeZone; tz != "" {
		if loc, err := time.LoadLocation(tz); err == nil {
			at = at.In(loc)
		}
	}
	prefix, custom := expandPrefix(b.t.Prefix, at)
	dated := at.Format("2006/01/02/15/")
	if custom {
		dated = ""
	}
	key := fmt.Sprintf("%s%s%s-%d-%s-%s%s", prefix, dated, b.name, b.version, at.Format("2006-01-02-15-04-05"), core.UUID(), ext)
	return s3svc.Put(bucket(b.t.BucketARN), key, "application/octet-stream", data)
}

var httpClient = &http.Client{Timeout: 30 * time.Second}

// toHTTP posts one request in the Firehose HTTP endpoint delivery format.
func toHTTP(b *batch) error {
	recs := make([]map[string][]byte, len(b.recs))
	for i, r := range b.recs {
		recs[i] = map[string][]byte{"data": r}
	}
	id := core.UUID()
	body, _ := json.Marshal(map[string]any{"requestId": id, "timestamp": time.Now().UnixMilli(), "records": recs})
	req, err := http.NewRequest(http.MethodPost, b.t.EndpointConfiguration.Url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Amz-Firehose-Protocol-Version", "1.0")
	req.Header.Set("X-Amz-Firehose-Request-Id", id)
	req.Header.Set("X-Amz-Firehose-Source-Arn", b.arn)
	if k := b.t.EndpointConfiguration.AccessKey; k != "" {
		req.Header.Set("X-Amz-Firehose-Access-Key", k)
	}
	res, err := httpClient.Do(req)
	if err != nil {
		return err
	}
	res.Body.Close()
	if res.StatusCode/100 != 2 {
		return fmt.Errorf("%s answered %s", b.t.EndpointConfiguration.Url, res.Status)
	}
	return nil
}

// poll moves new records of Kinesis-sourced streams into their buffers,
// reading each shard after its checkpoint (or from the stream's creation).
func (s *Service) poll() {
	type src struct {
		ds      *Stream
		arn     string
		start   time.Time
		checkpt map[string]string
	}
	var srcs []src
	s.mu.Lock()
	for _, ds := range s.st.Streams {
		if ds.Source != nil {
			srcs = append(srcs, src{ds, ds.Source.KinesisStreamARN, ds.Created, maps.Clone(ds.Checkpoint)})
		}
	}
	s.mu.Unlock()
	if len(srcs) == 0 || s.hub.Service("kinesis") == nil {
		return
	}
	for _, x := range srcs {
		recs, checkpt, err := s.read(x.arn, x.start, x.checkpt)
		if err != nil {
			s.hub.Log.Debug("firehose cannot read its Kinesis source", "source", x.arn, "err", err)
		}
		s.mu.Lock()
		if s.st.Streams[x.ds.key()] == x.ds {
			x.ds.add(recs)
			x.ds.Checkpoint = checkpt
		}
		s.mu.Unlock()
	}
}

// read fetches records after each shard's checkpoint through the hub, and
// returns them with the advanced checkpoints.
func (s *Service) read(streamARN string, start time.Time, checkpt map[string]string) ([][]byte, map[string]string, error) {
	_, region, account, _, _ := core.ParseARN(streamARN)
	call := func(op string, in, out any) error {
		return s.hub.Call(account, region, "Kinesis_20131202", op, in, out)
	}
	if checkpt == nil {
		checkpt = map[string]string{}
	}
	var shards struct{ Shards []struct{ ShardId string } }
	if err := call("ListShards", map[string]any{"StreamARN": streamARN}, &shards); err != nil {
		return nil, checkpt, err
	}
	var data [][]byte
	for _, sh := range shards.Shards {
		in := map[string]any{"StreamARN": streamARN, "ShardId": sh.ShardId, "ShardIteratorType": "AT_TIMESTAMP", "Timestamp": core.Unix(start)}
		if seq := checkpt[sh.ShardId]; seq != "" {
			in = map[string]any{"StreamARN": streamARN, "ShardId": sh.ShardId, "ShardIteratorType": "AFTER_SEQUENCE_NUMBER", "StartingSequenceNumber": seq}
		}
		var it struct{ ShardIterator string }
		if err := call("GetShardIterator", in, &it); err != nil {
			return data, checkpt, err
		}
		for iter := it.ShardIterator; iter != ""; {
			var out struct {
				Records []struct {
					Data           []byte
					SequenceNumber string
				}
				NextShardIterator string
			}
			if err := call("GetRecords", map[string]any{"ShardIterator": iter}, &out); err != nil {
				return data, checkpt, err
			}
			if len(out.Records) == 0 {
				break
			}
			for _, r := range out.Records {
				data = append(data, r.Data)
				checkpt[sh.ShardId] = r.SequenceNumber
			}
			iter = out.NextShardIterator
		}
	}
	return data, checkpt, nil
}

// ---- console ----

// Resources lists Firehose streams for the console.
func (s *Service) Resources() []core.Table {
	s.mu.Lock()
	defer s.mu.Unlock()
	t := core.Table{Name: "DeliveryStreams", Columns: []string{"Name", "Region", "Account", "Destination", "Buffered"}}
	for _, k := range core.SortedKeys(s.st.Streams) {
		ds := s.st.Streams[k]
		where, tg := ds.Kind, parse(ds.Dest)
		switch {
		case ds.Kind == "S3" || ds.Kind == "ExtendedS3":
			where = "s3://" + bucket(tg.BucketARN) + "/" + tg.Prefix
		case tg.EndpointConfiguration.Url != "":
			where = tg.EndpointConfiguration.Url
		}
		t.Rows = append(t.Rows, []string{ds.Name, ds.Region, ds.Account, where, strconv.Itoa(len(ds.Buf))})
	}
	return []core.Table{t}
}

// Inspect returns a stream's description, tags and buffer size.
func (s *Service) Inspect(table, id string) any {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range core.SortedKeys(s.st.Streams) {
		if ds := s.st.Streams[k]; ds.Name == id {
			return map[string]any{"DeliveryStreamDescription": ds.describe(), "Tags": ds.Tags, "BufferedRecords": len(ds.Buf), "BufferedBytes": ds.BufSize}
		}
	}
	return nil
}
