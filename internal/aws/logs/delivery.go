package logs

import (
	"crypto/rand"
	"encoding/json"
	"math/big"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// Delivery sources, delivery destinations and deliveries: how AWS services send their vended logs
// to a log group, a bucket or a stream. pogi keeps the records and checks them; it sends nothing.

type DSource struct {
	Name    string   `json:"name"`
	Service string   `json:"service"`
	LogType string   `json:"logType"`
	Arns    []string `json:"arns"`
}

type DDest struct {
	Name   string            `json:"name"`
	Arn    string            `json:"arn"` // the destination resource
	Type   string            `json:"type"`
	Format string            `json:"format,omitempty"`
	Policy string            `json:"policy,omitempty"`
	Tags   map[string]string `json:"tags,omitempty"`
}

type Delivery struct {
	ID        string   `json:"id"`
	Source    string   `json:"source"`
	DestArn   string   `json:"destArn"`
	DestType  string   `json:"destType"`
	Fields    []string `json:"fields,omitempty"`
	Delimiter string   `json:"delimiter,omitempty"`
	HasDelim  bool     `json:"hasDelim,omitempty"` // the delimiter shows even when empty
	Suffix    string   `json:"suffix"`
	Hive      bool     `json:"hive"`
}

// logTypes are the log types each service accepts for a delivery source (as AWS lists them in its error).
var logTypes = map[string]string{
	"bedrock-agentcore": "APPLICATION_LOGS, TRACES, USAGE_LOGS",
	"logs":              "INSIGHTS_QUERY_LOGS",
	"events":            "ERROR_LOGS, INFO_LOGS, TRACES, TRACE_LOGS",
	"s3":                "S3_SERVER_ACCESS_LOGS",
	"securityhub":       "SECURITY_FINDING_LOGS",
}

// recordFields are the fields a delivery carries by default, by log type.
var recordFields = map[string][]string{
	"S3_SERVER_ACCESS_LOGS": strings.Fields("schema_version_id bucket_arn bucket_name request_time bucket_owner_id remote_ip requester request_id operation key_name request_uri http_status error_code bytes_sent_size object_size total_duration turn_around_duration referer user_agent version_id host_id signature_version cipher_suite authentication_type host_header tls_version access_point_arn acl_required source_region"),
	"APPLICATION_LOGS":      strings.Fields("resource_arn event_timestamp account_id request_id session_id span_id trace_id service_name operation request_payload response_payload resource attributes timeUnixNano severityNumber severityText body traceId spanId"),
}

func serviceOf(arn string) string {
	p := strings.SplitN(arn, ":", 4)
	if len(p) < 4 || p[0] != "arn" {
		return ""
	}
	return p[2]
}

func destType(arn string) string {
	switch serviceOf(arn) {
	case "logs":
		return "CWL"
	case "s3":
		return "S3"
	case "firehose":
		return "FH"
	case "xray":
		return "XRAY"
	}
	return "CWL"
}

const alnum = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

func deliveryID() string {
	b := make([]byte, 16)
	for i := range b {
		n, _ := rand.Int(rand.Reader, big.NewInt(int64(len(alnum))))
		b[i] = alnum[n.Int64()]
	}
	return string(b)
}

func noSource() error {
	return core.Errorf(400, "ResourceNotFoundException", "Requested Delivery Source does not exist in this account.")
}
func noDest() error {
	return core.Errorf(400, "ResourceNotFoundException", "Requested Delivery Destination does not exist in this account.")
}
func noDelivery() error {
	return core.Errorf(400, "ResourceNotFoundException", "Requested Delivery does not exist in this account.")
}
func noResourceID() error { return validation("Must specify a valid resourceId. ") }

var (
	nameRe = regexp.MustCompile(`^[\w-]*$`)
	idRe   = regexp.MustCompile(`^[0-9A-Za-z]+$`)
)

// badID checks a delivery name or id as AWS does: empty is "no resourceId", too long or a wrong
// character is a validation error. (The shared input check skips these members: see limitSkip.)
func badID(member, v string, max int, re *regexp.Regexp, pat string) error {
	switch {
	case v == "":
		return noResourceID()
	case len(v) > max:
		return validation("1 validation error detected: Value at '%s' failed to satisfy constraint: Member must have length less than or equal to %d", member, max)
	case !re.MatchString(v):
		return validation("1 validation error detected: Value at '%s' failed to satisfy constraint: Member must satisfy regular expression pattern: %s", member, pat)
	}
	return nil
}

func badName(member, v string) error { return badID(member, v, 60, nameRe, `[\w-]*`) }

// badList checks a filter list of up to 20 items, as AWS words it. pat is the rule for names, "" for ARNs.
func badList(member string, l []string, pat bool) error {
	if l == nil {
		return nil
	}
	const head = "1 validation error detected: Value at '%s' failed to satisfy constraint: Member must have length %s"
	switch {
	case len(l) == 0:
		return validation(head, member, "greater than or equal to 1")
	case len(l) > 20:
		return validation(head, member, "less than or equal to 20")
	case pat:
		for _, n := range l {
			if len(n) > 60 || n == "" || !nameRe.MatchString(n) {
				return validation("1 validation error detected: Value at '%s' failed to satisfy constraint: Member must satisfy constraint: [Member must have length less than or equal to 60, Member must have length greater than or equal to 1, Member must satisfy regular expression pattern: [\\w-]*]", member)
			}
		}
	}
	return nil
}
func inUse(what string) error {
	return core.Errorf(400, "ConflictException", "Could not delete this Delivery %s as it is currently in use. Please delete any Deliveries that reference this resource and try again.", what)
}

func (d *DSource) arn(c *core.Ctx) string {
	return core.ARN("logs", c.Region, c.Account, "delivery-source:"+d.Name)
}

func (d *DDest) arn(c *core.Ctx) string {
	return core.ARN("logs", c.Region, c.Account, "delivery-destination:"+d.Name)
}

func (d *Delivery) arn(c *core.Ctx) string {
	return core.ARN("logs", c.Region, c.Account, "delivery:"+d.ID)
}

// setTags keeps the tags of a delivery resource beside the account's data, by ARN.
func (a *Acct) setTags(arn string, t map[string]string) {
	if len(t) > 0 {
		a.Tags[arn] = t
	}
}

func isDeliveryArn(arn string) bool {
	return strings.Contains(arn, ":delivery:") || strings.Contains(arn, ":delivery-source:") || strings.Contains(arn, ":delivery-destination:")
}

// out is the source as CreateDeliverySource and GetDeliverySource show it: S3 sources carry an (empty)
// configuration, and Get adds a status.
func (d *DSource) out(c *core.Ctx, get bool) map[string]any {
	m := map[string]any{"arn": d.arn(c), "name": d.Name, "service": d.Service, "logType": d.LogType, "resourceArns": d.Arns}
	if d.Service == "s3" {
		m["deliverySourceConfiguration"] = map[string]any{}
		if get {
			m["status"] = "ACTIVE"
		}
	}
	return m
}

func (d *DDest) out(c *core.Ctx) map[string]any {
	m := map[string]any{"arn": d.arn(c), "name": d.Name,
		"deliveryDestinationType":          d.Type,
		"deliveryDestinationConfiguration": map[string]any{"destinationResourceArn": d.Arn}}
	if d.Format != "" {
		m["outputFormat"] = d.Format
	}
	return m
}

func (d *Delivery) out(c *core.Ctx, full bool) map[string]any {
	m := map[string]any{"id": d.ID, "arn": d.arn(c), "deliverySourceName": d.Source,
		"deliveryDestinationArn": d.DestArn, "deliveryDestinationType": d.DestType}
	if full {
		if d.Fields != nil {
			m["recordFields"] = d.Fields
		}
		if d.Delimiter != "" || d.HasDelim {
			m["fieldDelimiter"] = d.Delimiter
		}
		m["s3DeliveryConfiguration"] = map[string]any{"suffixPath": d.Suffix, "enableHiveCompatiblePath": d.Hive}
	}
	return m
}

func (s *Service) putDeliverySource(c *core.Ctx, in *struct {
	Name, ResourceArn, LogType  string
	DeliverySourceConfiguration map[string]string
	Tags                        map[string]string
}) (any, error) {
	svc := serviceOf(in.ResourceArn)
	if opts, ok := logTypes[svc]; ok && !slices.Contains(strings.Split(opts, ", "), in.LogType) {
		return nil, validation("Provided LogType is not valid. Supported options are [%s].", opts)
	}
	if len(in.DeliverySourceConfiguration) > 0 {
		return nil, validation("No delivery source configuration allowed")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.acct(c)
	d := &DSource{Name: in.Name, Service: svc, LogType: in.LogType, Arns: []string{in.ResourceArn}}
	a.setTags(d.arn(c), in.Tags)
	a.DSources[in.Name] = d
	return map[string]any{"deliverySource": d.out(c, false)}, nil
}

func (s *Service) getDeliverySource(c *core.Ctx, in *struct{ Name string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.acct(c).DSources[in.Name]
	if d == nil {
		return nil, noSource()
	}
	return map[string]any{"deliverySource": d.out(c, true)}, nil
}

func (s *Service) deleteDeliverySource(c *core.Ctx, in *struct{ Name string }) (any, error) {
	if err := badName("name", in.Name); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.acct(c)
	if a.DSources[in.Name] == nil {
		return nil, noSource()
	}
	for _, d := range a.Deliveries {
		if d.Source == in.Name {
			return nil, inUse("Source")
		}
	}
	delete(a.Tags, a.DSources[in.Name].arn(c))
	delete(a.DSources, in.Name)
	return nil, nil
}

func (s *Service) describeDeliverySources(c *core.Ctx, in *struct {
	Names, ResourceArns []string
	NextToken           string
	Limit               int
}) (any, error) {
	if err := cmpErr(badList("names", in.Names, true), badList("resourceArns", in.ResourceArns, false)); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.acct(c)
	all := []map[string]any{}
	for _, n := range core.SortedKeys(a.DSources) {
		d := a.DSources[n]
		if (len(in.Names) == 0 || slices.Contains(in.Names, n)) &&
			(len(in.ResourceArns) == 0 || slices.ContainsFunc(d.Arns, func(r string) bool { return slices.Contains(in.ResourceArns, r) })) {
			all = append(all, d.out(c, false))
		}
	}
	return pageList("deliverySources", all, in.NextToken, in.Limit)
}

// pageList answers a list call whose token is invalid with AWS's delivery error.
func pageList(key string, all []map[string]any, token string, limit int) (any, error) {
	start, end, next, err := page(len(all), token, limit, 50)
	if err != nil {
		return nil, validation("Invalid Next Token.")
	}
	res := map[string]any{key: all[start:end]}
	if next != "" {
		res["nextToken"] = next
	}
	return res, nil
}

func (s *Service) putDeliveryDestination(c *core.Ctx, in *struct {
	Name, OutputFormat, DeliveryDestinationType string
	DeliveryDestinationConfiguration            struct{ DestinationResourceArn string }
	Tags                                        map[string]string
}) (any, error) {
	arn := in.DeliveryDestinationConfiguration.DestinationResourceArn
	if arn == "" && in.DeliveryDestinationType == "" {
		return nil, validation("Delivery destination configuration or type must be provided.")
	}
	t := in.DeliveryDestinationType
	if t == "" {
		t = destType(arn)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.acct(c)
	d := &DDest{Name: in.Name, Arn: arn, Type: t, Format: in.OutputFormat}
	a.setTags(d.arn(c), in.Tags)
	if old := a.DDests[in.Name]; old != nil {
		d.Policy = old.Policy
	}
	a.DDests[in.Name] = d
	return map[string]any{"deliveryDestination": d.out(c)}, nil
}

func (s *Service) getDeliveryDestination(c *core.Ctx, in *struct{ Name string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.acct(c).DDests[in.Name]
	if d == nil {
		return nil, noDest()
	}
	return map[string]any{"deliveryDestination": d.out(c)}, nil
}

func (s *Service) deleteDeliveryDestination(c *core.Ctx, in *struct{ Name string }) (any, error) {
	if err := badName("name", in.Name); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.acct(c)
	d := a.DDests[in.Name]
	if d == nil {
		return nil, noDest()
	}
	for _, x := range a.Deliveries {
		if x.DestArn == d.arn(c) {
			return nil, inUse("Destination")
		}
	}
	delete(a.Tags, d.arn(c))
	delete(a.DDests, in.Name)
	return nil, nil
}

func (s *Service) describeDeliveryDestinations(c *core.Ctx, in *struct {
	Names     []string
	NextToken string
	Limit     int
}) (any, error) {
	if err := badList("names", in.Names, true); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.acct(c)
	all := []map[string]any{}
	for _, n := range core.SortedKeys(a.DDests) {
		if len(in.Names) == 0 || slices.Contains(in.Names, n) {
			all = append(all, a.DDests[n].out(c))
		}
	}
	return pageList("deliveryDestinations", all, in.NextToken, in.Limit)
}

// ---- destination policy ----

// goodDeliveryPolicy accepts a policy document whose statements all allow logs:CreateDelivery.
func goodDeliveryPolicy(doc string) bool {
	var p struct{ Statement []struct{ Action any } }
	if json.Unmarshal([]byte(doc), &p) != nil || len(p.Statement) == 0 {
		return false
	}
	for _, st := range p.Statement {
		acts, _ := st.Action.([]any)
		if str, ok := st.Action.(string); ok {
			acts = []any{str}
		}
		if len(acts) == 0 {
			return false
		}
		for _, x := range acts {
			if x != "logs:CreateDelivery" {
				return false
			}
		}
	}
	return true
}

func (s *Service) putDeliveryDestinationPolicy(c *core.Ctx, in *struct{ DeliveryDestinationName, DeliveryDestinationPolicy string }) (any, error) {
	if len(in.DeliveryDestinationPolicy) > 5120 {
		return nil, validation("Delivery Destination Policy is too long.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.acct(c).DDests[in.DeliveryDestinationName]
	if d == nil {
		return nil, noDest()
	}
	if !goodDeliveryPolicy(in.DeliveryDestinationPolicy) {
		return nil, validation("Invalid Delivery Destination resource Policy is provided.")
	}
	d.Policy = in.DeliveryDestinationPolicy
	return map[string]any{"policy": map[string]any{"deliveryDestinationPolicy": d.Policy}}, nil
}

func (s *Service) getDeliveryDestinationPolicy(c *core.Ctx, in *struct{ DeliveryDestinationName string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.acct(c).DDests[in.DeliveryDestinationName]
	if d == nil {
		return nil, noDest()
	}
	if d.Policy == "" {
		return map[string]any{"policy": map[string]any{}}, nil
	}
	return map[string]any{"policy": map[string]any{"deliveryDestinationPolicy": d.Policy}}, nil
}

func (s *Service) deleteDeliveryDestinationPolicy(c *core.Ctx, in *struct{ DeliveryDestinationName string }) (any, error) {
	if err := badName("deliveryDestinationName", in.DeliveryDestinationName); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.acct(c).DDests[in.DeliveryDestinationName]
	if d == nil {
		return nil, noDest()
	}
	if d.Policy == "" {
		return nil, core.Errorf(400, "ResourceNotFoundException", "Delivery Destination Policy does not exist for this Delivery Destination.")
	}
	d.Policy = ""
	return map[string]any{}, nil
}

// ---- deliveries ----

type s3Cfg struct {
	SuffixPath               *string
	EnableHiveCompatiblePath *bool
}

// badSuffix checks the S3 suffix path: empty is allowed, so the shared check skips it (see limitSkip).
func badSuffix(p *string) error {
	if p != nil && len(*p) > 256 {
		return validation("1 validation error detected: Value at 's3DeliveryConfiguration.suffixPath' failed to satisfy constraint: Member must have length less than or equal to 256")
	}
	return nil
}

func badFields(fields []string, logType string) error {
	want, ok := recordFields[logType]
	if !ok {
		return nil
	}
	for _, f := range fields {
		if !slices.Contains(want, f) {
			return validation("Provided invalid record fields")
		}
	}
	return nil
}

func (s *Service) createDelivery(c *core.Ctx, in *struct {
	DeliverySourceName, DeliveryDestinationArn, FieldDelimiter string
	RecordFields                                               []string
	S3DeliveryConfiguration                                    s3Cfg
	Tags                                                       map[string]string
}) (any, error) {
	if err := badSuffix(in.S3DeliveryConfiguration.SuffixPath); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.acct(c)
	src := a.DSources[in.DeliverySourceName]
	if src == nil {
		return nil, noSource()
	}
	var dest *DDest
	for _, d := range a.DDests {
		if d.arn(c) == in.DeliveryDestinationArn {
			dest = d
		}
	}
	if dest == nil {
		return nil, noDest()
	}
	if err := badFields(in.RecordFields, src.LogType); err != nil {
		return nil, err
	}
	// A source wired to the same destination again gets the delivery it already has.
	for _, old := range a.Deliveries {
		if old.Source == src.Name && old.DestArn == in.DeliveryDestinationArn {
			return map[string]any{"delivery": old.out(c, true)}, nil
		}
	}
	d := &Delivery{ID: deliveryID(), Source: src.Name, DestArn: in.DeliveryDestinationArn, DestType: dest.Type,
		Fields: in.RecordFields, Delimiter: in.FieldDelimiter}
	if dest.Type == "S3" { // only an S3 destination has a path to keep
		d.Suffix = "{region}/{yyyy}/{MM}/{dd}/{HH}/"
	}
	a.setTags(d.arn(c), in.Tags)
	if def := defaults(src, dest.Type); def != nil { // the catalog says what a delivery of this log type starts with
		if d.Fields == nil {
			d.Fields, _ = anyStrings(def["recordFields"])
		}
		if v, ok := def["fieldDelimiter"].(string); ok && d.Delimiter == "" {
			d.Delimiter, d.HasDelim = v, true
		}
	}
	if d.Fields == nil {
		d.Fields = recordFields[src.LogType]
	}
	if p := in.S3DeliveryConfiguration.SuffixPath; p != nil && (*p != "" || dest.Type != "S3") { // an empty path keeps an S3 default
		d.Suffix = *p
	}
	if h := in.S3DeliveryConfiguration.EnableHiveCompatiblePath; h != nil {
		d.Hive = *h
	}
	a.Deliveries[d.ID] = d
	if dest.Type == "CWL" { // AWS writes a stream into the group to prove it can deliver
		if g, err := s.group(c, "", dest.Arn); err == nil {
			if name := "log_stream_created_by_aws_to_validate_log_delivery_subscriptions"; g.Streams[name] == nil {
				g.Streams[name] = &Stream{Name: name, Created: time.Now().UnixMilli()}
			}
		}
	}
	out := d.out(c, true)
	if p := in.S3DeliveryConfiguration.SuffixPath; p != nil && *p == "" { // the answer echoes an empty path; later reads show the default
		if cfg, ok := out["s3DeliveryConfiguration"].(map[string]any); ok {
			cfg["suffixPath"] = ""
		}
	}
	return map[string]any{"delivery": out}, nil
}

func (s *Service) delivery(c *core.Ctx, id string) (*Delivery, error) {
	if err := badID("id", id, 64, idRe, "^[0-9A-Za-z]+$"); err != nil {
		return nil, err
	}
	if d := s.acct(c).Deliveries[id]; d != nil {
		return d, nil
	}
	return nil, noDelivery()
}

func (s *Service) getDelivery(c *core.Ctx, in *struct{ Id string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.delivery(c, in.Id)
	if err != nil {
		return nil, err
	}
	return map[string]any{"delivery": d.out(c, true)}, nil
}

func (s *Service) deleteDelivery(c *core.Ctx, in *struct{ Id string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.delivery(c, in.Id)
	if err != nil {
		return nil, err
	}
	delete(s.acct(c).Tags, d.arn(c))
	delete(s.acct(c).Deliveries, d.ID)
	return nil, nil
}

func (s *Service) updateDeliveryConfiguration(c *core.Ctx, in *struct {
	Id, FieldDelimiter      string
	RecordFields            []string
	S3DeliveryConfiguration s3Cfg
}) (any, error) {
	if err := badSuffix(in.S3DeliveryConfiguration.SuffixPath); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.delivery(c, in.Id)
	if err != nil {
		return nil, err
	}
	if in.RecordFields != nil {
		src := s.acct(c).DSources[d.Source]
		if src == nil || !selectable(src, d.DestType) {
			return nil, validation("Record fields selection is not supported by this Delivery Source.")
		}
		if err := badFields(in.RecordFields, src.LogType); err != nil {
			return nil, err
		}
		d.Fields = in.RecordFields
	}
	if in.FieldDelimiter != "" {
		d.Delimiter = in.FieldDelimiter
	}
	if p := in.S3DeliveryConfiguration.SuffixPath; p != nil {
		d.Suffix = *p
	}
	if h := in.S3DeliveryConfiguration.EnableHiveCompatiblePath; h != nil {
		d.Hive = *h
	}
	return map[string]any{}, nil
}

func (s *Service) describeDeliveries(c *core.Ctx, in *struct {
	DeliverySourceNames []string
	NextToken           string
	Limit               int
}) (any, error) {
	if err := badList("deliverySourceNames", in.DeliverySourceNames, true); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	all := []map[string]any{}
	a := s.acct(c)
	for _, id := range core.SortedKeys(a.Deliveries) {
		if d := a.Deliveries[id]; len(in.DeliverySourceNames) == 0 || slices.Contains(in.DeliverySourceNames, d.Source) {
			all = append(all, d.out(c, false))
		}
	}
	return pageList("deliveries", all, in.NextToken, in.Limit)
}

// cmpErr is the first error of a list of them.
func cmpErr(errs ...error) error {
	for _, e := range errs {
		if e != nil {
			return e
		}
	}
	return nil
}

// defaults is what a delivery of this source to this destination type starts with, from the catalog.
func defaults(src *DSource, destType string) map[string]any {
	if t := templateFor(src.Service, src.LogType, destType); t != nil {
		m, _ := t["defaultDeliveryConfigValues"].(map[string]any)
		return m
	}
	return nil
}

func anyStrings(v any) ([]string, bool) {
	l, ok := v.([]any)
	var out []string
	for _, e := range l {
		if s, isStr := e.(string); isStr {
			out = append(out, s)
		}
	}
	return out, ok
}

// selectable says whether a caller may choose the record fields: the catalog allows it when some field is optional.
func selectable(src *DSource, destType string) bool {
	if t := templateFor(src.Service, src.LogType, destType); t != nil {
		fs, _ := t["allowedFields"].([]any)
		return slices.ContainsFunc(fs, func(f any) bool { m, _ := f.(map[string]any); return m["mandatory"] == false })
	}
	return recordFields[src.LogType] != nil
}
