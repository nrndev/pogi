package generic

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// X-Ray. PutTraceSegments checks each segment document and keeps good ones as
// one "Trace" resource per trace ID (so snapshots and reset include them);
// GetTraceSummaries and BatchGetTraces read them back. Sampling rules are
// "SamplingRule" resources, plus the built-in Default rule that real X-Ray
// always has. Not done: the UDP daemon, service graphs, insights and filter
// expressions.
const (
	xrayMaxDoc       = 64 * 1024
	xrayRetention    = 30 * 24 * time.Hour // X-Ray keeps traces 30 days
	xrayMaxTraces    = 1000                // ponytail: fixed cap, oldest traces go first; make it a flag if tests need more
	xrayMaxSegments  = 500                 // per trace, so one trace cannot grow without bound
	xrayPageSize     = 100
	xrayTargetTTL    = time.Minute // how long a reservoir quota in a sampling target is good for
	xrayTargetPeriod = 10          // seconds between a client's target requests
)

var (
	xrayMu      sync.Mutex // PutTraceSegments reads then rewrites traces
	xrayHexID   = regexp.MustCompile(`^[0-9a-f]{16}$`)
	xrayTraceID = regexp.MustCompile(`^1-[0-9a-f]{8}-[0-9a-f]{24}$`)
)

func init() {
	Override("xray", "PutTraceSegments", xrayPut)
	Override("xray", "GetTraceSummaries", xraySummaries)
	Override("xray", "BatchGetTraces", xrayBatchGet)
	Override("xray", "CreateSamplingRule", xrayCreateRule)
	Override("xray", "UpdateSamplingRule", xrayUpdateRule)
	Override("xray", "DeleteSamplingRule", xrayDeleteRule)
	Override("xray", "GetSamplingRules", xrayRules)
	Override("xray", "GetSamplingTargets", xrayTargets)
	Override("xray", "PutEncryptionConfig", xrayPutEncryption)
	Override("xray", "GetEncryptionConfig", xrayGetEncryption)
}

// xrayBad is the entry of UnprocessedTraceSegments for a document that was refused: AWS names the code
// in the message, and leaves the Id out when the document has none to give.
func xrayBad(id, code, what string) map[string]any {
	m := map[string]any{"ErrorCode": code, "Message": "Invalid " + what + ". ErrorCode: " + code}
	if id != "" {
		m["Id"] = id
	}
	return m
}

// xrayCheck returns the parsed segment, or the entry that says what is wrong with it.
func xrayCheck(doc string) (seg map[string]any, id string, bad map[string]any) {
	if len(doc) > xrayMaxDoc {
		return nil, "", xrayBad("", "ParseError", "segment")
	}
	var v any
	if err := json.Unmarshal([]byte(doc), &v); err != nil {
		return nil, "", xrayBad("", "ParseError", "segment")
	}
	seg, ok := v.(map[string]any)
	if !ok {
		return nil, "", xrayBad("", "ParseError", "entity")
	}
	id = str(seg["id"])
	_, hasEnd := seg["end_time"].(float64)
	_, hasStart := seg["start_time"].(float64)
	code := ""
	switch {
	case seg["id"] == nil:
		code = "MissingId"
	case seg["trace_id"] == nil:
		code = "MissingTraceId"
	case str(seg["name"]) == "":
		code = "MissingName"
	case !hasStart:
		code = "MissingStartTime"
	case !hasEnd && seg["in_progress"] != true:
		code = "MissingEndTime"
	case !xrayHexID.MatchString(id):
		code = "InvalidId"
	case !xrayTraceID.MatchString(str(seg["trace_id"])):
		code = "InvalidTraceId"
	}
	if code != "" {
		return nil, id, xrayBad(id, code, "segment")
	}
	return seg, id, nil
}

func xrayPut(c *Call) (map[string]any, error) {
	if len(asList(c.In["TraceSegmentDocuments"])) == 0 {
		return nil, c.Err("InvalidRequestException", "Segments can not be empty")
	}
	xrayMu.Lock()
	defer xrayMu.Unlock()
	now := c.now()
	bad := []any{}
	traces := map[string]*Resource{}
	for _, d := range asList(c.In["TraceSegmentDocuments"]) {
		doc := str(d)
		seg, id, problem := xrayCheck(doc)
		if problem != nil {
			bad = append(bad, problem)
			continue
		}
		tid := str(seg["trace_id"])
		r := traces[tid]
		if r == nil {
			if r = c.Get("Trace", tid); r == nil {
				r = &Resource{Type: "Trace", Key: tid, Name: tid, Account: c.Account, Region: c.key(), Data: map[string]any{}, Created: now}
			}
			traces[tid] = r
		}
		segs := asList(r.Data["Segments"])
		entry := map[string]any{"Id": id, "Document": doc}
		if i := slices.IndexFunc(segs, func(s any) bool { return str(asMap(s)["Id"]) == id }); i >= 0 {
			segs[i] = entry // the same segment sent again (now finished) replaces the old one
		} else if len(segs) >= xrayMaxSegments {
			bad = append(bad, map[string]any{"Id": id, "ErrorCode": "LimitExceeded", "Message": "trace already has the most segments pogi keeps"})
			continue
		} else {
			segs = append(segs, entry)
		}
		r.Data["Segments"] = segs
	}
	for _, r := range traces {
		r.Updated = now
		c.Put(r)
	}
	xrayPrune(c, now)
	return map[string]any{"UnprocessedTraceSegments": bad}, nil
}

// xrayPrune drops traces past the retention time, then the oldest ones past the cap.
func xrayPrune(c *Call, now time.Time) {
	var keep []*Resource
	for _, r := range c.List("Trace") { // oldest first
		if now.Sub(r.Updated) > xrayRetention {
			c.Svc.Delete(c.Account, c.Region, "Trace", r.Key)
		} else {
			keep = append(keep, r)
		}
	}
	for len(keep) > xrayMaxTraces {
		c.Svc.Delete(c.Account, c.Region, "Trace", keep[0].Key)
		keep = keep[1:]
	}
}

// xrayTrace is a trace worked out from its stored segments.
type xrayTrace struct {
	id                   string
	start, end, response float64
	partial              bool
	http                 map[string]any
	segments             []any
	docs                 []map[string]any // the parsed segment documents
	svcs                 []*xsvc          // worked out on first use (see nodes)
	calls                []*xcall
	idTime               time.Time
	updated              time.Time
}

// ---- sampling

// xrayDefault is the Default rule real X-Ray always has.
func xrayDefault(c *Call) *Resource {
	if r := c.Get("SamplingRule", "Default"); r != nil {
		return r
	}
	now := time.Unix(0, 0).UTC() // ponytail: the built-in rule has no real creation time
	return &Resource{Type: "SamplingRule", Key: "Default", Name: "Default", ARN: c.arnOf("sampling-rule/Default", nil), Account: c.Account, Region: c.key(), Created: now, Updated: now,
		Data: map[string]any{"RuleName": "Default", "Priority": 10000.0, "FixedRate": 0.05, "ReservoirSize": 1.0, "ServiceName": "*", "ServiceType": "*",
			"Host": "*", "HTTPMethod": "*", "URLPath": "*", "ResourceARN": "*", "Version": 1.0, "Attributes": map[string]any{}}}
}

func xrayRecord(r *Resource) map[string]any {
	rule := map[string]any{}
	for k, v := range r.Data {
		rule[k] = v
	}
	rule["RuleName"], rule["RuleARN"] = r.Name, r.ARN
	return map[string]any{"SamplingRule": rule, "CreatedAt": r.Created.Format(time.RFC3339Nano), "ModifiedAt": r.Updated.Format(time.RFC3339Nano)}
}

// xrayRule finds a rule by RuleName or RuleARN (the Default rule always exists).
func xrayRule(c *Call, name, arn string) *Resource {
	if arn != "" {
		for _, r := range append([]*Resource{xrayDefault(c)}, c.List("SamplingRule")...) {
			if r.ARN == arn {
				return r
			}
		}
		return nil
	}
	if name == "Default" {
		return xrayDefault(c)
	}
	return c.Get("SamplingRule", name)
}

// xrayCheckUpdate refuses an update whose numbers are out of range. (CreateSamplingRule's are checked
// against the model before the call gets here; AWS words the update's own failure plainly.)
func xrayCheckUpdate(c *Call, m map[string]any) error {
	f, hasF := number(m["FixedRate"])
	p, hasP := number(m["Priority"])
	n, hasN := number(m["ReservoirSize"])
	if hasF && (f < 0 || f > 1) || hasP && (p < 1 || p > 9999) || hasN && n < 0 {
		return xrayInvalid(c, "Invalid update request for sampling rule")
	}
	return nil
}

func xrayCreateRule(c *Call) (map[string]any, error) {
	m := asMap(c.In["SamplingRule"])
	name := str(m["RuleName"])
	if name == "" {
		return nil, c.Invalid("SamplingRule.RuleName is required")
	}
	if arn := str(m["ResourceARN"]); arn != "*" && !strings.HasPrefix(arn, "arn:") {
		return nil, xrayInvalid(c, "Invalid resource ARN: %s. Malformed ARN - doesn't start with 'arn:'", arn)
	}
	xrayMu.Lock()
	defer xrayMu.Unlock()
	if xrayRule(c, name, "") != nil {
		return nil, xrayInvalid(c, "Sampling rule already exists")
	}
	if _, ok := m["Attributes"]; !ok {
		m["Attributes"] = map[string]any{}
	}
	now := c.now()
	r := &Resource{Type: "SamplingRule", Key: name, Name: name, Account: c.Account, Region: c.key(), Data: m, Created: now, Updated: now}
	r.ARN = c.arnOf("sampling-rule/"+name, nil)
	_, add, _ := takeTags(c.op.in, c.In)
	applyTags(r, add, nil)
	c.Put(r)
	return map[string]any{"SamplingRuleRecord": xrayRecord(r)}, nil
}

func xrayUpdateRule(c *Call) (map[string]any, error) {
	u := asMap(c.In["SamplingRuleUpdate"])
	xrayMu.Lock()
	defer xrayMu.Unlock()
	r := xrayRule(c, str(u["RuleName"]), str(u["RuleARN"]))
	if r == nil {
		return nil, xrayInvalid(c, "Sampling rule does not exist")
	}
	if err := xrayCheckUpdate(c, u); err != nil {
		return nil, err
	}
	for k, v := range u {
		if k != "RuleName" && k != "RuleARN" {
			r.Data[k] = v
		}
	}
	r.Updated = c.now()
	c.Put(r)
	return map[string]any{"SamplingRuleRecord": xrayRecord(r)}, nil
}

func xrayDeleteRule(c *Call) (map[string]any, error) {
	xrayMu.Lock()
	defer xrayMu.Unlock()
	r := xrayRule(c, str(c.In["RuleName"]), str(c.In["RuleARN"]))
	if r == nil {
		return nil, xrayInvalid(c, "Sampling rule does not exist")
	}
	if r.Name == "Default" {
		return nil, xrayInvalid(c, "Cannot delete default sampling rule")
	}
	c.Svc.Delete(c.Account, c.Region, "SamplingRule", r.Key)
	c.Svc.Delete(c.Account, c.Region, "SamplingState", r.Key)
	return map[string]any{"SamplingRuleRecord": xrayRecord(r)}, nil
}

func xrayRules(c *Call) (map[string]any, error) {
	rules := []*Resource{xrayDefault(c)}
	for _, r := range c.List("SamplingRule") {
		if r.Name != "Default" {
			rules = append(rules, r)
		}
	}
	slices.SortStableFunc(rules, func(a, b *Resource) int {
		pa, _ := number(a.Data["Priority"])
		pb, _ := number(b.Data["Priority"])
		if pa != pb {
			return int(pa - pb)
		}
		return strings.Compare(a.Name, b.Name)
	})
	recs := make([]any, len(rules))
	for i, r := range rules {
		recs[i] = xrayRecord(r)
	}
	page, next, err := pageOf(c, recs, "NextToken", "Limit")
	if err != nil {
		return nil, err
	}
	out := map[string]any{"SamplingRuleRecords": page}
	if next != "" {
		out["NextToken"] = next
	}
	return out, nil
}

// xrayTargets answers a client's statistics report. The first report for a rule starts the rule's allocation
// cycle and gets only the fixed rate. After that, one client at a time holds the rule's reservoir (for the
// target period, which the quota's TTL says); the others are told they hold none.
func xrayTargets(c *Call) (map[string]any, error) {
	xrayMu.Lock()
	defer xrayMu.Unlock()
	docs, unproc := []any{}, []any{}
	var last time.Time
	now := c.now()
	for _, d := range asList(c.In["SamplingStatisticsDocuments"]) {
		dm := asMap(d)
		name := str(dm["RuleName"])
		r := xrayRule(c, name, "")
		if r == nil {
			unproc = append(unproc, map[string]any{"RuleName": name, "ErrorCode": "400", "Message": "Unknown rule"})
			continue
		}
		rate, _ := number(r.Data["FixedRate"])
		size, _ := number(r.Data["ReservoirSize"])
		doc := map[string]any{"RuleName": name, "FixedRate": rate}
		st := c.Get("SamplingState", name)
		first := st == nil
		if first {
			st = &Resource{Type: "SamplingState", Key: name, Name: name, Account: c.Account, Region: c.key(), Created: now, Data: map[string]any{}}
		}
		clients := xrayStatDocs(st)
		client := str(dm["ClientID"])
		clients[client] = map[string]any{"RequestCount": dm["RequestCount"], "SampledCount": dm["SampledCount"], "BorrowCount": dm["BorrowCount"], "Timestamp": str(dm["Timestamp"])}
		st.Data["Clients"] = clients
		if !first {
			holder, expiry := str(st.Data["Holder"]), time.Time{}
			if e, ok := number(st.Data["Expiry"]); ok {
				expiry = time.Unix(0, int64(e*1e9))
			}
			quota := 0.0
			if holder == "" || holder == client || !expiry.After(now) {
				st.Data["Holder"], expiry, quota = client, now.Add(xrayTargetTTL), size
				st.Data["Expiry"] = float64(expiry.UnixNano()) / 1e9
			}
			doc["ReservoirQuota"] = quota
			doc["ReservoirQuotaTTL"] = xrayTS(expiry)
			doc["Interval"] = float64(xrayTargetPeriod)
		}
		st.Updated = now
		c.Put(st)
		docs = append(docs, doc)
		if r.Updated.After(last) {
			last = r.Updated
		}
	}
	for _, r := range c.List("SamplingRule") {
		if r.Updated.After(last) {
			last = r.Updated
		}
	}
	return map[string]any{"SamplingTargetDocuments": docs, "UnprocessedStatistics": unproc, "LastRuleModification": xrayTS(last)}, nil
}

// ---- encryption: one setting per account and region; real X-Ray starts with NONE (its own keys).

func xrayGetEncryption(c *Call) (map[string]any, error) {
	cfg := map[string]any{"Type": "NONE", "Status": "ACTIVE"}
	if r := c.Get("EncryptionConfig", "config"); r != nil {
		cfg = r.Data
	}
	return map[string]any{"EncryptionConfig": cfg}, nil
}

func xrayPutEncryption(c *Call) (map[string]any, error) {
	typ := str(c.In["Type"])
	if typ == "KMS" && str(c.In["KeyId"]) == "" {
		return nil, xrayInvalid(c, "Key ID is required for type KMS")
	}
	cfg := map[string]any{"Type": typ, "Status": "ACTIVE"}
	if typ == "KMS" {
		cfg["KeyId"] = str(c.In["KeyId"])
	}
	now := c.now()
	c.Put(&Resource{Type: "EncryptionConfig", Key: "config", Account: c.Account, Region: c.key(), Data: cfg, Created: now, Updated: now})
	return map[string]any{"EncryptionConfig": cfg}, nil
}
