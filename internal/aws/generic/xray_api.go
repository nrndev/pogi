package generic

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"maps"
	"math"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

const (
	xraySummaryRange = 24 * time.Hour // the longest window GetTraceSummaries reads
	xrayGraphRange   = 6 * time.Hour  // ... and GetServiceGraph
	xrayFuture       = 15 * time.Minute
	// A page token names where the next page of trace summaries ends. AWS's are long base64 strings.
	xrayTokenPrefix = "pogi/xray/trace-summaries/page-end/"
)

var (
	xrayValMsg   = regexp.MustCompile(`^\d+ validation errors? detected`)
	xrayRetToken = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
)

func init() {
	OnError("xray", func(c *Call, err error) error {
		// A bad member is a ValidationException (the model's InvalidRequestException is for the rest).
		if e := core.AsError(err); e != nil && e.Code == "InvalidRequestException" && xrayValMsg.MatchString(e.Msg) {
			return core.Errorf(http.StatusBadRequest, "ValidationException", "%s", e.Msg)
		}
		if e := core.AsError(err); e != nil && e.Code == "ResourceNotFoundException" && (c.Op == "TagResource" || c.Op == "UntagResource" || c.Op == "ListTagsForResource") {
			arn := str(c.In["ResourceARN"])
			return &core.ErrorWith{E: core.Errorf(http.StatusNotFound, e.Code, "Resource %s not found", arn), Extra: map[string]any{"ResourceName": arn}}
		}
		return err
	})
	Override("xray", "ListTagsForResource", func(c *Call) (map[string]any, error) {
		out, err := c.Default()
		if err == nil && out["Tags"] == nil {
			out["Tags"] = []any{} // AWS lists no tags as an empty list
		}
		return out, err
	})
	for _, op := range []string{"GetTraceSummaries", "GetServiceGraph", "GetTimeSeriesServiceStatistics", "StartTraceRetrieval", "GetInsightSummaries", "PutTelemetryRecords"} {
		Check("xray", op, xrayJSONTypes)
	}
	for op, fn := range map[string]func(*Call) (map[string]any, error){
		"GetServiceGraph": xrayServiceGraph, "GetTraceGraph": xrayTraceGraph, "GetTimeSeriesServiceStatistics": xrayTimeSeries,
		"CreateGroup": xrayCreateGroup, "GetGroup": xrayGetGroup, "GetGroups": xrayGetGroups, "UpdateGroup": xrayUpdateGroup, "DeleteGroup": xrayDeleteGroup,
		"PutResourcePolicy": xrayPutPolicy, "DeleteResourcePolicy": xrayDeletePolicy, "ListResourcePolicies": xrayListPolicies,
		"GetTraceSegmentDestination": xrayGetDest, "UpdateTraceSegmentDestination": xrayUpdateDest,
		"GetIndexingRules": xrayGetIndexing, "UpdateIndexingRule": xrayUpdateIndexing,
		"GetInsightSummaries": xrayInsightSummaries, "GetInsight": xrayInsightMissing, "GetInsightEvents": xrayInsightMissing, "GetInsightImpactGraph": xrayInsightMissing,
		"PutTelemetryRecords": xrayTelemetry, "GetSamplingStatisticSummaries": xraySamplingSummaries,
		"StartTraceRetrieval": xrayStartRetrieval, "ListRetrievedTraces": xrayListRetrieved, "GetRetrievedTracesGraph": xrayRetrievedGraph, "CancelTraceRetrieval": xrayCancelRetrieval,
	} {
		Override("xray", op, fn)
	}
}

func xrayInvalid(c *Call, format string, a ...any) error {
	return c.Err("InvalidRequestException", format, a...)
}

func xrayTS(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

// xrayWindow reads StartTime and EndTime and checks them as X-Ray does: the order, then how long, then how far ahead.
func xrayWindow(c *Call, limit time.Duration, hours string) (start, end time.Time, err error) {
	start, e1 := time.Parse(time.RFC3339Nano, str(c.In["StartTime"]))
	end, e2 := time.Parse(time.RFC3339Nano, str(c.In["EndTime"]))
	if e1 != nil || e2 != nil {
		// a value too far out to read as a date is a client that sent milliseconds for seconds
		if e1 != nil && e2 == nil {
			return start, end, xrayInvalid(c, "End time cannot be earlier than start time")
		}
		return start, end, xrayInvalid(c, "Time range cannot be longer than %s", hours)
	}
	switch {
	case end.Before(start):
		err = xrayInvalid(c, "End time cannot be earlier than start time")
	case end.Sub(start) > limit:
		err = xrayInvalid(c, "Time range cannot be longer than %s", hours)
	case end.After(c.now().Add(xrayFuture)):
		err = xrayInvalid(c, "End time cannot be later than 15 minutes in the future")
	}
	return
}

// ---- groups

const xrayGroupFields = "GroupName GroupARN FilterExpression InsightsConfiguration"

func xrayGroupOut(r *Resource) map[string]any {
	g := map[string]any{"GroupName": r.Name, "GroupARN": r.ARN, "InsightsConfiguration": r.Data["InsightsConfiguration"]}
	if f := str(r.Data["FilterExpression"]); f != "" {
		g["FilterExpression"] = f
	}
	return g
}

func xrayDefaultGroup(c *Call) *Resource {
	return &Resource{Type: "Group", Key: "Default", Name: "Default", ARN: c.arnOf("group/Default", nil), Account: c.Account, Region: c.key(),
		Data: map[string]any{"InsightsConfiguration": map[string]any{"InsightsEnabled": false, "NotificationsEnabled": false}}}
}

// xrayFindGroup finds a group by name or ARN; both given is an error, and so is neither.
func xrayFindGroup(c *Call) (*Resource, error) {
	name, arn := str(c.In["GroupName"]), str(c.In["GroupARN"])
	if name != "" && arn != "" || name == "" && arn == "" {
		return nil, xrayInvalid(c, "Provide either GroupName or GroupARN")
	}
	if arn != "" {
		if !strings.HasPrefix(arn, "arn:") {
			return nil, xrayInvalid(c, "Invalid GroupARN")
		}
		for _, r := range append([]*Resource{xrayDefaultGroup(c)}, c.List("Group")...) {
			if r.ARN == arn {
				return r, nil
			}
		}
		return nil, xrayInvalid(c, "Group not found")
	}
	if name == "Default" {
		return xrayDefaultGroup(c), nil
	}
	if r := c.Get("Group", name); r != nil {
		return r, nil
	}
	return nil, xrayInvalid(c, "Group not found")
}

// xrayGroupFilter reads the group named by a call's GroupName or GroupARN, for the calls that scope their
// answer to a group. It is nil, nil when the call names none.
func xrayGroupFilter(c *Call) (*xexpr, bool, error) {
	name, arn := str(c.In["GroupName"]), str(c.In["GroupARN"])
	if name == "" && arn == "" {
		return nil, false, nil
	}
	if arn != "" && !strings.HasPrefix(arn, "arn:") {
		return nil, false, xrayInvalid(c, "Invalid GroupARN")
	}
	r, err := xrayFindGroup(&Call{Svc: c.Svc, Account: c.Account, Region: c.Region, op: c.op, m: c.m, In: map[string]any{"GroupName": name, "GroupARN": arn}})
	if err != nil {
		return nil, false, xrayInvalid(c, "Group not found.")
	}
	x, _ := xrayParse(str(r.Data["FilterExpression"]))
	return x, true, nil
}

func xrayCheckFilter(c *Call, f string) error {
	if f == "" {
		return xrayInvalid(c, "Filter Expression is empty")
	}
	if _, msg := xrayParse(f); msg != "" {
		return xrayInvalid(c, "%s", msg)
	}
	return nil
}

func xrayInsights(in map[string]any) map[string]any {
	cfg := map[string]any{"InsightsEnabled": false, "NotificationsEnabled": false}
	for k, v := range asMap(in) {
		if v, ok := v.(bool); ok {
			cfg[k] = v
		}
	}
	return cfg
}

func xrayCreateGroup(c *Call) (map[string]any, error) {
	name := str(c.In["GroupName"])
	if err := xrayCheckFilter(c, str(c.In["FilterExpression"])); err != nil {
		return nil, err
	}
	xrayMu.Lock()
	defer xrayMu.Unlock()
	if name == "Default" || c.Get("Group", name) != nil {
		return nil, xrayInvalid(c, "%s already exists", name)
	}
	suffix := make([]byte, 32)
	rand.Read(suffix)
	now := c.now()
	r := &Resource{Type: "Group", Key: name, Name: name, Account: c.Account, Region: c.key(), Created: now, Updated: now,
		Data: map[string]any{"FilterExpression": str(c.In["FilterExpression"]), "InsightsConfiguration": xrayInsights(asMap(c.In["InsightsConfiguration"]))}}
	r.ARN = c.arnOf("group/"+name+"/"+base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(suffix)[:52], nil)
	_, add, _ := takeTags(c.op.in, c.In)
	applyTags(r, add, nil)
	c.Put(r)
	return map[string]any{"Group": xrayGroupOut(r)}, nil
}

func xrayGetGroup(c *Call) (map[string]any, error) {
	r, err := xrayFindGroup(c)
	if err != nil {
		return nil, err
	}
	return map[string]any{"Group": xrayGroupOut(r)}, nil
}

func xrayGetGroups(c *Call) (map[string]any, error) {
	all := []any{xrayGroupOut(xrayDefaultGroup(c))}
	for _, r := range c.List("Group") {
		if r.Name != "Default" {
			all = append(all, xrayGroupOut(r))
		}
	}
	page, next, err := pageOf(c, all, "NextToken", "")
	if err != nil {
		return nil, err
	}
	out := map[string]any{"Groups": page}
	if next != "" {
		out["NextToken"] = next
	}
	return out, nil
}

func xrayUpdateGroup(c *Call) (map[string]any, error) {
	xrayMu.Lock()
	defer xrayMu.Unlock()
	r, err := xrayFindGroup(c)
	if err != nil {
		return nil, err
	}
	if f, ok := c.In["FilterExpression"]; ok && r.Name != "Default" {
		if err := xrayCheckFilter(c, str(f)); err != nil {
			return nil, err
		}
		r.Data["FilterExpression"] = str(f)
	}
	if in := asMap(c.In["InsightsConfiguration"]); in != nil {
		cfg := xrayInsights(r.Data["InsightsConfiguration"].(map[string]any))
		for k, v := range xrayInsights(in) {
			if _, given := in[k]; given {
				cfg[k] = v
			}
		}
		r.Data["InsightsConfiguration"] = cfg
	}
	if r.Name != "Default" {
		r.Updated = c.now()
		c.Put(r)
	}
	return map[string]any{"Group": xrayGroupOut(r)}, nil
}

func xrayDeleteGroup(c *Call) (map[string]any, error) {
	xrayMu.Lock()
	defer xrayMu.Unlock()
	r, err := xrayFindGroup(c)
	if err != nil {
		return nil, err
	}
	if r.Name == "Default" {
		return nil, xrayInvalid(c, "Cannot delete the Default group")
	}
	c.Svc.Delete(c.Account, c.Region, "Group", r.Key)
	return map[string]any{}, nil
}

// ---- resource policies

func xrayPolicyOut(r *Resource) map[string]any {
	return map[string]any{"PolicyName": r.Name, "PolicyDocument": r.Data["PolicyDocument"], "PolicyRevisionId": r.Data["PolicyRevisionId"], "LastUpdatedTime": xrayTS(r.Updated)}
}

// xrayLocksOut says whether a policy denies the caller (any principal of the account, or everyone) the
// PutResourcePolicy call, so that the caller could never change the policy again.
func xrayLocksOut(doc map[string]any, account string) bool {
	stmts := asList(doc["Statement"])
	if m := asMap(doc["Statement"]); m != nil {
		stmts = []any{m}
	}
	for _, s := range stmts {
		st := asMap(s)
		if str(st["Effect"]) != "Deny" {
			continue
		}
		acts := asList(st["Action"])
		if a, ok := st["Action"].(string); ok {
			acts = []any{a}
		}
		hit := false
		for _, a := range acts {
			a := strings.ToLower(str(a))
			hit = hit || a == "*" || a == "xray:*" || a == "xray:putresourcepolicy"
		}
		if !hit {
			continue
		}
		var who []string
		switch p := st["Principal"].(type) {
		case string:
			who = []string{p}
		case map[string]any:
			for _, v := range p {
				if s, ok := v.(string); ok {
					who = append(who, s)
				}
				for _, e := range asList(v) {
					who = append(who, str(e))
				}
			}
		}
		for _, w := range who {
			if w == "*" || strings.Contains(w, ":"+account+":") {
				return true
			}
		}
	}
	return false
}

func xrayPutPolicy(c *Call) (map[string]any, error) {
	name := str(c.In["PolicyName"])
	var doc map[string]any
	if json.Unmarshal([]byte(str(c.In["PolicyDocument"])), &doc) != nil || doc == nil {
		// AWS refuses a malformed policy with the bare error type: no message at all
		return nil, &core.ErrorWith{E: core.Errorf(http.StatusBadRequest, "MalformedPolicyDocumentException", ""), Extra: map[string]any{}}
	}
	xrayMu.Lock()
	defer xrayMu.Unlock()
	old := c.Get("ResourcePolicy", name)
	if id := str(c.In["PolicyRevisionId"]); id != "" && old != nil && id != str(old.Data["PolicyRevisionId"]) {
		return nil, c.Err("InvalidPolicyRevisionIdException", "Another concurrent request has modified the resource policy %s", name)
	}
	if c.In["BypassPolicyLockoutCheck"] != true && xrayLocksOut(doc, c.Account) {
		return nil, c.Err("LockoutPreventionException", "The new resource policy will not allow the caller of this request to call PutResourcePolicy in the future.")
	}
	var compact bytes.Buffer
	_ = json.Compact(&compact, []byte(str(c.In["PolicyDocument"]))) // AWS keeps the document in compact form
	rev := 1
	if old != nil {
		rev, _ = strconv.Atoi(str(old.Data["PolicyRevisionId"]))
		rev++
	}
	now := c.now()
	r := &Resource{Type: "ResourcePolicy", Key: name, Name: name, Account: c.Account, Region: c.key(), Created: now, Updated: now,
		Data: map[string]any{"PolicyDocument": compact.String(), "PolicyRevisionId": strconv.Itoa(rev)}}
	c.Put(r)
	return map[string]any{"ResourcePolicy": xrayPolicyOut(r)}, nil
}

func xrayDeletePolicy(c *Call) (map[string]any, error) {
	name := str(c.In["PolicyName"])
	xrayMu.Lock()
	defer xrayMu.Unlock()
	r := c.Get("ResourcePolicy", name)
	if r == nil {
		return nil, xrayInvalid(c, "The resource policy %s does not exist.", name)
	}
	if id := str(c.In["PolicyRevisionId"]); id != "" && id != str(r.Data["PolicyRevisionId"]) {
		return nil, c.Err("InvalidPolicyRevisionIdException", "Another concurrent request has modified or deleted the resource policy %s", name)
	}
	c.Svc.Delete(c.Account, c.Region, "ResourcePolicy", name)
	return map[string]any{}, nil
}

func xrayListPolicies(c *Call) (map[string]any, error) {
	all := []any{}
	for _, r := range c.List("ResourcePolicy") {
		all = append(all, xrayPolicyOut(r))
	}
	page, next, err := pageOf(c, all, "NextToken", "")
	if err != nil {
		return nil, err
	}
	out := map[string]any{"ResourcePolicies": page}
	if next != "" {
		out["NextToken"] = next
	}
	return out, nil
}

// ---- where segments go

func xrayDest(c *Call) string {
	if r := c.Get("Destination", "account"); r != nil {
		return str(r.Data["Destination"])
	}
	return "XRay"
}

func xrayGetDest(c *Call) (map[string]any, error) {
	return map[string]any{"Destination": xrayDest(c), "Status": "ACTIVE"}, nil
}

// logsPolicies are the resource policies of CloudWatch Logs, which the account's Logs service keeps.
type logsPolicies interface {
	ResourcePolicyDocs(account, region string) []string
}

// xrayCanWriteSpans says whether a Logs resource policy lets X-Ray write to the aws/spans log group.
func xrayCanWriteSpans(c *Call) bool {
	lp, ok := c.Hub().Service("logs").(logsPolicies)
	if !ok {
		return false
	}
	for _, d := range lp.ResourcePolicyDocs(c.Account, c.Region) {
		d = strings.ToLower(d)
		if strings.Contains(d, "xray.amazonaws.com") && (strings.Contains(d, "logs:putlogevents") || strings.Contains(d, "logs:*")) {
			return true
		}
	}
	return false
}

func xrayUpdateDest(c *Call) (map[string]any, error) {
	want := str(c.In["Destination"])
	if want == xrayDest(c) {
		return nil, xrayInvalid(c, "The destination is already set to %s", want)
	}
	if want != "XRay" && !xrayCanWriteSpans(c) {
		return nil, core.Errorf(http.StatusForbidden, "AccessDeniedException", "XRay does not have permission to call PutLogEvents on the aws/spans Log Group. Please verify that your CloudWatch Logs Resource Policies are configured correctly")
	}
	now := c.now()
	c.Put(&Resource{Type: "Destination", Key: "account", Account: c.Account, Region: c.key(), Created: now, Updated: now, Data: map[string]any{"Destination": want}})
	return map[string]any{"Destination": want, "Status": "ACTIVE"}, nil
}

// ---- indexing rules: one built-in rule, Default

func xrayGetIndexing(c *Call) (map[string]any, error) {
	desired, at := 0.0, time.Unix(0, 0)
	if r := c.Get("IndexingRule", "Default"); r != nil {
		desired, _ = number(r.Data["Desired"])
		at = r.Updated
	}
	return map[string]any{"IndexingRules": []any{xrayIndexingOut(desired, at)}}, nil
}

func xrayIndexingOut(desired float64, at time.Time) map[string]any {
	return map[string]any{"Name": "Default", "ModifiedAt": xrayTS(at), "Rule": map[string]any{"Probabilistic": map[string]any{"DesiredSamplingPercentage": desired}}}
}

func xrayUpdateIndexing(c *Call) (map[string]any, error) {
	if str(c.In["Name"]) != "Default" {
		return nil, xrayInvalid(c, "Invalid update request as only default rule updates are allowed")
	}
	p, ok := number(asMap(asMap(c.In["Rule"])["Probabilistic"])["DesiredSamplingPercentage"])
	if !ok {
		return nil, xrayInvalid(c, "Invalid update request: the rule must name a DesiredSamplingPercentage")
	}
	now := c.now()
	c.Put(&Resource{Type: "IndexingRule", Key: "Default", Name: "Default", Account: c.Account, Region: c.key(), Created: now, Updated: now, Data: map[string]any{"Desired": p}})
	return map[string]any{"IndexingRule": xrayIndexingOut(p, now)}, nil
}

// ---- insights: pogi finds none (it has no anomaly detection), so the lists are empty and an id is unknown

func xrayInsightSummaries(c *Call) (map[string]any, error) {
	name, arn := str(c.In["GroupName"]), str(c.In["GroupARN"])
	if name == "" && arn == "" {
		return nil, xrayInvalid(c, "Provide either GroupName or GroupARN")
	}
	if _, _, err := xrayGroupFilter(c); err != nil {
		return nil, err
	}
	return map[string]any{"InsightSummaries": []any{}}, nil
}

func xrayInsightMissing(c *Call) (map[string]any, error) {
	return nil, xrayInvalid(c, "Insight not found")
}

// ---- telemetry from the daemon: checked and dropped

func xrayTelemetry(c *Call) (map[string]any, error) {
	if len(asList(c.In["TelemetryRecords"])) == 0 {
		return nil, xrayInvalid(c, "Telemetry records cannot be empty")
	}
	return map[string]any{}, nil
}

// ---- reading traces

func xrayTraces(c *Call) []*xrayTrace {
	var out []*xrayTrace
	for _, r := range c.List("Trace") {
		out = append(out, xrayLoad(r))
	}
	return out
}

func xrayEvalCtx(c *Call, t *xrayTrace) *xrayCtx {
	return &xrayCtx{t: t, groups: func(name string) (*xexpr, bool) {
		if name == "Default" {
			return nil, true
		}
		r := c.Get("Group", name)
		if r == nil {
			return nil, false
		}
		x, _ := xrayParse(str(r.Data["FilterExpression"]))
		return x, true
	}}
}

// xrayMentionsGroup finds the group names an expression compares group.name with.
func xrayMentionsGroup(x *xexpr, f func(name string)) {
	if x == nil {
		return
	}
	if x.op == "cmp" && x.field == "group.name" {
		f(x.str)
	}
	for _, k := range x.kids {
		xrayMentionsGroup(k, f)
	}
	xrayMentionsGroup(x.sub, f)
}

func xraySummaries(c *Call) (map[string]any, error) {
	start, end, err := xrayWindow(c, xraySummaryRange, "24 hours")
	if err != nil {
		return nil, err
	}
	var filter *xexpr
	if f := str(c.In["FilterExpression"]); f != "" {
		var msg string
		if filter, msg = xrayParse(f); msg != "" {
			return nil, xrayInvalid(c, "%s", msg)
		}
	}
	var missing string
	xrayMentionsGroup(filter, func(n string) {
		if n != "Default" && c.Get("Group", n) == nil {
			missing = n
		}
	})
	if missing != "" {
		return nil, xrayInvalid(c, "Group not found.")
	}
	rangeType := str(c.In["TimeRangeType"])
	if rangeType == "" {
		rangeType = "TraceId"
	}
	if s := asMap(c.In["SamplingStrategy"]); s != nil && c.In["Sampling"] == true || s != nil {
		if str(s["Name"]) == "FixedRate" {
			if rangeType != "Event" {
				return nil, xrayInvalid(c, "Cannot use FixedRate with input time range type: %s. Please try using time range type: Event", rangeType)
			}
			if v, ok := number(s["Value"]); !ok || v < 0 || v > 1 {
				return nil, xrayInvalid(c, "sampling rate must be specified and its value must be between [0, 1]")
			}
		}
	}
	// A window longer than an hour comes in pages. A page covers the part of it inside one clock hour, newest hour first: its ApproximateTime is
	// where that part begins, and the token names where the next page ends.
	pageEnd := end
	if tok := str(c.In["NextToken"]); tok != "" {
		raw, derr := base64.StdEncoding.DecodeString(tok)
		ms, err := strconv.ParseInt(strings.TrimPrefix(string(raw), xrayTokenPrefix), 10, 64)
		if derr != nil || err != nil || !strings.HasPrefix(string(raw), xrayTokenPrefix) {
			return nil, xrayInvalid(c, "Invalid token %s", tok)
		}
		if pageEnd = time.UnixMilli(ms).UTC(); pageEnd.Before(start) || pageEnd.After(end) {
			return nil, xrayInvalid(c, "Invalid token %s", tok)
		}
	}
	pageStart := start // a window of an hour or less is one page
	if end.Sub(start) > time.Hour {
		pageStart = pageEnd.Truncate(time.Hour)
		if pageStart.Equal(pageEnd) {
			pageStart = pageEnd.Add(-time.Hour)
		}
		if pageStart.Before(start) {
			pageStart = start
		}
	}
	var found []*xrayTrace
	processed := 0
	for _, t := range xrayTraces(c) {
		var at time.Time // TraceId (the default): when the trace began; Event: when it last changed; Service: when it ended
		switch rangeType {
		case "Event":
			at = t.updated
		case "Service":
			at = time.Unix(0, int64(t.end*1e9))
		default:
			at = t.begin()
		}
		if at.Before(pageStart) || at.After(pageEnd) || at.Equal(pageStart) && pageStart.After(start) && !pageStart.Equal(pageEnd) && false {
			continue
		}
		processed++
		if filter != nil && !xrayEvalCtx(c, t).eval(filter, &xview{docs: t.docs}) {
			continue
		}
		found = append(found, t)
	}
	slices.SortFunc(found, func(a, b *xrayTrace) int {
		if x := b.begin().Compare(a.begin()); x != 0 {
			return x
		}
		return strings.Compare(a.id, b.id)
	})
	sums := make([]any, 0, len(found))
	for _, t := range found {
		sums = append(sums, t.summary(c.now()))
	}
	out := map[string]any{"TraceSummaries": sums, "TracesProcessedCount": float64(processed), "ApproximateTime": xrayTS(pageStart)}
	if pageStart.After(start) {
		out["NextToken"] = base64.StdEncoding.EncodeToString([]byte(xrayTokenPrefix + strconv.FormatInt(pageStart.UnixMilli(), 10)))
	}
	return out, nil
}

// begin is when the trace started: its earliest segment start_time, not the time inside its id.
func (t *xrayTrace) begin() time.Time {
	if math.IsInf(t.start, 0) {
		return t.idTime
	}
	return time.Unix(0, int64(t.start*1e9)).UTC()
}

func xrayCheckIDs(c *Call, ids []any, what string) error {
	if len(ids) > 5 {
		return xrayInvalid(c, "Exceeding maximum query size: 5")
	}
	seen := map[string]bool{}
	for _, id := range ids {
		s := str(id)
		if !xrayTraceID.MatchString(s) {
			return xrayInvalid(c, "%s", strings.ReplaceAll(what, "{id}", s))
		}
		if seen[s] {
			return xrayInvalid(c, "Containing duplicate trace ids")
		}
		seen[s] = true
	}
	return nil
}

func xrayBatchGet(c *Call) (map[string]any, error) {
	if c.In["NextToken"] != nil && str(c.In["NextToken"]) != "" {
		return nil, xrayInvalid(c, "NextToken is currently not supported")
	}
	ids := asList(c.In["TraceIds"])
	if err := xrayCheckIDs(c, ids, "Invalid trace id {id}: incorrect id format"); err != nil {
		return nil, err
	}
	traces := []any{}
	for _, id := range ids {
		if r := c.Get("Trace", str(id)); r != nil { // an id pogi has no trace for is left out, as AWS does
			t := xrayLoad(r)
			segs := []any{}
			for _, sg := range t.segments {
				sm := maps.Clone(asMap(sg))
				sm["Document"] = xrayCanon(str(sm["Document"]))
				segs = append(segs, sm)
			}
			for _, d := range t.docs { // X-Ray adds a segment for the callee of each remote subsegment, marked inferred
				xrayWalk(d, func(m map[string]any) {
					if m["namespace"] != "remote" || m["id"] == nil {
						return
					}
					sum := sha256.Sum256([]byte(t.id + str(m["id"])))
					id := hex.EncodeToString(sum[:8])
					inf := map[string]any{"id": id, "name": m["name"], "trace_id": t.id, "start_time": m["start_time"], "end_time": m["end_time"], "parent_id": m["id"], "inferred": true}
					doc, _ := json.Marshal(inf)
					segs = append(segs, map[string]any{"Id": id, "Document": string(doc)})
				})
			}
			traces = append(traces, map[string]any{"Id": t.id, "Duration": t.durationOf(&xview{docs: t.docs}), "LimitExceeded": false, "Segments": segs})
		}
	}
	return map[string]any{"Traces": traces, "UnprocessedTraceIds": []any{}}, nil
}

func xrayTraceGraph(c *Call) (map[string]any, error) {
	if str(c.In["NextToken"]) != "" {
		return nil, xrayInvalid(c, "NextToken is currently not supported")
	}
	ids := asList(c.In["TraceIds"])
	if len(ids) == 0 {
		return nil, xrayInvalid(c, "Zero trace ids provided")
	}
	if err := xrayCheckIDs(c, ids, "Invalid traceId. ErrorCode: InvalidId"); err != nil {
		return nil, err
	}
	var ts []*xrayTrace
	for _, id := range ids {
		r := c.Get("Trace", str(id))
		if r == nil {
			return nil, xrayInvalid(c, "Trace id not found")
		}
		ts = append(ts, xrayLoad(r))
	}
	g := xrayGraph(ts, nil)
	return map[string]any{"Services": g["Services"]}, nil
}

func xrayInWindow(t *xrayTrace, start, end time.Time) bool {
	s, e := time.Unix(0, int64(t.start*1e9)), time.Unix(0, int64(t.end*1e9))
	return !e.Before(start) && !s.After(end)
}

func xrayServiceGraph(c *Call) (map[string]any, error) {
	gx, grouped, err := xrayGroupFilter(c)
	if err != nil {
		return nil, err
	}
	start, end, err := xrayWindow(c, xrayGraphRange, "6 hours")
	if err != nil {
		return nil, err
	}
	var ts []*xrayTrace
	for _, t := range xrayTraces(c) {
		if xrayInWindow(t, start, end) && (!grouped || xrayEvalCtx(c, t).eval(gx, &xview{docs: t.docs})) {
			ts = append(ts, t)
		}
	}
	return xrayGraph(ts, nil), nil
}

func xrayTimeSeries(c *Call) (map[string]any, error) {
	gx, grouped, err := xrayGroupFilter(c)
	if err != nil {
		return nil, err
	}
	start, end, err := xrayWindow(c, 7*24*time.Hour, "7 days")
	if err != nil {
		return nil, err
	}
	period := 60
	if p, ok := number(c.In["Period"]); ok {
		period = int(p)
	}
	if period != 60 && period != 300 {
		return nil, xrayInvalid(c, "Time period must be one of [60, 300]")
	}
	match := func(*xsvc) bool { return true }
	if sel := str(c.In["EntitySelectorExpression"]); sel != "" {
		x, msg := xrayParse(sel)
		if msg != "" {
			return nil, xrayInvalid(c, "%s", msg)
		}
		if x.op == "service" {
			match = func(n *xsvc) bool { return n.name == x.names[0] && (x.types[0] == "" || n.typ == x.types[0]) }
		}
	}
	var ts []*xrayTrace
	for _, t := range xrayTraces(c) {
		if xrayInWindow(t, start, end) && (!grouped || xrayEvalCtx(c, t).eval(gx, &xview{docs: t.docs})) {
			ts = append(ts, t)
		}
	}
	return map[string]any{"TimeSeriesServiceStatistics": xrayBuckets(ts, period, match, start, end), "ContainsOldGroupVersions": false}, nil
}

// ---- sampling statistics and targets

// xrayClient is the last report of one client for one rule.
func xrayStatDocs(r *Resource) map[string]any {
	if m, ok := r.Data["Clients"].(map[string]any); ok {
		return m
	}
	return map[string]any{}
}

func xraySamplingSummaries(c *Call) (map[string]any, error) {
	all := []any{}
	for _, r := range c.List("SamplingState") {
		var req, borrowed, sampled float64
		var at string
		for _, d := range xrayStatDocs(r) {
			dm := asMap(d)
			a, _ := number(dm["RequestCount"])
			b, _ := number(dm["BorrowCount"])
			s, _ := number(dm["SampledCount"])
			req, borrowed, sampled = req+a, borrowed+b, sampled+s
			if ts := str(dm["Timestamp"]); ts > at {
				at = ts
			}
		}
		all = append(all, map[string]any{"RuleName": r.Name, "Timestamp": at, "RequestCount": req, "BorrowCount": borrowed, "SampledCount": sampled})
	}
	page, next, err := pageOf(c, all, "NextToken", "")
	if err != nil {
		return nil, err
	}
	out := map[string]any{"SamplingStatisticSummaries": page}
	if next != "" {
		out["NextToken"] = next
	}
	return out, nil
}

// ---- long-term trace retrieval: a job that moves SCHEDULED, RUNNING, COMPLETE as time passes

const (
	xrayRetScheduled = time.Second
	xrayRetRunning   = 3 * time.Second
)

func xrayRetrievalStatus(c *Call, r *Resource) string {
	if s := str(r.Data["Status"]); s != "" {
		return s
	}
	switch age := c.now().Sub(r.Created); {
	case age < xrayRetScheduled:
		return "SCHEDULED"
	case age < xrayRetRunning:
		return "RUNNING"
	}
	return "COMPLETE"
}

func xrayStartRetrieval(c *Call) (map[string]any, error) {
	start, e1 := time.Parse(time.RFC3339Nano, str(c.In["StartTime"]))
	end, e2 := time.Parse(time.RFC3339Nano, str(c.In["EndTime"]))
	if e1 != nil || e2 != nil {
		return nil, c.Invalid("StartTime and EndTime are required timestamps")
	}
	switch {
	case end.Before(start):
		return nil, xrayInvalid(c, "Input parameters invalid for request. End time cannot be earlier than start time")
	case end.Year() > 2100 || start.Year() > 2100:
		return nil, xrayInvalid(c, "Invalid input parameters for starting trace retrieval.End time should not be before the service was generally available.")
	}
	if xrayDest(c) != "CloudWatchLogs" {
		return nil, c.Err("ResourceNotFoundException", "Transaction Search is not enabled: the trace segment destination is %s, not CloudWatchLogs", xrayDest(c))
	}
	b := make([]byte, 32)
	rand.Read(b)
	tok := base64.RawURLEncoding.EncodeToString(b)
	now := c.now()
	ids := []any{}
	for _, id := range asList(c.In["TraceIds"]) {
		ids = append(ids, str(id))
	}
	c.Put(&Resource{Type: "Retrieval", Key: tok, Name: tok, Account: c.Account, Region: c.key(), Created: now, Updated: now,
		Data: map[string]any{"TraceIds": ids, "Start": xrayTS(start), "End": xrayTS(end)}})
	return map[string]any{"RetrievalToken": tok}, nil
}

func xrayRetrieval(c *Call, wording string) (*Resource, error) {
	tok := str(c.In["RetrievalToken"])
	if r := c.Get("Retrieval", tok); r != nil {
		return r, nil
	}
	if wording == "cancel" {
		if xrayRetToken.MatchString(tok) {
			return nil, xrayInvalid(c, "Invalid retrieval token %s passed: Invalid execution id provided: %s", tok, tok)
		}
		return nil, xrayInvalid(c, "Invalid retrieval token %s passed: Invalid Execution Id", tok)
	}
	return nil, xrayInvalid(c, "Invalid execution id %s passed: Invalid Execution Id", tok)
}

// xrayRetrieved are the traces a retrieval found: the stored ones it named whose start is in its window.
func xrayRetrieved(c *Call, r *Resource) []*xrayTrace {
	if xrayRetrievalStatus(c, r) != "COMPLETE" {
		return nil
	}
	start, _ := time.Parse(time.RFC3339Nano, str(r.Data["Start"]))
	end, _ := time.Parse(time.RFC3339Nano, str(r.Data["End"]))
	var out []*xrayTrace
	for _, id := range asList(r.Data["TraceIds"]) {
		if tr := c.Get("Trace", str(id)); tr != nil {
			if t := xrayLoad(tr); xrayInWindow(t, start, end) {
				out = append(out, t)
			}
		}
	}
	return out
}

func xrayListRetrieved(c *Call) (map[string]any, error) {
	if f := str(c.In["TraceFormat"]); f == "" {
		return nil, xrayInvalid(c, "TraceFormat cannot be empty. Valid values are: XRAY, OTEL")
	}
	r, err := xrayRetrieval(c, "list")
	if err != nil {
		return nil, err
	}
	traces := []any{}
	for _, t := range xrayRetrieved(c, r) {
		spans := []any{}
		for _, s := range t.segments {
			sm := asMap(s)
			spans = append(spans, map[string]any{"Id": str(sm["Id"]), "Document": str(sm["Document"])})
		}
		traces = append(traces, map[string]any{"Id": t.id, "Duration": t.durationOf(&xview{docs: t.docs}), "Spans": spans})
	}
	return map[string]any{"RetrievalStatus": xrayRetrievalStatus(c, r), "TraceFormat": str(c.In["TraceFormat"]), "Traces": traces}, nil
}

func xrayRetrievedGraph(c *Call) (map[string]any, error) {
	r, err := xrayRetrieval(c, "graph")
	if err != nil {
		return nil, err
	}
	g := xrayGraph(xrayRetrieved(c, r), nil)
	return map[string]any{"RetrievalStatus": xrayRetrievalStatus(c, r), "Services": g["Services"]}, nil
}

func xrayCancelRetrieval(c *Call) (map[string]any, error) {
	xrayMu.Lock()
	defer xrayMu.Unlock()
	r, err := xrayRetrieval(c, "cancel")
	if err != nil {
		return nil, err
	}
	if xrayRetrievalStatus(c, r) != "COMPLETE" { // a job that is done is left as it is
		r.Data["Status"] = "CANCELLED"
		c.Put(r)
	}
	return map[string]any{}, nil
}

// xrayJSONTypes refuses a request body that sends a number as text, as AWS does: the engine reads
// a numeric string as a number, so the raw body is looked at here.
func xrayJSONTypes(c *Call) error {
	if c.Core == nil {
		return nil
	}
	var body map[string]any
	if json.Unmarshal(c.Core.Payload(), &body) != nil {
		return nil
	}
	for _, k := range []string{"StartTime", "EndTime"} {
		if _, isStr := body[k].(string); isStr {
			return core.Errorf(http.StatusBadRequest, "SerializationException", "STRING_VALUE can not be converted to milliseconds since epoch")
		}
	}
	for _, r := range asList(body["TelemetryRecords"]) {
		for k, v := range asMap(r) {
			if _, isStr := v.(string); isStr && strings.HasPrefix(k, "Segments") {
				return core.Errorf(http.StatusBadRequest, "SerializationException", "STRING_VALUE can not be converted to an Integer")
			}
		}
	}
	return nil
}

// xrayCanon writes a stored segment document the way X-Ray returns it: id, name, start_time, trace_id and end_time first,
// the url of a request before its method, the rest in the order sent, and a number with a fraction as a Java double (1.7E9).
func xrayCanon(doc string) string {
	dec := json.NewDecoder(strings.NewReader(doc))
	dec.UseNumber()
	var b strings.Builder
	if !xrayCanonValue(dec, &b, "", true) {
		return doc
	}
	return b.String()
}

func xrayCanonValue(dec *json.Decoder, b *strings.Builder, key string, top bool) bool {
	tok, err := dec.Token()
	if err != nil {
		return false
	}
	switch v := tok.(type) {
	case json.Delim:
		if v == '[' {
			b.WriteByte('[')
			for first := true; dec.More(); first = false {
				if !first {
					b.WriteByte(',')
				}
				if !xrayCanonValue(dec, b, "", false) {
					return false
				}
			}
			_, err = dec.Token()
			b.WriteByte(']')
			return err == nil
		}
		type kv struct{ k, v string }
		var members []kv
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return false
			}
			var sub strings.Builder
			if !xrayCanonValue(dec, &sub, kt.(string), false) {
				return false
			}
			members = append(members, kv{kt.(string), sub.String()})
		}
		_, err = dec.Token()
		first := []string{}
		if top {
			first = []string{"id", "name", "start_time", "trace_id", "end_time"}
		} else if key == "request" {
			first = []string{"url", "method"}
		}
		rank := func(k string) int {
			if i := slices.Index(first, k); i >= 0 {
				return i
			}
			return len(first)
		}
		slices.SortStableFunc(members, func(x, y kv) int { return rank(x.k) - rank(y.k) })
		b.WriteByte('{')
		for i, m := range members {
			if i > 0 {
				b.WriteByte(',')
			}
			kb, _ := json.Marshal(m.k)
			b.Write(kb)
			b.WriteByte(':')
			b.WriteString(m.v)
		}
		b.WriteByte('}')
		return err == nil
	case json.Number:
		s := v.String()
		if f, err := v.Float64(); err == nil && (strings.ContainsAny(s, ".eE") || key == "start_time" || key == "end_time") {
			s = xrayJavaDouble(f)
		}
		b.WriteString(s)
	default:
		o, _ := json.Marshal(tok)
		b.Write(o)
	}
	return true
}

// xrayJavaDouble formats a float like Java's Double.toString: 2.0, 0.5, 1.7E9.
func xrayJavaDouble(f float64) string {
	if a := math.Abs(f); a != 0 && (a >= 1e7 || a < 1e-3) {
		m, e, _ := strings.Cut(strconv.FormatFloat(f, 'E', -1, 64), "E")
		if !strings.Contains(m, ".") {
			m += ".0"
		}
		n, _ := strconv.Atoi(e)
		return m + "E" + strconv.Itoa(n)
	}
	s := strconv.FormatFloat(f, 'f', -1, 64)
	if !strings.Contains(s, ".") {
		s += ".0"
	}
	return s
}
