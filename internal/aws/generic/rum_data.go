package generic

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// CloudWatch RUM, the parts that live inside an app monitor: its resource policy, its metrics destinations, its
// metric definitions and the events it received. They are "_" members of the monitor's data (so they go with it
// when it is deleted), changed under the service lock so that two writers cannot both win.

var rumNamePat = regexp.MustCompile(`^[.\-_#A-Za-z0-9]+$`)

// rumWith runs fn on the stored app monitor the call names, under the service lock. The monitor's name is checked
// first, then its existence.
func rumWith(c *Call, fn func(r *Resource) (map[string]any, error)) (map[string]any, error) {
	name := rumNameOf(c)
	if strings.HasPrefix(name, ".") || !rumNamePat.MatchString(name) {
		return nil, c.Invalid("1 validation error detected: Value '%s' at 'name' failed to satisfy constraint: Member must satisfy regular expression pattern: (?!\\.)[\\.\\-_#A-Za-z0-9]+", name)
	}
	c.Svc.mu.Lock()
	defer c.Svc.mu.Unlock()
	r := c.Svc.st.Res[skey(c.Account, c.key(), "AppMonitor", name)]
	if r == nil {
		return nil, rumMissing(name)
	}
	if r.Data == nil {
		r.Data = map[string]any{}
	}
	return fn(r)
}

func rumOps(ops map[string]func(*Call, *Resource) (map[string]any, error)) {
	for op, f := range ops {
		Override("rum", op, func(c *Call) (map[string]any, error) {
			return rumWith(c, func(r *Resource) (map[string]any, error) { return f(c, r) })
		})
	}
}

func init() {
	rumOps(map[string]func(*Call, *Resource) (map[string]any, error){
		"PutResourcePolicy":               rumPutPolicy,
		"GetResourcePolicy":               rumGetPolicy,
		"DeleteResourcePolicy":            rumDeletePolicy,
		"PutRumMetricsDestination":        rumPutDest,
		"DeleteRumMetricsDestination":     rumDelDest,
		"ListRumMetricsDestinations":      rumListDests,
		"BatchCreateRumMetricDefinitions": rumBatchCreate,
		"BatchGetRumMetricDefinitions":    rumBatchGet,
		"BatchDeleteRumMetricDefinitions": rumBatchDelete,
		"UpdateRumMetricDefinition":       rumUpdateMetric,
		"GetAppMonitorData":               rumGetData,
	})
	Override("rum", "PutRumEvents", rumPutEvents)
}

// ---- resource policy

var (
	errNoPolicy = func() error {
		return rumErr(http.StatusNotFound, "PolicyNotFoundException", "Resource policy does not exist", nil)
	}
	errRevision = func(msg string) error {
		return rumErr(http.StatusBadRequest, "InvalidPolicyRevisionIdException", msg, nil)
	}
)

func rumPolicyRev(r *Resource) (string, bool) {
	rev, ok := r.Data["_policyRev"].(string)
	return rev, ok
}

func rumPutPolicy(c *Call, r *Resource) (map[string]any, error) {
	var doc map[string]any
	raw := str(c.In["PolicyDocument"])
	if json.Unmarshal([]byte(raw), &doc) != nil || doc == nil {
		return nil, rumErr(http.StatusBadRequest, "MalformedPolicyDocumentException", "", map[string]any{"message": nil})
	}
	old, has := rumPolicyRev(r)
	if want := str(c.In["PolicyRevisionId"]); want != "" && (!has || want != old) {
		return nil, errRevision("If policyRevisionID is provided, then it must match the existing revision.")
	}
	var compact bytes.Buffer
	if json.Compact(&compact, []byte(raw)) != nil {
		return nil, rumErr(http.StatusBadRequest, "MalformedPolicyDocumentException", "", map[string]any{"message": nil})
	}
	n, _ := strconv.Atoi(str(r.Data["_policySeq"]))
	n++
	rev := strconv.Itoa(n)
	r.Data["_policy"], r.Data["_policyRev"], r.Data["_policySeq"] = compact.String(), rev, rev
	return map[string]any{"PolicyDocument": compact.String(), "PolicyRevisionId": rev}, nil
}

func rumGetPolicy(c *Call, r *Resource) (map[string]any, error) {
	rev, ok := rumPolicyRev(r)
	if !ok {
		return nil, errNoPolicy()
	}
	return map[string]any{"PolicyDocument": r.Data["_policy"], "PolicyRevisionId": rev}, nil
}

func rumDeletePolicy(c *Call, r *Resource) (map[string]any, error) {
	rev, ok := rumPolicyRev(r)
	if !ok {
		return nil, errNoPolicy()
	}
	if want := str(c.In["PolicyRevisionId"]); want != "" && want != rev {
		return nil, errRevision("PolicyRevisionID must match the existing revision")
	}
	delete(r.Data, "_policy")
	delete(r.Data, "_policyRev")
	return map[string]any{"PolicyRevisionId": rev}, nil
}

// ---- metrics destinations

func rumDestKey(c *Call) string {
	if d := str(c.In["Destination"]); d == "Evidently" {
		return d + ":" + str(c.In["DestinationArn"])
	}
	return str(c.In["Destination"])
}

func rumDests(r *Resource) map[string]any {
	m, _ := r.Data["_dests"].(map[string]any)
	if m == nil {
		m = map[string]any{}
		r.Data["_dests"] = m
	}
	return m
}

func rumPutDest(c *Call, r *Resource) (map[string]any, error) {
	d := map[string]any{"Destination": str(c.In["Destination"]), "DestinationArn": str(c.In["DestinationArn"]), "IamRoleArn": str(c.In["IamRoleArn"])}
	rumDests(r)[rumDestKey(c)] = d
	return map[string]any{}, nil
}

func rumDelDest(c *Call, r *Resource) (map[string]any, error) {
	k := rumDestKey(c)
	delete(rumDests(r), k)
	if ms, _ := r.Data["_metrics"].(map[string]any); ms != nil {
		delete(ms, k)
	}
	return map[string]any{}, nil
}

// rumPage cuts items by MaxResults and a NextToken (the index of the first item of the page).
func rumPage(c *Call, items []any) ([]any, any, error) {
	start := 0
	if t := str(c.In["NextToken"]); t != "" {
		n, err := strconv.Atoi(t)
		if err != nil || n < 0 {
			return nil, nil, c.Invalid("Invalid NextToken")
		}
		n = min(n, len(items)) // past the end: the list shrank since pogi issued the token
		start = n
	}
	max := len(items)
	if f, ok := c.In["MaxResults"].(float64); ok && int(f) > 0 {
		max = int(f)
	}
	end := min(start+max, len(items))
	var next any
	if end < len(items) {
		next = strconv.Itoa(end)
	}
	return items[start:end], next, nil
}

func rumListDests(c *Call, r *Resource) (map[string]any, error) {
	ds := rumDests(r)
	var items []any
	for _, k := range core.SortedKeys(ds) {
		items = append(items, ds[k])
	}
	page, next, err := rumPage(c, items)
	if err != nil {
		return nil, err
	}
	if page == nil {
		page = []any{}
	}
	return map[string]any{"Destinations": page, "NextToken": next}, nil
}

// ---- metric definitions

// rumBuiltin are the names of the extended metrics that RUM sends to the AWS/RUM namespace; no custom metric may
// use that namespace.
var rumBuiltin = []string{"PerformanceNavigationDuration", "PerformanceResourceDuration", "NavigationSatisfiedTransaction",
	"NavigationToleratedTransaction", "NavigationFrustratedTransaction", "WebVitalsCumulativeLayoutShift", "WebVitalsFirstInputDelay",
	"WebVitalsLargestContentfulPaint", "JsErrorCount", "HttpErrorCount", "SessionCount", "PageViewCount", "Http4xxCount", "Http5xxCount",
	"SessionDuration", "PageViewCountPerSession", "JsErrorCountPerSession", "Http4xxCountPerSession", "Http5xxCountPerSession",
	"JsErrorCountPerPageView", "Http4xxCountPerPageView", "Http5xxCountPerPageView", "TimeOnPage", "ParentPageCount", "RumEventPayloadSize"}

var rumValueKeyRoots = []string{"event_details", "user_details", "metadata"}

func rumDefs(r *Resource, key string) ([]any, bool) {
	ms, _ := r.Data["_metrics"].(map[string]any)
	if rumDests(r)[key] == nil {
		return nil, false
	}
	l, _ := ms[key].([]any)
	return l, true
}

func rumSetDefs(r *Resource, key string, l []any) {
	ms, _ := r.Data["_metrics"].(map[string]any)
	if ms == nil {
		ms = map[string]any{}
		r.Data["_metrics"] = ms
	}
	ms[key] = l
}

func rumNoDest(c *Call, name string) error {
	return rumErr(http.StatusNotFound, "ResourceNotFoundException",
		"No destination for Rum metric definitions exists on app monitor "+name+", for the specified parameters. Please try again.",
		map[string]any{"resourceName": nil, "resourceType": nil})
}

// rumJavaRequest prints a metric definition as AWS's Java service does in its conflict message.
func rumJavaRequest(d map[string]any) string {
	f := func(k string) string {
		if v := d[k]; v != nil && v != "" {
			return str(v)
		}
		return "null"
	}
	dim := "null"
	if m, _ := d["DimensionKeys"].(map[string]any); len(m) > 0 {
		var ps []string
		for _, k := range core.SortedKeys(m) {
			ps = append(ps, k+"="+str(m[k]))
		}
		dim = "{" + strings.Join(ps, ", ") + "}"
	}
	return fmt.Sprintf("MetricDefinitionRequest(name=%s, valueKey=%s, unitLabel=%s, dimensionKeys=%s, eventPattern=%s, namespace=%s)",
		f("Name"), f("ValueKey"), f("UnitLabel"), dim, f("EventPattern"), f("Namespace"))
}

func rumDefItem(m any) map[string]any {
	d := map[string]any{}
	for k, v := range s2Map(m) {
		d[k] = v
	}
	return d
}

func rumBatchCreate(c *Call, r *Resource) (map[string]any, error) {
	key := rumDestKey(c)
	defs, ok := rumDefs(r, key)
	if !ok {
		return nil, rumNoDest(c, str(r.Name))
	}
	in, _ := c.In["MetricDefinitions"].([]any)
	for _, x := range in { // a custom metric may not use the AWS/RUM namespace: the whole call is refused
		d := s2Map(x)
		if ns := str(d["Namespace"]); (ns == "" || ns == "AWS/RUM") && !slices.Contains(rumBuiltin, str(d["Name"])) {
			return nil, c.Invalid("Metric value %s is not valid.", str(d["Name"]))
		}
	}
	errs := []any{}
	for _, x := range in {
		d := rumDefItem(x)
		if str(d["Namespace"]) == "" {
			d["Namespace"] = "AWS/RUM"
		}
		item := func(code, msg string) {
			errs = append(errs, map[string]any{"ErrorCode": code, "ErrorMessage": msg, "MetricDefinition": rumDefItem(x)})
		}
		if vk := str(d["ValueKey"]); vk != "" && !slices.ContainsFunc(rumValueKeyRoots, func(p string) bool { return strings.HasPrefix(vk, p+".") }) {
			item("ValidationException", "Value key "+vk+" is not valid.")
			continue
		}
		if slices.ContainsFunc(defs, func(e any) bool {
			o := s2Map(e)
			return o["Name"] == d["Name"] && o["Namespace"] == d["Namespace"] && o["EventPattern"] == d["EventPattern"]
		}) {
			item("ConflictException", "Metric definition already exists: "+rumJavaRequest(d))
			continue
		}
		d["MetricDefinitionId"] = core.UUID()
		defs = append(defs, d)
	}
	rumSetDefs(r, key, defs)
	// AWS answers with the definitions still being applied: the created ones show in BatchGet.
	return map[string]any{"Errors": errs, "MetricDefinitions": []any{}}, nil
}

func rumBatchGet(c *Call, r *Resource) (map[string]any, error) {
	defs, ok := rumDefs(r, rumDestKey(c))
	if !ok {
		return nil, rumNoDest(c, str(r.Name))
	}
	items := make([]any, len(defs))
	for i, d := range defs {
		items[i] = rumDefItem(d)
	}
	page, next, err := rumPage(c, items)
	if err != nil {
		return nil, err
	}
	if page == nil {
		page = []any{}
	}
	return map[string]any{"MetricDefinitions": page, "NextToken": next}, nil
}

func rumBatchDelete(c *Call, r *Resource) (map[string]any, error) {
	key := rumDestKey(c)
	defs, ok := rumDefs(r, key)
	if !ok {
		return nil, rumNoDest(c, str(r.Name))
	}
	deleted, errs := []any{}, []any{}
	ids, _ := c.In["MetricDefinitionIds"].([]any)
	for _, x := range ids {
		id := str(x)
		i := slices.IndexFunc(defs, func(e any) bool { return s2Map(e)["MetricDefinitionId"] == id })
		if i < 0 {
			errs = append(errs, map[string]any{"ErrorCode": "ResourceNotFoundException", "ErrorMessage": "Resource not found", "MetricDefinitionId": id})
			continue
		}
		defs = slices.Delete(defs, i, i+1)
		deleted = append(deleted, id)
	}
	rumSetDefs(r, key, defs)
	return map[string]any{"Errors": errs, "MetricDefinitionIds": deleted}, nil
}

func rumUpdateMetric(c *Call, r *Resource) (map[string]any, error) {
	key := rumDestKey(c)
	defs, ok := rumDefs(r, key)
	if !ok {
		return nil, rumErr(http.StatusNotFound, "ResourceNotFoundException", "Error adding metrics - Destination "+str(c.In["Destination"])+" not found.",
			map[string]any{"resourceName": nil, "resourceType": nil})
	}
	id := str(c.In["MetricDefinitionId"])
	i := slices.IndexFunc(defs, func(e any) bool { return s2Map(e)["MetricDefinitionId"] == id })
	if i < 0 {
		return nil, rumErr(http.StatusInternalServerError, "InternalServerException", "Error adding metric definitions for app monitor "+str(r.Name)+" to destination.", nil)
	}
	d := rumDefItem(c.In["MetricDefinition"])
	if str(d["Namespace"]) == "" {
		d["Namespace"] = "AWS/RUM"
	}
	d["MetricDefinitionId"] = id
	defs[i] = d
	rumSetDefs(r, key, defs)
	return map[string]any{}, nil
}

// ---- events

// rumEventCap is how many events a monitor keeps.
// ponytail: the oldest are dropped past this; AWS keeps them for the monitor's retention.
const rumEventCap = 10000

func rumPutEvents(c *Call) (map[string]any, error) {
	id := str(c.In["Id"])
	evs, _ := c.In["RumEvents"].([]any)
	if len(evs) < 1 || len(evs) > 100 {
		return nil, c.Invalid("Invalid RumEvents size. Valid size is in range [1, 100]")
	}
	c.Svc.mu.Lock()
	defer c.Svc.mu.Unlock()
	var r *Resource
	for _, x := range c.Svc.st.Res {
		if x.Type == "AppMonitor" && x.Account == c.Account && x.Region == c.key() && str(x.Data["Id"]) == id {
			r = x
		}
	}
	if r == nil {
		return nil, rumErr(http.StatusForbidden, "AccessDeniedException", "Caller principal does not have permissions for that resource.", nil)
	}
	user, details := s2Map(c.In["UserDetails"]), s2Map(c.In["AppMonitorDetails"])
	stored, _ := r.Data["_events"].([]any)
	for _, x := range evs {
		e := s2Map(x)
		ts, _ := time.Parse(time.RFC3339Nano, str(e["timestamp"]))
		var md, ed any
		json.Unmarshal([]byte(str(e["metadata"])), &md)
		json.Unmarshal([]byte(str(e["details"])), &ed)
		stored = append(stored, map[string]any{"userId": user["userId"], "sessionId": user["sessionId"], "application_id": id,
			"application_version": details["version"], "application_name": r.Name, "event_id": e["id"], "event_timestamp": float64(ts.UnixMilli()),
			"event_type": e["type"], "event_version": details["version"], "batch_id": c.In["BatchId"], "metadata": md, "event_details": ed,
			"user_details": map[string]any{"userId": user["userId"], "sessionId": user["sessionId"]}, "account_id": c.Account})
	}
	if len(stored) > rumEventCap {
		stored = stored[len(stored)-rumEventCap:]
	}
	r.Data["_events"] = stored
	return map[string]any{}, nil
}

func rumGetData(c *Call, r *Resource) (map[string]any, error) {
	tr := s2Map(c.In["TimeRange"])
	after, _ := tr["After"].(float64)
	before, _ := tr["Before"].(float64)
	stored, _ := r.Data["_events"].([]any)
	var items []any
	for _, x := range stored {
		e := s2Map(x)
		if ms, _ := e["event_timestamp"].(float64); ms >= after && (before == 0 || ms <= before) {
			b, _ := json.Marshal(e)
			items = append(items, string(b))
		}
	}
	page, next, err := rumPage(c, items)
	if err != nil {
		return nil, err
	}
	if page == nil {
		page = []any{}
	}
	return map[string]any{"Events": page, "NextToken": next}, nil
}
