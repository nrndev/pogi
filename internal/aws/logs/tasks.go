package logs

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// ---- KMS keys and bearer tokens on log groups ----

// kmsDenied is the error for a key that is missing, disabled, or whose policy does not let CloudWatch
// Logs use it for this group.
func kmsDenied(g *Group) error {
	return core.Errorf(400, "AccessDeniedException", "The specified KMS key does not exist or is not allowed to be used with Arn '%s'", g.arn())
}

// kmsKeyOK reports whether the key policy lets the CloudWatch Logs service use the key for this group.
// It reads the principal and the log group condition, as AWS does for this call.
func kmsKeyOK(policy string, g *Group) bool {
	var doc struct {
		Statement any
	}
	if json.Unmarshal([]byte(policy), &doc) != nil {
		return false
	}
	stmts, _ := doc.Statement.([]any)
	if m, ok := doc.Statement.(map[string]any); ok {
		stmts = []any{m}
	}
	for _, x := range stmts {
		st, _ := x.(map[string]any)
		if st["Effect"] != "Allow" || !principalIsLogs(st["Principal"], g.Region) {
			continue
		}
		if cond, ok := st["Condition"].(map[string]any); ok && !condAllows(cond, g.arn()) {
			continue
		}
		return true
	}
	return false
}

func principalIsLogs(p any, region string) bool {
	if p == "*" {
		return true
	}
	m, _ := p.(map[string]any)
	for _, k := range []string{"Service", "AWS"} {
		for _, v := range strList(m[k]) {
			if v == "*" || (k == "Service" && v == "logs."+region+".amazonaws.com") {
				return true
			}
		}
	}
	return false
}

// condAllows checks the one condition the CloudWatch Logs docs use: the log group in the encryption context.
func condAllows(cond map[string]any, arn string) bool {
	for _, op := range []string{"ArnEquals", "ArnLike"} {
		m, _ := cond[op].(map[string]any)
		vals, ok := m["kms:EncryptionContext:aws:logs:arn"]
		if !ok {
			continue
		}
		return slices.ContainsFunc(strList(vals), func(v string) bool {
			return v == arn || v == "*" || strings.HasSuffix(v, "*") && strings.HasPrefix(arn, strings.TrimSuffix(v, "*"))
		})
	}
	return true
}

func strList(v any) []string {
	switch x := v.(type) {
	case string:
		return []string{x}
	case []any:
		var out []string
		for _, e := range x {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// kmsPolicy is what pogi's KMS service has for a key ARN.
type kmsPolicy interface {
	ResourcePolicy(arn string) (string, bool)
	KeyEnabled(arn string) (exists, enabled bool)
}

var resourceIDRe = regexp.MustCompile(`^[\w#+=/:,.@\-*]*$`)

func (s *Service) associateKmsKey(c *core.Ctx, in *struct {
	LogGroupName, ResourceIdentifier, KmsKeyId string
}) (any, error) {
	if in.LogGroupName != "" && in.ResourceIdentifier != "" {
		return nil, invalidParam("LogGroup name and LogGroup ARN are mutually exclusive parameters.")
	}
	if len(in.LogGroupName) > 512 {
		return nil, invalidParam("Invalid LogGroup or LogStream, both must have length less than or equal to 512.")
	}
	if in.LogGroupName == "" && in.ResourceIdentifier == "" {
		return nil, invalidParam("Either LogGroupName or ResourceIdentifier must be specified.")
	}
	if !resourceIDRe.MatchString(in.ResourceIdentifier) {
		return nil, invalidParam(`1 validation error detected: Value at 'resourceIdentifier' failed to satisfy constraint: Member must satisfy regular expression pattern: [\w#+=/:,.@\-\*]*`)
	}
	if in.ResourceIdentifier != "" {
		if _, _, _, res, ok := core.ParseARN(in.ResourceIdentifier); !ok || !strings.HasPrefix(res, "log-group:") {
			return nil, validation("Failed to parse %s to ARN", in.ResourceIdentifier)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	g, err := s.group(c, in.LogGroupName, in.ResourceIdentifier)
	if err != nil {
		return nil, err
	}
	svc, _, _, res, ok := core.ParseARN(in.KmsKeyId)
	if !ok || svc != "kms" || !strings.HasPrefix(res, "key/") {
		return nil, invalidParam("The specified KMS Key Id could not be found.")
	}
	k, _ := s.hub.Service("kms").(kmsPolicy)
	if k == nil {
		return nil, kmsDenied(g)
	}
	policy, exists := k.ResourcePolicy(in.KmsKeyId)
	if _, on := k.KeyEnabled(in.KmsKeyId); !exists || !on || !kmsKeyOK(policy, g) {
		return nil, kmsDenied(g)
	}
	g.KmsKeyID = in.KmsKeyId
	return nil, nil
}

func (s *Service) disassociateKmsKey(c *core.Ctx, in *struct{ LogGroupName, ResourceIdentifier string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g, err := s.group(c, in.LogGroupName, in.ResourceIdentifier)
	if err != nil {
		return nil, err
	}
	g.KmsKeyID = ""
	return nil, nil
}

func (s *Service) putBearerToken(c *core.Ctx, in *struct {
	LogGroupIdentifier               string
	BearerTokenAuthenticationEnabled bool
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g, err := s.group(c, "", in.LogGroupIdentifier)
	if err != nil {
		return nil, err
	}
	g.BearerToken = in.BearerTokenAuthenticationEnabled
	return nil, nil
}

// ---- export tasks ----

// Export is a CreateExportTask job. It waits a moment as PENDING, then copies the events to S3.
type Export struct {
	ID, Name, Group, Dest, Prefix, Prefix2 string
	From, To, Created, Done                int64
	Status                                 string // PENDING, COMPLETED, CANCELLED, FAILED
	Message                                string
}

const exportDelay = 1500 // milliseconds a task stays PENDING

// settle finishes the tasks that waited long enough. Lock held.
func (s *Service) settle(c *core.Ctx, a *Acct) {
	now := time.Now().UnixMilli()
	for _, t := range a.Exports {
		if t.Status != "PENDING" || now-t.Created < exportDelay {
			continue
		}
		t.Status, t.Message, t.Done = "COMPLETED", "Completed successfully", now
		if err := s.runExport(c, t); err != nil {
			t.Status, t.Message = "FAILED", err.Error()
		}
	}
}

// runExport writes one gzip object per stream: <prefix>/<taskId>/<stream>/000000.gz.
func (s *Service) runExport(c *core.Ctx, t *Export) error {
	g := s.st.Groups[key(c.Account, c.Region, t.Group)]
	if g == nil {
		return fmt.Errorf("the log group no longer exists")
	}
	for _, name := range core.SortedKeys(g.Streams) {
		if !strings.HasPrefix(name, t.Prefix2) {
			continue
		}
		var buf bytes.Buffer
		zw := gzip.NewWriter(&buf)
		n := 0
		for _, e := range g.Streams[name].Events {
			if e.T >= t.From && e.T < t.To {
				fmt.Fprintf(zw, "%s %s\n", time.UnixMilli(e.T).UTC().Format("2006-01-02T15:04:05.000Z"), e.M)
				n++
			}
		}
		zw.Close()
		if n == 0 {
			continue
		}
		p := (&url.URL{Path: "/" + t.Dest + "/" + strings.Trim(t.Prefix+"/"+t.ID+"/"+name, "/") + "/000000.gz"}).EscapedPath()
		if st, _, _ := s.hub.Do(c.Account, c.Region, "s3", http.MethodPut, p, nil, buf.Bytes()); st != http.StatusOK {
			return fmt.Errorf("could not write to the bucket %s", t.Dest)
		}
	}
	return nil
}

func (s *Service) createExportTask(c *core.Ctx, in *struct {
	TaskName, LogGroupName, LogStreamNamePrefix, Destination, DestinationPrefix string
	From, To                                                                    int64
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g, err := s.group(c, in.LogGroupName, "")
	if err != nil {
		return nil, err
	}
	if in.From < 0 || in.To <= in.From {
		return nil, invalidParam("Specified time range of '%d' and '%d' is not valid. Please make sure the values are within the retention period of the log groups and from value is lesser than the to value", in.From, in.To)
	}
	if st, _, _ := s.hub.Do(c.Account, c.Region, "s3", http.MethodHead, "/"+in.Destination, nil, nil); st != http.StatusOK {
		return nil, invalidParam("The given bucket does not exist. Please make sure the bucket is valid.")
	}
	a := s.acct(c)
	s.settle(c, a)
	prefix := in.DestinationPrefix
	if prefix == "" {
		prefix = "exportedlogs"
	}
	t := &Export{ID: core.UUID(), Name: in.TaskName, Group: g.Name, Dest: in.Destination, Prefix: prefix, Prefix2: in.LogStreamNamePrefix,
		From: in.From, To: in.To, Created: time.Now().UnixMilli(), Status: "PENDING", Message: "Pending"}
	a.Exports[t.ID] = t
	return map[string]string{"taskId": t.ID}, nil
}

func (t *Export) out() map[string]any {
	st := map[string]any{"code": t.Status}
	if t.Message != "" {
		st["message"] = t.Message
	}
	info := map[string]any{"creationTime": t.Created}
	if t.Done != 0 {
		info["completionTime"] = t.Done
	}
	m := map[string]any{"taskId": t.ID, "logGroupName": t.Group, "from": t.From, "to": t.To, "destination": t.Dest,
		"destinationPrefix": t.Prefix, "status": st, "executionInfo": info}
	if t.Name != "" {
		m["taskName"] = t.Name
	}
	return m
}

func (s *Service) describeExportTasks(c *core.Ctx, in *struct {
	TaskId, StatusCode, NextToken string
	Limit                         int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.acct(c)
	s.settle(c, a)
	var all []*Export
	for _, t := range a.Exports {
		if (in.TaskId == "" || t.ID == in.TaskId) && (in.StatusCode == "" || t.Status == in.StatusCode) {
			all = append(all, t)
		}
	}
	slices.SortFunc(all, func(x, y *Export) int { return strings.Compare(x.ID, y.ID) })
	start, end, next, err := page(len(all), in.NextToken, in.Limit, 50)
	if err != nil {
		return nil, err
	}
	out := []map[string]any{}
	for _, t := range all[start:end] {
		out = append(out, t.out())
	}
	return &struct {
		ExportTasks []map[string]any `json:"exportTasks"`
		NextToken   string           `json:"nextToken,omitempty"`
	}{out, next}, nil
}

func (s *Service) cancelExportTask(c *core.Ctx, in *struct{ TaskId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.acct(c)
	s.settle(c, a)
	t := a.Exports[in.TaskId]
	if t == nil {
		return nil, notFound("export task")
	}
	if t.Status != "PENDING" {
		return nil, core.Errorf(400, "InvalidOperationException", "The specified export task has already finished")
	}
	t.Status, t.Message, t.Done = "CANCELLED", "Cancelled by user", time.Now().UnixMilli()
	return nil, nil
}

// ---- log records ----

// getLogRecord answers a pointer from a Logs Insights result: the id of the event.
func (s *Service) getLogRecord(c *core.Ctx, in *struct {
	LogRecordPointer string
	Unmask           bool
}) (any, error) {
	id, err := strconv.ParseInt(in.LogRecordPointer, 10, 64)
	if err != nil {
		return nil, invalidParam("InvalidParameter Unable to deserialize token")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, g := range s.groups(c) {
		for _, name := range core.SortedKeys(g.Streams) {
			for _, e := range g.Streams[name].Events {
				if e.ID != id {
					continue
				}
				f, rec := fields(g, name, e), map[string]string{}
				for _, k := range []string{"@timestamp", "@message", "@logStream", "@log", "@ingestionTime"} {
					v, _ := f(k)
					if x, ok := v.(float64); ok {
						v = tsval(int64(x))
					}
					rec[k] = show(v)
				}
				text := cmp.Or(e.X, e.M) // a transformed event is read from what the transformer made
				var doc map[string]any
				if json.Unmarshal([]byte(text), &doc) == nil {
					for k, v := range doc {
						if _, dup := rec[k]; !dup {
							rec[k] = show(v)
						}
					}
				}
				return map[string]any{"logRecord": rec}, nil
			}
		}
	}
	return nil, notFound("log record")
}

// ---- import tasks ----

var uuidRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

func badImportID(id string) error {
	if !uuidRe.MatchString(id) {
		return invalidParam("ImportId must be a valid UUID format")
	}
	return nil
}

func noImport() error { return notFoundMsg("No matching import found.") }

func notFoundMsg(msg string) error { return core.Errorf(400, "ResourceNotFoundException", "%s", msg) }

// pogi has no CloudTrail event data store to import from, so an import task is validated and then refused.
func (s *Service) createImportTask(c *core.Ctx, in *struct{ ImportSourceArn, ImportRoleArn string }) (any, error) {
	if _, _, acct, _, ok := core.ParseARN(in.ImportRoleArn); ok && acct != c.Account && acct != "" {
		return nil, invalidParam("Cross-account role passing is not allowed.")
	}
	if svc, _, _, res, ok := core.ParseARN(in.ImportSourceArn); !ok || svc != "cloudtrail" || !strings.HasPrefix(res, "eventdatastore/") {
		return nil, invalidParam("Invalid Event Data Store ARN: %s", in.ImportSourceArn)
	}
	return nil, notFoundMsg("The specified event data store does not exist.")
}

func (s *Service) describeImportTasks(c *core.Ctx, in *struct {
	ImportId string
}) (any, error) {
	if in.ImportId != "" {
		if err := badImportID(in.ImportId); err != nil {
			return nil, err
		}
	}
	return map[string]any{"imports": []any{}}, nil
}

func (s *Service) describeImportTaskBatches(c *core.Ctx, in *struct {
	ImportId          string
	BatchImportStatus []string
}) (any, error) {
	if err := badImportID(in.ImportId); err != nil {
		return nil, err
	}
	for _, b := range in.BatchImportStatus {
		if !slices.Contains([]string{"IN_PROGRESS", "COMPLETED", "FAILED"}, b) {
			return nil, invalidParam("BatchStatus must be one of: IN_PROGRESS, COMPLETED, FAILED")
		}
	}
	return nil, noImport()
}

func (s *Service) cancelImportTask(c *core.Ctx, in *struct{ ImportId string }) (any, error) {
	if err := badImportID(in.ImportId); err != nil {
		return nil, err
	}
	return nil, noImport()
}

// csv shows a query's result rows as a table: a header of the field names, then one line for each row.
func (q *query) csv() string {
	var head []string
	for _, row := range q.results {
		for _, f := range row {
			if f.Field != "@ptr" && !slices.Contains(head, f.Field) {
				head = append(head, f.Field)
			}
		}
	}
	var b strings.Builder
	w := csv.NewWriter(&b)
	_ = w.Write(head)
	for _, row := range q.results {
		line := make([]string, len(head))
		for _, f := range row {
			if i := slices.Index(head, f.Field); i >= 0 {
				line[i] = f.Value
			}
		}
		_ = w.Write(line)
	}
	w.Flush()
	return b.String()
}

// getLogObject: pogi issues no log object pointer (AWS makes one for the part of an oversized OTLP event it
// cuts off), so every pointer is one it never gave out.
func (s *Service) getLogObject(c *core.Ctx, in *struct {
	LogObjectPointer string
	Unmask           bool
}) (any, error) {
	return nil, invalidParam("Invalid log object pointer format.")
}

// ---- metrics CloudWatch Logs makes by itself ----

// incomingPuts are the AWS/Logs usage metrics of a batch of events, for the group and for the account.
func (g *Group) incomingPuts(evs []event, now int64) []metricPut {
	var n int
	for _, e := range evs {
		n += len(e.M)
	}
	ts := float64(now) / 1000
	var out []metricPut
	for _, dims := range [][]map[string]string{{{"Name": "LogGroupName", "Value": g.Name}}, nil} {
		for _, m := range []struct {
			name, unit string
			v          float64
		}{{"IncomingLogEvents", "None", float64(len(evs))}, {"IncomingBytes", "Bytes", float64(n)}} {
			d := map[string]any{"MetricName": m.name, "Value": m.v, "Unit": m.unit, "Timestamp": ts}
			if dims != nil {
				d["Dimensions"] = dims
			}
			out = append(out, metricPut{g.Account, g.Region, "AWS/Logs", d})
		}
	}
	return out
}

// emfOff says whether an account metric extraction policy turns off embedded metric format for this group.
// ponytail: the selection criteria are read as a list of quoted group names, not as the full expression language.
func (s *Service) emfOff(g *Group) bool {
	a := s.st.Acct[g.Account+"/"+g.Region]
	if a == nil {
		return false
	}
	for _, p := range a.AcctPolicies {
		if p.Type == "METRIC_EXTRACTION_POLICY" && (p.Selector == "" || strings.Contains(p.Selector, `"`+g.Name+`"`)) {
			return true
		}
	}
	return false
}

// emfPuts reads events written in the embedded metric format: a JSON line whose _aws.CloudWatchMetrics
// names the metrics, and whose other members hold their values and dimensions.
func (g *Group) emfPuts(evs []event) []metricPut {
	var out []metricPut
	for _, e := range evs {
		if !strings.Contains(e.M, "CloudWatchMetrics") {
			continue
		}
		var doc map[string]any
		if json.Unmarshal([]byte(e.M), &doc) != nil {
			continue
		}
		meta, _ := doc["_aws"].(map[string]any)
		dirs, _ := meta["CloudWatchMetrics"].([]any)
		ts := float64(e.T) / 1000
		if t, ok := meta["Timestamp"].(float64); ok {
			ts = t / 1000
		}
		for _, x := range dirs {
			dir, _ := x.(map[string]any)
			ns, _ := dir["Namespace"].(string)
			sets, _ := dir["Dimensions"].([]any)
			if len(sets) == 0 {
				sets = []any{[]any{}}
			}
			metrics, _ := dir["Metrics"].([]any)
			for _, set := range sets {
				var dims []map[string]string
				names, _ := set.([]any)
				ok := true
				for _, n := range names {
					name, _ := n.(string)
					v, found := doc[name]
					ok = ok && found
					dims = append(dims, map[string]string{"Name": name, "Value": str(v)})
				}
				for _, m := range metrics {
					mm, _ := m.(map[string]any)
					name, _ := mm["Name"].(string)
					v, found := num(doc[name])
					if !ok || !found {
						continue
					}
					d := map[string]any{"MetricName": name, "Value": v, "Timestamp": ts}
					if len(dims) > 0 {
						d["Dimensions"] = dims
					}
					if u, _ := mm["Unit"].(string); u != "" {
						d["Unit"] = u
					}
					out = append(out, metricPut{g.Account, g.Region, ns, d})
				}
			}
		}
	}
	return out
}
