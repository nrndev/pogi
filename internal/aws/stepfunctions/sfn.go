// Package stepfunctions emulates AWS Step Functions over JSON 1.0: state
// machines, activities and an ASL interpreter that runs each execution in the
// background (Lambda and service integrations, callbacks, Retry/Catch,
// Parallel, Map, intrinsics) and records its full history.
package stepfunctions

import (
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/nrndev/pogi/internal/core"
)

// Service is the Step Functions emulator.
type Service struct {
	hub     *core.Hub
	rpc     *core.RPC
	mu      sync.Mutex
	st      state
	tokens  map[string]*waiter  // open callback and activity tasks by token
	queued  map[string][]string // activity ARN → tokens no worker has taken yet
	expired map[string]string   // tokens of tasks that timed out, with the resource they belonged to
	wake    chan struct{}       // closed when an activity task is queued
}

type state struct {
	Machines   map[string]*Machine   `json:"machines"` // by ARN
	Executions map[string]*Execution `json:"executions"`
	Activities map[string]*Activity  `json:"activities"`
	Versions   map[string]*Version   `json:"versions,omitempty"` // by version ARN
	Aliases    map[string]*Alias     `json:"aliases,omitempty"`  // by alias ARN
	MapRuns    map[string]*MapRun    `json:"mapRuns,omitempty"`  // by Map Run ARN
}

// Machine is a state machine.
type Machine struct {
	ARN         string            `json:"arn"`
	Name        string            `json:"name"`
	Account     string            `json:"account"`
	Region      string            `json:"region"`
	Type        string            `json:"type"`
	Definition  string            `json:"definition"`
	RoleArn     string            `json:"roleArn"`
	Logging     json.RawMessage   `json:"logging,omitempty"`
	Tracing     json.RawMessage   `json:"tracing,omitempty"`
	Encryption  json.RawMessage   `json:"encryption,omitempty"`
	Revision    string            `json:"revision"`
	Deleting    bool              `json:"deleting,omitempty"` // deleted while executions run: gone once the last one ends
	DeletedAt   time.Time         `json:"deletedAt,omitzero"`
	Revised     bool              `json:"revised,omitempty"`     // AWS shows a revision id only once the machine has been updated
	LastVersion int               `json:"lastVersion,omitempty"` // the newest version number; numbers are not reused
	Created     time.Time         `json:"created"`
	Updated     time.Time         `json:"updated"`
	Tags        map[string]string `json:"tags,omitempty"`
}

// Execution is one run of a state machine with its history.
type Execution struct {
	ARN          string           `json:"arn"`
	Name         string           `json:"name"`
	MachineARN   string           `json:"machineArn"`
	Account      string           `json:"account"`
	Region       string           `json:"region"`
	Definition   string           `json:"definition"` // as of the start
	RoleArn      string           `json:"roleArn"`
	Updated      time.Time        `json:"updated"`              // machine update date as of the start
	VersionARN   string           `json:"versionArn,omitempty"` // when started through a version or an alias
	AliasARN     string           `json:"aliasArn,omitempty"`
	Status       string           `json:"status"`
	TraceHeader  string           `json:"traceHeader,omitempty"`
	Redrives     int              `json:"redrives,omitempty"`
	RedriveToken string           `json:"redriveToken,omitempty"`
	ResumeState  string           `json:"resumeState,omitempty"` // the top-level state that ran last, and what it got: where a redrive restarts
	ResumeInput  string           `json:"resumeInput,omitempty"`
	ResumeVars   map[string]any   `json:"resumeVars,omitempty"`
	RedriveDate  time.Time        `json:"redriveDate,omitzero"`
	Input        string           `json:"input"`
	Output       string           `json:"output,omitempty"`
	Error        string           `json:"error,omitempty"`
	Cause        string           `json:"cause,omitempty"`
	Start        time.Time        `json:"start"`
	Stop         time.Time        `json:"stop,omitzero"`
	Events       []map[string]any `json:"events"`
	Child        bool             `json:"child,omitempty"` // an item of a distributed Map: it shows under its Map Run, not under the machine
	trace        string
	cancel       context.CancelCauseFunc
	done         chan struct{}
}

// Activity is a task queue served by external workers.
type Activity struct {
	ARN        string            `json:"arn"`
	Name       string            `json:"name"`
	Account    string            `json:"account"`
	Region     string            `json:"region"`
	Created    time.Time         `json:"created"`
	Tags       map[string]string `json:"tags,omitempty"`
	Encryption json.RawMessage   `json:"encryption,omitempty"`
}

// waiter is a task waiting for SendTaskSuccess/SendTaskFailure.
type waiter struct {
	resource string        // the task's Resource: named when its token is used after a timeout
	hb       time.Duration // HeartbeatSeconds; 0 when the task has none
	beat     chan struct{} // SendTaskHeartbeat signals here
	done     chan result
	started  chan string // activity worker name
	input    string      // activity input
}

var closed = func() chan struct{} { c := make(chan struct{}); close(c); return c }()

// finished is closed once the execution's goroutine is done.
func (e *Execution) finished() <-chan struct{} {
	if e.done == nil {
		return closed
	}
	return e.done
}

// New creates the Step Functions service.
func New(hub *core.Hub) *Service {
	s := &Service{hub: hub}
	s.Reset()
	ops := map[string]core.Handler{
		"CreateStateMachine":               core.H(s.createStateMachine),
		"DescribeStateMachine":             core.H(s.describeStateMachine),
		"UpdateStateMachine":               core.H(s.updateStateMachine),
		"DeleteStateMachine":               core.H(s.deleteStateMachine),
		"ListStateMachines":                core.H(s.listStateMachines),
		"PublishStateMachineVersion":       core.H(s.publishStateMachineVersion),
		"ListStateMachineVersions":         core.H(s.listStateMachineVersions),
		"DeleteStateMachineVersion":        core.H(s.deleteStateMachineVersion),
		"CreateStateMachineAlias":          core.H(s.createStateMachineAlias),
		"DescribeStateMachineAlias":        core.H(s.describeStateMachineAlias),
		"UpdateStateMachineAlias":          core.H(s.updateStateMachineAlias),
		"DeleteStateMachineAlias":          core.H(s.deleteStateMachineAlias),
		"ListStateMachineAliases":          core.H(s.listStateMachineAliases),
		"StartExecution":                   core.H(s.startExecution),
		"StartSyncExecution":               core.H(s.startSyncExecution),
		"DescribeExecution":                core.H(s.describeExecution),
		"ListExecutions":                   core.H(s.listExecutions),
		"StopExecution":                    core.H(s.stopExecution),
		"GetExecutionHistory":              core.H(s.getExecutionHistory),
		"DescribeStateMachineForExecution": core.H(s.describeStateMachineForExecution),
		"SendTaskSuccess":                  core.H(s.sendTaskSuccess),
		"SendTaskFailure":                  core.H(s.sendTaskFailure),
		"SendTaskHeartbeat":                core.H(s.sendTaskHeartbeat),
		"CreateActivity":                   core.H(s.createActivity),
		"DeleteActivity":                   core.H(s.deleteActivity),
		"DescribeActivity":                 core.H(s.describeActivity),
		"ListActivities":                   core.H(s.listActivities),
		"GetActivityTask":                  core.H(s.getActivityTask),
		"ValidateStateMachineDefinition":   core.H(s.validateDefinition),
		"TestState":                        core.H(s.testState),
		"TagResource":                      core.H(s.tagResource),
		"UntagResource":                    core.H(s.untagResource),
		"ListTagsForResource":              core.H(s.listTags),
		"RedriveExecution":                 core.H(s.redriveExecution),
		"DescribeMapRun":                   core.H(s.describeMapRun),
		"ListMapRuns":                      core.H(s.listMapRuns),
		"UpdateMapRun":                     core.H(s.updateMapRun),
	}
	for name, h := range ops {
		ops[name] = arnChecked(h)
	}
	s.rpc = &core.RPC{JSONVersion: "1.0", Ops: ops}
	if hub != nil {
		hub.OnDeliver("states", s.deliver)
	}
	return s
}

func (s *Service) Info() core.Info {
	return core.Info{Name: "stepfunctions", Cloud: core.AWS, Title: "Step Functions", Targets: []string{"AWSStepFunctions"}, Signing: []string{"states"}, Protocol: "json"}
}

func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) { s.rpc.ServeHTTP(w, r) }

func (s *Service) Reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stopAll()
	s.st = state{Machines: map[string]*Machine{}, Executions: map[string]*Execution{}, Activities: map[string]*Activity{},
		Versions: map[string]*Version{}, Aliases: map[string]*Alias{}, MapRuns: map[string]*MapRun{}}
	s.tokens, s.queued, s.expired = map[string]*waiter{}, map[string][]string{}, map[string]string{}
}

func (s *Service) Save() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return json.Marshal(s.st)
}

// Load restores state; executions that were running fail with pogi.Restarted.
func (s *Service) Load(b []byte) error {
	var st state
	if err := json.Unmarshal(b, &st); err != nil {
		return err
	}
	if st.Machines == nil {
		st.Machines = map[string]*Machine{}
	}
	if st.Executions == nil {
		st.Executions = map[string]*Execution{}
	}
	if st.Activities == nil {
		st.Activities = map[string]*Activity{}
	}
	if st.Versions == nil {
		st.Versions = map[string]*Version{}
	}
	if st.Aliases == nil {
		st.Aliases = map[string]*Alias{}
	}
	if st.MapRuns == nil {
		st.MapRuns = map[string]*MapRun{}
	}
	for _, r := range st.MapRuns {
		if r.Status == "RUNNING" {
			r.Status, r.Stop = "ABORTED", time.Now().UTC()
		}
	}
	for _, e := range st.Executions {
		if e.Status == "RUNNING" {
			e.Status, e.Error, e.Cause, e.Stop = "FAILED", "pogi.Restarted", "pogi restarted while the execution was running", time.Now().UTC()
			addEvent(e, len(e.Events), "ExecutionFailed", errDetails(e.Error, e.Cause))
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stopAll()
	s.st = st
	s.tokens, s.queued, s.expired = map[string]*waiter{}, map[string][]string{}, map[string]string{}
	return nil
}

// Close stops running executions.
func (s *Service) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stopAll()
	return nil
}

// stopAll cancels every running execution; lock held.
func (s *Service) stopAll() {
	for _, e := range s.st.Executions {
		if e.cancel != nil {
			e.cancel(errStopped)
		}
	}
}

// ---- lookups and errors ----

// checkARN checks that arn names a resource of the given kind. Its prefix and region are
// checked first for every operation, by arnChecked.
func checkARN(arn, kind string) error {
	svc, _, _, res, ok := core.ParseARN(arn)
	if !ok || svc != "states" {
		return core.Errorf(400, "InvalidArn", "Invalid Arn: 'Invalid ARN prefix: %s'", arn)
	}
	if !strings.HasPrefix(res, kind+":") {
		typ, _, _ := strings.Cut(res, ":")
		return core.Errorf(400, "InvalidArn", "Invalid Arn: 'Resource type not valid in this context: %s'", typ)
	}
	return nil
}

// arnChecked runs the checks every ARN in a request must pass, as AWS does before any other check:
// the "arn:" prefix, a region, and the region of the request.
func arnChecked(h core.Handler) core.Handler {
	return func(c *core.Ctx, decode func(any) error) (any, error) {
		var in struct{ StateMachineArn, ExecutionArn, ActivityArn, ResourceArn, MapRunArn, StateMachineVersionArn, StateMachineAliasArn string }
		if decode(&in) == nil {
			for _, arn := range []string{in.StateMachineArn, in.ExecutionArn, in.ActivityArn, in.ResourceArn, in.MapRunArn, in.StateMachineVersionArn, in.StateMachineAliasArn} {
				if arn == "" {
					continue
				}
				if !strings.HasPrefix(arn, "arn:") {
					return nil, core.Errorf(400, "InvalidArn", "Invalid Arn: 'Invalid ARN prefix: %s'", arn)
				}
				if _, region, _, _, ok := core.ParseARN(arn); !ok || region == "" {
					return nil, core.Errorf(400, "InvalidArn", "Invalid Arn: 'Resource path not valid: %s'", arn)
				} else if region != c.Region {
					return nil, core.Errorf(400, "InvalidArn", "Invalid Arn: 'Expected the ARN %s to be within region (%s).'", arn, c.Region)
				}
			}
		}
		return h(c, decode)
	}
}

func validName(n string) bool {
	return n != "" && utf8.RuneCountInString(n) <= 80 && !strings.ContainsFunc(n, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r) || strings.ContainsRune("<>{}[]?*\"#%\\^|~`$&,;:/", r)
	})
}

func errName(n string) error { return core.Errorf(400, "InvalidName", "Invalid Name: '%s'", n) }

// execution finds an execution by ARN; lock held.
func (s *Service) execution(arn string) (*Execution, error) {
	if err := checkARN(arn, "execution"); err != nil {
		return nil, err
	}
	if e := s.st.Executions[arn]; e != nil {
		return e, nil
	}
	return nil, core.Errorf(400, "ExecutionDoesNotExist", "Execution Does Not Exist: '%s'", arn)
}

// executions returns the executions keep selects, newest first; lock held.
func (s *Service) executions(keep func(*Execution) bool) []*Execution {
	var out []*Execution
	for _, e := range s.st.Executions {
		if keep(e) {
			out = append(out, e)
		}
	}
	slices.SortFunc(out, func(a, b *Execution) int { return cmp.Or(b.Start.Compare(a.Start), strings.Compare(a.ARN, b.ARN)) })
	return out
}

// pageToken is how a page token starts before its encoded offset. AWS tokens are opaque and
// at least 40 characters long.
const pageToken = "pogi-pagination-token:"

// paginateAs also binds the token to a tag, so a token only works for the kind of listing that made it.
func paginateAs[T any](tag string, items []T, limit int, token string) ([]T, string, error) {
	if limit <= 0 {
		limit = 100
	}
	start := 0
	if token != "" {
		b, err := base64.StdEncoding.DecodeString(token)
		if err != nil {
			return nil, "", errBadToken
		}
		n, ok := strings.CutPrefix(string(b), pageToken+tag)
		if start, err = strconv.Atoi(n); err != nil || !ok || start < 0 {
			return nil, "", errBadToken
		}
		start = min(start, len(items)) // past the end: the list shrank since pogi issued the token
	}
	end := min(start+limit, len(items))
	if end < len(items) {
		return items[start:end], base64.StdEncoding.EncodeToString([]byte(pageToken + tag + fmt.Sprintf("%010d", end))), nil
	}
	return items[start:end], "", nil
}

var errBadToken = core.Errorf(400, "InvalidToken", "Invalid Token: 'Invalid token'")

func page[T any](key string, items []T, maxResults int, token string) (any, error) {
	return pageAs("", key, items, maxResults, token)
}

func pageAs[T any](tag, key string, items []T, maxResults int, token string) (any, error) {
	p, next, err := paginateAs(tag, items, maxResults, token)
	if err != nil {
		return nil, err
	}
	out := map[string]any{key: p}
	if next != "" {
		out["nextToken"] = next
	}
	return out, nil
}

// ---- state machines ----

type tag struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

func addTags(m map[string]string, tags []tag) map[string]string {
	if m == nil {
		m = map[string]string{}
	}
	for _, t := range tags {
		m[t.Key] = t.Value
	}
	return m
}

func rawOr(r json.RawMessage, def string) json.RawMessage {
	if len(r) == 0 {
		return json.RawMessage(def)
	}
	return r
}

// live fails when the machine is being deleted.
func (m *Machine) live() error {
	if m != nil && m.Deleting {
		return core.Errorf(400, "StateMachineDeleting", "State Machine is being deleted: '%s'", m.ARN)
	}
	return nil
}

func (m *Machine) status() string {
	if m.Deleting {
		return "DELETING"
	}
	return "ACTIVE"
}

func (m *Machine) describe() map[string]any {
	out := map[string]any{"stateMachineArn": m.ARN, "name": m.Name, "status": m.status(), "definition": m.Definition,
		"roleArn": m.RoleArn, "type": m.Type, "creationDate": core.Time(m.Created),
		"loggingConfiguration":    rawOr(m.Logging, `{"level":"OFF","includeExecutionData":false}`),
		"tracingConfiguration":    rawOr(m.Tracing, `{"enabled":false}`),
		"encryptionConfiguration": rawOr(m.Encryption, ownedKey)}
	if m.Revised {
		out["revisionId"] = m.Revision
	}
	return out
}

// ownedKey is the encryption configuration of a resource made without one.
const ownedKey = `{"type":"AWS_OWNED_KEY"}`

// checkEncryption validates an encryptionConfiguration and fills in the default key reuse period.
// sameJSON compares two JSON documents by value.
func sameJSON(a, b json.RawMessage) bool {
	var x, y any
	return json.Unmarshal(a, &x) == nil && json.Unmarshal(b, &y) == nil && reflect.DeepEqual(x, y)
}

// roleArnForm is the shape of an IAM role ARN.
var roleArnForm = regexp.MustCompile(`^arn:[a-z-]+:iam::[0-9]{12}:role/.+`)

// checkLogging wants exactly one log destination whenever logging is on.
func checkLogging(raw json.RawMessage) error {
	var l struct {
		Level        string
		Destinations []json.RawMessage
	}
	if len(raw) == 0 || json.Unmarshal(raw, &l) != nil || l.Level == "" || l.Level == "OFF" || len(l.Destinations) == 1 {
		return nil
	}
	return core.Errorf(400, "InvalidLoggingConfiguration", "Invalid Logging Configuration: Must specify exactly one Log Destination.")
}

// tracing fills in the default for a block sent empty.
func tracing(raw json.RawMessage) json.RawMessage {
	var t struct{ Enabled *bool }
	if len(raw) > 0 && json.Unmarshal(raw, &t) == nil && t.Enabled == nil {
		return json.RawMessage(`{"enabled":false}`)
	}
	return raw
}

func checkEncryption(raw json.RawMessage) (json.RawMessage, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	var e struct {
		KmsKeyId                     string `json:"kmsKeyId,omitempty"`
		KmsDataKeyReusePeriodSeconds *int   `json:"kmsDataKeyReusePeriodSeconds,omitempty"`
		Type                         string `json:"type"`
	}
	if err := json.Unmarshal(raw, &e); err != nil {
		return nil, core.Errorf(400, "ValidationException", "The encryptionConfiguration must be an object")
	}
	switch e.Type {
	case "AWS_OWNED_KEY":
		if e.KmsKeyId != "" {
			return nil, core.Errorf(400, "InvalidEncryptionConfiguration", "Invalid Encryption Configuration: Custom kmsKeyId is not allowed when selecting AWS_OWNED_KEY.")
		}
	case "CUSTOMER_MANAGED_KMS_KEY":
		if e.KmsKeyId == "" {
			return nil, core.Errorf(400, "InvalidEncryptionConfiguration", "Invalid Encryption Configuration: Must set a valid kmsKeyId.")
		}
		if e.KmsDataKeyReusePeriodSeconds == nil {
			p := 300
			e.KmsDataKeyReusePeriodSeconds = &p
		}
	default:
		return nil, core.Errorf(400, "ValidationException", "1 validation error detected: Value '%s' at 'encryptionConfiguration.type' failed to satisfy constraint: Member must satisfy enum value set: [CUSTOMER_MANAGED_KMS_KEY, AWS_OWNED_KEY]", e.Type)
	}
	return json.Marshal(e)
}

func (s *Service) createStateMachine(c *core.Ctx, in *struct {
	Name, Definition, RoleArn, Type, VersionDescription string
	Publish                                             bool
	LoggingConfiguration, TracingConfiguration          json.RawMessage
	EncryptionConfiguration                             json.RawMessage
	Tags                                                []tag
}) (any, error) {
	if !validName(in.Name) {
		return nil, errName(in.Name)
	}
	enc, err := checkEncryption(in.EncryptionConfiguration)
	if err == nil {
		err = checkLogging(in.LoggingConfiguration)
	}
	if err != nil {
		return nil, err
	}
	in.TracingConfiguration = tracing(in.TracingConfiguration)
	typ := cmp.Or(in.Type, "STANDARD")
	if typ != "STANDARD" && typ != "EXPRESS" {
		return nil, core.Errorf(400, "ValidationException", "1 validation error detected: Value '%s' at 'type' failed to satisfy constraint: Member must satisfy enum value set: [EXPRESS, STANDARD]", typ)
	}
	if in.RoleArn != "" && !roleArnForm.MatchString(in.RoleArn) { // pogi's seed files may leave the role out
		return nil, core.Errorf(400, "InvalidArn", "Invalid Role Arn: '%s'", in.RoleArn)
	}
	if in.VersionDescription != "" && !in.Publish {
		return nil, core.Errorf(400, "ValidationException", "Version description can only be set when publish is true")
	}
	if _, diags := parseDef(in.Definition); len(diags) > 0 {
		return nil, defError(diags)
	}
	arn := c.ARN("states", "stateMachine:"+in.Name)
	s.mu.Lock()
	defer s.mu.Unlock()
	if m := s.st.Machines[arn]; m != nil {
		if err := m.live(); err != nil {
			return nil, err
		}
		if m.Definition != in.Definition || m.Type != typ { // AWS ignores roleArn and tag differences
			return nil, core.Errorf(400, "StateMachineAlreadyExists", "State Machine Already Exists: '%s'", arn)
		}
		out := map[string]any{"stateMachineArn": arn, "creationDate": core.Time(m.Created)}
		vs := s.versionsOf(m)
		const exists = "State Machine Already Exists: This state machine was already created "
		switch {
		case len(vs) > 0 && !in.Publish:
			return nil, core.Errorf(400, "StateMachineAlreadyExists", exists+"with a published version.")
		case len(vs) == 0 && in.Publish:
			return nil, core.Errorf(400, "StateMachineAlreadyExists", exists+"without a published version. Please use PublishStateMachineVersion to publish a version.")
		case len(vs) > 0 && vs[0].Description != in.VersionDescription:
			return nil, core.Errorf(400, "StateMachineAlreadyExists", exists+"with a published version using a different description.")
		case len(vs) > 0: // a repeat does not publish again
			out["stateMachineVersionArn"] = vs[0].ARN
		}
		return out, nil
	}
	now := time.Now().UTC()
	s.st.Machines[arn] = &Machine{ARN: arn, Name: in.Name, Account: c.Account, Region: c.Region, Type: typ, Definition: in.Definition,
		RoleArn: in.RoleArn, Logging: in.LoggingConfiguration, Tracing: in.TracingConfiguration, Encryption: enc, Revision: core.UUID(),
		Created: now, Updated: now, Tags: addTags(nil, in.Tags)}
	out := map[string]any{"stateMachineArn": arn, "creationDate": core.Time(now)}
	if in.Publish {
		v, err := s.publish(s.st.Machines[arn], in.VersionDescription)
		if err != nil {
			delete(s.st.Machines, arn)
			return nil, err
		}
		out["stateMachineVersionArn"] = v.ARN
	}
	return out, nil
}

type arnInput struct {
	StateMachineArn string
}

var (
	jsonataVar  = regexp.MustCompile(`\$([A-Za-z_][A-Za-z0-9_]*)\b([ \t\n]*\()?`)
	builtinVars = map[string]bool{"states": true}
)

// variableReferences lists, for each state of a definition, the variables its JSONata expressions read.
// ponytail: found by pattern, not by parsing; a name inside a string literal or a lambda parameter shows up too.
func variableReferences(definition string) map[string][]string {
	var d map[string]any
	if json.Unmarshal([]byte(definition), &d) != nil {
		return nil
	}
	out := map[string][]string{}
	var states func(m map[string]any)
	var scan func(v any, set map[string]bool)
	scan = func(v any, set map[string]bool) {
		switch v := v.(type) {
		case string:
			if strings.HasPrefix(strings.TrimSpace(v), "{%") {
				for _, m := range jsonataVar.FindAllStringSubmatch(v, -1) {
					if m[2] == "" && !builtinVars[m[1]] {
						set[m[1]] = true
					}
				}
			}
		case []any:
			for _, e := range v {
				scan(e, set)
			}
		case map[string]any:
			for k, e := range v {
				if k != "States" && k != "Branches" && k != "ItemProcessor" && k != "Iterator" {
					scan(e, set)
				}
			}
		}
	}
	states = func(m map[string]any) {
		for name, raw := range m {
			st, _ := raw.(map[string]any)
			set := map[string]bool{}
			scan(st, set)
			if len(set) > 0 {
				out[name] = append(out[name], core.SortedKeys(set)...)
				slices.Sort(out[name])
				out[name] = slices.Compact(out[name])
			}
			for _, key := range []string{"Branches"} {
				for _, b := range asSlice(st[key]) {
					if bm, ok := b.(map[string]any); ok {
						sub, _ := bm["States"].(map[string]any)
						states(sub)
					}
				}
			}
			for _, key := range []string{"ItemProcessor", "Iterator"} {
				if bm, ok := st[key].(map[string]any); ok {
					sub, _ := bm["States"].(map[string]any)
					states(sub)
				}
			}
		}
	}
	top, _ := d["States"].(map[string]any)
	states(top)
	return out
}

func asSlice(v any) []any { s, _ := v.([]any); return s }

func (s *Service) describeStateMachine(c *core.Ctx, in *struct{ StateMachineArn, IncludedData string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	arn, label := in.StateMachineArn, ""
	if i := strings.Index(arn, "/"); i > 0 { // a Map Run's label rides on the machine ARN
		arn, label = arn[:i], arn[i+1:]
	}
	t, err := s.resolve(arn)
	if err == nil && label != "" && !slices.ContainsFunc(slices.Collect(maps.Values(s.st.MapRuns)), func(r *MapRun) bool { return r.MachineARN == arn && r.Label == label }) {
		err = core.Errorf(400, "StateMachineDoesNotExist", "State Machine Does Not Exist: '%s'", in.StateMachineArn)
	}
	if err != nil {
		return nil, err
	}
	var out map[string]any
	switch {
	case t.a != nil: // an alias describes the version it points at (the first one when it splits traffic)
		out = s.st.Versions[t.a.Routes[0].Version].describe(t.m.Name)
	case t.v != nil:
		out = t.v.describe(t.m.Name)
	default:
		out = t.m.describe()
	}
	if in.IncludedData == "METADATA_ONLY" {
		out["definition"] = "{}"
	} else if refs := variableReferences(out["definition"].(string)); len(refs) > 0 {
		out["variableReferences"] = refs
	}
	if label != "" {
		out["label"] = label
	}
	return out, nil
}

func (s *Service) updateStateMachine(c *core.Ctx, in *struct {
	StateMachineArn, Definition, RoleArn, VersionDescription string
	Publish                                                  bool
	LoggingConfiguration, TracingConfiguration               json.RawMessage
	EncryptionConfiguration                                  json.RawMessage
}) (any, error) {
	if in.Definition == "" && in.RoleArn == "" && in.LoggingConfiguration == nil && in.TracingConfiguration == nil && in.EncryptionConfiguration == nil {
		return nil, core.Errorf(400, "MissingRequiredParameter", "Either the definition, the role ARN, the LoggingConfiguration, or the TracingConfiguration must be specified")
	}
	if in.RoleArn != "" && !roleArnForm.MatchString(in.RoleArn) {
		return nil, core.Errorf(400, "InvalidArn", "Invalid Role Arn: '%s'", in.RoleArn)
	}
	if in.VersionDescription != "" && !in.Publish {
		return nil, core.Errorf(400, "ValidationException", "Version description can only be set when publish is true")
	}
	enc, err := checkEncryption(in.EncryptionConfiguration)
	if err == nil {
		err = checkLogging(in.LoggingConfiguration)
	}
	in.TracingConfiguration = tracing(in.TracingConfiguration)
	if err != nil {
		return nil, err
	}
	if in.Definition != "" {
		if _, diags := parseDef(in.Definition); len(diags) > 0 {
			return nil, defError(diags)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	m, err := s.machineFor(in.StateMachineArn)
	if err != nil {
		return nil, err
	}
	if err := m.live(); err != nil {
		return nil, err
	}
	m.Definition, m.RoleArn = cmp.Or(in.Definition, m.Definition), cmp.Or(in.RoleArn, m.RoleArn)
	if in.LoggingConfiguration != nil {
		m.Logging = in.LoggingConfiguration
	}
	if in.TracingConfiguration != nil {
		m.Tracing = in.TracingConfiguration
	}
	if enc != nil {
		m.Encryption = enc
	}
	m.Updated, m.Revision, m.Revised = time.Now().UTC(), core.UUID(), true
	out := map[string]any{"updateDate": core.Time(m.Updated), "revisionId": m.Revision}
	if in.Publish {
		v, err := s.publish(m, in.VersionDescription)
		if err != nil {
			return nil, err
		}
		out["stateMachineVersionArn"] = v.ARN
	}
	return out, nil
}

// deleteStateMachine removes the machine; its executions keep running and stay listed.
func (s *Service) deleteStateMachine(c *core.Ctx, in *arnInput) (any, error) {
	if err := checkARN(in.StateMachineArn, "stateMachine"); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if m := s.st.Machines[in.StateMachineArn]; m != nil {
		m.Deleting, m.DeletedAt = true, time.Now()
		s.reap(m)
	}
	return map[string]any{}, nil
}

// deleteDelay is how long a deleted machine stays visible as DELETING; AWS removes it in the background.
const deleteDelay = 500 * time.Millisecond

// reap removes a machine being deleted once none of its executions is running; lock held.
func (s *Service) reap(m *Machine) {
	if m == nil || !m.Deleting {
		return
	}
	if wait := deleteDelay - time.Since(m.DeletedAt); wait > 0 {
		time.AfterFunc(wait, func() {
			s.mu.Lock()
			defer s.mu.Unlock()
			if s.st.Machines[m.ARN] == m {
				s.reap(m)
			}
		})
		return
	}
	for _, e := range s.st.Executions {
		if e.MachineARN == m.ARN && e.Status == "RUNNING" {
			return
		}
	}
	s.dropVersions(m)
	delete(s.st.Machines, m.ARN)
}

type listInput struct {
	MaxResults int
	NextToken  string
}

func (s *Service) listStateMachines(c *core.Ctx, in *listInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	items := []map[string]any{}
	for _, k := range core.SortedKeys(s.st.Machines) {
		if m := s.st.Machines[k]; m.Account == c.Account && m.Region == c.Region {
			items = append(items, map[string]any{"stateMachineArn": m.ARN, "name": m.Name, "type": m.Type, "creationDate": core.Time(m.Created)})
		}
	}
	return page("stateMachines", items, in.MaxResults, in.NextToken)
}

// ---- executions ----

// maxExecutions caps stored executions; the oldest finished ones go first.
// ponytail: a fixed cap, make it a Config knob if anyone needs more history.
const maxExecutions = 1000

// start creates an execution of a state machine (or one of its versions) and runs it in the background.
// start begins an execution in the flow of trace (a new one when empty); its task calls carry it.
func (s *Service) start(trace, smArn, name, input string) (*Execution, error) {
	if strings.Contains(smArn, "/") { // a Map Run label rides on the ARN after a slash
		return nil, &core.ErrorWith{E: core.Errorf(400, "ValidationException", "Labeled State Machine ARNs are not supported for this API"), Extra: map[string]any{"reason": "API_DOES_NOT_SUPPORT_LABELED_ARNS"}}
	}
	input = cmp.Or(input, "{}")
	var in any
	if err := json.Unmarshal([]byte(input), &in); err != nil {
		msg, _ := jsonSyntax(input, true)
		return nil, core.Errorf(400, "InvalidExecutionInput", "Invalid State Machine Execution Input: '%s'", msg)
	}
	if name == "" {
		name = core.UUID()
	} else if !validName(name) {
		return nil, errName(name)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	t, err := s.resolve(smArn)
	if err != nil {
		return nil, startMissing(err)
	}
	if err := t.m.live(); err != nil {
		return nil, err
	}
	// A version or an alias runs the definition it was published with.
	m, defn, role, updated, versionARN, aliasARN := t.m, t.m.Definition, t.m.RoleArn, t.m.Updated, "", ""
	if t.a != nil {
		aliasARN = t.a.ARN
		t.v = s.st.Versions[t.a.pick()]
	}
	if t.v != nil {
		defn, role, updated, versionARN = t.v.Definition, t.v.RoleArn, t.v.Created, t.v.ARN
	}
	arn := core.ARN("states", m.Region, m.Account, "execution:"+m.Name+":"+name)
	if old := s.st.Executions[arn]; old != nil {
		if old.Status == "RUNNING" && old.Input == input {
			return old, nil
		}
		return nil, core.Errorf(400, "ExecutionAlreadyExists", "Execution Already Exists: '%s'", arn)
	}
	def, diags := parseDef(defn)
	if len(diags) > 0 {
		return nil, defError(diags)
	}
	ctx, cancel := context.WithCancelCause(context.Background())
	ex := &Execution{ARN: arn, Name: name, MachineARN: m.ARN, Account: m.Account, Region: m.Region, VersionARN: versionARN, AliasARN: aliasARN,
		Definition: defn, RoleArn: role, Updated: updated, Status: "RUNNING", Input: input,
		Start: time.Now().UTC(), cancel: cancel, done: make(chan struct{}), trace: cmp.Or(trace, core.NewTrace())}
	addEvent(ex, 0, "ExecutionStarted", map[string]any{"input": input, "inputDetails": notTruncated, "roleArn": role})
	s.st.Executions[arn] = ex
	s.emitStatus(ex)
	if len(s.st.Executions) > maxExecutions {
		old := s.executions(func(e *Execution) bool { return e.Status != "RUNNING" })
		for _, e := range old[max(0, len(old)-(len(s.st.Executions)-maxExecutions)):] {
			delete(s.st.Executions, e.ARN)
		}
	}
	core.Go("stepfunctions.run", func() {
		s.run(&thread{shared: &shared{s: s, ex: ex, input: in}, ctx: ctx, prev: 0, vars: map[string]any{}, top: true}, def)
	})
	return ex, nil
}

func (s *Service) run(t *thread, def *Def) {
	s.runFrom(t, def, def.StartAt, t.input)
}

// runFrom runs an execution from the given state: its start, or the state a redrive resumes at.
func (s *Service) runFrom(t *thread, def *Def, state string, input any) {
	if def.TimeoutSeconds > 0 {
		var cancel context.CancelFunc
		t.ctx, cancel = context.WithTimeoutCause(t.ctx, time.Duration(def.TimeoutSeconds)*time.Second, errTimedOut)
		defer cancel()
	}
	d := *def
	d.StartAt = state
	out, err := t.exec(&d, input)
	s.finish(t, out, err)
}

// finish records the outcome unless StopExecution already did.
func (s *Service) finish(t *thread, out any, err error) {
	ex := t.ex
	defer close(ex.done)
	s.mu.Lock()
	defer s.mu.Unlock()
	if ex.Status != "RUNNING" {
		return
	}
	defer s.reap(s.st.Machines[ex.MachineARN])
	ex.Stop = time.Now().UTC()
	defer s.emitStatus(ex)
	var f *failure
	switch {
	case err == nil:
		ex.Status, ex.Output = "SUCCEEDED", js(out)
		addEvent(ex, t.prev, "ExecutionSucceeded", map[string]any{"output": ex.Output, "outputDetails": notTruncated})
		return
	case errors.As(err, &f):
		ex.Status, ex.Error, ex.Cause = "FAILED", f.name, f.cause
		addEvent(ex, t.prev, "ExecutionFailed", errDetails(f.name, f.cause))
	case context.Cause(t.ctx) == errTimedOut:
		// AWS leaves error and cause off the execution itself; only the history event carries them.
		ex.Status = "TIMED_OUT"
		addEvent(ex, t.prev, "ExecutionTimedOut", errDetails("States.Timeout", "The execution exceeded its TimeoutSeconds"))
	default:
		ex.Status = "ABORTED"
		addEvent(ex, t.prev, "ExecutionAborted", errDetails("", "pogi stopped the execution"))
	}
}

// abort stops a running execution; lock held.
func (s *Service) abort(ex *Execution, name, cause string) {
	if ex.Status != "RUNNING" {
		return
	}
	defer s.reap(s.st.Machines[ex.MachineARN])
	ex.Status, ex.Stop, ex.Error, ex.Cause = "ABORTED", time.Now().UTC(), name, cause
	defer s.emitStatus(ex)
	addEvent(ex, len(ex.Events), "ExecutionAborted", errDetails(name, cause))
	if ex.cancel != nil {
		ex.cancel(errStopped)
	}
}

func (s *Service) stop(arn, name, cause string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e := s.st.Executions[arn]; e != nil {
		s.abort(e, name, cause)
	}
}

// redriveState says whether the execution can be redriven, as AWS words it.
func (e *Execution) redriveState() (status, reason string) {
	if e.Status == "RUNNING" || e.Status == "SUCCEEDED" {
		return "NOT_REDRIVABLE", "Execution is " + e.Status + " and cannot be redriven"
	}
	return "REDRIVABLE", ""
}

func (e *Execution) describe() map[string]any {
	status, reason := e.redriveState()
	out := map[string]any{"executionArn": e.ARN, "stateMachineArn": e.MachineARN, "name": e.Name, "status": e.Status,
		"startDate": core.Time(e.Start), "input": e.Input, "inputDetails": included, "redriveCount": e.Redrives, "redriveStatus": status}
	if reason != "" {
		out["redriveStatusReason"] = reason
	}
	if !e.RedriveDate.IsZero() {
		out["redriveDate"] = core.Time(e.RedriveDate)
	}
	if e.TraceHeader != "" {
		out["traceHeader"] = e.TraceHeader
	}
	if !e.Stop.IsZero() {
		out["stopDate"] = core.Time(e.Stop)
	}
	if e.VersionARN != "" {
		out["stateMachineVersionArn"] = e.VersionARN
	}
	if e.AliasARN != "" {
		out["stateMachineAliasArn"] = e.AliasARN
	}
	if e.Status == "SUCCEEDED" {
		out["output"], out["outputDetails"] = e.Output, included
	}
	if e.Error != "" {
		out["error"] = e.Error
	}
	if e.Cause != "" {
		out["cause"] = e.Cause
	}
	return out
}

type startInput struct {
	StateMachineArn, Name, Input, IncludedData string
	TraceHeader                                *string
}

func (s *Service) startExecution(c *core.Ctx, in *startInput) (any, error) {
	ex, err := s.start(c.Trace, in.StateMachineArn, in.Name, in.Input)
	if err != nil {
		return nil, err
	}
	s.setTraceHeader(ex, in.TraceHeader)
	return map[string]any{"executionArn": ex.ARN, "startDate": core.Time(ex.Start)}, nil
}

// startSyncExecution runs an EXPRESS execution to completion.
func (s *Service) startSyncExecution(c *core.Ctx, in *startInput) (any, error) {
	s.mu.Lock()
	t, err := s.resolve(in.StateMachineArn)
	express := err == nil && t.m.Type == "EXPRESS"
	s.mu.Unlock()
	if err != nil {
		return nil, startMissing(err)
	}
	if !express {
		return nil, core.Errorf(400, "StateMachineTypeNotSupported", "This operation is not supported by this type of state machine")
	}
	ex, err := s.start(c.Trace, in.StateMachineArn, in.Name, in.Input)
	if err != nil {
		return nil, err
	}
	s.setTraceHeader(ex, in.TraceHeader)
	<-ex.finished()
	s.mu.Lock()
	defer s.mu.Unlock()
	out := ex.describe()
	// A synchronous run is an express execution: it has its own kind of ARN and no redrive.
	out["executionArn"] = core.ARN("states", ex.Region, ex.Account, "express:"+nameOf(ex.MachineARN)+":"+ex.Name+":"+core.UUID())
	delete(out, "redriveCount")
	delete(out, "redriveStatus")
	delete(out, "redriveStatusReason")
	out["outputDetails"] = included
	if ex.Status == "TIMED_OUT" {
		out["error"] = "States.Timeout" // a synchronous run reports the timeout itself
	}
	if in.IncludedData == "METADATA_ONLY" {
		delete(out, "input")
		delete(out, "inputDetails")
		delete(out, "output")
		delete(out, "outputDetails")
		delete(out, "error")
		delete(out, "cause")
	}
	out["billingDetails"] = map[string]any{"billedMemoryUsedInMB": 64, "billedDurationInMilliseconds": max(100, ex.Stop.Sub(ex.Start).Milliseconds())}
	return out, nil
}

// setTraceHeader records the traceHeader an execution was started with.
// A header sent empty is replaced by a new one, as AWS does.
func (s *Service) setTraceHeader(ex *Execution, h *string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if h == nil || ex.TraceHeader != "" {
		return
	}
	ex.TraceHeader = *h
	if *h == "" {
		id := strings.ReplaceAll(core.UUID(), "-", "")
		ex.TraceHeader = fmt.Sprintf("Root=1-%08x-%s;Sampled=0", time.Now().Unix(), id[:24])
	}
}

type execInput struct {
	ExecutionArn string
}

func (s *Service) describeExecution(c *core.Ctx, in *struct{ ExecutionArn, IncludedData string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ex, err := s.execution(in.ExecutionArn)
	if err != nil {
		return nil, err
	}
	out := ex.describe()
	if in.IncludedData == "METADATA_ONLY" {
		delete(out, "input")
		delete(out, "inputDetails")
		delete(out, "output")
		delete(out, "outputDetails")
		delete(out, "error")
		delete(out, "cause")
	}
	return out, nil
}

func (s *Service) listExecutions(c *core.Ctx, in *struct {
	StateMachineArn, StatusFilter, NextToken, MapRunArn string
	MaxResults                                          int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if in.MapRunArn != "" {
		return s.childExecutions(in.MapRunArn, in.StatusFilter, in.MaxResults, in.NextToken)
	}
	if in.StatusFilter == "PENDING_REDRIVE" {
		return nil, core.Errorf(400, "ValidationException", "StatusFilter of PENDING_REDRIVE cannot be applied to ListExecutions call with StateMachine ARN")
	}
	t, err := s.resolve(in.StateMachineArn)
	if err != nil {
		// A version or alias that is gone still lists the executions that ran through it.
		p := strings.Split(in.StateMachineArn, ":")
		if core.AsError(err).Code != "StateMachineDoesNotExist" || len(p) < 8 {
			return nil, err
		}
		if s.st.Machines[strings.Join(p[:7], ":")] == nil {
			// ListExecutions names the machine, not the version or alias.
			return nil, core.Errorf(400, "StateMachineDoesNotExist", "State Machine Does Not Exist: '%s'", strings.Join(p[:7], ":"))
		}
		t = target{m: s.st.Machines[strings.Join(p[:7], ":")]}
	}
	if t.m.Type == "EXPRESS" {
		return nil, core.Errorf(400, "StateMachineTypeNotSupported", "This operation is not supported by this type of state machine")
	}
	qualified := in.StateMachineArn != t.m.ARN
	items := []map[string]any{}
	for _, e := range s.executions(func(e *Execution) bool {
		return !e.Child && e.MachineARN == t.m.ARN && (!qualified || e.VersionARN == in.StateMachineArn || e.AliasARN == in.StateMachineArn) &&
			(in.StatusFilter == "" || e.Status == in.StatusFilter)
	}) {
		item := map[string]any{"executionArn": e.ARN, "stateMachineArn": e.MachineARN, "name": e.Name, "status": e.Status, "startDate": core.Time(e.Start), "redriveCount": e.Redrives}
		if !e.RedriveDate.IsZero() {
			item["redriveDate"] = core.Time(e.RedriveDate)
		}
		if e.VersionARN != "" {
			item["stateMachineVersionArn"] = e.VersionARN
		}
		if e.AliasARN != "" {
			item["stateMachineAliasArn"] = e.AliasARN
		}
		if !e.Stop.IsZero() {
			item["stopDate"] = core.Time(e.Stop)
		}
		items = append(items, item)
	}
	return page("executions", items, in.MaxResults, in.NextToken)
}

func (s *Service) stopExecution(c *core.Ctx, in *struct{ ExecutionArn, Error, Cause string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ex, err := s.execution(in.ExecutionArn)
	if err != nil {
		return nil, err
	}
	s.abort(ex, in.Error, in.Cause)
	return map[string]any{"stopDate": core.Time(ex.Stop)}, nil
}

func (s *Service) getExecutionHistory(c *core.Ctx, in *struct {
	ExecutionArn, NextToken string
	MaxResults              int
	ReverseOrder            bool
}) (any, error) {
	s.mu.Lock()
	ex, err := s.execution(in.ExecutionArn)
	var events []map[string]any
	if err == nil {
		events = slices.Clone(ex.Events)
	}
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if in.ReverseOrder {
		slices.Reverse(events)
	}
	dir := "fwd:"
	if in.ReverseOrder {
		dir = "rev:"
	}
	out, err := pageAs(dir, "events", events, in.MaxResults, in.NextToken)
	if err == nil {
		out, err = s.fitHistory(dir, events, in, out)
	}
	if err == errBadToken {
		err = core.Errorf(400, "InvalidToken", "Invalid Token")
	}
	return out, err
}

// historyPageBytes is the most event data one GetExecutionHistory page carries, whatever maxResults says.
const historyPageBytes = 1 << 20

// fitHistory cuts a page of events down to historyPageBytes (but never below one event).
func (s *Service) fitHistory(dir string, events []map[string]any, in *struct {
	ExecutionArn, NextToken string
	MaxResults              int
	ReverseOrder            bool
}, page any) (any, error) {
	list := page.(map[string]any)["events"].([]map[string]any)
	size, n := 0, 0
	for _, e := range list {
		b, _ := json.Marshal(e)
		if size += len(b); size > historyPageBytes && n > 0 {
			break
		}
		n++
	}
	if n == len(list) {
		return page, nil
	}
	return pageAs(dir, "events", events, n, in.NextToken)
}

func (s *Service) describeStateMachineForExecution(c *core.Ctx, in *execInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ex, err := s.execution(in.ExecutionArn)
	if err != nil {
		return nil, err
	}
	out := map[string]any{"stateMachineArn": ex.MachineARN, "name": nameOf(ex.MachineARN), "definition": ex.Definition,
		"roleArn": ex.RoleArn, "updateDate": core.Time(ex.Updated)}
	if m := s.st.Machines[ex.MachineARN]; m != nil {
		d := m.describe()
		for _, k := range []string{"loggingConfiguration", "tracingConfiguration", "encryptionConfiguration"} {
			out[k] = d[k]
		}
	}
	return out, nil
}

// redriveExecution restarts a failed, timed out or aborted execution at the state that failed.
func (s *Service) redriveExecution(c *core.Ctx, in *struct{ ExecutionArn, ClientToken string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ex, err := s.execution(in.ExecutionArn)
	if err != nil {
		return nil, err
	}
	if in.ClientToken != "" && in.ClientToken == ex.RedriveToken { // the same request again changes nothing
		return map[string]any{"redriveDate": core.Time(ex.RedriveDate)}, nil
	}
	if err := s.st.Machines[ex.MachineARN].live(); err != nil {
		return nil, err
	}
	if status, reason := ex.redriveState(); status != "REDRIVABLE" {
		return nil, core.Errorf(400, "ExecutionNotRedrivable", "Execution %s invalid for redrive as: %s", ex.ARN, reason)
	}
	def, diags := parseDef(ex.Definition)
	if len(diags) > 0 || ex.ResumeState == "" || def.States[ex.ResumeState] == nil {
		return nil, core.Errorf(400, "ExecutionNotRedrivable", "Execution %s invalid for redrive as: the execution has no state to resume at", ex.ARN)
	}
	var input any
	if err := json.Unmarshal([]byte(ex.ResumeInput), &input); err != nil {
		return nil, core.Errorf(400, "ExecutionNotRedrivable", "Execution %s invalid for redrive as: its saved state input is unreadable", ex.ARN)
	}
	var whole any
	_ = json.Unmarshal([]byte(ex.Input), &whole)
	ctx, cancel := context.WithCancelCause(context.Background())
	ex.cancel, ex.done = cancel, make(chan struct{})
	oldErr, oldCause := ex.Error, ex.Cause
	ex.Status, ex.Stop, ex.Error, ex.Cause, ex.Output = "RUNNING", time.Time{}, "", "", ""
	ex.Redrives++
	ex.RedriveDate, ex.RedriveToken = time.Now().UTC(), in.ClientToken
	s.emitStatus(ex)
	prev := addEvent(ex, len(ex.Events), "ExecutionRedriven", map[string]any{"redriveCount": ex.Redrives})
	t := &thread{shared: &shared{s: s, ex: ex, input: whole}, ctx: ctx, prev: prev, vars: maps.Clone(ex.ResumeVars), top: true}
	if t.vars == nil {
		t.vars = map[string]any{}
	}
	if def.States[ex.ResumeState].Type == "Fail" { // AWS does not enter a Fail state again; it fails with the same error
		core.Go("stepfunctions.redrive", func() { s.finish(t, nil, &failure{oldErr, oldCause}) })
	} else {
		core.Go("stepfunctions.redrive", func() { s.runFrom(t, def, ex.ResumeState, input) })
	}
	return map[string]any{"redriveDate": core.Time(ex.RedriveDate)}, nil
}

// ---- callbacks and activities ----

// expect registers an open task token.
func (s *Service) expect(token string) *waiter {
	w := &waiter{done: make(chan result, 1), started: make(chan string, 1), beat: make(chan struct{}, 1)}
	s.mu.Lock()
	s.tokens[token] = w
	s.mu.Unlock()
	return w
}

func (s *Service) forget(token string) {
	s.mu.Lock()
	if w := s.tokens[token]; w != nil {
		s.expireLocked(token, w.resource)
	}
	delete(s.tokens, token)
	s.mu.Unlock()
}

// enqueue offers an activity task to workers.
func (s *Service) enqueue(activity, token, input string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if w := s.tokens[token]; w != nil {
		w.input = input
	}
	s.queued[activity] = append(s.queued[activity], token)
	if s.wake != nil {
		close(s.wake)
		s.wake = nil
	}
}

// noTask is the error for a token no task is waiting on: its task may have timed out, or never existed.
func (s *Service) noTask(token string) error {
	s.mu.Lock()
	resource, timedOut := s.expired[token]
	s.mu.Unlock()
	if timedOut {
		return core.Errorf(400, "TaskTimedOut", "Task Timed Out: '%s'", resource)
	}
	if len(token) == 128 && strings.HasPrefix(token, "AQ") {
		return core.Errorf(400, "TaskDoesNotExist", "Task does not exist anymore")
	}
	return errBadToken
}

// complete hands a task result to the waiting execution.
func (s *Service) complete(token string, r result) error {
	s.mu.Lock()
	w := s.tokens[token]
	delete(s.tokens, token)
	if w != nil {
		s.expireLocked(token, w.resource) // a second answer to a spent token is refused as TaskTimedOut
	}
	s.mu.Unlock()
	if w == nil {
		return s.noTask(token)
	}
	w.done <- r
	return nil
}

func (s *Service) sendTaskSuccess(c *core.Ctx, in *struct{ TaskToken, Output string }) (any, error) {
	var v any
	if err := json.Unmarshal([]byte(in.Output), &v); err != nil {
		return nil, core.Errorf(400, "InvalidOutput", "Invalid Output: '%s' is not valid JSON.", in.Output)
	}
	return nil, s.complete(in.TaskToken, result{v: v})
}

func (s *Service) sendTaskFailure(c *core.Ctx, in *struct{ TaskToken, Error, Cause string }) (any, error) {
	return nil, s.complete(in.TaskToken, result{err: &failure{in.Error, in.Cause}})
}

func (s *Service) sendTaskHeartbeat(c *core.Ctx, in *struct{ TaskToken string }) (any, error) {
	s.mu.Lock()
	w := s.tokens[in.TaskToken]
	s.mu.Unlock()
	if w == nil {
		return nil, s.noTask(in.TaskToken)
	}
	select {
	case w.beat <- struct{}{}:
	default: // a beat is already waiting
	}
	return nil, nil
}

type activityInput struct {
	ActivityArn string
}

func (s *Service) createActivity(c *core.Ctx, in *struct {
	Name                    string
	Tags                    []tag
	EncryptionConfiguration json.RawMessage
}) (any, error) {
	if !validName(in.Name) {
		return nil, errName(in.Name)
	}
	enc, err := checkEncryption(in.EncryptionConfiguration)
	if err != nil {
		return nil, err
	}
	arn := c.ARN("states", "activity:"+in.Name)
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.st.Activities[arn]
	if a != nil && !sameJSON(rawOr(a.Encryption, ownedKey), rawOr(enc, ownedKey)) { // the same name with other settings is a clash
		return nil, core.Errorf(400, "ActivityAlreadyExists", "Activity Already Exists: '%s'", arn)
	}
	if a == nil {
		a = &Activity{ARN: arn, Name: in.Name, Account: c.Account, Region: c.Region, Created: time.Now().UTC(), Tags: addTags(nil, in.Tags), Encryption: enc}
		s.st.Activities[arn] = a
	}
	return map[string]any{"activityArn": arn, "creationDate": core.Time(a.Created)}, nil
}

func (s *Service) deleteActivity(c *core.Ctx, in *activityInput) (any, error) {
	if err := checkARN(in.ActivityArn, "activity"); err != nil {
		return nil, err
	}
	s.mu.Lock()
	delete(s.st.Activities, in.ActivityArn)
	s.mu.Unlock()
	return nil, nil
}

// activity finds an activity; lock held.
func (s *Service) activity(arn string) (*Activity, error) {
	if err := checkARN(arn, "activity"); err != nil {
		return nil, err
	}
	if a := s.st.Activities[arn]; a != nil {
		return a, nil
	}
	return nil, core.Errorf(400, "ActivityDoesNotExist", "Activity Does Not Exist: '%s'", arn)
}

func (s *Service) describeActivity(c *core.Ctx, in *activityInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, err := s.activity(in.ActivityArn)
	if err != nil {
		return nil, err
	}
	return map[string]any{"activityArn": a.ARN, "name": a.Name, "creationDate": core.Time(a.Created), "encryptionConfiguration": rawOr(a.Encryption, ownedKey)}, nil
}

func (s *Service) listActivities(c *core.Ctx, in *listInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	items := []map[string]any{}
	for _, k := range core.SortedKeys(s.st.Activities) {
		if a := s.st.Activities[k]; a.Account == c.Account && a.Region == c.Region {
			items = append(items, map[string]any{"activityArn": a.ARN, "name": a.Name, "creationDate": core.Time(a.Created)})
		}
	}
	return page("activities", items, in.MaxResults, in.NextToken)
}

// activityPoll is how long GetActivityTask waits for a task before returning none.
const activityPoll = 5 * time.Second

func (s *Service) getActivityTask(c *core.Ctx, in *struct{ ActivityArn, WorkerName string }) (any, error) {
	deadline := time.Now().Add(activityPoll)
	s.mu.Lock()
	defer s.mu.Unlock()
	for {
		if _, err := s.activity(in.ActivityArn); err != nil {
			return nil, err
		}
		for q := s.queued[in.ActivityArn]; len(q) > 0; q = s.queued[in.ActivityArn] {
			tok := q[0]
			s.queued[in.ActivityArn] = q[1:]
			if w := s.tokens[tok]; w != nil {
				select {
				case w.started <- in.WorkerName:
				default:
				}
				return map[string]any{"taskToken": tok, "input": w.input}, nil
			}
		}
		left := time.Until(deadline)
		if left <= 0 {
			return nil, nil
		}
		if s.wake == nil {
			s.wake = make(chan struct{})
		}
		wake := s.wake
		s.mu.Unlock()
		select {
		case <-wake:
		case <-time.After(left):
		}
		s.mu.Lock()
	}
}

// ---- validation and TestState ----

func (s *Service) validateDefinition(c *core.Ctx, in *struct {
	Definition, Type, Severity string
	MaxResults                 int
}) (any, error) {
	_, diags := parseDef(in.Definition)
	root, _ := checkDefinition(in.Definition)
	if in.Severity == "WARNING" {
		diags = append(diags, undefinedVariables(root)...)
	}
	out := map[string]any{"result": "OK", "diagnostics": []diag{}, "truncated": false}
	if len(diags) > 0 {
		if in.MaxResults > 0 && len(diags) > in.MaxResults {
			diags, out["truncated"] = diags[:in.MaxResults], true
		}
		out["diagnostics"] = diags
		if slices.ContainsFunc(diags, func(d diag) bool { return d.Severity == "ERROR" }) {
			out["result"] = "FAIL"
		}
	}
	return out, nil
}

// undefinedVariables warns about a JSONata variable that no state of the definition assigns.
// ponytail: a variable counts as assigned if any Assign anywhere names it, not only on a path to the reader.
func undefinedVariables(root any) (out []diag) {
	top, _ := root.(*obj)
	if top == nil {
		return nil
	}
	assigned := map[string]bool{}
	var collect func(v any)
	collect = func(v any) {
		switch v := v.(type) {
		case *obj:
			for _, k := range v.keys {
				if k == "Assign" {
					if a, ok := v.vals[k].(*obj); ok {
						for _, name := range a.keys {
							assigned[name] = true
						}
					}
				}
				collect(v.vals[k])
			}
		case []any:
			for _, e := range v {
				collect(e)
			}
		}
	}
	collect(top)
	seen := map[string]bool{}
	var walk func(v any, loc string)
	walk = func(v any, loc string) {
		switch v := v.(type) {
		case string:
			if strings.HasPrefix(strings.TrimSpace(v), "{%") {
				for _, m := range jsonataVar.FindAllStringSubmatch(v, -1) {
					if m[2] == "" && !builtinVars[m[1]] && !assigned[m[1]] && !seen[loc+m[1]] {
						seen[loc+m[1]] = true
						out = append(out, diag{"WARNING", "POSSIBLY_UNDEFINED_VARIABLE", fmt.Sprintf("Variable '%s' is possibly not defined.", m[1]), loc})
					}
				}
			}
		case *obj:
			for _, k := range v.keys {
				walk(v.vals[k], loc+"/"+k)
			}
		case []any:
			for i, e := range v {
				walk(e, fmt.Sprintf("%s[%d]", loc, i))
			}
		}
	}
	walk(top.vals["States"], "/States")
	return out
}

// testState runs one state once, without retries or waits.
func (s *Service) testState(c *core.Ctx, in *struct {
	Definition, RoleArn, Input, InspectionLevel, StateName, Variables string
	Mock                                                              *mockIn
	StateConfiguration                                                *stateConfig
	RevealSecrets                                                     bool
}) (any, error) {
	if in.RevealSecrets && in.Mock != nil {
		return nil, core.Errorf(400, "ValidationException", "TestState does not support RevealSecrets when a mock is specified.")
	}
	if !json.Valid([]byte(in.Definition)) {
		return nil, core.Errorf(400, "InvalidDefinition", "The state definition must be valid JSON")
	}
	var d Def
	var st *State
	if json.Unmarshal([]byte(in.Definition), &d) == nil && d.States != nil {
		d.setLang(cmp.Or(d.QueryLanguage, "JSONPath"))
		st = d.States[cmp.Or(in.StateName, d.StartAt)]
		if st == nil && in.StateName != "" {
			return nil, core.Errorf(400, "ValidationException", "State not found in definition")
		}
	} else if json.Unmarshal([]byte(in.Definition), &st) != nil {
		st = nil
	} else if st != nil {
		st.lang = cmp.Or(st.QueryLanguage, "JSONPath")
	}
	vars := map[string]any{}
	if in.Variables != "" {
		if json.Unmarshal([]byte(in.Variables), &vars) != nil || vars == nil {
			return nil, core.Errorf(400, "ValidationException", "The variables must be a JSON object")
		}
	}
	if st == nil || !stateTypes[st.Type] {
		return nil, core.Errorf(400, "InvalidDefinition", "Invalid State Machine Definition: 'the definition must be one state with a valid Type'")
	}
	if svc, _, mode, _ := parseResource(st.Resource); st.Type == "Task" && (svc == "activity" || mode != "") && in.Mock == nil {
		return nil, core.Errorf(400, "ValidationException", "TestState does not support activities, .sync or .waitForTaskToken tasks")
	}
	if (st.Type == "Map" || st.Type == "Parallel") && in.Mock == nil {
		return nil, core.Errorf(400, "InvalidDefinition", "TestState API does not support Map or Parallel states. Supported state types include: [Task, Wait, Pass, Succeed, Fail, Choice]")
	}
	if st.Type == "Task" && in.Mock == nil && in.RoleArn == "" {
		return nil, core.Errorf(400, "ValidationException", "RoleArn must be specified when testing a Task state")
	}
	input := cmp.Or(in.Input, "{}")
	var v any
	if err := json.Unmarshal([]byte(input), &v); err != nil {
		msg, _ := jsonSyntax(input, true)
		return nil, core.Errorf(400, "InvalidExecutionInput", "Invalid State Machine Execution Input: '%s'", msg)
	}
	mock, err := newMock(st, in.Mock, in.StateConfiguration)
	if err != nil {
		return nil, err
	}
	ex := &Execution{ARN: c.ARN("states", "execution:TestState:"+core.UUID()), Name: "TestState", MachineARN: c.ARN("states", "stateMachine:TestState"),
		Account: c.Account, Region: c.Region, RoleArn: in.RoleArn, Status: "RUNNING", Input: input, Start: time.Now().UTC()}
	t := &thread{shared: &shared{s: s, ex: ex, input: v, test: true, mock: mock}, ctx: context.Background(), inspect: map[string]any{"input": js(v)}, vars: vars}
	out, next, err := t.step(cmp.Or(in.StateName, "TestState"), st, v)
	res := map[string]any{"status": "SUCCEEDED"}
	var f *failure
	switch {
	case errors.As(err, &f):
		res["status"], res["error"], res["cause"] = cmp.Or(t.status, "FAILED"), f.name, f.cause
	case err != nil:
		return nil, err
	default:
		res["output"] = js(out)
		if next != "" {
			res["nextState"] = next
		}
		if t.caught != nil {
			res["status"], res["error"], res["cause"] = "CAUGHT_ERROR", t.caught.name, t.caught.cause
		}
	}
	if in.InspectionLevel == "DEBUG" || in.InspectionLevel == "TRACE" {
		if len(t.vars) > 0 {
			t.inspect["variables"] = js(t.vars)
		}
		res["inspectionData"] = t.inspect
	}
	return res, nil
}

// ---- tags ----

// tags returns the tag map of a state machine or activity; lock held.
func (s *Service) tags(arn string) (*map[string]string, error) {
	if m := s.st.Machines[arn]; m != nil {
		return &m.Tags, nil
	}
	if a := s.st.Activities[arn]; a != nil {
		return &a.Tags, nil
	}
	return nil, core.Errorf(400, "ResourceNotFound", "Resource not found: '%s'", arn)
}

func (s *Service) tagResource(c *core.Ctx, in *struct {
	ResourceArn string
	Tags        []tag
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, err := s.tags(in.ResourceArn)
	if err != nil {
		return nil, err
	}
	merged := addTags(maps.Clone(*t), in.Tags)
	if len(merged) > 50 {
		return nil, core.Errorf(400, "TooManyTags", "Too many tags provided.")
	}
	*t = merged
	return nil, nil
}

func (s *Service) untagResource(c *core.Ctx, in *struct {
	ResourceArn string
	TagKeys     []string
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, err := s.tags(in.ResourceArn)
	if err != nil {
		return nil, err
	}
	for _, k := range in.TagKeys {
		delete(*t, k)
	}
	return nil, nil
}

func (s *Service) listTags(c *core.Ctx, in *struct{ ResourceArn string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, err := s.tags(in.ResourceArn)
	if err != nil {
		if core.AsError(err).Code == "ResourceNotFound" {
			return map[string]any{"tags": []tag{}}, nil // AWS lists no tags for a resource that is gone
		}
		return nil, err
	}
	out := []tag{}
	for _, k := range core.SortedKeys(*t) {
		out = append(out, tag{k, (*t)[k]})
	}
	return map[string]any{"tags": out}, nil
}

// ---- hub, console ----

// deliver starts an execution for EventBridge rules and schedules; the body is the input.
func (s *Service) deliver(arn string, m *core.Message) error {
	in := m.Body
	if !json.Valid([]byte(in)) {
		in = js(in)
	}
	_, err := s.start(m.Trace, arn, "", in)
	return err
}

// StartConsole starts an execution from the console; smArn may also be a bare name.
func (s *Service) StartConsole(account, region, smArn, input string) (string, error) {
	if !strings.HasPrefix(smArn, "arn:") {
		smArn = core.ARN("states", region, account, "stateMachine:"+smArn)
	}
	ex, err := s.start("", smArn, "", input)
	if err != nil {
		return "", err
	}
	return ex.ARN, nil
}

// History returns an execution's events (nil when unknown).
func (s *Service) History(executionArn string) []map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e := s.st.Executions[executionArn]; e != nil {
		return slices.Clone(e.Events)
	}
	return nil
}

// Resources lists state machines and the latest executions.
func (s *Service) Resources() []core.Table {
	s.mu.Lock()
	defer s.mu.Unlock()
	exs := s.executions(func(*Execution) bool { return true })
	count := map[string]int{}
	for _, e := range exs {
		count[e.MachineARN]++
	}
	sm := core.Table{Name: "State machines", Columns: []string{"Name", "Region", "Account", "Type", "Executions"}}
	for _, k := range core.SortedKeys(s.st.Machines) {
		m := s.st.Machines[k]
		sm.Rows = append(sm.Rows, []string{m.Name, m.Region, m.Account, m.Type, strconv.Itoa(count[m.ARN])})
	}
	et := core.Table{Name: "Executions", Columns: []string{"Name", "State machine", "Status", "Started", "Account"}}
	for _, e := range exs[:min(len(exs), 200)] {
		_, _, account, _, _ := core.ParseARN(e.MachineARN)
		et.Rows = append(et.Rows, []string{e.Name, nameOf(e.MachineARN), e.Status, e.Start.Format(time.RFC3339), account})
	}
	return []core.Table{sm, et}
}

// Inspect shows a state machine with its recent executions, or an execution with its history.
func (s *Service) Inspect(table, id string) any {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch table {
	case "State machines":
		for _, m := range s.st.Machines {
			if m.Name != id && m.ARN != id {
				continue
			}
			recent := []map[string]any{}
			for _, e := range s.executions(func(e *Execution) bool { return e.MachineARN == m.ARN }) {
				if len(recent) == 20 {
					break
				}
				recent = append(recent, map[string]any{"name": e.Name, "executionArn": e.ARN, "status": e.Status, "startDate": e.Start})
			}
			d := m.describe()
			d["definition"], d["tags"], d["executions"] = parseJSON(m.Definition), m.Tags, recent
			return d
		}
	case "Executions":
		for _, e := range s.st.Executions {
			if e.Name == id || e.ARN == id {
				d := e.describe()
				d["input"], d["output"], d["history"] = parseJSON(e.Input), parseJSON(e.Output), slices.Clone(e.Events)
				d["startDate"] = e.Start
				if !e.Stop.IsZero() {
					d["stopDate"] = e.Stop
				}
				return d
			}
		}
	}
	return nil
}

// maxEventPayload is the size above which a status-change event leaves out the execution's input or output.
// AWS leaves out a 250 KiB payload; the exact limit is not published, so this is a guess below that.
const maxEventPayload = 200 * 1024

// emitStatus puts an "Execution Status Change" event for a Standard execution on the default bus of its
// account and region, as Step Functions does at the start, the end and each redrive. Lock held.
func (s *Service) emitStatus(ex *Execution) {
	if ex.Child || s.hub == nil || s.st.Machines[ex.MachineARN] == nil || s.st.Machines[ex.MachineARN].Type == "EXPRESS" {
		return
	}
	ms := func(t time.Time) any {
		if t.IsZero() {
			return nil
		}
		return t.UnixMilli()
	}
	payload := func(v string, ok bool) (any, any) { // the text, and its "included" flag
		if !ok {
			return nil, nil
		}
		if len(v) > maxEventPayload {
			return nil, map[string]bool{"included": false}
		}
		return v, map[string]bool{"included": true}
	}
	status, reason := ex.redriveState()
	in, inDetails := payload(ex.Input, true)
	out, outDetails := payload(ex.Output, ex.Status == "SUCCEEDED")
	detail := map[string]any{"executionArn": ex.ARN, "stateMachineArn": ex.MachineARN, "name": ex.Name, "status": ex.Status,
		"startDate": ms(ex.Start), "stopDate": ms(ex.Stop), "input": in, "inputDetails": inDetails, "output": out, "outputDetails": outDetails,
		"error": nilIfEmpty(ex.Error), "cause": nilIfEmpty(ex.Cause), "stateMachineVersionArn": nilIfEmpty(ex.VersionARN), "stateMachineAliasArn": nilIfEmpty(ex.AliasARN),
		"redriveCount": ex.Redrives, "redriveDate": nil, "redriveStatus": status, "redriveStatusReason": nilIfEmpty(reason)}
	if !ex.RedriveDate.IsZero() {
		detail["redriveDate"] = ex.RedriveDate.UnixMilli()
	}
	body, _ := json.Marshal(detail)
	bus := core.ARN("events", ex.Region, ex.Account, "event-bus/default")
	msg := &core.Message{Body: string(body), Source: "aws.states", DetailType: "Step Functions Execution Status Change", From: ex.ARN, Resources: []string{ex.ARN}, Trace: ex.trace}
	core.Go("stepfunctions.event", func() { _ = s.hub.Deliver(bus, msg) })
}

func nilIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}
