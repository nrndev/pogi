package ssm

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// Automation: runbook executions. pogi runs the steps that need nothing outside itself: aws:sleep and
// aws:pause. A step with any other action fails with a message that says so.

// Execution is one run of an Automation runbook.
type Execution struct {
	ID         string              `json:"id"`
	Account    string              `json:"account"`
	Region     string              `json:"region"`
	Doc        string              `json:"doc"`
	DocVersion string              `json:"docVersion"`
	Mode       string              `json:"mode"`
	Params     map[string][]string `json:"params,omitempty"`
	Targets    []target            `json:"targets,omitempty"`
	Status     string              `json:"status"`
	Failure    string              `json:"failure,omitempty"`
	Start      time.Time           `json:"start"`
	End        *time.Time          `json:"end,omitempty"`
	By         string              `json:"by"`
	Token      string              `json:"token,omitempty"`
	Steps      []*Step             `json:"steps,omitempty"`
	Tags       map[string]string   `json:"tags,omitempty"`
	Outputs    map[string][]string `json:"outputs,omitempty"`
	signal     chan signal         // Approve, Reject and Resume reach a paused step through it
	approvers  []string            // who may approve the step that waits now, as the runbook names them
	gate       string              // the name of that step
	cancel     context.CancelFunc
}

// signal is one SendAutomationSignal that reached a waiting step.
type signal struct{ Type, Who, Comment, Step string }

// Step is one step of an execution.
type Step struct {
	ID        string              `json:"id"`
	Name      string              `json:"name"`
	Action    string              `json:"action"`
	Inputs    map[string]any      `json:"inputs,omitempty"`
	OnFailure string              `json:"onFailure,omitempty"`
	Status    string              `json:"status"`
	Failure   string              `json:"failure,omitempty"`
	Details   map[string]any      `json:"details,omitempty"`
	Outputs   map[string][]string `json:"outputs,omitempty"`
	NextStep  string              `json:"nextStep,omitempty"`
	IsEnd     bool                `json:"isEnd,omitempty"`
	Start     time.Time           `json:"start"`
	End       *time.Time          `json:"end,omitempty"`
}

// Preview is an execution preview; pogi answers it at once.
type Preview struct {
	ID       string    `json:"id"`
	Account  string    `json:"account"`
	Region   string    `json:"region"`
	Mutating int       `json:"mutating"`
	Safe     int       `json:"safe"`
	Ended    time.Time `json:"ended"`
	Fail     string    `json:"fail,omitempty"` // why the preview failed (an InvalidDocument message)
}

// executor is the ARN that ExecutedBy shows: AWS shows a user or a role there, so the account root is shown as a user named pogi.
func executor(c *core.Ctx) string {
	if p := caller(c); !strings.HasSuffix(p, ":root") {
		return p
	}
	return c.GlobalARN("iam", "user/pogi")
}

func errNoExecution() error {
	return core.Errorf(400, "AutomationExecutionNotFoundException", "The input automation execution does not exist.")
}

func (s *Service) execution(c *core.Ctx, id string) (*Execution, error) {
	if e := s.st.Executions[key(c.Account, c.Region, id)]; e != nil {
		return e, nil
	}
	return nil, errNoExecution()
}

var uuidRe = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

var isoDuration = regexp.MustCompile(`^P(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?)?$`)

// parseDuration reads an ISO 8601 duration such as PT30S or P1DT2H.
func parseDuration(s string) (time.Duration, bool) {
	m := isoDuration.FindStringSubmatch(s)
	if m == nil || s == "P" || strings.HasSuffix(s, "T") {
		return 0, false
	}
	var d time.Duration
	for i, unit := range []time.Duration{24 * time.Hour, time.Hour, time.Minute, time.Second} {
		n, _ := strconv.Atoi(m[i+1])
		d += time.Duration(n) * unit
	}
	return d, true
}

func (e *Execution) outputs() map[string]any {
	m := map[string]any{}
	for k, v := range e.Outputs {
		m[k] = v
	}
	return m
}

func (e *Execution) terminal() bool {
	return slices.Contains([]string{"Success", "Failed", "Cancelled", "TimedOut"}, e.Status)
}

func (e *Execution) finish(status, failure string) {
	now := time.Now().UTC()
	e.Status, e.Failure, e.End = status, failure, &now
}

// shown is the step as DescribeAutomationStepExecutions and GetAutomationExecution show it.
func (e *Execution) shown(st *Step, next string) map[string]any {
	in := map[string]any{}
	for k, v := range st.Inputs { // AWS shows each input as JSON text
		b, _ := json.Marshal(v)
		in[k] = string(b)
	}
	m := map[string]any{"StepExecutionId": st.ID, "StepName": st.Name, "Action": st.Action, "StepStatus": st.Status, "Inputs": in,
		"IsStepBlocked": false, "OverriddenParameters": map[string]any{}}
	if st.Status != "Pending" { // a step that has not begun has no start time and no outputs
		m["ExecutionStartTime"] = core.Time(st.Start)
		outs := map[string]any{}
		for k, v := range st.Outputs {
			outs[k] = v
		}
		m["Outputs"] = outs
	}
	if st.Details != nil {
		m["FailureDetails"] = st.Details
	}
	if st.IsEnd {
		m["IsEnd"] = true
	}
	if st.NextStep != "" {
		m["NextStep"] = st.NextStep
	}
	if st.End != nil {
		m["ExecutionEndTime"] = core.Time(*st.End)
	}
	if st.OnFailure != "" {
		m["OnFailure"] = st.OnFailure
	}
	if next != "" {
		m["ValidNextSteps"] = []string{next}
	}
	if st.Failure != "" {
		m["FailureMessage"] = st.Failure
	}
	return m
}

// inOrder lists the steps as AWS does: those that began in the order they began, then the Pending ones.
func (e *Execution) inOrder() []*Step {
	out := slices.Clone(e.Steps)
	slices.SortStableFunc(out, func(x, y *Step) int {
		switch {
		case x.Status == "Pending" && y.Status != "Pending":
			return 1
		case y.Status == "Pending" && x.Status != "Pending":
			return -1
		case x.Status == "Pending":
			return 0
		}
		return x.Start.Compare(y.Start)
	})
	return out
}

func (e *Execution) steps(names []string) []map[string]any {
	out := make([]map[string]any, 0, len(e.Steps))
	for i, st := range e.inOrder() {
		next := ""
		if i+1 < len(names) {
			next = names[i+1]
		}
		out = append(out, e.shown(st, next))
	}
	return out
}

func (e *Execution) metadata() map[string]any {
	m := map[string]any{"AutomationExecutionId": e.ID, "AutomationExecutionStatus": e.Status, "DocumentName": e.Doc, "DocumentVersion": e.DocVersion,
		"ExecutedBy": e.By, "ExecutionStartTime": core.Time(e.Start), "Mode": e.Mode, "Outputs": e.outputs(), "LogFile": "", "AutomationType": "Local",
		"ResolvedTargets": map[string]any{"ParameterValues": []string{}, "Truncated": false}, "Targets": orEmpty(e.Targets)}
	if e.End != nil {
		m["ExecutionEndTime"] = core.Time(*e.End)
	}
	if e.Failure != "" {
		m["FailureMessage"] = e.Failure
	}
	if e.Status == "InProgress" || e.Status == "Waiting" {
		for _, st := range e.Steps {
			if st.Status == "InProgress" || st.Status == "Waiting" {
				m["CurrentStepName"], m["CurrentAction"] = st.Name, st.Action
			}
		}
	}
	return m
}

// cancelSteps ends the steps that are still going, so a read right after Stop shows them Cancelled.
func (e *Execution) cancelSteps() {
	now := time.Now().UTC()
	for _, st := range e.Steps {
		if st.Status == "InProgress" || st.Status == "Waiting" { // a step not yet reached stays Pending
			st.Status, st.End = "Cancelled", &now
		}
	}
}

func (s *Service) startAutomationExecution(c *core.Ctx, in *struct {
	DocumentName, DocumentVersion, Mode, ClientToken, TargetParameterName string
	Parameters                                                            map[string][]string
	Targets                                                               []target
	Tags                                                                  []tag
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if in.ClientToken != "" {
		for _, e := range s.st.Executions {
			if e.Account == c.Account && e.Region == c.Region && e.Token == in.ClientToken {
				if e.Doc != in.DocumentName || !maps.EqualFunc(e.Params, in.Parameters, slices.Equal) {
					return nil, core.Errorf(400, "IdempotentParameterMismatch", "Client Token %s is already in use for another Automation execution", in.ClientToken)
				}
				return map[string]any{"AutomationExecutionId": e.ID}, nil
			}
		}
	}
	d := s.document(c, in.DocumentName)
	if d == nil || d.Type != "Automation" {
		return nil, core.Errorf(400, "AutomationDefinitionNotFoundException", "Invalid input for field document name, expected valid document in account.")
	}
	v := d.version(in.DocumentVersion, "")
	if v == nil {
		return nil, core.Errorf(400, "AutomationDefinitionVersionNotFoundException", "Version %s of document %s does not exist.", in.DocumentVersion, in.DocumentName)
	}
	spec, err := parseDoc(v.Content, v.Format)
	if err != nil {
		return nil, err
	}
	if _, ok := spec.Parameters[in.TargetParameterName]; in.TargetParameterName != "" && !ok {
		return nil, core.Errorf(400, "InvalidAutomationExecutionParametersException", "Undefined execution inputs: [%s].", in.TargetParameterName)
	}
	for _, name := range core.SortedKeys(spec.Parameters) { // a value must fit the runbook's parameter
		p, given := spec.Parameters[name], in.Parameters[name]
		if _, set := in.Parameters[name]; !set && p.Default == nil && name != in.TargetParameterName {
			return nil, core.Errorf(400, "InvalidAutomationExecutionParametersException", "Missing required parameter: %s in user inputs.", name)
		}
		for _, v := range given {
			if len(p.Allowed) > 0 && !slices.Contains(p.Allowed, v) {
				return nil, core.Errorf(400, "InvalidAutomationExecutionParametersException", "Parameter \"%s\" has value \"%s\" not found in [%s].", name, v, strings.Join(p.Allowed, ", "))
			}
			if _, err := strconv.Atoi(v); p.Type == "Integer" && err != nil {
				return nil, core.Errorf(400, "InvalidAutomationExecutionParametersException", "Parameter type error. The value supplied for %s is not a valid Integer.", name)
			}
		}
	}
	id := core.UUID()
	if uuidRe.MatchString(in.ClientToken) { // a token that is a UUID becomes the execution id
		id = in.ClientToken
	}
	ctx, cancel := context.WithCancel(s.ctx)
	e := &Execution{ID: id, Account: c.Account, Region: c.Region, Doc: d.Name, DocVersion: strconv.Itoa(v.Version), Mode: orDefault(in.Mode, "Auto"),
		Params: in.Parameters, Targets: in.Targets, Status: "InProgress", Start: time.Now().UTC(), By: executor(c), Token: in.ClientToken,
		Tags: tagMap(in.Tags), signal: make(chan signal, 1), cancel: cancel}
	if e.Mode == "Interactive" { // its steps are listed as they are started
		e.Status = "Waiting"
	}
	for _, def := range spec.MainSteps { // every step is listed from the start, Pending until it begins
		if e.Mode == "Interactive" {
			break
		}
		e.Steps = append(e.Steps, &Step{ID: core.UUID(), Name: def.Name, Action: def.Action, Inputs: def.Inputs, OnFailure: def.OnFailure, NextStep: def.NextStep, IsEnd: def.IsEnd, Status: "Pending"})
	}
	s.st.Executions[key(c.Account, c.Region, id)] = e
	go s.run(ctx, e, spec)
	return map[string]any{"AutomationExecutionId": id}, nil
}

func (s *Service) runbookNames(c *core.Ctx, e *Execution) []string {
	d := s.document(c, e.Doc)
	if d == nil {
		return nil
	}
	v := d.version(e.DocVersion, "")
	if v == nil {
		return nil
	}
	spec, err := parseDoc(v.Content, v.Format)
	if err != nil {
		return nil
	}
	var names []string
	for _, st := range spec.MainSteps {
		names = append(names, st.Name)
	}
	return names
}

func (s *Service) getAutomationExecution(c *core.Ctx, in *struct{ AutomationExecutionId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, err := s.execution(c, in.AutomationExecutionId)
	if err != nil {
		return nil, err
	}
	m := e.metadata()
	delete(m, "LogFile")
	delete(m, "AutomationType")
	params := map[string]any{}
	for k, v := range e.Params {
		params[k] = v
	}
	m["Parameters"] = params
	m["StepExecutions"] = e.steps(s.runbookNames(c, e))
	m["StepExecutionsTruncated"] = false
	return map[string]any{"AutomationExecution": m}, nil
}

type autoFilter struct {
	Key    string
	Values []string
}

func (s *Service) describeAutomationExecutions(c *core.Ctx, in *struct {
	Filters    []autoFilter
	MaxResults int
	NextToken  string
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var all []*Execution
	for _, e := range s.st.Executions {
		if e.Account != c.Account || e.Region != c.Region {
			continue
		}
		ok := true
		for _, f := range in.Filters {
			switch f.Key {
			case "DocumentNamePrefix":
				ok = ok && slices.ContainsFunc(f.Values, func(p string) bool { return strings.HasPrefix(e.Doc, p) })
			case "ExecutionStatus":
				ok = ok && slices.Contains(f.Values, e.Status)
			case "ExecutionId":
				ok = ok && slices.Contains(f.Values, e.ID)
			case "AutomationType":
				ok = ok && slices.Contains(f.Values, "Local")
			case "CurrentAction":
				ok = ok && slices.Contains(f.Values, fmt.Sprint(e.metadata()["CurrentAction"]))
			case "ParentExecutionId", "OpsItemId", "TargetResourceGroup", "AutomationSubtype":
				ok = false // pogi has no runs with a parent, an OpsItem, a resource group or a subtype
			}
		}
		if ok {
			all = append(all, e)
		}
	}
	slices.SortFunc(all, func(a, b *Execution) int { return b.Start.Compare(a.Start) }) // newest first, as AWS lists them
	a, b, next, err := page(len(all), in.NextToken, in.MaxResults, 10)
	if err != nil {
		return nil, err
	}
	out := make([]map[string]any, 0, b-a)
	for _, e := range all[a:b] {
		out = append(out, e.metadata())
	}
	res := map[string]any{"AutomationExecutionMetadataList": out}
	if next != "" {
		res["NextToken"] = next
	}
	return res, nil
}

func (s *Service) describeAutomationStepExecutions(c *core.Ctx, in *struct {
	AutomationExecutionId, NextToken string
	Filters                          []autoFilter
	MaxResults                       int
	ReverseOrder                     bool
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, err := s.execution(c, in.AutomationExecutionId)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for _, f := range in.Filters {
		if seen[f.Key] {
			return nil, core.Errorf(400, "InvalidFilterKey", "Cannot specify duplicate filter keys for %s", f.Key)
		}
		seen[f.Key] = true
	}
	names := s.runbookNames(c, e)
	var out []map[string]any
	for i, st := range e.inOrder() {
		ok := true
		for _, f := range in.Filters {
			have := map[string]string{"StepName": st.Name, "Action": st.Action, "StepExecutionId": st.ID, "StepExecutionStatus": st.Status}[f.Key]
			if _, known := map[string]bool{"StepName": true, "Action": true, "StepExecutionId": true, "StepExecutionStatus": true}[f.Key]; known {
				ok = ok && slices.Contains(f.Values, have)
			}
		}
		if ok {
			next := ""
			if i+1 < len(names) {
				next = names[i+1]
			}
			out = append(out, e.shown(st, next))
		}
	}
	if in.ReverseOrder {
		slices.Reverse(out)
	}
	a, b, nextTok, err := page(len(out), in.NextToken, in.MaxResults, 50)
	if err != nil {
		return nil, err
	}
	res := map[string]any{"StepExecutions": orEmpty(out[a:b])}
	if nextTok != "" {
		res["NextToken"] = nextTok
	}
	return res, nil
}

func (s *Service) stopAutomationExecution(c *core.Ctx, in *struct{ AutomationExecutionId, Type string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, err := s.execution(c, in.AutomationExecutionId)
	if err != nil {
		return nil, err
	}
	verb := "cancel"
	if in.Type == "Complete" {
		verb = "complete"
		if e.Mode != "Interactive" {
			return nil, core.Errorf(400, "InvalidAutomationStatusUpdateException", "Failed to complete automation %s, automation is running in %s mode. Completion request is only supported in Interactive mode.", e.ID, e.Mode)
		}
	}
	if e.terminal() && verb == "cancel" { // cancelling a finished run changes nothing
		return map[string]any{}, nil
	}
	if e.terminal() {
		return nil, core.Errorf(400, "InvalidAutomationStatusUpdateException", "Failed to %s automation %s, automation is in %s status.", verb, e.ID, e.Status)
	}
	e.cancel()
	e.cancelSteps()
	if verb == "complete" {
		e.finish("Success", "")
	} else {
		e.finish("Cancelled", "")
	}
	return map[string]any{}, nil
}

func (s *Service) sendAutomationSignal(c *core.Ctx, in *struct {
	AutomationExecutionId, SignalType, StepName string
	Payload                                     map[string][]string
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, err := s.execution(c, in.AutomationExecutionId)
	if err != nil {
		return nil, err
	}
	if in.SignalType == "StopStep" {
		id := strings.Join(in.Payload["StepExecutionId"], "")
		switch {
		case id == "" && len(in.Payload["StepName"]) == 0 && in.StepName == "":
			return nil, core.Errorf(400, "InvalidAutomationSignalException", "One StepName is required when signal type is StopStep.")
		case id != "" && !slices.ContainsFunc(e.Steps, func(st *Step) bool { return st.ID == id }):
			return nil, core.Errorf(400, "AutomationStepNotFoundException", "The step you are trying to stop doesn't exist.")
		}
	}
	switch in.SignalType {
	case "Approve", "Reject", "Resume":
		if e.Status != "Waiting" {
			return nil, core.Errorf(400, "InvalidAutomationSignalException", "Failed to process signal %s, automation %s is in %s status. %s signal can only be sent to automations in Waiting status.", in.SignalType, e.ID, e.Status, in.SignalType)
		}
		if name := strings.Join(in.Payload["StepName"], ""); in.SignalType == "Resume" && name != "" {
			if !slices.ContainsFunc(e.Steps, func(st *Step) bool { return st.Name == name }) {
				return nil, core.Errorf(400, "AutomationStepNotFoundException", "Failed to process signal Resume. Step %s is not defined in document: %s (version %s).", name, e.Doc, e.DocVersion)
			}
		}
		who := c.Principal
		if in.SignalType != "Resume" && e.approvers != nil {
			if who = approverOf(c.Principal, e.approvers); who == "" {
				return nil, core.Errorf(400, "InvalidAutomationSignalException", "%s is not in the approver list of step %s. Valid approvers: [%s].", c.Principal, e.gate, strings.Join(e.approvers, ", "))
			}
		}
		select {
		case e.signal <- signal{in.SignalType, who, strings.Join(in.Payload["Comment"], " "), ""}:
		default:
		}
	default: // StartStep and StopStep need an execution that has not ended
		if e.terminal() {
			return nil, core.Errorf(400, "InvalidAutomationSignalException", "Failed to process signal %s, automation %s is in %s status.", in.SignalType, e.ID, e.Status)
		}
		if name := strings.Join(in.Payload["StepName"], ""); in.SignalType == "StartStep" && e.Mode == "Interactive" && name != "" {
			names := s.runbookNames(c, e)
			if n := len(e.Steps); n < len(names) && names[n] != name {
				return nil, core.Errorf(400, "InvalidAutomationSignalException", "Failed to process signal StartStep, cannot start step %s. The steps must be executed in the order defined in the document. You can only execute the document from the first step %s.", name, names[n])
			}
			select {
			case e.signal <- signal{Type: "StartStep", Step: name}:
			default:
			}
		}
	}
	return map[string]any{}, nil
}

// ---- execution previews ----

// safeActions are the actions that change nothing outside the run, for the preview's counts.
var safeActions = []string{"aws:sleep", "aws:pause", "aws:branch", "aws:assertAwsResourceProperty", "aws:waitForAwsResourceProperty", "aws:executeAwsApi"}

var previewNameRe = regexp.MustCompile(`^[a-zA-Z0-9_\-.:/]{3,200}$`)

func (s *Service) startExecutionPreview(c *core.Ctx, in *struct {
	DocumentName, DocumentVersion string
	ExecutionInputs               struct {
		Automation struct{ TargetMaps []map[string][]string }
	}
}) (any, error) {
	if !previewNameRe.MatchString(in.DocumentName) {
		return nil, validation("1 validation error detected: Value at 'documentName' failed to satisfy constraint: Member must satisfy regular expression pattern: ^[a-zA-Z0-9_\\-.:/]{3,200}$")
	}
	for _, m := range in.ExecutionInputs.Automation.TargetMaps {
		for _, vals := range m {
			for _, v := range vals {
				if v == "" || len(v) > 50 {
					return nil, validation("Member of TargetMap value must have length less than or equal to 50 and greater than 0")
				}
			}
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.document(c, in.DocumentName)
	if d == nil { // AWS takes the request and fails the preview
		p := &Preview{ID: core.UUID(), Account: c.Account, Region: c.Region, Ended: time.Now().UTC(), Fail: "Document with name " + in.DocumentName + " does not exist."}
		s.st.Previews[key(c.Account, c.Region, p.ID)] = p
		return map[string]any{"ExecutionPreviewId": p.ID}, nil
	}
	v := d.version(in.DocumentVersion, "")
	if v == nil {
		return nil, core.Errorf(400, "ValidationException", "Version %s of document %s does not exist.", in.DocumentVersion, in.DocumentName)
	}
	spec, err := parseDoc(v.Content, v.Format)
	if err != nil {
		return nil, err
	}
	p := &Preview{ID: core.UUID(), Account: c.Account, Region: c.Region, Ended: time.Now().UTC()}
	for _, st := range spec.MainSteps {
		if slices.Contains(safeActions, st.Action) {
			p.Safe++
		} else {
			p.Mutating++
		}
	}
	s.st.Previews[key(c.Account, c.Region, p.ID)] = p
	return map[string]any{"ExecutionPreviewId": p.ID}, nil
}

func (s *Service) getExecutionPreview(c *core.Ctx, in *struct{ ExecutionPreviewId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.st.Previews[key(c.Account, c.Region, in.ExecutionPreviewId)]
	if p == nil {
		return nil, core.Errorf(400, "ResourceNotFoundException", "Execution preview '%s' does not exist or is expired", in.ExecutionPreviewId)
	}
	if p.Fail != "" {
		return map[string]any{"ExecutionPreviewId": p.ID, "Status": "Failed", "StatusCode": "InvalidDocument", "StatusMessage": p.Fail, "EndedAt": core.Time(p.Ended)}, nil
	}
	steps := map[string]int{}
	if p.Mutating > 0 {
		steps["Mutating"] = p.Mutating
	}
	if p.Safe > 0 {
		steps["NonMutating"] = p.Safe
	}
	return map[string]any{"ExecutionPreviewId": p.ID, "Status": "Success", "EndedAt": core.Time(p.Ended),
		"ExecutionPreview": map[string]any{"Automation": map[string]any{"Regions": []string{p.Region}, "StepPreviews": steps, "TotalAccounts": 1}}}, nil
}
