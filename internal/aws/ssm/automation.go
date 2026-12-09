package ssm

import (
	"context"
	"encoding/json"
	"fmt"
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
	signal     chan string         // Approve, Reject and Resume reach a paused step through it
	cancel     context.CancelFunc
}

// Step is one step of an execution.
type Step struct {
	ID        string         `json:"id"`
	Name      string         `json:"name"`
	Action    string         `json:"action"`
	Inputs    map[string]any `json:"inputs,omitempty"`
	OnFailure string         `json:"onFailure,omitempty"`
	Status    string         `json:"status"`
	Failure   string         `json:"failure,omitempty"`
	Start     time.Time      `json:"start"`
	End       *time.Time     `json:"end,omitempty"`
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

func errNoExecution() error {
	return core.Errorf(400, "AutomationExecutionNotFoundException", "The input automation execution does not exist.")
}

func (s *Service) execution(c *core.Ctx, id string) (*Execution, error) {
	if e := s.st.Executions[key(c.Account, c.Region, id)]; e != nil {
		return e, nil
	}
	return nil, errNoExecution()
}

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
		"ExecutionStartTime": core.Time(st.Start), "IsStepBlocked": false, "Outputs": map[string]any{}, "OverriddenParameters": map[string]any{}}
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

func (e *Execution) steps(names []string) []map[string]any {
	out := make([]map[string]any, 0, len(e.Steps))
	for i, st := range e.Steps {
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
		"ExecutedBy": e.By, "ExecutionStartTime": core.Time(e.Start), "Mode": e.Mode, "Outputs": map[string]any{}, "LogFile": "", "AutomationType": "Local",
		"ResolvedTargets": map[string]any{"ParameterValues": []string{}, "Truncated": false}, "Targets": orEmpty(e.Targets)}
	if e.End != nil {
		m["ExecutionEndTime"] = core.Time(*e.End)
	}
	if e.Failure != "" {
		m["FailureMessage"] = e.Failure
	}
	if e.Status == "InProgress" || e.Status == "Waiting" {
		if n := len(e.Steps); n > 0 {
			m["CurrentStepName"], m["CurrentAction"] = e.Steps[n-1].Name, e.Steps[n-1].Action
		}
	}
	return m
}

// run walks the steps of the runbook. It runs in its own goroutine and takes the lock only to record a change.
func (s *Service) run(ctx context.Context, e *Execution, spec *docSpec) {
	set := func(f func()) {
		s.mu.Lock()
		f()
		s.mu.Unlock()
	}
	for _, def := range spec.MainSteps {
		st := &Step{ID: core.UUID(), Name: def.Name, Action: def.Action, Inputs: def.Inputs, Start: time.Now().UTC(), Status: "InProgress"}
		if v, ok := def.Inputs["onFailure"]; ok {
			st.OnFailure, _ = v.(string)
		}
		set(func() { e.Steps = append(e.Steps, st) })
		var failure string
		stopped := false
		switch def.Action {
		case "aws:sleep":
			d, ok := parseDuration(fmt.Sprint(def.Inputs["Duration"]))
			if !ok {
				failure = "Invalid Duration input for aws:sleep"
				break
			}
			select {
			case <-time.After(d):
			case <-ctx.Done():
				stopped = true
			}
		case "aws:pause":
			set(func() { e.Status, st.Status = "Waiting", "Waiting" })
			select {
			case sig := <-e.signal:
				if sig == "Reject" {
					failure = "Step was rejected"
				}
			case <-ctx.Done():
				stopped = true
			}
		default:
			failure = "pogi can't run the action " + def.Action + ". It runs aws:sleep and aws:pause."
		}
		set(func() {
			now := time.Now().UTC()
			st.End = &now
			switch {
			case stopped || e.terminal(): // Stop already ended the run
				st.Status = "Cancelled"
			case failure != "":
				st.Status, st.Failure = "Failed", failure
				e.finish("Failed", failure)
			default:
				st.Status, e.Status = "Success", "InProgress"
			}
		})
		if stopped || failure != "" {
			return
		}
	}
	set(func() {
		if !e.terminal() {
			e.finish("Success", "")
		}
	})
}

// cancelSteps ends the steps that are still going, so a read right after Stop shows them Cancelled.
func (e *Execution) cancelSteps() {
	now := time.Now().UTC()
	for _, st := range e.Steps {
		if st.End == nil {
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
	id := core.UUID()
	if in.ClientToken != "" {
		id = in.ClientToken
	}
	ctx, cancel := context.WithCancel(s.ctx)
	e := &Execution{ID: id, Account: c.Account, Region: c.Region, Doc: d.Name, DocVersion: strconv.Itoa(v.Version), Mode: orDefault(in.Mode, "Auto"),
		Params: in.Parameters, Targets: in.Targets, Status: "InProgress", Start: time.Now().UTC(), By: caller(c), Token: in.ClientToken,
		Tags: tagMap(in.Tags), signal: make(chan string, 1), cancel: cancel}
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
				n := len(e.Steps)
				ok = ok && n > 0 && slices.Contains(f.Values, e.Steps[n-1].Action)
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
	for i, st := range e.Steps {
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

func (s *Service) sendAutomationSignal(c *core.Ctx, in *struct{ AutomationExecutionId, SignalType, StepName string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, err := s.execution(c, in.AutomationExecutionId)
	if err != nil {
		return nil, err
	}
	if in.SignalType == "StopStep" && in.StepName == "" {
		return nil, core.Errorf(400, "InvalidAutomationSignalException", "One StepName is required when signal type is StopStep.")
	}
	switch in.SignalType {
	case "Approve", "Reject", "Resume":
		if e.Status != "Waiting" {
			return nil, core.Errorf(400, "InvalidAutomationSignalException", "Failed to process signal %s, automation %s is in %s status. %s signal can only be sent to automations in Waiting status.", in.SignalType, e.ID, e.Status, in.SignalType)
		}
		select {
		case e.signal <- in.SignalType:
		default:
		}
	default: // StartStep and StopStep need an execution that has not ended
		if e.terminal() {
			return nil, core.Errorf(400, "InvalidAutomationSignalException", "Failed to process signal %s, automation %s is in %s status.", in.SignalType, e.ID, e.Status)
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
