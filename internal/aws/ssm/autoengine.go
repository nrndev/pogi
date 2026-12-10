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

// The runbook engine. It runs aws:sleep, aws:pause, aws:approve, aws:branch, and the three actions that call an
// API (executeAwsApi, assertAwsResourceProperty, waitForAwsResourceProperty) when the API is one of this service's
// own. A step with any other action fails with a message that says so.

const troubleshoot = "Please refer to Automation Service Troubleshooting Guide for more diagnosis details."

// stepFail is why a step did not succeed.
type stepFail struct {
	msg      string
	details  map[string]any
	timedOut bool
}

var ssmRef = regexp.MustCompile(`\{\{\s*ssm:([^{}\s]+)\s*\}\}`)

var varRe = regexp.MustCompile(`\{\{\s*([^{}\s]+)\s*\}\}`)

// substitute replaces {{name}} in a runbook value. A value that is only one name keeps the type of the variable.
func substitute(v any, vars map[string]any) any {
	switch x := v.(type) {
	case string:
		if m := varRe.FindStringSubmatch(x); m != nil && m[0] == x {
			if val, ok := vars[m[1]]; ok {
				return val
			}
			return x
		}
		return varRe.ReplaceAllStringFunc(x, func(t string) string {
			if val, ok := vars[varRe.FindStringSubmatch(t)[1]]; ok {
				if l, isList := val.([]string); isList {
					return strings.Join(l, ",")
				}
				return fmt.Sprint(val)
			}
			return t
		})
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, e := range x {
			out[k] = substitute(e, vars)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = substitute(e, vars)
		}
		return out
	}
	return v
}

var pathRe = regexp.MustCompile(`([^.\[\]]+)|\[(\d+)\]`)

// selectPath reads a JSONPath such as $.Parameter.Value or $.Items[0].Name from decoded JSON.
func selectPath(v any, path string) (any, bool) {
	for _, m := range pathRe.FindAllStringSubmatch(strings.TrimPrefix(path, "$"), -1) {
		switch x := v.(type) {
		case map[string]any:
			if m[1] == "" {
				return nil, false
			}
			var ok bool
			if v, ok = x[m[1]]; !ok {
				return nil, false
			}
		case []any:
			i, err := strconv.Atoi(m[2])
			if err != nil || i >= len(x) {
				return nil, false
			}
			v = x[i]
		default:
			return nil, false
		}
	}
	return v, true
}

// asStrings shows a value the way an Automation output does: a list as its members, anything else as one string.
func asStrings(v any) []string {
	switch x := v.(type) {
	case []any:
		out := make([]string, len(x))
		for i, e := range x {
			out[i] = asStrings(e)[0]
		}
		return out
	case []string:
		return x
	case string:
		return []string{x}
	case map[string]any:
		b, _ := json.Marshal(x)
		return []string{string(b)}
	}
	return []string{fmt.Sprint(v)}
}

// callAPI runs one of this service's own operations, as an executeAwsApi step does, and returns its answer as JSON.
func (s *Service) callAPI(e *Execution, in map[string]any) (any, *stepFail) {
	if svc := strings.ToLower(fmt.Sprint(in["Service"])); svc != "ssm" {
		return nil, &stepFail{msg: "pogi can't call the service " + fmt.Sprint(in["Service"]) + " from a runbook. It calls ssm."}
	}
	api := fmt.Sprint(in["Api"])
	h := s.rpc.Ops[api]
	if h == nil {
		return nil, &stepFail{msg: "Step fails when it is Execute/Cancelling action. The API " + api + " is not an operation of ssm. " + troubleshoot}
	}
	body := map[string]any{}
	for k, v := range in {
		if k != "Service" && k != "Api" {
			body[k] = v
		}
	}
	raw, _ := json.Marshal(body)
	out, err := h(&core.Ctx{Account: e.Account, Region: e.Region, RequestID: core.NewID(), Principal: e.By}, func(v any) error { return json.Unmarshal(raw, v) })
	if err != nil {
		ce := core.AsError(err)
		cause := fmt.Sprintf("An error occurred (%s) when calling the %s operation: %s", ce.Code, api, ce.Msg)
		return nil, &stepFail{msg: "Step fails when it is Execute/Cancelling action. " + cause + ". " + troubleshoot,
			details: map[string]any{"FailureStage": "Invocation", "FailureType": "Verification", "Details": map[string]any{"VerificationErrorMessage": []string{cause}}}}
	}
	var dec any
	b, _ := json.Marshal(out)
	json.Unmarshal(b, &dec)
	return dec, nil
}

// checkProperty reads the selected property of an API answer and says whether it is one of the desired values.
func checkProperty(res any, in map[string]any) (got string, ok bool) {
	val, found := selectPath(res, fmt.Sprint(in["PropertySelector"]))
	if !found {
		return "", false
	}
	got = asStrings(val)[0]
	for _, w := range asStrings(in["DesiredValues"]) {
		if w == got {
			return got, true
		}
	}
	return got, false
}

func desiredText(in map[string]any) string {
	want := asStrings(in["DesiredValues"])
	parts := make([]string, len(want))
	for i, w := range want {
		parts[i] = "'" + w + "'"
	}
	return "[" + strings.Join(parts, ", ") + "]"
}

// approverOf finds the approver a principal acts as: itself, or the role it assumed. It is "" when there is none.
func approverOf(who string, approvers []string) string {
	for _, a := range approvers {
		if a == who {
			return a
		}
		if role, ok := strings.CutPrefix(a, "arn:aws:iam::"); ok { // arn:aws:iam::acct:role/name
			acct, res, _ := strings.Cut(role, ":")
			if name, isRole := strings.CutPrefix(res, "role/"); isRole && strings.HasPrefix(who, "arn:aws:sts::"+acct+":assumed-role/"+name+"/") {
				return a
			}
		}
	}
	return ""
}

// branchTarget picks the NextStep of the first choice that holds, or the Default.
func branchTarget(in map[string]any) string {
	choices, _ := in["Choices"].([]any)
	for _, c := range choices {
		if m, _ := c.(map[string]any); m != nil && choiceHolds(m) {
			return fmt.Sprint(m["NextStep"])
		}
	}
	d, _ := in["Default"].(string)
	return d
}

func choiceHolds(m map[string]any) bool {
	if sub, ok := m["Not"].(map[string]any); ok {
		return !choiceHolds(sub)
	}
	for _, key := range []string{"And", "Or"} {
		if list, ok := m[key].([]any); ok {
			for _, x := range list {
				sm, _ := x.(map[string]any)
				if h := sm != nil && choiceHolds(sm); (key == "Or") == h {
					return h
				}
			}
			return key == "And"
		}
	}
	v := fmt.Sprint(m["Variable"])
	for op, want := range m {
		w := fmt.Sprint(want)
		switch op {
		case "StringEquals", "BooleanEquals":
			return v == w
		case "Contains":
			return strings.Contains(v, w)
		case "StartsWith":
			return strings.HasPrefix(v, w)
		case "EndsWith":
			return strings.HasSuffix(v, w)
		case "NumericEquals", "NumericGreater", "NumericLesser", "NumericGreaterOrEquals", "NumericLesserOrEquals":
			a, e1 := strconv.ParseFloat(v, 64)
			b, e2 := strconv.ParseFloat(w, 64)
			if e1 != nil || e2 != nil {
				return false
			}
			return map[string]bool{"NumericEquals": a == b, "NumericGreater": a > b, "NumericLesser": a < b, "NumericGreaterOrEquals": a >= b, "NumericLesserOrEquals": a <= b}[op]
		}
	}
	return false
}

func stepTimeout(def stepDef) time.Duration {
	switch t := def.TimeoutSeconds.(type) {
	case float64:
		return time.Duration(t * float64(time.Second))
	case string:
		if n, err := strconv.ParseFloat(t, 64); err == nil {
			return time.Duration(n * float64(time.Second))
		}
	}
	return 0
}

// run walks the steps of the runbook. It runs in its own goroutine and takes the lock only to record a change.
func (s *Service) run(ctx context.Context, e *Execution, spec *docSpec) {
	set := func(f func()) {
		s.mu.Lock()
		f()
		s.mu.Unlock()
	}
	vars := map[string]any{"global:REGION": e.Region, "global:ACCOUNT_ID": e.Account}
	for name, p := range spec.Parameters {
		if v, ok := e.Params[name]; ok {
			if len(v) == 1 && p.Type != "StringList" {
				vars[name] = v[0]
			} else {
				vars[name] = v
			}
		} else if p.Default != nil {
			vars[name] = substitute(p.Default, vars)
		}
	}
	for k, v := range vars { // a value that names a Parameter Store parameter is read now
		if str, ok := v.(string); ok {
			vars[k] = ssmRef.ReplaceAllStringFunc(str, func(t string) string {
				res, fail := s.callAPI(e, map[string]any{"Service": "ssm", "Api": "GetParameter", "Name": ssmRef.FindStringSubmatch(t)[1], "WithDecryption": true})
				if val, ok := selectPath(res, "$.Parameter.Value"); fail == nil && ok {
					return fmt.Sprint(val)
				}
				return t
			})
		}
	}
	if e.Mode == "Interactive" {
		s.runInteractive(ctx, e, spec, vars, set)
		return
	}
	byName := map[string]int{}
	for i, d := range spec.MainSteps {
		byName[d.Name] = i
	}
	var lastFail *stepFail
	for i := 0; i >= 0 && i < len(spec.MainSteps); {
		def, st := spec.MainSteps[i], e.Steps[i]
		set(func() {
			if !e.terminal() {
				st.Start, st.Status = time.Now().UTC(), "InProgress"
			}
		})
		stepCtx, stop := ctx, func() {}
		if d := stepTimeout(def); d > 0 {
			stepCtx, stop = context.WithTimeout(ctx, d)
		}
		outs, fail, jump := s.execStep(stepCtx, e, def, st, vars, set)
		stop()
		cancelled := ctx.Err() != nil
		if fail != nil && fail.timedOut && stepCtx.Err() == nil { // the step's own timeout did not fire: it ran out some other way
			fail.timedOut = false
		}
		record(set, e, st, outs, fail, cancelled)
		if cancelled {
			return
		}
		if fail == nil {
			for k, v := range outs {
				vars[def.Name+"."+k] = v
				if len(v) == 1 && !slices.ContainsFunc(def.Outputs, func(o struct{ Name, Selector, Type string }) bool {
					return o.Name == k && strings.HasSuffix(o.Type, "List")
				}) {
					vars[def.Name+"."+k] = v[0]
				}
			}
			switch {
			case def.IsEnd:
				i = -1
			case jump != "":
				i = indexOr(byName, jump, -1)
			case def.NextStep != "":
				i = indexOr(byName, def.NextStep, -1)
			default:
				i++
			}
			continue
		}
		switch {
		case def.OnFailure == "Continue":
			if def.IsCritical != nil && *def.IsCritical { // with Continue a step is critical only when it says so
				lastFail = fail
			}
			i++
		case strings.HasPrefix(def.OnFailure, "step:"):
			lastFail = fail
			i = indexOr(byName, strings.TrimPrefix(def.OnFailure, "step:"), -1)
		default:
			set(func() {
				if !e.terminal() {
					e.finish(map[bool]string{true: "TimedOut", false: "Failed"}[fail.timedOut], fail.msg)
				}
			})
			return
		}
	}
	set(func() {
		if e.terminal() {
			return
		}
		outs := map[string][]string{}
		for _, name := range spec.Outputs {
			if v, ok := vars[name]; ok {
				outs[name] = asStrings(v)
			}
		}
		e.Outputs = outs
		if lastFail != nil {
			e.finish("Failed", lastFail.msg)
		} else {
			e.finish("Success", "")
		}
	})
}

// record writes the end of a step: how it ended, and its outputs.
func record(set func(func()), e *Execution, st *Step, outs map[string][]string, fail *stepFail, cancelled bool) {
	set(func() {
		now := time.Now().UTC()
		st.End = &now
		switch {
		case cancelled || e.terminal(): // Stop already ended the run
			st.Status = "Cancelled"
		case fail != nil:
			st.Status, st.Failure, st.Details, st.Outputs = "Failed", fail.msg, fail.details, outs
			if fail.timedOut {
				st.Status = "TimedOut"
			}
		default:
			st.Status, st.Outputs = "Success", outs
			if e.Status == "Waiting" { // a gate that has been passed
				e.Status = "InProgress"
			}
		}
	})
}

// runInteractive serves an Interactive execution: no step runs until a StartStep signal names it, and the
// execution waits again after each one until Stop with Type Complete ends it.
func (s *Service) runInteractive(ctx context.Context, e *Execution, spec *docSpec, vars map[string]any, set func(func())) {
	for {
		if ctx.Err() != nil {
			return
		}
		set(func() {
			if !e.terminal() {
				e.Status = "Waiting"
			}
		})
		var sig signal
		select {
		case sig = <-e.signal:
		case <-ctx.Done():
			return
		}
		i := slices.IndexFunc(spec.MainSteps, func(d stepDef) bool { return d.Name == sig.Step })
		if i < 0 {
			continue
		}
		def := spec.MainSteps[i]
		st := &Step{ID: core.UUID(), Name: def.Name, Action: def.Action, Inputs: def.Inputs, OnFailure: def.OnFailure, NextStep: def.NextStep, IsEnd: def.IsEnd, Status: "InProgress", Start: time.Now().UTC()}
		set(func() {
			e.Steps = append(e.Steps, st)
			if !e.terminal() {
				e.Status = "InProgress"
			}
		})
		outs, fail, _ := s.execStep(ctx, e, def, st, vars, set)
		record(set, e, st, outs, fail, ctx.Err() != nil)
		for k, v := range outs {
			vars[def.Name+"."+k] = v
		}
	}
}

func indexOr(m map[string]int, k string, def int) int {
	if i, ok := m[k]; ok {
		return i
	}
	return def
}

// execStep does the work of one step. jump names the step a branch chose.
func (s *Service) execStep(ctx context.Context, e *Execution, def stepDef, st *Step, vars map[string]any, set func(func())) (outs map[string][]string, fail *stepFail, jump string) {
	timedOut := func() *stepFail {
		return &stepFail{msg: "Step timed out while step is executing.", timedOut: true}
	}
	inputs, _ := substitute(def.Inputs, vars).(map[string]any)
	switch def.Action {
	case "aws:sleep":
		d, ok := parseDuration(fmt.Sprint(inputs["Duration"]))
		if !ok {
			return nil, &stepFail{msg: "Invalid Duration input for aws:sleep"}, ""
		}
		select {
		case <-time.After(d):
		case <-ctx.Done():
			if ctx.Err() == context.DeadlineExceeded {
				return nil, timedOut(), ""
			}
		}
	case "aws:pause":
		set(func() {
			if !e.terminal() {
				e.Status, st.Status = "Waiting", "Waiting"
			}
		})
		select {
		case sig := <-e.signal:
			if sig.Type == "Reject" {
				return nil, &stepFail{msg: "Step was rejected"}, ""
			}
		case <-ctx.Done():
			if ctx.Err() == context.DeadlineExceeded {
				return nil, timedOut(), ""
			}
		}
	case "aws:approve":
		return s.approve(ctx, e, def, st, inputs, set)
	case "aws:branch":
		return nil, nil, branchTarget(inputs)
	case "aws:executeAwsApi", "aws:assertAwsResourceProperty", "aws:waitForAwsResourceProperty":
		for {
			res, f := s.callAPI(e, inputs)
			if f != nil {
				return nil, f, ""
			}
			if def.Action == "aws:executeAwsApi" {
				outs = map[string][]string{}
				for _, o := range def.Outputs {
					if v, ok := selectPath(res, o.Selector); ok {
						outs[o.Name] = asStrings(v)
					}
				}
				return outs, nil, ""
			}
			got, ok := checkProperty(res, inputs)
			if ok {
				return nil, nil, ""
			}
			if def.Action == "aws:assertAwsResourceProperty" {
				verdict := "Property value '" + got + "' from the API output is not in the desired values. Desired values: " + desiredText(inputs) + "."
				return nil, &stepFail{msg: "Step fails when it is Execute/Cancelling action. " + verdict + ". " + troubleshoot,
					details: map[string]any{"FailureStage": "Invocation", "FailureType": "Verification", "Details": map[string]any{"VerificationErrorMessage": []string{verdict}}}}, ""
			}
			select {
			case <-time.After(time.Second):
			case <-ctx.Done():
				if ctx.Err() == context.DeadlineExceeded {
					return nil, timedOut(), ""
				}
				return nil, nil, ""
			}
		}
	default:
		return nil, &stepFail{msg: "pogi can't run the action " + def.Action + ". It runs aws:sleep, aws:pause, aws:approve, aws:branch, aws:executeAwsApi, aws:assertAwsResourceProperty and aws:waitForAwsResourceProperty."}, ""
	}
	return nil, nil, ""
}

// approve waits for the approvals a gate asks for. Any rejection fails the step.
func (s *Service) approve(ctx context.Context, e *Execution, def stepDef, st *Step, in map[string]any, set func(func())) (map[string][]string, *stepFail, string) {
	approvers := asStrings(in["Approvers"])
	need := 1
	if n, err := strconv.Atoi(fmt.Sprint(in["MinRequiredApprovals"])); err == nil && n > 0 {
		need = n
	}
	set(func() {
		e.Status, st.Status, e.approvers, e.gate = "Waiting", "Waiting", append([]string{}, approvers...), def.Name
	})
	defer set(func() { e.approvers, e.gate = nil, "" })
	var decisions []string
	got := 0
	for got < need {
		select {
		case sig := <-e.signal:
			b, _ := json.Marshal(map[string]string{"Approver": sig.Who, "Decision": sig.Type, "Comment": sig.Comment})
			decisions = append(decisions, string(b))
			if sig.Type == "Reject" {
				return map[string][]string{"ApprovalStatus": {"Rejected"}, "ApproverDecisions": decisions}, &stepFail{msg: "Step was rejected by " + sig.Who}, ""
			}
			got++
		case <-ctx.Done():
			if ctx.Err() == context.DeadlineExceeded {
				return nil, &stepFail{msg: "Step timed out while step is executing.", timedOut: true}, ""
			}
			return nil, nil, ""
		}
	}
	return map[string][]string{"ApprovalStatus": {"Approved"}, "ApproverDecisions": decisions}, nil, ""
}
