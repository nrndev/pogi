package stepfunctions

// Distributed Map: a Map state in DISTRIBUTED mode runs as a Map Run. The Map Run counts its items,
// stops when too many fail, and can be changed while it runs (UpdateMapRun). Each item is one child
// execution; the parent's history shows the Map Run, not the items.

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"math"
	"slices"
	"sync"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// MapRun is the run of one distributed Map state.
type MapRun struct {
	ARN            string     `json:"arn"`
	ExecutionARN   string     `json:"executionArn"`
	MachineARN     string     `json:"machineArn"`
	Label          string     `json:"label"`
	Status         string     `json:"status"` // RUNNING, SUCCEEDED, FAILED, ABORTED
	Start          time.Time  `json:"start"`
	Stop           time.Time  `json:"stop,omitzero"`
	MaxConcurrency int        `json:"maxConcurrency"`
	ToleratedCount int        `json:"toleratedCount"`
	ToleratedPct   float64    `json:"toleratedPct"`
	Counts         itemCounts `json:"counts"`
	Children       []mapChild `json:"children,omitempty"`
}

type itemCounts struct {
	Pending, Running, Succeeded, Failed, TimedOut, Aborted, Total, ResultsWritten int
}

type mapChild struct {
	ARN, Name, Status string
	Start, Stop       time.Time
}

// unbounded is what AWS reports as the concurrency of a Map that sets none.
const unbounded = math.MaxInt32

func (c itemCounts) json() map[string]any {
	return map[string]any{"pending": c.Pending, "running": c.Running, "succeeded": c.Succeeded, "failed": c.Failed, "timedOut": c.TimedOut,
		"aborted": c.Aborted, "total": c.Total, "resultsWritten": c.ResultsWritten, "failuresNotRedrivable": 0, "pendingRedrive": 0}
}

// label is the part of the ARNs that names the Map state.
func (r *MapRun) machineWithLabel() string { return r.MachineARN + "/" + r.Label }

// exceeded says whether the failures so far break the run's tolerance; lock held.
func (r *MapRun) exceeded() bool {
	f := float64(r.Counts.Failed)
	return r.Counts.Failed > 0 && (r.ToleratedCount == 0 && r.ToleratedPct == 0 ||
		r.ToleratedCount > 0 && r.Counts.Failed > r.ToleratedCount ||
		r.ToleratedPct > 0 && f*100 > r.ToleratedPct*float64(r.Counts.Total))
}

const thresholdCause = "The specified tolerated failure threshold was exceeded"

// distributedMap runs the items of a Map state as a Map Run.
func (t *thread) distributedMap(st *State, items []any, limit int, tolCount int, tolPct float64, proc *Def, sel any, eff any) (any, error) {
	ex := t.ex
	label := cmp.Or(st.Label, core.UUID())
	run := &MapRun{ARN: core.ARN("states", ex.Region, ex.Account, "mapRun:"+nameOf(ex.MachineARN)+"/"+label+":"+core.UUID()),
		ExecutionARN: ex.ARN, MachineARN: ex.MachineARN, Label: label, Status: "RUNNING", Start: time.Now().UTC(),
		MaxConcurrency: unbounded, ToleratedCount: tolCount, ToleratedPct: tolPct}
	if limit > 0 {
		run.MaxConcurrency = limit
	}
	run.Counts.Total, run.Counts.Pending = len(items), len(items)
	t.s.mu.Lock()
	t.s.st.MapRuns[run.ARN] = run
	t.s.mu.Unlock()
	t.event("MapStateStarted", map[string]any{"length": len(items)})
	t.event("MapRunStarted", map[string]any{"mapRunArn": run.ARN})

	ctx, cancel := context.WithCancel(t.ctx)
	defer cancel()
	out := make([]any, len(items))
	var wg sync.WaitGroup
	for i := range items {
		if !t.s.admit(ctx, run) {
			break
		}
		// A STANDARD child is a real execution that DescribeExecution can read; an EXPRESS one is not.
		standard := proc.ProcessorConfig.ExecutionType != "EXPRESS"
		name := core.UUID()
		arn := core.ARN("states", ex.Region, ex.Account, "express:"+nameOf(ex.MachineARN)+"/"+label+":"+core.UUID()+":"+name)
		if standard {
			arn = core.ARN("states", ex.Region, ex.Account, "execution:"+nameOf(ex.MachineARN)+":"+name)
		}
		child := mapChild{ARN: arn, Name: name, Status: "RUNNING", Start: time.Now().UTC()}
		t.s.mu.Lock()
		run.Children = append(run.Children, child)
		idx := len(run.Children) - 1
		t.s.mu.Unlock()
		c := &thread{shared: t.shared, ctx: ctx, prev: t.prev, vars: maps.Clone(t.vars), quiet: true}
		wg.Go(func() {
			var rec *Execution
			v, err := c.runItem(st, i, items[i], eff, sel, proc, func(in any) {
				if !standard {
					return
				}
				t.s.mu.Lock()
				defer t.s.mu.Unlock()
				rec = &Execution{ARN: arn, Name: name, MachineARN: ex.MachineARN, Account: ex.Account, Region: ex.Region, RoleArn: ex.RoleArn, Definition: ex.Definition,
					Updated: ex.Updated, Status: "RUNNING", Input: js(in), Start: child.Start, Child: true}
				t.s.st.Executions[arn] = rec
			})
			t.s.mu.Lock()
			defer t.s.mu.Unlock()
			run.Counts.Running--
			child := &run.Children[idx]
			child.Stop = time.Now().UTC()
			defer func() {
				if rec == nil || rec.Status != "RUNNING" {
					return
				}
				rec.Status, rec.Stop = child.Status, child.Stop
				var f *failure
				switch {
				case child.Status == "SUCCEEDED":
					rec.Output = js(v)
				case errors.As(err, &f):
					rec.Error, rec.Cause = f.name, f.cause
				}
			}()
			switch {
			case err == nil:
				run.Counts.Succeeded++
				run.Counts.ResultsWritten++
				child.Status = "SUCCEEDED"
				out[i] = v
			case errors.Is(err, errAborted):
				run.Counts.Aborted++
				child.Status = "ABORTED"
			default:
				run.Counts.Failed++
				child.Status = "FAILED"
				if run.exceeded() {
					cancel()
				}
			}
		})
	}
	wg.Wait()

	t.s.mu.Lock()
	run.Stop = time.Now().UTC()
	switch {
	case run.exceeded():
		run.Status = "FAILED"
	case t.ctx.Err() != nil:
		run.Status = "ABORTED"
	default:
		run.Status = "SUCCEEDED"
	}
	status := run.Status
	t.s.mu.Unlock()
	switch status {
	case "FAILED":
		f := &failure{"States.ExceedToleratedFailureThreshold", thresholdCause}
		t.event("MapRunFailed", errDetails(f.name, f.cause))
		t.event("MapStateFailed", errDetails(f.name, f.cause))
		return nil, f
	case "ABORTED":
		t.event("MapRunAborted", nil)
		return nil, errAborted
	}
	t.event("MapRunSucceeded", nil)
	t.event("MapStateSucceeded", nil)
	return out, nil
}

// admit waits until the Map Run may start another item (its limit can change while it runs) and counts
// the item as running. It returns false when the run should start no more items.
func (s *Service) admit(ctx context.Context, run *MapRun) bool {
	for {
		s.mu.Lock()
		if ctx.Err() == nil && run.Counts.Running < run.MaxConcurrency {
			run.Counts.Running++
			run.Counts.Pending--
			s.mu.Unlock()
			return true
		}
		s.mu.Unlock()
		select {
		case <-ctx.Done():
			return false
		case <-time.After(10 * time.Millisecond):
		}
	}
}

// runItem runs the item processor on one item.
func (c *thread) runItem(st *State, i int, item, eff, sel any, proc *Def, started func(in any)) (any, error) {
	in := item
	if sel != nil {
		c.item = map[string]any{"Index": float64(i), "Value": item}
		var err error
		if st.lang == "JSONata" {
			in, err = c.jtemplate(sel, "ItemSelector", bind{input: eff})
		} else {
			in, err = c.template(sel, eff)
		}
		if err != nil {
			return nil, err
		}
		c.item = nil
	}
	started(in)
	return c.exec(proc, in)
}

// ---- the API ----

func (s *Service) mapRun(arn string) (*MapRun, error) {
	if err := checkARN(arn, "mapRun"); err != nil {
		return nil, err
	}
	if r := s.st.MapRuns[arn]; r != nil {
		return r, nil
	}
	return nil, core.Errorf(400, "ResourceNotFound", "Resource not found: '%s'", arn)
}

func (r *MapRun) describe() map[string]any {
	out := map[string]any{"mapRunArn": r.ARN, "executionArn": r.ExecutionARN, "status": r.Status, "startDate": core.Time(r.Start),
		"maxConcurrency": r.MaxConcurrency, "toleratedFailurePercentage": r.ToleratedPct, "toleratedFailureCount": r.ToleratedCount,
		"itemCounts": r.Counts.json(), "executionCounts": r.Counts.json(), "redriveCount": 0}
	if !r.Stop.IsZero() {
		out["stopDate"] = core.Time(r.Stop)
	}
	return out
}

func (s *Service) describeMapRun(c *core.Ctx, in *struct{ MapRunArn string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err := s.mapRun(in.MapRunArn)
	if err != nil {
		return nil, err
	}
	return r.describe(), nil
}

func (s *Service) listMapRuns(c *core.Ctx, in *struct {
	ExecutionArn, NextToken string
	MaxResults              int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.execution(in.ExecutionArn); err != nil {
		return nil, err
	}
	var runs []*MapRun
	for _, r := range s.st.MapRuns {
		if r.ExecutionARN == in.ExecutionArn {
			runs = append(runs, r)
		}
	}
	slices.SortFunc(runs, func(a, b *MapRun) int { return a.Start.Compare(b.Start) })
	items := []map[string]any{}
	for _, r := range runs {
		item := map[string]any{"executionArn": r.ExecutionARN, "mapRunArn": r.ARN, "stateMachineArn": r.machineWithLabel(), "startDate": core.Time(r.Start)}
		if !r.Stop.IsZero() {
			item["stopDate"] = core.Time(r.Stop)
		}
		items = append(items, item)
	}
	return page("mapRuns", items, in.MaxResults, in.NextToken)
}

func (s *Service) updateMapRun(c *core.Ctx, in *struct {
	MapRunArn                  string
	MaxConcurrency             *int
	ToleratedFailureCount      *int
	ToleratedFailurePercentage *float64
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err := s.mapRun(in.MapRunArn)
	if err != nil {
		return nil, err
	}
	if r.Status == "SUCCEEDED" || r.Status == "FAILED" {
		return nil, &core.ErrorWith{E: core.Errorf(400, "ValidationException", "Cannot update completed MapRun %s", r.ARN), Extra: map[string]any{"reason": "CANNOT_UPDATE_COMPLETED_MAP_RUN"}}
	}
	if in.MaxConcurrency != nil {
		r.MaxConcurrency = cmpOr(*in.MaxConcurrency, unbounded)
	}
	if in.ToleratedFailureCount != nil {
		r.ToleratedCount = *in.ToleratedFailureCount
	}
	if in.ToleratedFailurePercentage != nil {
		r.ToleratedPct = *in.ToleratedFailurePercentage
	}
	return map[string]any{}, nil
}

func cmpOr(v, def int) int {
	if v == 0 {
		return def
	}
	return v
}

// childExecutions lists the child executions of a Map Run; lock held.
func (s *Service) childExecutions(arn, statusFilter string, maxResults int, token string) (any, error) {
	r, err := s.mapRun(arn)
	if err != nil {
		return nil, err
	}
	items := []map[string]any{}
	for _, ch := range slices.Backward(r.Children) {
		if statusFilter != "" && ch.Status != statusFilter {
			continue
		}
		item := map[string]any{"executionArn": ch.ARN, "itemCount": 1, "mapRunArn": r.ARN, "name": ch.Name, "redriveCount": 0,
			"startDate": core.Time(ch.Start), "stateMachineArn": r.machineWithLabel(), "status": ch.Status}
		if !ch.Stop.IsZero() {
			item["stopDate"] = core.Time(ch.Stop)
		}
		items = append(items, item)
	}
	return page("executions", items, maxResults, token)
}
