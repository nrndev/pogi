package generic

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
)

// SageMaker Pipelines: a pipeline's executions run here as metadata. The steps that need no compute
// (Condition, Fail) are evaluated for real, with the parameters of the execution, so a condition picks
// its branch and a Fail step fails the execution. Any other step (training, processing...) is recorded
// as Succeeded at once and starts nothing.

type smStep struct {
	Name, Type string
	DependsOn  []any
	Arguments  map[string]any
}

func smSteps(v any) []smStep {
	var out []smStep
	for _, e := range asList(v) {
		m := aiAmap(e)
		out = append(out, smStep{str(m["Name"]), str(m["Type"]), asList(m["DependsOn"]), aiAmap(m["Arguments"])})
	}
	return out
}

// smDefinition parses a pipeline definition; ok is false for text that is not a JSON object.
func smDefinition(text string) (map[string]any, bool) {
	var d map[string]any
	return d, json.Unmarshal([]byte(text), &d) == nil && d != nil
}

// smCheckDefinition refuses the definitions AWS refuses at CreatePipeline and UpdatePipeline.
func smCheckDefinition(c *Call) error {
	text := str(c.In["PipelineDefinition"])
	if text == "" {
		return nil
	}
	d, ok := smDefinition(text)
	if !ok {
		return nil
	}
	steps := smSteps(d["Steps"])
	if len(steps) == 0 {
		return c.Err("ValidationException", "Pipeline definition: At least 1 step must be provided")
	}
	types := map[string]string{}
	for _, s := range steps {
		types[s.Name] = s.Type
	}
	bad := func(format string, a ...any) error {
		return c.Err("ValidationException", "Unable to parse pipeline definition. "+format, a...)
	}
	for _, s := range steps {
		for _, dep := range s.DependsOn {
			name := str(dep)
			if m, isObj := dep.(map[string]any); isObj {
				for k := range m {
					if k != "Step" && k != "Trigger" {
						return bad("Cannot parse object, unknown property '%s'. Allowed properties are: Step, Trigger.", k)
					}
				}
				if str(m["Step"]) == "" {
					return bad("Cannot parse object, missing required property 'Step'.")
				}
				if t := str(m["Trigger"]); t != "" && t != "Completed" && t != "Failed" && t != "Stopped" && t != "Any" {
					return bad("Invalid Trigger value: '%s'. Valid values are: Completed, Failed, Stopped, Any.", t)
				}
				name = str(m["Step"])
			}
			if t := types[name]; t == "Condition" || t == "Fail" {
				return c.Err("ValidationException", "Step: %s can not depends on %sStep: %s", s.Name, t, name)
			}
		}
	}
	return nil
}

// smRun is one execution of a definition: its status, why it failed and the steps that ran.
type smRun struct {
	params  map[string]any
	steps   []any
	failure string
	now     time.Time
}

func (r *smRun) value(v any) any {
	if m, ok := v.(map[string]any); ok {
		if p, ok := m["Get"].(string); ok {
			return r.params[strings.TrimPrefix(p, "Parameters.")]
		}
	}
	return v
}

func (r *smRun) compare(a, b any) (int, bool) {
	fa, aok := a.(float64)
	fb, bok := b.(float64)
	if aok && bok {
		switch {
		case fa < fb:
			return -1, true
		case fa > fb:
			return 1, true
		}
		return 0, true
	}
	return strings.Compare(str(a), str(b)), true
}

func (r *smRun) cond(c map[string]any) bool {
	l, rv := r.value(c["LeftValue"]), r.value(c["RightValue"])
	cmp, _ := r.compare(l, rv)
	switch str(c["Type"]) {
	case "Equals":
		return cmp == 0
	case "GreaterThan":
		return cmp > 0
	case "GreaterThanOrEqualTo":
		return cmp >= 0
	case "LessThan":
		return cmp < 0
	case "LessThanOrEqualTo":
		return cmp <= 0
	case "In":
		for _, e := range asList(c["QueryValue"]) {
			if x, _ := r.compare(r.value(c["QueryValue"]), e); x == 0 {
				return true
			}
		}
		for _, e := range asList(c["Values"]) {
			if x, _ := r.compare(r.value(c["QueryValue"]), e); x == 0 {
				return true
			}
		}
	case "Not":
		return !r.cond(aiAmap(c["Condition"]))
	case "Or":
		for _, e := range asList(c["Conditions"]) {
			if r.cond(aiAmap(e)) {
				return true
			}
		}
	}
	return false
}

// run evaluates steps in order; it stops at the first Fail step and says so.
func (r *smRun) run(steps []smStep) bool {
	for _, s := range steps {
		start := r.now
		r.now = r.now.Add(time.Millisecond)
		step := map[string]any{"StepName": s.Name, "StartTime": start.Format(timeFmt), "EndTime": r.now.Format(timeFmt), "StepStatus": "Succeeded", "Metadata": map[string]any{}}
		switch s.Type {
		case "Condition":
			ok := true
			for _, e := range asList(s.Arguments["Conditions"]) {
				ok = ok && r.cond(aiAmap(e))
			}
			outcome, branch := "False", s.Arguments["ElseSteps"]
			if ok {
				outcome, branch = "True", s.Arguments["IfSteps"]
			}
			step["Metadata"] = map[string]any{"Condition": map[string]any{"Outcome": outcome}}
			r.steps = append(r.steps, step)
			if !r.run(smSteps(branch)) {
				return false
			}
			continue
		case "Fail":
			msg := fmt.Sprint(r.value(s.Arguments["ErrorMessage"]))
			step["StepStatus"], step["FailureReason"] = "Failed", msg
			step["Metadata"] = map[string]any{"Fail": map[string]any{"ErrorMessage": msg}}
			r.steps = append(r.steps, step)
			r.failure = msg
			return false
		}
		r.steps = append(r.steps, step)
	}
	return true
}

func smPipelineName(arn string) string {
	_, rest, _ := strings.Cut(arn, ":pipeline/")
	name, _, _ := strings.Cut(rest, "/")
	return name
}

func smExecution(c *Call) *Resource {
	for _, r := range c.List("PipelineExecution") {
		if r.ARN == str(c.In["PipelineExecutionArn"]) {
			return r
		}
	}
	return nil
}

func smIdentity(account string) map[string]any {
	return map[string]any{"IamIdentity": map[string]any{"Arn": "arn:aws:iam::" + account + ":root", "PrincipalId": account}}
}

// smExecutionOut is what DescribePipelineExecution says.
func smExecutionOut(r *Resource) map[string]any {
	out := map[string]any{}
	for _, k := range []string{"PipelineArn", "PipelineExecutionArn", "PipelineExecutionDisplayName", "PipelineExecutionStatus", "PipelineExecutionDescription", "FailureReason", "PipelineVersionId", "PipelineExperimentConfig", "ParallelismConfiguration"} {
		if v, ok := r.Data[k]; ok && v != nil && v != "" {
			out[k] = v
		}
	}
	out["CreationTime"], out["LastModifiedTime"] = r.Created.Format(timeFmt), r.Updated.Format(timeFmt)
	out["CreatedBy"], out["LastModifiedBy"] = smIdentity(r.Account), smIdentity(r.Account)
	return out
}

// smEvaluate runs the pipeline's definition for an execution and stores the result in it.
func smEvaluate(r *Resource, definition string, params map[string]any) {
	run := &smRun{params: params, now: r.Created}
	d, _ := smDefinition(definition)
	for _, p := range asList(d["Parameters"]) {
		pm := aiAmap(p)
		if _, set := params[str(pm["Name"])]; !set && pm["DefaultValue"] != nil {
			params[str(pm["Name"])] = pm["DefaultValue"]
		}
	}
	status := "Succeeded"
	if !run.run(smSteps(d["Steps"])) {
		status = "Failed"
	}
	r.Data["PipelineExecutionStatus"], r.Data["_steps"], r.Data["_params"] = status, run.steps, params
	if run.failure != "" {
		r.Data["FailureReason"] = "Step failed. Fail step: " + run.failure
	} else {
		delete(r.Data, "FailureReason")
	}
	r.Updated = run.now
}

func init() {
	const svc = "sagemaker"
	Check(svc, "CreatePipeline", smCheckDefinition)
	Check(svc, "UpdatePipeline", smCheckDefinition)

	Override(svc, "StartPipelineExecution", func(c *Call) (map[string]any, error) {
		name := str(c.In["PipelineName"])
		p := c.Get("Pipeline", smPipelineName(name))
		if p == nil {
			p = c.Get("Pipeline", name)
		}
		if p == nil {
			return nil, smMiss["StartPipelineExecution"].err(c)
		}
		token := str(c.In["ClientRequestToken"])
		for _, e := range c.List("PipelineExecution") {
			if token != "" && e.Data["_token"] == token && e.Data["_pipeline"] == p.Name {
				return map[string]any{"PipelineExecutionArn": e.ARN}, nil
			}
		}
		id := randHex(12)
		params := map[string]any{}
		for _, e := range asList(c.In["PipelineParameters"]) {
			params[str(aiAmap(e)["Name"])] = str(aiAmap(e)["Value"])
		}
		arn := "arn:aws:sagemaker:" + c.Svc.region(c.Region) + ":" + c.Account + ":pipeline/" + p.Name + "/execution/" + id
		display := str(c.In["PipelineExecutionDisplayName"])
		if display == "" {
			display = "execution-" + id
		}
		r := aiNewResource(c, "PipelineExecution", p.Name+"/"+id, arn, map[string]any{"PipelineArn": p.ARN, "PipelineExecutionArn": arn, "PipelineExecutionDisplayName": display,
			"PipelineExecutionDescription": c.In["PipelineExecutionDescription"], "PipelineVersionId": 1.0, "_token": token, "_pipeline": p.Name, "ParallelismConfiguration": c.In["ParallelismConfiguration"]})
		smEvaluate(r, str(p.Data["PipelineDefinition"]), params)
		r.Data["_definition"] = p.Data["PipelineDefinition"]
		c.Put(r)
		return map[string]any{"PipelineExecutionArn": arn}, nil
	})
	Override(svc, "DescribePipelineExecution", func(c *Call) (map[string]any, error) {
		r := smExecution(c)
		if r == nil {
			return nil, smMiss["DescribePipelineExecution"].err(c)
		}
		return smExecutionOut(r), nil
	})
	Override(svc, "UpdatePipelineExecution", func(c *Call) (map[string]any, error) {
		r := smExecution(c)
		if r == nil {
			return nil, smMiss["DescribePipelineExecution"].err(c)
		}
		for _, k := range []string{"PipelineExecutionDescription", "PipelineExecutionDisplayName"} {
			if v := str(c.In[k]); v != "" {
				r.Data[k] = v
			}
		}
		c.Put(r)
		return map[string]any{"PipelineExecutionArn": r.ARN}, nil
	})
	Override(svc, "StopPipelineExecution", func(c *Call) (map[string]any, error) {
		r := smExecution(c)
		if r == nil {
			return nil, smMiss["StopPipelineExecution"].err(c)
		}
		return nil, c.Err("ValidationException", "Pipeline execution with ARN %s status '%s'. Only pipelines with 'Executing' status can be stopped.", r.ARN, str(r.Data["PipelineExecutionStatus"]))
	})
	Override(svc, "RetryPipelineExecution", func(c *Call) (map[string]any, error) {
		r := smExecution(c)
		if r == nil {
			return nil, smMiss["RetryPipelineExecution"].err(c)
		}
		st := str(r.Data["PipelineExecutionStatus"])
		if st != "Failed" && st != "Stopped" && st != "CompletedWithFailures" {
			return nil, c.Err("ValidationException", "Pipeline execution with ARN %s status '%s'. Only pipelines with 'Failed', 'Stopped', or 'CompletedWithFailures' status can be retried.", r.ARN, st)
		}
		r.Created = time.Now().UTC()
		params, _ := r.Data["_params"].(map[string]any)
		smEvaluate(r, str(r.Data["_definition"]), params)
		c.Put(r)
		return map[string]any{"PipelineExecutionArn": r.ARN}, nil
	})
	Override(svc, "ListPipelineExecutions", func(c *Call) (map[string]any, error) {
		name := smPipelineName(str(c.In["PipelineName"]))
		if name == "" {
			name = str(c.In["PipelineName"])
		}
		if c.Get("Pipeline", name) == nil {
			return nil, c.Err("ResourceNotFound", "Pipeline '%s' does not exist.", smFmt(c, "{PipelineName@pipeline}"))
		}
		var rs []*Resource
		for _, e := range c.List("PipelineExecution") {
			if e.Data["_pipeline"] == name {
				rs = append(rs, e)
			}
		}
		sort.Slice(rs, func(i, j int) bool { return rs[i].Created.After(rs[j].Created) })
		if str(c.In["SortOrder"]) == "Ascending" {
			sort.Slice(rs, func(i, j int) bool { return rs[i].Created.Before(rs[j].Created) })
		}
		var sums []any
		for _, e := range rs {
			sums = append(sums, map[string]any{"PipelineExecutionArn": e.ARN, "StartTime": e.Created.Format(timeFmt), "PipelineExecutionStatus": e.Data["PipelineExecutionStatus"],
				"PipelineExecutionDescription": e.Data["PipelineExecutionDescription"], "PipelineExecutionDisplayName": e.Data["PipelineExecutionDisplayName"], "PipelineExecutionFailureReason": e.Data["FailureReason"]})
		}
		if sums == nil {
			sums = []any{}
		}
		return map[string]any{"PipelineExecutionSummaries": sums}, nil
	})
	Override(svc, "ListPipelineExecutionSteps", func(c *Call) (map[string]any, error) {
		r := smExecution(c)
		if r == nil {
			return nil, smMiss["DescribePipelineExecution"].err(c)
		}
		steps := asList(r.Data["_steps"])
		out := make([]any, 0, len(steps))
		for i := len(steps) - 1; i >= 0; i-- { // newest first, as AWS lists them
			out = append(out, steps[i])
		}
		if str(c.In["SortOrder"]) == "Ascending" {
			out = steps
		}
		return map[string]any{"PipelineExecutionSteps": out}, nil
	})
	Override(svc, "ListPipelineParametersForExecution", func(c *Call) (map[string]any, error) {
		r := smExecution(c)
		if r == nil {
			return nil, smMiss["ListPipelineParametersForExecution"].err(c)
		}
		params, _ := r.Data["_params"].(map[string]any)
		var names []string
		for k := range params {
			names = append(names, k)
		}
		sort.Strings(names)
		out := []any{}
		for _, k := range names {
			out = append(out, map[string]any{"Name": k, "Value": fmt.Sprint(params[k])})
		}
		return map[string]any{"PipelineParameters": out}, nil
	})
	Override(svc, "DescribePipelineDefinitionForExecution", func(c *Call) (map[string]any, error) {
		r := smExecution(c)
		if r == nil {
			return nil, smMiss["DescribePipelineExecution"].err(c)
		}
		return map[string]any{"PipelineDefinition": r.Data["_definition"], "CreationTime": r.Created.Format(timeFmt)}, nil
	})
}
