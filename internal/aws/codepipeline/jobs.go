package codepipeline

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/nrndev/pogi/internal/core"
)

// maxOutputVariables is the size limit of one action's output variables, in bytes.
const maxOutputVariables = 122880

// custom queues a job for a custom action and waits for a worker to finish
// it with PutJobSuccessResult or PutJobFailureResult. The worker writes the
// output artifacts to the locations GetJobDetails gives.
func (j *job) custom() error {
	id := core.UUID()
	var pending []artifact
	for _, o := range j.a.OutputArtifacts {
		pending = append(pending, artifact{o.Name, j.out(o.Name)})
	}
	j.set(func() { j.r.Job, j.r.External, j.r.Custom, j.r.Pending = id, id, true, pending })
	if err := j.result("Succeeded", "Failed"); err != nil {
		return err
	}
	for _, a := range pending {
		j.output(a.Name, a.S3location)
	}
	return nil
}

// findJob finds the action run a job id names; lock held.
func (s *Service) findJob(c *core.Ctx, id string) (*Execution, *ActionRun) {
	for k, e := range s.st.Executions {
		if !strings.HasPrefix(k, key(c)) {
			continue
		}
		for _, r := range e.Actions {
			if r.Job == id {
				return e, r
			}
		}
	}
	return nil, nil
}

// jobData is the data a worker gets for a job.
func (s *Service) jobData(c *core.Ctx, e *Execution, r *ActionRun) map[string]any {
	loc := func(a artifact) map[string]any {
		return map[string]any{"name": a.Name, "location": map[string]any{"type": "S3", "s3Location": map[string]string{
			"bucketName": a.S3location.Bucket, "objectKey": a.S3location.Key}}}
	}
	ins, outs := []map[string]any{}, []map[string]any{}
	if in, ok := r.Input["inputArtifacts"].([]artifact); ok {
		for _, a := range in {
			ins = append(ins, loc(a))
		}
	}
	for _, a := range r.Pending {
		outs = append(outs, loc(a))
	}
	conf := map[string]string{}
	if m, ok := r.Input["resolvedConfiguration"].(map[string]string); ok {
		conf = m
	}
	return map[string]any{
		"actionTypeId":        r.Input["actionTypeId"],
		"actionConfiguration": map[string]any{"configuration": conf},
		"pipelineContext": map[string]any{"pipelineName": e.Pipeline, "pipelineArn": c.ARN("codepipeline", e.Pipeline), "pipelineExecutionId": e.ID,
			"stage": map[string]string{"name": r.Stage}, "action": map[string]string{"name": r.Name, "actionExecutionId": r.ID}},
		"inputArtifacts": ins, "outputArtifacts": outs,
		"artifactCredentials": map[string]string{"accessKeyId": c.Account, "secretAccessKey": "test", "sessionToken": ""},
	}
}

type actionTypeRef struct {
	Category, Owner, Provider, Version string
}

func (a actionTypeRef) id() typeID { return typeID{a.Category, a.Owner, a.Provider, a.Version} }

func (s *Service) pollForJobs(c *core.Ctx, in *struct {
	ActionTypeId actionTypeRef
	MaxBatchSize int
	QueryParam   map[string]string
}) (any, error) {
	id := in.ActionTypeId.id()
	s.mu.Lock()
	defer s.mu.Unlock()
	k := key(c, id.Category, id.Provider, id.Version)
	if id.Owner != "Custom" || s.st.ActionTypes[k] == nil && !s.st.Deleted[k] {
		return nil, invalid("ActionTypeNotFoundException", "ActionType (Category: '%s', Owner: '%s', Provider: '%s', Version: '%s') is not available",
			id.Category, id.Owner, id.Provider, id.Version)
	}
	type queued struct {
		e *Execution
		r *ActionRun
	}
	var q []queued
	for k, e := range s.st.Executions {
		if !strings.HasPrefix(k, key(c)) {
			continue
		}
		for _, r := range e.Actions {
			if r.Custom && !r.Acked && r.Status == "InProgress" && r.Result == "" && r.Type == id {
				q = append(q, queued{e, r})
			}
		}
	}
	slices.SortFunc(q, func(a, b queued) int { return a.r.Started.Compare(b.r.Started) })
	jobs := []map[string]any{}
	for _, x := range q[:min(len(q), cmp.Or(in.MaxBatchSize, 1))] {
		nonce := core.RandString(12, core.AlphaNum)
		x.r.Nonces = append(x.r.Nonces, nonce)
		jobs = append(jobs, map[string]any{"id": x.r.Job, "nonce": nonce, "accountId": c.Account, "data": s.jobData(c, x.e, x.r)})
	}
	return map[string]any{"jobs": jobs}, nil
}

// jobFor finds a job for a worker call; notFound is the wording of its error.
func (s *Service) jobFor(c *core.Ctx, id, notFound string) (*Execution, *ActionRun, error) {
	var v verrs
	v.uuid("jobId", id)
	if err := v.err(); err != nil {
		return nil, nil, err
	}
	e, r := s.findJob(c, id)
	if r == nil {
		return nil, nil, invalid("JobNotFoundException", notFound, id)
	}
	return e, r, nil
}

const (
	jobMissing       = "Job with id %s does not exist"
	jobMissingQuoted = "Job with id '%s' does not exist"
)

func (s *Service) acknowledgeJob(c *core.Ctx, in *struct{ JobId, Nonce string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, r, err := s.jobFor(c, in.JobId, jobMissing)
	if err != nil {
		return nil, err
	}
	switch {
	case r.Result != "" || r.Status != "InProgress":
		return nil, invalid("ValidationException", "Job with id %s has already been acknowledged", in.JobId)
	case r.Acked && in.Nonce == r.AckNonce: // asking again with the nonce that claimed it is fine
	case r.Acked || !slices.Contains(r.Nonces, in.Nonce):
		return nil, invalid("InvalidNonceException", "Invalid nonce for job id %s", in.JobId)
	default:
		r.Acked, r.AckNonce, r.Nonces = true, in.Nonce, nil
	}
	return map[string]string{"status": "InProgress"}, nil
}

func (s *Service) getJobDetails(c *core.Ctx, in *struct{ JobId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, r, err := s.jobFor(c, in.JobId, jobMissing)
	if err != nil {
		return nil, err
	}
	return map[string]any{"jobDetails": snap(map[string]any{"id": r.Job, "accountId": c.Account, "data": s.jobData(c, e, r)})}, nil
}

// finishJob checks that a worker may complete a job with the outcome
// "Succeeded" or "Failed"; lock held. It returns done when the job already
// has that outcome and the call changes nothing.
func (s *Service) finishJob(c *core.Ctx, id, outcome string) (r *ActionRun, done bool, err error) {
	_, r, err = s.jobFor(c, id, jobMissingQuoted)
	if err != nil {
		return nil, false, err
	}
	was := cmp.Or(r.Result, map[bool]string{true: "", false: r.Status}[r.Status == "InProgress"])
	switch {
	case was == "":
		if !r.Acked {
			return nil, false, invalid("InvalidJobStateException", "Job with id %s has not been acknowledged", id)
		}
		return r, false, nil
	case was == outcome && outcome == "Succeeded":
		return r, true, nil
	case was == outcome:
		return nil, false, invalid("InvalidJobStateException", "The status of job with id %s is already set to the desired value. It cannot be updated with the same status, but different result or output variables.", id)
	}
	return nil, false, invalid("InvalidJobStateException", "Job with id %s has already terminated", id)
}

func (s *Service) putJobSuccess(c *core.Ctx, in *struct {
	JobId            string
	OutputVariables  map[string]string
	ExecutionDetails struct{ Summary, ExternalExecutionId string }
}) (any, error) {
	size, parts := 0, []string{}
	for _, k := range core.SortedKeys(in.OutputVariables) {
		n := len(k) + len(in.OutputVariables[k])
		size += n
		parts = append(parts, fmt.Sprintf("%s: %d", k, n))
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r, done, err := s.finishJob(c, in.JobId, "Succeeded")
	if err != nil || done {
		return nil, err
	}
	if size > maxOutputVariables {
		return nil, invalid("OutputVariablesSizeExceededException", "The total size of all output variables for this action exceeds the limit of %d bytes. Output variables (in bytes): [%s]", maxOutputVariables, strings.Join(parts, ", "))
	}
	r.Result, r.ResultSummary, r.Variables = "Succeeded", in.ExecutionDetails.Summary, in.OutputVariables
	s.notify()
	if in.ExecutionDetails.ExternalExecutionId != "" {
		r.External = in.ExecutionDetails.ExternalExecutionId
	}
	return nil, nil
}

func (s *Service) putJobFailure(c *core.Ctx, in *struct {
	JobId          string
	FailureDetails struct{ Type, Message string }
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, _, err := s.finishJob(c, in.JobId, "Failed")
	if err != nil {
		return nil, err
	}
	r.Result, r.ResultSummary = "Failed", cmp.Or(in.FailureDetails.Message, in.FailureDetails.Type)
	s.notify()
	return nil, nil
}

// ---- third-party jobs: only partners that AWS lists may poll them ----

func (s *Service) pollForThirdPartyJobs(c *core.Ctx, in *struct{ ActionTypeId actionTypeRef }) (any, error) {
	id := in.ActionTypeId
	return nil, invalid("AccessDeniedException", "Not whitelisted for accessing ActionType.Category='%s' ActionType.Owner='%s' ActionType.Provider='%s' ActionType.Version='%s'",
		id.Category, id.Owner, id.Provider, id.Version)
}

const thirdPartyMissing = "Job with id '%s' does not exist."

// thirdPartyJob is the one answer for every third-party job call: pogi
// creates no third-party jobs, so a job id is never found.
func (s *Service) thirdPartyJob(c *core.Ctx, in *struct{ JobId string }) (any, error) {
	return nil, invalid("JobNotFoundException", thirdPartyMissing, in.JobId)
}
