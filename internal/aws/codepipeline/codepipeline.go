// Package codepipeline emulates AWS CodePipeline (JSON 1.1): V1 and V2
// pipelines with variables and namespaces, and executions that run their
// stages through pogi's own services: S3 and ECR sources, CodeBuild builds,
// CloudFormation, S3, CodeDeploy and ECS deploys, manual approvals, and
// Lambda and Step Functions invokes. Webhooks and custom action types are
// metadata.
package codepipeline

import (
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nrndev/pogi/internal/aws/s3io"
	"github.com/nrndev/pogi/internal/core"
)

// Service is the CodePipeline emulator.
type Service struct {
	hub  *core.Hub
	rpc  *core.RPC
	wg   sync.WaitGroup // running executions
	quit chan struct{}  // closed by Close: executions stop waiting
	mu   sync.Mutex
	wake chan struct{} // closed when something waiting actions look for changes; replaced by notify
	st   state
	seen map[string]string // S3 source (pipeline key + object) → its size and time at the last look
	stop func()            // stops the source poller
}

type state struct {
	Pipelines   map[string]*Pipeline      `json:"pipelines"`   // account/region/name
	Executions  map[string]*Execution     `json:"executions"`  // account/region/id
	Webhooks    map[string]map[string]any `json:"webhooks"`    // account/region/name, as ListWebhooks shows it
	ActionTypes map[string]map[string]any `json:"actionTypes"` // account/region/category/provider/version
	Tags        map[string][]Tag          `json:"tags,omitempty"`
	Deleted     map[string]bool           `json:"deleted,omitempty"`     // custom action types that were deleted
	Transitions map[string]*Transition    `json:"transitions,omitempty"` // account/region/pipeline/stage, while disabled
}

func newState() state {
	return state{Pipelines: map[string]*Pipeline{}, Executions: map[string]*Execution{}, Webhooks: map[string]map[string]any{},
		ActionTypes: map[string]map[string]any{}, Tags: map[string][]Tag{}, Deleted: map[string]bool{}, Transitions: map[string]*Transition{}}
}

// Pipeline is a pipeline's declaration, as given plus what CodePipeline
// fills in, and its metadata.
type Pipeline struct {
	Decl    map[string]any         `json:"declaration"`
	History map[int]map[string]any `json:"history,omitempty"` // every version by number
	Arn     string                 `json:"arn"`
	Created time.Time              `json:"created"`
	Updated time.Time              `json:"updated"`
}

// Tag is a resource tag.
type Tag struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

// decl is the part of a declaration executions follow.
type decl struct {
	Name           string
	RoleArn        string
	ArtifactStore  *store
	ArtifactStores map[string]store
	Stages         []stage
	Version        int
	Variables      []struct{ Name, DefaultValue string }
	PipelineType   string
	ExecutionMode  string
}

type store struct {
	Type, Location string
	EncryptionKey  *struct{ ID, Type string }
}

type stage struct {
	Name    string
	Actions []action
}

type action struct {
	Name         string
	ActionTypeId struct {
		Category string `json:"category"`
		Owner    string `json:"owner"`
		Provider string `json:"provider"`
		Version  string `json:"version"`
	}
	RunOrder        int
	Configuration   map[string]string
	InputArtifacts  []struct{ Name string }
	OutputArtifacts []struct{ Name string }
	Namespace       string
	Region          string
	RoleArn         string
}

func (p *Pipeline) decl() decl {
	var d decl
	copyJSON(&d, p.Decl)
	return d
}

// actionType is the type of a declared action; lock held.
func (p *Pipeline) actionType(stageName, name string) typeID {
	for _, st := range p.decl().Stages {
		for _, a := range st.Actions {
			if st.Name == stageName && a.Name == name {
				return typeID(a.ActionTypeId)
			}
		}
	}
	return typeID{}
}

func (p *Pipeline) version() int {
	v, _ := p.Decl["version"].(float64)
	return int(v)
}

// New creates the CodePipeline service.
func New(hub *core.Hub) *Service {
	s := &Service{hub: hub, wake: make(chan struct{}), quit: make(chan struct{}), st: newState(), seen: map[string]string{}}
	s.rpc = &core.RPC{JSONVersion: "1.1", Ops: map[string]core.Handler{
		"CreatePipeline":                   core.H(s.createPipeline),
		"GetPipeline":                      core.H(s.getPipeline),
		"UpdatePipeline":                   core.H(s.updatePipeline),
		"DeletePipeline":                   core.H(s.deletePipeline),
		"ListPipelines":                    core.H(s.listPipelines),
		"StartPipelineExecution":           core.H(s.startExecution),
		"GetPipelineExecution":             core.H(s.getExecution),
		"ListPipelineExecutions":           core.H(s.listExecutions),
		"StopPipelineExecution":            core.H(s.stopExecution),
		"RetryStageExecution":              core.H(s.retryStage),
		"GetPipelineState":                 core.H(s.getState),
		"ListActionExecutions":             core.H(s.listActionExecutions),
		"DisableStageTransition":           core.H(s.disableTransition),
		"EnableStageTransition":            core.H(s.enableTransition),
		"PutApprovalResult":                core.H(s.putApprovalResult),
		"PutJobSuccessResult":              core.H(s.putJobSuccess),
		"PollForJobs":                      core.H(s.pollForJobs),
		"AcknowledgeJob":                   core.H(s.acknowledgeJob),
		"GetJobDetails":                    core.H(s.getJobDetails),
		"PollForThirdPartyJobs":            core.H(s.pollForThirdPartyJobs),
		"AcknowledgeThirdPartyJob":         core.H(s.thirdPartyJob),
		"GetThirdPartyJobDetails":          core.H(s.thirdPartyJob),
		"PutThirdPartyJobSuccessResult":    core.H(s.thirdPartyJob),
		"PutThirdPartyJobFailureResult":    core.H(s.thirdPartyJob),
		"PutJobFailureResult":              core.H(s.putJobFailure),
		"PutWebhook":                       core.H(s.putWebhook),
		"ListWebhooks":                     core.H(s.listWebhooks),
		"DeleteWebhook":                    core.H(s.deleteWebhook),
		"CreateCustomActionType":           core.H(s.createActionType),
		"ListActionTypes":                  core.H(s.listActionTypes),
		"DeleteCustomActionType":           core.H(s.deleteActionType),
		"GetActionType":                    core.H(s.getActionType),
		"UpdateActionType":                 core.H(s.updateActionType),
		"ListRuleTypes":                    core.H(s.listRuleTypes),
		"RegisterWebhookWithThirdParty":    core.H(s.thirdParty),
		"DeregisterWebhookWithThirdParty":  core.H(s.thirdParty),
		"PutActionRevision":                core.H(s.putActionRevision),
		"RollbackStage":                    core.H(s.rollbackStage),
		"OverrideStageCondition":           core.H(s.overrideStageCondition),
		"ListRuleExecutions":               core.H(s.listRuleExecutions),
		"ListDeployActionExecutionTargets": core.H(s.listDeployTargets),
		"TagResource":                      core.H(s.tagResource),
		"UntagResource":                    core.H(s.untagResource),
		"ListTagsForResource":              core.H(s.listTags),
	}}
	s.stop = core.Every(time.Second, s.pollSources)
	return s
}

// pollSources starts an execution when the S3 object of a source action with
// PollForSourceChanges "true" has changed. The first look only records the object.
// ponytail: looks every second where AWS polls about every minute; a pipeline that leaves
// the setting out is not polled (AWS polls by default), so tests that start runs by hand stay as they are.
func (s *Service) pollSources(time.Time) {
	type src struct{ account, region, pipeline, bucket, object string }
	var list []src
	s.mu.Lock()
	for k, p := range s.st.Pipelines {
		account, rest, _ := strings.Cut(k, "/")
		region, name, _ := strings.Cut(rest, "/")
		for _, st := range p.decl().Stages {
			for _, a := range st.Actions {
				if t := a.ActionTypeId; t.Category == "Source" && t.Owner == "AWS" && t.Provider == "S3" && a.Configuration["PollForSourceChanges"] == "true" {
					list = append(list, src{account, region, name, a.Configuration["S3Bucket"], a.Configuration["S3ObjectKey"]})
				}
			}
		}
	}
	s.mu.Unlock()
	for _, l := range list {
		o, err := (s3io.Client{Hub: s.hub, Account: l.account, Region: l.region}).Head(l.bucket, l.object)
		if err != nil {
			continue
		}
		k, sig := l.account+"/"+l.region+"/"+l.pipeline+"/"+l.bucket+"/"+l.object, o.Modified.String()+"/"+strconv.FormatInt(o.Size, 10)
		s.mu.Lock()
		prev, known := s.seen[k]
		s.seen[k] = sig
		s.mu.Unlock()
		if known && prev != sig {
			s.hub.Call(l.account, l.region, "CodePipeline_20150709", "StartPipelineExecution", map[string]any{"name": l.pipeline}, nil)
		}
	}
}

// notify wakes the waiting actions at once; lock held.
func (s *Service) notify() {
	close(s.wake)
	s.wake = make(chan struct{})
}

func (s *Service) Info() core.Info {
	return core.Info{Name: "codepipeline", Cloud: core.AWS, Title: "CodePipeline", Targets: []string{"CodePipeline_20150709"},
		Signing: []string{"codepipeline"}, Protocol: "json"}
}

func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) { s.rpc.ServeHTTP(w, r) }

// Close stops running executions.
func (s *Service) Close() error {
	s.stop()
	close(s.quit)
	s.wg.Wait()
	return nil
}

func (s *Service) Reset() {
	s.mu.Lock()
	s.st = newState()
	s.seen = map[string]string{}
	s.mu.Unlock()
}

func (s *Service) Save() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return json.Marshal(s.st)
}

// Load restores pipelines and executions; executions that were running
// fail, as nothing runs them any more.
func (s *Service) Load(b []byte) error {
	st := newState()
	if err := json.Unmarshal(b, &st); err != nil {
		return err
	}
	for _, e := range st.Executions {
		if e.Status == "InProgress" || e.Status == "Stopping" {
			e.Status, e.Summary = "Failed", "pogi restarted while the execution ran"
		}
	}
	s.mu.Lock()
	s.st = st
	s.mu.Unlock()
	return nil
}

func invalid(code, format string, a ...any) error { return core.Errorf(400, code, format, a...) }

func key(c *core.Ctx, parts ...string) string {
	return c.Account + "/" + c.Region + "/" + strings.Join(parts, "/")
}

// copyJSON deep-copies src into dst.
func copyJSON(dst, src any) {
	b, _ := json.Marshal(src)
	json.Unmarshal(b, dst)
}

// snap renders stored state under the lock, so running executions cannot
// change it while the response is written.
func snap(v any) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
}

// ---- pipelines ----

// pipeline finds a pipeline; lock held.
func (s *Service) pipeline(c *core.Ctx, name string) (*Pipeline, error) {
	return s.pipelineAs(c, name, notFoundGet)
}

// pipelineAs is pipeline with the not-found wording of one operation.
func (s *Service) pipelineAs(c *core.Ctx, name, format string) (*Pipeline, error) {
	if p := s.st.Pipelines[key(c, name)]; p != nil {
		return p, nil
	}
	return nil, invalid("PipelineNotFoundException", format, c.Account, name)
}

func (s *Service) createPipeline(c *core.Ctx, in *struct {
	Pipeline map[string]any
	Tags     []Tag
}) (any, error) {
	if in.Pipeline == nil {
		return nil, invalid("ValidationException", "pipeline must not be null")
	}
	if err := s.declare(c, in.Pipeline); err != nil {
		return nil, err
	}
	name, _ := in.Pipeline["name"].(string)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.st.Pipelines[key(c, name)] != nil {
		return nil, invalid("PipelineNameInUseException", "A pipeline with the name '%s' already exists in account '%s'", name, c.Account)
	}
	in.Pipeline["version"] = 1.0 // a JSON number, as version reads it
	now := time.Now()
	p := &Pipeline{Decl: in.Pipeline, Arn: c.ARN("codepipeline", name), Created: now, Updated: now, History: map[int]map[string]any{1: in.Pipeline}}
	s.st.Pipelines[key(c, name)] = p
	if len(in.Tags) > 0 {
		s.st.Tags[p.Arn] = in.Tags
	}
	out := map[string]any{"pipeline": snap(p.Decl), "tags": append([]Tag{}, in.Tags...)}
	s.begin(c, p, nil, "CreatePipeline", "", 0, nil) // CodePipeline runs a new pipeline once
	return out, nil
}

func (s *Service) getPipeline(c *core.Ctx, in *struct {
	Name    string
	Version int
}) (any, error) {
	var v verrs
	v.name("name", in.Name, 100)
	if err := v.err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p, err := s.pipeline(c, in.Name)
	if err != nil {
		return nil, err
	}
	decl := p.Decl
	if in.Version != 0 && in.Version != p.version() {
		if decl = p.History[in.Version]; decl == nil {
			return nil, invalid("PipelineVersionNotFoundException", "Account '%s' does not have a pipeline with name '%s' and version '%d'.", c.Account, in.Name, in.Version)
		}
	}
	return map[string]any{"pipeline": snap(decl), "metadata": map[string]any{"pipelineArn": p.Arn, "created": core.Time(p.Created),
		"updated": core.Time(p.Updated)}}, nil
}

func (s *Service) updatePipeline(c *core.Ctx, in *struct{ Pipeline map[string]any }) (any, error) {
	if in.Pipeline == nil {
		return nil, invalid("ValidationException", "pipeline must not be null")
	}
	if err := s.declare(c, in.Pipeline); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	name, _ := in.Pipeline["name"].(string)
	p, err := s.pipeline(c, name)
	if err != nil {
		return nil, err
	}
	in.Pipeline["version"] = float64(p.version() + 1)
	if p.History == nil {
		p.History = map[int]map[string]any{p.version(): p.Decl}
	}
	p.History[p.version()+1] = in.Pipeline
	p.Decl, p.Updated = in.Pipeline, time.Now()
	return map[string]any{"pipeline": snap(p.Decl)}, nil
}

func (s *Service) deletePipeline(c *core.Ctx, in *struct{ Name string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if p := s.st.Pipelines[key(c, in.Name)]; p != nil {
		delete(s.st.Tags, p.Arn)
	}
	delete(s.st.Pipelines, key(c, in.Name))
	for k, e := range s.st.Executions { // a deleted pipeline's runs stop and are forgotten
		if strings.HasPrefix(k, key(c)) && e.Pipeline == in.Name {
			if e.Status == "InProgress" {
				e.Status = "Stopping"
			}
			delete(s.st.Executions, k)
		}
	}
	s.notify()
	for k := range s.st.Transitions {
		if strings.HasPrefix(k, key(c, in.Name)+"/") {
			delete(s.st.Transitions, k)
		}
	}
	return nil, nil
}

func (s *Service) listPipelines(c *core.Ctx, in *struct {
	NextToken  string
	MaxResults int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	list := []map[string]any{}
	for _, k := range core.SortedKeys(s.st.Pipelines) {
		if p := s.st.Pipelines[k]; strings.HasPrefix(k, key(c)) {
			list = append(list, map[string]any{"name": p.Decl["name"], "version": p.version(), "pipelineType": p.Decl["pipelineType"],
				"executionMode": p.Decl["executionMode"], "created": core.Time(p.Created), "updated": core.Time(p.Updated)})
		}
	}
	list, next, err := page(list, in.NextToken, in.MaxResults, 1000)
	if err != nil {
		return nil, err
	}
	out := map[string]any{"pipelines": list}
	if next != "" {
		out["nextToken"] = next
	}
	return out, nil
}

// ---- executions ----

// maxParallel is how many executions of a PARALLEL or QUEUED pipeline run at once.
const maxParallel = 50

// startExecution runs a pipeline. ponytail: executions run side by side
// in SUPERSEDED mode too, and nothing supersedes anything.
func (s *Service) startExecution(c *core.Ctx, in *struct {
	Name               string
	ClientRequestToken string
	Variables          []struct{ Name, Value string }
	SourceRevisions    []sourceRevision
}) (any, error) {
	var v verrs
	v.name("name", in.Name, 100)
	for i, x := range in.Variables {
		if !reVar.MatchString(x.Name) {
			v.add(fmt.Sprintf("variables.%d.member.name", i+1), `satisfy regular expression pattern: [A-Za-z0-9@\-_]+`)
		}
	}
	if err := v.err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p, err := s.pipelineAs(c, in.Name, notFoundStart)
	if err != nil {
		return nil, err
	}
	vars := map[string]string{}
	for _, v := range in.Variables {
		vars[v.Name] = v.Value
	}
	if in.ClientRequestToken != "" {
		for _, e := range s.executions(c, in.Name) {
			if e.Token == in.ClientRequestToken {
				return map[string]string{"pipelineExecutionId": e.ID}, nil
			}
		}
	}
	e, err := s.begin(c, p, vars, "StartPipelineExecution", in.ClientRequestToken, 0, nil)
	if err != nil {
		return nil, err
	}
	if len(in.SourceRevisions) > 0 {
		e.Override = map[string]string{}
		for _, r := range in.SourceRevisions {
			e.Override[r.ActionName] = r.RevisionValue
		}
	}
	return map[string]string{"pipelineExecutionId": e.ID}, nil
}

// begin starts an execution of p; lock held. vars are the values the caller
// gave for the pipeline's variables.
func (s *Service) begin(c *core.Ctx, p *Pipeline, given map[string]string, trigger, token string, from int, base *Execution) (*Execution, error) {
	d := p.decl()
	vars := map[string]string{}
	for _, v := range d.Variables {
		vars[v.Name] = v.DefaultValue
	}
	for k, v := range given {
		if _, ok := vars[k]; !ok {
			return nil, invalid("ValidationException", "Variable %s is not declared in pipeline %s", k, d.Name)
		}
		vars[k] = v
	}
	mode := str(p.Decl["executionMode"])
	if mode == "PARALLEL" || mode == "QUEUED" {
		active := 0
		for _, e := range s.executions(c, d.Name) {
			if e.Status == "InProgress" || e.Status == "Stopping" {
				active++
			}
		}
		if active >= maxParallel {
			msg := "The limit for concurrent pipeline executions has been exceeded. Please try again later."
			if trigger == "PutActionRevision" {
				msg = "The limit for concurrent pipeline executions has been exceeded. Wait for concurrent executions to complete, and then try again."
			}
			return nil, invalid("ConcurrentPipelineExecutionsLimitExceededException", "%s", msg)
		}
	}
	now := time.Now()
	e := &Execution{ID: core.UUID(), Pipeline: d.Name, Version: d.Version, Status: "InProgress", Started: now, Updated: now, Token: token,
		TriggerType: trigger, Trigger: c.Principal, Stages: map[string]string{}, Artifacts: map[string]location{},
		Outputs: map[string]map[string]string{"variables": vars}, Mode: mode}
	if base != nil { // a rollback starts from what an earlier execution made
		e.Type, e.RollbackOf, e.Revisions = "ROLLBACK", base.ID, slices.Clone(base.Revisions)
		maps.Copy(e.Artifacts, base.Artifacts)
		for k, v := range base.Outputs {
			e.Outputs[k] = maps.Clone(v)
		}
	}
	s.st.Executions[key(c, e.ID)] = e
	s.wg.Add(1)
	core.Go("codepipeline.run", func() { s.run(c.Account, c.Region, e, d, from, "ALL_ACTIONS") })
	return e, nil
}

// execution finds an execution of a pipeline; lock held.
func (s *Service) execution(c *core.Ctx, pipeline, id, format string) (*Execution, error) {
	if _, err := s.pipelineAs(c, pipeline, format); err != nil {
		return nil, err
	}
	if e := s.st.Executions[key(c, id)]; e != nil && e.Pipeline == pipeline {
		return e, nil
	}
	return nil, invalid("PipelineExecutionNotFoundException", "Pipeline Execution with id '%s' does not exist in pipeline with name '%s'", id, pipeline)
}

func (s *Service) getExecution(c *core.Ctx, in *struct{ PipelineName, PipelineExecutionId string }) (any, error) {
	var v verrs
	v.name("pipelineName", in.PipelineName, 100)
	v.uuid("pipelineExecutionId", in.PipelineExecutionId)
	if err := v.err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	e, err := s.execution(c, in.PipelineName, in.PipelineExecutionId, notFoundExec)
	if err != nil {
		return nil, err
	}
	vars := []map[string]string{}
	for _, k := range core.SortedKeys(e.Outputs["variables"]) {
		vars = append(vars, map[string]string{"name": k, "resolvedValue": e.Outputs["variables"][k]})
	}
	return map[string]any{"pipelineExecution": snap(map[string]any{"pipelineName": e.Pipeline, "pipelineVersion": e.Version,
		"pipelineExecutionId": e.ID, "status": e.Status, "statusSummary": e.Summary, "artifactRevisions": append([]revision{}, e.Revisions...), "variables": vars,
		"trigger": e.trigger(), "executionMode": e.Mode, "executionType": cmp.Or(e.Type, "STANDARD"), "rollbackMetadata": e.rollback()})}, nil
}

func (e *Execution) rollback() any {
	if e.RollbackOf == "" {
		return nil
	}
	return map[string]string{"rollbackTargetPipelineExecutionId": e.RollbackOf}
}

func (e *Execution) trigger() map[string]string {
	return map[string]string{"triggerType": cmp.Or(e.TriggerType, "StartPipelineExecution"), "triggerDetail": e.Trigger}
}

// executions lists a pipeline's executions, newest first; lock held.
func (s *Service) executions(c *core.Ctx, pipeline string) []*Execution {
	var list []*Execution
	for k, e := range s.st.Executions {
		if strings.HasPrefix(k, key(c)) && e.Pipeline == pipeline {
			list = append(list, e)
		}
	}
	slices.SortFunc(list, func(a, b *Execution) int { return b.Started.Compare(a.Started) })
	return list
}

func (s *Service) listExecutions(c *core.Ctx, in *struct {
	PipelineName string
	MaxResults   int
	NextToken    string
}) (any, error) {
	var v verrs
	v.name("pipelineName", in.PipelineName, 100)
	if err := v.err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.pipelineAs(c, in.PipelineName, notFoundList); err != nil {
		return nil, err
	}
	list := []map[string]any{}
	for _, e := range s.executions(c, in.PipelineName) {
		sum := map[string]any{"pipelineExecutionId": e.ID, "status": e.Status, "statusSummary": e.Summary, "startTime": core.Time(e.Started),
			"lastUpdateTime": core.Time(e.Updated), "trigger": e.trigger(), "executionMode": e.Mode, "executionType": cmp.Or(e.Type, "STANDARD")}
		if e.Stopped != "" {
			sum["stopTrigger"] = map[string]string{"reason": e.Stopped}
		}
		revs := []map[string]string{}
		for _, r := range e.Revisions {
			revs = append(revs, map[string]string{"actionName": r.Action, "revisionId": r.RevisionID, "revisionSummary": r.RevisionSummary})
		}
		sum["sourceRevisions"] = revs
		list = append(list, sum)
	}
	list, next, err := page(list, in.NextToken, in.MaxResults, 100)
	if err != nil {
		return nil, err
	}
	out := map[string]any{"pipelineExecutionSummaries": list}
	if next != "" {
		out["nextToken"] = next
	}
	return out, nil
}

// stopExecution stops an execution at its next wait or stage. ponytail: a
// stop always abandons the actions that wait, as if abandon were set.
func (s *Service) stopExecution(c *core.Ctx, in *struct {
	PipelineName, PipelineExecutionId, Reason string
	Abandon                                   bool
}) (any, error) {
	var v verrs
	v.name("pipelineName", in.PipelineName, 100)
	v.uuid("pipelineExecutionId", in.PipelineExecutionId)
	v.between("reason", in.Reason, 0, 200)
	if err := v.err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.pipelineAs(c, in.PipelineName, notFoundStart); err != nil {
		return nil, err
	}
	e := s.st.Executions[key(c, in.PipelineExecutionId)]
	if e != nil && e.Pipeline != in.PipelineName {
		e = nil
	}
	switch {
	case e != nil && e.Status == "Stopping":
		return nil, invalid("DuplicatedStopRequestException", "Duplicate stop request received for pipeline execution with ID '%s' of pipeline '%s'", e.ID, in.PipelineName)
	case e == nil || e.Status != "InProgress":
		return nil, invalid("PipelineExecutionNotStoppableException", "The pipeline execution with ID '%s' in '%s' can't be stopped now. Either it does not exist in the pipeline, or the pipeline execution has no action executions in progress.", in.PipelineExecutionId, in.PipelineName)
	}
	e.Status, e.Stopped, e.Updated = "Stopping", cmp.Or(in.Reason, "Stopped by the user"), time.Now()
	s.notify()
	return map[string]string{"pipelineExecutionId": e.ID}, nil
}

func (s *Service) retryStage(c *core.Ctx, in *struct{ PipelineName, StageName, PipelineExecutionId, RetryMode string }) (any, error) {
	var v verrs
	v.name("pipelineName", in.PipelineName, 100)
	v.name("stageName", in.StageName, 100)
	v.uuid("pipelineExecutionId", in.PipelineExecutionId)
	if err := v.err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	e, err := s.execution(c, in.PipelineName, in.PipelineExecutionId, notFoundStart)
	if err != nil {
		return nil, err
	}
	p, _ := s.pipeline(c, in.PipelineName)
	d := p.decl()
	i := slices.IndexFunc(d.Stages, func(st stage) bool { return st.Name == in.StageName })
	switch {
	case i < 0:
		return nil, invalid("StageNotFoundException", "Stage %s not found in pipeline %s", in.StageName, in.PipelineName)
	case e.Status != "Failed" && e.Status != "Stopped" || e.Stages[in.StageName] != "Failed" && e.Stages[in.StageName] != "Stopped":
		return nil, invalid("StageNotRetryableException", "The stage named %s in the %s pipeline can't be retried now. Either it contains no failed actions, the execution '%s' is already superseded, or the pipeline definition has changed since the action(s) failed.", in.StageName, in.PipelineName, e.ID)
	case s.newerRun(c, e, in.StageName):
		return nil, invalid("StageNotRetryableException", "The stage named %s in the %s pipeline can't be retried now. Either it contains no failed actions, the execution '%s' is already superseded, or the pipeline definition has changed since the action(s) failed.", in.StageName, in.PipelineName, e.ID)
	case d.Version != e.Version:
		return nil, invalid("StageNotRetryableException", "The stage named %s in the %s pipeline can't be retried now. Either it contains no failed actions, the execution '%s' is already superseded, or the pipeline definition has changed since the action(s) failed.", in.StageName, in.PipelineName, e.ID)
	}
	e.Status, e.Summary, e.Stopped, e.Updated = "InProgress", "", "", time.Now()
	s.wg.Add(1)
	mode := cmp.Or(in.RetryMode, "FAILED_ACTIONS")
	core.Go("codepipeline.run", func() { s.run(c.Account, c.Region, e, d, i, mode) })
	return map[string]string{"pipelineExecutionId": e.ID}, nil
}

// newerRun says whether a later execution of the pipeline has reached the stage; lock held.
func (s *Service) newerRun(c *core.Ctx, e *Execution, stageName string) bool {
	return slices.ContainsFunc(s.executions(c, e.Pipeline), func(o *Execution) bool {
		return o.Started.After(e.Started) && o.Stages[stageName] != ""
	})
}

// latest is the newest run of an action across executions; lock held.
func latest(list []*Execution, stage, name string) (*Execution, *ActionRun) {
	for _, e := range list {
		for i := len(e.Actions) - 1; i >= 0; i-- {
			if r := e.Actions[i]; r.Stage == stage && r.Name == name {
				return e, r
			}
		}
	}
	return nil, nil
}

func (s *Service) getState(c *core.Ctx, in *struct{ Name string }) (any, error) {
	var v verrs
	v.name("name", in.Name, 100)
	if err := v.err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p, err := s.pipeline(c, in.Name)
	if err != nil {
		return nil, err
	}
	list := s.executions(c, in.Name)
	stages := []map[string]any{}
	for _, stage := range p.decl().Stages {
		st := map[string]any{"stageName": stage.Name, "inboundTransitionState": s.inbound(c, in.Name, stage.Name)}
		for _, e := range list {
			if status := e.Stages[stage.Name]; status != "" {
				st["latestExecution"] = map[string]string{"pipelineExecutionId": e.ID, "status": status}
				break
			}
		}
		actions := []map[string]any{}
		for _, a := range stage.Actions {
			as := map[string]any{"actionName": a.Name}
			if _, r := latest(list, stage.Name, a.Name); r != nil {
				x := map[string]any{"actionExecutionId": r.ID, "status": r.Status, "lastStatusChange": core.Time(r.Updated)}
				if r.By != "" {
					x["lastUpdatedBy"] = r.By
				}
				if r.Summary != "" {
					x["summary"] = r.Summary
				}
				if r.Token != "" && r.Status == "InProgress" {
					x["token"] = r.Token
				}
				if r.External != "" {
					x["externalExecutionId"] = r.External
				}
				if r.Error != nil {
					x["errorDetails"] = *r.Error
				}
				as["latestExecution"] = x
			}
			actions = append(actions, as)
		}
		st["actionStates"] = actions
		stages = append(stages, st)
	}
	return map[string]any{"pipelineName": in.Name, "pipelineVersion": p.version(), "stageStates": stages, "created": core.Time(p.Created),
		"updated": core.Time(p.Updated)}, nil
}

func (s *Service) listActionExecutions(c *core.Ctx, in *struct {
	PipelineName string
	Filter       struct{ PipelineExecutionId string }
	MaxResults   int
	NextToken    string
}) (any, error) {
	var v verrs
	v.name("pipelineName", in.PipelineName, 100)
	v.uuid("filter.pipelineExecutionId", in.Filter.PipelineExecutionId)
	if err := v.err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.pipelineAs(c, in.PipelineName, notFoundList); err != nil {
		return nil, err
	}
	if id := in.Filter.PipelineExecutionId; id != "" {
		if _, err := s.execution(c, in.PipelineName, id, notFoundList); err != nil {
			return nil, err
		}
	}
	list := []map[string]any{}
	for _, e := range s.executions(c, in.PipelineName) {
		if in.Filter.PipelineExecutionId != "" && e.ID != in.Filter.PipelineExecutionId {
			continue
		}
		for i := len(e.Actions) - 1; i >= 0; i-- {
			r := e.Actions[i]
			result := map[string]any{"externalExecutionId": r.External, "externalExecutionSummary": r.Summary}
			by := map[string]any{}
			if r.By != "" {
				by["updatedBy"] = r.By
			}
			if r.Error != nil {
				result["errorDetails"] = *r.Error
			}
			outs, vars := r.Outputs, r.Variables
			if outs == nil {
				outs = []artifact{}
			}
			if vars == nil {
				vars = map[string]string{}
			}
			item := map[string]any{"pipelineExecutionId": e.ID, "actionExecutionId": r.ID, "pipelineVersion": e.Version,
				"stageName": r.Stage, "actionName": r.Name, "startTime": core.Time(r.Started), "lastUpdateTime": core.Time(r.Updated),
				"status": r.Status, "input": r.Input, "output": map[string]any{"outputArtifacts": outs, "executionResult": result,
					"outputVariables": vars}}
			maps.Copy(item, by)
			list = append(list, item)
		}
	}
	list, next, err := page(list, in.NextToken, in.MaxResults, 100)
	if err != nil {
		return nil, err
	}
	out := map[string]any{"actionExecutionDetails": snap(list)}
	if next != "" {
		out["nextToken"] = next
	}
	return out, nil
}

// ---- approvals and jobs ----

func (s *Service) putApprovalResult(c *core.Ctx, in *struct {
	PipelineName, StageName, ActionName, Token string
	Result                                     struct{ Summary, Status string }
}) (any, error) {
	var v verrs
	v.name("pipelineName", in.PipelineName, 100)
	v.name("stageName", in.StageName, 100)
	v.name("actionName", in.ActionName, 100)
	v.token("token", in.Token)
	if err := v.err(); err != nil {
		return nil, err
	}
	if in.Result.Status != "Approved" && in.Result.Status != "Rejected" {
		return nil, invalid("ValidationException", "result.status must be Approved or Rejected")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.pipelineAs(c, in.PipelineName, notFoundAppr); err != nil {
		return nil, err
	}
	p, _ := s.pipeline(c, in.PipelineName)
	var found, hasAction bool
	for _, st := range p.decl().Stages {
		found = found || st.Name == in.StageName
		if st.Name == in.StageName {
			hasAction = slices.ContainsFunc(st.Actions, func(a action) bool { return a.Name == in.ActionName })
		}
	}
	if !found {
		return nil, invalid("StageNotFoundException", "%s does not include a stage named %s. Make sure you are using the correct name for the stage, and then try again.", in.PipelineName, in.StageName)
	}
	if !hasAction {
		return nil, invalid("ActionNotFoundException", "%s does not include an action named %s. Make sure you are using the correct name for the action, and then try again.", in.StageName, in.ActionName)
	}
	if t := p.actionType(in.StageName, in.ActionName); t.Category != "Approval" {
		return nil, invalid("InvalidApprovalTokenException", "%s does not include an approval action named %s.", in.PipelineName, in.ActionName)
	}
	var r *ActionRun
	for _, e := range s.executions(c, in.PipelineName) {
		for _, x := range e.Actions {
			if x.Stage == in.StageName && x.Name == in.ActionName && x.Token == in.Token {
				r = x
			}
		}
	}
	switch {
	case r == nil:
		return nil, invalid("InvalidApprovalTokenException", "Approval token \u2018%s\u2019 either does not exist or is not the correct token for action %s and stage %s.", in.Token, in.ActionName, in.StageName)
	case r.Status != "InProgress" || r.Result != "":
		return nil, invalid("ApprovalAlreadyCompletedException", "The approval request that you responded to is already complete or has expired. Review the latest revisions in the pipeline, and then try again.")
	}
	r.Result, r.ResultSummary, r.By = in.Result.Status, in.Result.Summary, c.Principal
	s.notify()
	return map[string]any{"approvedAt": core.Time(time.Now())}, nil
}

// ---- webhooks and custom action types, as metadata ----

// validJSONPath is a light check of a webhook filter's JSONPath: it starts
// at "$" and its brackets balance without nesting.
func validJSONPath(p string) bool {
	if !strings.HasPrefix(p, "$") {
		return false
	}
	depth := 0
	for _, r := range p {
		switch r {
		case '[':
			depth++
		case ']':
			depth--
		}
		if depth < 0 || depth > 1 {
			return false
		}
	}
	return depth == 0
}

func (s *Service) putWebhook(c *core.Ctx, in *struct {
	Webhook map[string]any
	Tags    []Tag
}) (any, error) {
	w := in.Webhook
	name, target, auth := str(w["name"]), str(w["targetPipeline"]), str(w["authentication"])
	var v verrs
	v.name("webhook.name", name, 100)
	v.name("webhook.targetPipeline", target, 100)
	if err := v.err(); err != nil {
		return nil, err
	}
	if name == "" {
		return nil, invalid("ValidationException", "webhook.name must not be empty")
	}
	filters, _ := w["filters"].([]any)
	for _, f := range filters {
		if p := str(f.(map[string]any)["jsonPath"]); !validJSONPath(p) {
			return nil, invalid("InvalidWebhookFilterPatternException", "Request contains invalid filter pattern: %s", p)
		}
	}
	given, _ := w["authenticationConfiguration"].(map[string]any)
	conf := map[string]any{}
	want := map[string]string{"GITHUB_HMAC": "SecretToken", "IP": "AllowedIPRange"}[auth]
	if want != "" {
		if len(given) != 1 || str(given[want]) == "" {
			return nil, invalid("InvalidWebhookAuthenticationParametersException", "Optional['authenticationConfig' should contain only one property: '%s']", want)
		}
		conf[want] = given[want]
		if want == "SecretToken" {
			conf[want] = "****" // AWS never shows the secret
		}
	}
	def := maps.Clone(w)
	def["authenticationConfiguration"] = conf
	if def["filters"] == nil {
		def["filters"] = []any{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	arn := c.ARN("codepipeline", "webhook:"+name)
	url := "http://" + c.Host + "/trigger?t=" + core.RandString(24, core.AlphaNum) + "&v=1"
	if old := s.st.Webhooks[key(c, name)]; old != nil {
		url = str(old["url"])
	}
	s.st.Tags[arn] = in.Tags // a put replaces the tags
	wh := map[string]any{"definition": def, "arn": arn, "url": url}
	s.st.Webhooks[key(c, name)] = wh
	return map[string]any{"webhook": snap(s.webhookView(wh))}, nil
}

// webhookView is a webhook with its tags, as PutWebhook and ListWebhooks show it; lock held.
func (s *Service) webhookView(w map[string]any) map[string]any {
	return map[string]any{"definition": w["definition"], "arn": w["arn"], "url": w["url"], "tags": append([]Tag{}, s.st.Tags[str(w["arn"])]...)}
}

func (s *Service) listWebhooks(c *core.Ctx, in *struct {
	NextToken  string
	MaxResults int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	list := []map[string]any{}
	for _, k := range core.SortedKeys(s.st.Webhooks) {
		if strings.HasPrefix(k, key(c)) {
			list = append(list, s.webhookView(s.st.Webhooks[k]))
		}
	}
	list, next, err := page(list, in.NextToken, in.MaxResults, 100)
	if err != nil {
		return nil, err
	}
	out := map[string]any{"webhooks": snap(list)}
	if next != "" {
		out["NextToken"] = next
	}
	return out, nil
}

func (s *Service) deleteWebhook(c *core.Ctx, in *struct{ Name string }) (any, error) {
	var v verrs
	v.name("name", in.Name, 100)
	if err := v.err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.st.Webhooks, key(c, in.Name))
	delete(s.st.Tags, c.ARN("codepipeline", "webhook:"+in.Name))
	return nil, nil
}

// thirdParty checks that a webhook can be registered with or deregistered
// from its third party: it must exist and use GITHUB_HMAC.
func (s *Service) thirdParty(c *core.Ctx, in *struct{ WebhookName string }) (any, error) {
	var v verrs
	v.name("webhookName", in.WebhookName, 100)
	if err := v.err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	w := s.st.Webhooks[key(c, in.WebhookName)]
	if w == nil {
		return nil, invalid("WebhookNotFoundException", "")
	}
	if auth := str(rawMap(w["definition"])["authentication"]); auth != "GITHUB_HMAC" {
		return nil, invalid("ValidationException", "Webhook %s must be configured with GITHUB_HMAC authentication type. Type is %s.", in.WebhookName, auth)
	}
	target := str(rawMap(w["definition"])["targetPipeline"])
	if s.st.Pipelines[key(c, target)] == nil {
		return nil, invalid("ValidationException", "Webhook %s references a pipeline %s which does not exist", in.WebhookName, target)
	}
	return nil, nil
}

type actionTypeInput struct {
	Category, Provider, Version                 string
	Settings, ConfigurationProperties           json.RawMessage
	InputArtifactDetails, OutputArtifactDetails json.RawMessage
	Tags                                        []Tag
}

func (s *Service) createActionType(c *core.Ctx, in *actionTypeInput) (any, error) {
	if len(in.Tags) > 50 {
		return nil, invalid("TooManyTagsException", "Tag limit exceeded for custom action type with category=[%s], provider=[%s] and version=[%s].", in.Category, in.Provider, in.Version)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	t := map[string]any{"id": map[string]string{"__type": "ActionTypeId", "category": in.Category, "owner": "Custom", "provider": in.Provider, "version": in.Version},
		"settings": orJSON(in.Settings, "{}"), "actionConfigurationProperties": orJSON(in.ConfigurationProperties, "[]"),
		"inputArtifactDetails": in.InputArtifactDetails, "outputArtifactDetails": in.OutputArtifactDetails}
	s.st.ActionTypes[key(c, in.Category, in.Provider, in.Version)] = t
	if len(in.Tags) > 0 {
		s.st.Tags[c.ARN("codepipeline", "actiontype:Custom/"+in.Category+"/"+in.Provider+"/"+in.Version)] = in.Tags
	}
	return map[string]any{"actionType": snap(t), "tags": append([]Tag{}, in.Tags...)}, nil
}

// orJSON is raw, or def when raw is empty.
func orJSON(raw json.RawMessage, def string) json.RawMessage {
	if len(raw) == 0 || string(raw) == "null" {
		return json.RawMessage(def)
	}
	return raw
}

func (s *Service) listActionTypes(c *core.Ctx, in *struct{ ActionOwnerFilter string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	list := []map[string]any{}
	if o := in.ActionOwnerFilter; o == "" || o == "AWS" {
		list = append(list, catalog().AWS...)
	}
	if o := in.ActionOwnerFilter; o == "" || o == "ThirdParty" {
		list = append(list, catalog().ThirdParty...)
	}
	var all []json.RawMessage
	json.Unmarshal(render(list, c), &all)
	if o := in.ActionOwnerFilter; o == "" || o == "Custom" {
		for _, k := range core.SortedKeys(s.st.ActionTypes) {
			if strings.HasPrefix(k, key(c)) {
				all = append(all, snap(s.st.ActionTypes[k]))
			}
		}
	}
	if all == nil {
		all = []json.RawMessage{}
	}
	return map[string]any{"actionTypes": all}, nil
}

func (s *Service) deleteActionType(c *core.Ctx, in *actionTypeInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	// AWS marks the type deleted and goes on answering for it, so a second delete
	// and a poll for jobs both succeed
	k := key(c, in.Category, in.Provider, in.Version)
	if s.st.ActionTypes[k] != nil {
		delete(s.st.ActionTypes, k)
		s.st.Deleted[k] = true
	}
	return nil, nil
}

// getActionType shows an action type as an ActionTypeDeclaration.
func (s *Service) getActionType(c *core.Ctx, in *actionTypeRef) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var t map[string]any
	if in.Owner == "Custom" {
		t = rawMap(snap(s.st.ActionTypes[key(c, in.Category, in.Provider, in.Version)]))
	} else {
		t = publishedType(in.id())
	}
	if t == nil {
		return nil, invalid("ActionTypeNotFoundException", "Action type with owner=%s, category=%s, provider=%s and version=%s does not exist.", in.Owner, in.Category, in.Provider, in.Version)
	}
	return map[string]any{"actionType": map[string]any{"id": t["id"], "inputArtifactDetails": t["inputArtifactDetails"],
		"outputArtifactDetails": t["outputArtifactDetails"]}}, nil
}

// updateActionType: only partners may change an action type, so a call
// never finds one it may change.
func (s *Service) updateActionType(c *core.Ctx, in *struct{ ActionType struct{ Id actionTypeRef } }) (any, error) {
	id := in.ActionType.Id
	return nil, invalid("ActionTypeNotFoundException", "An action type with owner=[%s], category=[%s], provider=[%s] and version=[%s] doesn't exist. To create an action type, contact the CodePipeline service team.",
		id.Owner, id.Category, id.Provider, id.Version)
}

// listRuleTypes lists the rule types of stage conditions.
func (s *Service) listRuleTypes(c *core.Ctx, _ *struct{ RuleOwnerFilter, RegionFilter string }) (any, error) {
	return map[string]any{"ruleTypes": render(catalog().Rules, c)}, nil
}

// ---- tags ----

// tagged checks that a pipeline, webhook or custom action type has this
// ARN and returns it whole: Terraform may leave the account out. Lock held.
func (s *Service) tagged(c *core.Ctx, arn string) (string, error) {
	if !reTagArn.MatchString(arn) || len(arn) < 37 {
		var v verrs
		if !reTagArn.MatchString(arn) {
			v.add("resourceArn", "satisfy regular expression pattern: "+patTagArn)
		}
		if len(arn) < 37 {
			v.add("resourceArn", "have length greater than or equal to 37")
		}
		return "", v.err()
	}
	_, region, account, res, _ := core.ParseARN(arn)
	c = &core.Ctx{Account: cmp.Or(account, c.Account), Region: cmp.Or(region, c.Region)}
	kind, name, _ := strings.Cut(res, ":")
	parts := strings.Split(name, "/") // Custom/Category/Provider/Version
	switch {
	case !strings.Contains(res, ":") && s.st.Pipelines[key(c, res)] != nil,
		kind == "webhook" && s.st.Webhooks[key(c, name)] != nil,
		kind == "actiontype" && len(parts) == 4 && s.st.ActionTypes[key(c, parts[1], parts[2], parts[3])] != nil:
		return c.ARN("codepipeline", res), nil
	}
	if !strings.Contains(res, ":") {
		return "", invalid("ResourceNotFoundException", notFoundStart, c.Account, res)
	}
	return "", invalid("ResourceNotFoundException", "The resource %s was not found", arn)
}

func (s *Service) tagResource(c *core.Ctx, in *struct {
	ResourceArn string
	Tags        []Tag
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	arn, err := s.tagged(c, in.ResourceArn)
	if err != nil {
		return nil, err
	}
	tags := s.st.Tags[arn]
	for _, t := range in.Tags {
		tags = append(slices.DeleteFunc(tags, func(x Tag) bool { return x.Key == t.Key }), t)
	}
	s.st.Tags[arn] = tags
	return nil, nil
}

func (s *Service) untagResource(c *core.Ctx, in *struct {
	ResourceArn string
	TagKeys     []string
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	arn, err := s.tagged(c, in.ResourceArn)
	if err != nil {
		return nil, err
	}
	s.st.Tags[arn] = slices.DeleteFunc(s.st.Tags[arn], func(x Tag) bool { return slices.Contains(in.TagKeys, x.Key) })
	return nil, nil
}

func (s *Service) listTags(c *core.Ctx, in *struct{ ResourceArn string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	arn, err := s.tagged(c, in.ResourceArn)
	if err != nil {
		return nil, err
	}
	return map[string]any{"tags": append([]Tag{}, s.st.Tags[arn]...)}, nil
}

// ---- console ----

func (s *Service) Resources() []core.Table {
	s.mu.Lock()
	defer s.mu.Unlock()
	pipes := core.Table{Name: "Pipelines", Columns: []string{"Name", "Version", "Type", "Stages", "Account"}}
	for _, k := range core.SortedKeys(s.st.Pipelines) {
		p := s.st.Pipelines[k]
		var stages []string
		for _, st := range p.decl().Stages {
			stages = append(stages, st.Name)
		}
		pipes.Rows = append(pipes.Rows, []string{str(p.Decl["name"]), strconv.Itoa(p.version()), str(p.Decl["pipelineType"]), strings.Join(stages, " → "), strings.Split(k, "/")[0]})
	}
	execs := core.Table{Name: "Executions", Columns: []string{"ID", "Pipeline", "Status", "Started", "Account"}}
	for _, k := range core.SortedKeys(s.st.Executions) {
		e := s.st.Executions[k]
		execs.Rows = append(execs.Rows, []string{e.ID, e.Pipeline, e.Status, e.Started.Format(time.RFC3339), strings.Split(k, "/")[0]})
	}
	return []core.Table{pipes, execs}
}

func (s *Service) Inspect(table, id string) any {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, p := range s.st.Pipelines {
		if table == "Pipelines" && p.Decl["name"] == id {
			return snap(p)
		}
	}
	for _, e := range s.st.Executions {
		if e.ID == id {
			return snap(e)
		}
	}
	return nil
}

func str(v any) string {
	s, _ := v.(string)
	return s
}
