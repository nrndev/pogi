package codepipeline

import (
	"slices"

	"github.com/nrndev/pogi/internal/core"
)

// sourceRevision pins a source action to one revision (an S3 object version).
type sourceRevision struct{ ActionName, RevisionType, RevisionValue string }

// putActionRevision starts an execution that reads the given revision of a source action.
func (s *Service) putActionRevision(c *core.Ctx, in *struct {
	PipelineName, StageName, ActionName string
	ActionRevision                      struct{ RevisionId, RevisionChangeId string }
}) (any, error) {
	var v verrs
	v.name("pipelineName", in.PipelineName, 100)
	v.name("stageName", in.StageName, 100)
	v.name("actionName", in.ActionName, 100)
	if err := v.err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p, err := s.stageOf(c, in.PipelineName, in.StageName, notFoundGet)
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(p.decl().Stages, func(st stage) bool { return st.Name == in.StageName })
	if !slices.ContainsFunc(p.decl().Stages[i].Actions, func(a action) bool { return a.Name == in.ActionName }) {
		return nil, invalid("ActionNotFoundException", "Stage %s does not include an action named %s", in.StageName, in.ActionName)
	}
	e, err := s.begin(c, p, nil, "PutActionRevision", "", 0, nil)
	if err != nil {
		return nil, err
	}
	e.Override = map[string]string{in.ActionName: in.ActionRevision.RevisionId}
	return map[string]any{"newRevision": true, "pipelineExecutionId": e.ID}, nil
}

// rollbackStage runs a stage again with the artifacts of an earlier execution.
func (s *Service) rollbackStage(c *core.Ctx, in *struct{ PipelineName, StageName, TargetPipelineExecutionId string }) (any, error) {
	var v verrs
	v.name("pipelineName", in.PipelineName, 100)
	v.name("stageName", in.StageName, 100)
	v.uuid("targetPipelineExecutionId", in.TargetPipelineExecutionId)
	if err := v.err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p, err := s.pipelineAs(c, in.PipelineName, notFoundRoll)
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(p.decl().Stages, func(st stage) bool { return st.Name == in.StageName })
	if i < 0 {
		return nil, invalid("StageNotFoundException", "Pipeline '%s' does not have a stage with name '%s'", in.PipelineName, in.StageName)
	}
	target, err := s.execution(c, in.PipelineName, in.TargetPipelineExecutionId, notFoundRoll)
	if err != nil {
		return nil, err
	}
	if target.Stages[in.StageName] != "Succeeded" {
		return nil, invalid("UnableToRollbackStageException", "Stage %s cannot be rolled back to execution %s: the execution did not succeed in that stage", in.StageName, target.ID)
	}
	e, err := s.begin(c, p, nil, "RollbackStage", "", i, target)
	if err != nil {
		return nil, err
	}
	return map[string]string{"pipelineExecutionId": e.ID}, nil
}

// overrideStageCondition: pogi runs no stage conditions, so there is never
// a failed or in-progress rule to override.
func (s *Service) overrideStageCondition(c *core.Ctx, in *struct{ PipelineName, StageName, PipelineExecutionId, ConditionType string }) (any, error) {
	var v verrs
	v.name("pipelineName", in.PipelineName, 100)
	v.name("stageName", in.StageName, 100)
	v.uuid("pipelineExecutionId", in.PipelineExecutionId)
	if err := v.err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.pipelineAs(c, in.PipelineName, notFoundStart); err != nil {
		return nil, err
	}
	if _, err := s.stageOf(c, in.PipelineName, in.StageName, notFoundStart); err != nil {
		return nil, err
	}
	if _, err := s.execution(c, in.PipelineName, in.PipelineExecutionId, notFoundStart); err != nil {
		return nil, err
	}
	return nil, invalid("ConditionNotOverridableException", "The condition type %s in stage %s cannot be overridden now. Either it contains no failed or in-progress rule, the execution '%s' is already superseded, or the pipeline definition has changed since the rules(s) failed.",
		in.ConditionType, in.StageName, in.PipelineExecutionId)
}

// listRuleExecutions: pogi runs no stage conditions, so no rule has run.
func (s *Service) listRuleExecutions(c *core.Ctx, in *struct {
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
	if _, _, err := page([]int{}, in.NextToken, in.MaxResults, 100); err != nil {
		return nil, err
	}
	return map[string]any{"ruleExecutionDetails": []any{}}, nil
}

// listDeployTargets: pogi's deploy actions record no per-target detail.
func (s *Service) listDeployTargets(c *core.Ctx, in *struct {
	PipelineName, ActionExecutionId, NextToken string
	MaxResults                                 int
}) (any, error) {
	if in.PipelineName == "" {
		return nil, invalid("ValidationException", "Pipeline name is missing.")
	}
	var v verrs
	v.name("pipelineName", in.PipelineName, 100)
	v.uuid("actionExecutionId", in.ActionExecutionId)
	if err := v.err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.pipelineAs(c, in.PipelineName, notFoundExec); err != nil {
		return nil, err
	}
	return map[string]any{"targets": []any{}}, nil
}
