package codepipeline

import (
	"slices"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// Transition is a stage's inbound transition while it is disabled.
type Transition struct {
	Reason string    `json:"reason"`
	By     string    `json:"by"`
	At     time.Time `json:"at"`
}

// transitionArgs checks the arguments DisableStageTransition and
// EnableStageTransition share, and finds the stage; lock is not held.
func (s *Service) transitionArgs(c *core.Ctx, pipeline, stageName, kind string) error {
	var v verrs
	v.name("pipelineName", pipeline, 100)
	v.name("stageName", stageName, 100)
	if kind != "" && kind != "Inbound" && kind != "Outbound" {
		v.add("transitionType", "satisfy enum value set: [Inbound, Outbound]")
	}
	return v.err()
}

// stageOf finds a stage of a pipeline; lock held.
func (s *Service) stageOf(c *core.Ctx, pipeline, stageName, format string) (*Pipeline, error) {
	p, err := s.pipelineAs(c, pipeline, format)
	if err != nil {
		return nil, err
	}
	if !slices.ContainsFunc(p.decl().Stages, func(st stage) bool { return st.Name == stageName }) {
		return nil, invalid("StageNotFoundException", "Pipeline '%s' does not have a stage with name '%s'", pipeline, stageName)
	}
	return p, nil
}

func (s *Service) disableTransition(c *core.Ctx, in *struct{ PipelineName, StageName, TransitionType, Reason string }) (any, error) {
	var v verrs
	v.between("reason", in.Reason, 1, 300)
	if err := s.transitionArgs(c, in.PipelineName, in.StageName, in.TransitionType); err != nil {
		return nil, err
	}
	if err := v.err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.stageOf(c, in.PipelineName, in.StageName, notFoundGet); err != nil {
		return nil, err
	}
	s.st.Transitions[key(c, in.PipelineName, in.StageName)] = &Transition{in.Reason, c.Principal, time.Now()}
	return nil, nil
}

func (s *Service) enableTransition(c *core.Ctx, in *struct{ PipelineName, StageName, TransitionType string }) (any, error) {
	if err := s.transitionArgs(c, in.PipelineName, in.StageName, in.TransitionType); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.stageOf(c, in.PipelineName, in.StageName, notFoundGet); err != nil {
		return nil, err
	}
	delete(s.st.Transitions, key(c, in.PipelineName, in.StageName))
	s.notify()
	return nil, nil
}

// inbound is a stage's inboundTransitionState; lock held.
func (s *Service) inbound(c *core.Ctx, pipeline, stageName string) map[string]any {
	t := s.st.Transitions[key(c, pipeline, stageName)]
	if t == nil {
		return map[string]any{"enabled": true}
	}
	return map[string]any{"enabled": false, "disabledReason": t.Reason, "lastChangedBy": t.By, "lastChangedAt": core.Time(t.At)}
}

// held waits while the stage's inbound transition is disabled; it ends when
// the transition is enabled, the execution stops or pogi closes.
func (s *Service) held(account, region string, e *Execution, stageName string) error {
	k := account + "/" + region + "/" + e.Pipeline + "/" + stageName
	for {
		s.mu.Lock()
		off, wake := s.st.Transitions[k] != nil, s.wake
		if e.Status == "Superseded" {
			s.mu.Unlock()
			return errSuperseded
		}
		if !off {
			e.HeldAt = ""
			s.mu.Unlock()
			return nil
		}
		if e.HeldAt != stageName {
			e.HeldAt = stageName
			// A newer execution waiting at the same gate replaces the older ones.
			if e.Mode == "SUPERSEDED" {
				for _, o := range s.st.Executions {
					if o == e || o.Pipeline != e.Pipeline || o.HeldAt != stageName {
						continue
					}
					old := o
					if o.Started.After(e.Started) {
						old = e
					}
					old.Status, old.Updated = "Superseded", time.Now()
					s.notify()
				}
			}
		}
		s.mu.Unlock()
		if s.stopping(e) {
			return errStopped
		}
		select {
		case <-s.quit:
			return errStopped
		case <-wake:
		case <-time.After(poll):
		}
	}
}
