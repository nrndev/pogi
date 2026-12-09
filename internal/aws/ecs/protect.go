package ecs

import (
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// Task protection: a protected task of a service is not stopped by scale-in
// or by a deployment. state.Protect holds the expiry of each protected task
// by its ARN; a zero time never expires.

const defaultProtectionMinutes = 120

// protected says whether the task is protected at now.
func (s *Service) protected(arn string, now time.Time) bool {
	exp, ok := s.st.Protect[arn]
	return ok && (exp.IsZero() || now.Before(exp))
}

type protectedTask struct {
	TaskArn           string     `json:"taskArn"`
	ProtectionEnabled bool       `json:"protectionEnabled"`
	ExpirationDate    *core.Time `json:"expirationDate,omitempty"`
}

// protection serves UpdateTaskProtection (set) and GetTaskProtection.
func (s *Service) protection(c *core.Ctx, in *struct {
	Cluster           string
	Tasks             []string
	ProtectionEnabled bool
	ExpiresInMinutes  *int
}) (any, error) {
	update := c.Op == "UpdateTaskProtection"
	if len(in.Tasks) == 0 {
		return nil, invalid("Tasks cannot be empty.")
	}
	if len(in.Tasks) > 100 {
		return nil, invalid("Tasks can have at most 100 items.")
	}
	if update && in.ExpiresInMinutes != nil {
		switch m := *in.ExpiresInMinutes; {
		case m < 1:
			return nil, invalid("expiresInMinutes must be at least 1")
		case m > 2880:
			return nil, invalid("expiresInMinutes must be at most 2880")
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cl, err := s.cluster(c, in.Cluster)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	out := struct {
		ProtectedTasks []protectedTask `json:"protectedTasks"`
		Failures       []failure       `json:"failures"`
	}{[]protectedTask{}, []failure{}}
	for _, ref := range in.Tasks {
		if home := clusterOf(ref); home != "" && home != cl.ClusterName {
			return nil, invalid("Invalid identifier: cluster identifiers mismatch")
		}
	}
	for _, ref := range in.Tasks {
		t := s.st.Tasks[key(c.Account, c.Region, last(ref))]
		switch {
		case t == nil || t.ClusterArn != cl.ClusterArn || t.LastStatus == "STOPPED":
			out.Failures = append(out.Failures, failure{Arn: ref, Reason: "MISSING"})
			continue
		case !strings.HasPrefix(t.Group, "service:"): // only tasks a service started can be protected
			out.Failures = append(out.Failures, failure{Arn: t.TaskArn, Reason: "TASK_NOT_VALID", Detail: "Task protection is only supported for tasks of a service."})
			continue
		}
		if update {
			if in.ProtectionEnabled {
				s.st.Protect[t.TaskArn] = now.Add(time.Duration(cmpMinutes(in.ExpiresInMinutes)) * time.Minute)
			} else {
				delete(s.st.Protect, t.TaskArn)
			}
		}
		p := protectedTask{TaskArn: t.TaskArn, ProtectionEnabled: s.protected(t.TaskArn, now)}
		if p.ProtectionEnabled {
			if exp := s.st.Protect[t.TaskArn]; !exp.IsZero() {
				e := core.Time(exp)
				p.ExpirationDate = &e
			}
		}
		out.ProtectedTasks = append(out.ProtectedTasks, p)
	}
	return snap(out), nil
}

func cmpMinutes(m *int) int {
	if m == nil {
		return defaultProtectionMinutes
	}
	return *m
}
