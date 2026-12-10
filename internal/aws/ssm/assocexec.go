package ssm

import (
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// assocExec is one run of an association: its status and the instances it ran on.
type assocExec struct {
	ID      string
	Version int
	Created time.Time
	Status  string
	Targets []string
}

// finish records the end of a run and sets the association's status from it. Lock held.
func (a *Association) finish(status string, ids []string) {
	now := time.Now().UTC()
	a.Status, a.LastRun = status, &now
	a.Execs = append(a.Execs, &assocExec{ID: core.UUID(), Version: a.Version, Created: now, Status: status, Targets: ids})
}

type assocFilter struct{ Key, Value, Type string }

func (e *assocExec) match(f assocFilter) bool {
	switch f.Key {
	case "ExecutionId":
		return e.ID == f.Value
	case "Status":
		return e.Status == f.Value
	case "CreatedTime":
		t, err := time.Parse(time.RFC3339, f.Value)
		if err != nil {
			return false
		}
		if f.Type == "LESS_THAN" {
			return e.Created.Before(t)
		}
		return e.Created.After(t)
	}
	return true
}

func (s *Service) describeAssociationExecutions(c *core.Ctx, in *struct {
	AssociationId string
	Filters       []assocFilter
	MaxResults    int
	NextToken     string
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, err := s.assocOf(c, in.AssociationId, "", "")
	if err != nil {
		return nil, err
	}
	var list []*assocExec
	for _, e := range slices.Backward(a.Execs) { // newest first
		if !slices.ContainsFunc(in.Filters, func(f assocFilter) bool { return !e.match(f) }) {
			list = append(list, e)
		}
	}
	start, end, next, err := page(len(list), in.NextToken, in.MaxResults, 50)
	if err != nil {
		return nil, core.Errorf(400, "InvalidNextToken", "")
	}
	out := []any{}
	for _, e := range list[start:end] {
		out = append(out, map[string]any{"AssociationId": a.ID, "AssociationVersion": strconv.Itoa(e.Version), "ExecutionId": e.ID, "Status": e.Status,
			"DetailedStatus": e.Status, "CreatedTime": core.Unix(e.Created), "LastExecutionDate": core.Unix(e.Created),
			"ResourceCountByStatus": fmt.Sprintf("{%s}", countByStatus(e))})
	}
	return map[string]any{"AssociationExecutions": out, "NextToken": next}, nil
}

func countByStatus(e *assocExec) string {
	if len(e.Targets) == 0 {
		return ""
	}
	return fmt.Sprintf("%s=%d", e.Status, len(e.Targets))
}

func (s *Service) describeAssociationExecutionTargets(c *core.Ctx, in *struct {
	AssociationId, ExecutionId string
	Filters                    []struct{ Key, Value string }
	MaxResults                 int
	NextToken                  string
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, err := s.assocOf(c, in.AssociationId, "", "")
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(a.Execs, func(e *assocExec) bool { return e.ID == in.ExecutionId })
	if i < 0 {
		return nil, core.Errorf(400, "AssociationExecutionDoesNotExist", "Association execution %s does not exist.", in.ExecutionId)
	}
	e := a.Execs[i]
	out := []any{}
	for _, id := range e.Targets {
		out = append(out, map[string]any{"AssociationId": a.ID, "AssociationVersion": strconv.Itoa(e.Version), "ExecutionId": e.ID, "ResourceId": id,
			"ResourceType": "ManagedInstance", "Status": e.Status, "DetailedStatus": e.Status, "LastExecutionDate": core.Unix(e.Created)})
	}
	return map[string]any{"AssociationExecutionTargets": out}, nil
}

func (s *Service) listAssociationVersions(c *core.Ctx, in *struct {
	AssociationId, NextToken string
	MaxResults               int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, err := s.assocOf(c, in.AssociationId, "", "")
	if err != nil {
		return nil, err
	}
	all := append(slices.Clone(a.Hist), a)
	slices.Reverse(all) // newest first
	start, end, next, err := page(len(all), in.NextToken, in.MaxResults, 50)
	if err != nil {
		return nil, err
	}
	out := []any{}
	for _, v := range all[start:end] {
		m := v.out(false)
		for _, k := range []string{"Overview", "Date", "LastUpdateAssociationDate", "LastExecutionDate", "LastSuccessfulExecutionDate", "Status", "InstanceId"} {
			delete(m, k)
		}
		m["CreatedDate"] = core.Time(v.Updated)
		m["CalendarNames"] = []string{}
		out = append(out, m)
	}
	return map[string]any{"AssociationVersions": out, "NextToken": next}, nil
}

func (s *Service) startAssociationsOnce(c *core.Ctx, in *struct{ AssociationIds []string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, id := range in.AssociationIds {
		a, err := s.assocOf(c, id, "", "")
		if err != nil {
			return nil, core.Errorf(400, "AssociationDoesNotExist", "Association id %s does not exist", id)
		}
		if d := s.document(c, a.Name); d != nil {
			s.applyAssociation(c, a, d)
		}
	}
	return map[string]any{}, nil
}

// createAssociationBatch makes each entry on its own: one that fails is listed under Failed.
func (s *Service) createAssociationBatch(c *core.Ctx, in *struct{ Entries []assocIn }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ok, bad := []any{}, []any{}
	for _, e := range in.Entries { // a missing document refuses the whole call
		if !docNameRe.MatchString(e.Name) {
			return nil, validation("Invalid document name: %s", e.Name)
		}
		if s.document(c, e.Name) == nil {
			return nil, core.Errorf(400, "InvalidDocument", "Document does not exist: %s", e.Name)
		}
	}
	for _, e := range in.Entries {
		a, err := s.newAssociation(c, &e)
		if err != nil {
			entry := map[string]any{"Name": e.Name}
			if e.AssociationName != "" {
				entry["AssociationName"] = e.AssociationName
			}
			if len(e.Targets) > 0 {
				entry["Targets"] = e.Targets
			}
			bad = append(bad, map[string]any{"Entry": entry, "Message": core.AsError(err).Msg, "Fault": "Client"})
			continue
		}
		ok = append(ok, a.out(true))
	}
	return map[string]any{"Successful": ok, "Failed": bad}, nil
}

// effectiveAssociations lists the associations that name an instance. Their status is not kept per instance.
func (s *Service) describeEffectiveInstanceAssociations(c *core.Ctx, in *struct {
	InstanceId, NextToken string
	MaxResults            int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []any{}
	for _, k := range core.SortedKeys(s.st.Assocs) {
		a := s.st.Assocs[k]
		if a.Account != c.Account || a.Region != c.Region || a.InstanceID != in.InstanceId && !slices.ContainsFunc(a.Targets, func(t target) bool { return t.Key == "InstanceIds" && slices.Contains(t.Values, in.InstanceId) }) {
			continue
		}
		m := map[string]any{"AssociationId": a.ID, "InstanceId": in.InstanceId, "AssociationVersion": strconv.Itoa(a.Version)}
		if d := s.document(c, a.Name); d != nil {
			if v := d.version(a.DocumentVersion, ""); v != nil {
				m["Content"] = v.Content
			}
		}
		out = append(out, m)
	}
	return map[string]any{"Associations": out}, nil
}

func (s *Service) describeInstanceAssociationsStatus(c *core.Ctx, in *struct {
	InstanceId, NextToken string
	MaxResults            int
}) (any, error) {
	return map[string]any{"InstanceAssociationStatusInfos": []any{}}, nil
}

// updateAssociationStatus: an instance reports on an association only through its agent, which pogi has not got.
func (s *Service) updateAssociationStatus(c *core.Ctx, in *struct{ Name, InstanceId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.assocOf(c, "", in.Name, in.InstanceId); err != nil {
		return nil, core.Errorf(400, "AssociationDoesNotExist", "")
	}
	return nil, core.Errorf(400, "InvalidInstanceId", "")
}
