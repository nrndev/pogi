package ssm

import (
	"crypto/rand"
	"encoding/base32"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// Session Manager needs the agent in an instance; pogi has none, so no node is ever connected and no session exists.

var nodeIDRe = regexp.MustCompile(`^(i|mi)-[0-9a-f]{8,17}$`)

func (s *Service) startSession(c *core.Ctx, in *struct{ Target string }) (any, error) {
	return nil, core.Errorf(400, "TargetNotConnected", "%s is not connected.", in.Target)
}

func (s *Service) getConnectionStatus(c *core.Ctx, in *struct{ Target string }) (any, error) {
	if !nodeIDRe.MatchString(in.Target) {
		return nil, validation("Invalid target ID format")
	}
	return map[string]any{"Target": in.Target, "Status": "notconnected"}, nil
}

func (s *Service) describeSessions(c *core.Ctx, in *struct{ State string }) (any, error) {
	return map[string]any{"Sessions": []any{}}, nil
}

func (s *Service) noSession(c *core.Ctx, in *struct{ SessionId string }) (any, error) {
	return nil, validation("Session is not in a valid state")
}

// ---- hybrid activations ----

// activation lets a machine outside AWS register as a managed node. pogi keeps the record; no machine registers.
type activation struct {
	ID, Code, Description, DefaultName, Role string
	Limit                                    int
	Created, Expires                         time.Time
	Tags                                     map[string]string
}

func (s *Service) createActivation(c *core.Ctx, in *struct {
	IamRole, Description, DefaultInstanceName string
	RegistrationLimit                         int
	ExpirationDate                            float64
	Tags                                      []tag
}) (any, error) {
	trust := ""
	if r, ok := s.hub.Service("iam").(roleTrust); ok {
		trust, _, _ = r.RoleTrust(c.Account, in.IamRole)
	}
	if !strings.Contains(trust, "ssm.amazonaws.com") {
		return nil, validation("Nonexistent role or missing ssm service principal in trust policy: %s", core.GlobalARN("iam", "", c.Account, "role/"+in.IamRole))
	}
	if in.ExpirationDate > 0 {
		if d := time.Until(time.Unix(int64(in.ExpirationDate), 0)); d <= 0 || d > 30*24*time.Hour {
			return nil, validation("expirationDate must be greater than now and lesser than 30 days.")
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	b := make([]byte, 15)
	rand.Read(b)
	now := time.Now().UTC()
	a := &activation{ID: core.UUID(), Code: base32.StdEncoding.EncodeToString(b)[:20], Description: in.Description, DefaultName: in.DefaultInstanceName, Role: in.IamRole,
		Limit: max(in.RegistrationLimit, 1), Created: now, Expires: now.Add(24 * time.Hour), Tags: map[string]string{}}
	if in.ExpirationDate > 0 {
		a.Expires = time.Unix(int64(in.ExpirationDate), 0).UTC()
	}
	for _, t := range in.Tags {
		a.Tags[t.Key] = t.Value
	}
	s.st.Activations[key(c.Account, c.Region, a.ID)] = a
	return map[string]any{"ActivationId": a.ID, "ActivationCode": a.Code}, nil
}

func (s *Service) deleteActivation(c *core.Ctx, in *struct{ ActivationId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := key(c.Account, c.Region, in.ActivationId)
	if s.st.Activations[k] == nil {
		return nil, core.Errorf(400, "InvalidActivation", "")
	}
	delete(s.st.Activations, k)
	return map[string]any{}, nil
}

func (s *Service) describeActivations(c *core.Ctx, in *struct {
	Filters []struct {
		FilterKey    string
		FilterValues []string
	}
	NextToken  string
	MaxResults int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []any
	for _, k := range core.SortedKeys(s.st.Activations) {
		a := s.st.Activations[k]
		if !strings.HasPrefix(k, c.Account+"/"+c.Region+"/") {
			continue
		}
		ok := true
		for _, f := range in.Filters {
			v := map[string]string{"ActivationIds": a.ID, "DefaultInstanceName": a.DefaultName, "IamRole": a.Role}[f.FilterKey]
			ok = ok && slices.Contains(f.FilterValues, v)
		}
		if ok {
			m := map[string]any{"ActivationId": a.ID, "IamRole": a.Role, "RegistrationLimit": a.Limit, "RegistrationsCount": 0, "ExpirationDate": core.Unix(a.Expires),
				"Expired": time.Now().After(a.Expires), "CreatedDate": core.Unix(a.Created)}
			if a.Description != "" {
				m["Description"] = a.Description
			}
			if a.DefaultName != "" {
				m["DefaultInstanceName"] = a.DefaultName
			}
			out = append(out, m)
		}
	}
	start, end, next, err := page(len(out), in.NextToken, in.MaxResults, 50)
	if err != nil {
		return nil, err
	}
	return map[string]any{"ActivationList": orList(out[start:end]), "NextToken": next}, nil
}

// no machine ever registers with an activation, so none can be deregistered or given another role.
func (s *Service) noManagedInstance(c *core.Ctx, in *struct{ InstanceId string }) (any, error) {
	return nil, core.Errorf(400, "InvalidInstanceId", "")
}

// ---- change calendars ----

func (s *Service) getCalendarState(c *core.Ctx, in *struct {
	CalendarNames []string
	AtTime        string
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	at := time.Now().UTC()
	if in.AtTime != "" {
		t, err := time.Parse(time.RFC3339, in.AtTime)
		if err != nil {
			return nil, validation("AtTime must be an ISO 8601 date and time.")
		}
		at = t.UTC()
	}
	closed := false
	var next time.Time
	for _, n := range in.CalendarNames {
		d := s.document(c, n)
		if d == nil {
			return nil, core.Errorf(400, "InvalidDocument", "The specified Change Calendar Document '%s' does not exist.", n)
		}
		if d.Type != "ChangeCalendar" {
			return nil, core.Errorf(400, "InvalidDocumentType", "A document exists with the name '%s', but it is not of type 'ChangeCalendar'.", n)
		}
		isClosed, nt := calendarState(d.Versions[len(d.Versions)-1].Content, at)
		closed = closed || isClosed
		if !nt.IsZero() && (next.IsZero() || nt.Before(next)) {
			next = nt
		}
	}
	out := map[string]any{"State": map[bool]string{true: "CLOSED", false: "OPEN"}[closed], "AtTime": at.Format(time.RFC3339)}
	if !next.IsZero() {
		out["NextTransitionTime"] = next.Format(time.RFC3339)
	}
	return out, nil
}

// calendarState reads an iCalendar change calendar: closed at the time, and when that next changes. An event
// runs from DTSTART (included) to DTEND (not included), in UTC. Repeat rules are not read.
func calendarState(text string, at time.Time) (bool, time.Time) {
	type span struct{ from, to time.Time }
	var events []span
	var cur *span
	for _, line := range strings.Split(strings.ReplaceAll(text, "\r", ""), "\n") {
		k, v, _ := strings.Cut(strings.TrimSpace(line), ":")
		switch k = strings.ToUpper(k); {
		case k == "BEGIN" && v == "VEVENT":
			cur = &span{}
		case k == "END" && v == "VEVENT" && cur != nil:
			events = append(events, *cur)
			cur = nil
		case cur != nil && strings.HasPrefix(k, "DTSTART"):
			cur.from, _ = time.Parse("20060102T150405Z", v)
		case cur != nil && strings.HasPrefix(k, "DTEND"):
			cur.to, _ = time.Parse("20060102T150405Z", v)
		}
	}
	defaultClosed := strings.Contains(text, "X-CALENDAR-TYPE:DEFAULT_CLOSED")
	closedAt := func(t time.Time) bool {
		in := false
		for _, e := range events {
			in = in || (!t.Before(e.from) && t.Before(e.to))
		}
		return in != defaultClosed
	}
	now := closedAt(at)
	var next time.Time
	for _, e := range events {
		for _, b := range []time.Time{e.from, e.to} {
			if b.After(at) && closedAt(b) != now && (next.IsZero() || b.Before(next)) {
				next = b
			}
		}
	}
	return now, next
}
