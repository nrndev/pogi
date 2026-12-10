package ssm

import (
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/aws/events"
	"github.com/nrndev/pogi/internal/core"
)

// Maintenance windows: the windows, their targets and tasks. pogi keeps them and answers like AWS, but it
// never opens a window, so no window execution ever exists.

// Window is a maintenance window with its targets and tasks.
type Window struct {
	ID                string            `json:"id"`
	Account           string            `json:"account"`
	Region            string            `json:"region"`
	Name              string            `json:"name"`
	Description       string            `json:"description,omitempty"`
	Schedule          string            `json:"schedule"`
	Timezone          string            `json:"timezone,omitempty"`
	Offset            *int              `json:"offset,omitempty"`
	StartDate         string            `json:"startDate,omitempty"`
	EndDate           string            `json:"endDate,omitempty"`
	Duration          int               `json:"duration"`
	Cutoff            int               `json:"cutoff"`
	AllowUnassociated bool              `json:"allowUnassociated"`
	Enabled           bool              `json:"enabled"`
	Created           time.Time         `json:"created"`
	Modified          time.Time         `json:"modified"`
	Token             string            `json:"token,omitempty"`
	Targets           []*WindowTarget   `json:"targets,omitempty"`
	Tasks             []*WindowTask     `json:"tasks,omitempty"`
	Tags              map[string]string `json:"tags,omitempty"`
}

// WindowTarget is a target registered with a window.
type WindowTarget struct {
	ID           string   `json:"id"`
	Name         string   `json:"name,omitempty"`
	Description  string   `json:"description,omitempty"`
	ResourceType string   `json:"resourceType"`
	Targets      []target `json:"targets"`
	Owner        string   `json:"owner,omitempty"`
	Token        string   `json:"token,omitempty"`
}

// WindowTask is a task registered with a window. Fields holds the request's members as sent.
type WindowTask struct {
	ID     string         `json:"id"`
	Token  string         `json:"token,omitempty"`
	Fields map[string]any `json:"fields"`
}

const windowRole = "AWSServiceRoleForAmazonSSM"

func errNoWindow(id string) error {
	return core.Errorf(400, "DoesNotExistException", "Maintenance window %s does not exist", id)
}

func errNoWindowRecord() error {
	return core.Errorf(400, "DoesNotExistException", "Resource does not exist in the data store.")
}

func (s *Service) window(c *core.Ctx, id string) (*Window, error) {
	if w := s.st.Windows[key(c.Account, c.Region, id)]; w != nil {
		return w, nil
	}
	return nil, errNoWindow(id)
}

// nextTime is the next run of the window's schedule after t, or zero.
func (w *Window) nextTime(t time.Time) time.Time {
	sch, err := events.ParseSchedule(w.Schedule)
	if err != nil {
		return time.Time{}
	}
	return sch.Next(t.UTC())
}

const isoMs = "2006-01-02T15:04:05.000Z"

// ident is the member set both GetMaintenanceWindow-like answers share.
func (w *Window) ident() map[string]any {
	m := map[string]any{"WindowId": w.ID, "Name": w.Name, "Schedule": w.Schedule, "Duration": w.Duration, "Cutoff": w.Cutoff, "Enabled": w.Enabled}
	for k, v := range map[string]string{"Description": w.Description, "ScheduleTimezone": w.Timezone, "StartDate": w.StartDate, "EndDate": w.EndDate} {
		if v != "" {
			m[k] = v
		}
	}
	if w.Offset != nil {
		m["ScheduleOffset"] = *w.Offset
	}
	return m
}

func (w *Window) describe() map[string]any {
	m := w.ident()
	if n := w.nextTime(time.Now()); !n.IsZero() && w.Enabled {
		m["NextExecutionTime"] = n.Format(isoMs)
		if strings.HasPrefix(w.Schedule, "cron(") { // a cron time is on the minute, shown without seconds
			m["NextExecutionTime"] = n.Format("2006-01-02T15:04Z")
		}
	}
	return m
}

func checkCutoff(duration, cutoff int) error {
	if cutoff >= duration {
		return validation("Cutoff was %d but must be smaller than %d (Duration  - 1 )", cutoff, duration-1)
	}
	return nil
}

func checkSchedule(expr string) error {
	if _, err := events.ParseSchedule(expr); err != nil {
		return validation("Schedule expression %s is not valid.", expr)
	}
	return nil
}

func (s *Service) createMaintenanceWindow(c *core.Ctx, in *struct {
	Name, Description, StartDate, EndDate, Schedule, ScheduleTimezone, ClientToken string
	ScheduleOffset                                                                 *int
	Duration, Cutoff                                                               int
	AllowUnassociatedTargets                                                       bool
	Tags                                                                           []tag
}) (any, error) {
	if err := checkCutoff(in.Duration, in.Cutoff); err != nil {
		return nil, err
	}
	if err := checkSchedule(in.Schedule); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if in.ClientToken != "" {
		for _, w := range s.st.Windows {
			if w.Account == c.Account && w.Region == c.Region && w.Token == in.ClientToken {
				if w.Name != in.Name {
					return nil, core.Errorf(400, "IdempotentParameterMismatch", "")
				}
				return map[string]any{"WindowId": w.ID}, nil
			}
		}
	}
	now := time.Now().UTC()
	w := &Window{ID: "mw-" + core.RandHex(9)[:17], Account: c.Account, Region: c.Region, Name: in.Name, Description: in.Description,
		Schedule: in.Schedule, Timezone: in.ScheduleTimezone, Offset: in.ScheduleOffset, StartDate: in.StartDate, EndDate: in.EndDate,
		Duration: in.Duration, Cutoff: in.Cutoff, AllowUnassociated: in.AllowUnassociatedTargets, Enabled: true, Created: now, Modified: now,
		Token: in.ClientToken, Tags: tagMap(in.Tags)}
	s.st.Windows[key(c.Account, c.Region, w.ID)] = w
	return map[string]any{"WindowId": w.ID}, nil
}

func tagMap(ts []tag) map[string]string {
	if len(ts) == 0 {
		return nil
	}
	m := make(map[string]string, len(ts))
	for _, t := range ts {
		m[t.Key] = t.Value
	}
	return m
}

func (s *Service) getMaintenanceWindow(c *core.Ctx, in *struct{ WindowId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	w, err := s.window(c, in.WindowId)
	if err != nil {
		return nil, err
	}
	m := w.describe()
	m["AllowUnassociatedTargets"] = w.AllowUnassociated
	m["CreatedDate"], m["ModifiedDate"] = core.Time(w.Created), core.Time(w.Modified)
	return m, nil
}

func (s *Service) updateMaintenanceWindow(c *core.Ctx, in *struct {
	WindowId                                                          string
	Name, Description, StartDate, EndDate, Schedule, ScheduleTimezone *string
	ScheduleOffset, Duration, Cutoff                                  *int
	AllowUnassociatedTargets, Enabled, Replace                        *bool
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	w, err := s.window(c, in.WindowId)
	if err != nil {
		return nil, err
	}
	n := *w
	if in.Replace != nil && *in.Replace { // Replace sets the members the request leaves out back to their defaults
		n.Description, n.StartDate, n.EndDate, n.Timezone, n.Offset = "", "", "", "", nil
	}
	for p, v := range map[*string]*string{&n.Name: in.Name, &n.Description: in.Description, &n.StartDate: in.StartDate,
		&n.EndDate: in.EndDate, &n.Schedule: in.Schedule, &n.Timezone: in.ScheduleTimezone} {
		if v != nil {
			*p = *v
		}
	}
	if in.ScheduleOffset != nil {
		n.Offset = in.ScheduleOffset
	}
	if in.Duration != nil {
		n.Duration = *in.Duration
	}
	if in.Cutoff != nil {
		n.Cutoff = *in.Cutoff
	}
	if in.AllowUnassociatedTargets != nil {
		n.AllowUnassociated = *in.AllowUnassociatedTargets
	}
	if in.Enabled != nil {
		n.Enabled = *in.Enabled
	}
	if err := checkCutoff(n.Duration, n.Cutoff); err != nil {
		return nil, err
	}
	if err := checkSchedule(n.Schedule); err != nil {
		return nil, err
	}
	n.Modified = time.Now().UTC()
	*w = n
	m := w.ident()
	m["AllowUnassociatedTargets"] = w.AllowUnassociated
	return m, nil
}

func (s *Service) deleteMaintenanceWindow(c *core.Ctx, in *struct{ WindowId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	// AWS answers success for a window that is already gone.
	delete(s.st.Windows, key(c.Account, c.Region, in.WindowId))
	return map[string]any{"WindowId": in.WindowId}, nil
}

func (s *Service) windows(c *core.Ctx) []*Window {
	var out []*Window
	for _, w := range s.st.Windows {
		if w.Account == c.Account && w.Region == c.Region {
			out = append(out, w)
		}
	}
	slices.SortFunc(out, func(a, b *Window) int { return strings.Compare(a.ID, b.ID) })
	return out
}

func (s *Service) describeMaintenanceWindows(c *core.Ctx, in *struct {
	Filters    []stringFilter
	MaxResults int
	NextToken  string
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var ids []map[string]any
	for _, w := range s.windows(c) {
		ok := true
		for _, f := range in.Filters {
			switch f.Key {
			case "Name":
				ok = ok && slices.Contains(f.Values, w.Name)
			case "Enabled":
				ok = ok && slices.Contains(f.Values, strconv.FormatBool(w.Enabled))
			default:
				return nil, validation("Filter key %s is not valid. Valid keys are: Name, Enabled.", f.Key)
			}
		}
		if ok {
			ids = append(ids, w.describe())
		}
	}
	a, b, next, err := windowPage(len(ids), in.NextToken, in.MaxResults, 10)
	if err != nil {
		return nil, err
	}
	out := map[string]any{"WindowIdentities": orEmpty(ids[a:b])}
	if next != "" {
		out["NextToken"] = next
	}
	return out, nil
}

func orEmpty[T any](v []T) []T {
	if v == nil {
		return []T{}
	}
	return v
}

// matchTargets reports whether a registered target list shares a key and a value with the wanted one.
func matchTargets(have, want []target) bool {
	for _, h := range have {
		for _, w := range want {
			if h.Key == w.Key && slices.ContainsFunc(w.Values, func(v string) bool { return slices.Contains(h.Values, v) }) {
				return true
			}
		}
	}
	return false
}

func checkTargetKeys(ts []target) error {
	for _, t := range ts {
		if t.Key != "InstanceIds" && t.Key != "tag-key" && !strings.HasPrefix(t.Key, "tag:") {
			return validation("%s is not an known target key. Keys can one of the following: InstanceIds, tag-key, or tag:<tag-key>", t.Key)
		}
	}
	return nil
}

func (s *Service) describeMaintenanceWindowsForTarget(c *core.Ctx, in *struct {
	Targets      []target
	ResourceType string
	MaxResults   int
	NextToken    string
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var ids []map[string]any
	for _, w := range s.windows(c) {
		if slices.ContainsFunc(w.Targets, func(t *WindowTarget) bool {
			return t.ResourceType == in.ResourceType && matchTargets(t.Targets, in.Targets)
		}) {
			ids = append(ids, map[string]any{"WindowId": w.ID, "Name": w.Name})
		}
	}
	a, b, next, err := page(len(ids), in.NextToken, in.MaxResults, 10)
	if err != nil {
		return nil, err
	}
	out := map[string]any{"WindowIdentities": orEmpty(ids[a:b])}
	if next != "" {
		out["NextToken"] = next
	}
	return out, nil
}

// scheduleHorizon is how many future runs DescribeMaintenanceWindowSchedule can list.
const scheduleHorizon = 50

func (s *Service) describeMaintenanceWindowSchedule(c *core.Ctx, in *struct {
	WindowId, ResourceType, NextToken string
	Targets                           []target
	Filters                           []stringFilter
	MaxResults                        int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := checkTargetKeys(in.Targets); err != nil {
		return nil, err
	}
	var ws []*Window
	if in.WindowId != "" {
		w, err := s.window(c, in.WindowId)
		if err != nil {
			return nil, err
		}
		ws = append(ws, w)
	} else if len(in.Targets) > 0 {
		for _, w := range s.windows(c) {
			if slices.ContainsFunc(w.Targets, func(t *WindowTarget) bool { return matchTargets(t.Targets, in.Targets) }) {
				ws = append(ws, w)
			}
		}
	}
	var runs []map[string]any
	for _, w := range ws {
		t := time.Now()
		for i := 0; i < scheduleHorizon; i++ {
			if t = w.nextTime(t); t.IsZero() {
				break
			}
			runs = append(runs, map[string]any{"WindowId": w.ID, "Name": w.Name, "ExecutionTime": t.Format("2006-01-02T15:04Z")})
		}
	}
	a, b, next, err := page(len(runs), in.NextToken, in.MaxResults, 50)
	if err != nil {
		return nil, err
	}
	out := map[string]any{"ScheduledWindowExecutions": orEmpty(runs[a:b])}
	if next != "" {
		out["NextToken"] = next
	}
	return out, nil
}

// ---- targets ----

func (s *Service) target(c *core.Ctx, windowID, id string) (*Window, *WindowTarget, error) {
	w, err := s.window(c, windowID)
	if err != nil {
		return nil, nil, err
	}
	if i := slices.IndexFunc(w.Targets, func(t *WindowTarget) bool { return t.ID == id }); i >= 0 {
		return w, w.Targets[i], nil
	}
	return nil, nil, core.Errorf(400, "DoesNotExistException", "Maintenance window target %s does not exist", id)
}

func (t *WindowTarget) out(windowID string) map[string]any {
	m := map[string]any{"WindowId": windowID, "WindowTargetId": t.ID, "ResourceType": t.ResourceType, "Targets": orEmpty(t.Targets)}
	for k, v := range map[string]string{"Name": t.Name, "Description": t.Description, "OwnerInformation": t.Owner} {
		if v != "" {
			m[k] = v
		}
	}
	return m
}

func (s *Service) registerTargetWithMaintenanceWindow(c *core.Ctx, in *struct {
	WindowId, ResourceType, OwnerInformation, Name, Description, ClientToken string
	Targets                                                                  []target
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	w, err := s.window(c, in.WindowId)
	if err != nil {
		return nil, err
	}
	if in.ClientToken != "" {
		for _, t := range w.Targets {
			if t.Token == in.ClientToken {
				if t.Name != in.Name {
					return nil, core.Errorf(400, "IdempotentParameterMismatch", "")
				}
				return map[string]any{"WindowTargetId": t.ID}, nil
			}
		}
	}
	t := &WindowTarget{ID: core.UUID(), Name: in.Name, Description: in.Description, ResourceType: in.ResourceType, Targets: in.Targets,
		Owner: in.OwnerInformation, Token: in.ClientToken}
	w.Targets = append(w.Targets, t)
	return map[string]any{"WindowTargetId": t.ID}, nil
}

func (s *Service) describeMaintenanceWindowTargets(c *core.Ctx, in *struct {
	WindowId, NextToken string
	Filters             []stringFilter
	MaxResults          int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	w, err := s.window(c, in.WindowId)
	if err != nil {
		return nil, err
	}
	var out []map[string]any
	for _, t := range w.Targets {
		ok := true
		for _, f := range in.Filters {
			switch f.Key {
			case "Type":
				ok = ok && slices.Contains(f.Values, t.ResourceType)
			case "WindowTargetId":
				ok = ok && slices.Contains(f.Values, t.ID)
			case "OwnerInformation":
				ok = ok && slices.Contains(f.Values, t.Owner)
			}
		}
		if ok {
			out = append(out, t.out(w.ID))
		}
	}
	a, b, next, err := page(len(out), in.NextToken, in.MaxResults, 50)
	if err != nil {
		return nil, err
	}
	res := map[string]any{"Targets": orEmpty(out[a:b])}
	if next != "" {
		res["NextToken"] = next
	}
	return res, nil
}

func (s *Service) updateMaintenanceWindowTarget(c *core.Ctx, in *struct {
	WindowId, WindowTargetId string
	Targets                  []target
	OwnerInformation         *string
	Name, Description        *string
	Replace                  bool
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	w, t, err := s.target(c, in.WindowId, in.WindowTargetId)
	if err != nil {
		return nil, err
	}
	if in.Replace {
		t.Targets, t.Owner, t.Name, t.Description = nil, "", "", ""
	}
	if in.Targets != nil {
		t.Targets = in.Targets
	}
	for p, v := range map[*string]*string{&t.Owner: in.OwnerInformation, &t.Name: in.Name, &t.Description: in.Description} {
		if v != nil {
			*p = *v
		}
	}
	m := t.out(w.ID)
	delete(m, "ResourceType")
	return m, nil
}

func (s *Service) deregisterTargetFromMaintenanceWindow(c *core.Ctx, in *struct {
	WindowId, WindowTargetId string
	Safe                     bool
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.window(c, in.WindowId); err != nil {
		return nil, err
	}
	w, t, err := s.target(c, in.WindowId, in.WindowTargetId)
	if err != nil { // AWS answers success for a target that is already gone
		return map[string]any{"WindowId": in.WindowId, "WindowTargetId": in.WindowTargetId}, nil
	}
	if in.Safe {
		for _, k := range w.Tasks {
			if slices.ContainsFunc(taskTargets(k), func(x target) bool { return slices.Contains(x.Values, t.ID) }) {
				return nil, core.Errorf(400, "TargetInUseException", "This Target cannot be deregistered because it is still referenced in Task: %s", k.ID)
			}
		}
	}
	w.Targets = slices.DeleteFunc(w.Targets, func(x *WindowTarget) bool { return x == t })
	return map[string]any{"WindowId": w.ID, "WindowTargetId": t.ID}, nil
}

// ---- tasks ----

func taskTargets(k *WindowTask) []target {
	var out []target
	list, _ := k.Fields["Targets"].([]any)
	for _, e := range list {
		m, _ := e.(map[string]any)
		t := target{Key: str(m["Key"])}
		vs, _ := m["Values"].([]any)
		for _, v := range vs {
			t.Values = append(t.Values, str(v))
		}
		out = append(out, t)
	}
	return out
}

func str(v any) string { s, _ := v.(string); return s }

func (s *Service) task(c *core.Ctx, windowID, id string) (*Window, *WindowTask, error) {
	w, err := s.window(c, windowID)
	if err != nil {
		return nil, nil, err
	}
	if i := slices.IndexFunc(w.Tasks, func(t *WindowTask) bool { return t.ID == id }); i >= 0 {
		return w, w.Tasks[i], nil
	}
	return nil, nil, core.Errorf(400, "DoesNotExistException", "Maintenance window task %s does not exist", id)
}

// taskMembers are the members of a task that the answers copy from the request.
var taskMembers = []string{"Targets", "TaskArn", "ServiceRoleArn", "Priority", "MaxConcurrency", "MaxErrors", "LoggingInfo", "Name", "Description", "CutoffBehavior", "AlarmConfiguration"}

// out is a task as the Get and Update calls show it; Describe shows Type for TaskType and no invocation parameters.
func (k *WindowTask) out(w *Window, update bool) map[string]any {
	m := map[string]any{"WindowId": w.ID, "WindowTaskId": k.ID, "TaskParameters": map[string]any{}}
	for _, n := range taskMembers {
		if v, ok := k.Fields[n]; ok {
			m[n] = v
		}
	}
	if _, ok := m["ServiceRoleArn"]; !ok {
		m["ServiceRoleArn"] = core.GlobalARN("iam", "", w.Account, "role/aws-service-role/ssm.amazonaws.com/"+windowRole)
	}
	for _, n := range []string{"MaxConcurrency", "MaxErrors"} { // AWS shows 1 when the task names none
		if _, ok := m[n]; !ok {
			m[n] = "1"
		}
	}
	if v, ok := k.Fields["TaskParameters"]; ok {
		m["TaskParameters"] = v
	}
	if v, ok := k.Fields["TaskInvocationParameters"]; ok {
		m["TaskInvocationParameters"] = v
	}
	if !update {
		m["TaskType"] = k.Fields["TaskType"]
	}
	return m
}

func (s *Service) registerTaskWithMaintenanceWindow(c *core.Ctx, in *map[string]any) (any, error) {
	f := *in
	s.mu.Lock()
	defer s.mu.Unlock()
	w, err := s.window(c, str(f["WindowId"]))
	if err != nil {
		return nil, err
	}
	token := str(f["ClientToken"])
	if token != "" {
		for _, k := range w.Tasks {
			if k.Token == token {
				if str(k.Fields["TaskArn"]) != str(f["TaskArn"]) {
					return nil, core.Errorf(400, "IdempotentParameterMismatch", "")
				}
				return map[string]any{"WindowTaskId": k.ID}, nil
			}
		}
	}
	if f["Targets"] == nil && !w.AllowUnassociated && str(f["TaskType"]) == "RUN_COMMAND" {
		return nil, core.Errorf(400, "ValidationException", "Targets is required when the window does not allow unassociated targets.")
	}
	delete(f, "WindowId")
	delete(f, "ClientToken")
	k := &WindowTask{ID: core.UUID(), Token: token, Fields: f}
	w.Tasks = append(w.Tasks, k)
	return map[string]any{"WindowTaskId": k.ID}, nil
}

func (s *Service) describeMaintenanceWindowTasks(c *core.Ctx, in *struct {
	WindowId, NextToken string
	Filters             []stringFilter
	MaxResults          int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	w, err := s.window(c, in.WindowId)
	if err != nil {
		return nil, err
	}
	var out []map[string]any
	for _, k := range w.Tasks {
		m := k.out(w, false)
		m["Type"] = m["TaskType"]
		delete(m, "TaskType")
		delete(m, "TaskInvocationParameters")
		out = append(out, m)
	}
	a, b, next, err := page(len(out), in.NextToken, in.MaxResults, 50)
	if err != nil {
		return nil, err
	}
	res := map[string]any{"Tasks": orEmpty(out[a:b])}
	if next != "" {
		res["NextToken"] = next
	}
	return res, nil
}

func (s *Service) getMaintenanceWindowTask(c *core.Ctx, in *struct{ WindowId, WindowTaskId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	w, k, err := s.task(c, in.WindowId, in.WindowTaskId)
	if err != nil {
		return nil, err
	}
	return k.out(w, false), nil
}

func (s *Service) updateMaintenanceWindowTask(c *core.Ctx, in *map[string]any) (any, error) {
	f := *in
	s.mu.Lock()
	defer s.mu.Unlock()
	w, k, err := s.task(c, str(f["WindowId"]), str(f["WindowTaskId"]))
	if err != nil {
		return nil, err
	}
	if r, _ := f["Replace"].(bool); r { // Replace clears the members the request leaves out
		for _, n := range []string{"Targets", "TaskParameters", "TaskInvocationParameters", "Priority", "MaxConcurrency", "MaxErrors", "LoggingInfo", "Name", "Description", "CutoffBehavior"} {
			if _, ok := f[n]; !ok {
				delete(k.Fields, n)
			}
		}
	}
	for _, n := range append([]string{"TaskParameters", "TaskInvocationParameters"}, taskMembers...) {
		if v, ok := f[n]; ok {
			k.Fields[n] = v
		}
	}
	return k.out(w, true), nil
}

func (s *Service) deregisterTaskFromMaintenanceWindow(c *core.Ctx, in *struct{ WindowId, WindowTaskId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.window(c, in.WindowId); err != nil {
		return nil, err
	}
	w, k, err := s.task(c, in.WindowId, in.WindowTaskId)
	if err != nil { // AWS answers success for a task that is already gone
		return map[string]any{"WindowId": in.WindowId, "WindowTaskId": in.WindowTaskId}, nil
	}
	w.Tasks = slices.DeleteFunc(w.Tasks, func(x *WindowTask) bool { return x == k })
	return map[string]any{"WindowId": w.ID, "WindowTaskId": k.ID}, nil
}

// ---- executions: windows never open, so there is none ----

func (s *Service) describeWindowExecutions(c *core.Ctx, in *struct{ WindowId, NextToken string }) (any, error) {
	if in.NextToken != "" { // no page was ever issued
		return nil, core.Errorf(400, "ValidationException", "")
	}
	return map[string]any{"WindowExecutions": []any{}}, nil
}

func (s *Service) describeExecutionTasks(c *core.Ctx, in *struct{ WindowExecutionId string }) (any, error) {
	return map[string]any{"WindowExecutionTaskIdentities": []any{}}, nil
}

func (s *Service) describeExecutionTaskInvocations(c *core.Ctx, in *struct {
	WindowExecutionId, TaskId string
	Filters                   []struct {
		Key    string
		Values []string
	}
}) (any, error) {
	statuses := []string{"PENDING", "IN_PROGRESS", "SUCCESS", "FAILED", "TIMED_OUT", "CANCELLING", "CANCELLED", "SKIPPED_OVERLAPPING"}
	for _, f := range in.Filters {
		if f.Key != "STATUS" {
			continue
		}
		if bad := slices.DeleteFunc(slices.Clone(f.Values), func(v string) bool { return slices.Contains(statuses, v) }); len(bad) > 0 {
			return nil, validation("Invocation Status [%s] are not valid", strings.Join(bad, ", "))
		}
	}
	return map[string]any{"WindowExecutionTaskInvocationIdentities": []any{}}, nil
}

// noWindowRecord answers the Get and Cancel calls on window executions, tasks and invocations.
func noWindowRecord(c *core.Ctx, in *map[string]any) (any, error) { return nil, errNoWindowRecord() }

// windowPage is page with the error the window calls give for a token they never issued: no message.
func windowPage(n int, token string, size, def int) (int, int, string, error) {
	a, b, next, err := page(n, token, size, def)
	if err != nil {
		return 0, 0, "", core.Errorf(400, "ValidationException", "")
	}
	return a, b, next, nil
}
