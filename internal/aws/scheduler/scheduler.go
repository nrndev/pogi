// Package scheduler emulates Amazon EventBridge Scheduler (REST-JSON):
// schedule groups and one-time, rate and cron schedules whose targets are
// reached through the hub.
package scheduler

import (
	"cmp"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nrndev/pogi/internal/aws/events"
	"github.com/nrndev/pogi/internal/core"
)

// Service is the EventBridge Scheduler emulator.
type Service struct {
	stop func()
	hub  *core.Hub
	mux  *http.ServeMux
	mu   sync.Mutex
	st   state
	gen  atomic.Int64 // counts resets: a retry that outlives one is dropped
}

type state struct {
	Groups    map[string]*Group            `json:"groups"`    // account/region/name
	Schedules map[string]*entry            `json:"schedules"` // account/region/group/name
	Tags      map[string]map[string]string `json:"tags"`      // group ARN → tags
}

// Group is a schedule group; "default" always exists.
type Group struct {
	Name, Arn, State                   string
	CreationDate, LastModificationDate *float64 `json:",omitempty"` // the default group has none
}

// Schedule is a schedule in the GetSchedule shape.
type Schedule struct {
	Arn                        string
	Name                       string
	GroupName                  string
	ScheduleExpression         string
	ScheduleExpressionTimezone string   `json:",omitempty"`
	StartDate                  *float64 `json:",omitempty"`
	EndDate                    *float64 `json:",omitempty"`
	State                      string
	Description                *string `json:",omitempty"` // an empty one is kept
	KmsKeyArn                  string  `json:",omitempty"`
	ActionAfterCompletion      string
	FlexibleTimeWindow         *struct {
		Mode                   string
		MaximumWindowInMinutes int `json:",omitempty"`
	}
	Target                             *Target
	CreationDate, LastModificationDate float64
}

// Target is where a schedule delivers; parameters pogi does not act on are
// stored verbatim.
type Target struct {
	Arn                   string
	RoleArn               string
	Input                 string                               `json:",omitempty"`
	SqsParameters         *struct{ MessageGroupId string }     `json:",omitempty"`
	KinesisParameters     *struct{ PartitionKey string }       `json:",omitempty"`
	EventBridgeParameters *struct{ DetailType, Source string } `json:",omitempty"`
	DeadLetterConfig      *struct{ Arn string }                `json:",omitempty"`

	RetryPolicy *retryPolicy `json:",omitempty"`

	EcsParameters, SageMakerPipelineParameters json.RawMessage `json:",omitempty"`
}

// retryPolicy says how long and how often a failed delivery is tried again. A missing member takes AWS's default.
type retryPolicy struct {
	MaximumEventAgeInSeconds *int
	MaximumRetryAttempts     *int
}

// entry is a stored schedule and its next run.
type entry struct {
	Schedule
	Next time.Time `json:"next,omitzero"`
}

// New creates the Scheduler service and starts its clock.
func New(hub *core.Hub) *Service {
	s := &Service{hub: hub, mux: http.NewServeMux()}
	s.Reset()
	for pattern, op := range map[string]struct {
		name string
		fn   func(*core.Ctx, *http.Request) (any, error)
	}{
		"POST /schedules/{Name}":         {"CreateSchedule", s.createSchedule},
		"GET /schedules/{Name}":          {"GetSchedule", s.getSchedule},
		"PUT /schedules/{Name}":          {"UpdateSchedule", s.updateSchedule},
		"DELETE /schedules/{Name}":       {"DeleteSchedule", s.deleteSchedule},
		"GET /schedules":                 {"ListSchedules", s.listSchedules},
		"POST /schedule-groups/{Name}":   {"CreateScheduleGroup", s.createGroup},
		"GET /schedule-groups/{Name}":    {"GetScheduleGroup", s.getGroup},
		"DELETE /schedule-groups/{Name}": {"DeleteScheduleGroup", s.deleteGroup},
		"GET /schedule-groups":           {"ListScheduleGroups", s.listGroups},
		"POST /tags/{ResourceArn}":       {"TagResource", s.tagResource},
		"GET /tags/{ResourceArn}":        {"ListTagsForResource", s.listTags},
		"DELETE /tags/{ResourceArn}":     {"UntagResource", s.untagResource},
		"/":                              {"Unknown", s.unknown},
	} {
		s.mux.HandleFunc(pattern, s.handle(op.name, op.fn))
	}
	s.stop = core.Every(time.Second, s.Tick)
	return s
}

// Close stops the schedule clock.
func (s *Service) Close() error { s.stop(); return nil }

func (s *Service) Info() core.Info {
	return core.Info{Name: "scheduler", Cloud: core.AWS, Title: "EventBridge Scheduler", Signing: []string{"scheduler"}, Protocol: "rest-json"}
}

func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) { s.mux.ServeHTTP(w, r) }

// handle runs one operation and writes its REST-JSON result or error.
func (s *Service) handle(op string, fn func(*core.Ctx, *http.Request) (any, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c := core.C(r)
		c.Op = op
		var out any
		err := c.Intercept()
		if err == nil {
			out, err = fn(c, r)
		}
		if err != nil {
			core.RESTJSONError(w, c, err)
			return
		}
		if out == nil {
			out = struct{}{}
		}
		core.RESTJSON(w, c, http.StatusOK, out)
	}
}

func (s *Service) unknown(c *core.Ctx, r *http.Request) (any, error) {
	return nil, core.Errorf(404, "UnknownOperationException", "pogi does not implement this Scheduler request (%s %s)", r.Method, r.URL.Path)
}

func (s *Service) Reset() {
	s.gen.Add(1)
	s.mu.Lock()
	s.st = state{}
	s.st.fill()
	s.mu.Unlock()
}

func (s *Service) Save() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return json.Marshal(s.st)
}

func (s *Service) Load(b []byte) error {
	var st state
	if err := json.Unmarshal(b, &st); err != nil {
		return err
	}
	st.fill()
	s.mu.Lock()
	s.st = st
	s.mu.Unlock()
	return nil
}

func (st *state) fill() {
	if st.Groups == nil {
		st.Groups = map[string]*Group{}
	}
	if st.Schedules == nil {
		st.Schedules = map[string]*entry{}
	}
	if st.Tags == nil {
		st.Tags = map[string]map[string]string{}
	}
}

func key(account, region, name string) string { return account + "/" + region + "/" + name }

func notFound(format string, a ...any) error {
	return core.Errorf(404, "ResourceNotFoundException", format, a...)
}

func conflict(format string, a ...any) error {
	return core.Errorf(409, "ConflictException", format, a...)
}

func invalid(format string, a ...any) error {
	return core.Errorf(400, "ValidationException", format, a...)
}

func decode(r *http.Request, v any) error {
	if b := core.Body(r); len(b) > 0 && json.Unmarshal(b, v) != nil {
		return invalid("The request body is not valid JSON.")
	}
	return nil
}

var nameRe = regexp.MustCompile(`^[0-9a-zA-Z\-_.]{1,64}$`)

// templated says whether a target ARN is one of the templated targets (Lambda,
// Step Functions, EventBridge), whose Input must be well-formed JSON.
func templated(arn string) bool {
	svc, _, _, _, _ := core.ParseARN(arn)
	return svc == "lambda" || svc == "states" || svc == "events"
}

// ---- schedules ----

const (
	defaultMaxAge      = 86400
	defaultMaxAttempts = 185
	horizon            = 100 * 365 * 24 * time.Hour // a cron whose first run is further away never fires, for AWS
	notAssumable       = "The execution role you provide must allow AWS EventBridge Scheduler to assume the role."
	clientTokenEmpty   = "ClientToken cannot be empty."
)

// roleTrust is what IAM offers: a role's trust policy.
type roleTrust interface {
	RoleTrust(account, name string) (trust string, maxSession int, ok bool)
}

// checkRole refuses a role EventBridge Scheduler cannot assume. Without IAM in the emulator any role passes.
func (s *Service) checkRole(role string) error {
	r, ok := s.hub.Service("iam").(roleTrust)
	_, _, account, res, valid := core.ParseARN(role)
	if !ok || !valid || !strings.HasPrefix(res, "role/") {
		return nil
	}
	trust, _, found := r.RoleTrust(account, res[strings.LastIndex(res, "/")+1:])
	if !found || !strings.Contains(trust, "scheduler.amazonaws.com") {
		return invalid(notAssumable)
	}
	return nil
}

// ms rounds a timestamp to the millisecond, as AWS stores it.
func ms(x *float64) *float64 {
	if x == nil {
		return nil
	}
	v := math.Round(*x*1000) / 1000
	return &v
}

// iso writes a time the way AWS echoes it in a message: the shortest of minutes, seconds and milliseconds.
func iso(t *time.Time) string {
	if t == nil {
		return "null"
	}
	u := t.UTC()
	switch {
	case u.Nanosecond() != 0:
		return u.Format("2006-01-02T15:04:05.000")
	case u.Second() != 0:
		return u.Format("2006-01-02T15:04:05")
	}
	return u.Format("2006-01-02T15:04")
}

// input decodes and validates a CreateSchedule or UpdateSchedule request. The shared model check has already
// run (lengths, patterns, enums); this is what AWS checks beyond it. old is the schedule an update replaces.
func (s *Service) input(r *http.Request, old *Schedule) (*Schedule, error) {
	in := &Schedule{}
	if err := decode(r, in); err != nil {
		return nil, err
	}
	in.Name = r.PathValue("Name")
	in.GroupName = cmp.Or(in.GroupName, "default")
	in.State = cmp.Or(in.State, "ENABLED")
	in.ActionAfterCompletion = cmp.Or(in.ActionAfterCompletion, "NONE")
	in.ScheduleExpressionTimezone = cmp.Or(in.ScheduleExpressionTimezone, "UTC")
	in.StartDate, in.EndDate = ms(in.StartDate), ms(in.EndDate)
	switch {
	case in.FlexibleTimeWindow == nil:
		return nil, invalid("1 validation error detected: Value null at 'flexibleTimeWindow' failed to satisfy constraint: Member must not be null")
	case in.Target == nil:
		return nil, invalid("1 validation error detected: Value null at 'target' failed to satisfy constraint: Member must not be null")
	}
	t := in.Target
	if t.RetryPolicy == nil {
		t.RetryPolicy = &retryPolicy{}
	}
	if t.RetryPolicy.MaximumEventAgeInSeconds == nil {
		t.RetryPolicy.MaximumEventAgeInSeconds = ptr(defaultMaxAge)
	}
	if t.RetryPolicy.MaximumRetryAttempts == nil {
		t.RetryPolicy.MaximumRetryAttempts = ptr(defaultMaxAttempts)
	}
	expr, exprErr := events.ParseSchedule(in.ScheduleExpression)
	loc, tzErr := time.LoadLocation(in.ScheduleExpressionTimezone)
	now := time.Now()
	start := now
	if in.StartDate != nil {
		start = unix(*in.StartDate)
	}
	var end *time.Time
	if in.EndDate != nil {
		e := unix(*in.EndDate)
		end = &e
	}
	var startShown *time.Time
	if in.StartDate != nil {
		startShown = &start
	}
	switch {
	case in.FlexibleTimeWindow.Mode == "OFF" && in.FlexibleTimeWindow.MaximumWindowInMinutes != 0:
		return nil, invalid("MaximumWindowInMinutes must not be provided when FlexibleTimeWindowMode is set to OFF.")
	case in.FlexibleTimeWindow.Mode == "FLEXIBLE" && in.FlexibleTimeWindow.MaximumWindowInMinutes == 0:
		return nil, invalid("MaximumWindowInMinutes must be provided when FlexibleTimeWindowMode is set to FLEXIBLE.")
	case tzErr != nil || in.ScheduleExpressionTimezone == "Local":
		return nil, invalid("Invalid timezone %s.", in.ScheduleExpressionTimezone)
	case exprErr != nil:
		return nil, invalid("Invalid Schedule Expression %s.", in.ScheduleExpression)
	}
	if err := checkTarget(t); err != nil {
		return nil, err
	}
	switch {
	case end != nil && !end.After(start):
		return nil, invalid("The StartDate you specify must come before the EndDate.")
	case strings.HasPrefix(in.ScheduleExpression, "cron(") && !within(expr, start, loc):
		return nil, invalid("The schedule expression %s, with StartDate %s and EndDate %s, is invalid because it will never schedule an invocation.", in.ScheduleExpression, iso(startShown), iso(end))
	}
	if old == nil || old.Target.RoleArn != t.RoleArn {
		if err := s.checkRole(t.RoleArn); err != nil {
			return nil, err
		}
	}
	return in, nil
}

// within says whether the schedule has a run within the horizon after start.
func within(e events.Schedule, start time.Time, loc *time.Location) bool {
	n := e.Next(start.In(loc))
	return !n.IsZero() && n.Before(start.Add(horizon))
}

// checkTarget checks what the model cannot say about a target: its ARN, the parameters that fit it and its input.
func checkTarget(t *Target) error {
	svc, _, _, _, ok := core.ParseARN(t.Arn)
	if !ok {
		return invalid("Parameter %s is not valid. Reason: Provided Arn is not in correct format.", t.Arn)
	}
	if _, sdk, ok := strings.Cut(t.Arn, ":scheduler:::aws-sdk:"); ok {
		service, action, _ := strings.Cut(sdk, ":")
		switch {
		case action == "" || action[0] >= 'A' && action[0] <= 'Z':
			return invalid("Invalid RequestJson provided. Reason The api %s is not valid for the service aws-sdk:%s.", action, service)
		case strings.HasPrefix(action, "get") || strings.HasPrefix(action, "list") || strings.HasPrefix(action, "describe"):
			return invalid("Invalid RequestJson provided. Reason %s API is not supported.", action)
		}
		svc = "aws-sdk"
	}
	fifo := svc == "sqs" && strings.HasSuffix(t.Arn, ".fifo")
	switch {
	case t.SqsParameters != nil && svc != "sqs":
		return invalid("Parameters SqsParameters not supported for the target.")
	case t.EcsParameters != nil && svc != "ecs":
		return invalid("Parameters EcsParameters not supported for the target.")
	case t.KinesisParameters != nil && svc != "kinesis":
		return invalid("Parameters KinesisParameters not supported for the target.")
	case t.EventBridgeParameters != nil && svc != "events":
		return invalid("Parameters EventBridgeParameters not supported for the target.")
	case t.SageMakerPipelineParameters != nil && svc != "sagemaker":
		return invalid("Parameters SageMakerPipelineParameters not supported for the target.")
	case fifo && t.SqsParameters == nil:
		return invalid("Parameters not valid due to the following reason: Parameters SqsParameters must be specified.")
	case svc == "sqs" && !fifo && t.SqsParameters != nil:
		return invalid("Parameters MessageGroupId not valid for the target.")
	case t.Input != "" && templated(t.Arn) && !json.Valid([]byte(substitute(t.Input, "arn", time.Time{}, "id", 1))):
		return invalid("The Input of a templated target must be well-formed JSON.")
	}
	if t.EcsParameters != nil {
		var e struct {
			LaunchType           string
			NetworkConfiguration struct {
				AwsvpcConfiguration struct{ AssignPublicIp string }
			}
			Tags []map[string]string
		}
		if json.Unmarshal(t.EcsParameters, &e) == nil {
			if e.NetworkConfiguration.AwsvpcConfiguration.AssignPublicIp == "ENABLED" && e.LaunchType == "EC2" {
				return invalid("Parameter AssignPublicIp for the target is not supported when launch type is EC2")
			}
			for _, m := range e.Tags {
				for k := range m {
					if len(k) > 128 {
						return invalid("ECS tag key must not exceed 128 characters.")
					}
				}
			}
		}
	}
	return nil
}

// schedule finds a schedule; a group that is gone is reported before the schedule.
func (s *Service) schedule(c *core.Ctx, group, name string) (*entry, error) {
	group = cmp.Or(group, "default")
	if _, err := s.findGroup(c.Account, c.Region, group); err != nil {
		return nil, err
	}
	if e := s.st.Schedules[key(c.Account, c.Region, group+"/"+name)]; e != nil {
		return e, nil
	}
	return nil, notFound("Schedule %s does not exist.", name)
}

func (s *Service) createSchedule(c *core.Ctx, r *http.Request) (any, error) {
	in, err := s.input(r, nil)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.findGroup(c.Account, c.Region, in.GroupName); err != nil {
		return nil, err
	}
	k := key(c.Account, c.Region, in.GroupName+"/"+in.Name)
	if s.st.Schedules[k] != nil {
		return nil, conflict("Schedule %s already exists.", in.Name)
	}
	now := time.Now()
	in.Arn = c.ARN("scheduler", "schedule/"+in.GroupName+"/"+in.Name)
	in.CreationDate, in.LastModificationDate = core.Unix(now), core.Unix(now)
	s.st.Schedules[k] = &entry{*in, next(in, now)}
	return map[string]string{"ScheduleArn": in.Arn}, nil
}

// updateSchedule replaces every setting, as UpdateSchedule does in AWS.
func (s *Service) updateSchedule(c *core.Ctx, r *http.Request) (any, error) {
	var g struct{ GroupName string }
	decode(r, &g)
	s.mu.Lock()
	defer s.mu.Unlock()
	e, err := s.schedule(c, g.GroupName, r.PathValue("Name"))
	if err != nil {
		return nil, err
	}
	in, err := s.input(r, &e.Schedule)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	in.Arn, in.CreationDate, in.LastModificationDate = e.Arn, e.CreationDate, core.Unix(now)
	e.Schedule, e.Next = *in, next(in, now)
	return map[string]string{"ScheduleArn": in.Arn}, nil
}

func (s *Service) getSchedule(c *core.Ctx, r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, err := s.schedule(c, r.URL.Query().Get("groupName"), r.PathValue("Name"))
	if err != nil {
		return nil, err
	}
	return e.Schedule, nil
}

func (s *Service) deleteSchedule(c *core.Ctx, r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, err := s.schedule(c, r.URL.Query().Get("groupName"), r.PathValue("Name"))
	if err != nil {
		return nil, err
	}
	delete(s.st.Schedules, key(c.Account, c.Region, e.GroupName+"/"+e.Name))
	return nil, nil
}

func (s *Service) listSchedules(c *core.Ctx, r *http.Request) (any, error) {
	q := r.URL.Query()
	group, prefix, state := cmp.Or(q.Get("ScheduleGroup"), q.Get("GroupName")), q.Get("NamePrefix"), q.Get("State")
	type summary struct {
		Arn, Name, GroupName, State        string
		CreationDate, LastModificationDate float64
		Target                             struct{ Arn string }
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if group != "" {
		if _, err := s.findGroup(c.Account, c.Region, group); err != nil {
			return nil, err
		}
	}
	var out []summary
	for k, e := range s.st.Schedules {
		if strings.HasPrefix(k, key(c.Account, c.Region, "")) && (group == "" || e.GroupName == group) &&
			strings.HasPrefix(e.Name, prefix) && (state == "" || e.State == state) {
			sum := summary{Arn: e.Arn, Name: e.Name, GroupName: e.GroupName, State: e.State, CreationDate: e.CreationDate, LastModificationDate: e.LastModificationDate}
			sum.Target.Arn = e.Target.Arn
			out = append(out, sum)
		}
	}
	limit, _ := strconv.Atoi(q.Get("MaxResults"))
	items, next := page(out, func(x summary) string { return x.GroupName + "/" + x.Name }, q.Get("NextToken"), limit)
	return list("Schedules", items, next), nil
}

// ---- groups ----

// group finds a group, creating the default one on first use; lock held.
func (s *Service) group(account, region, name string) *Group {
	k := key(account, region, name)
	g := s.st.Groups[k]
	if g == nil && name == "default" {
		g = newGroup(account, region, name)
		g.CreationDate, g.LastModificationDate = nil, nil // AWS lists none for the default group
		s.st.Groups[k] = g
	}
	return g
}

func newGroup(account, region, name string) *Group {
	now := core.Unix(time.Now())
	return &Group{Name: name, Arn: core.ARN("scheduler", region, account, "schedule-group/"+name), State: "ACTIVE", CreationDate: &now, LastModificationDate: &now}
}

func (s *Service) findGroup(account, region, name string) (*Group, error) {
	if g := s.group(account, region, name); g != nil {
		return g, nil
	}
	return nil, notFound("Schedule group %s does not exist.", name)
}

type tag struct{ Key, Value string }

func (s *Service) createGroup(c *core.Ctx, r *http.Request) (any, error) {
	var in struct {
		Tags        []tag
		ClientToken *string
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	name := r.PathValue("Name")
	switch {
	case !nameRe.MatchString(name):
		return nil, invalid("Schedule group name %s is not valid.", name)
	case in.ClientToken == nil:
		return nil, invalid(clientTokenEmpty)
	case name == "default":
		return nil, invalid("This operation cannot be performed on schedule group default.")
	}
	if err := checkTags(in.Tags); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if g := s.group(c.Account, c.Region, name); g != nil {
		if len(in.Tags) > 0 { // AWS words a create that carries tags as a clash with another writer
			return nil, conflict("Schedule group %s was modified concurrently.", g.Arn)
		}
		return nil, conflict("Schedule group %s already exists.", name)
	}
	g := newGroup(c.Account, c.Region, name)
	s.st.Groups[key(c.Account, c.Region, name)] = g
	if len(in.Tags) > 50 {
		return nil, invalid(tooManyTags)
	}
	s.setTags(g.Arn, in.Tags)
	return map[string]string{"ScheduleGroupArn": g.Arn}, nil
}

func (s *Service) getGroup(c *core.Ctx, r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g, err := s.findGroup(c.Account, c.Region, r.PathValue("Name"))
	if err != nil {
		return nil, err
	}
	return *g, nil
}

// deleteGroup deletes a group and its schedules.
func (s *Service) deleteGroup(c *core.Ctx, r *http.Request) (any, error) {
	name := r.PathValue("Name")
	switch {
	case !r.URL.Query().Has("clientToken"):
		return nil, invalid(clientTokenEmpty)
	case name == "default":
		return nil, invalid("This operation cannot be performed on schedule group default.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	g, err := s.findGroup(c.Account, c.Region, name)
	if err != nil {
		return nil, err
	}
	for k := range s.st.Schedules {
		if strings.HasPrefix(k, key(c.Account, c.Region, name+"/")) {
			delete(s.st.Schedules, k)
		}
	}
	delete(s.st.Groups, key(c.Account, c.Region, name))
	delete(s.st.Tags, g.Arn)
	return nil, nil
}

func (s *Service) listGroups(c *core.Ctx, r *http.Request) (any, error) {
	q := r.URL.Query()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.group(c.Account, c.Region, "default")
	var out []Group
	for k, g := range s.st.Groups {
		if strings.HasPrefix(k, key(c.Account, c.Region, q.Get("NamePrefix"))) {
			out = append(out, *g)
		}
	}
	limit, _ := strconv.Atoi(q.Get("MaxResults"))
	items, next := page(out, func(g Group) string { return g.Name }, q.Get("NextToken"), limit)
	return list("ScheduleGroups", items, next), nil
}

// ---- tags (schedule groups carry them) ----

func (s *Service) tagged(arn string) (*Group, error) {
	_, region, account, res, _ := core.ParseARN(arn)
	if name, ok := strings.CutPrefix(res, "schedule-group/"); ok {
		if g := s.group(account, region, name); g != nil {
			return g, nil
		}
		return nil, notFound("Schedule group %s does not exist.", name)
	}
	return nil, notFound("Resource %s does not exist.", arn)
}

// checkTags refuses the "aws:" key prefix, which AWS keeps for itself.
func checkTags(tags []tag) error {
	for _, t := range tags {
		if strings.HasPrefix(strings.ToLower(t.Key), "aws:") {
			return invalid("Caller is an end user and not allowed to modify system tags.")
		}
	}
	return nil
}

const tooManyTags = "The request exceeds the maximum number of tags allowed per resource."

// addTags adds tags to a group; lock held. It refuses a group that would hold more than 50.
func (s *Service) addTags(arn string, tags []tag) error {
	have := map[string]string{}
	for k, v := range s.st.Tags[arn] {
		have[k] = v
	}
	for _, t := range tags {
		have[t.Key] = t.Value
	}
	if len(have) > 50 {
		return invalid(tooManyTags)
	}
	s.setTags(arn, tags)
	return nil
}

func (s *Service) setTags(arn string, tags []tag) {
	if len(tags) > 0 && s.st.Tags[arn] == nil {
		s.st.Tags[arn] = map[string]string{}
	}
	for _, t := range tags {
		s.st.Tags[arn][t.Key] = t.Value
	}
}

func (s *Service) tagResource(c *core.Ctx, r *http.Request) (any, error) {
	var in struct{ Tags []tag }
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	if err := checkTags(in.Tags); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	g, err := s.tagged(r.PathValue("ResourceArn"))
	if err != nil {
		return nil, err
	}
	return nil, s.addTags(g.Arn, in.Tags)
}

func (s *Service) listTags(c *core.Ctx, r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g, err := s.tagged(r.PathValue("ResourceArn"))
	if err != nil {
		return nil, err
	}
	out, tags := []tag{}, s.st.Tags[g.Arn]
	for _, k := range core.SortedKeys(tags) {
		out = append(out, tag{k, tags[k]})
	}
	return map[string]any{"Tags": out}, nil
}

func (s *Service) untagResource(c *core.Ctx, r *http.Request) (any, error) {
	keys := r.URL.Query()["TagKeys"]
	switch {
	case len(keys) == 0:
		return nil, invalid("1 validation error detected: Value null at 'tagKeys' failed to satisfy constraint: Member must not be null")
	case len(keys) > 200:
		return nil, invalid("1 validation error detected: Value '[%s]' at 'tagKeys' failed to satisfy constraint: Member must have length less than or equal to 200", strings.Join(keys, ", "))
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	g, err := s.tagged(r.PathValue("ResourceArn"))
	if err != nil {
		return nil, err
	}
	for _, k := range keys {
		delete(s.st.Tags[g.Arn], k)
	}
	return nil, nil
}

// ---- firing ----

// Tick runs the schedules due at now. A goroutine calls it every second;
// tests call it with a later time instead of sleeping.
func (s *Service) Tick(now time.Time) {
	type run struct {
		arn    string
		target Target
		at     time.Time
	}
	var runs []run
	s.mu.Lock()
	for k, e := range s.st.Schedules {
		if e.State != "ENABLED" || e.Next.IsZero() || e.Next.After(now) {
			continue
		}
		runs = append(runs, run{e.Arn, *e.Target, e.Next})
		if e.Next = next(&e.Schedule, e.Next); !e.Next.IsZero() && !e.Next.After(now) {
			e.Next = next(&e.Schedule, now) // skip runs missed while pogi was busy or stopped
		}
		if e.Next.IsZero() && e.ActionAfterCompletion == "DELETE" {
			delete(s.st.Schedules, k)
		}
	}
	s.mu.Unlock()
	for _, r := range runs {
		s.fire(r.arn, r.target, r.at)
	}
}

// next is the first run after t in the schedule's time zone and between its
// start and end dates, or zero when there is none.
func next(sc *Schedule, t time.Time) time.Time {
	expr, err := events.ParseSchedule(sc.ScheduleExpression)
	loc, tzErr := time.LoadLocation(sc.ScheduleExpressionTimezone)
	if err != nil || tzErr != nil {
		return time.Time{}
	}
	if sc.StartDate != nil && t.Before(unix(*sc.StartDate)) {
		t = unix(*sc.StartDate).Add(-time.Nanosecond)
	}
	n := expr.Next(t.In(loc))
	if strings.HasPrefix(sc.ScheduleExpression, "rate(") { // AWS starts a rate on a minute boundary
		n = n.Truncate(time.Minute)
	}
	if sc.EndDate != nil && n.After(unix(*sc.EndDate)) {
		return time.Time{}
	}
	return n
}

// substitute fills in the context attributes AWS replaces in a target's input.
func substitute(input, arn string, at time.Time, execID string, attempt int) string {
	return strings.NewReplacer(
		"<aws.scheduler.schedule-arn>", arn,
		"<aws.scheduler.scheduled-time>", at.UTC().Format(time.RFC3339),
		"<aws.scheduler.execution-id>", execID,
		"<aws.scheduler.attempt-number>", strconv.Itoa(attempt),
	).Replace(input)
}

// fire delivers one run. A failed delivery is tried again as the target's retry policy says (the first try is
// made now, the others in the background); when the policy is spent it goes to the dead-letter queue, if any.
func (s *Service) fire(arn string, t Target, at time.Time) {
	s.attempt(arn, t, at, core.UUID(), 0, s.gen.Load())
}

// retryDelay is the wait before retry n+1: one second doubling, up to 30 seconds.
func retryDelay(n int) time.Duration { return min(time.Second<<min(n, 5), 30*time.Second) }

func (s *Service) attempt(arn string, t Target, at time.Time, execID string, n int, gen int64) {
	body := substitute(cmp.Or(t.Input, "{}"), arn, at, execID, n+1)
	err := s.deliverOnce(arn, t, body, at, n)
	if err == nil {
		return
	}
	maxAttempts, maxAge := defaultMaxAttempts, defaultMaxAge
	if p := t.RetryPolicy; p != nil {
		if p.MaximumRetryAttempts != nil {
			maxAttempts = *p.MaximumRetryAttempts
		}
		if p.MaximumEventAgeInSeconds != nil {
			maxAge = *p.MaximumEventAgeInSeconds
		}
	}
	delay := retryDelay(n)
	switch {
	case n >= maxAttempts:
		s.deadLetter(arn, t, body, err, at, execID, n, "")
	case time.Since(at)+delay > time.Duration(maxAge)*time.Second:
		s.deadLetter(arn, t, body, err, at, execID, n, "MaximumEventAgeInSeconds")
	default:
		time.AfterFunc(delay, func() {
			if s.gen.Load() == gen && s.exists(arn) {
				s.attempt(arn, t, at, execID, n+1, gen)
			}
		})
	}
}

// exists says whether the schedule is still there.
func (s *Service) exists(arn string) bool {
	_, region, account, res, _ := core.ParseARN(arn)
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.st.Schedules[key(account, region, strings.TrimPrefix(res, "schedule/"))] != nil
}

// deliverOnce makes one delivery try.
func (s *Service) deliverOnce(arn string, t Target, body string, at time.Time, n int) error {
	m := &core.Message{Body: body}
	switch {
	case t.SqsParameters != nil:
		m.GroupID = t.SqsParameters.MessageGroupId
	case t.KinesisParameters != nil: // core.Message has no partition key; GroupID carries it
		m.GroupID = t.KinesisParameters.PartitionKey
	case t.EventBridgeParameters != nil:
		m.Source, m.DetailType = t.EventBridgeParameters.Source, t.EventBridgeParameters.DetailType
	}
	if _, sdk, ok := strings.Cut(t.Arn, ":scheduler:::aws-sdk:"); ok { // any partition
		return s.callSDK(arn, sdk, body)
	}
	return s.hub.Deliver(t.Arn, m)
}

// deadLetter sends a spent run to the schedule's dead-letter queue, with the attributes AWS adds.
func (s *Service) deadLetter(arn string, t Target, body string, cause error, at time.Time, execID string, retries int, exhausted string) {
	s.hub.Log.Warn("scheduler: delivery failed", "schedule", arn, "target", t.Arn, "err", cause)
	if t.DeadLetterConfig == nil {
		return
	}
	svc, region, account, res, _ := core.ParseARN(t.Arn)
	code := "InternalFailure"
	if svc == "sqs" && strings.Contains(cause.Error(), "does not exist") {
		code = "AWS.SimpleQueueService.NonExistentQueue"
	}
	if svc == "sqs" { // the dead letter is the SendMessage request that failed
		b, _ := json.Marshal(map[string]string{"MessageBody": body, "QueueUrl": "https://sqs." + region + ".amazonaws.com/" + account + "/" + res})
		body = string(b)
	}
	str := func(v string) core.MessageAttribute { return core.MessageAttribute{DataType: "String", StringValue: v} }
	attrs := map[string]core.MessageAttribute{
		"ERROR_CODE": str(code), "ERROR_MESSAGE": str(cause.Error()), "RETRY_ATTEMPTS": str(strconv.Itoa(retries)),
		"SCHEDULE_ARN": str(arn), "TARGET_ARN": str(t.Arn), "SCHEDULED_TIME": str(at.UTC().Format(time.RFC3339)), "EXECUTION_ID": str(execID),
	}
	if exhausted != "" {
		attrs["EXHAUSTED_RETRY_CONDITION"] = str(exhausted)
	}
	if err := s.hub.Deliver(t.DeadLetterConfig.Arn, &core.Message{Body: body, Attributes: attrs}); err != nil {
		s.hub.Log.Warn("scheduler: dead-letter delivery failed", "schedule", arn, "dlq", t.DeadLetterConfig.Arn, "err", err)
	}
}

// sdkServices maps the names universal targets use to pogi's service names.
var sdkServices = map[string]string{"eventbridge": "events", "sfn": "stepfunctions"}

// callSDK runs a universal target, "<service>:<action>" such as "sns:publish". The input is the JSON
// request of that API call. It works for every enabled service that accepts X-Amz-Target requests.
// The schedule's own account and region are used.
func (s *Service) callSDK(scheduleArn, target, input string) error {
	svcName, action, _ := strings.Cut(target, ":")
	svcName = cmp.Or(sdkServices[svcName], svcName)
	svc := s.hub.Service(svcName)
	if svc == nil || len(svc.Info().Targets) == 0 || action == "" {
		return fmt.Errorf("universal target aws-sdk:%s is not supported", target)
	}
	var in map[string]any
	if err := json.Unmarshal([]byte(input), &in); err != nil {
		return fmt.Errorf("the input of a universal target must be a JSON object: %w", err)
	}
	_, region, account, _, _ := core.ParseARN(scheduleArn)
	return s.hub.Call(account, region, svc.Info().Targets[0], strings.ToUpper(action[:1])+action[1:], in, nil)
}

// ---- console ----

// Resources lists schedules for the console.
func (s *Service) Resources() []core.Table {
	s.mu.Lock()
	defer s.mu.Unlock()
	t := core.Table{Name: "Schedules", Columns: []string{"Name", "Group", "Expression", "State", "Target", "Next run", "Account"}}
	for _, k := range core.SortedKeys(s.st.Schedules) {
		e, run := s.st.Schedules[k], ""
		if !e.Next.IsZero() {
			run = e.Next.UTC().Format(time.RFC3339)
		}
		t.Rows = append(t.Rows, []string{e.Name, e.GroupName, e.ScheduleExpression, e.State, e.Target.Arn, run, strings.Split(k, "/")[0]})
	}
	return []core.Table{t}
}

// Inspect returns a schedule and its next run.
func (s *Service) Inspect(table, id string) any {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range core.SortedKeys(s.st.Schedules) {
		if e := s.st.Schedules[k]; table == "Schedules" && e.Name == id {
			b, _ := json.Marshal(e)
			return json.RawMessage(b)
		}
	}
	return nil
}

// ---- helpers ----

// page sorts items by key and returns those after token, at most limit (default 100).
func page[T any](items []T, key func(T) string, token string, limit int) ([]T, string) {
	sort.Slice(items, func(i, j int) bool { return key(items[i]) < key(items[j]) })
	items = items[sort.Search(len(items), func(i int) bool { return key(items[i]) > token }):]
	if limit <= 0 {
		limit = 100
	}
	if len(items) > limit {
		return items[:limit], key(items[limit-1])
	}
	if items == nil {
		items = []T{}
	}
	return items, ""
}

func list(name string, items any, next string) map[string]any {
	out := map[string]any{name: items}
	if next != "" {
		out["NextToken"] = next
	}
	return out
}

func ptr[T any](v T) *T { return &v }

func unix(sec float64) time.Time { return time.UnixMilli(int64(math.Round(sec * 1000))) }
