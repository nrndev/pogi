// Package appautoscaling emulates Application Auto Scaling over JSON 1.1:
// scalable targets, step and target tracking policies (CloudWatch alarms run
// them, through Auto Scaling, which owns the policy ARN namespace), scheduled
// actions, activities and tags. Scaling sets the desired count of ECS
// services, the capacity units of DynamoDB tables and Lambda provisioned
// concurrency through those services; other targets keep pogi's own count.
package appautoscaling

import (
	"cmp"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nrndev/pogi/internal/aws/autoscaling"
	"github.com/nrndev/pogi/internal/aws/events"
	"github.com/nrndev/pogi/internal/core"
)

const (
	ecs      = "AmazonEC2ContainerServiceV20141113" // ECS's in-process target
	cwTarget = "GraniteServiceVersion20100801"      // CloudWatch's
)

// Service is the Application Auto Scaling emulator.
type Service struct {
	hub  *core.Hub
	rpc  *core.RPC
	mu   sync.Mutex
	pmu  sync.Mutex // one PutScalingPolicy at a time: concurrent upserts of a name must leave one set of alarms
	st   state
	stop func()
}

type state struct {
	Targets map[string]*target `json:"targets"` // account/region/namespace/resource/dimension
	History []gone             `json:"history,omitempty"`
}

// gone is the scaling activity history of a target that was deregistered: AWS keeps it.
type gone struct {
	Account, Region, Namespace, ResourceId, Dimension string
	Activities                                        []Activity
}

// target is a scalable target with its policies and schedule.
type target struct {
	ScalableTarget
	Account    string             `json:"account"`
	Region     string             `json:"region"`
	Capacity   int                `json:"capacity"` // what pogi set last: the capacity of targets it cannot read
	Policies   map[string]*Policy `json:"policies"`
	Actions    map[string]*action `json:"actions"`
	Activities []Activity         `json:"activities,omitempty"`
	Tags       map[string]string  `json:"tags,omitempty"`
}

// ScalableTarget is a scalable target in its wire shape.
type ScalableTarget struct {
	ServiceNamespace, ResourceId, ScalableDimension string
	MinCapacity, MaxCapacity                        int
	RoleARN                                         string
	CreationTime                                    core.Time
	SuspendedState                                  *Suspended `json:",omitempty"`
	ScalableTargetARN                               string
}

// Suspended says which scaling a target suspends.
type Suspended struct{ DynamicScalingInSuspended, DynamicScalingOutSuspended, ScheduledScalingSuspended bool }

// Policy is a scaling policy in its wire shape. Its configurations are kept
// as sent, so a read gives back what the caller wrote.
type Policy struct {
	PolicyARN, PolicyName, ServiceNamespace, ResourceId, ScalableDimension, PolicyType string
	StepScalingPolicyConfiguration                                                     json.RawMessage     `json:",omitempty"`
	TargetTrackingScalingPolicyConfiguration                                           json.RawMessage     `json:",omitempty"`
	PredictiveScalingPolicyConfiguration                                               json.RawMessage     `json:",omitempty"`
	Alarms                                                                             []autoscaling.Alarm `json:"Alarms"`
	CreationTime                                                                       core.Time
}

func (p *Policy) step() *StepConfig {
	c := &StepConfig{}
	json.Unmarshal(p.StepScalingPolicyConfiguration, c)
	return c
}

func (p *Policy) tracking() *autoscaling.Tracking {
	t := &autoscaling.Tracking{}
	json.Unmarshal(p.TargetTrackingScalingPolicyConfiguration, t)
	return t
}

// StepConfig is a step scaling policy's configuration.
type StepConfig struct {
	AdjustmentType         string
	StepAdjustments        []autoscaling.StepAdjustment
	MinAdjustmentMagnitude *int `json:",omitempty"`
	Cooldown               *int `json:",omitempty"`
	MetricAggregationType  string
}

// Action is a scheduled action in its wire shape.
type Action struct {
	ScheduledActionName, ScheduledActionARN, ServiceNamespace, Schedule string
	Timezone                                                            string `json:",omitempty"`
	ResourceId, ScalableDimension                                       string
	StartTime                                                           *core.Time `json:",omitempty"`
	EndTime                                                             *core.Time `json:",omitempty"`
	ScalableTargetAction                                                *struct {
		MinCapacity *int `json:",omitempty"`
		MaxCapacity *int `json:",omitempty"`
	} `json:",omitempty"`
	CreationTime core.Time
}

type action struct {
	Action
	Next time.Time `json:"next"` // zero: never again
}

// Activity is a scaling activity.
type Activity struct {
	ActivityId, ServiceNamespace, ResourceId, ScalableDimension, Description, Cause string
	StartTime                                                                       core.Time
	EndTime                                                                         *core.Time `json:",omitempty"`
	StatusCode                                                                      string
	StatusMessage                                                                   string `json:",omitempty"`
}

// New creates the Application Auto Scaling service.
func New(hub *core.Hub) *Service {
	s := &Service{hub: hub}
	s.Reset()
	s.rpc = &core.RPC{JSONVersion: "1.1", Ops: map[string]core.Handler{
		"RegisterScalableTarget":       core.H(s.register),
		"DescribeScalableTargets":      core.H(s.describeTargets),
		"DeregisterScalableTarget":     core.H(s.deregister),
		"PutScalingPolicy":             core.H(s.putPolicy),
		"DescribeScalingPolicies":      core.H(s.describePolicies),
		"DeleteScalingPolicy":          core.H(s.deletePolicy),
		"PutScheduledAction":           core.H(s.putAction),
		"DescribeScheduledActions":     core.H(s.describeActions),
		"DeleteScheduledAction":        core.H(s.deleteAction),
		"DescribeScalingActivities":    core.H(s.describeActivities),
		"GetPredictiveScalingForecast": core.H(s.forecast),
		"TagResource":                  core.H(s.tagResource),
		"UntagResource":                core.H(s.untagResource),
		"ListTagsForResource":          core.H(s.listTags),
	}}
	hub.OnDeliver("application-autoscaling", s.deliver)
	s.stop = core.Every(10*time.Second, s.Tick)
	return s
}

func (s *Service) Info() core.Info {
	return core.Info{Name: "application-autoscaling", Cloud: core.AWS, Title: "Application Auto Scaling", Targets: []string{"AnyScaleFrontendService"},
		Signing: []string{"application-autoscaling"}, Protocol: "json"}
}

func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) { s.rpc.ServeHTTP(w, r) }

// Close stops the clock.
func (s *Service) Close() error {
	s.stop()
	return nil
}

func (s *Service) Reset() {
	s.mu.Lock()
	s.st = state{Targets: map[string]*target{}}
	s.mu.Unlock()
}

func (s *Service) Save() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return json.Marshal(s.st)
}

func (s *Service) Load(b []byte) error {
	st := state{Targets: map[string]*target{}}
	if err := json.Unmarshal(b, &st); err != nil {
		return err
	}
	for _, t := range st.Targets {
		if t.Policies == nil {
			t.Policies, t.Actions = map[string]*Policy{}, map[string]*action{}
		}
	}
	s.mu.Lock()
	s.st = st
	s.mu.Unlock()
	return nil
}

func validation(format string, a ...any) error {
	return core.Errorf(400, "ValidationException", format, a...)
}

func key(account, region, ns, id, dim string) string {
	return account + "/" + region + "/" + ns + "/" + id + "/" + dim
}

// target finds a scalable target; lock held.
func (s *Service) target(c *core.Ctx, ns, id, dim string) (*target, error) {
	if t := s.st.Targets[key(c.Account, c.Region, ns, id, dim)]; t != nil {
		return t, nil
	}
	return nil, core.Errorf(400, "ObjectNotFoundException",
		"No scalable target registered for service namespace: %s, resource ID: %s, scalable dimension: %s", ns, id, dim)
}

// selects reports whether a describe call's filters keep t.
func (t *target) selects(c *core.Ctx, ns string, ids []string, dim string) bool {
	return t.Account == c.Account && t.Region == c.Region && t.ServiceNamespace == ns && (len(ids) == 0 || slices.Contains(ids, t.ResourceId)) &&
		(dim == "" || dim == t.ScalableDimension)
}

// ref is what scaling a target needs outside the lock.
type ref struct {
	account, region, ns, id, dim string
	min, max, own                int
}

func (t *target) ref() ref {
	return ref{t.Account, t.Region, t.ServiceNamespace, t.ResourceId, t.ScalableDimension, t.MinCapacity, t.MaxCapacity, t.Capacity}
}

// ---- targets ----

// uid is the id of a target in AWS's messages: the last 32 hex digits of its ARN, as a UUID.
func (t *target) uid() string {
	h := t.ScalableTargetARN[strings.LastIndex(t.ScalableTargetARN, "/")+1:]
	h = h[max(0, len(h)-32):]
	if len(h) < 32 {
		return h
	}
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

func (s *Service) register(c *core.Ctx, in *struct {
	ServiceNamespace, ResourceId, ScalableDimension, RoleARN string
	MinCapacity, MaxCapacity                                 *int
	SuspendedState                                           *Suspended
	Tags                                                     map[string]string
}) (any, error) {
	if err := checkResourceID(in.ServiceNamespace, in.ResourceId, in.ScalableDimension); err != nil {
		return nil, err
	}
	s.mu.Lock()
	k := key(c.Account, c.Region, in.ServiceNamespace, in.ResourceId, in.ScalableDimension)
	t := s.st.Targets[k]
	if t != nil && in.Tags != nil {
		s.mu.Unlock()
		return nil, validation("The scalable target that you tried to tag already exists. To update tags on an existing scalable target, use the TagResource API.")
	}
	s.mu.Unlock()
	if err := checkBounds(in.ScalableDimension, in.MinCapacity, in.MaxCapacity, t == nil); err != nil {
		return nil, err
	}
	if err := checkTags(in.Tags); err != nil {
		return nil, err
	}
	if t == nil {
		if err := s.checkExists(c, in.ServiceNamespace, in.ResourceId, in.ScalableDimension); err != nil {
			return nil, err
		}
		s.ensureRole(c, in.ServiceNamespace, in.ScalableDimension)
	}
	s.mu.Lock()
	t = s.st.Targets[k]
	if t == nil {
		t = &target{ScalableTarget: ScalableTarget{ServiceNamespace: in.ServiceNamespace, ResourceId: in.ResourceId, ScalableDimension: in.ScalableDimension,
			CreationTime: core.Time(time.Now().UTC()), ScalableTargetARN: c.ARN("application-autoscaling", "scalable-target/"+core.RandHex(18)),
			RoleARN: cmp.Or(roleFor(c, in.ServiceNamespace, in.ScalableDimension), in.RoleARN), SuspendedState: &Suspended{}},
			Account: c.Account, Region: c.Region, Capacity: *in.MinCapacity, Policies: map[string]*Policy{}, Actions: map[string]*action{}, Tags: in.Tags}
	}
	lo, hi := t.MinCapacity, t.MaxCapacity
	if in.MinCapacity != nil {
		lo = *in.MinCapacity
	}
	if in.MaxCapacity != nil {
		hi = *in.MaxCapacity
	}
	if lo > hi {
		s.mu.Unlock()
		return nil, validation("Maximum capacity cannot be less than minimum capacity")
	}
	t.MinCapacity, t.MaxCapacity = lo, hi
	if roleFor(c, in.ServiceNamespace, in.ScalableDimension) == "" {
		t.RoleARN = cmp.Or(in.RoleARN, t.RoleARN)
	}
	if in.SuspendedState != nil {
		t.SuspendedState = in.SuspendedState
	}
	s.st.Targets[k] = t
	r, arn := t.ref(), t.ScalableTargetARN
	s.mu.Unlock()
	s.clamp(r, "")
	return map[string]string{"ScalableTargetARN": arn}, nil
}

// checkTags checks tags given to a registration or TagResource.
func checkTags(tags map[string]string) error {
	for k := range tags {
		if strings.HasPrefix(strings.ToLower(k), "aws:") {
			return validation("Caller is an end user and not allowed to mutate system tags")
		}
	}
	return nil
}

// clamp moves a target's capacity into its bounds. An empty cause names the bound that moved it.
func (s *Service) clamp(r ref, cause string) {
	cur := s.capacity(r)
	if cur >= r.min && cur <= r.max {
		return
	}
	if cur < r.min {
		cause = cmp.Or(cause, fmt.Sprintf("minimum capacity was set to %d", r.min))
		s.scale(r, r.min, cause)
		return
	}
	s.scale(r, r.max, cmp.Or(cause, fmt.Sprintf("maximum capacity was set to %d", r.max)))
}

// dimsOf checks a describe call's filters: a dimension needs a resource id.
func dimsOf(ids []string, dim string, plural bool) error {
	if dim != "" && len(ids) == 0 {
		if plural {
			return validation("Scalable dimension cannot be provided without resource IDs.")
		}
		return validation("Scalable dimension cannot be provided without a resource ID.")
	}
	return nil
}

func (s *Service) describeTargets(c *core.Ctx, in *struct {
	ServiceNamespace, ScalableDimension, NextToken string
	ResourceIds                                    []string
	MaxResults                                     int
}) (any, error) {
	if err := dimsOf(in.ResourceIds, in.ScalableDimension, true); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	all := []ScalableTarget{}
	for _, k := range core.SortedKeys(s.st.Targets) {
		if t := s.st.Targets[k]; t.selects(c, in.ServiceNamespace, in.ResourceIds, in.ScalableDimension) {
			all = append(all, t.ScalableTarget)
		}
	}
	from, to, next, err := page(len(all), in.MaxResults, in.NextToken)
	if err != nil {
		return nil, err
	}
	out := map[string]any{"ScalableTargets": all[from:to]}
	if next != "" {
		out["NextToken"] = next
	}
	return out, nil
}

func (s *Service) deregister(c *core.Ctx, in *struct{ ServiceNamespace, ResourceId, ScalableDimension string }) (any, error) {
	s.mu.Lock()
	k := key(c.Account, c.Region, in.ServiceNamespace, in.ResourceId, in.ScalableDimension)
	t := s.st.Targets[k]
	var pols []*Policy
	if t != nil {
		delete(s.st.Targets, k)
		if len(t.Activities) > 0 {
			s.st.History = append(s.st.History, gone{c.Account, c.Region, in.ServiceNamespace, in.ResourceId, in.ScalableDimension, t.Activities})
		}
		for _, p := range t.Policies {
			pols = append(pols, p)
		}
	}
	s.mu.Unlock()
	if t == nil {
		return nil, core.Errorf(400, "ObjectNotFoundException", "No scalable target found for service namespace: %s, resource ID: %s, scalable dimension: %s",
			in.ServiceNamespace, in.ResourceId, in.ScalableDimension)
	}
	for _, p := range pols {
		s.dropPolicyAlarms(c.Account, c.Region, p)
	}
	return nil, nil
}

// ---- capacity of the target's service ----

func part(s, sep string, i int) string {
	p := strings.Split(s, sep)
	if i < len(p) {
		return p[i]
	}
	return ""
}

// capacity reads a target's capacity from its service: ECS services and
// DynamoDB tables and indexes; other targets report what pogi set last.
func (s *Service) capacity(r ref) int {
	switch {
	case r.dim == "ecs:service:DesiredCount":
		var out struct{ Services []struct{ DesiredCount int } }
		in := map[string]any{"cluster": part(r.id, "/", 1), "services": []string{part(r.id, "/", 2)}}
		if s.hub.Call(r.account, r.region, ecs, "DescribeServices", in, &out) == nil && len(out.Services) > 0 {
			return out.Services[0].DesiredCount
		}
	case strings.HasPrefix(r.dim, "dynamodb:"):
		if pt, err := s.throughput(r); err == nil {
			return pt[part(r.dim, ":", 2)]
		}
	}
	return r.own
}

// throughput reads the provisioned throughput of the table, or of the index a target names.
func (s *Service) throughput(r ref) (map[string]int, error) {
	type pt struct{ ReadCapacityUnits, WriteCapacityUnits int }
	var out struct {
		Table struct {
			ProvisionedThroughput  pt
			GlobalSecondaryIndexes []struct {
				IndexName             string
				ProvisionedThroughput pt
			}
		}
	}
	err := s.hub.Call(r.account, r.region, "DynamoDB_20120810", "DescribeTable", map[string]string{"TableName": part(r.id, "/", 1)}, &out)
	p := out.Table.ProvisionedThroughput
	if part(r.dim, ":", 1) == "index" {
		for _, g := range out.Table.GlobalSecondaryIndexes {
			if g.IndexName == part(r.id, "/", 3) {
				p = g.ProvisionedThroughput
			}
		}
	}
	return map[string]int{"ReadCapacityUnits": p.ReadCapacityUnits, "WriteCapacityUnits": p.WriteCapacityUnits}, err
}

// apply sets a target's capacity in its service.
// ponytail: Keyspaces, and the other namespaces, keep pogi's count only.
func (s *Service) apply(r ref, n int) error {
	switch {
	case r.dim == "ecs:service:DesiredCount":
		return s.hub.Call(r.account, r.region, ecs, "UpdateService",
			map[string]any{"cluster": part(r.id, "/", 1), "service": part(r.id, "/", 2), "desiredCount": n}, nil)
	case strings.HasPrefix(r.dim, "dynamodb:"):
		pt, err := s.throughput(r)
		if err != nil {
			return err
		}
		pt[part(r.dim, ":", 2)] = n
		in := map[string]any{"TableName": part(r.id, "/", 1)}
		if part(r.dim, ":", 1) == "index" {
			in["GlobalSecondaryIndexUpdates"] = []any{map[string]any{"Update": map[string]any{"IndexName": part(r.id, "/", 3), "ProvisionedThroughput": pt}}}
		} else {
			in["ProvisionedThroughput"] = pt
		}
		return s.hub.Call(r.account, r.region, "DynamoDB_20120810", "UpdateTable", in, nil)
	case r.dim == "lambda:function:ProvisionedConcurrency": // function:<name>:<qualifier>
		body, _ := json.Marshal(map[string]int{"ProvisionedConcurrentExecutions": n})
		path := "/2019-09-30/functions/" + url.PathEscape(part(r.id, ":", 1)) + "/provisioned-concurrency?Qualifier=" + url.QueryEscape(part(r.id, ":", 2))
		if st, _, b := s.hub.Do(r.account, r.region, "lambda", http.MethodPut, path, http.Header{"Content-Type": {"application/json"}}, body); st >= 300 {
			s.hub.Log.Info("application-autoscaling: Lambda took no provisioned concurrency, pogi keeps its own count", "function", r.id, "status", st,
				"body", string(b))
		}
	}
	return nil
}

// what is how a dimension's capacity is named in an activity.
func what(dim string) string {
	switch last := dim[strings.LastIndex(dim, ":")+1:]; last {
	case "DesiredCount":
		return "desired count"
	case "ReadCapacityUnits":
		return "read capacity units"
	case "WriteCapacityUnits":
		return "write capacity units"
	case "ProvisionedConcurrency":
		return "provisioned concurrency"
	default:
		var w []string
		start := 0
		for i := 1; i <= len(last); i++ {
			if i == len(last) || last[i] >= 'A' && last[i] <= 'Z' {
				w = append(w, strings.ToLower(last[start:i]))
				start = i
			}
		}
		return strings.Join(w, " ")
	}
}

// activityLasts is how long a scaling activity stays in progress before it reads Successful.
const activityLasts = 3 * time.Second

// scale sets a target's capacity and records the activity.
func (s *Service) scale(r ref, n int, cause string) {
	err := s.apply(r, n)
	s.mu.Lock()
	t := s.st.Targets[key(r.account, r.region, r.ns, r.id, r.dim)]
	if t == nil {
		s.mu.Unlock()
		return
	}
	now := core.Time(time.Now().UTC())
	a := Activity{ActivityId: core.UUID(), ServiceNamespace: r.ns, ResourceId: r.id, ScalableDimension: r.dim,
		Description: fmt.Sprintf("Setting %s to %d.", what(r.dim), n), Cause: cause, StartTime: now, StatusCode: "InProgress"}
	if err != nil {
		a.StatusCode, a.StatusMessage, a.EndTime = "Failed", core.AsError(err).Msg, &now
	} else {
		t.Capacity = n
	}
	for i := range t.Activities { // a newer change overrides one still in progress
		if o := &t.Activities[i]; o.StatusCode == "InProgress" {
			o.StatusCode, o.EndTime = "Overridden", &now
			o.StatusMessage = fmt.Sprintf("Successfully set %s to %s. Found it was later changed to %d.", what(r.dim), setTo(o.Description), n)
		}
	}
	t.Activities = append([]Activity{a}, t.Activities[:min(len(t.Activities), 99)]...)
	pols := make([]*Policy, 0, len(t.Policies))
	for _, p := range t.Policies {
		pols = append(pols, p)
	}
	s.mu.Unlock()
	if err == nil {
		for _, p := range pols {
			s.refreshAlarms(r.account, r.region, p, n)
		}
	}
}

// setTo is the number an activity's description says it sets: "Setting <what> to N." gives N.
func setTo(desc string) string {
	return strings.TrimSuffix(desc[strings.LastIndex(desc, " ")+1:], ".")
}

// settle ends the activities that have run long enough; lock held.
func (t *target) settle(now time.Time) {
	for i := range t.Activities {
		a := &t.Activities[i]
		if a.StatusCode != "InProgress" || now.Sub(time.Time(a.StartTime)) < activityLasts {
			continue
		}
		end := core.Time(time.Time(a.StartTime).Add(activityLasts))
		a.StatusCode, a.EndTime = "Successful", &end
		a.StatusMessage = fmt.Sprintf("Successfully set %s to %s. Change successfully fulfilled by %s.", what(t.ScalableDimension), setTo(a.Description), t.ServiceNamespace)
	}
}

// ---- policies ----

func (s *Service) putPolicy(c *core.Ctx, in *Policy) (any, error) {
	s.pmu.Lock()
	defer s.pmu.Unlock()
	p := *in
	p.PolicyType, p.Alarms = cmp.Or(p.PolicyType, "StepScaling"), []autoscaling.Alarm{}
	s.mu.Lock()
	t, err := s.target(c, p.ServiceNamespace, p.ResourceId, p.ScalableDimension)
	if err != nil {
		s.mu.Unlock()
		return nil, err
	}
	old := t.Policies[p.PolicyName]
	var lerr error
	switch {
	case old != nil && (old.PolicyType == "StepScaling") != (p.PolicyType == "StepScaling"):
		lerr = validation("You cannot change a StepScaling policy to a non StepScaling policy, or vice versa.")
	default:
		lerr = checkPolicy(&p)
	}
	if lerr == nil && p.PolicyType == "TargetTrackingScaling" {
		for n, o := range t.Policies {
			if n != p.PolicyName && o.PolicyType == "TargetTrackingScaling" && sameMetric(o.tracking(), p.tracking()) {
				lerr = validation("Only one TargetTrackingScaling policy for a given metric specification is allowed.")
			}
		}
	}
	if lerr != nil {
		s.mu.Unlock()
		return nil, lerr
	}
	var stale []autoscaling.Alarm
	if old != nil {
		p.PolicyARN, p.CreationTime, stale = old.PolicyARN, old.CreationTime, old.Alarms
	} else {
		p.PolicyARN = c.ARN("autoscaling", "scalingPolicy:"+core.UUID()+":resource/"+p.ServiceNamespace+"/"+p.ResourceId+":policyName/"+p.PolicyName)
		p.CreationTime = core.Time(time.Now().UTC())
	}
	t.Policies[p.PolicyName] = &p
	r := t.ref()
	s.mu.Unlock()
	autoscaling.DeleteAlarms(s.hub, c.Account, c.Region, stale)
	if p.PolicyType == "TargetTrackingScaling" {
		alarms := s.putAlarms(r, &p, s.capacity(r))
		s.mu.Lock()
		if cur := t.Policies[p.PolicyName]; cur != nil && cur.PolicyARN == p.PolicyARN {
			cur.Alarms = alarms
		}
		s.mu.Unlock()
		return map[string]any{"PolicyARN": p.PolicyARN, "Alarms": alarms}, nil
	}
	return map[string]any{"PolicyARN": p.PolicyARN, "Alarms": []autoscaling.Alarm{}}, nil
}

// alarmSpec is one CloudWatch alarm of a target tracking policy.
type alarmSpec struct {
	kind, op, stat string
	metric         string
	period, evals  int
	limit          float64
}

// alarmSet lists the alarms AWS makes for a target tracking policy. DynamoDB and Keyspaces get four:
// two on consumed units (against the target, scaled to the provisioned units) and two that
// watch the provisioned units themselves; the others get a high and a low alarm on their metric.
func alarmSet(r ref, tr *autoscaling.Tracking, prov int) (string, []autoscaling.Dimension, []alarmSpec) {
	rw := strings.TrimSuffix(part(r.dim, ":", 2), "CapacityUnits") // Read or Write
	switch {
	case strings.HasPrefix(r.dim, "dynamodb:") || strings.HasPrefix(r.dim, "cassandra:"):
		ns, ctr := "AWS/DynamoDB", ""
		dims := []autoscaling.Dimension{{Name: "TableName", Value: part(r.id, "/", 1)}}
		if strings.HasPrefix(r.dim, "cassandra:") {
			ns, ctr = "AWS/Cassandra", "Cassandra"
			dims = []autoscaling.Dimension{{Name: "Keyspace", Value: part(r.id, "/", 1)}, {Name: "TableName", Value: part(r.id, "/", 3)}}
		} else if part(r.dim, ":", 1) == "index" {
			dims = append(dims, autoscaling.Dimension{Name: "GlobalSecondaryIndexName", Value: part(r.id, "/", 3)})
		}
		consumed, provisioned := "Consumed"+rw+"CapacityUnits", "Provisioned"+rw+"CapacityUnits"
		specs := []alarmSpec{{"AlarmHigh", "GreaterThanThreshold", "Sum", consumed, 60, 2, tr.TargetValue / 100 * 60 * float64(prov)}}
		if !tr.DisableScaleIn { // a policy that cannot scale in gets no alarm asking it to
			specs = append(specs, alarmSpec{"AlarmLow", "LessThanThreshold", "Sum", consumed, 60, 15, (tr.TargetValue - 20) / 100 * 60 * float64(prov)})
		}
		return ns, dims, append(specs,
			alarmSpec{ctr + "ProvisionedCapacityHigh", "GreaterThanThreshold", "Average", provisioned, 300, 3, float64(prov)},
			alarmSpec{ctr + "ProvisionedCapacityLow", "LessThanThreshold", "Average", provisioned, 300, 3, float64(prov)})
	}
	m := metric(tr, r.ns, r.id)
	specs := []alarmSpec{{"AlarmHigh", "GreaterThanThreshold", m.Statistic, m.MetricName, 60, 3, tr.TargetValue}}
	if !tr.DisableScaleIn {
		specs = append(specs, alarmSpec{"AlarmLow", "LessThanThreshold", m.Statistic, m.MetricName, 60, 15, tr.TargetValue * 0.9})
	}
	return m.Namespace, m.Dimensions, specs
}

// putAlarms makes a target tracking policy's alarms, named as AWS names them and acting on the policy.
func (s *Service) putAlarms(r ref, p *Policy, prov int) []autoscaling.Alarm {
	out := []autoscaling.Alarm{}
	ns, dims, specs := alarmSet(r, p.tracking(), prov)
	for _, a := range specs {
		name := "TargetTracking-" + p.ResourceId + "-" + a.kind + "-" + core.UUID()
		if s.hub.Call(r.account, r.region, cwTarget, "PutMetricAlarm", alarmInput(name, p, ns, dims, a), nil) == nil {
			out = append(out, autoscaling.Alarm{AlarmName: name, AlarmARN: core.ARN("cloudwatch", r.region, r.account, "alarm:"+name)})
		}
	}
	return out
}

func alarmInput(name string, p *Policy, ns string, dims []autoscaling.Dimension, a alarmSpec) map[string]any {
	in := map[string]any{"AlarmName": name, "AlarmActions": []string{p.PolicyARN + ":createdBy/" + core.UUID()}, "Namespace": ns, "MetricName": a.metric,
		"Dimensions": dims, "Statistic": a.stat, "Period": a.period, "EvaluationPeriods": a.evals, "Threshold": a.limit, "ComparisonOperator": a.op,
		"AlarmDescription": "DO NOT EDIT OR DELETE. For TargetTrackingScaling policy " + p.PolicyARN + "."}
	if c := p.tracking().CustomizedMetricSpecification; c != nil && c.Unit != "" {
		in["Unit"] = c.Unit
	}
	return in
}

// refreshAlarms rewrites the alarms of a target tracking policy after its capacity moved, so
// their thresholds follow the provisioned units.
func (s *Service) refreshAlarms(account, region string, p *Policy, prov int) {
	if p.PolicyType != "TargetTrackingScaling" || !(strings.HasPrefix(p.ScalableDimension, "dynamodb:") || strings.HasPrefix(p.ScalableDimension, "cassandra:")) {
		return
	}
	s.mu.Lock()
	alarms := append([]autoscaling.Alarm(nil), p.Alarms...)
	r := ref{account: account, region: region, ns: p.ServiceNamespace, id: p.ResourceId, dim: p.ScalableDimension}
	tr := p.tracking()
	s.mu.Unlock()
	ns, dims, specs := alarmSet(r, tr, prov)
	for _, al := range alarms {
		for _, a := range specs {
			if strings.Contains(al.AlarmName, "-"+a.kind+"-") {
				s.hub.Call(account, region, cwTarget, "PutMetricAlarm", alarmInput(al.AlarmName, p, ns, dims, a), nil)
			}
		}
	}
}

// metric is the CloudWatch metric a target tracking configuration follows.
func metric(t *autoscaling.Tracking, ns, id string) autoscaling.Metric {
	if c := t.CustomizedMetricSpecification; c != nil {
		return autoscaling.Metric{Namespace: c.Namespace, MetricName: c.MetricName, Statistic: cmp.Or(c.Statistic, "Average"), Dimensions: c.Dimensions}
	}
	kind := ""
	if p := t.PredefinedMetricSpecification; p != nil {
		kind = p.PredefinedMetricType
		if kind == "ALBRequestCountPerTarget" {
			return autoscaling.RequestsPerTarget(p.ResourceLabel)
		}
	}
	type dim = autoscaling.Dimension
	switch kind {
	case "ECSServiceAverageCPUUtilization", "ECSServiceAverageMemoryUtilization":
		name := strings.TrimSuffix(strings.TrimPrefix(kind, "ECSServiceAverage"), "Utilization") + "Utilization"
		return autoscaling.Metric{Namespace: "AWS/ECS", MetricName: name, Statistic: "Average",
			Dimensions: []dim{{Name: "ClusterName", Value: part(id, "/", 1)}, {Name: "ServiceName", Value: part(id, "/", 2)}}}
	case "LambdaProvisionedConcurrencyUtilization":
		fn := part(id, ":", 1)
		return autoscaling.Metric{Namespace: "AWS/Lambda", MetricName: "ProvisionedConcurrencyUtilization", Statistic: "Average",
			Dimensions: []dim{{Name: "FunctionName", Value: fn}, {Name: "Resource", Value: fn + ":" + part(id, ":", 2)}}}
	}
	return autoscaling.Metric{Namespace: "AWS/" + ns, MetricName: kind, Statistic: "Average"}
}

func (s *Service) describePolicies(c *core.Ctx, in *struct {
	ServiceNamespace, ResourceId, ScalableDimension, NextToken string
	PolicyNames                                                []string
	MaxResults                                                 int
}) (any, error) {
	var ids []string
	if in.ResourceId != "" {
		ids = []string{in.ResourceId}
	}
	if err := dimsOf(ids, in.ScalableDimension, false); err != nil {
		return nil, err
	}
	s.mu.Lock()
	all := []Policy{}
	for _, k := range core.SortedKeys(s.st.Targets) {
		if t := s.st.Targets[k]; t.selects(c, in.ServiceNamespace, ids, in.ScalableDimension) {
			for _, n := range core.SortedKeys(t.Policies) {
				if len(in.PolicyNames) == 0 || slices.Contains(in.PolicyNames, n) {
					all = append(all, *t.Policies[n])
				}
			}
		}
	}
	s.mu.Unlock()
	from, to, next, err := page(len(all), in.MaxResults, in.NextToken)
	if err != nil {
		return nil, err
	}
	out := all[from:to]
	for i := range out { // the alarms that name the policy, the customer's too
		out[i].Alarms = s.alarmsOf(c.Account, c.Region, out[i].PolicyARN, out[i].Alarms)
	}
	res := map[string]any{"ScalingPolicies": out}
	if next != "" {
		res["NextToken"] = next
	}
	return res, nil
}

// alarmsOf lists the alarms that act on a policy; without CloudWatch it keeps what it has.
func (s *Service) alarmsOf(account, region, policyARN string, have []autoscaling.Alarm) []autoscaling.Alarm {
	var out struct {
		MetricAlarms []struct{ AlarmName, AlarmArn string }
	}
	if s.hub.Call(account, region, cwTarget, "DescribeAlarms", map[string]any{"ActionPrefix": policyARN}, &out) != nil {
		return slices.Clone(have)
	}
	al := []autoscaling.Alarm{}
	for _, a := range out.MetricAlarms {
		al = append(al, autoscaling.Alarm{AlarmName: a.AlarmName, AlarmARN: a.AlarmArn})
	}
	return al
}

// dropPolicyAlarms removes a deleted policy from the alarms that name it: its own alarms go,
// a customer's alarm stays without the policy as an action.
func (s *Service) dropPolicyAlarms(account, region string, p *Policy) {
	var out struct{ MetricAlarms []map[string]any }
	if s.hub.Call(account, region, cwTarget, "DescribeAlarms", map[string]any{"ActionPrefix": p.PolicyARN}, &out) != nil {
		autoscaling.DeleteAlarms(s.hub, account, region, p.Alarms)
		return
	}
	var own []autoscaling.Alarm
	for _, a := range out.MetricAlarms {
		name, _ := a["AlarmName"].(string)
		if strings.HasPrefix(name, "TargetTracking-") {
			own = append(own, autoscaling.Alarm{AlarmName: name})
			continue
		}
		for _, k := range []string{"AlarmArn", "AlarmConfigurationUpdatedTimestamp", "StateValue", "StateReason", "StateReasonData", "StateUpdatedTimestamp", "StateTransitionedTimestamp"} {
			delete(a, k)
		}
		for _, k := range []string{"AlarmActions", "OKActions", "InsufficientDataActions"} {
			var keep []string
			l, _ := a[k].([]any)
			for _, x := range l {
				if x, _ := x.(string); !strings.HasPrefix(x, p.PolicyARN) {
					keep = append(keep, x)
				}
			}
			a[k] = keep
		}
		s.hub.Call(account, region, cwTarget, "PutMetricAlarm", a, nil)
	}
	autoscaling.DeleteAlarms(s.hub, account, region, append(own, p.Alarms...))
}

func (s *Service) deletePolicy(c *core.Ctx, in *struct{ PolicyName, ServiceNamespace, ResourceId, ScalableDimension string }) (any, error) {
	s.mu.Lock()
	var p *Policy
	if t := s.st.Targets[key(c.Account, c.Region, in.ServiceNamespace, in.ResourceId, in.ScalableDimension)]; t != nil {
		if p = t.Policies[in.PolicyName]; p != nil {
			delete(t.Policies, in.PolicyName)
		}
	}
	s.mu.Unlock()
	if p == nil {
		return nil, core.Errorf(400, "ObjectNotFoundException", "No scaling policy found for service namespace: %s, resource ID: %s, scalable dimension: %s, policy name: %s",
			in.ServiceNamespace, in.ResourceId, in.ScalableDimension, in.PolicyName)
	}
	s.dropPolicyAlarms(c.Account, c.Region, p)
	return nil, nil
}

// forecast answers GetPredictiveScalingForecast for a predictive policy. pogi has no load history,
// so every slot is NaN, as AWS answers a service that has none.
func (s *Service) forecast(c *core.Ctx, in *struct {
	ServiceNamespace, ResourceId, ScalableDimension, PolicyName string
	StartTime, EndTime                                          float64
}) (any, error) {
	if in.ServiceNamespace != "ecs" {
		return nil, core.Errorf(400, "AccessDeniedException", "GetPredictiveScalingForecast is not supported.")
	}
	s.mu.Lock()
	t, err := s.target(c, in.ServiceNamespace, in.ResourceId, in.ScalableDimension)
	var p *Policy
	if err == nil {
		p = t.Policies[in.PolicyName]
	}
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if p == nil || p.PolicyType != "PredictiveScaling" {
		return nil, validation("No predictive scaling policy with the name %s found. Verify the policy name and try again.", in.PolicyName)
	}
	var cfg struct{ MetricSpecifications []json.RawMessage }
	json.Unmarshal(p.PredictiveScalingPolicyConfiguration, &cfg)
	stamps, vals := []float64{}, []string{}
	for h := time.Unix(int64(in.StartTime), 0).UTC().Truncate(time.Hour); float64(h.Unix()) < in.EndTime; h = h.Add(time.Hour) {
		if float64(h.Unix()) >= in.StartTime {
			stamps, vals = append(stamps, float64(h.Unix())), append(vals, "NaN")
		}
	}
	loads := []any{}
	for _, m := range cfg.MetricSpecifications {
		loads = append(loads, map[string]any{"Timestamps": stamps, "Values": vals, "MetricSpecification": m})
	}
	return map[string]any{"LoadForecast": loads, "CapacityForecast": map[string]any{"Timestamps": stamps, "Values": vals},
		"UpdateTime": float64(time.Now().Unix())}, nil
}

// policy finds a policy by ARN; lock held.
func (s *Service) policy(arn string) (*target, *Policy) {
	for _, t := range s.st.Targets {
		for _, p := range t.Policies {
			if p.PolicyARN == arn {
				return t, p
			}
		}
	}
	return nil, nil
}

// deliver runs the policy of an alarm action Auto Scaling handed on: its
// ARN names application-autoscaling where the policy's says autoscaling,
// and AWS adds a ":createdBy/<uuid>" suffix to what alarms act on.
func (s *Service) deliver(arn string, m *core.Message) error {
	arn = strings.Replace(arn, ":application-autoscaling:", ":autoscaling:", 1)
	arn, _, _ = strings.Cut(arn, ":createdBy/")
	_, region, account, _, _ := core.ParseARN(arn)
	s.mu.Lock()
	t, p := s.policy(arn)
	var pol Policy
	var r ref
	var sus Suspended
	if p != nil {
		pol, r = *p, t.ref()
		if t.SuspendedState != nil {
			sus = *t.SuspendedState
		}
	}
	s.mu.Unlock()
	if p == nil {
		return fmt.Errorf("no scaling policy %s", arn)
	}
	a := autoscaling.ReadSignal(s.hub, account, region, m)
	if a.High && sus.DynamicScalingOutSuspended || !a.High && sus.DynamicScalingInSuspended {
		return nil
	}
	cur := s.capacity(r)
	want := cur
	switch pol.PolicyType {
	case "StepScaling":
		sc := pol.step()
		if adj, ok := autoscaling.Step(sc.StepAdjustments, a.Breach()); ok {
			want = autoscaling.Adjust(cur, sc.AdjustmentType, adj, deref(sc.MinAdjustmentMagnitude))
		}
	case "TargetTrackingScaling":
		tr := pol.tracking()
		want = autoscaling.Track(cur, a.Ratio(tr.TargetValue), a.High, tr.DisableScaleIn)
	}
	if want = min(max(want, r.min), r.max); want != cur {
		s.scale(r, want, "monitor alarm "+a.AlarmName+" in state "+a.NewStateValue+" triggered policy "+pol.PolicyName)
	}
	return nil
}

func deref(p *int) int {
	if p == nil {
		return 0
	}
	return *p
}

// ---- scheduled actions ----

func (s *Service) putAction(c *core.Ctx, in *Action) (any, error) {
	a := &action{Action: *in}
	if err := checkActionName(a.ScheduledActionName); err != nil {
		return nil, err
	}
	s.mu.Lock()
	t, err := s.target(c, a.ServiceNamespace, a.ResourceId, a.ScalableDimension)
	var old *action
	if err == nil {
		old = t.Actions[a.ScheduledActionName]
	}
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if old != nil && a.Schedule == "" { // an update keeps what it does not name
		a.Schedule, a.Timezone = old.Schedule, cmp.Or(a.Timezone, old.Timezone)
	}
	switch {
	case a.Schedule == "":
		return nil, validation("Schedule must be set")
	case a.StartTime != nil && a.EndTime != nil && !time.Time(*a.StartTime).Before(time.Time(*a.EndTime)):
		return nil, validation("StartTime must be before EndTime")
	}
	if err := checkSchedule(a.Schedule); err != nil {
		return nil, err
	}
	if err := checkTimezone(a.Timezone); err != nil {
		return nil, err
	}
	if ta := a.ScalableTargetAction; ta != nil && ta.MinCapacity != nil && ta.MaxCapacity != nil && *ta.MaxCapacity < *ta.MinCapacity {
		return nil, validation("Maximum capacity cannot be less than minimum capacity")
	}
	a.Next = a.next(time.Now())
	s.mu.Lock()
	defer s.mu.Unlock()
	if t = s.st.Targets[key(c.Account, c.Region, a.ServiceNamespace, a.ResourceId, a.ScalableDimension)]; t == nil {
		return nil, core.Errorf(400, "ObjectNotFoundException", "No scalable target registered for service namespace: %s, resource ID: %s, scalable dimension: %s",
			a.ServiceNamespace, a.ResourceId, a.ScalableDimension)
	}
	if old = t.Actions[a.ScheduledActionName]; old != nil {
		a.ScheduledActionARN, a.CreationTime = old.ScheduledActionARN, old.CreationTime
	} else {
		a.ScheduledActionARN = c.ARN("autoscaling", "scheduledAction:"+core.UUID()+":resource/"+a.ServiceNamespace+"/"+a.ResourceId+
			":scheduledActionName/"+a.ScheduledActionName)
		a.CreationTime = core.Time(time.Now().UTC())
	}
	t.Actions[a.ScheduledActionName] = a
	return nil, nil
}

// next is when a scheduled action runs after t, within its start and end.
func (a *action) next(t time.Time) time.Time {
	sched, err := events.ParseSchedule(a.Schedule)
	loc, lerr := time.LoadLocation(cmp.Or(a.Timezone, "UTC"))
	if err != nil || lerr != nil {
		return time.Time{}
	}
	if a.StartTime != nil && time.Time(*a.StartTime).After(t) {
		t = time.Time(*a.StartTime).Add(-time.Second)
	}
	n := sched.Next(t.In(loc))
	if a.EndTime != nil && n.After(time.Time(*a.EndTime)) {
		return time.Time{}
	}
	return n
}

// Tick runs due scheduled actions; it runs every 10 seconds.
func (s *Service) Tick(now time.Time) {
	type due struct {
		r     ref
		cause string
	}
	var refs []due
	s.mu.Lock()
	for _, k := range core.SortedKeys(s.st.Targets) {
		t := s.st.Targets[k]
		t.settle(now)
		if t.SuspendedState != nil && t.SuspendedState.ScheduledScalingSuspended {
			continue
		}
		for _, n := range core.SortedKeys(t.Actions) {
			a := t.Actions[n]
			if a.Next.IsZero() || now.Before(a.Next) {
				continue
			}
			if ta := a.ScalableTargetAction; ta != nil && ta.MinCapacity != nil {
				t.MinCapacity = *ta.MinCapacity
			}
			if ta := a.ScalableTargetAction; ta != nil && ta.MaxCapacity != nil {
				t.MaxCapacity = *ta.MaxCapacity
			}
			a.Next = a.next(now)
			refs = append(refs, due{t.ref(), "scheduled action name " + n + " was triggered"})
		}
	}
	s.mu.Unlock()
	for _, d := range refs {
		s.clamp(d.r, d.cause)
	}
}

func (s *Service) describeActions(c *core.Ctx, in *struct {
	ServiceNamespace, ResourceId, ScalableDimension, NextToken string
	ScheduledActionNames                                       []string
	MaxResults                                                 int
}) (any, error) {
	var ids []string
	if in.ResourceId != "" {
		ids = []string{in.ResourceId}
	}
	if err := dimsOf(ids, in.ScalableDimension, false); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	all := []Action{}
	for _, k := range core.SortedKeys(s.st.Targets) {
		if t := s.st.Targets[k]; t.selects(c, in.ServiceNamespace, ids, in.ScalableDimension) {
			for _, n := range core.SortedKeys(t.Actions) {
				if len(in.ScheduledActionNames) == 0 || slices.Contains(in.ScheduledActionNames, n) {
					all = append(all, t.Actions[n].Action)
				}
			}
		}
	}
	from, to, next, err := page(len(all), in.MaxResults, in.NextToken)
	if err != nil {
		return nil, err
	}
	out := map[string]any{"ScheduledActions": all[from:to]}
	if next != "" {
		out["NextToken"] = next
	}
	return out, nil
}

func (s *Service) deleteAction(c *core.Ctx, in *struct{ ServiceNamespace, ScheduledActionName, ResourceId, ScalableDimension string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, err := s.target(c, in.ServiceNamespace, in.ResourceId, in.ScalableDimension)
	if err == nil && t.Actions[in.ScheduledActionName] == nil {
		err = core.Errorf(400, "ObjectNotFoundException", "No scheduled action found for service namespace: %s, scalable target ID: %s, scheduled action name: %s",
			in.ServiceNamespace, t.uid(), in.ScheduledActionName)
	}
	if err != nil {
		return nil, err
	}
	delete(t.Actions, in.ScheduledActionName)
	return nil, nil
}

func (s *Service) describeActivities(c *core.Ctx, in *struct {
	ServiceNamespace, ResourceId, ScalableDimension, NextToken string
	MaxResults                                                 int
}) (any, error) {
	var ids []string
	if in.ResourceId != "" {
		ids = []string{in.ResourceId}
	}
	if err := dimsOf(ids, in.ScalableDimension, false); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	all := []Activity{}
	for _, k := range core.SortedKeys(s.st.Targets) {
		if t := s.st.Targets[k]; t.selects(c, in.ServiceNamespace, ids, in.ScalableDimension) {
			t.settle(time.Now())
			all = append(all, t.Activities...)
		}
	}
	for _, h := range s.st.History {
		if h.Account == c.Account && h.Region == c.Region && h.Namespace == in.ServiceNamespace && (in.ResourceId == "" || h.ResourceId == in.ResourceId) &&
			(in.ScalableDimension == "" || h.Dimension == in.ScalableDimension) && s.st.Targets[key(h.Account, h.Region, h.Namespace, h.ResourceId, h.Dimension)] == nil {
			all = append(all, h.Activities...)
		}
	}
	from, to, next, err := page(len(all), in.MaxResults, in.NextToken)
	if err != nil {
		return nil, err
	}
	out := map[string]any{"ScalingActivities": all[from:to]}
	if next != "" {
		out["NextToken"] = next
	}
	return out, nil
}

// ---- tags ----

var targetARNID = regexp.MustCompile(`^[0-9a-f]+$`)

// byARN finds a target by its ARN; lock held. A malformed ARN is refused the way AWS refuses
// one it cannot place; a well-formed one for no target is not found.
func (s *Service) byARN(arn string) (*target, error) {
	svc, _, _, res, ok := core.ParseARN(arn)
	if id, found := strings.CutPrefix(res, "scalable-target/"); !ok || svc != "application-autoscaling" || !found || !targetARNID.MatchString(id) {
		return nil, validation("Access Denied")
	}
	for _, t := range s.st.Targets {
		if t.ScalableTargetARN == arn {
			return t, nil
		}
	}
	return nil, core.Errorf(400, "ResourceNotFoundException", "Scalable Target not found")
}

func (s *Service) tagResource(c *core.Ctx, in *struct {
	ResourceARN string
	Tags        map[string]string
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, err := s.byARN(in.ResourceARN)
	if err != nil {
		return nil, err
	}
	if err := checkTags(in.Tags); err != nil {
		return nil, err
	}
	merged := map[string]string{}
	for k, v := range t.Tags {
		merged[k] = v
	}
	for k, v := range in.Tags {
		merged[k] = v
	}
	if len(merged) > 50 {
		return nil, validation("The resultant tag set must not have more than 50 user tags.")
	}
	t.Tags = merged
	return nil, nil
}

func (s *Service) untagResource(c *core.Ctx, in *struct {
	ResourceARN string
	TagKeys     []string
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, err := s.byARN(in.ResourceARN)
	if err != nil {
		return nil, err
	}
	for _, k := range in.TagKeys {
		if strings.HasPrefix(strings.ToLower(k), "aws:") {
			return nil, validation("Caller is an end user and not allowed to mutate system tags")
		}
	}
	for _, k := range in.TagKeys {
		delete(t.Tags, k)
	}
	return nil, nil
}

func (s *Service) listTags(c *core.Ctx, in *struct{ ResourceARN string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, err := s.byARN(in.ResourceARN)
	if err != nil {
		return nil, err
	}
	tags := map[string]string{}
	for k, v := range t.Tags {
		tags[k] = v
	}
	return map[string]any{"Tags": tags}, nil
}

// ---- console ----

// Resources lists scalable targets.
func (s *Service) Resources() []core.Table {
	s.mu.Lock()
	defer s.mu.Unlock()
	tb := core.Table{Name: "Scalable targets", Columns: []string{"Resource", "Dimension", "Min", "Max", "Policies", "Region", "Account"}}
	for _, k := range core.SortedKeys(s.st.Targets) {
		t := s.st.Targets[k]
		tb.Rows = append(tb.Rows, []string{t.ResourceId, t.ScalableDimension, strconv.Itoa(t.MinCapacity), strconv.Itoa(t.MaxCapacity),
			strconv.Itoa(len(t.Policies)), t.Region, t.Account})
	}
	return []core.Table{tb}
}

// Inspect returns a target with its policies and actions.
func (s *Service) Inspect(table, id string) any {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, t := range s.st.Targets {
		if t.ResourceId == id {
			b, _ := json.Marshal(t)
			var v any
			json.Unmarshal(b, &v)
			return v
		}
	}
	return nil
}
