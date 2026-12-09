// Package codedeploy emulates AWS CodeDeploy (JSON 1.1): applications,
// deployment groups, deployment configs and deployments. Lambda deployments
// run their BeforeAllowTraffic and AfterAllowTraffic hooks and shift an
// alias' traffic in canary or linear steps, rolling back to the current
// version on a failed hook, an alarm in ALARM or StopDeployment. ECS
// blue/green deployments use the same engine (see ecs.go); Server
// deployments are metadata.
package codedeploy

import (
	"archive/zip"
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/nrndev/pogi/internal/core"
	"go.yaml.in/yaml/v3"
)

// Service is the CodeDeploy emulator.
type Service struct {
	hub  *core.Hub
	rpc  *core.RPC
	stop func()
	mu   sync.Mutex
	st   state
}

type state struct {
	Apps        map[string]*App           `json:"applications"`        // account/region/name
	Groups      map[string]map[string]any `json:"deploymentGroups"`    // account/region/app/name, in the API's shape
	Configs     map[string]*Config        `json:"deploymentConfigs"`   // account/region/name; the predefined ones are not stored
	Deployments map[string]*Deployment    `json:"deployments"`         // account/region/id
	Tags        map[string][]Tag          `json:"tags,omitempty"`      // ARN → tags
	Instances   map[string]*Instance      `json:"instances,omitempty"` // account/region/name
	Revisions   map[string][]*Revision    `json:"revisions,omitempty"` // account/region/app
}

func newState() state {
	return state{Apps: map[string]*App{}, Groups: map[string]map[string]any{}, Configs: map[string]*Config{},
		Deployments: map[string]*Deployment{}, Tags: map[string][]Tag{}, Instances: map[string]*Instance{}, Revisions: map[string][]*Revision{}}
}

// App is an application.
type App struct {
	ApplicationID   string    `json:"applicationId"`
	ApplicationName string    `json:"applicationName"`
	CreateTime      core.Time `json:"createTime"`
	LinkedToGitHub  bool      `json:"linkedToGitHub"`
	ComputePlatform string    `json:"computePlatform"`
}

// Config is a deployment config.
type Config struct {
	DeploymentConfigID   string          `json:"deploymentConfigId"`
	DeploymentConfigName string          `json:"deploymentConfigName"`
	MinimumHealthyHosts  *Hosts          `json:"minimumHealthyHosts,omitempty"`
	CreateTime           core.Time       `json:"createTime"`
	ComputePlatform      string          `json:"computePlatform"`
	TrafficRoutingConfig *Routing        `json:"trafficRoutingConfig,omitempty"`
	ZonalConfig          json.RawMessage `json:"zonalConfig,omitempty"`
}

// Hosts is how many hosts must stay healthy (Server deployments).
type Hosts struct {
	Type  string `json:"type"`
	Value int    `json:"value"`
}

// Routing is how a Lambda or ECS deployment shifts traffic.
type Routing struct {
	Type            string `json:"type"` // AllAtOnce | TimeBasedCanary | TimeBasedLinear
	TimeBasedCanary *struct {
		CanaryPercentage int `json:"canaryPercentage"`
		CanaryInterval   int `json:"canaryInterval"`
	} `json:"timeBasedCanary,omitempty"`
	TimeBasedLinear *struct {
		LinearPercentage int `json:"linearPercentage"`
		LinearInterval   int `json:"linearInterval"`
	} `json:"timeBasedLinear,omitempty"`
}

// step is a routing's percentage per step and minutes between steps.
func (r *Routing) step() (pct, minutes int) {
	switch {
	case r != nil && r.TimeBasedCanary != nil && r.Type == "TimeBasedCanary":
		return r.TimeBasedCanary.CanaryPercentage, r.TimeBasedCanary.CanaryInterval
	case r != nil && r.TimeBasedLinear != nil && r.Type == "TimeBasedLinear":
		return r.TimeBasedLinear.LinearPercentage, r.TimeBasedLinear.LinearInterval
	}
	return 100, 0
}

// next is the target version's weight after weight w, and how long w stays:
// linear steps add their percentage, a canary goes to 100 after its first.
func (r *Routing) next(w int) (int, time.Duration) {
	pct, minutes := r.step()
	if w > 0 && r != nil && r.Type == "TimeBasedCanary" {
		pct = 100
	}
	return min(100, w+pct), time.Duration(minutes) * time.Minute
}

// predefined are the CodeDeployDefault.* configs.
var predefined = func() map[string]*Config {
	out := map[string]*Config{}
	add := func(name, platform string, hosts *Hosts, routing string) {
		sum := sha256.Sum256([]byte(name))
		c := &Config{DeploymentConfigID: hex.EncodeToString(sum[:16]), DeploymentConfigName: "CodeDeployDefault." + name,
			ComputePlatform: platform, MinimumHealthyHosts: hosts}
		if routing != "" {
			json.Unmarshal([]byte(routing), &c.TrafficRoutingConfig)
		}
		out[c.DeploymentConfigName] = c
	}
	add("AllAtOnce", "Server", &Hosts{"FLEET_PERCENT", 0}, "")
	add("HalfAtATime", "Server", &Hosts{"FLEET_PERCENT", 50}, "")
	add("OneAtATime", "Server", &Hosts{"HOST_COUNT", 1}, "")
	for _, p := range []string{"Lambda", "ECS"} {
		add(p+"AllAtOnce", p, nil, `{"type":"AllAtOnce"}`)
	}
	canary := `{"type":"TimeBasedCanary","timeBasedCanary":{"canaryPercentage":10,"canaryInterval":%d}}`
	linear := `{"type":"TimeBasedLinear","timeBasedLinear":{"linearPercentage":10,"linearInterval":%d}}`
	for _, m := range []int{5, 10, 15, 30} {
		add(fmt.Sprintf("LambdaCanary10Percent%dMinutes", m), "Lambda", nil, fmt.Sprintf(canary, m))
	}
	for name, m := range map[string]int{"1Minute": 1, "2Minutes": 2, "3Minutes": 3, "10Minutes": 10} {
		add("LambdaLinear10PercentEvery"+name, "Lambda", nil, fmt.Sprintf(linear, m))
	}
	for _, m := range []int{5, 15} {
		add(fmt.Sprintf("ECSCanary10Percent%dMinutes", m), "ECS", nil, fmt.Sprintf(canary, m))
	}
	for _, m := range []int{1, 3} {
		add(fmt.Sprintf("ECSLinear10PercentEvery%dMinutes", m), "ECS", nil, fmt.Sprintf(linear, m))
	}
	return out
}()

// Deployment is a deployment in the API's shape, plus the progress of a
// Lambda deployment.
type Deployment struct {
	ApplicationName          string          `json:"applicationName"`
	DeploymentGroupName      string          `json:"deploymentGroupName"`
	DeploymentConfigName     string          `json:"deploymentConfigName"`
	DeploymentID             string          `json:"deploymentId"`
	Revision                 json.RawMessage `json:"revision,omitempty"`
	Status                   string          `json:"status"`
	ErrorInformation         *ErrorInfo      `json:"errorInformation,omitempty"`
	CreateTime               core.Time       `json:"createTime"`
	StartTime                *core.Time      `json:"startTime,omitempty"`
	CompleteTime             *core.Time      `json:"completeTime,omitempty"`
	DeploymentOverview       map[string]int  `json:"deploymentOverview"`
	Description              string          `json:"description,omitempty"`
	Creator                  string          `json:"creator"`
	RollbackInfo             *RollbackInfo   `json:"rollbackInfo,omitempty"`
	DeploymentStyle          any             `json:"deploymentStyle,omitempty"`
	ComputePlatform          string          `json:"computePlatform"`
	DeploymentStatusMessages []string        `json:"deploymentStatusMessages"`
	Doomed                   *ErrorInfo      `json:"doomed,omitempty"` // the failure the deployment ends with
	FileExistsBehavior       string          `json:"fileExistsBehavior,omitempty"`
	IgnoreAppStopFailures    bool            `json:"ignoreApplicationStopFailures"`
	InstanceTerminationWait  bool            `json:"instanceTerminationWaitTimeStarted"`
	UpdateOutdatedOnly       bool            `json:"updateOutdatedInstancesOnly"`
	AutoRollbackConfig       any             `json:"autoRollbackConfiguration,omitempty"`
	Lambda                   *Shift          `json:"lambda,omitempty"` // the progress of a Lambda or ECS deployment
}

// ErrorInfo says why a deployment failed.
type ErrorInfo struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// RollbackInfo says how a deployment was rolled back.
type RollbackInfo struct {
	RollbackDeploymentID           string `json:"rollbackDeploymentId,omitempty"`
	RollbackTriggeringDeploymentID string `json:"rollbackTriggeringDeploymentId,omitempty"`
	RollbackMessage                string `json:"rollbackMessage,omitempty"`
}

// Shift is a Lambda or ECS deployment's progress: its AppSpec, lifecycle
// events and how much traffic the target version has.
type Shift struct {
	ECS                              *ECSDeploy // set for an ECS deployment; Function and Alias are not used
	Function, Alias, Current, Target string
	Hooks                            map[string]string // lifecycle event → hook function
	Routing                          *Routing
	Alarms                           []string
	Events                           []*Event
	Phase                            int // index of the event in progress
	Weight                           int // percent of traffic on the target version
	Shifted                          time.Time
	Hook                             *Hook // the hook execution in progress
	Updated                          time.Time
}

// Event is a lifecycle event of a deployment target.
type Event struct {
	LifecycleEventName string       `json:"lifecycleEventName"`
	Status             string       `json:"status"`
	StartTime          *core.Time   `json:"startTime,omitempty"`
	EndTime            *core.Time   `json:"endTime,omitempty"`
	Diagnostics        *Diagnostics `json:"diagnostics,omitempty"`
}

// Diagnostics says why a lifecycle event failed.
type Diagnostics struct {
	ErrorCode  string `json:"errorCode"`
	ScriptName string `json:"scriptName,omitempty"`
	Message    string `json:"message"`
	LogTail    string `json:"logTail"`
}

// Hook is an execution of a lifecycle hook function.
type Hook struct {
	ID      string
	Status  string // Pending | Succeeded | Failed
	Message string
	Started time.Time
}

// Tag is a resource tag.
type Tag struct {
	Key   string
	Value string
}

// New creates the CodeDeploy service and starts its clock.
func New(hub *core.Hub) *Service {
	s := &Service{hub: hub, st: newState()}
	s.rpc = &core.RPC{JSONVersion: "1.1", Ops: map[string]core.Handler{
		"CreateApplication":                    core.H(s.createApp),
		"GetApplication":                       core.H(s.getApp),
		"BatchGetApplications":                 core.H(s.batchGetApps),
		"ListApplications":                     core.H(s.listApps),
		"UpdateApplication":                    core.H(s.updateApp),
		"DeleteApplication":                    core.H(s.deleteApp),
		"CreateDeploymentGroup":                core.H(s.createGroup),
		"GetDeploymentGroup":                   core.H(s.getGroup),
		"BatchGetDeploymentGroups":             core.H(s.batchGetGroups),
		"ListDeploymentGroups":                 core.H(s.listGroups),
		"UpdateDeploymentGroup":                core.H(s.updateGroup),
		"DeleteDeploymentGroup":                core.H(s.deleteGroup),
		"CreateDeploymentConfig":               core.H(s.createConfig),
		"GetDeploymentConfig":                  core.H(s.getConfig),
		"ListDeploymentConfigs":                core.H(s.listConfigs),
		"DeleteDeploymentConfig":               core.H(s.deleteConfig),
		"CreateDeployment":                     core.H(s.createDeployment),
		"GetDeployment":                        core.H(s.getDeployment),
		"BatchGetDeployments":                  core.H(s.batchGetDeployments),
		"ListDeployments":                      core.H(s.listDeployments),
		"StopDeployment":                       core.H(s.stopDeployment),
		"ContinueDeployment":                   core.H(s.continueDeployment),
		"ListDeploymentInstances":              core.H(s.listInstancesOf),
		"GetDeploymentInstance":                core.H(s.getInstanceOf),
		"BatchGetDeploymentInstances":          core.H(s.batchInstancesOf),
		"SkipWaitTimeForInstanceTermination":   core.H(s.skipWait),
		"DeleteResourcesByExternalId":          core.H(func(*core.Ctx, *struct{ ExternalId string }) (any, error) { return nil, nil }),
		"ListDeploymentTargets":                core.H(s.listTargets),
		"BatchGetDeploymentTargets":            core.H(s.batchGetTargets),
		"GetDeploymentTarget":                  core.H(s.getTarget),
		"PutLifecycleEventHookExecutionStatus": core.H(s.putHookStatus),
		"TagResource":                          core.H(s.tagResource),
		"UntagResource":                        core.H(s.untagResource),
		"ListTagsForResource":                  core.H(s.listTags),
		"RegisterOnPremisesInstance":           core.H(s.registerInstance),
		"DeregisterOnPremisesInstance":         core.H(s.deregisterInstance),
		"GetOnPremisesInstance":                core.H(s.getInstance),
		"BatchGetOnPremisesInstances":          core.H(s.batchGetInstances),
		"ListOnPremisesInstances":              core.H(s.listInstances),
		"AddTagsToOnPremisesInstances":         core.H(s.addInstanceTags),
		"RemoveTagsFromOnPremisesInstances":    core.H(s.removeInstanceTags),
		"ListGitHubAccountTokenNames":          core.H(s.listTokens),
		"DeleteGitHubAccountToken":             core.H(s.deleteToken),
		"RegisterApplicationRevision":          core.H(s.registerRevision),
		"GetApplicationRevision":               core.H(s.getRevision),
		"BatchGetApplicationRevisions":         core.H(s.batchGetRevisions),
		"ListApplicationRevisions":             core.H(s.listRevisions),
	}}
	s.stop = core.Every(time.Second, s.Tick)
	return s
}

func (s *Service) Info() core.Info {
	return core.Info{Name: "codedeploy", Cloud: core.AWS, Title: "CodeDeploy", Targets: []string{"CodeDeploy_20141006"},
		Signing: []string{"codedeploy"}, Protocol: "json"}
}

func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) { s.rpc.ServeHTTP(w, r) }

// Close stops the clock.
func (s *Service) Close() error { s.stop(); return nil }

func (s *Service) Reset() {
	s.mu.Lock()
	s.st = newState()
	s.mu.Unlock()
}

func (s *Service) Save() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return json.Marshal(s.st)
}

func (s *Service) Load(b []byte) error {
	st := newState()
	if err := json.Unmarshal(b, &st); err != nil {
		return err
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

func ptr[T any](v T) *T { return &v }

// snap renders stored state under the lock, so the clock cannot change it
// while the response is written.
func snap(v any) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
}

// ---- applications ----

func (s *Service) app(c *core.Ctx, name string) (*App, error) {
	if name == "" {
		return nil, invalid("ApplicationNameRequiredException", "Application name is missing")
	}
	if a := s.st.Apps[key(c, name)]; a != nil {
		return a, nil
	}
	return nil, invalid("ApplicationDoesNotExistException", "No application found for name: %s", name)
}

func (s *Service) createApp(c *core.Ctx, in *struct {
	ApplicationName, ComputePlatform string
	Tags                             []Tag
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if in.ApplicationName == "" {
		return nil, invalid("ApplicationNameRequiredException", "Application name is missing")
	}
	if s.st.Apps[key(c, in.ApplicationName)] != nil {
		return nil, invalid("ApplicationAlreadyExistsException", "%s already exists.", in.ApplicationName)
	}
	a := &App{ApplicationID: core.UUID(), ApplicationName: in.ApplicationName, CreateTime: core.Time(time.Now()), ComputePlatform: cmp.Or(in.ComputePlatform, "Server")}
	s.st.Apps[key(c, a.ApplicationName)] = a
	if len(in.Tags) > 0 {
		s.st.Tags[c.ARN("codedeploy", "application:"+a.ApplicationName)] = in.Tags
	}
	return map[string]string{"applicationId": a.ApplicationID}, nil
}

func (s *Service) getApp(c *core.Ctx, in *struct{ ApplicationName string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, err := s.app(c, in.ApplicationName)
	if err != nil {
		return nil, err
	}
	return map[string]any{"application": snap(a)}, nil
}

func (s *Service) batchGetApps(c *core.Ctx, in *struct{ ApplicationNames []string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	list := []*App{}
	for _, n := range in.ApplicationNames {
		a, err := s.app(c, n)
		if err != nil {
			return nil, err
		}
		list = append(list, a)
	}
	return map[string]any{"applicationsInfo": snap(list)}, nil
}

func (s *Service) listApps(c *core.Ctx, _ *struct{ NextToken string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	names := []string{}
	for _, k := range core.SortedKeys(s.st.Apps) {
		if strings.HasPrefix(k, key(c)) {
			names = append(names, s.st.Apps[k].ApplicationName)
		}
	}
	return map[string]any{"applications": names}, nil
}

func (s *Service) updateApp(c *core.Ctx, in *struct{ ApplicationName, NewApplicationName string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, err := s.app(c, in.ApplicationName)
	if err != nil || in.NewApplicationName == "" || in.NewApplicationName == a.ApplicationName {
		return nil, err
	}
	if s.st.Apps[key(c, in.NewApplicationName)] != nil {
		return nil, invalid("ApplicationAlreadyExistsException", "The application name: %s you want to update to already exist", in.NewApplicationName)
	}
	delete(s.st.Apps, key(c, a.ApplicationName))
	for k, g := range s.st.Groups {
		if strings.HasPrefix(k, key(c, a.ApplicationName, "")) {
			delete(s.st.Groups, k)
			g["applicationName"] = in.NewApplicationName
			s.st.Groups[key(c, in.NewApplicationName, g["deploymentGroupName"].(string))] = g
		}
	}
	a.ApplicationName = in.NewApplicationName
	s.st.Apps[key(c, a.ApplicationName)] = a
	return nil, nil
}

func (s *Service) deleteApp(c *core.Ctx, in *struct{ ApplicationName string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if in.ApplicationName == "" {
		return nil, invalid("ApplicationNameRequiredException", "Application name is missing")
	}
	delete(s.st.Apps, key(c, in.ApplicationName))
	delete(s.st.Revisions, key(c, in.ApplicationName))
	delete(s.st.Tags, c.ARN("codedeploy", "application:"+in.ApplicationName))
	for k := range s.st.Groups {
		if strings.HasPrefix(k, key(c, in.ApplicationName, "")) {
			delete(s.st.Groups, k)
		}
	}
	return nil, nil
}

// ---- deployment groups ----

// group finds a deployment group; lock held.
func (s *Service) group(c *core.Ctx, app, name string) (map[string]any, *App, error) {
	a, err := s.app(c, app)
	if err != nil {
		return nil, nil, err
	}
	if name == "" {
		return nil, nil, invalid("DeploymentGroupNameRequiredException", "Deployment Group name is missing")
	}
	if g := s.st.Groups[key(c, app, name)]; g != nil {
		return g, a, nil
	}
	return nil, nil, invalid("DeploymentGroupDoesNotExistException", "No Deployment Group found for name: %s", name)
}

// config finds a deployment config, predefined or the account's; lock held.
func (s *Service) config(c *core.Ctx, name string) (*Config, error) {
	if cfg := cmp.Or(predefined[name], s.st.Configs[key(c, name)]); cfg != nil {
		return cfg, nil
	}
	return nil, invalid("DeploymentConfigDoesNotExistException", "No deployment configuration found for name: %s", name)
}

// defaults fills what CodeDeploy adds to a deployment group for its platform.
func defaults(g map[string]any, platform string) {
	g["computePlatform"] = platform
	style := map[string]any{"deploymentType": "BLUE_GREEN", "deploymentOption": "WITH_TRAFFIC_CONTROL"}
	config := "CodeDeployDefault." + platform + "AllAtOnce"
	if platform == "Lambda" {
		config = "CodeDeployDefault.LambdaCanary10Percent5Minutes"
	}
	more := map[string]any{"terminationHookEnabled": false, "triggerConfigurations": []any{}}
	if platform == "Server" {
		style = map[string]any{"deploymentType": "IN_PLACE", "deploymentOption": "WITHOUT_TRAFFIC_CONTROL"}
		config = "CodeDeployDefault.OneAtATime"
		more["autoScalingGroups"], more["ec2TagFilters"], more["onPremisesInstanceTagFilters"] = []any{}, []any{}, []any{}
		more["bakeTime"], more["managedHookConfig"] = float64(0), map[string]any{"executionRoleArn": "NONE"}
	}
	more["deploymentStyle"], more["deploymentConfigName"], more["outdatedInstancesStrategy"] = style, config, "UPDATE"
	for k, v := range more {
		if g[k] == nil || g[k] == "" {
			g[k] = v
		}
	}
}

func str(g map[string]any, k string) string {
	v, _ := g[k].(string)
	return v
}

func (s *Service) createGroup(c *core.Ctx, in *map[string]any) (any, error) {
	g := *in
	app, name := str(g, "applicationName"), str(g, "deploymentGroupName")
	s.mu.Lock()
	defer s.mu.Unlock()
	a, err := s.app(c, app)
	if err != nil {
		return nil, err
	}
	switch {
	case name == "":
		return nil, invalid("DeploymentGroupNameRequiredException", "Deployment Group name is missing")
	case str(g, "serviceRoleArn") == "":
		return nil, invalid("RoleRequiredException", "The service role ARN was not specified.")
	case s.st.Groups[key(c, app, name)] != nil:
		return nil, invalid("DeploymentGroupAlreadyExistsException", "An Deployment Group with the name %s already exists for this application.", name)
	}
	if cfg := str(g, "deploymentConfigName"); cfg != "" {
		if _, err := s.config(c, cfg); err != nil {
			return nil, err
		}
	}
	if err := s.checkGroup(a.ComputePlatform, g); err != nil {
		return nil, err
	}
	defaults(g, a.ComputePlatform)
	if a.ComputePlatform == "ECS" {
		if err := s.checkECSGroup(c, g); err != nil {
			return nil, err
		}
	}
	if tags, ok := g["tags"].([]any); ok && len(tags) > 0 {
		var list []Tag
		b, _ := json.Marshal(tags)
		json.Unmarshal(b, &list)
		s.st.Tags[c.ARN("codedeploy", "deploymentgroup:"+app+"/"+name)] = list
	}
	delete(g, "tags")
	g["deploymentGroupId"] = core.UUID()
	defaults(g, a.ComputePlatform)
	s.st.Groups[key(c, app, name)] = g
	return map[string]any{"deploymentGroupId": g["deploymentGroupId"]}, nil
}

func (s *Service) getGroup(c *core.Ctx, in *struct{ ApplicationName, DeploymentGroupName string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g, _, err := s.group(c, in.ApplicationName, in.DeploymentGroupName)
	if err != nil {
		return nil, err
	}
	return map[string]any{"deploymentGroupInfo": snap(g)}, nil
}

func (s *Service) batchGetGroups(c *core.Ctx, in *struct {
	ApplicationName      string
	DeploymentGroupNames []string
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	list, missing := []map[string]any{}, []string{}
	for _, n := range in.DeploymentGroupNames {
		if g, _, err := s.group(c, in.ApplicationName, n); err == nil {
			list = append(list, g)
		} else {
			missing = append(missing, n)
		}
	}
	out := map[string]any{"deploymentGroupsInfo": snap(list)}
	if len(missing) > 0 {
		out["errorMessage"] = "The following deployment groups cannot be retrieved for the application: " + in.ApplicationName + "\n[" + strings.Join(missing, ", ") + "]"
	}
	return out, nil
}

func (s *Service) listGroups(c *core.Ctx, in *struct{ ApplicationName string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.app(c, in.ApplicationName); err != nil {
		return nil, err
	}
	names := []string{}
	for _, k := range core.SortedKeys(s.st.Groups) {
		if strings.HasPrefix(k, key(c, in.ApplicationName, "")) {
			names = append(names, str(s.st.Groups[k], "deploymentGroupName"))
		}
	}
	return map[string]any{"applicationName": in.ApplicationName, "deploymentGroups": names}, nil
}

func (s *Service) updateGroup(c *core.Ctx, in *map[string]any) (any, error) {
	u := *in
	app, current, next := str(u, "applicationName"), str(u, "currentDeploymentGroupName"), str(u, "newDeploymentGroupName")
	s.mu.Lock()
	defer s.mu.Unlock()
	g, a, err := s.group(c, app, current)
	if err != nil {
		return nil, err
	}
	if cfg := str(u, "deploymentConfigName"); cfg != "" {
		if _, err := s.config(c, cfg); err != nil {
			return nil, err
		}
	}
	if next != "" && next != current && s.st.Groups[key(c, app, next)] != nil {
		return nil, invalid("DeploymentGroupAlreadyExistsException", "An Deployment Group with the name %s already exists for this application.", next)
	}
	merged := maps.Clone(g)
	for k, v := range u {
		if k != "currentDeploymentGroupName" && k != "newDeploymentGroupName" {
			merged[k] = v
		}
	}
	if err := s.checkGroup(a.ComputePlatform, merged); err != nil {
		return nil, err
	}
	if a.ComputePlatform == "ECS" {
		if err := s.checkECSGroup(c, merged); err != nil {
			return nil, err
		}
	}
	clear(g) // a field the update normalized away is gone
	maps.Copy(g, merged)
	if next != "" && next != current {
		delete(s.st.Groups, key(c, app, current))
		g["deploymentGroupName"] = next
		s.st.Groups[key(c, app, next)] = g
		if tags, ok := s.st.Tags[c.ARN("codedeploy", "deploymentgroup:"+app+"/"+current)]; ok {
			delete(s.st.Tags, c.ARN("codedeploy", "deploymentgroup:"+app+"/"+current))
			s.st.Tags[c.ARN("codedeploy", "deploymentgroup:"+app+"/"+next)] = tags
		}
	}
	defaults(g, a.ComputePlatform)
	return map[string]any{"hooksNotCleanedUp": []any{}}, nil
}

func (s *Service) deleteGroup(c *core.Ctx, in *struct{ ApplicationName, DeploymentGroupName string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, _, err := s.group(c, in.ApplicationName, in.DeploymentGroupName); err != nil {
		if strings.HasPrefix(core.AsError(err).Code, "DeploymentGroupDoesNotExist") {
			return map[string]any{"hooksNotCleanedUp": []any{}}, nil // deleting a missing group is not an error
		}
		return nil, err
	}
	delete(s.st.Groups, key(c, in.ApplicationName, in.DeploymentGroupName))
	delete(s.st.Tags, c.ARN("codedeploy", "deploymentgroup:"+in.ApplicationName+"/"+in.DeploymentGroupName))
	return map[string]any{"hooksNotCleanedUp": []any{}}, nil
}

// ---- deployment configs ----

func (s *Service) createConfig(c *core.Ctx, in *Config) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case in.DeploymentConfigName == "":
		return nil, invalid("DeploymentConfigNameRequiredException", "Deployment config name was not specified.")
	case strings.HasPrefix(in.DeploymentConfigName, "CodeDeployDefault."):
		return nil, invalid("InvalidDeploymentConfigNameException", "The prefix CodeDeployDefault. is reserved for predefined configuration names")
	case s.st.Configs[key(c, in.DeploymentConfigName)] != nil:
		return nil, invalid("DeploymentConfigAlreadyExistsException", "%s already exists.", in.DeploymentConfigName)
	}
	in.ComputePlatform = cmp.Or(in.ComputePlatform, "Server")
	if in.ComputePlatform == "Server" && in.MinimumHealthyHosts == nil {
		return nil, invalid("InvalidMinimumHealthyHostValueException", "minimumHealthyHosts is required for the Server compute platform.")
	}
	if in.ComputePlatform == "Server" && in.TrafficRoutingConfig != nil {
		return nil, invalid("InvalidTrafficRoutingConfigurationException", "Traffic routing configuration should be null for Server deployment configuration")
	}
	if h := in.MinimumHealthyHosts; h != nil && (h.Value < 0 || h.Type == "FLEET_PERCENT" && h.Value > 100) {
		if h.Type == "FLEET_PERCENT" {
			return nil, invalid("InvalidMinimumHealthyHostValueException", "The value for the minimum healthy hosts with type of FLEET_PERCENT should be positive and less than 100")
		}
		return nil, invalid("InvalidMinimumHealthyHostValueException", "The value for the minimum healthy hosts with type of %s should be positive", h.Type)
	}
	if pct, minutes := in.TrafficRoutingConfig.step(); in.ComputePlatform != "Server" && (pct <= 0 || pct > 100 || minutes < 0) {
		return nil, invalid("InvalidTrafficRoutingConfigurationException", "The traffic routing configuration is not valid.")
	}
	in.DeploymentConfigID, in.CreateTime = core.UUID(), core.Time(time.Now())
	s.st.Configs[key(c, in.DeploymentConfigName)] = in
	return map[string]string{"deploymentConfigId": in.DeploymentConfigID}, nil
}

func (s *Service) getConfig(c *core.Ctx, in *struct{ DeploymentConfigName string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cfg, err := s.config(c, in.DeploymentConfigName)
	if err != nil {
		return nil, err
	}
	return map[string]any{"deploymentConfigInfo": cfg}, nil
}

func (s *Service) listConfigs(c *core.Ctx, _ *struct{ NextToken string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	names := core.SortedKeys(predefined)
	for _, k := range core.SortedKeys(s.st.Configs) {
		if strings.HasPrefix(k, key(c)) {
			names = append(names, s.st.Configs[k].DeploymentConfigName)
		}
	}
	return map[string]any{"deploymentConfigsList": names}, nil
}

func (s *Service) deleteConfig(c *core.Ctx, in *struct{ DeploymentConfigName string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if predefined[in.DeploymentConfigName] != nil {
		return nil, invalid("InvalidOperationException", "Can not delete a predefined deployment configuration")
	}
	for k, g := range s.st.Groups {
		if strings.HasPrefix(k, key(c)) && str(g, "deploymentConfigName") == in.DeploymentConfigName {
			return nil, invalid("DeploymentConfigInUseException", "The deployment configuration is in use by deployment group %s.", str(g, "deploymentGroupName"))
		}
	}
	delete(s.st.Configs, key(c, in.DeploymentConfigName))
	return nil, nil
}

// ---- deployments ----

type createDeploymentInput struct {
	ApplicationName, DeploymentGroupName, DeploymentConfigName, Description, FileExistsBehavior string
	IgnoreApplicationStopFailures, UpdateOutdatedInstancesOnly                                  bool
	Revision                                                                                    json.RawMessage
	OverrideAlarmConfiguration                                                                  *alarmConfig
	AutoRollbackConfiguration                                                                   any
}

type alarmConfig struct {
	Enabled bool
	Alarms  []struct{ Name string }
}

// appSpec is the part of a Lambda AppSpec file CodeDeploy acts on.
type appSpec struct {
	Function, Alias, Current, Target string
	Hooks                            map[string]string
}

// bad is a failure a deployment is created with: AWS accepts the call and
// fails the deployment when it reads the revision.
type bad struct{ ErrorInfo }

func (b *bad) Error() string { return b.Message }

const badSpec = "The deployment failed because the AppSpec file that specifies the AWS Lambda deployment configuration is missing or has an invalid configuration. "

var hookEvents = []string{"BeforeAllowTraffic", "AfterAllowTraffic", "BeforeInstall", "AfterInstall", "AfterAllowTestTraffic"}

// appSpecText reads a revision's AppSpec: inline (AppSpecContent, String) or
// an S3 object, a zip holding appspec.yaml or the YAML or JSON file itself.
// A revision that cannot be read is a *bad.
func (s *Service) appSpecText(c *core.Ctx, raw json.RawMessage) (string, error) {
	var rev struct {
		RevisionType   string
		AppSpecContent struct{ Content, Sha256 string }
		String         struct{ Content, Sha256 string }
		S3Location     struct{ Bucket, Key, BundleType, ETag string }
	}
	json.Unmarshal(raw, &rev)
	inline := map[string]struct{ Content, Sha256 string }{"AppSpecContent": rev.AppSpecContent, "String": rev.String}[rev.RevisionType]
	if _, ok := map[string]bool{"AppSpecContent": true, "String": true}[rev.RevisionType]; ok && inline.Content == "" && inline.Sha256 == "" {
		return "", invalid("InvalidRevisionException", "Content and Sha256 value of the string can't both be empty")
	}
	text := cmp.Or(rev.AppSpecContent.Content, rev.String.Content)
	if loc := rev.S3Location; rev.RevisionType == "S3" {
		status, h, body := s.hub.Do(c.Account, c.Region, "s3", http.MethodGet, (&url.URL{Path: "/" + loc.Bucket + "/" + loc.Key}).EscapedPath(), nil, nil)
		if status != http.StatusOK || loc.ETag != "" && strings.Trim(h.Get("ETag"), `"`) != strings.Trim(loc.ETag, `"`) {
			return "", &bad{ErrorInfo{"INVALID_REVISION", "The AppSpec file cannot be located in the specified S3 bucket. Verify your AppSpec file is present and that the name and key value pair specified for your S3 bucket are correct. The S3 bucket must be in your current region"}}
		}
		text = string(body)
		if z, err := zip.NewReader(bytes.NewReader(body), int64(len(body))); err == nil {
			for _, f := range z.File {
				if n := strings.ToLower(f.Name); n == "appspec.yaml" || n == "appspec.yml" || n == "appspec.json" {
					rc, _ := f.Open()
					b, _ := io.ReadAll(rc)
					rc.Close()
					text = string(b)
				}
			}
		}
	}
	return text, nil
}

// lower makes every map key lower case: AppSpec keys are not case sensitive.
func lower(v any) any {
	switch t := v.(type) {
	case map[string]any:
		m := map[string]any{}
		for k, x := range t {
			m[strings.ToLower(k)] = lower(x)
		}
		return m
	case []any:
		for i := range t {
			t[i] = lower(t[i])
		}
	}
	return v
}

func (s *Service) appSpecOf(c *core.Ctx, raw json.RawMessage) (*appSpec, error) {
	text, err := s.appSpecText(c, raw)
	if err != nil {
		return nil, err
	}
	var doc any
	if err := yaml.Unmarshal([]byte(text), &doc); err != nil {
		return nil, &bad{ErrorInfo{"INVALID_LAMBDA_CONFIGURATION", badSpec + "The input AppSpec file is a not well-formed yaml. The template cannot be parsed."}}
	}
	top := asMap(lower(doc))
	res, _ := top["resources"].([]any)
	if len(res) == 0 {
		return nil, &bad{ErrorInfo{"INVALID_LAMBDA_CONFIGURATION", badSpec + "A Resources section must be specified in the Lambda AppSpec file."}}
	}
	spec := &appSpec{Hooks: map[string]string{}}
	for _, r := range res {
		for _, v := range asMap(r) {
			p := asMap(asMap(v)["properties"])
			spec.Function, spec.Alias = fmt.Sprint(p["name"]), fmt.Sprint(p["alias"])
			spec.Current, spec.Target = fmt.Sprint(p["currentversion"]), fmt.Sprint(p["targetversion"])
		}
	}
	if len(res) != 1 || spec.Function == "<nil>" || spec.Alias == "<nil>" || spec.Current == "<nil>" || spec.Target == "<nil>" {
		return nil, &bad{ErrorInfo{"INVALID_LAMBDA_CONFIGURATION", badSpec + "The Lambda AppSpec file must name one AWS::Lambda::Function resource with Name, Alias, CurrentVersion and TargetVersion."}}
	}
	hooks, _ := top["hooks"].([]any)
	for _, h := range hooks {
		for event, fn := range asMap(h) {
			for _, name := range hookEvents {
				if strings.EqualFold(name, event) {
					event = name
				}
			}
			spec.Hooks[event] = fmt.Sprint(fn)
		}
	}
	return spec, nil
}

func (s *Service) createDeployment(c *core.Ctx, in *createDeploymentInput) (any, error) {
	if in.OverrideAlarmConfiguration != nil && len(in.OverrideAlarmConfiguration.Alarms) > 50 {
		return nil, invalid("AlarmsLimitExceededException", "Deployments cannot contain more than 50 alarms.")
	}
	s.mu.Lock()
	g, a, err := s.group(c, in.ApplicationName, in.DeploymentGroupName)
	var cfg *Config
	if err == nil {
		g = maps.Clone(g) // the clock and updates change the stored group
		cfg, err = s.config(c, cmp.Or(in.DeploymentConfigName, str(g, "deploymentConfigName")))
	}
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if len(in.Revision) == 0 && a.ComputePlatform != "Server" {
		return nil, invalid("RevisionRequiredException", "The revision ID was not specified.")
	}
	d := &Deployment{ApplicationName: a.ApplicationName, DeploymentGroupName: in.DeploymentGroupName, DeploymentConfigName: cfg.DeploymentConfigName,
		DeploymentID: "d-" + core.RandString(9, core.UpperNum), Revision: in.Revision, Status: "Created", CreateTime: core.Time(time.Now()),
		Description: in.Description, Creator: "user", DeploymentStyle: g["deploymentStyle"], ComputePlatform: a.ComputePlatform,
		DeploymentStatusMessages: []string{}, FileExistsBehavior: cmp.Or(in.FileExistsBehavior, "DISALLOW"),
		IgnoreAppStopFailures: in.IgnoreApplicationStopFailures, UpdateOutdatedOnly: in.UpdateOutdatedInstancesOnly, AutoRollbackConfig: cmp.Or(in.AutoRollbackConfiguration, g["autoRollbackConfiguration"])}
	switch a.ComputePlatform {
	case "Lambda":
		spec, err := s.appSpecOf(c, in.Revision)
		var b *bad
		switch {
		case errors.As(err, &b):
			d.Doomed = &b.ErrorInfo
		case err != nil:
			return nil, err
		default:
			d.Lambda = &Shift{Function: spec.Function, Alias: spec.Alias, Current: spec.Current, Target: spec.Target, Routing: cfg.TrafficRoutingConfig, Hooks: spec.Hooks}
			for _, name := range []string{"BeforeAllowTraffic", "AllowTraffic", "AfterAllowTraffic"} {
				d.Lambda.Events = append(d.Lambda.Events, &Event{LifecycleEventName: name, Status: "Pending"})
			}
		}
	case "ECS":
		var b *bad
		switch d.Lambda, err = s.ecsShift(c, g, in.Revision, cfg.TrafficRoutingConfig); {
		case errors.As(err, &b):
			d.Doomed = &b.ErrorInfo
		case err != nil:
			return nil, err
		}
	}
	if d.Lambda != nil {
		var alarms alarmConfig
		b, _ := json.Marshal(g["alarmConfiguration"])
		json.Unmarshal(b, &alarms)
		if in.OverrideAlarmConfiguration != nil {
			alarms = *in.OverrideAlarmConfiguration
		}
		for _, al := range alarms.Alarms {
			if alarms.Enabled {
				d.Lambda.Alarms = append(d.Lambda.Alarms, al.Name)
			}
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, o := range s.st.Deployments { // one deployment at a time per group
		if strings.HasPrefix(k, key(c)) && !o.done() && o.ApplicationName == d.ApplicationName && o.DeploymentGroupName == d.DeploymentGroupName {
			return nil, invalid("DeploymentLimitExceededException", "The Deployment Group '%s (id=%s)' already has an active Deployment '%s'", d.DeploymentGroupName, str(g, "deploymentGroupId"), o.DeploymentID)
		}
	}
	s.st.Deployments[key(c, d.DeploymentID)] = d
	if _, err := revisionID(in.Revision); err == nil {
		s.useRevision(c, d.ApplicationName, in.Revision, "", true)
	}
	return map[string]string{"deploymentId": d.DeploymentID}, nil
}

var deploymentIDRE = regexp.MustCompile(`^d-[A-Z0-9]{9}$`)

// deployment finds a deployment; lock held.
func (s *Service) deployment(c *core.Ctx, id string) (*Deployment, error) {
	if id == "" {
		return nil, invalid("DeploymentIdRequiredException", "At least one deployment ID must be specified.")
	}
	if !deploymentIDRE.MatchString(id) {
		return nil, invalid("InvalidDeploymentIdException", "Specified DeploymentId is not in the valid format: %s", id)
	}
	if d := s.st.Deployments[key(c, id)]; d != nil {
		return d, nil
	}
	return nil, invalid("DeploymentDoesNotExistException", "The deployment %s could not be found", id)
}

// view is a deployment as the API shows it, with its overview.
func (d *Deployment) view() *Deployment {
	v := *d
	v.Revision = shown(d.Revision)
	v.DeploymentOverview = map[string]int{"Pending": 0, "InProgress": 0, "Succeeded": 0, "Failed": 0, "Skipped": 0, "Ready": 0}
	if d.Lambda != nil {
		v.DeploymentOverview[d.targetStatus()]++
	}
	return &v
}

func (s *Service) getDeployment(c *core.Ctx, in *struct{ DeploymentId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.deployment(c, in.DeploymentId)
	if err != nil {
		return nil, err
	}
	return map[string]any{"deploymentInfo": snap(d.view())}, nil
}

func (s *Service) batchGetDeployments(c *core.Ctx, in *struct{ DeploymentIds []string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(in.DeploymentIds) > 100 {
		return nil, invalid("BatchLimitExceededException", "BatchGet size limit is 100")
	}
	list := []*Deployment{}
	for _, id := range in.DeploymentIds {
		if d, err := s.deployment(c, id); err == nil {
			list = append(list, d.view())
		}
	}
	return map[string]any{"deploymentsInfo": snap(list)}, nil
}

func (s *Service) listDeployments(c *core.Ctx, in *struct {
	ApplicationName, DeploymentGroupName string
	IncludeOnlyStatuses                  []string
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case in.DeploymentGroupName != "" && in.ApplicationName == "":
		return nil, invalid("ApplicationNameRequiredException", "Application name is missing")
	case in.ApplicationName != "" && in.DeploymentGroupName == "":
		return nil, invalid("DeploymentGroupNameRequiredException", "Deployment Group name is missing")
	case in.ApplicationName != "":
		if _, _, err := s.group(c, in.ApplicationName, in.DeploymentGroupName); err != nil {
			return nil, err
		}
	}
	var list []*Deployment
	for k, d := range s.st.Deployments {
		if strings.HasPrefix(k, key(c)) && (in.ApplicationName == "" || d.ApplicationName == in.ApplicationName) &&
			(in.DeploymentGroupName == "" || d.DeploymentGroupName == in.DeploymentGroupName) &&
			(len(in.IncludeOnlyStatuses) == 0 || slices.Contains(in.IncludeOnlyStatuses, d.Status)) {
			list = append(list, d)
		}
	}
	slices.SortFunc(list, func(a, b *Deployment) int { return time.Time(b.CreateTime).Compare(time.Time(a.CreateTime)) })
	ids := []string{}
	for _, d := range list {
		ids = append(ids, d.DeploymentID)
	}
	return map[string]any{"deployments": ids}, nil
}

func (s *Service) stopDeployment(c *core.Ctx, in *struct {
	DeploymentId        string
	AutoRollbackEnabled *bool
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.deployment(c, in.DeploymentId)
	if err != nil {
		return nil, err
	}
	switch {
	case d.Status == "Stopped": // stopping again changes nothing
	case d.done():
		return nil, invalid("DeploymentAlreadyCompletedException", "The deployment %s is already in state %s", d.DeploymentID, strings.ToUpper(d.Status))
	default:
		rollback := in.AutoRollbackEnabled != nil && *in.AutoRollbackEnabled
		s.fail(c.Account, c.Region, d, time.Now(), "Stopped", "MANUAL_STOP", "the deployment is cancelled due to an abort request", rollback)
	}
	return map[string]string{"status": "Succeeded", "statusMessage": "No more commands will be scheduled for execution in the deployment instances"}, nil
}

// inPlace refuses the calls only a blue/green deployment has.
func (d *Deployment) inPlace() error {
	if str(asMap(d.DeploymentStyle), "deploymentType") != "BLUE_GREEN" {
		return invalid("UnsupportedActionForDeploymentTypeException", "Operation is not supported for the deployment %s of type IN_PLACE.", d.DeploymentID)
	}
	return nil
}

// continueDeployment has nothing to wait for: pogi does not hold
// deployments for a blue/green switch. ponytail.
func (s *Service) continueDeployment(c *core.Ctx, in *struct{ DeploymentId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.deployment(c, in.DeploymentId)
	if err != nil {
		return nil, err
	}
	return nil, d.inPlace()
}

// skipWait has no termination wait to skip, as pogi ends no blue instances.
func (s *Service) skipWait(c *core.Ctx, in *struct{ DeploymentId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.deployment(c, in.DeploymentId)
	if err != nil {
		return nil, err
	}
	if d.done() {
		state := strings.ToUpper(d.Status)
		if d.Status == "Stopped" {
			state = "ABORTED"
		}
		return nil, invalid("DeploymentAlreadyCompletedException", "The deployment %s has already completed, current state %s.", d.DeploymentID, state)
	}
	if d.ComputePlatform != "Server" {
		return nil, invalid("UnsupportedActionForDeploymentTypeException", "Operation is not supported for the deployment %s of type BLUE_GREEN.", d.DeploymentID)
	}
	return nil, d.inPlace()
}

// ---- deployment targets ----

func (d *Deployment) targetID() string {
	if e := d.Lambda.ECS; e != nil {
		return e.Cluster + ":" + e.Service
	}
	return d.Lambda.Function + ":" + d.Lambda.Alias
}

func (d *Deployment) targetStatus() string {
	switch d.Status {
	case "Created":
		return "Pending"
	case "Succeeded":
		return "Succeeded"
	case "Failed", "Stopped":
		return "Failed"
	}
	return "InProgress"
}

// target is a Lambda deployment's one target.
func (d *Deployment) target(c *core.Ctx) map[string]any {
	l := d.Lambda
	arn := l.Function
	if !strings.HasPrefix(arn, "arn:") {
		arn = c.ARN("lambda", "function:"+l.Function)
	}
	return map[string]any{"deploymentId": d.DeploymentID, "targetId": d.targetID(), "targetArn": arn + ":" + l.Alias, "status": d.targetStatus(),
		"lastUpdatedAt": core.Time(cmp.Or(l.Updated, time.Time(d.CreateTime))), "lifecycleEvents": l.Events,
		"lambdaFunctionInfo": map[string]any{"functionName": l.Function, "functionAlias": l.Alias, "currentVersion": l.Current,
			"targetVersion": l.Target, "targetVersionWeight": float64(l.Weight) / 100}}
}

func (s *Service) listTargets(c *core.Ctx, in *struct{ DeploymentId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.deployment(c, in.DeploymentId)
	if err != nil {
		return nil, err
	}
	ids := []string{}
	if d.Lambda != nil {
		ids = append(ids, d.targetID())
	}
	return map[string]any{"targetIds": ids}, nil
}

// targets renders targets of a deployment by ID.
func (s *Service) targets(c *core.Ctx, id string, ids []string) ([]map[string]any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.deployment(c, id)
	if err != nil {
		return nil, err
	}
	list := []map[string]any{}
	for _, t := range ids {
		if d.Lambda == nil || t != d.targetID() {
			arn := t
			switch i := s.st.Instances[key(c, t)]; {
			case i != nil:
				arn = i.InstanceArn
			case strings.HasPrefix(t, "i-"):
				arn = c.ARN("ec2", "instance/"+t)
			}
			return nil, invalid("DeploymentTargetDoesNotExistException", "The target %s is not part of deployment %s", arn, d.DeploymentID)
		}
		if d.Lambda.ECS != nil {
			list = append(list, map[string]any{"deploymentTargetType": "ECSTarget", "ecsTarget": snap(s.ecsTarget(c, d))})
			continue
		}
		list = append(list, map[string]any{"deploymentTargetType": "LambdaTarget", "lambdaTarget": snap(d.target(c))})
	}
	return list, nil
}

func (s *Service) batchGetTargets(c *core.Ctx, in *struct {
	DeploymentId string
	TargetIds    []string
}) (any, error) {
	list, err := s.targets(c, in.DeploymentId, in.TargetIds)
	if err != nil {
		return nil, err
	}
	return map[string]any{"deploymentTargets": list}, nil
}

func (s *Service) getTarget(c *core.Ctx, in *struct{ DeploymentId, TargetId string }) (any, error) {
	list, err := s.targets(c, in.DeploymentId, []string{in.TargetId})
	if err != nil {
		return nil, err
	}
	return map[string]any{"deploymentTarget": list[0]}, nil
}

func (s *Service) putHookStatus(c *core.Ctx, in *struct{ DeploymentId, LifecycleEventHookExecutionId, Status string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.deployment(c, in.DeploymentId)
	if err != nil {
		return nil, err
	}
	if in.Status != "Succeeded" && in.Status != "Failed" {
		return nil, invalid("InvalidLifecycleEventHookExecutionStatusException", "The status %s is not valid: use Succeeded or Failed.", in.Status)
	}
	h := (*Hook)(nil)
	if d.Lambda != nil {
		h = d.Lambda.Hook
	}
	if h == nil || h.ID != in.LifecycleEventHookExecutionId {
		return nil, invalid("InvalidLifecycleEventHookExecutionIdException", "The lifecycleEventHookExecutionId is invalid")
	}
	if h.Status != "Pending" {
		return nil, invalid("LifecycleEventAlreadyCompletedException", "The lifecycle event hook execution %s already completed.", h.ID)
	}
	h.Status = in.Status
	return map[string]string{"lifecycleEventHookExecutionId": h.ID}, nil
}

// ---- tags ----

// tagged checks that an application or deployment group has this ARN and
// returns it whole: Terraform leaves the account out. A missing resource is
// an error, except for ListTagsForResource (read), which answers no tags
// (ok is false). Lock held.
func (s *Service) tagged(c *core.Ctx, arn string, read bool) (string, bool, error) {
	_, region, account, res, ok := core.ParseARN(arn)
	if !ok {
		return "", false, invalid("InvalidArnException", "Invalid ARN: %s", arn)
	}
	c = &core.Ctx{Account: cmp.Or(account, c.Account), Region: cmp.Or(region, c.Region)}
	kind, name, _ := strings.Cut(res, ":")
	switch kind {
	case "application":
		if s.st.Apps[key(c, name)] == nil {
			return "", false, cmpErr(read, invalid("ApplicationDoesNotExistException", "No application found for name: %s", name))
		}
	case "deploymentgroup":
		app, dg, _ := strings.Cut(name, "/")
		if s.st.Groups[key(c, app, dg)] == nil {
			return "", false, cmpErr(read, invalid("DeploymentGroupDoesNotExistException", "No Deployment Group found for name: %s", dg))
		}
	default:
		if read {
			return "", false, invalid("ArnNotSupportedException", "Not a CodeDeploy ARN: %s", arn)
		}
		return "", false, invalid("ArnNotSupportedException", "The ARN: %s is not supported by CodeDeploy", arn)
	}
	return c.ARN("codedeploy", res), true, nil
}

// cmpErr drops the error of a read: a missing resource has no tags.
func cmpErr(read bool, err error) error {
	if read {
		return nil
	}
	return err
}

func (s *Service) tagResource(c *core.Ctx, in *struct {
	ResourceArn string
	Tags        []Tag
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	arn, _, err := s.tagged(c, in.ResourceArn, false)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for _, t := range in.Tags {
		if seen[t.Key] {
			return nil, invalid("InvalidTagsToAddException", "Duplicate Tag key: %s", t.Key)
		}
		seen[t.Key] = true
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
	arn, _, err := s.tagged(c, in.ResourceArn, false)
	if err != nil {
		return nil, err
	}
	s.st.Tags[arn] = slices.DeleteFunc(s.st.Tags[arn], func(x Tag) bool { return slices.Contains(in.TagKeys, x.Key) })
	return nil, nil
}

func (s *Service) listTags(c *core.Ctx, in *struct{ ResourceArn string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	arn, found, err := s.tagged(c, in.ResourceArn, true)
	if err != nil {
		return nil, err
	}
	if !found {
		return map[string]any{"Tags": []Tag{}}, nil
	}
	return map[string]any{"Tags": append([]Tag{}, s.st.Tags[arn]...)}, nil
}

// ---- running deployments ----

func (d *Deployment) done() bool {
	return d.Status == "Succeeded" || d.Status == "Failed" || d.Status == "Stopped"
}

// Tick moves deployments along: Server ones succeed, Lambda and ECS ones
// run their hooks and shift traffic one step per interval.
func (s *Service) Tick(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range core.SortedKeys(s.st.Deployments) {
		d := s.st.Deployments[k]
		if d.done() {
			continue
		}
		account, rest, _ := strings.Cut(k, "/")
		region, _, _ := strings.Cut(rest, "/")
		if d.Status == "Created" {
			d.Status, d.StartTime = "InProgress", ptr(core.Time(now))
		}
		if d.Doomed != nil {
			s.fail(account, region, d, now, "Failed", d.Doomed.Code, d.Doomed.Message, false)
			continue
		}
		if d.Lambda == nil && s.selected(account, region, s.st.Groups[key(&core.Ctx{Account: account, Region: region}, d.ApplicationName, d.DeploymentGroupName)]) == 0 {
			s.fail(account, region, d, now, "Failed", "NO_INSTANCES", "The deployment failed because no instances were found for your deployment group. Check your deployment group settings to make sure the tags for your Amazon EC2 instances or Auto Scaling groups correctly identify the instances you want to deploy to, and then try again.", false)
			continue
		}
		if d.Lambda == nil { // ponytail: Server deployments deploy nothing
			d.Status, d.CompleteTime = "Succeeded", ptr(core.Time(now))
			continue
		}
		s.step(account, region, d, now)
	}
}

// step advances a Lambda or ECS deployment until it waits for a hook or an
// interval; lock held. Lambda never calls back into CodeDeploy while its
// alias changes, and hooks run on their own goroutines.
func (s *Service) step(account, region string, d *Deployment, now time.Time) {
	l := d.Lambda
	if alarm := s.alarm(account, region, l.Alarms); alarm != "" {
		s.fail(account, region, d, now, "Stopped", "ALARM_ACTIVE", "The alarm "+alarm+" is in the ALARM state.", true)
		return
	}
	for ; l.Phase < len(l.Events); l.Phase++ {
		ev := l.Events[l.Phase]
		fn := l.Hooks[ev.LifecycleEventName]
		if fn == "" && !l.own(ev.LifecycleEventName) {
			ev.Status = "Skipped"
			continue
		}
		if ev.StartTime == nil {
			ev.Status, ev.StartTime, l.Updated = "InProgress", ptr(core.Time(now)), now
		}
		if ev.LifecycleEventName == "AllowTraffic" {
			w, every := l.Routing.next(l.Weight)
			if l.Weight > 0 && now.Sub(l.Shifted) < every {
				return
			}
			if err := s.route(account, region, l, w); err != nil {
				code := cmp.Or(map[bool]string{true: "ECS_UPDATE_ERROR"}[l.ECS != nil], "INVALID_LAMBDA_CONFIGURATION")
				b := new(bad)
				isBad := errors.As(err, &b)
				if isBad {
					code = b.Code
				}
				s.fail(account, region, d, now, "Failed", code, err.Error(), !isBad) // nothing moved when the alias is missing
				return
			}
			if l.Weight, l.Shifted, l.Updated = w, now, now; w < 100 {
				return
			}
		} else if l.own(ev.LifecycleEventName) { // ECS Install and AllowTestTraffic
			ok, err := s.ecsWork(account, region, d, ev, now)
			if err != nil {
				s.fail(account, region, d, now, "Failed", "ECS_UPDATE_ERROR", err.Error(), true)
				return
			}
			if !ok {
				return
			}
		} else {
			switch h := l.Hook; {
			case h == nil:
				l.Hook = &Hook{ID: core.RandString(64, core.AlphaNum), Status: "Pending", Started: now}
				payload, _ := json.Marshal(map[string]string{"DeploymentId": d.DeploymentID, "LifecycleEventHookExecutionId": l.Hook.ID})
				core.Go("codedeploy.invoke", func() { s.invoke(account, region, d.DeploymentID, l.Hook.ID, fn, payload) })
				return
			case h.Status == "Failed" || h.Status == "Pending" && now.Sub(h.Started) > time.Hour:
				ev.Diagnostics = &Diagnostics{ErrorCode: "ScriptFailed", ScriptName: fn, Message: cmp.Or(h.Message, "The hook "+fn+" reported Failed.")}
				s.fail(account, region, d, now, "Failed", "HOOK_EXECUTION_FAILURE", "The "+ev.LifecycleEventName+" hook "+fn+" failed.", true)
				return
			case h.Status == "Pending":
				return
			}
			l.Hook = nil
		}
		ev.Status, ev.EndTime, l.Updated = "Succeeded", ptr(core.Time(now)), now
	}
	if l.ECS != nil { // the original task set ends after its wait
		if l.ECS.End.IsZero() {
			l.ECS.End = now.Add(l.ECS.Wait)
		}
		if now.Before(l.ECS.End) {
			return
		}
		if err := s.ecsTerminate(account, region, l.ECS); err != nil {
			s.fail(account, region, d, now, "Failed", "ECS_UPDATE_ERROR", err.Error(), false)
			return
		}
	}
	d.Status, d.CompleteTime = "Succeeded", ptr(core.Time(now))
}

// own says whether pogi does the work of a lifecycle event itself, where
// the others only run their hook.
func (l *Shift) own(name string) bool {
	if e := l.ECS; e != nil {
		return name == "Install" || name == "AllowTraffic" || name == "AllowTestTraffic" && e.TestListener != ""
	}
	return name == "AllowTraffic"
}

// fail ends a deployment; with rollback the alias goes back to the current
// version. Lock held. ponytail: it rolls back in place, where CodeDeploy runs
// a separate rollback deployment.
func (s *Service) fail(account, region string, d *Deployment, now time.Time, status, code, msg string, rollback bool) {
	d.Status, d.CompleteTime, d.ErrorInformation = status, ptr(core.Time(now)), &ErrorInfo{code, msg}
	l := d.Lambda
	if l == nil {
		return
	}
	for i, ev := range l.Events {
		switch {
		case i == l.Phase && ev.Status == "InProgress":
			ev.Status, ev.EndTime = "Failed", ptr(core.Time(now))
		case i >= l.Phase:
			ev.Status = "Skipped"
		}
	}
	l.Hook, l.Updated = nil, now
	if rollback {
		l.Weight = 0
		info := &RollbackInfo{RollbackMessage: "The alias " + l.Alias + " was rolled back to version " + l.Current + "."}
		if l.ECS != nil {
			info.RollbackMessage = "Traffic went back to the original task set and the replacement task set was removed."
		}
		if err := s.route(account, region, l, 0); err != nil {
			info.RollbackMessage = "The rollback failed: " + err.Error()
		}
		rb := &Deployment{ApplicationName: d.ApplicationName, DeploymentGroupName: d.DeploymentGroupName, DeploymentConfigName: d.DeploymentConfigName,
			DeploymentID: "d-" + core.RandString(9, core.UpperNum), Status: "Succeeded", CreateTime: core.Time(now), StartTime: ptr(core.Time(now)),
			CompleteTime: ptr(core.Time(now)), Creator: "codeDeployRollback", DeploymentStyle: d.DeploymentStyle, ComputePlatform: d.ComputePlatform,
			DeploymentStatusMessages: []string{}, FileExistsBehavior: d.FileExistsBehavior,
			RollbackInfo: &RollbackInfo{RollbackTriggeringDeploymentID: d.DeploymentID}}
		s.st.Deployments[account+"/"+region+"/"+rb.DeploymentID] = rb
		info.RollbackDeploymentID = rb.DeploymentID
		info.RollbackMessage = "Deployment " + d.DeploymentID + " was rolled back by " + rb.DeploymentID + ". " + info.RollbackMessage
		d.RollbackInfo = info
	}
}

// route points an alias at the current version with weight percent of
// traffic on the target version, or at the target version at 100.
func (s *Service) route(account, region string, l *Shift, weight int) error {
	if l.ECS != nil {
		return s.routeECS(account, region, l.ECS, weight)
	}
	body := map[string]any{"FunctionVersion": l.Current, "RoutingConfig": map[string]any{"AdditionalVersionWeights": map[string]float64{}}}
	switch {
	case weight >= 100:
		body["FunctionVersion"] = l.Target
	case weight > 0:
		body["RoutingConfig"] = map[string]any{"AdditionalVersionWeights": map[string]float64{l.Target: float64(weight) / 100}}
	}
	b, _ := json.Marshal(body)
	p := "/2015-03-31/functions/" + url.PathEscape(l.Function) + "/aliases/" + url.PathEscape(l.Alias)
	status, _, out := s.hub.Do(account, region, "lambda", http.MethodPut, p, http.Header{"Content-Type": {"application/json"}}, b)
	if status == http.StatusNotFound {
		return &bad{ErrorInfo{"INVALID_LAMBDA_FUNCTION", "The deployment failed because either the target Lambda function " + l.Function + " does not exist or the specified function version or alias cannot be found"}}
	}
	if status != http.StatusOK {
		return fmt.Errorf("updating alias %s of %s: %s", l.Alias, l.Function, out)
	}
	return nil
}

// invoke runs a lifecycle hook function; the function reports back with
// PutLifecycleEventHookExecutionStatus, and an error fails the hook.
func (s *Service) invoke(account, region, id, hook, fn string, payload []byte) {
	arn := fn
	if !strings.HasPrefix(fn, "arn:") {
		arn = core.ARN("lambda", region, account, "function:"+fn)
	}
	if _, err := s.hub.Invoke(arn, payload); err != nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		if d := s.st.Deployments[account+"/"+region+"/"+id]; d != nil && d.Lambda != nil && d.Lambda.Hook != nil && d.Lambda.Hook.ID == hook && d.Lambda.Hook.Status == "Pending" {
			d.Lambda.Hook.Status, d.Lambda.Hook.Message = "Failed", err.Error()
		}
	}
}

// alarm returns the name of one of the alarms in ALARM, if any.
func (s *Service) alarm(account, region string, names []string) string {
	if len(names) == 0 {
		return ""
	}
	var out struct{ MetricAlarms, CompositeAlarms []struct{ AlarmName string } }
	if err := s.hub.Call(account, region, "GraniteServiceVersion20100801", "DescribeAlarms",
		map[string]any{"AlarmNames": names, "StateValue": "ALARM", "AlarmTypes": []string{"MetricAlarm", "CompositeAlarm"}}, &out); err != nil {
		return ""
	}
	if all := append(out.MetricAlarms, out.CompositeAlarms...); len(all) > 0 {
		return all[0].AlarmName
	}
	return ""
}

// ---- console ----

func (s *Service) Resources() []core.Table {
	s.mu.Lock()
	defer s.mu.Unlock()
	apps := core.Table{Name: "Applications", Columns: []string{"Name", "Platform", "Groups", "Account"}}
	for _, k := range core.SortedKeys(s.st.Apps) {
		a := s.st.Apps[k]
		n := 0
		for gk := range s.st.Groups {
			if strings.HasPrefix(gk, k+"/") {
				n++
			}
		}
		apps.Rows = append(apps.Rows, []string{a.ApplicationName, a.ComputePlatform, fmt.Sprint(n), strings.Split(k, "/")[0]})
	}
	deps := core.Table{Name: "Deployments", Columns: []string{"ID", "Application", "Group", "Config", "Status", "Account"}}
	for _, k := range core.SortedKeys(s.st.Deployments) {
		d := s.st.Deployments[k]
		deps.Rows = append(deps.Rows, []string{d.DeploymentID, d.ApplicationName, d.DeploymentGroupName, d.DeploymentConfigName, d.Status, strings.Split(k, "/")[0]})
	}
	return []core.Table{apps, deps}
}

func (s *Service) Inspect(table, id string) any {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, a := range s.st.Apps {
		if table == "Applications" && a.ApplicationName == id {
			groups := []map[string]any{}
			for gk, g := range s.st.Groups {
				if strings.HasPrefix(gk, k+"/") {
					groups = append(groups, g)
				}
			}
			return snap(map[string]any{"application": a, "deploymentGroups": groups})
		}
	}
	for _, d := range s.st.Deployments {
		if d.DeploymentID == id {
			return snap(d.view())
		}
	}
	return nil
}

// shown is a revision as GetDeployment shows it: an inline AppSpec comes back
// as its digest alone.
func shown(raw json.RawMessage) json.RawMessage {
	var r map[string]json.RawMessage
	if json.Unmarshal(raw, &r) != nil {
		return raw
	}
	for _, k := range []string{"appSpecContent", "string"} {
		var c struct{ Content, Sha256 string }
		if json.Unmarshal(r[k], &c) != nil || r[k] == nil {
			continue
		}
		if c.Sha256 == "" {
			sum := sha256.Sum256([]byte(c.Content))
			c.Sha256 = hex.EncodeToString(sum[:])
		}
		r[k], _ = json.Marshal(map[string]string{"sha256": c.Sha256})
		out, _ := json.Marshal(r)
		return out
	}
	return raw
}

// ---- deployment instances ----

// pogi runs no CodeDeploy agent, so a deployment has no instance targets.

func (s *Service) listInstancesOf(c *core.Ctx, in *struct{ DeploymentId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.deployment(c, in.DeploymentId); err != nil {
		return nil, err
	}
	return map[string]any{"instancesList": []string{}}, nil
}

func (s *Service) getInstanceOf(c *core.Ctx, in *struct{ DeploymentId, InstanceId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.deployment(c, in.DeploymentId); err != nil {
		return nil, err
	}
	return nil, invalid("InstanceDoesNotExistException", "The instance %s does not exist in the deployment %s.", in.InstanceId, in.DeploymentId)
}

func (s *Service) batchInstancesOf(c *core.Ctx, in *struct {
	DeploymentId string
	InstanceIds  []string
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.deployment(c, in.DeploymentId); err != nil {
		return nil, err
	}
	return map[string]any{"instancesSummary": []any{}, "errorMessage": ""}, nil
}
