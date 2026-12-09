package appconfig

import (
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// Treatment is one arm of an experiment: the flag value a share of clients gets.
type Treatment struct {
	Key         string
	Weight      float64
	Description string          `json:",omitempty"`
	FlagValue   json.RawMessage `json:",omitempty"`
}

// ExperimentDefinition says what is tested: a flag of a feature flag profile, in one environment.
type ExperimentDefinition struct {
	ApplicationId          string
	Id                     string
	Name                   string
	Hypothesis             string `json:",omitempty"`
	Status                 string // IDLE, ACTIVE (a run is going) or ARCHIVED
	ConfigurationProfileId string
	EnvironmentId          string
	FlagKey                string
	AudienceRule           string
	AudienceDescription    string `json:",omitempty"`
	LaunchCriteria         string `json:",omitempty"`
	Treatments             []Treatment
	Control                Treatment
	CreatedAt              time.Time
	UpdatedAt              time.Time
	KmsKeyIdentifier       string `json:",omitempty"`
}

type experiment struct {
	ExperimentDefinition
	Tags map[string]string      `json:"tags,omitempty"`
	Runs []*ExperimentRun       `json:"runs,omitempty"` // run n at n-1
	Log  [][]ExperimentRunEvent `json:"log,omitempty"`  // events of run n at n-1, newest first
}

// ExperimentDefinitionSnapshot is the definition as it was when a run started.
type ExperimentDefinitionSnapshot struct {
	ApplicationId          string
	Id                     string
	Name                   string
	Hypothesis             string `json:",omitempty"`
	ConfigurationProfileId string
	EnvironmentId          string
	FlagKey                string
	AudienceRule           string
	AudienceDescription    string `json:",omitempty"`
	LaunchCriteria         string `json:",omitempty"`
	Treatments             []Treatment
	Control                Treatment
}

// ExperimentRun is one go at an experiment.
type ExperimentRun struct {
	ApplicationId                string
	ExperimentDefinitionId       string
	Run                          int
	Description                  string              `json:",omitempty"`
	Status                       string              // RUNNING or DONE
	ExposurePercentage           *float64            `json:",omitempty"`
	TreatmentOverrides           *treatmentOverrides `json:",omitempty"`
	Result                       *runResult          `json:",omitempty"`
	StartedAt                    time.Time
	UpdatedAt                    time.Time
	EndedAt                      *time.Time `json:",omitempty"`
	ExperimentDefinitionSnapshot ExperimentDefinitionSnapshot
}

type treatmentOverrides struct{ Inline map[string]string }

type runResult struct {
	ExecutiveSummary, ReasonsToLaunch, ReasonsNotToLaunch string `json:",omitempty"`
}

// ExperimentRunEvent is one entry of a run's history.
type ExperimentRunEvent struct {
	Description        string
	EventType          string
	OccurredAt         time.Time
	TriggeredBy        string
	ExposurePercentage *float64            `json:",omitempty"`
	TreatmentOverrides *treatmentOverrides `json:",omitempty"`
}

const expPath = "/applications/{ApplicationIdentifier}/experimentdefinitions"

// routeExperiments adds the experiment operations and the account settings to the router.
func (s *Service) routeExperiments() {
	def := expPath + "/{ExperimentDefinitionIdentifier}"
	run := def + "/experimentruns/{Run}"
	for _, r := range []struct {
		pattern, op string
		status      int
		h           handler
	}{
		{"POST " + expPath, "CreateExperimentDefinition", 201, s.createExperiment},
		{"GET /experimentdefinitions", "ListExperimentDefinitions", 200, s.listExperiments},
		{"GET " + def, "GetExperimentDefinition", 200, s.getExperiment},
		{"PATCH " + def, "UpdateExperimentDefinition", 200, s.updateExperiment},
		{"DELETE " + def, "DeleteExperimentDefinition", 204, s.deleteExperiment},
		{"POST " + def + "/experimentruns", "StartExperimentRun", 201, s.startRun},
		{"GET " + def + "/experimentruns", "ListExperimentRuns", 200, s.listRuns},
		{"GET " + run, "GetExperimentRun", 200, s.getRun},
		{"PATCH " + run + "/update", "UpdateExperimentRun", 200, s.updateRun},
		{"PATCH " + run + "/stop", "StopExperimentRun", 200, s.stopRun},
		{"GET " + run + "/events", "ListExperimentRunEvents", 200, s.runEvents},
		{"GET /settings", "GetAccountSettings", 200, s.getSettings},
		{"PATCH /settings", "UpdateAccountSettings", 200, s.updateSettings},
	} {
		s.route(r.pattern, r.op, r.status, r.h)
	}
}

func (a *app) experiment(ident string) *experiment {
	if x := a.Experiments[ident]; x != nil {
		return x
	}
	for _, k := range core.SortedKeys(a.Experiments) {
		if a.Experiments[k].Name == ident {
			return a.Experiments[k]
		}
	}
	return nil
}

// experimentOf finds the application and its experiment definition named in the path; lock held.
func (s *Service) experimentOf(c *core.Ctx, r *http.Request) (*app, *experiment, error) {
	a, err := s.app(c, r.PathValue("ApplicationIdentifier"))
	if err != nil {
		return nil, nil, err
	}
	ident := r.PathValue("ExperimentDefinitionIdentifier")
	x := a.experiment(ident)
	if x == nil {
		return nil, nil, notFound("Experiment Definition with Application Identifier %s and Experiment Definition Identifier %s could not be found for account %s.",
			r.PathValue("ApplicationIdentifier"), ident, c.Account)
	}
	return a, x, nil
}

func now() time.Time { return time.Now().UTC().Truncate(time.Millisecond) }

type treatmentInput struct {
	Weight      float64
	Description string
	FlagValue   json.RawMessage
}

func treatments(in []treatmentInput) []Treatment {
	out := make([]Treatment, len(in))
	for i, t := range in {
		out[i] = Treatment{"t" + strconv.Itoa(i+1), t.Weight, t.Description, t.FlagValue}
	}
	return out
}

func (s *Service) createExperiment(c *core.Ctx, r *http.Request) (any, error) {
	var in struct {
		Name, ConfigurationProfileIdentifier, EnvironmentIdentifier, FlagKey, AudienceRule string
		Hypothesis, AudienceDescription, LaunchCriteria, KmsKeyIdentifier                  string
		Treatments                                                                         []treatmentInput
		Control                                                                            *treatmentInput
		Tags                                                                               map[string]string
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	var missing []string
	for _, m := range []struct {
		name string
		bad  bool
	}{{"applicationIdentifier", false}, {"name", in.Name == ""}, {"configurationProfileIdentifier", in.ConfigurationProfileIdentifier == ""},
		{"environmentIdentifier", in.EnvironmentIdentifier == ""}, {"flagKey", in.FlagKey == ""}, {"treatments", in.Treatments == nil},
		{"control", in.Control == nil}, {"audienceRule", in.AudienceRule == ""}} {
		if m.bad {
			missing = append(missing, "Value null at '"+m.name+"' failed to satisfy constraint: Member must not be null")
		}
	}
	if len(missing) > 0 {
		return nil, validation(missing...)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a, err := s.app(c, r.PathValue("ApplicationIdentifier"))
	if err != nil {
		return nil, err
	}
	var p *profile
	if p = find(a.Profiles, "", in.ConfigurationProfileIdentifier, func(p *profile) string { return p.Name }); p == nil {
		return nil, notFound("Configuration Profile with Application Id %s and Configuration Profile Id %s could not be found for account %s.", a.Id, in.ConfigurationProfileIdentifier, c.Account)
	}
	e := find(a.Envs, "", in.EnvironmentIdentifier, func(e *env) string { return e.Name })
	if e == nil {
		return nil, notFound("Environment with Application Id %s and Environment Id %s could not be found for account %s.", a.Id, in.EnvironmentIdentifier, c.Account)
	}
	if p.Type != featureFlags {
		return nil, badRequest("Configuration profile %s cannot be used for experiments. Experiment definitions require a configuration profile of type AWS.AppConfig.FeatureFlags.", p.Id)
	}
	if a.experiment(in.Name) != nil {
		return nil, conflict("Experiment definition with name '%s' already exists for application %s", in.Name, a.Id)
	}
	ctrl := treatments([]treatmentInput{*in.Control})[0]
	ctrl.Key = "c"
	t := now()
	x := &experiment{ExperimentDefinition: ExperimentDefinition{ApplicationId: a.Id, Id: newID(), Name: in.Name, Hypothesis: in.Hypothesis, Status: "IDLE",
		ConfigurationProfileId: p.Id, EnvironmentId: e.Id, FlagKey: in.FlagKey, AudienceRule: in.AudienceRule, AudienceDescription: in.AudienceDescription,
		LaunchCriteria: in.LaunchCriteria, Treatments: treatments(in.Treatments), Control: ctrl, CreatedAt: t, UpdatedAt: t, KmsKeyIdentifier: in.KmsKeyIdentifier}, Tags: in.Tags}
	if a.Experiments == nil {
		a.Experiments = map[string]*experiment{}
	}
	a.Experiments[x.Id] = x
	return x.ExperimentDefinition, nil
}

type experimentSummary struct {
	ApplicationId, Id, Name, Hypothesis, Status, ConfigurationProfileId, EnvironmentId, FlagKey string
	CreatedAt, UpdatedAt                                                                        time.Time
}

func (s *Service) listExperiments(c *core.Ctx, r *http.Request) (any, error) {
	q := r.URL.Query()
	s.mu.Lock()
	defer s.mu.Unlock()
	var apps []*app
	if ident := q.Get("application_identifier"); ident != "" {
		a, err := s.app(c, ident)
		if err != nil {
			return nil, err
		}
		apps = append(apps, a)
	} else {
		for _, k := range core.SortedKeys(s.st.Apps) {
			if len(k) > len(scope(c)) && k[:len(scope(c))] == scope(c) {
				apps = append(apps, s.st.Apps[k])
			}
		}
	}
	var found []ExperimentDefinition
	for _, a := range apps {
		for _, x := range a.Experiments {
			d := x.ExperimentDefinition
			if st := q.Get("status"); st != "" && st != d.Status {
				continue
			}
			if p := q.Get("configuration_profile_identifier"); p != "" && p != d.ConfigurationProfileId && (a.Profiles[d.ConfigurationProfileId] == nil || a.Profiles[d.ConfigurationProfileId].Name != p) {
				continue
			}
			if e := q.Get("environment_identifier"); e != "" && e != d.EnvironmentId && (a.Envs[d.EnvironmentId] == nil || a.Envs[d.EnvironmentId].Name != e) {
				continue
			}
			found = append(found, d)
		}
	}
	slices.SortFunc(found, func(x, y ExperimentDefinition) int { // newest first
		if c := y.CreatedAt.Compare(x.CreatedAt); c != 0 {
			return c
		}
		return cmpStr(x.Id, y.Id)
	})
	out := make([]experimentSummary, len(found))
	for i, d := range found {
		out[i] = experimentSummary{d.ApplicationId, d.Id, d.Name, d.Hypothesis, d.Status, d.ConfigurationProfileId, d.EnvironmentId, d.FlagKey, d.CreatedAt, d.UpdatedAt}
	}
	return page(out, r)
}

func cmpStr(a, b string) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

func (s *Service) getExperiment(c *core.Ctx, r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, x, err := s.experimentOf(c, r)
	if err != nil {
		return nil, err
	}
	return x.ExperimentDefinition, nil
}

func (s *Service) updateExperiment(c *core.Ctx, r *http.Request) (any, error) {
	var in struct {
		Treatments                                                    []treatmentInput
		Control                                                       *treatmentInput
		Hypothesis, AudienceRule, AudienceDescription, LaunchCriteria *string
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, x, err := s.experimentOf(c, r)
	if err != nil {
		return nil, err
	}
	if x.Status == "ACTIVE" {
		return nil, conflict("Cannot update experiment definition %s with status ACTIVE. Stop the current experiment run before updating the experiment definition.", x.Id)
	}
	if in.Treatments != nil {
		x.Treatments = treatments(in.Treatments)
	}
	if in.Control != nil {
		x.Control = treatments([]treatmentInput{*in.Control})[0]
		x.Control.Key = "c"
	}
	set(&x.Hypothesis, in.Hypothesis)
	set(&x.AudienceRule, in.AudienceRule)
	set(&x.AudienceDescription, in.AudienceDescription)
	set(&x.LaunchCriteria, in.LaunchCriteria)
	x.UpdatedAt = now()
	return x.ExperimentDefinition, nil
}

// deleteExperiment archives a definition (it stays readable) or destroys it (default is ARCHIVE).
func (s *Service) deleteExperiment(c *core.Ctx, r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, x, err := s.experimentOf(c, r)
	if err != nil {
		return nil, err
	}
	if x.Status == "ACTIVE" {
		return nil, badRequest("Experiment definition %s cannot be deleted while an experiment is running.", x.Id)
	}
	if r.URL.Query().Get("delete_type") == "DESTROY" {
		delete(a.Experiments, x.Id)
		return nil, nil
	}
	x.Status, x.UpdatedAt = "ARCHIVED", now()
	return nil, nil
}

func (x *experiment) snapshot() ExperimentDefinitionSnapshot {
	d := x.ExperimentDefinition
	return ExperimentDefinitionSnapshot{d.ApplicationId, d.Id, d.Name, d.Hypothesis, d.ConfigurationProfileId, d.EnvironmentId, d.FlagKey, d.AudienceRule,
		d.AudienceDescription, d.LaunchCriteria, d.Treatments, d.Control}
}

// checkOverrides refuses an override that names a treatment the definition does not have.
func (x *experiment) checkOverrides(o *treatmentOverrides) error {
	if o == nil {
		return nil
	}
	valid := []string{x.Control.Key}
	for _, t := range x.Treatments {
		valid = append(valid, t.Key)
	}
	for _, k := range core.SortedKeys(o.Inline) {
		if !slices.Contains(valid, o.Inline[k]) {
			return badRequest("Invalid treatment name: %s. Valid treatment names are: [%s]", o.Inline[k], join(valid))
		}
	}
	return nil
}

func join(s []string) string {
	out := ""
	for i, v := range s {
		if i > 0 {
			out += ", "
		}
		out += v
	}
	return out
}

func (x *experiment) event(n int, kind, desc string, t time.Time, pct *float64, o *treatmentOverrides) {
	for len(x.Log) < n {
		x.Log = append(x.Log, nil)
	}
	x.Log[n-1] = append([]ExperimentRunEvent{{desc, kind, t, "USER", pct, o}}, x.Log[n-1]...)
}

func (s *Service) startRun(c *core.Ctx, r *http.Request) (any, error) {
	var in struct {
		Description        string
		ExposurePercentage *float64
		TreatmentOverrides *treatmentOverrides
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, x, err := s.experimentOf(c, r)
	if err != nil {
		return nil, err
	}
	if x.Status == "ACTIVE" {
		return nil, conflict("Experiment definition %s already has a running experiment. The current experiment run must be stopped before a run can be started.", x.Id)
	}
	if err := x.checkOverrides(in.TreatmentOverrides); err != nil {
		return nil, err
	}
	if in.ExposurePercentage == nil {
		in.ExposurePercentage = new(float64)
	}
	t, n := now(), len(x.Runs)+1
	run := &ExperimentRun{ApplicationId: x.ApplicationId, ExperimentDefinitionId: x.Id, Run: n, Description: in.Description, Status: "RUNNING",
		ExposurePercentage: in.ExposurePercentage, TreatmentOverrides: in.TreatmentOverrides, StartedAt: t, UpdatedAt: t, ExperimentDefinitionSnapshot: x.snapshot()}
	x.Runs = append(x.Runs, run)
	x.Status, x.UpdatedAt = "ACTIVE", t
	x.event(n, "RUN_STARTED", "Experiment run started", t, in.ExposurePercentage, in.TreatmentOverrides)
	return run, nil
}

// runOf finds the run named in the path; lock held.
func (s *Service) runOf(c *core.Ctx, r *http.Request) (*experiment, *ExperimentRun, error) {
	_, x, err := s.experimentOf(c, r)
	if err != nil {
		return nil, nil, err
	}
	n, err := strconv.Atoi(r.PathValue("Run"))
	if err != nil || n < 1 || n > len(x.Runs) {
		return nil, nil, notFound("Experiment run with Experiment Definition Id %s, Application Id %s, and Experiment Run %s could not be found for account %s.",
			x.Id, x.ApplicationId, r.PathValue("Run"), c.Account)
	}
	return x, x.Runs[n-1], nil
}

func (s *Service) getRun(c *core.Ctx, r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, run, err := s.runOf(c, r)
	if err != nil {
		return nil, err
	}
	return run, nil
}

type runSummary struct {
	ExperimentDefinitionId string
	Run                    int
	Description            string `json:",omitempty"`
	Status                 string
	StartedAt, UpdatedAt   time.Time
	EndedAt                *time.Time `json:",omitempty"`
}

func (s *Service) listRuns(c *core.Ctx, r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, x, err := s.experimentOf(c, r)
	if err != nil {
		return nil, err
	}
	out := []runSummary{}
	for _, run := range slices.Backward(x.Runs) {
		if st := r.URL.Query().Get("status"); st == "" || st == run.Status {
			out = append(out, runSummary{x.Id, run.Run, run.Description, run.Status, run.StartedAt, run.UpdatedAt, run.EndedAt})
		}
	}
	return page(out, r)
}

func (s *Service) updateRun(c *core.Ctx, r *http.Request) (any, error) {
	var in struct {
		Description        *string
		ExposurePercentage *float64
		TreatmentOverrides *treatmentOverrides
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	x, run, err := s.runOf(c, r)
	if err != nil {
		return nil, err
	}
	if run.Status != "RUNNING" {
		return nil, badRequest("Cannot update experiment run %d for experiment definition %s because it is already terminal.", run.Run, x.Id)
	}
	if err := x.checkOverrides(in.TreatmentOverrides); err != nil {
		return nil, err
	}
	t := now()
	set(&run.Description, in.Description)
	if in.ExposurePercentage != nil {
		run.ExposurePercentage = in.ExposurePercentage
		x.event(run.Run, "EXPOSURE_UPDATED", "Experiment run exposure updated", t, in.ExposurePercentage, nil)
	}
	if in.TreatmentOverrides != nil {
		run.TreatmentOverrides = in.TreatmentOverrides
		x.event(run.Run, "OVERRIDES_UPDATED", "Experiment run overrides updated", t, nil, in.TreatmentOverrides)
	}
	run.UpdatedAt = t
	return run, nil
}

func (s *Service) stopRun(c *core.Ctx, r *http.Request) (any, error) {
	var in struct{ Result *runResult }
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	x, run, err := s.runOf(c, r)
	if err != nil {
		return nil, err
	}
	if run.Status != "RUNNING" {
		return nil, badRequest("Experiment run %d for experiment definition %s is not running.", run.Run, x.Id)
	}
	t := now()
	run.Status, run.EndedAt, run.UpdatedAt, run.Result = "DONE", &t, t, in.Result
	x.Status, x.UpdatedAt = "IDLE", t
	x.event(run.Run, "RUN_STOPPED", "Experiment run stopped", t, nil, nil)
	return run, nil
}

func (s *Service) runEvents(c *core.Ctx, r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	x, run, err := s.runOf(c, r)
	if err != nil {
		return nil, err
	}
	out := []ExperimentRunEvent{}
	if run.Run <= len(x.Log) {
		out = x.Log[run.Run-1]
	}
	return page(out, r)
}
