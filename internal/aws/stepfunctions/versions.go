package stepfunctions

// State machine versions and aliases. A version is a numbered, unchangeable copy
// of a state machine; an alias points at one version, or splits traffic between two.
// Their ARNs are the machine ARN plus ":number" or ":aliasName".

import (
	"cmp"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/nrndev/pogi/internal/core"
)

// maxVersions is the AWS quota of published versions per state machine.
const maxVersions = 1000

// Version is a published copy of a state machine.
type Version struct {
	ARN         string          `json:"arn"`
	MachineARN  string          `json:"machineArn"`
	Number      int             `json:"number"`
	Description string          `json:"description,omitempty"`
	Type        string          `json:"type"`
	Definition  string          `json:"definition"`
	RoleArn     string          `json:"roleArn"`
	Logging     json.RawMessage `json:"logging,omitempty"`
	Tracing     json.RawMessage `json:"tracing,omitempty"`
	Encryption  json.RawMessage `json:"encryption,omitempty"`
	Revision    string          `json:"revision"`
	Created     time.Time       `json:"created"`
}

// Alias points at one or two versions of a state machine.
type Alias struct {
	ARN         string    `json:"arn"`
	Name        string    `json:"name"`
	MachineARN  string    `json:"machineArn"`
	Description string    `json:"description,omitempty"`
	Routes      []route   `json:"routes"`
	Created     time.Time `json:"created"`
	Updated     time.Time `json:"updated"`
}

type route struct {
	Version string `json:"stateMachineVersionArn"`
	Weight  int    `json:"weight"`
}

func (a *Alias) routing() []map[string]any {
	out := make([]map[string]any, len(a.Routes))
	for i, r := range a.Routes {
		out[i] = map[string]any{"stateMachineVersionArn": r.Version, "weight": r.Weight}
	}
	return out
}

// pick chooses the version an execution started through the alias runs, by weight.
func (a *Alias) pick() string {
	if len(a.Routes) == 2 && rand.IntN(100) >= a.Routes[0].Weight {
		return a.Routes[1].Version
	}
	return a.Routes[0].Version
}

// target is what a state machine ARN names: the machine itself, one of its versions or an alias.
type target struct {
	m *Machine
	v *Version
	a *Alias
}

// resolve finds what an ARN names; lock held.
func (s *Service) resolve(arn string) (target, error) {
	if err := checkARN(arn, "stateMachine"); err != nil {
		return target{}, err
	}
	switch {
	case s.st.Machines[arn] != nil:
		return target{m: s.st.Machines[arn]}, nil
	case s.st.Versions[arn] != nil:
		v := s.st.Versions[arn]
		return target{m: s.st.Machines[v.MachineARN], v: v}, nil
	case s.st.Aliases[arn] != nil:
		a := s.st.Aliases[arn]
		return target{m: s.st.Machines[a.MachineARN], a: a}, nil
	}
	// A numbered ARN names a version; AWS words its absence apart from a missing machine.
	if i := strings.LastIndex(arn, ":"); strings.Trim(arn[i+1:], "0123456789") == "" && arn[i+1:] != "" && s.st.Machines[arn[:i]] != nil {
		return target{}, core.Errorf(400, "StateMachineDoesNotExist", "State Machine Version Does Not Exist: '%s'", arn)
	}
	return target{}, core.Errorf(400, "StateMachineDoesNotExist", "State Machine Does Not Exist: '%s'", arn)
}

// machineFor finds a state machine by its own ARN; lock held.
func (s *Service) machineFor(arn string) (*Machine, error) {
	t, err := s.resolve(arn)
	if err != nil {
		return nil, err
	}
	if t.v != nil || t.a != nil {
		return nil, core.Errorf(400, "InvalidArn", "Invalid Arn: 'Resource type not valid in this context: stateMachine'")
	}
	return t.m, nil
}

// versionsOf lists a machine's versions, newest first; lock held.
func (s *Service) versionsOf(m *Machine) []*Version {
	var out []*Version
	for _, v := range s.st.Versions {
		if v.MachineARN == m.ARN {
			out = append(out, v)
		}
	}
	slices.SortFunc(out, func(a, b *Version) int { return b.Number - a.Number })
	return out
}

// describeVersion is DescribeStateMachine for a version.
func (v *Version) describe(name string) map[string]any {
	out := map[string]any{"stateMachineArn": v.ARN, "name": name, "status": "ACTIVE", "definition": v.Definition,
		"roleArn": v.RoleArn, "type": v.Type, "creationDate": core.Time(v.Created), "revisionId": v.Revision,
		"loggingConfiguration": rawOr(v.Logging, `{"level":"OFF","includeExecutionData":false}`),
		"tracingConfiguration": rawOr(v.Tracing, `{"enabled":false}`), "encryptionConfiguration": rawOr(v.Encryption, ownedKey)}
	if v.Description != "" {
		out["description"] = v.Description
	}
	return out
}

// publish makes a version of the machine's current revision, or returns the one already made for it; lock held.
func (s *Service) publish(m *Machine, description string) (*Version, error) {
	if err := m.live(); err != nil {
		return nil, err
	}
	if utf8.RuneCountInString(description) > 256 {
		return nil, core.Errorf(400, "ValidationException", "Value at 'versionDescription' failed to satisfy constraint: Member must have length less than or equal to 256")
	}
	existing := s.versionsOf(m)
	for _, v := range existing {
		if v.Revision == m.Revision {
			return v, nil
		}
	}
	if len(existing) >= maxVersions {
		return nil, core.Errorf(400, "ServiceQuotaExceededException", "Limit on maximum number of versions for state machine %s reached", m.Name)
	}
	m.LastVersion++
	v := &Version{ARN: m.ARN + ":" + strconv.Itoa(m.LastVersion), MachineARN: m.ARN, Number: m.LastVersion, Description: description, Type: m.Type,
		Definition: m.Definition, RoleArn: m.RoleArn, Logging: m.Logging, Tracing: m.Tracing, Encryption: m.Encryption, Revision: m.Revision, Created: time.Now().UTC()}
	s.st.Versions[v.ARN] = v
	return v, nil
}

func (s *Service) publishStateMachineVersion(c *core.Ctx, in *struct{ StateMachineArn, RevisionId, Description string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, err := s.machineFor(in.StateMachineArn)
	if err != nil {
		return nil, err
	}
	if in.RevisionId != "" && in.RevisionId != m.Revision {
		return nil, core.Errorf(400, "ConflictException", "Failed to publish the State Machine version for revision %s. The current State Machine revision is %s.", in.RevisionId, m.Revision)
	}
	v, err := s.publish(m, in.Description)
	if err != nil {
		return nil, err
	}
	return map[string]any{"stateMachineVersionArn": v.ARN, "creationDate": core.Time(v.Created)}, nil
}

func (s *Service) listStateMachineVersions(c *core.Ctx, in *struct {
	StateMachineArn, NextToken string
	MaxResults                 int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, err := s.machineFor(in.StateMachineArn)
	if err != nil {
		return nil, err
	}
	list := []map[string]any{}
	for _, v := range s.versionsOf(m) {
		list = append(list, map[string]any{"stateMachineVersionArn": v.ARN, "creationDate": core.Time(v.Created)})
	}
	return page("stateMachineVersions", list, in.MaxResults, in.NextToken)
}

func (s *Service) deleteStateMachineVersion(c *core.Ctx, in *struct{ StateMachineVersionArn string }) (any, error) {
	if err := checkARN(in.StateMachineVersionArn, "stateMachine"); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.st.Versions[in.StateMachineVersionArn] == nil {
		return map[string]any{}, nil
	}
	if err := s.st.Machines[s.st.Versions[in.StateMachineVersionArn].MachineARN].live(); err != nil {
		return nil, err
	}
	var users []string
	for _, k := range core.SortedKeys(s.st.Aliases) {
		if a := s.st.Aliases[k]; slices.ContainsFunc(a.Routes, func(r route) bool { return r.Version == in.StateMachineVersionArn }) {
			users = append(users, a.Name)
		}
	}
	if users != nil {
		return nil, core.Errorf(400, "ConflictException", "Version to be deleted must not be referenced by an alias. Current list of aliases referencing this version: [%s]", strings.Join(users, ", "))
	}
	delete(s.st.Versions, in.StateMachineVersionArn)
	return map[string]any{}, nil
}

// ---- aliases ----

var aliasName = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,80}$`)

// routingError is the ValidationException AWS gives for a routing configuration it refuses.
func routingError(format string, a ...any) error {
	return &core.ErrorWith{E: core.Errorf(400, "ValidationException", format, a...), Extra: map[string]any{"reason": "INVALID_ROUTING_CONFIGURATION"}}
}

var versionArn = regexp.MustCompile(`^arn:[^:]*:states:[^:]*:[^:]*:stateMachine:[^:]+:[0-9]+$`)

// routes checks a routing configuration and returns it with the machine it belongs to; lock held.
func (s *Service) routes(cfg []route) (*Machine, []route, error) {
	if len(cfg) == 0 {
		return nil, nil, core.Errorf(400, "ValidationException", "1 validation error detected: Value '[]' at 'routingConfiguration' failed to satisfy constraint: Member must have length greater than or equal to 1")
	}
	if len(cfg) > 2 {
		items := make([]string, len(cfg))
		for i, r := range cfg {
			items[i] = fmt.Sprintf("RoutingConfigurationListItem(stateMachineVersionArn=%s, weight=%d)", r.Version, r.Weight)
		}
		return nil, nil, core.Errorf(400, "ValidationException", "1 validation error detected: Value '[%s]' at 'routingConfiguration' failed to satisfy constraint: Member must have length less than or equal to 2", strings.Join(items, ", "))
	}
	arns, weights, total := make([]string, len(cfg)), make([]string, len(cfg)), 0
	for i, r := range cfg {
		if r.Weight < 0 || r.Weight > 100 {
			bound, rel := "greater than or equal to 0", r.Weight < 0
			if !rel {
				bound = "less than or equal to 100"
			}
			return nil, nil, core.Errorf(400, "ValidationException", "1 validation error detected: Value '%d' at 'routingConfiguration.%d.member.weight' failed to satisfy constraint: Member must have value %s", r.Weight, i+1, bound)
		}
		arns[i], weights[i], total = r.Version, strconv.Itoa(r.Weight), total+r.Weight
	}
	received := "[" + strings.Join(arns, ", ") + "]"
	for _, a := range arns {
		if !versionArn.MatchString(a) {
			return nil, nil, routingError("Routing configuration must contain state machine version ARNs. Received: %s", received)
		}
	}
	if len(arns) == 2 && arns[0] == arns[1] {
		return nil, nil, routingError("Routing configuration must contain distinct state machine version ARNs. Received: %s", received)
	}
	var m *Machine
	for _, a := range arns {
		v := s.st.Versions[a]
		if v == nil {
			return nil, nil, core.Errorf(400, "ResourceNotFound", "Routing configuration must contain state machine version ARNs that already exist.")
		}
		if m != nil && m.ARN != v.MachineARN {
			return nil, nil, routingError("Routing configuration must contain state machine version ARNs for the same state machine. Received: %s", received)
		}
		m = s.st.Machines[v.MachineARN]
	}
	if err := m.live(); err != nil {
		return nil, nil, err
	}
	if total != 100 {
		return nil, nil, routingError("Sum of routing configuration weights must equal 100. Received: [%s]", strings.Join(weights, ", "))
	}
	return m, cfg, nil
}

type routeIn struct {
	StateMachineVersionArn string
	Weight                 int
}

func routesOf(in []routeIn) []route {
	out := make([]route, len(in))
	for i, r := range in {
		out[i] = route{r.StateMachineVersionArn, r.Weight}
	}
	return out
}

func (s *Service) createStateMachineAlias(c *core.Ctx, in *struct {
	Name, Description    string
	RoutingConfiguration []routeIn
}) (any, error) {
	if !aliasName.MatchString(in.Name) || strings.Trim(in.Name, "0123456789") == "" {
		return nil, core.Errorf(400, "ValidationException", "Invalid alias name '%s': use 1 to 80 letters, digits, '-', '_' or '.', and not only digits", in.Name)
	}
	if utf8.RuneCountInString(in.Description) > 256 {
		return nil, core.Errorf(400, "ValidationException", "Value at 'description' failed to satisfy constraint: Member must have length less than or equal to 256")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	m, routes, err := s.routes(routesOf(in.RoutingConfiguration))
	if err != nil {
		return nil, err
	}
	arn := m.ARN + ":" + in.Name
	if old := s.st.Aliases[arn]; old != nil {
		if !slices.Equal(old.Routes, routes) || old.Description != in.Description { // the same request again is a no-op
			return nil, core.Errorf(400, "ConflictException", "Failed to create alias because an alias with the same name and a different routing configuration already exists.")
		}
		return map[string]any{"stateMachineAliasArn": arn, "creationDate": core.Time(old.Created)}, nil
	}
	now := time.Now().UTC()
	s.st.Aliases[arn] = &Alias{ARN: arn, Name: in.Name, MachineARN: m.ARN, Description: in.Description, Routes: routes, Created: now, Updated: now}
	return map[string]any{"stateMachineAliasArn": arn, "creationDate": core.Time(now)}, nil
}

// alias finds an alias by ARN; lock held.
func (s *Service) alias(arn string) (*Alias, error) {
	if err := checkARN(arn, "stateMachine"); err != nil {
		return nil, err
	}
	if a := s.st.Aliases[arn]; a != nil {
		return a, nil
	}
	return nil, core.Errorf(400, "ResourceNotFound", "Resource not found: '%s'", arn)
}

func (s *Service) describeStateMachineAlias(c *core.Ctx, in *struct{ StateMachineAliasArn string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, err := s.alias(in.StateMachineAliasArn)
	if err != nil {
		return nil, err
	}
	out := map[string]any{"stateMachineAliasArn": a.ARN, "name": a.Name, "routingConfiguration": a.routing(),
		"creationDate": core.Time(a.Created), "updateDate": core.Time(a.Updated)}
	if a.Description != "" {
		out["description"] = a.Description
	}
	return out, nil
}

// startMissing words a missing version for the Start calls: only Describe and Delete say "Version".
func startMissing(err error) error {
	if e := core.AsError(err); e.Code == "StateMachineDoesNotExist" {
		return core.Errorf(400, e.Code, "%s", strings.Replace(e.Msg, "State Machine Version Does Not Exist", "State Machine Does Not Exist", 1))
	}
	return err
}

func (s *Service) updateStateMachineAlias(c *core.Ctx, in *struct {
	StateMachineAliasArn, Description string
	RoutingConfiguration              []routeIn
}) (any, error) {
	out, err := s.updateAlias(in.StateMachineAliasArn, in.Description, in.RoutingConfiguration)
	if err != nil {
		// A dead alias (its machine is gone) keeps the plain wording; one that never existed gets the generic one.
		e := core.AsError(err)
		if p := strings.Split(in.StateMachineAliasArn, ":"); e.Code == "ResourceNotFound" && strings.HasPrefix(e.Msg, "Resource not found: ") && len(p) > 7 && s.st.Machines[strings.Join(p[:7], ":")] != nil {
			err = core.Errorf(400, "ResourceNotFound", "Request references a resource that does not exist.") // an update words it so
		}
	}
	return out, err
}

func (s *Service) updateAlias(arn, description string, routing []routeIn) (any, error) {
	in := &struct {
		StateMachineAliasArn, Description string
		RoutingConfiguration              []routeIn
	}{arn, description, routing}
	if in.Description == "" && in.RoutingConfiguration == nil {
		return nil, core.Errorf(400, "ValidationException", "Either description or routing configuration must be specified")
	}
	if utf8.RuneCountInString(in.Description) > 256 {
		return nil, core.Errorf(400, "ValidationException", "Value at 'description' failed to satisfy constraint: Member must have length less than or equal to 256")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a, err := s.alias(in.StateMachineAliasArn)
	if err != nil {
		return nil, err
	}
	if in.RoutingConfiguration != nil {
		m, routes, err := s.routes(routesOf(in.RoutingConfiguration))
		if err != nil {
			return nil, err
		}
		if m.ARN != a.MachineARN {
			return nil, core.Errorf(400, "ResourceNotFound", "Request references a resource that does not exist.")
		}
		a.Routes = routes
	}
	a.Description = cmp.Or(in.Description, a.Description)
	a.Updated = time.Now().UTC()
	return map[string]any{"updateDate": core.Time(a.Updated)}, nil
}

func (s *Service) deleteStateMachineAlias(c *core.Ctx, in *struct{ StateMachineAliasArn string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, err := s.alias(in.StateMachineAliasArn)
	if err != nil {
		return nil, err
	}
	if err := s.st.Machines[a.MachineARN].live(); err != nil {
		return nil, err
	}
	delete(s.st.Aliases, a.ARN)
	return map[string]any{}, nil
}

// listStateMachineAliases lists the aliases of a machine, or those that point at a version.
func (s *Service) listStateMachineAliases(c *core.Ctx, in *struct {
	StateMachineArn, NextToken string
	MaxResults                 int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, err := s.resolve(in.StateMachineArn)
	if err != nil {
		return nil, err
	}
	if t.a != nil {
		return nil, core.Errorf(400, "InvalidArn", "Invalid Arn: 'Resource type not valid in this context: stateMachine'")
	}
	list := []map[string]any{}
	for _, k := range core.SortedKeys(s.st.Aliases) {
		a := s.st.Aliases[k]
		if a.MachineARN == t.m.ARN && (t.v == nil || slices.ContainsFunc(a.Routes, func(r route) bool { return r.Version == t.v.ARN })) {
			list = append(list, map[string]any{"stateMachineAliasArn": a.ARN, "creationDate": core.Time(a.Created)})
		}
	}
	return page("stateMachineAliases", list, in.MaxResults, in.NextToken)
}

// dropVersions removes the versions and aliases of a deleted machine; lock held.
func (s *Service) dropVersions(m *Machine) {
	for k, v := range s.st.Versions {
		if v.MachineARN == m.ARN {
			delete(s.st.Versions, k)
		}
	}
	for k, a := range s.st.Aliases {
		if a.MachineARN == m.ARN {
			delete(s.st.Aliases, k)
		}
	}
}
