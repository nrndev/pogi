package ecs

import (
	"cmp"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// Managed daemons: a daemon task definition, and daemons that run it on the
// instances of capacity providers. pogi keeps them as metadata, as it does for
// container instances: no daemon task starts, and every deployment is
// SUCCESSFUL at once.

// DaemonTD is one revision of a daemon task definition.
type DaemonTD struct {
	Arn               string         `json:"arn"`
	Family            string         `json:"family"`
	Revision          int            `json:"revision"`
	Status            string         `json:"status"`
	Def               map[string]any `json:"def"`
	Tags              []Tag          `json:"tags,omitempty"`
	RegisteredAt      core.Time      `json:"registeredAt"`
	RegisteredBy      string         `json:"registeredBy"`
	DeleteRequestedAt *core.Time     `json:"deleteRequestedAt,omitempty"`
}

// Daemon is a managed daemon with its revisions and deployments, oldest first.
type Daemon struct {
	Arn         string    `json:"arn"`
	Name        string    `json:"name"`
	ClusterArn  string    `json:"clusterArn"`
	Status      string    `json:"status"`
	CreatedAt   core.Time `json:"createdAt"`
	UpdatedAt   core.Time `json:"updatedAt"`
	Tags        []Tag     `json:"tags,omitempty"`
	Revisions   []DRev    `json:"revisions"`
	Deployments []DDep    `json:"deployments"`
	DeleteAfter time.Time `json:"deleteAfter,omitempty"` // when DELETE_IN_PROGRESS ends
}

// DRev is a daemon revision.
type DRev struct {
	Arn                  string    `json:"arn"`
	TaskDefinitionArn    string    `json:"taskDefinitionArn"`
	CapacityProviderArns []string  `json:"capacityProviderArns"`
	CreatedAt            core.Time `json:"createdAt"`
	PropagateTags        string    `json:"propagateTags"`
	EnableManagedTags    bool      `json:"enableManagedTags"`
	EnableExecuteCommand bool      `json:"enableExecuteCommand"`
	Critical             bool      `json:"critical"`
}

// DDep is a daemon deployment.
type DDep struct {
	Arn         string         `json:"arn"`
	RevisionArn string         `json:"revisionArn"`
	SourceArn   string         `json:"sourceArn,omitempty"`
	CreatedAt   core.Time      `json:"createdAt"`
	Config      map[string]any `json:"config,omitempty"`
}

// ---- daemon task definitions ----

func (s *Service) registerDaemonTaskDefinition(c *core.Ctx, in *map[string]any) (any, error) {
	def := *in
	var sp struct {
		Family               string
		ContainerDefinitions []struct{ Name, Image string }
	}
	if err := remarshal(def, &sp); err != nil {
		return nil, clientErr("%v", err)
	}
	switch {
	case !nameRe.MatchString(sp.Family):
		return nil, clientErr("Family must be 1 to 255 letters, numbers, hyphens and underscores.")
	case len(sp.ContainerDefinitions) == 0:
		return nil, clientErr("Container list cannot be empty.")
	}
	for _, cd := range sp.ContainerDefinitions {
		if cd.Name == "" || cd.Image == "" {
			return nil, clientErr("Container.name and Container.image should not be null or empty.")
		}
	}
	var tags []Tag
	remarshal(def["tags"], &tags)
	delete(def, "tags")
	s.mu.Lock()
	defer s.mu.Unlock()
	fk := key(c.Account, c.Region, sp.Family)
	s.st.DaemonRevisions[fk]++
	rev := s.st.DaemonRevisions[fk]
	d := &DaemonTD{Arn: c.ARN("ecs", "daemon-task-definition/"+sp.Family+":"+strconv.Itoa(rev)), Family: sp.Family, Revision: rev, Status: "ACTIVE",
		Def: def, Tags: tags, RegisteredAt: core.Time(time.Now()), RegisteredBy: c.Principal}
	s.st.DaemonDefs[key(fk+":"+strconv.Itoa(rev))] = d
	return map[string]any{"daemonTaskDefinitionArn": d.Arn}, nil
}

// daemonDef finds a revision by ARN or family:revision, or a family's newest ACTIVE one; lock held.
func (s *Service) daemonDef(c *core.Ctx, ref string) *DaemonTD {
	if _, _, _, res, ok := core.ParseARN(ref); ok {
		ref = strings.TrimPrefix(res, "daemon-task-definition/")
	}
	if strings.Contains(ref, ":") {
		return s.st.DaemonDefs[key(c.Account, c.Region, ref)]
	}
	for rev := s.st.DaemonRevisions[key(c.Account, c.Region, ref)]; rev > 0; rev-- {
		if d := s.st.DaemonDefs[key(c.Account, c.Region, ref+":"+strconv.Itoa(rev))]; d != nil && d.Status == "ACTIVE" {
			return d
		}
	}
	return nil
}

func (s *Service) describeDaemonTaskDefinition(c *core.Ctx, in *struct{ DaemonTaskDefinition string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.daemonDef(c, in.DaemonTaskDefinition)
	if d == nil {
		return nil, clientErr("Unable to describe task definition.")
	}
	v := maps.Clone(d.Def)
	v["daemonTaskDefinitionArn"], v["family"], v["revision"], v["status"] = d.Arn, d.Family, d.Revision, d.Status
	v["registeredAt"], v["registeredBy"] = d.RegisteredAt, d.RegisteredBy
	if d.DeleteRequestedAt != nil {
		v["deleteRequestedAt"] = d.DeleteRequestedAt
	}
	return snap(map[string]any{"daemonTaskDefinition": v}), nil
}

func (s *Service) deleteDaemonTaskDefinition(c *core.Ctx, in *struct{ DaemonTaskDefinition string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.daemonDef(c, in.DaemonTaskDefinition)
	if d == nil {
		return nil, core.Errorf(400, "ResourceNotFoundException", "The daemon task definition %s does not exist.", in.DaemonTaskDefinition)
	}
	if d.Status == "ACTIVE" {
		now := core.Time(time.Now())
		d.Status, d.DeleteRequestedAt = "DELETE_IN_PROGRESS", &now
	}
	return map[string]any{"daemonTaskDefinitionArn": d.Arn}, nil
}

func (s *Service) listDaemonTaskDefinitions(c *core.Ctx, in *struct {
	FamilyPrefix, Family, Revision, Status, Sort, NextToken string
	MaxResults                                              int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	status := cmp.Or(in.Status, "ACTIVE")
	var defs []*DaemonTD
	for k, d := range s.st.DaemonDefs {
		if strings.HasPrefix(k, scope(c)) && (status == "ALL" || d.Status == status) && strings.HasPrefix(d.Family, in.FamilyPrefix) && (in.Family == "" || d.Family == in.Family) {
			defs = append(defs, d)
		}
	}
	slices.SortFunc(defs, func(a, b *DaemonTD) int { return cmp.Or(strings.Compare(a.Family, b.Family), a.Revision-b.Revision) })
	if in.Revision == "LAST_REGISTERED" { // the newest revision of each family
		defs = slices.DeleteFunc(defs, func(d *DaemonTD) bool { return d.Revision != s.st.DaemonRevisions[key(c.Account, c.Region, d.Family)] })
	}
	if in.Sort == "DESC" {
		slices.Reverse(defs)
	}
	arns := make([]string, len(defs))
	byArn := map[string]*DaemonTD{}
	for i, d := range defs {
		arns[i], byArn[d.Arn] = d.Arn, d
	}
	out := page("daemonTaskDefinitions", arns, in.NextToken, in.MaxResults, 100)
	sums := []map[string]any{}
	for _, a := range out["daemonTaskDefinitions"].([]string) {
		d := byArn[a]
		m := map[string]any{"arn": d.Arn, "registeredAt": d.RegisteredAt, "registeredBy": d.RegisteredBy, "status": d.Status}
		if d.DeleteRequestedAt != nil {
			m["deleteRequestedAt"] = d.DeleteRequestedAt
		}
		sums = append(sums, m)
	}
	out["daemonTaskDefinitions"] = sums
	return snap(out), nil
}

// ---- daemons ----

type daemonInput struct {
	DaemonName, ClusterArn, DaemonArn, DaemonTaskDefinitionArn, PropagateTags string
	CapacityProviderArns                                                      []string
	DeploymentConfiguration                                                   map[string]any
	Tags                                                                      []Tag
	EnableECSManagedTags, EnableExecuteCommand, Critical                      bool
}

// daemon finds a daemon by ARN; lock held.
func (s *Service) daemon(arn string) *Daemon {
	for _, d := range s.st.Daemons {
		if d.Arn == arn {
			return d
		}
	}
	return nil
}

// addRevision gives the daemon a new revision and a SUCCESSFUL deployment of it; lock held.
func (d *Daemon) addRevision(in *daemonInput, now time.Time) {
	account, region := where(d.Arn)
	id := core.RandString(19, "0123456789")
	rev := DRev{Arn: core.ARN("ecs", region, account, "daemon-revision/"+last(d.ClusterArn)+"/"+d.Name+"/"+id), TaskDefinitionArn: in.DaemonTaskDefinitionArn,
		CapacityProviderArns: orEmpty(in.CapacityProviderArns), CreatedAt: core.Time(now), PropagateTags: cmp.Or(in.PropagateTags, "NONE"),
		EnableManagedTags: in.EnableECSManagedTags, EnableExecuteCommand: in.EnableExecuteCommand, Critical: in.Critical}
	dep := DDep{Arn: core.ARN("ecs", region, account, "daemon-deployment/"+last(d.ClusterArn)+"/"+d.Name+"/"+core.RandString(19, "0123456789")),
		RevisionArn: rev.Arn, CreatedAt: core.Time(now), Config: in.DeploymentConfiguration}
	if n := len(d.Revisions); n > 0 {
		dep.SourceArn = d.Revisions[n-1].Arn
	}
	d.Revisions, d.Deployments, d.UpdatedAt = append(d.Revisions, rev), append(d.Deployments, dep), core.Time(now)
}

func (s *Service) createDaemon(c *core.Ctx, in *daemonInput) (any, error) {
	if !nameRe.MatchString(in.DaemonName) {
		return nil, invalid("Daemon name must be 1 to 255 letters, numbers, hyphens and underscores.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.daemonDef(c, in.DaemonTaskDefinitionArn) == nil {
		return nil, clientErr("DaemonTaskDefinition not found.")
	}
	cl, err := s.cluster(c, in.ClusterArn)
	if err != nil {
		return nil, err
	}
	k := key(c.Account, c.Region, cl.ClusterName, in.DaemonName)
	if s.st.Daemons[k] != nil {
		return nil, invalid("Creation of daemon was not idempotent.")
	}
	now := time.Now()
	d := &Daemon{Arn: c.ARN("ecs", "daemon/"+cl.ClusterName+"/"+in.DaemonName), Name: in.DaemonName, ClusterArn: cl.ClusterArn, Status: "ACTIVE", CreatedAt: core.Time(now), Tags: in.Tags}
	d.addRevision(in, now)
	s.st.Daemons[k] = d
	return snap(map[string]any{"daemonArn": d.Arn, "status": d.Status, "createdAt": d.CreatedAt, "deploymentArn": d.Deployments[0].Arn}), nil
}

// daemonOf finds the daemon of an ARN for Update and Delete: the cluster must exist, and the daemon.
func (s *Service) daemonOf(c *core.Ctx, arn string) (*Daemon, error) {
	_, _, _, res, ok := core.ParseARN(arn)
	parts := strings.Split(res, "/")
	if !ok || len(parts) != 3 || parts[0] != "daemon" {
		return nil, invalid("Invalid daemon ARN: %s", arn)
	}
	if _, err := s.cluster(c, parts[1]); err != nil {
		return nil, err
	}
	d := s.daemon(arn)
	if d == nil {
		return nil, core.Errorf(400, "DaemonNotFoundException", "Daemon not found: %s", arn)
	}
	return d, nil
}

func (s *Service) updateDaemon(c *core.Ctx, in *daemonInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.daemonOf(c, in.DaemonArn)
	if err != nil {
		return nil, err
	}
	if d.Status != "ACTIVE" {
		return nil, invalid("%s deletion is in progress", d.Arn)
	}
	if s.daemonDef(c, in.DaemonTaskDefinitionArn) == nil {
		return nil, clientErr("DaemonTaskDefinition not found.")
	}
	d.addRevision(in, time.Now())
	return snap(map[string]any{"daemonArn": d.Arn, "status": d.Status, "createdAt": d.CreatedAt, "updatedAt": d.UpdatedAt, "deploymentArn": d.Deployments[len(d.Deployments)-1].Arn}), nil
}

func (s *Service) deleteDaemon(c *core.Ctx, in *struct{ DaemonArn string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, _, _, res, ok := core.ParseARN(in.DaemonArn)
	parts := strings.Split(res, "/")
	if !ok || len(parts) != 3 || parts[0] != "daemon" {
		return nil, invalid("Invalid daemon ARN: %s", in.DaemonArn)
	}
	if _, err := s.cluster(c, parts[1]); err != nil {
		return nil, err
	}
	d := s.daemon(in.DaemonArn)
	if d == nil {
		return nil, core.Errorf(400, "DaemonNotFoundException", "No daemon metadata found.")
	}
	if d.Status == "ACTIVE" {
		now := time.Now()
		d.Status, d.UpdatedAt, d.DeleteAfter = "DELETE_IN_PROGRESS", core.Time(now), now.Add(3*time.Second)
	}
	return snap(map[string]any{"daemonArn": d.Arn, "status": d.Status, "createdAt": d.CreatedAt, "updatedAt": d.UpdatedAt, "deploymentArn": d.Deployments[len(d.Deployments)-1].Arn}), nil
}

func (d *Daemon) revisionDetail(r DRev) map[string]any {
	cps := []map[string]any{}
	for _, a := range r.CapacityProviderArns {
		cps = append(cps, map[string]any{"arn": a, "runningCount": 0, "withoutDaemonCount": 0})
	}
	return map[string]any{"arn": r.Arn, "capacityProviders": cps, "totalRunningCount": 0, "totalWithoutDaemonCount": 0}
}

func (s *Service) describeDaemon(c *core.Ctx, in *struct{ DaemonArn string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.daemon(in.DaemonArn)
	if d == nil {
		return nil, core.Errorf(400, "DaemonNotFoundException", "Daemon not found: %s", in.DaemonArn)
	}
	cur := d.Revisions[len(d.Revisions)-1]
	return snap(map[string]any{"daemon": map[string]any{"daemonArn": d.Arn, "clusterArn": d.ClusterArn, "status": d.Status,
		"currentRevisions": []any{d.revisionDetail(cur)}, "deploymentArn": d.Deployments[len(d.Deployments)-1].Arn, "createdAt": d.CreatedAt, "updatedAt": d.UpdatedAt}}), nil
}

func (s *Service) listDaemons(c *core.Ctx, in *struct {
	ClusterArn, NextToken string
	CapacityProviderArns  []string
	MaxResults            int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var arns []string
	byArn := map[string]*Daemon{}
	for _, d := range s.st.Daemons {
		if d.Status != "ACTIVE" || (in.ClusterArn != "" && last(in.ClusterArn) != last(d.ClusterArn)) {
			continue
		}
		cur := d.Revisions[len(d.Revisions)-1]
		if len(in.CapacityProviderArns) > 0 && !slices.ContainsFunc(in.CapacityProviderArns, func(a string) bool { return slices.Contains(cur.CapacityProviderArns, a) }) {
			continue
		}
		arns, byArn[d.Arn] = append(arns, d.Arn), d
	}
	slices.Sort(arns)
	out := page("daemonSummariesList", arns, in.NextToken, in.MaxResults, 100)
	sums := []map[string]any{}
	for _, a := range out["daemonSummariesList"].([]string) {
		d := byArn[a]
		sums = append(sums, map[string]any{"daemonArn": d.Arn, "status": d.Status, "createdAt": d.CreatedAt, "updatedAt": d.UpdatedAt})
	}
	out["daemonSummariesList"] = sums
	return snap(out), nil
}

func (s *Service) listDaemonDeployments(c *core.Ctx, in *struct {
	DaemonArn, NextToken string
	Status               []string
	MaxResults           int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var arns []string
	byArn := map[string]DDep{}
	d := s.daemon(in.DaemonArn)
	if d != nil && (len(in.Status) == 0 || slices.Contains(in.Status, "SUCCESSFUL")) {
		for _, dep := range d.Deployments {
			arns, byArn[dep.Arn] = append(arns, dep.Arn), dep
		}
	}
	out := page("daemonDeployments", arns, in.NextToken, in.MaxResults, 100)
	sums := []map[string]any{}
	for _, a := range out["daemonDeployments"].([]string) {
		dep := byArn[a]
		sums = append(sums, map[string]any{"daemonDeploymentArn": dep.Arn, "daemonArn": d.Arn, "clusterArn": d.ClusterArn, "status": "SUCCESSFUL",
			"targetDaemonRevisionArn": dep.RevisionArn, "createdAt": dep.CreatedAt, "startedAt": dep.CreatedAt, "finishedAt": dep.CreatedAt})
	}
	out["daemonDeployments"] = sums
	return snap(out), nil
}

func (s *Service) describeDaemonDeployments(c *core.Ctx, in *struct{ DaemonDeploymentArns []string }) (any, error) {
	if len(in.DaemonDeploymentArns) == 0 {
		return nil, invalid("Request parameter(s) are invalid.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []map[string]any{}
	for _, arn := range in.DaemonDeploymentArns {
		found := false
		for _, d := range s.st.Daemons {
			for _, dep := range d.Deployments {
				if dep.Arn != arn {
					continue
				}
				found = true
				cps := []map[string]any{}
				for _, r := range d.Revisions {
					if r.Arn == dep.RevisionArn {
						for _, a := range r.CapacityProviderArns {
							cps = append(cps, map[string]any{"arn": a, "runningInstanceCount": 0, "withoutDaemonInstanceCount": 0, "drainingInstanceCount": 0})
						}
					}
				}
				m := map[string]any{"daemonDeploymentArn": dep.Arn, "clusterArn": d.ClusterArn, "status": "SUCCESSFUL",
					"targetDaemonRevision": map[string]any{"arn": dep.RevisionArn, "capacityProviders": cps, "totalRunningInstanceCount": 0, "totalWithoutDaemonInstanceCount": 0, "totalDrainingInstanceCount": 0},
					"createdAt":            dep.CreatedAt, "startedAt": dep.CreatedAt, "finishedAt": dep.CreatedAt}
				if dep.SourceArn != "" {
					m["sourceDaemonRevisions"] = []any{map[string]any{"arn": dep.SourceArn}}
				}
				if dep.Config != nil {
					m["deploymentConfiguration"] = dep.Config
				}
				out = append(out, m)
			}
		}
		if !found {
			return nil, invalid("Request parameter(s) are invalid.")
		}
	}
	return snap(map[string]any{"daemonDeployments": out, "failures": []failure{}}), nil
}

func (s *Service) describeDaemonRevisions(c *core.Ctx, in *struct{ DaemonRevisionArns []string }) (any, error) {
	if len(in.DaemonRevisionArns) == 0 {
		return nil, invalid("The Daemon Revision ARN is invalid.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []map[string]any{}
	for _, arn := range in.DaemonRevisionArns {
		found := false
		for _, d := range s.st.Daemons {
			for _, r := range d.Revisions {
				if r.Arn == arn {
					found = true
					out = append(out, map[string]any{"daemonRevisionArn": r.Arn, "clusterArn": d.ClusterArn, "daemonArn": d.Arn, "daemonTaskDefinitionArn": r.TaskDefinitionArn,
						"createdAt": r.CreatedAt, "containerImages": []any{}, "propagateTags": r.PropagateTags, "enableECSManagedTags": r.EnableManagedTags,
						"enableExecuteCommand": r.EnableExecuteCommand, "critical": r.Critical})
				}
			}
		}
		if !found {
			return nil, invalid("The Daemon Revision ARN is invalid.")
		}
	}
	return snap(map[string]any{"daemonRevisions": out, "failures": []failure{}}), nil
}

// finishDaemons removes daemons whose deletion has run its course; lock held.
func (s *Service) finishDaemons(now time.Time) {
	for k, d := range s.st.Daemons {
		if d.Status == "DELETE_IN_PROGRESS" && now.After(d.DeleteAfter) {
			delete(s.st.Daemons, k)
		}
	}
}
