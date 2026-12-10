package codebuild

// The control plane beyond projects and builds: build batches, fleets,
// sandboxes and their command executions, resource policies, source
// credentials, reports and the curated image list. Objects are kept as JSON
// maps, as projects are, in state.Objs (kind, then account/region/id).

import (
	"bytes"
	"cmp"
	"context"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
	"github.com/nrndev/pogi/internal/docker"
	"go.yaml.in/yaml/v3"
)

//go:embed curated.json
var curated json.RawMessage

type obj = map[string]any

const (
	kBatch   = "batch"
	kSandbox = "sandbox"
	kCommand = "command"
	kFleet   = "fleet"
	kPolicy  = "policy"
	kCred    = "credential"
	kReport  = "report"
)

// store is the table of one kind of object. Lock held.
func (s *Service) store(kind string) map[string]obj {
	if s.st.Objs == nil {
		s.st.Objs = map[string]map[string]obj{}
	}
	if s.st.Objs[kind] == nil {
		s.st.Objs[kind] = map[string]obj{}
	}
	return s.st.Objs[kind]
}

func now() core.Time { return core.Time(time.Now()) }

// ---- identifiers ----

var (
	// regions are the AWS regions an ARN may name.
	regions     = strings.Fields("us-east-1 us-east-2 us-west-1 us-west-2 af-south-1 ap-east-1 ap-east-2 ap-south-1 ap-south-2 ap-southeast-1 ap-southeast-2 ap-southeast-3 ap-southeast-4 ap-southeast-5 ap-southeast-6 ap-southeast-7 ap-northeast-1 ap-northeast-2 ap-northeast-3 ca-central-1 ca-west-1 eu-central-1 eu-central-2 eu-west-1 eu-west-2 eu-west-3 eu-north-1 eu-south-1 eu-south-2 il-central-1 me-south-1 me-central-1 mx-central-1 sa-east-1 us-gov-east-1 us-gov-west-1 cn-north-1 cn-northwest-1")
	fleetNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{1,127}$`)
)

const badName = "Invalid characters in project name. Only alphanumeric characters, dash, and underscore are supported"

// arnRef checks the region and account of an ARN against the caller's.
func arnRef(c *core.Ctx, kind, label, ref string) (string, error) {
	_, region, account, res, ok := core.ParseARN(ref)
	if !ok || !strings.HasPrefix(res, kind+"/") {
		return "", invalid("Invalid %s ARN", label)
	}
	if !slices.Contains(regions, region) {
		return "", invalid("Invalid ARN: region %s is invalid", region)
	}
	if region != c.Region {
		if kind == "project" {
			return "", invalid("Invalid project ARN: region does not match caller's region")
		}
		return "", invalid("Invalid %s ARN: ARN region does not match caller's region", label)
	}
	if account != c.Account {
		return "", core.Errorf(http.StatusBadRequest, "AccessDeniedException", "User: %s is not authorized to perform: codebuild:%s on resource: %s because no resource-based policy allows the codebuild:%s action", c.Principal, c.Op, ref, c.Op)
	}
	return strings.TrimPrefix(res, kind+"/"), nil
}

// projectRef is the name in a project name or ARN.
func projectRef(c *core.Ctx, ref string) (string, error) {
	switch {
	case ref == "":
		return "", invalid("Project name cannot be empty")
	case strings.HasPrefix(ref, "arn:"):
		if _, _, _, res, ok := core.ParseARN(ref); !ok || !strings.HasPrefix(res, "project/") {
			return "", invalid(badName)
		}
		return arnRef(c, "project", "project", ref)
	case !projectName.MatchString(ref):
		return "", invalid(badName)
	}
	return ref, nil
}

// idRef is the id (project:uuid) in an id or ARN of a build, build batch or sandbox.
// noun words the errors ("build", "BuildBatch", "sandbox").
func idRef(c *core.Ctx, kind, noun, ref string, required bool) (string, error) {
	switch {
	case ref == "" && required:
		return "", invalid("%s ID or ARN is required", strings.ToUpper(noun[:1])+noun[1:])
	case strings.HasPrefix(ref, "arn:"):
		id, err := arnRef(c, kind, noun, ref)
		if err != nil {
			return "", err
		}
		ref = id
	}
	if i := strings.LastIndex(ref, ":"); i < 1 || i == len(ref)-1 {
		return "", invalid("Invalid %s ID provided", noun)
	}
	return ref, nil
}

// projectOf is the project name of an id of the form project:uuid.
func projectOf(id string) string { return id[:strings.LastIndex(id, ":")] }

// existingProject answers ListXForProject's not-found error for a name or ARN.
func (s *Service) existingProject(c *core.Ctx, ref string) (Project, error) {
	if ref == "" {
		return nil, invalid("Project name or ARN is required")
	}
	name, err := projectRef(c, ref)
	if err != nil {
		return nil, err
	}
	p := s.st.Projects[key(c, "project", name)]
	if p == nil {
		return nil, notFound("The provided project %s does not exist.", c.ARN("codebuild", "project/"+name))
	}
	return p, nil
}

// projectOrNotFound is existingProject for the Start and Retry calls, which word the error differently.
func (s *Service) projectOrNotFound(c *core.Ctx, name string) (Project, error) {
	if p := s.st.Projects[key(c, "project", name)]; p != nil {
		return p, nil
	}
	return nil, notFound("Project cannot be found: %s", c.ARN("codebuild", "project/"+name))
}

// ---- paging ----

// pageOf cuts ids to the page that maxResults and nextToken ask for.
func pageOf[T any](items []T, token string, max int) ([]T, string, error) {
	start := 0
	if token != "" {
		b, err := base64.RawURLEncoding.DecodeString(token)
		if err != nil {
			return nil, "", invalid("Invalid continuation token specified.")
		}
		if start, err = strconv.Atoi(string(b)); err != nil || start < 0 {
			return nil, "", invalid("Invalid continuation token specified.")
		}
		start = min(start, len(items)) // past the end: the list shrank since pogi issued the token
	}
	end := len(items)
	if max > 0 {
		end = min(start+max, end)
	}
	next := ""
	if end < len(items) {
		next = base64.RawURLEncoding.EncodeToString([]byte(strconv.Itoa(end)))
	}
	return append([]T{}, items[start:end]...), next, nil
}

type listIn struct {
	SortOrder, NextToken string
	MaxResults           int
}

// sortOrder is ASCENDING or DESCENDING; AWS words other values its own way.
func (l listIn) order() (bool, error) {
	switch l.SortOrder {
	case "", "ASCENDING", "DESCENDING":
		return l.SortOrder == "ASCENDING", nil
	}
	return false, invalid("Invalid sort order specified")
}

// listIDs pages ids, newest first unless ASCENDING.
func listIDs(ids []string, in listIn, field string) (any, error) {
	asc, err := in.order()
	if err != nil {
		return nil, err
	}
	if asc {
		slices.Reverse(ids)
	}
	p, next, err := pageOf(ids, in.NextToken, in.MaxResults)
	if err != nil {
		return nil, err
	}
	out := map[string]any{field: p}
	if next != "" {
		out["nextToken"] = next
	}
	return out, nil
}

// ---- resource policies ----

type statement struct {
	Sid       string `json:"Sid,omitempty"`
	Effect    string `json:"Effect"`
	Principal any    `json:"Principal,omitempty"`
	Action    any    `json:"Action,omitempty"`
	Resource  any    `json:"Resource,omitempty"`
	Condition any    `json:"Condition,omitempty"`
}

type policyDoc struct {
	Version   string      `json:"Version"`
	Id        string      `json:"Id,omitempty"`
	Statement []statement `json:"Statement"`
}

// one is a list of one as its single value, the way IAM prints a policy.
func one(v any) any {
	if l, ok := v.([]any); ok && len(l) == 1 {
		return l[0]
	}
	return v
}

// normalize prints a policy as CodeBuild keeps it: compact, with account ids as root ARNs.
func normalize(p *policyDoc) string {
	for i, st := range p.Statement {
		if pr, ok := st.Principal.(map[string]any); ok {
			if aws, ok := pr["AWS"]; ok {
				l, _ := aws.([]any)
				if l == nil {
					l = []any{aws}
				}
				for j, a := range l {
					if id, _ := a.(string); id != "" && strings.Trim(id, "0123456789") == "" {
						l[j] = "arn:aws:iam::" + id + ":root"
					}
				}
				pr["AWS"] = one(l)
			}
		}
		p.Statement[i].Action, p.Statement[i].Resource = one(st.Action), one(st.Resource)
	}
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	e.Encode(p)
	return strings.TrimSpace(b.String())
}

// shareable are the actions a report group or project policy may grant.
var shareable = map[string]bool{"codebuild:BatchGetReportGroups": true, "codebuild:BatchGetReports": true, "codebuild:ListReportsForReportGroup": true,
	"codebuild:DescribeTestCases": true, "codebuild:DescribeCodeCoverages": true, "codebuild:GetReportGroupTrend": true, "codebuild:BatchGetProjects": true,
	"codebuild:ListBuildsForProject": true, "codebuild:BatchGetBuilds": true, "codebuild:ListReportGroups": true, "codebuild:ListReports": true}

// policyTarget checks the ARN of a resource policy call: it must be a project or a report group.
func (s *Service) policyTarget(c *core.Ctx, arn string) (kind string, err error) {
	_, _, _, res, ok := core.ParseARN(arn)
	switch {
	case ok && strings.HasPrefix(res, "report-group/"):
		return "report group", nil
	case ok && strings.HasPrefix(res, "project/"):
		return "project", nil
	}
	return "", invalid("Resource ARN is invalid")
}

func (s *Service) targetExists(c *core.Ctx, arn string) bool {
	if _, _, _, res, _ := core.ParseARN(arn); strings.HasPrefix(res, "project/") {
		return s.st.Projects[key(c, "project", arn)] != nil
	}
	return s.st.Reports[key(c, "report-group", arn)] != nil
}

func (s *Service) putResourcePolicy(c *core.Ctx, in *struct{ ResourceArn, Policy string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	kind, err := s.policyTarget(c, in.ResourceArn)
	if err != nil {
		return nil, err
	}
	var p policyDoc
	if json.Unmarshal([]byte(in.Policy), &p) != nil || len(p.Statement) == 0 {
		return nil, invalid("Problem parsing given policy")
	}
	if !s.targetExists(c, in.ResourceArn) {
		return nil, notFound("Resource ARN does not exist")
	}
	for _, st := range p.Statement {
		l, ok := st.Action.([]any)
		if !ok {
			l = []any{st.Action}
		}
		for _, a := range l {
			if a, _ := a.(string); !shareable[a] {
				return nil, invalid("Proposed policy was not valid: InvalidPolicy: Input policy containing action that is not allowed for resource type codebuild:%s", pascal(kind))
			}
		}
	}
	s.store(kPolicy)[in.ResourceArn] = obj{"policy": normalize(&p)}
	return map[string]any{"resourceArn": in.ResourceArn}, nil
}

func (s *Service) getResourcePolicy(c *core.Ctx, in *struct{ ResourceArn string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.policyTarget(c, in.ResourceArn); err != nil {
		return nil, err
	}
	p := s.store(kPolicy)[in.ResourceArn]
	if p == nil {
		return nil, notFound("Resource ARN resource policy does not exist")
	}
	return map[string]any{"policy": p["policy"]}, nil
}

func (s *Service) deleteResourcePolicy(c *core.Ctx, in *struct{ ResourceArn string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.policyTarget(c, in.ResourceArn); err != nil {
		return nil, err
	}
	if !s.targetExists(c, in.ResourceArn) {
		return nil, notFound("Resource ARN does not exist")
	}
	delete(s.store(kPolicy), in.ResourceArn)
	return map[string]any{}, nil
}

// ---- source credentials ----

func (s *Service) importSourceCredentials(c *core.Ctx, in *struct {
	Token, ServerType, AuthType, Username string
	ShouldOverwrite                       *bool
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	arn := c.ARN("codebuild", "token/"+strings.ToLower(in.ServerType))
	creds := s.store(kCred)
	k := c.Account + "/" + c.Region + "/" + arn
	if creds[k] != nil && in.ShouldOverwrite != nil && !*in.ShouldOverwrite {
		return nil, exists("Source credentials already exist for server type %s", in.ServerType)
	}
	creds[k] = obj{"arn": arn, "serverType": in.ServerType, "authType": in.AuthType}
	return map[string]any{"arn": arn}, nil
}

func (s *Service) listSourceCredentials(c *core.Ctx, _ *struct{}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	infos := []obj{}
	for _, k := range core.SortedKeys(s.store(kCred)) {
		if strings.HasPrefix(k, c.Account+"/"+c.Region+"/") {
			infos = append(infos, s.st.Objs[kCred][k])
		}
	}
	return map[string]any{"sourceCredentialsInfos": infos}, nil
}

func (s *Service) deleteSourceCredentials(c *core.Ctx, in *struct{ Arn string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, region, _, res, ok := core.ParseARN(in.Arn)
	if !ok || !strings.HasPrefix(res, "token/") {
		return nil, invalid("Invalid token ARN")
	}
	if !slices.Contains(regions, region) {
		return nil, invalid("Invalid ARN: region %s is invalid", region)
	}
	if !slices.Contains([]string{"github", "bitbucket", "github_enterprise", "gitlab", "gitlab_self_managed"}, strings.TrimPrefix(res, "token/")) {
		return nil, invalid("Invalid token ARN: server type is invalid")
	}
	k := c.Account + "/" + c.Region + "/" + in.Arn
	if s.store(kCred)[k] == nil {
		return nil, notFound("Source credentials not found for %s", in.Arn)
	}
	delete(s.st.Objs[kCred], k)
	return map[string]any{"arn": in.Arn}, nil
}

// ---- fleets ----

func (s *Service) createFleet(c *core.Ctx, in *map[string]any) (any, error) {
	f := *in
	name, _ := f["name"].(string)
	if n, _ := f["baseCapacity"].(float64); n < 1 {
		return nil, invalid("Capacity must be greater or equal to 1")
	}
	if !fleetNameRe.MatchString(name) {
		return nil, invalid("Invalid characters in fleet name. Only alphanumeric characters, dash, and underscore are supported")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, o := range s.store(kFleet) {
		if o["name"] == name && strings.HasPrefix(o["arn"].(string), "arn:aws:codebuild:"+c.Region+":"+c.Account+":") {
			return nil, exists("Fleet already exists: %s", o["arn"])
		}
	}
	id := core.UUID()
	f["id"], f["arn"], f["created"], f["lastModified"] = name+":"+id, c.ARN("codebuild", "fleet/"+name+":"+id), now(), now()
	f["status"] = obj{"statusCode": "ACTIVE"}
	if f["overflowBehavior"] == nil {
		f["overflowBehavior"] = "QUEUE"
	}
	s.store(kFleet)[f["arn"].(string)] = f
	return map[string]any{"fleet": snap(f)}, nil
}

func (s *Service) updateFleet(c *core.Ctx, in *map[string]any) (any, error) {
	u := *in
	arn, _ := u["arn"].(string)
	s.mu.Lock()
	defer s.mu.Unlock()
	f := s.store(kFleet)[arn]
	if f == nil {
		return nil, notFound("Fleet %s does not exist", arn)
	}
	delete(u, "arn")
	maps.Copy(f, u)
	f["lastModified"] = now()
	return map[string]any{"fleet": snap(f)}, nil
}

func (s *Service) deleteFleet(c *core.Ctx, in *struct{ Arn string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, _, _, res, ok := core.ParseARN(in.Arn); !ok || !strings.HasPrefix(res, "fleet/") {
		return nil, invalid("Invalid fleet ARN")
	}
	f := s.store(kFleet)[in.Arn]
	if f == nil {
		return nil, notFound("Fleet %s does not exist", in.Arn)
	}
	f["status"] = obj{"statusCode": "PENDING_DELETION", "message": "Fleet is being deleted."}
	return map[string]any{}, nil
}

func (s *Service) batchGetFleets(c *core.Ctx, in *struct{ Names []string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	found, missing := []obj{}, []string{}
	for _, n := range in.Names {
		if !strings.HasPrefix(n, "arn:") && !fleetNameRe.MatchString(n) {
			return nil, invalid("Invalid characters in fleet name. Only alphanumeric characters, dash, and underscore are supported")
		}
		var f obj
		for _, o := range s.store(kFleet) {
			if o["arn"] == n || o["name"] == n {
				f = o
			}
		}
		switch {
		case f != nil:
			found = append(found, f)
		case strings.HasPrefix(n, "arn:"):
			missing = append(missing, n) // a bare name that matches no fleet is dropped from both lists
		}
	}
	return map[string]any{"fleets": snap(found), "fleetsNotFound": missing}, nil
}

func (s *Service) listFleets(c *core.Ctx, in *listIn) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	arns := []string{}
	for _, a := range core.SortedKeys(s.store(kFleet)) {
		if strings.HasPrefix(a, "arn:aws:codebuild:"+c.Region+":"+c.Account+":") {
			arns = append(arns, a)
		}
	}
	if desc := in.SortOrder == "DESCENDING"; desc {
		slices.Reverse(arns)
	}
	p, next, err := pageOf(arns, in.NextToken, in.MaxResults)
	if err != nil {
		return nil, err
	}
	out := map[string]any{"fleets": p}
	if next != "" {
		out["nextToken"] = next
	}
	return out, nil
}

// ---- reports (only builds create them, and they need Docker) ----

func (s *Service) groupMissing(c *core.Ctx, arn string) error {
	if s.st.Reports[key(c, "report-group", arn)] == nil {
		return notFound("The provided report group %s does not exist", arn)
	}
	return nil
}

func (s *Service) reportsOf(c *core.Ctx, group string) []string {
	var arns []string
	for _, k := range core.SortedKeys(s.store(kReport)) {
		if r := s.st.Objs[kReport][k]; strings.HasPrefix(k, c.Account+"/"+c.Region+"/") && (group == "" || r["reportGroupArn"] == group) {
			arns = append(arns, r["arn"].(string))
		}
	}
	return arns
}

func (s *Service) listReportsForReportGroup(c *core.Ctx, in *struct {
	ReportGroupArn, SortOrder, NextToken string
	MaxResults                           int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.groupMissing(c, in.ReportGroupArn); err != nil {
		return nil, err
	}
	return listIDs(s.reportsOf(c, in.ReportGroupArn), listIn{in.SortOrder, in.NextToken, in.MaxResults}, "reports")
}

func (s *Service) listReports(c *core.Ctx, in *listIn) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return listIDs(s.reportsOf(c, ""), *in, "reports")
}

func reportKey(c *core.Ctx, arn string) (string, error) {
	_, region, account, res, ok := core.ParseARN(arn)
	if !ok || !strings.HasPrefix(res, "report/") {
		return "", invalid("Invalid report ARN")
	}
	return account + "/" + region + "/" + arn, nil
}

func (s *Service) batchGetReports(c *core.Ctx, in *struct{ ReportArns []string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	found, missing := []obj{}, []string{}
	for _, a := range in.ReportArns {
		k, err := reportKey(c, a)
		if err != nil {
			return nil, err
		}
		if r := s.store(kReport)[k]; r != nil {
			found = append(found, r)
		} else {
			missing = append(missing, a)
		}
	}
	return map[string]any{"reports": snap(found), "reportsNotFound": missing}, nil
}

func (s *Service) deleteReport(c *core.Ctx, in *struct{ Arn string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k, err := reportKey(c, in.Arn)
	if err != nil {
		return nil, err
	}
	delete(s.store(kReport), k)
	return map[string]any{}, nil
}

// percent words a bad coverage percentage as AWS does (Java prints 150.0).
func percent(name string, v *float64) string {
	if v == nil || (*v >= 0 && *v <= 100) {
		return ""
	}
	str := strconv.FormatFloat(*v, 'f', -1, 64)
	if !strings.Contains(str, ".") {
		str += ".0"
	}
	limit := "less than or equal to 100"
	if *v < 0 {
		limit = "greater than or equal to 0"
	}
	return fmt.Sprintf("Value '%s' at '%s' failed to satisfy constraint: Member must have value %s", str, name, limit)
}

// describeReport answers DescribeTestCases and DescribeCodeCoverages: the test cases and coverages of a report.
func (s *Service) describeReport(field string) func(*core.Ctx, *struct {
	ReportArn                                            string
	MinLineCoveragePercentage, MaxLineCoveragePercentage *float64
}) (any, error) {
	return func(c *core.Ctx, in *struct {
		ReportArn                                            string
		MinLineCoveragePercentage, MaxLineCoveragePercentage *float64
	}) (any, error) {
		var bad []string
		for _, m := range []string{percent("minLineCoveragePercentage", in.MinLineCoveragePercentage), percent("maxLineCoveragePercentage", in.MaxLineCoveragePercentage)} {
			if m != "" {
				bad = append(bad, m)
			}
		}
		if len(bad) == 1 {
			return nil, invalid("1 validation error detected: %s", bad[0])
		} else if len(bad) > 1 {
			return nil, invalid("%d validation errors detected: %s", len(bad), strings.Join(bad, "; "))
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		k, err := reportKey(c, in.ReportArn)
		if err != nil {
			return nil, err
		}
		r := s.store(kReport)[k]
		if r == nil {
			return nil, notFound("Report does not exist or is in DELETING status")
		}
		items, _ := r[field].([]any)
		return map[string]any{field: items}, nil
	}
}

func (s *Service) getReportGroupTrend(c *core.Ctx, in *struct{ ReportGroupArn, TrendField string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.groupMissing(c, in.ReportGroupArn); err != nil {
		return nil, err
	}
	return map[string]any{"rawData": []any{}, "stats": map[string]string{"average": "", "max": "", "min": ""}}, nil
}

func (s *Service) listShared(field string) func(*core.Ctx, *struct{}) (any, error) {
	return func(*core.Ctx, *struct{}) (any, error) { return map[string]any{field: []any{}}, nil }
}

func (s *Service) listCuratedEnvironmentImages(*core.Ctx, *struct{}) (any, error) {
	return map[string]any{"platforms": curated}, nil
}

func (s *Service) invalidateProjectCache(c *core.Ctx, in *struct{ ProjectName string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.project(c, in.ProjectName); err != nil {
		return nil, notFound("Project does not exist: %s.", in.ProjectName)
	}
	return map[string]any{}, nil
}

// ---- build batches ----

// batchSpec is the batch part of a buildspec.
type batchSpec struct {
	Batch struct {
		FastFail  bool `yaml:"fast-fail"`
		BuildList []struct {
			Identifier   string   `yaml:"identifier"`
			Buildspec    string   `yaml:"buildspec"`
			DependsOn    []string `yaml:"depend-on"`
			IgnoreFailur bool     `yaml:"ignore-failure"`
		} `yaml:"build-list"`
		BuildGraph []struct {
			Identifier string   `yaml:"identifier"`
			Buildspec  string   `yaml:"buildspec"`
			DependsOn  []string `yaml:"depend-on"`
		} `yaml:"build-graph"`
	} `yaml:"batch"`
}

// group is one build of a batch, as the batch keeps it.
type group struct {
	Identifier string   `json:"identifier"`
	DependsOn  []string `json:"dependsOn"`
	Build      string   `json:"build"`         // key of the current build
	Arn        string   `json:"arn,omitempty"` // of the DOWNLOAD_SOURCE step, which has no build of pogi's own
	Requested  core.Time
	Prior      []obj
	Start      startInput
}

func (s *Service) startBuildBatch(c *core.Ctx, in *map[string]any) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	req := *in
	name, _ := req["projectName"].(string)
	p, err := s.projectOrNotFound(c, name)
	if err != nil {
		return nil, err
	}
	var si startInput
	b, _ := json.Marshal(req)
	json.Unmarshal(b, &si)
	if t, ok := req["buildTimeoutInMinutesOverride"].(float64); ok {
		si.TimeoutInMinutesOverride = int(t)
	}
	spec, _ := req["buildspecOverride"].(string)
	if spec == "" {
		spec, _ = p["source"].(obj)["buildspec"].(string)
	}
	var bs batchSpec
	if yaml.Unmarshal([]byte(spec), &bs) != nil {
		return nil, invalid("Invalid buildspec: the YAML could not be parsed")
	}
	cfg, _ := p["buildBatchConfig"].(obj)
	over, _ := req["buildBatchConfigOverride"].(obj)
	if cfg == nil && over == nil {
		return nil, invalid("BatchConfig must be configured on the project to use the BuildBatch feature")
	}
	cfg = maps.Clone(cfg)
	if cfg == nil {
		cfg = obj{}
	}
	maps.Copy(cfg, over)
	if t, ok := cfg["timeoutInMins"].(float64); ok && (t < 5 || t > 2160) {
		return nil, invalid("TimeoutInMins must be between 5 and 2160")
	}
	for k, v := range map[string]any{"serviceRole": p["serviceRole"], "timeoutInMins": 2160, "restrictions": obj{"maximumBuildsAllowed": 100}} {
		if cfg[k] == nil {
			cfg[k] = v
		}
	}

	id, pk := core.UUID(), key(c, "project", name)
	s.st.Numbers["batch/"+pk]++
	batch := obj{"id": name + ":" + id, "arn": c.ARN("codebuild", "build-batch/"+name+":"+id), "projectName": name, "startTime": now(),
		"buildBatchNumber": s.st.Numbers["batch/"+pk], "initiator": c.Principal[strings.LastIndexAny(c.Principal, ":/")+1:], "buildBatchConfig": cfg}
	// CodeBuild lists the download of the source as the first build of a batch.
	groups := []*group{{Identifier: "DOWNLOAD_SOURCE", Arn: c.ARN("codebuild", "build/"+name+":"+core.UUID()), Requested: now()}}
	add := func(ident, spec string, deps []string) {
		g := &group{Identifier: ident, DependsOn: deps, Start: si}
		g.Start.ProjectName, g.Start.BuildspecOverride = name, cmp.Or(spec, "")
		groups = append(groups, g)
	}
	for _, e := range bs.Batch.BuildList {
		add(e.Identifier, e.Buildspec, e.DependsOn)
	}
	for _, e := range bs.Batch.BuildGraph {
		add(e.Identifier, e.Buildspec, e.DependsOn)
	}
	if len(groups) == 1 { // no batch section: the project's batch configuration alone makes one build
		add("build1", "", nil)
	}
	if max, _ := cfg["restrictions"].(obj)["maximumBuildsAllowed"].(float64); max > 0 && float64(len(groups)-1) > max {
		return nil, invalid("Build batch exceeds the maximum number of builds allowed: %d", int(max))
	}
	batch["fastFail"] = bs.Batch.FastFail
	env := maps.Clone(p["environment"].(map[string]any))
	for k, v := range map[string]string{"image": si.ImageOverride, "computeType": si.ComputeTypeOverride, "type": si.EnvironmentTypeOverride} {
		if v != "" {
			env[k] = v
		}
	}
	if si.PrivilegedModeOverride != nil {
		env["privilegedMode"] = *si.PrivilegedModeOverride
	}
	vars, _ := env["environmentVariables"].([]any)
	vars = slices.Clone(vars)
	for _, o := range si.EnvironmentVariablesOverride {
		vars = slices.DeleteFunc(vars, func(v any) bool { m, _ := v.(map[string]any); return m["name"] == o.Name })
		vars = append(vars, obj{"name": o.Name, "value": o.Value, "type": cmp.Or(o.Type, "PLAINTEXT")})
	}
	env["environmentVariables"] = vars
	batch["environment"] = env
	for _, g := range groups[1:] {
		if g.Start.BuildspecOverride == "" {
			g.Start.BuildspecOverride = spec // an entry without a buildspec runs the batch's own
		}
		build, err := s.start(c, &g.Start)
		if err != nil {
			return nil, err
		}
		g.Build, g.Requested = c.Account+"/"+c.Region+"/"+build.ID, now()
	}
	batch["groups"] = groups
	batch["source"] = batchSource(p, &si, spec)
	s.store(kBatch)[c.Account+"/"+c.Region+"/"+batch["id"].(string)] = batch
	return map[string]any{"buildBatch": s.renderBatch(c, batch, p)}, nil
}

// batchSource is the project's source as the batch ran it.
func batchSource(p Project, si *startInput, spec string) obj {
	src, _ := p["source"].(obj)
	src = maps.Clone(src)
	if src == nil {
		src = obj{}
	}
	if si.SourceTypeOverride != "" {
		src["type"] = si.SourceTypeOverride
	}
	if si.SourceLocationOverride != "" {
		src["location"] = si.SourceLocationOverride
	}
	src["buildspec"] = spec
	return src
}

// renderBatch is a batch in the API's shape: its status follows its builds. Lock held.
func (s *Service) renderBatch(c *core.Ctx, b obj, p Project) json.RawMessage {
	groups, _ := b["groups"].([]*group)
	if groups == nil { // restored from a snapshot
		var gs []*group
		json.Unmarshal(snap(b["groups"]), &gs)
		groups = gs
	}
	status, done := "SUCCEEDED", true
	var summaries []obj
	var reports []any
	var end time.Time
	for _, g := range groups {
		sum := obj{"requestedOn": g.Requested, "buildStatus": "IN_PROGRESS"}
		if g.Arn != "" {
			sum["arn"], sum["buildStatus"] = g.Arn, "SUCCEEDED"
			sum["primaryArtifact"], sum["secondaryArtifacts"] = obj{"identifier": g.Identifier, "type": "no_artifacts"}, []any{}
			summaries = append(summaries, obj{"identifier": g.Identifier, "ignoreFailure": false, "currentBuildSummary": sum})
			continue
		}
		if bl := s.st.Builds[g.Build]; bl != nil {
			sum["arn"], sum["buildStatus"] = bl.Arn, bl.BuildStatus
			sum["primaryArtifact"] = obj{"identifier": g.Identifier, "type": "no_artifacts"}
			sum["secondaryArtifacts"] = []any{}
			switch {
			case !bl.BuildComplete:
				done = false
			case bl.BuildStatus != "SUCCEEDED" && status != "STOPPED":
				status = bl.BuildStatus
			}
			if bl.EndTime != nil && time.Time(*bl.EndTime).After(end) {
				end = time.Time(*bl.EndTime)
			}
		}
		grp := obj{"identifier": g.Identifier, "ignoreFailure": false, "dependsOn": append([]string{}, g.DependsOn...), "currentBuildSummary": sum}
		if len(g.Prior) > 0 {
			grp["priorBuildSummaryList"] = g.Prior
		}
		summaries = append(summaries, grp)
	}
	if status == "SUCCEEDED" && stoppedBatch(b) {
		status = "STOPPED"
	} else if stoppedBatch(b) && done {
		status = "STOPPED"
	}
	t0 := tm(b["startTime"])
	phases := []obj{{"phaseType": "SUBMITTED", "phaseStatus": "SUCCEEDED", "durationInSeconds": 0, "startTime": b["startTime"], "endTime": b["startTime"]}}
	cur := "IN_PROGRESS"
	phases = append(phases, obj{"phaseType": "DOWNLOAD_BATCHSPEC", "phaseStatus": "SUCCEEDED", "durationInSeconds": 0, "startTime": b["startTime"], "endTime": b["startTime"]})
	run := obj{"phaseType": "IN_PROGRESS", "startTime": b["startTime"]}
	phases = append(phases, run)
	out := obj{"id": b["id"], "arn": b["arn"], "projectName": b["projectName"], "startTime": b["startTime"], "buildBatchNumber": b["buildBatchNumber"],
		"initiator": b["initiator"], "buildBatchConfig": b["buildBatchConfig"], "buildGroups": summaries, "source": b["source"], "complete": done,
		"buildBatchStatus": "IN_PROGRESS", "secondarySources": []any{}, "secondarySourceVersions": []any{}, "artifacts": obj{"location": "", "type": "no_artifacts"},
		"cache": cmp.Or(p["cache"], any(obj{"type": "NO_CACHE"})), "environment": b["environment"], "serviceRole": p["serviceRole"], "encryptionKey": p["encryptionKey"],
		"buildTimeoutInMinutes": cmp.Or(p["timeoutInMinutes"], any(60)), "queuedTimeoutInMinutes": cmp.Or(p["queuedTimeoutInMinutes"], any(480))}
	if len(reports) > 0 {
		out["reportArns"] = reports
	}
	if done {
		if end.IsZero() {
			end = time.Now()
		}
		if e := tm(b["endTime"]); !e.IsZero() {
			end = e
		} else {
			b["endTime"] = core.Time(end)
		}
		d := int64(end.Sub(t0).Seconds())
		run["phaseStatus"], run["endTime"], run["durationInSeconds"] = status, core.Time(end), d
		phases = append(phases, obj{"phaseType": "COMBINE_ARTIFACTS", "phaseStatus": status, "durationInSeconds": 0, "startTime": core.Time(end), "endTime": core.Time(end)},
			obj{"phaseType": status, "startTime": core.Time(end)})
		cur, out["endTime"], out["buildBatchStatus"] = status, core.Time(end), status
	}
	out["currentPhase"], out["phases"] = cur, phases
	return snap(out)
}

func stoppedBatch(b obj) bool { v, _ := b["stopped"].(bool); return v }

// batch finds a batch by id or ARN. Lock held.
func (s *Service) batch(c *core.Ctx, ref string) (obj, string, error) {
	id, err := idRef(c, "build-batch", "BuildBatch", ref, true)
	if err != nil {
		return nil, "", err
	}
	if _, err := s.projectOrNotFound(c, projectOf(id)); err != nil {
		return nil, "", err
	}
	b := s.store(kBatch)[c.Account+"/"+c.Region+"/"+id]
	if b == nil {
		return nil, id, notFound("BuildBatch cannot be found: %s", id)
	}
	return b, id, nil
}

func (s *Service) renderOf(c *core.Ctx, b obj) json.RawMessage {
	return s.renderBatch(c, b, s.st.Projects[key(c, "project", b["projectName"].(string))])
}

func (s *Service) stopBuildBatch(c *core.Ctx, in *struct{ Id string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id, err := idRef(c, "build-batch", "BuildBatch", in.Id, true)
	if err != nil {
		return nil, err
	}
	b := s.store(kBatch)[c.Account+"/"+c.Region+"/"+id]
	if b == nil {
		return nil, notFound("BuildBatch %s does not exist", id)
	}
	var r struct{ Complete bool }
	json.Unmarshal(s.renderOf(c, b), &r)
	if !r.Complete {
		b["stopped"] = true
		for _, g := range s.groupsOf(b) {
			if stop := s.runs[g.Build]; stop != nil {
				stop(errStopped)
			}
		}
	}
	return map[string]any{"buildBatch": s.renderOf(c, b)}, nil
}

func (s *Service) groupsOf(b obj) []*group {
	gs, _ := b["groups"].([]*group)
	if gs == nil {
		json.Unmarshal(snap(b["groups"]), &gs)
		b["groups"] = gs
	}
	return gs
}

func (s *Service) batchGetBuildBatches(c *core.Ctx, in *struct{ Ids []string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	found, missing := []json.RawMessage{}, []string{}
	for _, ref := range in.Ids {
		id := ref
		if strings.HasPrefix(ref, "arn:") {
			var err error
			if id, err = idRef(c, "build-batch", "BuildBatch", ref, true); err != nil {
				return nil, err
			}
		}
		if b := s.store(kBatch)[c.Account+"/"+c.Region+"/"+id]; b != nil {
			found = append(found, s.renderOf(c, b))
		} else {
			missing = append(missing, c.ARN("codebuild", "build-batch/"+id))
		}
	}
	return map[string]any{"buildBatches": found, "buildBatchesNotFound": missing}, nil
}

func (s *Service) batchIDs(c *core.Ctx, project string) []string {
	type row struct {
		id string
		t  time.Time
	}
	var rows []row
	for k, b := range s.store(kBatch) {
		if strings.HasPrefix(k, c.Account+"/"+c.Region+"/") && (project == "" || b["projectName"] == project) {
			rows = append(rows, row{b["id"].(string), tm(b["startTime"])})
		}
	}
	slices.SortFunc(rows, func(a, b row) int { return cmp.Or(b.t.Compare(a.t), cmp.Compare(b.id, a.id)) })
	ids := []string{}
	for _, r := range rows {
		ids = append(ids, r.id)
	}
	return ids
}

func (s *Service) listBuildBatches(c *core.Ctx, in *listIn) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return listIDs(s.batchIDs(c, ""), *in, "ids")
}

func (s *Service) listBuildBatchesForProject(c *core.Ctx, in *struct {
	ProjectName, SortOrder, NextToken string
	MaxResults                        int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.existingProject(c, in.ProjectName); err != nil {
		return nil, err
	}
	name, _ := projectRef(c, in.ProjectName)
	return listIDs(s.batchIDs(c, name), listIn{in.SortOrder, in.NextToken, in.MaxResults}, "ids")
}

func (s *Service) deleteBuildBatch(c *core.Ctx, in *struct{ Id string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id, err := idRef(c, "build-batch", "BuildBatch", in.Id, true)
	if err != nil {
		return nil, err
	}
	b := s.store(kBatch)[c.Account+"/"+c.Region+"/"+id]
	if b == nil {
		return nil, notFound("BuildBatch cannot be found: %s", id)
	}
	var r struct{ Complete bool }
	json.Unmarshal(s.renderOf(c, b), &r)
	if !r.Complete {
		return nil, invalid("Cannot delete BuildBatch %s, as it is still in progress", b["arn"])
	}
	deleted := []string{}
	for _, g := range s.groupsOf(b) {
		if g.Arn != "" {
			deleted = append(deleted, g.Arn)
		}
		if bl := s.st.Builds[g.Build]; bl != nil {
			deleted = append(deleted, bl.Arn)
			delete(s.st.Builds, g.Build)
			delete(s.st.Starts, g.Build)
		}
	}
	delete(s.st.Objs[kBatch], c.Account+"/"+c.Region+"/"+id)
	return map[string]any{"buildsDeleted": deleted, "buildsNotDeleted": []any{}, "statusCode": "BATCH_DELETED"}, nil
}

func (s *Service) retryBuildBatch(c *core.Ctx, in *struct{ Id, RetryType string }) (any, error) {
	if !slices.Contains([]string{"", "RETRY_FAILED_BUILDS", "RETRY_ALL_BUILDS"}, in.RetryType) {
		return nil, invalid("1 validation error detected: Value '%s' at 'retryType' failed to satisfy constraint: Member must satisfy enum value set: [RETRY_FAILED_BUILDS, RETRY_ALL_BUILDS]", in.RetryType)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	b, _, err := s.batch(c, in.Id)
	if err != nil {
		return nil, err
	}
	var r struct {
		Complete         bool
		BuildBatchStatus string
	}
	json.Unmarshal(s.renderOf(c, b), &r)
	if !r.Complete {
		return nil, invalid("Cannot retry a build batch that is still in progress")
	}
	if r.BuildBatchStatus == "SUCCEEDED" {
		return nil, invalid("Cannot retry a build batch that succeeded")
	}
	for _, g := range s.groupsOf(b) {
		old := s.st.Builds[g.Build]
		if old == nil || (in.RetryType != "RETRY_ALL_BUILDS" && old.BuildStatus == "SUCCEEDED") {
			continue
		}
		g.Prior = append(g.Prior, obj{"arn": old.Arn, "requestedOn": g.Requested, "buildStatus": old.BuildStatus})
		nb, err := s.start(c, &g.Start)
		if err != nil {
			return nil, err
		}
		g.Build, g.Requested = c.Account+"/"+c.Region+"/"+nb.ID, now()
	}
	delete(b, "stopped")
	delete(b, "endTime")
	return map[string]any{"buildBatch": s.renderOf(c, b)}, nil
}

// ---- sandboxes and command executions ----

func (s *Service) startSandbox(c *core.Ctx, in *struct{ ProjectName, IdempotencyToken string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if in.ProjectName == "" {
		return nil, invalid("Project name or ARN is required")
	}
	name, err := projectRef(c, in.ProjectName)
	if err != nil {
		return nil, err
	}
	p, err := s.projectOrNotFound(c, name)
	if err != nil {
		return nil, err
	}
	id := name + ":" + core.UUID()
	t := now()
	sb := obj{"id": id, "arn": c.ARN("codebuild", "sandbox/"+id), "projectName": name, "requestTime": t, "startTime": t, "status": "PROVISIONING",
		"source": p["source"], "environment": p["environment"], "serviceRole": p["serviceRole"], "encryptionKey": p["encryptionKey"],
		"timeoutInMinutes": cmp.Or(p["timeoutInMinutes"], any(60)), "queuedTimeoutInMinutes": cmp.Or(p["queuedTimeoutInMinutes"], any(480)),
		"currentSession": obj{"id": core.UUID(), "status": "PROVISIONING", "startTime": t, "currentPhase": "PROVISIONING",
			"phases": []obj{{"phaseType": "PROVISIONING", "startTime": t}}}}
	k := c.Account + "/" + c.Region + "/" + id
	s.store(kSandbox)[k] = sb
	ctx, stop := context.WithCancel(context.Background())
	s.sandboxes[k] = &sandbox{stop: stop}
	s.wg.Add(1)
	core.Go("codebuild.sandbox", func() { s.provision(ctx, k, sb) })
	return map[string]any{"sandbox": snap(sb)}, nil
}

// sandbox is a running sandbox's container.
type sandbox struct {
	stop context.CancelFunc
	id   string // container
}

// sandboxStatus moves a sandbox to a status, ending its phase when it is over.
func (s *Service) sandboxStatus(k, status, why string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sb := s.store(kSandbox)[k]
	if sb == nil {
		return
	}
	t := now()
	sess, _ := sb["currentSession"].(obj)
	sb["status"], sess["status"] = status, status
	if phases, _ := sess["phases"].([]obj); len(phases) > 0 {
		ph := phases[len(phases)-1]
		ph["phaseStatus"], ph["endTime"] = map[string]string{"RUNNING": "SUCCEEDED", "FAILED": "FAILED", "STOPPED": "STOPPED"}[status], t
		if why != "" {
			ph["contexts"] = []Context{{"CLIENT_ERROR", why}}
		}
	}
	if status != "RUNNING" {
		sb["endTime"], sess["endTime"] = t, t
	}
	if status == "RUNNING" {
		sess["currentPhase"] = "RUNNING"
		sess["phases"] = append(sess["phases"].([]obj), obj{"phaseType": "RUNNING", "startTime": t})
	}
}

// provision starts a sandbox's container: the sandbox is RUNNING while it lives.
func (s *Service) provision(ctx context.Context, k string, sb obj) {
	defer s.wg.Done()
	d := s.hub.Docker()
	if !d.Available() {
		s.sandboxStatus(k, "FAILED", NoDocker)
		return
	}
	var img string
	s.mu.Lock()
	env, _ := sb["environment"].(obj)
	img, _ = env["image"].(string)
	s.mu.Unlock()
	ct := &docker.Container{Name: docker.Name("codebuild", "sandbox-"+core.UUID()[:8]), Image: image(s.hub.Cfg.DockerImages, img), Service: "codebuild",
		Resource: sb["projectName"].(string), Entrypoint: []string{"sleep"}, Cmd: []string{"infinity"}}
	id, err := d.Create(ctx, ct)
	if err == nil {
		err = d.Start(ctx, id)
	}
	if err != nil {
		s.sandboxStatus(k, "FAILED", err.Error())
		return
	}
	s.mu.Lock()
	if sbx := s.sandboxes[k]; sbx != nil && ctx.Err() == nil {
		sbx.id = id
		s.mu.Unlock()
		s.sandboxStatus(k, "RUNNING", "")
		return
	}
	s.mu.Unlock()
	d.Remove(context.WithoutCancel(ctx), id)
}

// sandboxRef finds a sandbox by id for the calls that want it to exist. Lock held.
func (s *Service) sandboxRef(c *core.Ctx, ref string) (string, error) {
	id, err := idRef(c, "sandbox", "sandbox", ref, false)
	if err != nil {
		return "", err
	}
	return c.Account + "/" + c.Region + "/" + id, nil
}

func (s *Service) stopSandbox(c *core.Ctx, in *struct{ Id string }) (any, error) {
	s.mu.Lock()
	k, err := s.sandboxRef(c, in.Id)
	if err != nil {
		s.mu.Unlock()
		return nil, err
	}
	sb := s.store(kSandbox)[k]
	if sb == nil {
		s.mu.Unlock()
		return nil, notFound("Sandbox does not exist")
	}
	running := sb["status"] == "RUNNING" || sb["status"] == "PROVISIONING"
	sbx := s.sandboxes[k]
	delete(s.sandboxes, k)
	s.mu.Unlock()
	if running {
		if sbx != nil {
			sbx.stop()
			if sbx.id != "" {
				s.hub.Docker().Remove(context.Background(), sbx.id)
			}
		}
		s.sandboxStatus(k, "STOPPED", "")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return map[string]any{"sandbox": snap(sb)}, nil
}

func (s *Service) batchGetSandboxes(c *core.Ctx, in *struct{ Ids []string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	found, missing := []obj{}, []string{}
	for _, ref := range in.Ids {
		k, err := s.sandboxRef(c, ref)
		if err != nil {
			return nil, err
		}
		if sb := s.store(kSandbox)[k]; sb != nil {
			found = append(found, sb)
		} else {
			missing = append(missing, ref)
		}
	}
	return map[string]any{"sandboxes": snap(found), "sandboxesNotFound": missing}, nil
}

func (s *Service) sandboxIDs(c *core.Ctx, project string) []string {
	type row struct {
		id string
		t  time.Time
	}
	var rows []row
	for k, sb := range s.store(kSandbox) {
		if strings.HasPrefix(k, c.Account+"/"+c.Region+"/") && (project == "" || sb["projectName"] == project) {
			rows = append(rows, row{sb["id"].(string), tm(sb["requestTime"])})
		}
	}
	slices.SortFunc(rows, func(a, b row) int { return cmp.Or(b.t.Compare(a.t), cmp.Compare(b.id, a.id)) })
	ids := []string{}
	for _, r := range rows {
		ids = append(ids, r.id)
	}
	return ids
}

func (s *Service) listSandboxes(c *core.Ctx, in *listIn) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return listIDs(s.sandboxIDs(c, ""), *in, "ids")
}

func (s *Service) listSandboxesForProject(c *core.Ctx, in *struct {
	ProjectName, SortOrder, NextToken string
	MaxResults                        int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.existingProject(c, in.ProjectName); err != nil {
		return nil, err
	}
	name, _ := projectRef(c, in.ProjectName)
	return listIDs(s.sandboxIDs(c, name), listIn{in.SortOrder, in.NextToken, in.MaxResults}, "ids")
}

func (s *Service) startSandboxConnection(c *core.Ctx, in *struct{ SandboxId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k, err := s.sandboxRef(c, in.SandboxId)
	if err != nil {
		return nil, err
	}
	sb := s.store(kSandbox)[k]
	if sb == nil {
		return nil, invalid("No sandbox found with specified ID")
	}
	if sb["status"] != "RUNNING" {
		return nil, invalid("Sandbox connection cannot be started if sandbox status is %s", sb["status"])
	}
	return map[string]any{"ssmSession": obj{"sessionId": "codebuild-" + core.RandHex(8), "tokenValue": core.RandHex(32),
		"streamUrl": "wss://ssmmessages." + c.Region + "." + core.URLSuffix(c.Region) + "/v1/data-channel/" + core.RandHex(8)}}, nil
}

func (s *Service) startCommandExecution(c *core.Ctx, in *struct{ SandboxId, Command, Type string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k, err := s.sandboxRef(c, in.SandboxId)
	if err != nil {
		return nil, err
	}
	sb := s.store(kSandbox)[k]
	if sb == nil {
		return nil, notFound("Sandbox does not exist")
	}
	if sb["status"] != "RUNNING" {
		return nil, invalid("Command execution cannot be started if sandbox status is %s", sb["status"])
	}
	id := core.UUID()
	ce := obj{"id": id, "sandboxId": sb["id"], "sandboxArn": sb["arn"], "submitTime": now(), "status": "SUBMITTED", "command": in.Command, "type": cmp.Or(in.Type, "SHELL")}
	s.store(kCommand)[c.Account+"/"+c.Region+"/"+id] = ce
	cid := ""
	if sbx := s.sandboxes[k]; sbx != nil {
		cid = sbx.id
	}
	s.wg.Add(1)
	core.Go("codebuild.command", func() { s.exec(c.Account+"/"+c.Region+"/"+id, cid, in.Command) })
	return map[string]any{"commandExecution": snap(ce)}, nil
}

// exec runs a command in the sandbox's container.
func (s *Service) exec(k, container, command string) {
	defer s.wg.Done()
	set := func(f func(ce obj)) {
		s.mu.Lock()
		defer s.mu.Unlock()
		if ce := s.store(kCommand)[k]; ce != nil {
			f(ce)
		}
	}
	set(func(ce obj) { ce["status"], ce["startTime"] = "IN_PROGRESS", now() })
	out, code, err := []byte(nil), 0, error(nil)
	if container == "" {
		err = fmt.Errorf("the sandbox has no container")
	} else {
		out, code, err = s.hub.Docker().Exec(context.Background(), container, "sh", "-c", command)
	}
	set(func(ce obj) {
		ce["endTime"] = now()
		switch {
		case err != nil:
			ce["status"], ce["exitCode"], ce["standardErrContent"] = "FAILED", "1", err.Error()
		case code != 0:
			ce["status"], ce["exitCode"], ce["standardOutputContent"] = "FAILED", strconv.Itoa(code), strings.TrimRight(string(out), "\n")
		default:
			ce["status"], ce["exitCode"], ce["standardOutputContent"] = "SUCCEEDED", "0", strings.TrimRight(string(out), "\n")
		}
	})
}

func (s *Service) batchGetCommandExecutions(c *core.Ctx, in *struct {
	SandboxId           string
	CommandExecutionIds []string
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k, err := s.sandboxRef(c, in.SandboxId)
	if err != nil {
		return nil, err
	}
	sb := s.store(kSandbox)[k]
	found, missing := []obj{}, []string{}
	for _, id := range in.CommandExecutionIds {
		if ce := s.store(kCommand)[c.Account+"/"+c.Region+"/"+id]; ce != nil && sb != nil && ce["sandboxId"] == sb["id"] {
			found = append(found, ce)
		} else {
			missing = append(missing, id)
		}
	}
	return map[string]any{"commandExecutions": snap(found), "commandExecutionsNotFound": missing}, nil
}

func (s *Service) listCommandExecutionsForSandbox(c *core.Ctx, in *struct {
	SandboxId, SortOrder, NextToken string
	MaxResults                      int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.sandboxRef(c, in.SandboxId); err != nil {
		return nil, err
	}
	var list []obj
	for k, ce := range s.store(kCommand) {
		if strings.HasPrefix(k, c.Account+"/"+c.Region+"/") && ce["sandboxId"] == in.SandboxId {
			list = append(list, ce)
		}
	}
	slices.SortFunc(list, func(a, b obj) int {
		return cmp.Or(tm(b["submitTime"]).Compare(tm(a["submitTime"])), cmp.Compare(b["id"].(string), a["id"].(string)))
	})
	if in.SortOrder == "ASCENDING" {
		slices.Reverse(list)
	}
	p, next, err := pageOf(list, in.NextToken, in.MaxResults)
	if err != nil {
		return nil, err
	}
	out := map[string]any{"commandExecutions": snap(p)}
	if next != "" {
		out["nextToken"] = next
	}
	return out, nil
}

// tm is a time kept in a JSON map: a core.Time, or a number of seconds once the state was restored.
func tm(v any) time.Time {
	switch t := v.(type) {
	case core.Time:
		return time.Time(t)
	case float64:
		return time.UnixMilli(int64(t * 1000))
	}
	return time.Time{}
}

const noAssume = "CodeBuild is not authorized to perform: sts:AssumeRole on service role. Please verify that: 1) The provided service role exists, 2) The role name is case-sensitive and matches exactly, and 3) The role has the necessary trust policy configured."

// roleTrust is what IAM offers: a role's trust policy.
type roleTrust interface {
	RoleTrust(account, name string) (trust string, maxSession int, ok bool)
}

// checkRole refuses a service role CodeBuild cannot assume. Without IAM in the emulator it accepts any.
func (s *Service) checkRole(role string) error {
	r, ok := s.hub.Service("iam").(roleTrust)
	_, _, account, res, valid := core.ParseARN(role)
	if !ok || !valid || !strings.HasPrefix(res, "role/") {
		return nil
	}
	trust, _, found := r.RoleTrust(account, res[strings.LastIndex(res, "/")+1:])
	if !found || !strings.Contains(trust, "codebuild.amazonaws.com") {
		return invalid(noAssume)
	}
	return nil
}

// checkProject checks a project the way CodeBuild does when it is created or updated.
func (s *Service) checkProject(c *core.Ctx, p Project) error {
	src, _ := p["source"].(map[string]any)
	typ, _ := src["type"].(string)
	bs, _ := src["buildspec"].(string)
	loc, _ := src["location"].(string)
	switch {
	case typ == "NO_SOURCE" && bs == "":
		return invalid("Invalid input: a buildspec is required for source type NO_SOURCE")
	case typ != "NO_SOURCE" && typ != "CODEPIPELINE" && typ != "" && loc == "":
		return invalid("Project source location is required")
	}
	if t, ok := p["timeoutInMinutes"].(float64); ok && (t < 5 || t > 2160) {
		return invalid("Invalid timeout. Should be between 5 minutes and 36 hours")
	}
	role, _ := p["serviceRole"].(string)
	return s.checkRole(role)
}

// stopSandboxes ends every sandbox and removes its container. Lock held.
func (s *Service) stopSandboxes() {
	for k, sbx := range s.sandboxes {
		sbx.stop()
		if sbx.id != "" {
			s.hub.Docker().Remove(context.Background(), sbx.id)
		}
		delete(s.sandboxes, k)
	}
}

// h is core.H, but a list given as another type is refused in CodeBuild's words.
func h[In any](fn func(*core.Ctx, *In) (any, error)) core.Handler {
	return func(c *core.Ctx, decode func(any) error) (any, error) {
		in := new(In)
		if err := decode(in); err != nil {
			var typ *json.UnmarshalTypeError
			if errors.As(err, &typ) && typ.Type.Kind() == reflect.Slice {
				return nil, core.Errorf(http.StatusBadRequest, "SerializationException", "Expected list or null")
			}
			return nil, core.Errorf(http.StatusBadRequest, "SerializationException", "%s", core.PlainJSON(err))
		}
		return fn(c, in)
	}
}

// pascal turns "report group" into "ReportGroup".
func pascal(s string) string {
	var b strings.Builder
	for _, w := range strings.Fields(s) {
		b.WriteString(strings.ToUpper(w[:1]) + w[1:])
	}
	return b.String()
}
