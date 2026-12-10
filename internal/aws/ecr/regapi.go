package ecr

// The registry-level API of ECR: settings that belong to the account and region, not to one
// repository. Signing, pull-time-update exclusions, registry policy, registry scanning,
// replication, pull-through cache rules, repository creation templates and account settings.
// They keep state and fail with ECR's error codes and wording; nothing here moves images.

import (
	"bytes"
	"cmp"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// Registry is what one account keeps in one region, apart from its repositories.
type Registry struct {
	Signing     []map[string]any     `json:"signing,omitempty"`
	SigningSet  bool                 `json:"signingSet,omitempty"` // a configuration exists, even with no rules
	Exclusions  []exclusion          `json:"exclusions,omitempty"`
	Policy      string               `json:"policy,omitempty"`
	ScanType    string               `json:"scanType,omitempty"`
	ScanRules   []map[string]any     `json:"scanRules,omitempty"`
	Replication []map[string]any     `json:"replication,omitempty"`
	ReplSet     bool                 `json:"replSet,omitempty"`
	Backfills   []*backfill          `json:"backfills,omitempty"`
	Rules       map[string]*ptcRule  `json:"rules,omitempty"`
	Templates   map[string]*template `json:"templates,omitempty"`
	Settings    map[string]string    `json:"settings,omitempty"`
}

type exclusion struct {
	Arn     string    `json:"arn"`
	Created core.Time `json:"created"`
}

type backfill struct {
	ID          string         `json:"id"`
	Destination map[string]any `json:"destination"`
	Started     core.Time      `json:"started"`
	Ended       core.Time      `json:"ended"`
	Status      string         `json:"status"`
}

type ptcRule struct {
	Prefix, UpstreamUrl, Upstream, CredentialArn, CustomRoleArn, UpstreamPrefix string
	Created, Updated                                                            core.Time
}

type template struct {
	Prefix, Description, Mutability, Policy, Lifecycle, CustomRoleArn string
	AppliedFor                                                        []string
	Encryption                                                        encryption
	Tags                                                              []tag
	Exclusions                                                        []map[string]any
	Created, Updated                                                  core.Time
}

// reg is the registry of the caller; lock held.
func (s *Service) reg(c *core.Ctx) *Registry {
	if s.st.Regs == nil {
		s.st.Regs = map[string]*Registry{}
	}
	k := c.Account + "/" + c.Region
	if s.st.Regs[k] == nil {
		s.st.Regs[k] = &Registry{}
	}
	return s.st.Regs[k]
}

// now is a timestamp with millisecond precision, as ECR's.
func now() core.Time { return core.Time(time.Now().UTC().Truncate(time.Millisecond)) }

// pageOf cuts one page out of all. The token is the offset, in base64.
func pageOf[T any](all []T, max int, token string, limit int) ([]T, string, error) {
	if max != 0 && (max < 1 || max > limit) {
		bound, word := "greater", "1"
		if max > limit {
			bound, word = "less", strconv.Itoa(limit)
		}
		return nil, "", invalid("Invalid parameter at 'maxResults' failed to satisfy constraint: 'Member must have value %s than or equal to %s'", bound, word)
	}
	start := 0
	if token != "" {
		b, err := base64.StdEncoding.DecodeString(token)
		n, err2 := strconv.Atoi(strings.TrimPrefix(string(b), "pogi:"))
		if err != nil || err2 != nil || !strings.HasPrefix(string(b), "pogi:") || n < 0 {
			return nil, "", invalid("Invalid parameter at 'nextToken' failed to satisfy constraint: 'Invalid token'")
		}
		n = min(n, len(all)) // past the end: the list shrank since pogi issued the token
		start = n
	}
	if max == 0 {
		max = limit
	}
	end := min(start+max, len(all))
	next := ""
	if end < len(all) {
		next = base64.StdEncoding.EncodeToString([]byte("pogi:" + strconv.Itoa(end)))
	}
	return all[start:end], next, nil
}

// ---- signing

var (
	signerRe = regexp.MustCompile(`^arn:aws(-[a-z]+)*:signer:[a-z0-9-]+:\d{12}:/signing-profiles/[a-zA-Z0-9_]{2,64}$`)
	filterRe = regexp.MustCompile(`^(?:[a-z0-9*]+(?:[._-][a-z0-9*]+)*/)*[a-z0-9*]+(?:[._-][a-z0-9*]+)*$`)
)

func (s *Service) putSigningConfiguration(c *core.Ctx, in *struct {
	SigningConfiguration struct{ Rules []map[string]any }
}) (any, error) {
	for i, r := range in.SigningConfiguration.Rules {
		if arn, _ := r["signingProfileArn"].(string); !signerRe.MatchString(arn) {
			return nil, invalid("Invalid parameter at 'signingProfileArn' failed to satisfy constraint: 'The signing profile ARN '%s' must be well formed'", arn)
		}
		fs, _ := r["repositoryFilters"].([]any)
		for j, f := range fs {
			m, _ := f.(map[string]any)
			at := fmt.Sprintf("signingConfiguration.rules.%d.member.repositoryFilters.%d.member.", i+1, j+1)
			if t, _ := m["filterType"].(string); t != "WILDCARD_MATCH" {
				return nil, invalid("Invalid parameter at '%sfilterType' failed to satisfy constraint: 'Member must satisfy enum value set: [WILDCARD_MATCH]'", at)
			}
			if f, _ := m["filter"].(string); !filterRe.MatchString(f) {
				return nil, invalid("Invalid parameter at '%sfilter' failed to satisfy constraint: 'Member must satisfy regular expression pattern: %s'", at, filterRe)
			}
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	g := s.reg(c)
	g.Signing, g.SigningSet = in.SigningConfiguration.Rules, true
	return map[string]any{"signingConfiguration": signingView(g)}, nil
}

func signingView(g *Registry) map[string]any {
	return map[string]any{"rules": orEmpty(g.Signing, []map[string]any{})}
}

func noSigning(c *core.Ctx) error {
	return core.Errorf(400, "SigningConfigurationNotFoundException", "The signing configuration does not exist in the registry with id '%s'", c.Account)
}

func (s *Service) getSigningConfiguration(c *core.Ctx, _ *struct{}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g := s.reg(c)
	if !g.SigningSet {
		return nil, noSigning(c)
	}
	return map[string]any{"registryId": c.Account, "signingConfiguration": signingView(g)}, nil
}

func (s *Service) deleteSigningConfiguration(c *core.Ctx, _ *struct{}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g := s.reg(c)
	if !g.SigningSet {
		return nil, noSigning(c)
	}
	out := map[string]any{"registryId": c.Account, "signingConfiguration": signingView(g)}
	g.Signing, g.SigningSet = nil, false
	return out, nil
}

// describeImageSigningStatus: pogi signs nothing, so no image has a status.
func (s *Service) describeImageSigningStatus(c *core.Ctx, in *scanInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, d, _, err := s.scan(c, in)
	if err != nil {
		return nil, err
	}
	return map[string]any{"registryId": r.RegistryId, "repositoryName": r.RepositoryName, "imageId": imageID{d, in.ImageId.ImageTag}, "signingStatuses": []any{}}, nil
}

// ---- pull time update exclusions

var principalRe = regexp.MustCompile(`^arn:aws(-[a-z]+)*:iam::[0-9]{12}:(role|user)/[\w+=,.@-]+(/[\w+=,.@-]+)*$`)

func principalArn(arn string) error {
	if !principalRe.MatchString(arn) {
		return invalid("Invalid parameter at 'principalArn' failed to satisfy constraint: 'Member must satisfy regular expression pattern: %s'", principalRe)
	}
	return nil
}

const maxExclusions = 100

func (s *Service) registerExclusion(c *core.Ctx, in *struct{ PrincipalArn string }) (any, error) {
	if err := principalArn(in.PrincipalArn); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	g := s.reg(c)
	if slices.ContainsFunc(g.Exclusions, func(e exclusion) bool { return e.Arn == in.PrincipalArn }) {
		return nil, core.Errorf(400, "ExclusionAlreadyExistsException", "The pull time update exclusion for principal arn '%s' already exists in registry with id '%s'", in.PrincipalArn, c.Account)
	}
	if len(g.Exclusions) >= maxExclusions {
		return nil, core.Errorf(400, "LimitExceededException", "The registry with id '%s' has the maximum number of pull time update exclusions allowed, which is %d.", c.Account, maxExclusions)
	}
	e := exclusion{in.PrincipalArn, now()}
	g.Exclusions = append(g.Exclusions, e)
	return map[string]any{"principalArn": e.Arn, "createdAt": e.Created}, nil
}

func (s *Service) deregisterExclusion(c *core.Ctx, in *struct{ PrincipalArn string }) (any, error) {
	if err := principalArn(in.PrincipalArn); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	g := s.reg(c)
	i := slices.IndexFunc(g.Exclusions, func(e exclusion) bool { return e.Arn == in.PrincipalArn })
	if i < 0 {
		return nil, core.Errorf(400, "ExclusionNotFoundException", "The pull time update exclusion for principal arn '%s' was not found in registry with id '%s'", in.PrincipalArn, c.Account)
	}
	g.Exclusions = slices.Delete(g.Exclusions, i, i+1)
	return map[string]any{"principalArn": in.PrincipalArn}, nil
}

func (s *Service) listExclusions(c *core.Ctx, in *struct {
	MaxResults int
	NextToken  string
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	arns := []string{}
	for _, e := range s.reg(c).Exclusions {
		arns = append(arns, e.Arn)
	}
	page, next, err := pageOf(arns, in.MaxResults, in.NextToken, 1000)
	if err != nil {
		return nil, err
	}
	out := map[string]any{"pullTimeUpdateExclusions": page}
	if next != "" {
		out["nextToken"] = next
	}
	return out, nil
}

// ---- policies: repository and registry

// node is a JSON value that keeps the order of an object's members.
type node struct {
	keys []string
	vals []any // node, []any, or a scalar
}

func parseNode(d *json.Decoder) (any, error) {
	t, err := d.Token()
	if err != nil {
		return nil, err
	}
	switch t {
	case json.Delim('{'):
		n := &node{}
		for d.More() {
			k, err := d.Token()
			if err != nil {
				return nil, err
			}
			v, err := parseNode(d)
			if err != nil {
				return nil, err
			}
			n.keys, n.vals = append(n.keys, k.(string)), append(n.vals, v)
		}
		_, err := d.Token()
		return n, err
	case json.Delim('['):
		a := []any{}
		for d.More() {
			v, err := parseNode(d)
			if err != nil {
				return nil, err
			}
			a = append(a, v)
		}
		_, err := d.Token()
		return a, err
	}
	return t, nil
}

func (n *node) get(k string) any {
	if i := slices.Index(n.keys, k); i >= 0 {
		return n.vals[i]
	}
	return nil
}

// print writes v as Jackson's default pretty printer does, which is how ECR returns a policy.
func print(b *bytes.Buffer, v any, level int) {
	ind := func(l int) { b.WriteString("\n" + strings.Repeat("  ", l)) }
	switch v := v.(type) {
	case *node:
		if len(v.keys) == 0 {
			b.WriteString("{ }")
			return
		}
		b.WriteString("{")
		for i, k := range v.keys {
			if i > 0 {
				b.WriteString(",")
			}
			ind(level + 1)
			print(b, k, 0)
			b.WriteString(" : ")
			print(b, v.vals[i], level+1)
		}
		ind(level)
		b.WriteString("}")
	case []any:
		b.WriteString("[ ")
		for i, e := range v {
			if i > 0 {
				b.WriteString(", ")
			}
			print(b, e, level)
		}
		if len(v) > 0 {
			b.WriteString(" ")
		}
		b.WriteString("]")
	default:
		e := json.NewEncoder(b)
		e.SetEscapeHTML(false)
		e.Encode(v)
		b.Truncate(b.Len() - 1)
	}
}

// collapse turns a list of one into the value, and an account id principal into its root ARN,
// as ECR stores a policy.
func collapse(v any) any {
	if a, ok := v.([]any); ok && len(a) == 1 {
		return a[0]
	}
	return v
}

func rootArn(v any) any {
	switch v := v.(type) {
	case string:
		if len(v) == 12 && strings.Trim(v, "0123456789") == "" {
			return "arn:aws:iam::" + v + ":root"
		}
	case []any:
		for i := range v {
			v[i] = rootArn(v[i])
		}
	}
	return v
}

// policyDoc checks a repository or registry policy and returns it as ECR stores it. A repository
// policy has no Resource and a registry policy needs one. Roles it names must exist.
func (s *Service) policyDoc(text string, registry bool) (string, error) {
	bad := invalid("Invalid parameter at 'PolicyText' failed to satisfy constraint: 'Invalid %s policy provided'", map[bool]string{true: "registry", false: "repository"}[registry])
	d := json.NewDecoder(strings.NewReader(text))
	d.UseNumber()
	root, err := parseNode(d)
	doc, ok := root.(*node)
	if err != nil || !ok || d.More() {
		return "", bad
	}
	var stmts []any
	switch st := doc.get("Statement").(type) {
	case []any:
		stmts = st
	case *node:
		stmts = []any{st}
		doc.vals[slices.Index(doc.keys, "Statement")] = stmts
	}
	if len(stmts) == 0 {
		return "", bad
	}
	var arns []string
	for _, v := range stmts {
		st, ok := v.(*node)
		if !ok {
			return "", bad
		}
		if e, _ := st.get("Effect").(string); e != "Allow" && e != "Deny" {
			return "", bad
		}
		if st.get("Action") == nil && st.get("NotAction") == nil || st.get("Principal") == nil && st.get("NotPrincipal") == nil {
			return "", bad
		}
		if hasRes := st.get("Resource") != nil || st.get("NotResource") != nil; hasRes == !registry {
			return "", bad
		}
		for i, k := range st.keys {
			switch k {
			case "Action", "NotAction", "Resource", "NotResource":
				st.vals[i] = collapse(st.vals[i])
			case "Principal", "NotPrincipal":
				p, ok := st.vals[i].(*node)
				if !ok {
					continue
				}
				for j := range p.vals {
					p.vals[j] = collapse(rootArn(p.vals[j]))
					if p.keys[j] == "AWS" {
						switch a := p.vals[j].(type) {
						case string:
							arns = append(arns, a)
						case []any:
							for _, x := range a {
								if x, ok := x.(string); ok {
									arns = append(arns, x)
								}
							}
						}
					}
				}
			}
		}
	}
	for _, a := range arns {
		if _, _, acct, res, ok := core.ParseARN(a); ok && strings.HasPrefix(res, "role/") && !s.roleExists(acct, res[strings.LastIndex(res, "/")+1:]) {
			return "", invalid("Invalid parameter at 'PolicyText' failed to satisfy constraint: 'Principal not found'")
		}
	}
	var b bytes.Buffer
	print(&b, doc, 0)
	return b.String(), nil
}

// roleExists asks IAM; with no IAM in the hub every role exists.
func (s *Service) roleExists(account, name string) bool {
	src, ok := s.hub.Service("iam").(interface {
		RoleExists(account, name string) bool
	})
	return !ok || src.RoleExists(account, name)
}

func (s *Service) putRegistryPolicy(c *core.Ctx, in *struct{ PolicyText string }) (any, error) {
	text, err := s.policyDoc(in.PolicyText, true)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reg(c).Policy = text
	return map[string]any{"registryId": c.Account, "policyText": text}, nil
}

func noRegistryPolicy(c *core.Ctx) error {
	return core.Errorf(400, "RegistryPolicyNotFoundException", "Registry policy does not exist in the registry with id '%s'", c.Account)
}

func (s *Service) getRegistryPolicy(c *core.Ctx, _ *struct{}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g := s.reg(c)
	if g.Policy == "" {
		return nil, noRegistryPolicy(c)
	}
	return map[string]any{"registryId": c.Account, "policyText": g.Policy}, nil
}

func (s *Service) deleteRegistryPolicy(c *core.Ctx, _ *struct{}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g := s.reg(c)
	if g.Policy == "" {
		return nil, noRegistryPolicy(c)
	}
	out := map[string]any{"registryId": c.Account, "policyText": g.Policy}
	g.Policy = ""
	return out, nil
}

// ---- account settings

var settings = map[string][]string{
	"BASIC_SCAN_TYPE_VERSION": {"AWS_NATIVE", "CLAIR"},
	"REGISTRY_POLICY_SCOPE":   {"V1", "V2"},
}

var settingDefaults = map[string]string{"BASIC_SCAN_TYPE_VERSION": "AWS_NATIVE", "REGISTRY_POLICY_SCOPE": "V1"}

func settingName(name string) error {
	if _, ok := settings[name]; !ok {
		return invalid("Invalid parameter at 'name' failed to satisfy constraint: 'Invalid account setting name provided'")
	}
	return nil
}

func (s *Service) getAccountSetting(c *core.Ctx, in *struct{ Name string }) (any, error) {
	if err := settingName(in.Name); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return map[string]string{"name": in.Name, "value": cmp.Or(s.reg(c).Settings[in.Name], settingDefaults[in.Name])}, nil
}

func (s *Service) putAccountSetting(c *core.Ctx, in *struct{ Name, Value string }) (any, error) {
	if err := settingName(in.Name); err != nil {
		return nil, err
	}
	if in.Name == "BASIC_SCAN_TYPE_VERSION" && in.Value == "CLAIR" { // retired
		return nil, invalid("You can't set '%s' to '%s' in this region.", in.Name, in.Value)
	}
	if !slices.Contains(settings[in.Name], in.Value) {
		return nil, invalid("Invalid parameter at 'value' failed to satisfy constraint: 'Invalid account setting value provided for %s'", in.Name)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	g := s.reg(c)
	if g.Settings == nil {
		g.Settings = map[string]string{}
	}
	g.Settings[in.Name] = in.Value
	return map[string]string{"name": in.Name, "value": in.Value}, nil
}

// ---- registry scanning

func scanFilters(rules []map[string]any) error {
	for i, r := range rules {
		fs, _ := r["repositoryFilters"].([]any)
		for j, f := range fs {
			m, _ := f.(map[string]any)
			if t, _ := m["filterType"].(string); t != "WILDCARD" {
				return invalid("Invalid parameter at 'rules.%d.member.repositoryFilters.%d.member.filterType' failed to satisfy constraint: 'Member must satisfy enum value set: [WILDCARD]'", i+1, j+1)
			}
		}
	}
	return nil
}

func (s *Service) putRegistryScanning(c *core.Ctx, in *struct {
	ScanType string
	Rules    []map[string]any
}) (any, error) {
	if err := scanFilters(in.Rules); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	g := s.reg(c)
	g.ScanType, g.ScanRules = cmp.Or(in.ScanType, "BASIC"), in.Rules
	return map[string]any{"registryScanningConfiguration": scanView(g)}, nil
}

func scanView(g *Registry) map[string]any {
	return map[string]any{"scanType": cmp.Or(g.ScanType, "BASIC"), "rules": orEmpty(g.ScanRules, []map[string]any{})}
}

func (s *Service) getRegistryScanning(c *core.Ctx, _ *struct{}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return map[string]any{"registryId": c.Account, "scanningConfiguration": scanView(s.reg(c))}, nil
}

// wildcard matches name against a filter whose * stands for any run of characters.
func wildcard(filter, name string) bool {
	re := "^" + strings.ReplaceAll(regexp.QuoteMeta(filter), `\*`, ".*") + "$"
	ok, _ := regexp.MatchString(re, name)
	return ok
}

// scanFrequency is how a repository is scanned: its own scan-on-push setting, else the first registry rule
// whose filters match it; the filters that matched are returned too.
func (g *Registry) scanFrequency(r *Repo) (string, []any) {
	var applied []any
	freq := "MANUAL"
	for _, rule := range g.ScanRules {
		fs, _ := rule["repositoryFilters"].([]any)
		for _, f := range fs {
			m, _ := f.(map[string]any)
			if name, _ := m["filter"].(string); wildcard(name, r.RepositoryName) {
				applied = append(applied, m)
				if freq == "MANUAL" {
					freq, _ = rule["scanFrequency"].(string)
				}
			}
		}
	}
	if r.ImageScanningConfiguration.ScanOnPush && freq == "MANUAL" {
		freq = "SCAN_ON_PUSH"
	}
	return freq, applied
}

func (s *Service) batchGetRepositoryScanning(c *core.Ctx, in *struct{ RepositoryNames []string }) (any, error) {
	if len(in.RepositoryNames) == 0 {
		return nil, invalid("Invalid parameter at 'repositoryNames' failed to satisfy constraint: 'Member must have length greater than or equal to 1'")
	}
	if len(in.RepositoryNames) > 25 {
		return nil, invalid("Invalid parameter at 'repositoryNames' failed to satisfy constraint: 'Member must have length less than or equal to 25'")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	g := s.reg(c)
	confs, fails := []map[string]any{}, []map[string]any{}
	for _, n := range in.RepositoryNames {
		r, err := s.repo(c, n)
		if err != nil {
			fails = append(fails, map[string]any{"repositoryName": n, "failureCode": "REPOSITORY_NOT_FOUND", "failureReason": "REPOSITORY_NOT_FOUND"})
			continue
		}
		freq, applied := g.scanFrequency(r)
		confs = append(confs, map[string]any{"repositoryArn": r.RepositoryArn, "repositoryName": n, "scanOnPush": freq != "MANUAL" && freq != "CONTINUOUS_SCAN" || r.ImageScanningConfiguration.ScanOnPush,
			"scanFrequency": freq, "appliedScanFilters": orEmpty(applied, []any{})})
	}
	return map[string]any{"scanningConfigurations": confs, "failures": fails}, nil
}

// ---- replication

var regionRe = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-\d$`)

func (s *Service) putReplication(c *core.Ctx, in *struct {
	ReplicationConfiguration struct{ Rules []map[string]any }
}) (any, error) {
	for _, r := range in.ReplicationConfiguration.Rules {
		ds, _ := r["destinations"].([]any)
		for _, d := range ds {
			m, _ := d.(map[string]any)
			reg, _ := m["region"].(string)
			if !regionRe.MatchString(reg) {
				return nil, invalid("Invalid parameter at 'replicationConfiguration' failed to satisfy constraint: 'Invalid region '%s''", reg)
			}
			if id, _ := m["registryId"].(string); reg == c.Region && id == c.Account {
				return nil, invalid("Invalid parameter at 'replicationConfiguration' failed to satisfy constraint: 'Replication destination cannot be the same as the source registry and region'")
			}
		}
		if fs, _ := r["repositoryFilters"].([]any); len(fs) > 100 {
			return nil, invalid("Invalid parameter at 'replicationConfiguration.rules.1.member.repositoryFilters' failed to satisfy constraint: 'Member must have length less than or equal to 100'")
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	g := s.reg(c)
	g.Replication, g.ReplSet = in.ReplicationConfiguration.Rules, true
	return map[string]any{"replicationConfiguration": replView(g)}, nil
}

func replView(g *Registry) map[string]any {
	return map[string]any{"rules": orEmpty(g.Replication, []map[string]any{})}
}

func (s *Service) describeRegistry(c *core.Ctx, _ *struct{}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return map[string]any{"registryId": c.Account, "replicationConfiguration": replView(s.reg(c))}, nil
}

func backfillNotFound(c *core.Ctx, id string) error {
	return core.Errorf(400, "ReplicationBackfillNotFoundException", "The replication backfill with id '%s' does not exist in the registry with id '%s'", id, c.Account)
}

var progress = map[string]any{"completedReplicationCount": 0, "failedReplicationCount": 0, "failureCodes": []any{}, "totalReplicationCount": 0}

func (b *backfill) view(c *core.Ctx, detail bool) map[string]any {
	out := map[string]any{"replicationBackfillId": b.ID, "destination": b.Destination, "startedAt": b.Started, "status": b.Status, "progress": progress}
	if b.Status != "IN_PROGRESS" && b.Status != "PREPARING" {
		out["endedAt"] = b.Ended
	}
	if detail {
		out["registryId"], out["results"] = c.Account, []any{}
	}
	return out
}

// startBackfill completes at once: pogi has no other registry to copy to.
func (s *Service) startBackfill(c *core.Ctx, in *struct{ Destination map[string]any }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g := s.reg(c)
	t := now()
	b := &backfill{ID: core.UUID(), Destination: in.Destination, Started: t, Ended: t, Status: "COMPLETE"}
	g.Backfills = append(g.Backfills, b)
	return map[string]any{"registryId": c.Account, "replicationBackfillId": b.ID, "destination": b.Destination, "startedAt": b.Started, "status": "IN_PROGRESS"}, nil
}

func (s *Service) findBackfill(c *core.Ctx, id string) (*backfill, error) {
	for _, b := range s.reg(c).Backfills {
		if b.ID == id {
			return b, nil
		}
	}
	return nil, backfillNotFound(c, id)
}

func (s *Service) describeBackfill(c *core.Ctx, in *struct{ ReplicationBackfillId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, err := s.findBackfill(c, in.ReplicationBackfillId)
	if err != nil {
		return nil, err
	}
	return b.view(c, true), nil
}

func (s *Service) stopBackfill(c *core.Ctx, in *struct{ ReplicationBackfillId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, err := s.findBackfill(c, in.ReplicationBackfillId)
	if err != nil {
		return nil, err
	}
	if b.Status != "IN_PROGRESS" && b.Status != "PREPARING" {
		return nil, core.Errorf(400, "ReplicationBackfillInvalidStatusException", "The replication backfill with id '%s' in the registry with id '%s' has already ended and cannot be stopped", b.ID, c.Account)
	}
	b.Status = "STOPPED"
	return map[string]any{"registryId": c.Account, "replicationBackfillId": b.ID, "status": "STOPPING"}, nil
}

func (s *Service) listBackfills(c *core.Ctx, in *struct {
	MaxResults int
	NextToken  string
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	all := []map[string]any{}
	for _, b := range s.reg(c).Backfills {
		all = append(all, b.view(c, false))
	}
	page, next, err := pageOf(all, in.MaxResults, in.NextToken, 1000)
	if err != nil {
		return nil, err
	}
	out := map[string]any{"registryId": c.Account, "backfills": page}
	if next != "" {
		out["nextToken"] = next
	}
	return out, nil
}

func (s *Service) describeImageReplicationStatus(c *core.Ctx, in *scanInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, d, _, err := s.scan(c, in)
	if err != nil {
		return nil, err
	}
	statuses := []map[string]any{}
	for _, rule := range s.reg(c).Replication {
		if !replicates(rule, r.RepositoryName) {
			continue
		}
		ds, _ := rule["destinations"].([]any)
		for _, dest := range ds {
			m, _ := dest.(map[string]any)
			statuses = append(statuses, map[string]any{"region": m["region"], "registryId": m["registryId"], "status": "COMPLETE"})
		}
	}
	return map[string]any{"repositoryName": r.RepositoryName, "imageId": imageID{d, in.ImageId.ImageTag}, "replicationStatuses": statuses}, nil
}

// replicates says whether a replication rule's filters (none: all) select the repository.
func replicates(rule map[string]any, name string) bool {
	fs, _ := rule["repositoryFilters"].([]any)
	for _, f := range fs {
		m, _ := f.(map[string]any)
		if p, _ := m["filter"].(string); strings.HasPrefix(name, p) {
			return true
		}
	}
	return len(fs) == 0
}

// ---- pull-through cache rules

var (
	secretRe  = regexp.MustCompile(`^arn:aws(-\w+)*:secretsmanager:[a-zA-Z0-9-:]+:secret:ecr\-pullthroughcache\/[a-zA-Z0-9\/_+=.@-]+$`)
	roleArnRe = regexp.MustCompile(`^arn:aws(-[a-z]+)*:iam::\d{12}:role/[\w+=,.@/-]+$`)
	ecrUpRe   = regexp.MustCompile(`^\d{12}\.dkr\.ecr\.[a-z0-9-]+\.amazonaws\.com(\.cn)?$`)
)

// upstreams are the registries a rule can name; true: credentials are required.
var upstreams = map[string]struct {
	name string
	auth bool
}{
	"public.ecr.aws": {"ecr-public", false}, "quay.io": {"quay", false}, "registry.k8s.io": {"k8s", false},
	"registry-1.docker.io": {"docker-hub", true}, "ghcr.io": {"github-container-registry", true},
	"registry.gitlab.com": {"gitlab-container-registry", true}, "cgr.dev": {"chainguard", true},
}

func (r *ptcRule) view(c *core.Ctx, updated bool) map[string]any {
	out := map[string]any{"ecrRepositoryPrefix": r.Prefix, "registryId": c.Account, "upstreamRegistryUrl": r.UpstreamUrl}
	if updated {
		out["updatedAt"] = r.Updated
	} else {
		out["createdAt"] = r.Created
	}
	for k, v := range map[string]string{"credentialArn": r.CredentialArn, "customRoleArn": r.CustomRoleArn, "upstreamRepositoryPrefix": r.UpstreamPrefix} {
		if v != "" {
			out[k] = v
		}
	}
	return out
}

func ptcNotFound(c *core.Ctx, prefix string) error {
	return core.Errorf(400, "PullThroughCacheRuleNotFoundException", "A pull-through cache rule with repository prefix '%s' does not exist in the registry with id '%s'", prefix, c.Account)
}

// secretExists asks Secrets Manager; if it can't be asked, the secret exists.
func (s *Service) secretExists(c *core.Ctx, arn string) bool {
	err := s.hub.Call(c.Account, c.Region, "secretsmanager", "DescribeSecret", map[string]string{"SecretId": arn}, nil)
	var e *core.Error
	return err == nil || !errors.As(err, &e) || e.Code != "ResourceNotFoundException"
}

func (s *Service) createPTC(c *core.Ctx, in *struct {
	EcrRepositoryPrefix, UpstreamRegistryUrl, CredentialArn, UpstreamRegistry, CustomRoleArn, UpstreamRepositoryPrefix string
}) (any, error) {
	if n := len(in.EcrRepositoryPrefix); n > 30 {
		return nil, invalid("Invalid parameter at 'ecrRepositoryPrefix' failed to satisfy constraint: 'Member must have length less than or equal to 30'")
	}
	up, known := upstreams[in.UpstreamRegistryUrl]
	ecrUp := ecrUpRe.MatchString(in.UpstreamRegistryUrl)
	azure := strings.HasSuffix(in.UpstreamRegistryUrl, ".azurecr.io")
	if !known && !ecrUp && !azure {
		return nil, core.Errorf(400, "UnsupportedUpstreamRegistryException", "The upstream registry URL %s is invalid. Specify a valid upstream registry URL and try again", in.UpstreamRegistryUrl)
	}
	if in.CredentialArn != "" && !secretRe.MatchString(in.CredentialArn) {
		return nil, invalid("Invalid parameter at 'credentialArn' failed to satisfy constraint: 'Member must satisfy regular expression pattern: %s'", secretRe)
	}
	if (up.auth || azure) && in.CredentialArn == "" {
		return nil, core.Errorf(400, "UnsupportedUpstreamRegistryException", "The specified upstream registry requires authentication. Specify a valid Secrets Manager ARN containing the upstream registry credentials and try again.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	g := s.reg(c)
	if g.Rules[in.EcrRepositoryPrefix] != nil {
		return nil, core.Errorf(400, "PullThroughCacheRuleAlreadyExistsException", "A pull-through cache rule with repository prefix '%s' already exists in the registry with id '%s'", in.EcrRepositoryPrefix, c.Account)
	}
	if g.Rules == nil {
		g.Rules = map[string]*ptcRule{}
	}
	t := now()
	r := &ptcRule{Prefix: in.EcrRepositoryPrefix, UpstreamUrl: in.UpstreamRegistryUrl, Upstream: cmp.Or(in.UpstreamRegistry, up.name), CredentialArn: in.CredentialArn,
		CustomRoleArn: in.CustomRoleArn, UpstreamPrefix: in.UpstreamRepositoryPrefix, Created: t, Updated: t}
	g.Rules[r.Prefix] = r
	return r.view(c, false), nil
}

func (s *Service) describePTC(c *core.Ctx, in *struct {
	EcrRepositoryPrefixes []string
	MaxResults            int
	NextToken             string
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g := s.reg(c)
	all := []map[string]any{}
	for _, p := range in.EcrRepositoryPrefixes {
		if g.Rules[p] == nil {
			return nil, ptcNotFound(c, p)
		}
	}
	for _, p := range core.SortedKeys(g.Rules) {
		if len(in.EcrRepositoryPrefixes) == 0 || slices.Contains(in.EcrRepositoryPrefixes, p) {
			v := g.Rules[p].view(c, false)
			v["updatedAt"] = g.Rules[p].Updated
			v["upstreamRegistry"] = g.Rules[p].Upstream
			all = append(all, v)
		}
	}
	page, next, err := pageOf(all, in.MaxResults, in.NextToken, 1000)
	if err != nil {
		return nil, err
	}
	out := map[string]any{"pullThroughCacheRules": page}
	if next != "" {
		out["nextToken"] = next
	}
	return out, nil
}

func (s *Service) updatePTC(c *core.Ctx, in *struct{ EcrRepositoryPrefix, CredentialArn, CustomRoleArn string }) (any, error) {
	s.mu.Lock()
	r := s.reg(c).Rules[in.EcrRepositoryPrefix]
	s.mu.Unlock()
	if r == nil {
		return nil, ptcNotFound(c, in.EcrRepositoryPrefix)
	}
	if in.CredentialArn != "" && !secretRe.MatchString(in.CredentialArn) {
		return nil, invalid("Invalid parameter at 'credentialArn' failed to satisfy constraint: 'Member must satisfy regular expression pattern: %s'", secretRe)
	}
	if in.CustomRoleArn != "" && !roleArnRe.MatchString(in.CustomRoleArn) {
		return nil, invalid("Invalid role ARN supplied in request.")
	}
	if in.CredentialArn != "" && !s.secretExists(c, in.CredentialArn) {
		return nil, core.Errorf(400, "SecretNotFoundException", "The ARN of the secret specified in the pull through cache rule was not found. Update the pull through cache rule with a valid secret ARN and try again.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	up := upstreams[r.UpstreamUrl]
	if !ecrUpRe.MatchString(r.UpstreamUrl) && !up.auth && !strings.HasSuffix(r.UpstreamUrl, ".azurecr.io") {
		return nil, invalid("Invalid input: Please create an authenticated pull through cache rule to update the credentials")
	}
	r.CredentialArn, r.CustomRoleArn = cmp.Or(in.CredentialArn, r.CredentialArn), cmp.Or(in.CustomRoleArn, r.CustomRoleArn)
	r.Updated = now()
	return r.view(c, true), nil
}

func (s *Service) deletePTC(c *core.Ctx, in *struct{ EcrRepositoryPrefix string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g := s.reg(c)
	r := g.Rules[in.EcrRepositoryPrefix]
	if r == nil {
		return nil, ptcNotFound(c, in.EcrRepositoryPrefix)
	}
	delete(g.Rules, r.Prefix)
	return r.view(c, false), nil
}

// validatePTC: the upstream is not reachable from here, so a rule is valid when it exists.
func (s *Service) validatePTC(c *core.Ctx, in *struct{ EcrRepositoryPrefix string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c).Rules[in.EcrRepositoryPrefix]
	if r == nil {
		return nil, ptcNotFound(c, in.EcrRepositoryPrefix)
	}
	return map[string]any{"ecrRepositoryPrefix": r.Prefix, "registryId": c.Account, "upstreamRegistryUrl": r.UpstreamUrl, "isValid": true, "failure": ""}, nil
}

// ---- repository creation templates

func (t *template) view() map[string]any {
	out := map[string]any{"prefix": t.Prefix, "imageTagMutability": t.Mutability, "appliedFor": orEmpty(t.AppliedFor, []string{}), "encryptionConfiguration": t.Encryption,
		"createdAt": t.Created, "updatedAt": t.Updated}
	for k, v := range map[string]string{"description": t.Description, "repositoryPolicy": t.Policy, "lifecyclePolicy": t.Lifecycle, "customRoleArn": t.CustomRoleArn} {
		if v != "" {
			out[k] = v
		}
	}
	if len(t.Tags) > 0 {
		out["resourceTags"] = t.Tags
	}
	if len(t.Exclusions) > 0 {
		out["imageTagMutabilityExclusionFilters"] = t.Exclusions
	}
	return out
}

func templateNotFound(c *core.Ctx, prefix string) error {
	return core.Errorf(400, "TemplateNotFoundException", "A repository creation template with prefix '%s' is not found in the registry with id '%s'", prefix, c.Account)
}

var templatePrefixRe = regexp.MustCompile(`^(?:ROOT|[a-z0-9]+(?:[._-][a-z0-9]+)*(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)*)$`)

type templateInput struct {
	Prefix, Description, ImageTagMutability, RepositoryPolicy, LifecyclePolicy, CustomRoleArn string
	AppliedFor                                                                                []string
	EncryptionConfiguration                                                                   *encryption
	ResourceTags                                                                              []tag
	ImageTagMutabilityExclusionFilters                                                        []map[string]any
}

func (s *Service) createTemplate(c *core.Ctx, in *templateInput) (any, error) {
	if !templatePrefixRe.MatchString(in.Prefix) {
		return nil, invalid("Invalid parameter at 'prefix' failed to satisfy constraint: 'Member must satisfy regular expression pattern: %s'", templatePrefixRe)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	g := s.reg(c)
	if g.Templates[in.Prefix] != nil {
		return nil, core.Errorf(400, "TemplateAlreadyExistsException", "A repository creation template with prefix '%s' already exists in the registry with id '%s'", in.Prefix, c.Account)
	}
	if g.Templates == nil {
		g.Templates = map[string]*template{}
	}
	t := now()
	tp := &template{Prefix: in.Prefix, Description: in.Description, Mutability: cmp.Or(in.ImageTagMutability, "MUTABLE"), Policy: in.RepositoryPolicy, Lifecycle: in.LifecyclePolicy,
		CustomRoleArn: in.CustomRoleArn, AppliedFor: in.AppliedFor, Encryption: *cmp.Or(in.EncryptionConfiguration, &encryption{EncryptionType: "AES256"}), Tags: in.ResourceTags,
		Exclusions: in.ImageTagMutabilityExclusionFilters, Created: t, Updated: t}
	g.Templates[in.Prefix] = tp
	return map[string]any{"registryId": c.Account, "repositoryCreationTemplate": tp.view()}, nil
}

func (s *Service) updateTemplate(c *core.Ctx, in *templateInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	tp := s.reg(c).Templates[in.Prefix]
	if tp == nil {
		return nil, templateNotFound(c, in.Prefix)
	}
	tp.Description, tp.Mutability = cmp.Or(in.Description, tp.Description), cmp.Or(in.ImageTagMutability, tp.Mutability)
	tp.Policy, tp.Lifecycle, tp.CustomRoleArn = cmp.Or(in.RepositoryPolicy, tp.Policy), cmp.Or(in.LifecyclePolicy, tp.Lifecycle), cmp.Or(in.CustomRoleArn, tp.CustomRoleArn)
	if in.AppliedFor != nil {
		tp.AppliedFor = in.AppliedFor
	}
	if in.EncryptionConfiguration != nil {
		tp.Encryption = *in.EncryptionConfiguration
	}
	if in.ResourceTags != nil {
		tp.Tags = in.ResourceTags
	}
	if in.ImageTagMutabilityExclusionFilters != nil {
		tp.Exclusions = in.ImageTagMutabilityExclusionFilters
	}
	tp.Updated = now()
	return map[string]any{"registryId": c.Account, "repositoryCreationTemplate": tp.view()}, nil
}

func (s *Service) deleteTemplate(c *core.Ctx, in *struct{ Prefix string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g := s.reg(c)
	tp := g.Templates[in.Prefix]
	if tp == nil {
		return nil, templateNotFound(c, in.Prefix)
	}
	delete(g.Templates, in.Prefix)
	return map[string]any{"registryId": c.Account, "repositoryCreationTemplate": tp.view()}, nil
}

func (s *Service) describeTemplates(c *core.Ctx, in *struct {
	Prefixes   []string
	MaxResults int
	NextToken  string
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g := s.reg(c)
	all := []map[string]any{}
	for _, p := range core.SortedKeys(g.Templates) {
		if len(in.Prefixes) == 0 || slices.Contains(in.Prefixes, p) {
			all = append(all, g.Templates[p].view())
		}
	}
	page, next, err := pageOf(all, in.MaxResults, in.NextToken, 1000)
	if err != nil {
		return nil, err
	}
	out := map[string]any{"registryId": c.Account, "repositoryCreationTemplates": page}
	if next != "" {
		out["nextToken"] = next
	}
	return out, nil
}

// orEmpty is v, or the empty list given when v is nil, so the wire shows [] and not null.
func orEmpty[T any](v, empty []T) []T {
	if v == nil {
		return empty
	}
	return v
}
