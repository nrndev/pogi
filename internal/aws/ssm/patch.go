package ssm

import (
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// patchBaseline is a patch baseline. pogi stores and returns it but patches no instance.
type patchBaseline struct {
	Token, Sig                string // the ClientToken the baseline was made with, and a fingerprint of the request
	ID, Name, OS, Description string
	GlobalFilters             map[string]any
	ApprovalRules             map[string]any
	ApprovedPatches           []string
	ApprovedLevel             string
	ApprovedNonSecurity       bool
	RejectedPatches           []string
	RejectedAction            string
	Sources                   []any
	Created, Modified         time.Time
	Tags                      map[string]string
}

var patchOSes = map[string]string{"WINDOWS": "AWS-WindowsPredefinedPatchBaseline-OS", "AMAZON_LINUX": "AWS-AmazonLinuxDefaultPatchBaseline",
	"AMAZON_LINUX_2": "AWS-AmazonLinux2DefaultPatchBaseline", "AMAZON_LINUX_2022": "AWS-AmazonLinux2022DefaultPatchBaseline",
	"AMAZON_LINUX_2023": "AWS-AmazonLinux2023DefaultPatchBaseline", "UBUNTU": "AWS-UbuntuDefaultPatchBaseline", "REDHAT_ENTERPRISE_LINUX": "AWS-RedHatDefaultPatchBaseline",
	"SUSE": "AWS-SuseDefaultPatchBaseline", "CENTOS": "AWS-CentOSDefaultPatchBaseline", "ORACLE_LINUX": "AWS-OracleLinuxDefaultPatchBaseline",
	"DEBIAN": "AWS-DebianDefaultPatchBaseline", "MACOS": "AWS-MacOSDefaultPatchBaseline", "RASPBIAN": "AWS-RaspbianDefaultPatchBaseline",
	"ROCKY_LINUX": "AWS-RockyLinuxDefaultPatchBaseline", "ALMA_LINUX": "AWS-AlmaLinuxDefaultPatchBaseline"}

// managed is the baseline AWS provides for an operating system; it has a fixed id.
func managed(os string) *patchBaseline {
	sum := md5.Sum([]byte("pogi-patch-baseline-" + os))
	return &patchBaseline{ID: "pb-" + hex.EncodeToString(sum[:])[:17], Name: patchOSes[os], OS: os, Description: "Default Patch Baseline Provided by AWS.",
		GlobalFilters: map[string]any{"PatchFilters": []any{}}, ApprovalRules: map[string]any{"PatchRules": []any{}}, ApprovedLevel: "UNSPECIFIED", RejectedAction: "ALLOW_AS_DEPENDENCY"}
}

func noBaseline() error {
	return core.Errorf(400, "DoesNotExistException", "Patch Baseline to be retrieved does not exist.")
}

// baseline finds a baseline by id or ARN. Lock held.
func (s *Service) baseline(c *core.Ctx, id string) *patchBaseline {
	id = id[strings.LastIndex(id, "/")+1:]
	if b := s.st.PatchBL[key(c.Account, c.Region, id)]; b != nil {
		return b
	}
	for os := range patchOSes {
		if m := managed(os); m.ID == id {
			return m
		}
	}
	return nil
}

// defaultFor is the id of the default baseline for an operating system.
func (s *Service) defaultFor(c *core.Ctx, os string) string {
	if id := s.st.PatchDef[key(c.Account, c.Region, os)]; id != "" {
		return id
	}
	return managed(os).ID
}

func orList[T any](l []T) []T {
	if l == nil {
		return []T{}
	}
	return l
}

func (b *patchBaseline) identity(def bool) map[string]any {
	m := map[string]any{"BaselineId": b.ID, "BaselineName": b.Name, "OperatingSystem": b.OS, "DefaultBaseline": def}
	if b.Description != "" {
		m["BaselineDescription"] = b.Description
	}
	return m
}

func (b *patchBaseline) out() map[string]any {
	m := map[string]any{"BaselineId": b.ID, "Name": b.Name, "OperatingSystem": b.OS, "GlobalFilters": b.GlobalFilters, "ApprovalRules": b.ApprovalRules,
		"ApprovedPatches": orList(b.ApprovedPatches), "ApprovedPatchesComplianceLevel": b.ApprovedLevel, "ApprovedPatchesEnableNonSecurity": b.ApprovedNonSecurity,
		"RejectedPatches": orList(b.RejectedPatches), "RejectedPatchesAction": b.RejectedAction, "Sources": orList(b.Sources),
		"CreatedDate": core.Unix(b.Created), "ModifiedDate": core.Unix(b.Modified)}
	if b.Description != "" {
		m["Description"] = b.Description
	}
	return m
}

// normRules fills in the members AWS always shows in an approval rule.
func normRules(r map[string]any) map[string]any {
	if r == nil {
		return map[string]any{"PatchRules": []any{}}
	}
	rules, _ := r["PatchRules"].([]any)
	for _, x := range rules {
		if m, ok := x.(map[string]any); ok {
			for k, v := range map[string]any{"ComplianceLevel": "UNSPECIFIED", "EnableNonSecurity": false} {
				if _, ok := m[k]; !ok {
					m[k] = v
				}
			}
		}
	}
	return r
}

type patchIn struct {
	BaselineId, Name, OperatingSystem, Description, ApprovedPatchesComplianceLevel, RejectedPatchesAction string
	GlobalFilters, ApprovalRules                                                                          map[string]any
	ApprovedPatches, RejectedPatches                                                                      []string
	ApprovedPatchesEnableNonSecurity                                                                      bool
	Sources                                                                                               []any
	Tags                                                                                                  []tag
	Replace                                                                                               bool
	ClientToken                                                                                           string
}

func (s *Service) createPatchBaseline(c *core.Ctx, in *patchIn) (any, error) {
	if rules, _ := in.ApprovalRules["PatchRules"].([]any); len(in.ApprovedPatches) == 0 && len(rules) == 0 {
		return nil, validation("Patch Baseline attribute: Approved Patches and Approval Rule, at least one must be non empty.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sig := ""
	if in.ClientToken != "" { // a replay of the token returns the same baseline; other input is refused
		cp := *in
		cp.ClientToken = ""
		raw, _ := json.Marshal(cp)
		sig = string(raw)
		for _, k := range core.SortedKeys(s.st.PatchBL) {
			if o := s.st.PatchBL[k]; o.Token == in.ClientToken && strings.HasPrefix(k, key(c.Account, c.Region, "")) {
				if o.Sig != sig {
					return nil, core.Errorf(400, "IdempotentParameterMismatch", "")
				}
				return map[string]any{"BaselineId": o.ID}, nil
			}
		}
	}
	now := time.Now().UTC()
	b := &patchBaseline{Token: in.ClientToken, Sig: sig, ID: "pb-" + strings.ReplaceAll(core.UUID(), "-", "")[:17], Name: in.Name, OS: orDefault(in.OperatingSystem, "WINDOWS"), Description: in.Description,
		GlobalFilters: in.GlobalFilters, ApprovalRules: normRules(in.ApprovalRules), ApprovedPatches: in.ApprovedPatches, ApprovedLevel: orDefault(in.ApprovedPatchesComplianceLevel, "UNSPECIFIED"),
		ApprovedNonSecurity: in.ApprovedPatchesEnableNonSecurity, RejectedPatches: in.RejectedPatches, RejectedAction: orDefault(in.RejectedPatchesAction, "ALLOW_AS_DEPENDENCY"),
		Sources: in.Sources, Created: now, Modified: now, Tags: map[string]string{}}
	if b.GlobalFilters == nil {
		b.GlobalFilters = map[string]any{"PatchFilters": []any{}}
	}
	for _, t := range in.Tags {
		b.Tags[t.Key] = t.Value
	}
	s.st.PatchBL[key(c.Account, c.Region, b.ID)] = b
	return map[string]any{"BaselineId": b.ID}, nil
}

func (s *Service) getPatchBaseline(c *core.Ctx, in *struct{ BaselineId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b := s.baseline(c, in.BaselineId)
	if b == nil {
		return nil, noBaseline()
	}
	m := b.out()
	var groups []string
	for k, id := range s.st.PatchReg {
		if rest, ok := strings.CutPrefix(k, c.Account+"/"+c.Region+"/"); ok && id == b.ID {
			g, _, _ := strings.Cut(rest, "\x00")
			groups = append(groups, g)
		}
	}
	slices.Sort(groups)
	m["PatchGroups"] = orList(groups)
	return m, nil
}

func (s *Service) updatePatchBaseline(c *core.Ctx, in *patchIn) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b := s.st.PatchBL[key(c.Account, c.Region, in.BaselineId[strings.LastIndex(in.BaselineId, "/")+1:])]
	if b == nil {
		return nil, noBaseline()
	}
	if in.Name != "" {
		b.Name = in.Name
	}
	if in.Description != "" || in.Replace {
		b.Description = in.Description
	}
	if in.GlobalFilters != nil || in.Replace {
		b.GlobalFilters = in.GlobalFilters
		if b.GlobalFilters == nil {
			b.GlobalFilters = map[string]any{"PatchFilters": []any{}}
		}
	}
	if in.ApprovalRules != nil || in.Replace {
		b.ApprovalRules = normRules(in.ApprovalRules)
	}
	if in.ApprovedPatches != nil || in.Replace {
		b.ApprovedPatches = in.ApprovedPatches
	}
	if in.RejectedPatches != nil || in.Replace {
		b.RejectedPatches = in.RejectedPatches
	}
	if in.ApprovedPatchesComplianceLevel != "" {
		b.ApprovedLevel = in.ApprovedPatchesComplianceLevel
	}
	if in.RejectedPatchesAction != "" {
		b.RejectedAction = in.RejectedPatchesAction
	}
	if in.Sources != nil {
		b.Sources = in.Sources
	}
	b.ApprovedNonSecurity = in.ApprovedPatchesEnableNonSecurity
	b.Modified = time.Now().UTC()
	return b.out(), nil
}

func (s *Service) deletePatchBaseline(c *core.Ctx, in *struct{ BaselineId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := in.BaselineId[strings.LastIndex(in.BaselineId, "/")+1:]
	for _, k := range core.SortedKeys(s.st.PatchReg) {
		if s.st.PatchReg[k] == id && strings.HasPrefix(k, c.Account+"/"+c.Region+"/") {
			g, _, _ := strings.Cut(strings.TrimPrefix(k, c.Account+"/"+c.Region+"/"), "\x00")
			return nil, core.Errorf(400, "ResourceInUseException", "PatchBaseline to be deleted is used for Patch Group: %s", g)
		}
	}
	for _, k := range core.SortedKeys(s.st.PatchDef) {
		if s.st.PatchDef[k] == id && strings.HasPrefix(k, c.Account+"/"+c.Region+"/") {
			delete(s.st.PatchDef, k) // the operating system falls back to AWS's default
		}
	}
	delete(s.st.PatchBL, key(c.Account, c.Region, id))
	return map[string]any{"BaselineId": in.BaselineId}, nil
}

func (s *Service) describePatchBaselines(c *core.Ctx, in *struct {
	Filters []struct {
		Key    string
		Values []string
	}
	MaxResults int
	NextToken  string
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var all []*patchBaseline
	for _, k := range core.SortedKeys(s.st.PatchBL) {
		if strings.HasPrefix(k, c.Account+"/"+c.Region+"/") {
			all = append(all, s.st.PatchBL[k])
		}
	}
	for _, os := range core.SortedKeys(patchOSes) {
		all = append(all, managed(os))
	}
	var out []any
	for _, b := range all {
		ok := true
		for _, f := range in.Filters {
			switch f.Key {
			case "NAME_PREFIX":
				ok = ok && slices.ContainsFunc(f.Values, func(v string) bool { return strings.HasPrefix(b.Name, v) })
			case "OPERATING_SYSTEM":
				ok = ok && slices.Contains(f.Values, b.OS)
			case "OWNER":
				mine := b.Created.IsZero()
				ok = ok && (slices.Contains(f.Values, "All") || slices.Contains(f.Values, "AWS") == mine && slices.Contains(f.Values, "Self") != mine || slices.Contains(f.Values, "Self") && !mine)
			}
		}
		if ok {
			out = append(out, b.identity(s.defaultFor(c, b.OS) == b.ID))
		}
	}
	start, end, next, err := page(len(out), in.NextToken, in.MaxResults, 50)
	if err != nil {
		return nil, err
	}
	return map[string]any{"BaselineIdentities": orList(out[start:end]), "NextToken": next}, nil
}

func (s *Service) getDefaultPatchBaseline(c *core.Ctx, in *struct{ OperatingSystem string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	os := orDefault(in.OperatingSystem, "WINDOWS")
	id := s.defaultFor(c, os)
	if id == managed(os).ID { // an AWS-made baseline is named by its ARN
		id = c.ARN("ssm", "patchbaseline/"+id)
	}
	return map[string]any{"BaselineId": id, "OperatingSystem": os}, nil
}

func (s *Service) registerDefaultPatchBaseline(c *core.Ctx, in *struct{ BaselineId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b := s.baseline(c, in.BaselineId)
	if b == nil {
		return nil, noBaseline()
	}
	s.st.PatchDef[key(c.Account, c.Region, b.OS)] = b.ID
	return map[string]any{"BaselineId": in.BaselineId}, nil // the id as the caller wrote it: AWS-made baselines go by ARN
}

func groupKey(c *core.Ctx, group, os string) string { return key(c.Account, c.Region, group+"\x00"+os) }

func (s *Service) registerPatchBaselineForPatchGroup(c *core.Ctx, in *struct{ BaselineId, PatchGroup string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b := s.baseline(c, in.BaselineId)
	if b == nil {
		return nil, noBaseline()
	}
	s.st.PatchReg[groupKey(c, in.PatchGroup, b.OS)] = b.ID
	return map[string]any{"BaselineId": b.ID, "PatchGroup": in.PatchGroup}, nil
}

func (s *Service) deregisterPatchBaselineForPatchGroup(c *core.Ctx, in *struct{ BaselineId, PatchGroup string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b := s.baseline(c, in.BaselineId)
	if b == nil {
		return nil, noBaseline()
	}
	delete(s.st.PatchReg, groupKey(c, in.PatchGroup, b.OS))
	return map[string]any{"BaselineId": b.ID, "PatchGroup": in.PatchGroup}, nil
}

func (s *Service) getPatchBaselineForPatchGroup(c *core.Ctx, in *struct{ PatchGroup, OperatingSystem string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	os := orDefault(in.OperatingSystem, "WINDOWS")
	id := s.st.PatchReg[groupKey(c, in.PatchGroup, os)]
	if id == "" {
		id = s.defaultFor(c, os)
	}
	return map[string]any{"BaselineId": id, "PatchGroup": in.PatchGroup, "OperatingSystem": os}, nil
}

func (s *Service) describePatchGroups(c *core.Ctx, in *struct {
	Filters []struct {
		Key    string
		Values []string
	}
	MaxResults int
	NextToken  string
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []any
	for _, k := range core.SortedKeys(s.st.PatchReg) {
		if !strings.HasPrefix(k, c.Account+"/"+c.Region+"/") {
			continue
		}
		group, os, _ := strings.Cut(strings.TrimPrefix(k, c.Account+"/"+c.Region+"/"), "\x00")
		ok := true
		for _, f := range in.Filters {
			switch f.Key {
			case "NAME_PREFIX":
				ok = ok && slices.ContainsFunc(f.Values, func(v string) bool { return strings.HasPrefix(group, v) })
			case "OPERATING_SYSTEM":
				ok = ok && slices.Contains(f.Values, os)
			}
		}
		if b := s.baseline(c, s.st.PatchReg[k]); ok && b != nil {
			out = append(out, map[string]any{"PatchGroup": group, "BaselineIdentity": b.identity(s.defaultFor(c, b.OS) == b.ID)})
		}
	}
	start, end, next, err := page(len(out), in.NextToken, in.MaxResults, 50)
	if err != nil {
		return nil, err
	}
	return map[string]any{"Mappings": orList(out[start:end]), "NextToken": next}, nil
}

// The calls below answer for a fleet that pogi does not patch: no instance has patch data.

func (s *Service) describePatchGroupState(c *core.Ctx, in *struct{ PatchGroup string }) (any, error) {
	out := map[string]any{}
	for _, k := range []string{"Instances", "InstancesWithInstalledPatches", "InstancesWithInstalledOtherPatches", "InstancesWithInstalledPendingRebootPatches", "InstancesWithInstalledRejectedPatches",
		"InstancesWithMissingPatches", "InstancesWithFailedPatches", "InstancesWithNotApplicablePatches", "InstancesWithUnreportedNotApplicablePatches",
		"InstancesWithCriticalNonCompliantPatches", "InstancesWithSecurityNonCompliantPatches", "InstancesWithOtherNonCompliantPatches", "InstancesWithAvailableSecurityUpdates"} {
		out[k] = 0
	}
	return out, nil
}

func (s *Service) describeEffectivePatchesForPatchBaseline(c *core.Ctx, in *struct {
	BaselineId, NextToken string
	MaxResults            int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.baseline(c, in.BaselineId) == nil {
		return nil, noBaseline()
	}
	// ponytail: pogi has no patch catalog, so no patch is ever listed.
	return map[string]any{"EffectivePatches": []any{}}, nil
}

func (s *Service) noInstancePatchStates(c *core.Ctx, in *struct {
	PatchGroup string
	Filters    []struct{ Key string }
}) (any, error) {
	for _, f := range in.Filters {
		if !slices.Contains([]string{"InstalledCount", "InstalledOtherCount", "InstalledPendingRebootCount", "InstalledRejectedCount", "MissingCount", "FailedCount", "UnreportedNotApplicableCount", "NotApplicableCount"}, f.Key) {
			return nil, validation("Unknown Filter Key: %s", f.Key)
		}
	}
	return map[string]any{"InstancePatchStates": []any{}}, nil
}

func (s *Service) describeInstancePatches(c *core.Ctx, in *struct {
	InstanceId string
	Filters    []struct {
		Key    string
		Values []string
	}
}) (any, error) {
	for _, f := range in.Filters {
		if !slices.Contains([]string{"Classification", "KBId", "Severity", "State"}, f.Key) {
			return nil, validation("Unknown Filter Key: %s", f.Key)
		}
		if len(f.Values) != 1 {
			return nil, validation("Invalid filter value size. A filter can only contain one value.")
		}
	}
	return map[string]any{"Patches": []any{}}, nil
}

func (s *Service) describeAvailablePatches(c *core.Ctx, in *struct{ NextToken string }) (any, error) {
	return map[string]any{"Patches": []any{}}, nil
}

func (s *Service) getDeployablePatchSnapshotForInstance(c *core.Ctx, in *struct{ InstanceId, SnapshotId string }) (any, error) {
	return nil, core.Errorf(400, "AccessDeniedException", "Instance Id %s doesn't match the credentials", in.InstanceId)
}

// patchProps is what DescribePatchProperties answers; pogi knows the classifications of Amazon Linux 2 only.
var patchProps = map[string][]string{"AMAZON_LINUX_2/CLASSIFICATION": {"Bugfix", "Enhancement", "Newpackage", "Recommended", "Security"}}

func (s *Service) describePatchProperties(c *core.Ctx, in *struct{ OperatingSystem, Property string }) (any, error) {
	out := []any{}
	for _, n := range patchProps[in.OperatingSystem+"/"+in.Property] {
		out = append(out, map[string]any{"Name": n})
	}
	return map[string]any{"Properties": out}, nil
}
