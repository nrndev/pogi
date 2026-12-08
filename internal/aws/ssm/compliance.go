package ssm

import (
	"regexp"
	"slices"
	"strings"

	"github.com/nrndev/pogi/internal/core"
)

// compItem is one compliance item; a resource keeps the items of each compliance type together.
type compItem struct {
	Id, Title, Status, Severity string
	Details                     map[string]string
}

type compSet struct {
	Type, ResourceType, ResourceId string
	ExecutionSummary               map[string]any
	Items                          []compItem
}

var compIDRe = regexp.MustCompile(`^(i-(\w{8}|\w{17})|mi-\w{17})$`)

func (s *Service) putComplianceItems(c *core.Ctx, in *struct {
	ResourceId, ResourceType, ComplianceType string
	ExecutionSummary                         map[string]any
	Items                                    []compItem
	ItemContentHash, UploadType              string
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if in.ResourceType != "ManagedInstance" {
		return nil, core.Errorf(400, "InvalidResourceType", "Resource type %s is not supported, example resource type are [ManagedInstance]", in.ResourceType)
	}
	if !s.running(in.ResourceId) {
		return nil, core.Errorf(400, "InvalidResourceId", "Resource id %s is not a valid managed instance id.", in.ResourceId)
	}
	s.st.Compliance[key(c.Account, c.Region, in.ResourceId+"/"+in.ComplianceType)] = &compSet{in.ComplianceType, in.ResourceType, in.ResourceId, in.ExecutionSummary, in.Items}
	return map[string]any{}, nil
}

// compSets returns the stored sets that the ResourceIds, ResourceTypes and Filters pick.
func (s *Service) compSets(c *core.Ctx, ids, types []string, filters []struct {
	Key, Type string
	Values    []string
}) ([]*compSet, error) {
	for _, t := range types {
		if t != "ManagedInstance" {
			return nil, core.Errorf(400, "InvalidResourceType", "Resource type %s is not supported, example resource type are [ManagedInstance]", t)
		}
	}
	for _, id := range ids {
		if !compIDRe.MatchString(id) {
			return nil, core.Errorf(400, "InvalidResourceId", "Resource id %s is not a valid managed instance id.", id)
		}
	}
	for _, f := range filters {
		if !slices.Contains(compKeys, f.Key) {
			return nil, core.Errorf(400, "ValidationException", "A validation exception occurred, please re-check input values.")
		}
	}
	var out []*compSet
	pre := c.Account + "/" + c.Region + "/"
	for _, k := range core.SortedKeys(s.st.Compliance) {
		cs := s.st.Compliance[k]
		if !strings.HasPrefix(k, pre) || len(ids) > 0 && !slices.Contains(ids, cs.ResourceId) {
			continue
		}
		if compMatch(cs, filters) {
			out = append(out, cs)
		}
	}
	return out, nil
}

var compKeys = []string{"ComplianceType", "Status", "Severity", "ExecutionId", "ExecutionType", "Id", "Title"}

// compMatch applies the ComplianceType filters; the other keys are accepted but do not narrow the list.
func compMatch(cs *compSet, filters []struct {
	Key, Type string
	Values    []string
}) bool {
	for _, f := range filters {
		if f.Key != "ComplianceType" {
			continue
		}
		hit := false
		for _, v := range f.Values {
			switch strings.ToUpper(strings.ReplaceAll(f.Type, "_", "")) {
			case "BEGINWITH":
				hit = hit || strings.HasPrefix(cs.Type, v)
			default:
				hit = hit || cs.Type == v
			}
		}
		if hit == strings.HasPrefix(strings.ToUpper(strings.ReplaceAll(f.Type, "_", "")), "NOT") {
			return false
		}
	}
	return true
}

func sevCounts(items []compItem, status string) map[string]any {
	n := map[string]int{}
	for _, it := range items {
		if it.Status == status {
			n[it.Severity]++
		}
	}
	return map[string]any{"CriticalCount": n["CRITICAL"], "HighCount": n["HIGH"], "MediumCount": n["MEDIUM"], "LowCount": n["LOW"], "InformationalCount": n["INFORMATIONAL"], "UnspecifiedCount": n["UNSPECIFIED"]}
}

func (s *Service) listComplianceItems(c *core.Ctx, in *struct {
	ResourceIds, ResourceTypes []string
	Filters                    []struct {
		Key, Type string
		Values    []string
	}
	NextToken  string
	MaxResults int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sets, err := s.compSets(c, in.ResourceIds, in.ResourceTypes, in.Filters)
	if err != nil {
		return nil, err
	}
	var items []any
	for _, cs := range sets {
		for _, it := range cs.Items {
			items = append(items, map[string]any{"ComplianceType": cs.Type, "ResourceType": cs.ResourceType, "ResourceId": cs.ResourceId, "Id": it.Id, "Title": it.Title,
				"Status": it.Status, "Severity": it.Severity, "ExecutionSummary": cs.ExecutionSummary, "Details": it.Details})
		}
	}
	return map[string]any{"ComplianceItems": orEmpty(items)}, nil
}

func (s *Service) listComplianceSummaries(c *core.Ctx, in *struct {
	Filters []struct {
		Key, Type string
		Values    []string
	}
	NextToken  string
	MaxResults int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sets, _ := s.compSets(c, nil, nil, in.Filters)
	var out []any
	for _, cs := range sets {
		out = append(out, map[string]any{"ComplianceType": cs.Type,
			"CompliantSummary":    map[string]any{"CompliantCount": countStatus(cs.Items, "COMPLIANT"), "SeveritySummary": sevCounts(cs.Items, "COMPLIANT")},
			"NonCompliantSummary": map[string]any{"NonCompliantCount": countStatus(cs.Items, "NON_COMPLIANT"), "SeveritySummary": sevCounts(cs.Items, "NON_COMPLIANT")}})
	}
	return map[string]any{"ComplianceSummaryItems": orEmpty(out)}, nil
}

func (s *Service) listResourceComplianceSummaries(c *core.Ctx, in *struct {
	Filters []struct {
		Key, Type string
		Values    []string
	}
	NextToken  string
	MaxResults int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sets, _ := s.compSets(c, nil, nil, in.Filters)
	var out []any
	for _, cs := range sets {
		bad := countStatus(cs.Items, "NON_COMPLIANT")
		status := "COMPLIANT"
		if bad > 0 {
			status = "NON_COMPLIANT"
		}
		out = append(out, map[string]any{"ComplianceType": cs.Type, "ResourceType": cs.ResourceType, "ResourceId": cs.ResourceId, "Status": status,
			"ExecutionSummary":    cs.ExecutionSummary,
			"CompliantSummary":    map[string]any{"CompliantCount": countStatus(cs.Items, "COMPLIANT"), "SeveritySummary": sevCounts(cs.Items, "COMPLIANT")},
			"NonCompliantSummary": map[string]any{"NonCompliantCount": bad, "SeveritySummary": sevCounts(cs.Items, "NON_COMPLIANT")}})
	}
	return map[string]any{"ResourceComplianceSummaryItems": orEmpty(out)}, nil
}

func countStatus(items []compItem, status string) int {
	n := 0
	for _, it := range items {
		if it.Status == status {
			n++
		}
	}
	return n
}
