package ssm

import (
	"strconv"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// dataSync is a resource data sync. pogi keeps its settings but copies no data.
type dataSync struct {
	Name, Type        string
	Source            map[string]any
	S3Destination     map[string]any
	Created, Modified time.Time
}

// normSrc fills the booleans that AWS always shows in a sync source.
func normSrc(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	for _, k := range []string{"IncludeFutureRegions", "EnableAllOpsDataSources"} {
		if _, ok := m[k]; !ok {
			m[k] = false
		}
	}
	return m
}

func syncNotFound(name, typ string, msg bool) error {
	e := core.Errorf(400, "ResourceDataSyncNotFoundException", "")
	extra := map[string]any{"SyncName": name}
	if msg {
		e = core.Errorf(400, "ResourceDataSyncNotFoundException", "ResourceDataSync with name %s synctype %s does not exists", name, typ)
		extra["SyncType"] = typ
	}
	return &core.ErrorWith{E: e, Extra: extra}
}

func (s *Service) createResourceDataSync(c *core.Ctx, in *struct {
	SyncName, SyncType string
	SyncSource         map[string]any
	S3Destination      map[string]any
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := key(c.Account, c.Region, in.SyncName)
	if s.st.Syncs[k] != nil {
		return nil, &core.ErrorWith{E: core.Errorf(400, "ResourceDataSyncAlreadyExistsException", ""), Extra: map[string]any{"SyncName": in.SyncName}}
	}
	if in.SyncType == "" {
		in.SyncType = "SyncToDestination"
	}
	now := time.Now().UTC()
	s.st.Syncs[k] = &dataSync{Name: in.SyncName, Type: in.SyncType, Source: normSrc(in.SyncSource), S3Destination: in.S3Destination, Created: now, Modified: now}
	return map[string]any{}, nil
}

func (s *Service) updateResourceDataSync(c *core.Ctx, in *struct {
	SyncName, SyncType string
	SyncSource         map[string]any
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.st.Syncs[key(c.Account, c.Region, in.SyncName)]
	if d == nil || d.Type != in.SyncType {
		return nil, syncNotFound(in.SyncName, in.SyncType, true)
	}
	d.Source, d.Modified = normSrc(in.SyncSource), time.Now().UTC()
	return map[string]any{}, nil
}

func (s *Service) deleteResourceDataSync(c *core.Ctx, in *struct{ SyncName, SyncType string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if in.SyncType == "" {
		in.SyncType = "SyncToDestination"
	}
	k := key(c.Account, c.Region, in.SyncName)
	if d := s.st.Syncs[k]; d == nil || d.Type != in.SyncType {
		return nil, syncNotFound(in.SyncName, in.SyncType, true)
	}
	delete(s.st.Syncs, k)
	return map[string]any{}, nil
}

func (s *Service) listResourceDataSync(c *core.Ctx, in *struct {
	SyncType, NextToken string
	MaxResults          int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []any
	for _, k := range core.SortedKeys(s.st.Syncs) {
		d := s.st.Syncs[k]
		if !strings.HasPrefix(k, c.Account+"/"+c.Region+"/") || in.SyncType != "" && d.Type != in.SyncType {
			continue
		}
		it := map[string]any{"SyncName": d.Name, "SyncType": d.Type, "SyncCreatedTime": core.Unix(d.Created), "SyncLastModifiedTime": core.Unix(d.Modified)}
		if d.Source != nil {
			it["SyncSource"] = d.Source
		}
		if d.S3Destination != nil {
			it["S3Destination"] = d.S3Destination
		}
		out = append(out, it)
	}
	return map[string]any{"ResourceDataSyncItems": orEmpty(out)}, nil
}

// syncExists answers the ResourceDataSyncNotFoundException that the ops summary calls give for an unknown SyncName.
func (s *Service) syncExists(c *core.Ctx, name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if name != "" && s.st.Syncs[key(c.Account, c.Region, name)] == nil {
		return syncNotFound(name, "", false)
	}
	return nil
}

type sumFilter struct {
	Key, Type string
	Values    []string
}

// opsFilters turns summary filters on AWS:OpsItem attributes into the filters DescribeOpsItems uses.
func opsFilters(in []sumFilter) []opsFilter {
	var out []opsFilter
	for _, f := range in {
		if k, ok := strings.CutPrefix(f.Key, "AWS:OpsItem."); ok {
			out = append(out, opsFilter{Key: k, Operator: "Equal", Values: f.Values})
		}
	}
	return out
}

// getOpsSummary answers the aggregators on OpsItems: a count of the items for each value of an attribute.
// Other types have no data in pogi.
func (s *Service) getOpsSummary(c *core.Ctx, in *struct {
	SyncName    string
	Filters     []sumFilter
	Aggregators []struct {
		AggregatorType, TypeName, AttributeName string
		Filters                                 []sumFilter
	}
}) (any, error) {
	for _, f := range in.Filters {
		if !strings.Contains(f.Key, ".") {
			return nil, core.Errorf(400, "InvalidFilter", "Invalid filter key %s. The key format must be TypeName.AttributeName, such as AWS:Application.Name.", f.Key)
		}
	}
	if err := s.syncExists(c, in.SyncName); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	entities := []any{}
	for _, a := range in.Aggregators {
		if a.TypeName != "AWS:OpsItem" {
			continue
		}
		fs := append(opsFilters(in.Filters), opsFilters(a.Filters)...)
		counts := map[string]int{}
		for _, o := range s.st.OpsItems {
			if o.Account == c.Account && o.Region == c.Region && o.matches(fs) {
				counts[o.field(a.AttributeName)]++
			}
		}
		rows := []any{}
		for _, v := range core.SortedKeys(counts) {
			rows = append(rows, map[string]string{"Count": strconv.Itoa(counts[v]), a.AttributeName: v})
		}
		entities = append(entities, map[string]any{"Data": map[string]any{"AWS:OpsItem": map[string]any{"Content": rows}}})
	}
	return map[string]any{"Entities": entities}, nil
}

// The integrated experience (nodes across accounts) is never switched on in pogi.
func (s *Service) nodesNeedSetup(c *core.Ctx, name string) error {
	if name == "" {
		return core.Errorf(400, "UnsupportedOperationException", "This is an unsupported operation for this account. You must first enable the Systems Manager integrated experience in your account.")
	}
	return s.syncExists(c, name)
}

func (s *Service) listNodes(c *core.Ctx, in *struct{ SyncName string }) (any, error) {
	return map[string]any{"Nodes": []any{}}, s.nodesNeedSetup(c, in.SyncName)
}

func (s *Service) listNodesSummary(c *core.Ctx, in *struct{ SyncName string }) (any, error) {
	return map[string]any{"Summary": []any{}}, s.nodesNeedSetup(c, in.SyncName)
}
