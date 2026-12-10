package iot

import (
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

func (s *Service) docRoutes4() map[string]op {
	return map[string]op{
		"GET /indexing/config":                {"GetIndexingConfiguration", s.getIndexing},
		"POST /indexing/config":               {"UpdateIndexingConfiguration", s.updateIndexing},
		"GET /indices/{name}":                 {"DescribeIndex", s.describeIndex},
		"GET /indices":                        {"ListIndices", s.listIndices},
		"PUT /fleet-metric/{name}":            {"CreateFleetMetric", s.createFleetMetric},
		"GET /fleet-metric/{name}":            {"DescribeFleetMetric", s.describeFleetMetric},
		"PATCH /fleet-metric/{name}":          {"UpdateFleetMetric", s.updateFleetMetric},
		"DELETE /fleet-metric/{name}":         {"DeleteFleetMetric", s.deleteFleetMetric},
		"GET /fleet-metrics":                  {"ListFleetMetrics", s.listFleetMetrics},
		"POST /dynamic-thing-groups/{name}":   {"CreateDynamicThingGroup", s.createDynamicGroup},
		"DELETE /dynamic-thing-groups/{name}": {"DeleteDynamicThingGroup", s.deleteGroup},
	}
}

// ---- fleet indexing ----
// ponytail: the index is a switch only. pogi keeps no search index, so the search and statistics calls are not
// there, and a dynamic thing group keeps its query without filling itself.

const indexingDoc = "account"

func thingIndexing(d *Doc) obj {
	out := obj{"thingIndexingMode": "OFF", "thingConnectivityIndexingMode": "OFF", "deviceDefenderIndexingMode": "OFF", "namedShadowIndexingMode": "OFF"}
	if d != nil {
		maps.Copy(out, d.F["thing"].(obj))
	}
	return out
}

func (s *Service) indexingOn(c *core.Ctx, index string) bool {
	d := s.doc(c, "indexcfg", indexingDoc)
	if index == "AWS_ThingGroups" {
		if d == nil {
			return false
		}
		g, _ := d.F["group"].(obj)
		return g["thingGroupIndexingMode"] == "ON"
	}
	return thingIndexing(d)["thingIndexingMode"] != "OFF"
}

func (s *Service) getIndexing(c *core.Ctx, r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.doc(c, "indexcfg", indexingDoc)
	group := obj{"thingGroupIndexingMode": "OFF"}
	if d != nil {
		maps.Copy(group, d.F["group"].(obj))
	}
	return obj{"thingIndexingConfiguration": thingIndexing(d), "thingGroupIndexingConfiguration": group}, nil
}

func (s *Service) updateIndexing(c *core.Ctx, r *http.Request) (any, error) {
	in, err := fields(r)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.doc(c, "indexcfg", indexingDoc)
	if d == nil {
		d = s.newDoc(c, "indexcfg", "indexcfg", indexingDoc, obj{"thing": obj{}, "group": obj{}})
	}
	// a value that is not an object (an unfilled template in a teardown) changes nothing
	if t, ok := in["thingIndexingConfiguration"].(obj); ok {
		merged := thingIndexing(d)
		maps.Copy(merged, t)
		if f, _ := t["filter"].(obj); f["namedShadowNames"] != nil && merged["namedShadowIndexingMode"] != "ON" {
			return nil, invalid("NamedShadowIndexingMode must be turned ON for providing the Filter for NamedShadowNames")
		}
		d.F["thing"] = merged
	}
	if g, ok := in["thingGroupIndexingConfiguration"].(obj); ok {
		d.F["group"] = g
	}
	return nil, nil
}

func (s *Service) describeIndex(c *core.Ctx, r *http.Request) (any, error) {
	name := r.PathValue("name")
	if name != "AWS_Things" && name != "AWS_ThingGroups" {
		return nil, invalid("Unrecognized indexName %s", name)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.indexingOn(c, name) {
		return nil, notFound("Index %s does not exist", name)
	}
	return obj{"indexName": name, "indexStatus": "ACTIVE", "schema": "MQTT5"}, nil
}

func (s *Service) listIndices(c *core.Ctx, r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	names := []string{}
	for _, n := range []string{"AWS_Things", "AWS_ThingGroups"} {
		if s.indexingOn(c, n) {
			names = append(names, n)
		}
	}
	return obj{"indexNames": names, "nextToken": nil}, nil
}

// ---- fleet metrics ----

// fieldType is the data type of a field of the index.
func fieldType(f string) string {
	switch {
	case f == "registry.version":
		return "Number"
	case f == "connectivity.connected":
		return "Boolean"
	}
	return "String"
}

func (s *Service) createFleetMetric(c *core.Ctx, r *http.Request) (any, error) {
	in, err := fields(r)
	if err != nil {
		return nil, err
	}
	name := r.PathValue("name")
	index := str(in, "indexName")
	if index == "" {
		index = "AWS_Things"
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.indexingOn(c, index) {
		return nil, notFound("Index %s does not exist. Please enable index by calling UpdateIndexingConfiguration", index)
	}
	agg, _ := in["aggregationType"].(obj)
	if n := str(agg, "name"); (n == "Percentiles" || n == "Statistics") && fieldType(str(in, "aggregationField")) != "Number" {
		return nil, invalid("Invalid dataType %s for field %s. Only Number dataType is allowed for %s aggregation", fieldType(str(in, "aggregationField")), str(in, "aggregationField"), n)
	}
	f := sub(in, "queryString", "aggregationType", "period", "aggregationField", "description", "queryVersion", "unit")
	f["indexName"] = index
	if f["queryVersion"] == nil {
		f["queryVersion"] = "2017-09-30"
	}
	if d := s.doc(c, "fleetmetric", name); d != nil {
		if !same(d.F, f) {
			return nil, exists("Fleet Metric %s already exists in current account with different properties", name)
		}
		return obj{"metricName": name, "metricArn": d.Arn}, nil
	}
	d := s.newDoc(c, "fleetmetric", "fleetmetric", name, f)
	s.tag(d.Arn, tagsOf(in))
	return obj{"metricName": name, "metricArn": d.Arn}, nil
}

func (s *Service) fleetMetric(c *core.Ctx, name string) (*Doc, error) {
	if d := s.doc(c, "fleetmetric", name); d != nil {
		return d, nil
	}
	return nil, notFound("An error occurred (ResourceNotFoundException) when calling the DescribeFleetMetric operation: FleetMetric %s:%s not found.", c.Account, name)
}

func (s *Service) describeFleetMetric(c *core.Ctx, r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.fleetMetric(c, r.PathValue("name"))
	if err != nil {
		return nil, err
	}
	out := maps.Clone(d.F)
	out["metricName"], out["metricArn"], out["version"], out["creationDate"], out["lastModifiedDate"] = d.Name, d.Arn, d.Version, d.Created, d.Modified
	return out, nil
}

func (s *Service) updateFleetMetric(c *core.Ctx, r *http.Request) (any, error) {
	in, err := fields(r)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.fleetMetric(c, r.PathValue("name"))
	if err != nil {
		return nil, err
	}
	maps.Copy(d.F, sub(in, "queryString", "aggregationType", "period", "aggregationField", "description", "queryVersion", "unit"))
	d.Version++
	d.Modified = core.Time(time.Now())
	return nil, nil
}

func (s *Service) deleteFleetMetric(c *core.Ctx, r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if d := s.doc(c, "fleetmetric", r.PathValue("name")); d != nil {
		if v := r.URL.Query().Get("expectedVersion"); v != "" && v != itoa(d.Version) {
			return nil, core.Errorf(409, "VersionConflictException", "The version for fleet metric %s does not match the expected version.", d.Name)
		}
		s.drop(c, "fleetmetric", d.Name)
	}
	return nil, nil
}

func (s *Service) listFleetMetrics(c *core.Ctx, r *http.Request) (any, error) {
	q := r.URL.Query()
	s.mu.Lock()
	all := []obj{}
	for _, d := range s.docs(c, "fleetmetric") {
		all = append(all, obj{"metricName": d.Name, "metricArn": d.Arn})
	}
	s.mu.Unlock()
	items, next, err := pageAt(all, q.Get("nextToken"), q.Get("maxResults"))
	if err != nil {
		return nil, err
	}
	return obj{"fleetMetrics": items, "nextToken": next}, nil
}

// ---- dynamic thing groups ----

func (s *Service) createDynamicGroup(c *core.Ctx, r *http.Request) (any, error) {
	in, err := fields(r)
	if err != nil {
		return nil, err
	}
	index := str(in, "indexName")
	if index == "" {
		index = "AWS_Things"
	}
	s.mu.Lock()
	on := s.indexingOn(c, index)
	s.mu.Unlock()
	if !on {
		return nil, notFound("AWS IoT Fleet Indexing is not enabled. Please enable index by calling UpdateIndexingConfiguration.")
	}
	if !slices.Contains([]string{"AWS_Things"}, index) || strings.TrimSpace(str(in, "queryString")) == "" {
		return nil, invalid("A dynamic thing group needs an indexName of AWS_Things and a queryString.")
	}
	return s.createGroup(c, r)
}
