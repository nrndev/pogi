package logs

import (
	"cmp"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// Acct holds what CloudWatch Logs keeps per account and region besides log groups: the storage tier,
// lookup tables and saved query definitions.
type Acct struct {
	Tier    string                       `json:"tier,omitempty"`
	TierAt  int64                        `json:"tierAt,omitempty"`
	Lookups map[string]*Lookup           `json:"lookups,omitempty"`
	QDefs   map[string]*QDef             `json:"qdefs,omitempty"`
	Tags    map[string]map[string]string `json:"tags,omitempty"` // by resource ARN, for what has no log group
	Exports map[string]*Export           `json:"exports,omitempty"`

	ResPolicies  map[string]*Policy `json:"resPolicies,omitempty"`  // name/<name> or arn/<resource>
	AcctPolicies map[string]*Policy `json:"acctPolicies,omitempty"` // <type>/<name>
	Dests        map[string]*Dest   `json:"dests,omitempty"`

	DSources   map[string]*DSource  `json:"dsources,omitempty"`
	DDests     map[string]*DDest    `json:"ddests,omitempty"`
	Deliveries map[string]*Delivery `json:"deliveries,omitempty"`
	SchedQs    map[string]*SchedQ   `json:"schedqs,omitempty"`
	Detectors  map[string]*Detector `json:"detectors,omitempty"`
}

// acct returns the caller's account data. Lock held.
func (s *Service) acct(c *core.Ctx) *Acct {
	k := c.Account + "/" + c.Region
	a := s.st.Acct[k]
	if a == nil {
		a = &Acct{}
		s.st.Acct[k] = a
	}
	// a state loaded from disk leaves out the empty maps
	a.Lookups, a.QDefs, a.Tags = orMap(a.Lookups), orMap(a.QDefs), orMap(a.Tags)
	a.ResPolicies, a.AcctPolicies, a.Dests = orMap(a.ResPolicies), orMap(a.AcctPolicies), orMap(a.Dests)
	a.DSources, a.DDests, a.Deliveries = orMap(a.DSources), orMap(a.DDests), orMap(a.Deliveries)
	a.SchedQs, a.Detectors, a.Exports = orMap(a.SchedQs), orMap(a.Detectors), orMap(a.Exports)
	return a
}

func orMap[V any](m map[string]V) map[string]V {
	if m == nil {
		return map[string]V{}
	}
	return m
}

// ---- storage tier ----

func (s *Service) putStorageTierPolicy(c *core.Ctx, in *struct{ StorageTier string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.acct(c)
	a.Tier, a.TierAt = in.StorageTier, time.Now().UnixMilli()
	return map[string]any{"storageTier": a.Tier, "lastUpdatedTime": a.TierAt}, nil
}

func (s *Service) getStorageTierPolicy(c *core.Ctx, in *struct{}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.acct(c)
	if a.Tier == "" { // never set: the account is on the standard tier
		return map[string]any{"storageTier": "STANDARD"}, nil
	}
	return map[string]any{"storageTier": a.Tier, "lastUpdatedTime": a.TierAt}, nil
}

// ---- lookup tables ----

// Lookup is a lookup table: a CSV the Insights lookup command reads.
type Lookup struct {
	Name        string            `json:"name"`
	Description string            `json:"description,omitempty"`
	Body        string            `json:"body"`
	Created     int64             `json:"created"`
	Updated     int64             `json:"updated"`
	Tags        map[string]string `json:"tags,omitempty"`
}

func lookupArn(c *core.Ctx, name string) string {
	return core.ARN("logs", c.Region, c.Account, "lookup-table:"+name)
}

// lookupName is the table name an ARN ends with (everything after "lookup-table:").
func lookupName(arn string) string {
	_, name, _ := strings.Cut(arn, "lookup-table:")
	return name
}

func (l *Lookup) fields() []string {
	head, _, _ := strings.Cut(l.Body, "\n")
	return strings.Split(strings.TrimRight(head, "\r"), ",")
}

func (l *Lookup) records() int {
	return max(0, len(strings.Split(strings.TrimRight(l.Body, "\n"), "\n"))-1)
}

func lookupNotFound(c *core.Ctx, name string) error {
	return core.Errorf(400, "ResourceNotFoundException", "Lookup table '%s' not found in account '%s'", name, c.Account)
}

func (s *Service) createLookupTable(c *core.Ctx, in *struct {
	LookupTableName, Description, TableBody, QueryId string
	Tags                                             map[string]string
}) (any, error) {
	if (in.TableBody == "") == (in.QueryId == "") {
		return nil, invalidParam("Exactly one of tableBody or queryId must be provided, but not both")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if in.QueryId != "" { // the table is the rows of a finished query
		q, err := s.query(in.QueryId)
		if err != nil {
			return nil, err
		}
		in.TableBody = q.csv()
	}
	a := s.acct(c)
	if a.Lookups[in.LookupTableName] != nil {
		return nil, core.Errorf(400, "ResourceAlreadyExistsException", "Lookup table '%s' already exists in account '%s'", in.LookupTableName, c.Account)
	}
	now := time.Now().UnixMilli()
	a.Lookups[in.LookupTableName] = &Lookup{in.LookupTableName, in.Description, in.TableBody, now, now, maps.Clone(in.Tags)}
	return map[string]any{"lookupTableArn": lookupArn(c, in.LookupTableName), "createdAt": now}, nil
}

func (s *Service) lookup(c *core.Ctx, arn string) (*Lookup, error) {
	name := lookupName(arn)
	if l := s.acct(c).Lookups[name]; l != nil {
		return l, nil
	}
	return nil, lookupNotFound(c, name)
}

func (s *Service) getLookupTable(c *core.Ctx, in *struct{ LookupTableArn string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	l, err := s.lookup(c, in.LookupTableArn)
	if err != nil {
		return nil, err
	}
	out := map[string]any{"lookupTableArn": lookupArn(c, l.Name), "lookupTableName": l.Name, "tableBody": l.Body, "sizeBytes": len(l.Body), "lastUpdatedTime": l.Updated}
	if l.Description != "" {
		out["description"] = l.Description
	}
	return out, nil
}

func (s *Service) updateLookupTable(c *core.Ctx, in *struct {
	LookupTableArn, Description, TableBody string
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	l, err := s.lookup(c, in.LookupTableArn)
	if err != nil {
		return nil, err
	}
	l.Body, l.Updated = in.TableBody, time.Now().UnixMilli()
	if in.Description != "" {
		l.Description = in.Description
	}
	return map[string]any{"lookupTableArn": lookupArn(c, l.Name), "lastUpdatedTime": l.Updated}, nil
}

func (s *Service) deleteLookupTable(c *core.Ctx, in *struct{ LookupTableArn string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	l, err := s.lookup(c, in.LookupTableArn)
	if err != nil {
		return nil, err
	}
	delete(s.acct(c).Lookups, l.Name)
	return nil, nil
}

func (s *Service) describeLookupTables(c *core.Ctx, in *struct {
	LookupTableNamePrefix, NextToken string
	MaxResults                       int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var all []map[string]any
	for _, name := range core.SortedKeys(s.acct(c).Lookups) {
		l := s.acct(c).Lookups[name]
		if !strings.HasPrefix(name, in.LookupTableNamePrefix) {
			continue
		}
		o := map[string]any{"lookupTableArn": lookupArn(c, name), "lookupTableName": name, "lastUpdatedTime": l.Updated, "sizeBytes": len(l.Body),
			"recordsCount": l.records(), "tableFields": l.fields()}
		if l.Description != "" {
			o["description"] = l.Description
		}
		all = append(all, o)
	}
	if len(all) == 0 && in.LookupTableNamePrefix != "" {
		return nil, core.Errorf(400, "ResourceNotFoundException", "No lookup tables found for accountId '%s' with prefix: '%s'", c.Account, in.LookupTableNamePrefix)
	}
	start, end, next, err := page(len(all), in.NextToken, in.MaxResults, 50)
	if err != nil {
		return nil, err
	}
	return &struct {
		LookupTables []map[string]any `json:"lookupTables"`
		NextToken    string           `json:"nextToken,omitempty"`
	}{append([]map[string]any{}, all[start:end]...), next}, nil
}

// ---- saved query definitions ----

// QDef is a saved Logs Insights query.
type QDef struct {
	ID         string           `json:"id"`
	Name       string           `json:"name"`
	Language   string           `json:"language"`
	Query      string           `json:"query"`
	Groups     []string         `json:"groups"`
	Parameters []map[string]any `json:"parameters"`
	Modified   int64            `json:"modified"`
}

func (s *Service) putQueryDefinition(c *core.Ctx, in *struct {
	Name, QueryString, QueryDefinitionId, QueryLanguage string
	LogGroupNames                                       []string
	Parameters                                          []map[string]any
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.acct(c)
	q := a.QDefs[in.QueryDefinitionId]
	switch {
	case in.QueryDefinitionId == "":
		q = &QDef{ID: core.UUID()}
		a.QDefs[q.ID] = q
	case q == nil:
		return nil, core.Errorf(400, "ResourceNotFoundException", "Query definition id is invalid.")
	}
	q.Name, q.Query, q.Language, q.Groups, q.Parameters, q.Modified = in.Name, in.QueryString, cmp.Or(in.QueryLanguage, "CWLI"), in.LogGroupNames, in.Parameters, time.Now().UnixMilli()
	return map[string]string{"queryDefinitionId": q.ID}, nil
}

func (s *Service) describeQueryDefinitions(c *core.Ctx, in *struct {
	QueryDefinitionNamePrefix, QueryLanguage, NextToken string
	MaxResults                                          int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var all []*QDef
	for _, q := range s.acct(c).QDefs {
		if strings.HasPrefix(q.Name, in.QueryDefinitionNamePrefix) && (in.QueryLanguage == "" || q.Language == in.QueryLanguage) {
			all = append(all, q)
		}
	}
	slices.SortFunc(all, func(x, y *QDef) int { return strings.Compare(x.Name+x.ID, y.Name+y.ID) })
	start, end, next, err := page(len(all), in.NextToken, in.MaxResults, 1000)
	if err != nil {
		return nil, err
	}
	out := []map[string]any{}
	for _, q := range all[start:end] {
		out = append(out, map[string]any{"queryDefinitionId": q.ID, "name": q.Name, "queryLanguage": q.Language, "queryString": q.Query,
			"lastModified": q.Modified, "logGroupNames": cmpSlice(q.Groups), "parameters": cmpParams(q.Parameters)})
	}
	res := map[string]any{"queryDefinitions": out}
	if next != "" {
		res["nextToken"] = next
	}
	return res, nil
}

func cmpSlice(l []string) []string {
	if l == nil {
		return []string{}
	}
	return l
}

func cmpParams(l []map[string]any) []map[string]any {
	if l == nil {
		return []map[string]any{}
	}
	return l
}

func (s *Service) deleteQueryDefinition(c *core.Ctx, in *struct{ QueryDefinitionId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.acct(c)
	if a.QDefs[in.QueryDefinitionId] == nil {
		return nil, queryErr("ResourceNotFoundException", "Query definition id is invalid.")
	}
	delete(a.QDefs, in.QueryDefinitionId)
	return map[string]bool{"success": true}, nil
}

// tables are the lookup tables by name, for the Insights lookup command.
func (a *Acct) tables() map[string]*Lookup { return a.Lookups }
