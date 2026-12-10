package ssm

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// Inventory: custom inventory types and the items put on managed instances. The AWS-defined types
// (inventory_schemas.go) are known by name and attribute; pogi collects no data for them.

// invType is a custom inventory type, defined by the first PutInventory that names it.
type invType struct {
	Version string   `json:"version"`
	Attrs   []string `json:"attrs"`
}

// invItem is the items of one type on one instance.
type invItem struct {
	Version string              `json:"version"`
	Time    string              `json:"time"`
	Hash    string              `json:"hash,omitempty"`
	Content []map[string]string `json:"content"`
}

// invDeletion is one DeleteInventory call.
type invDeletion struct {
	ID, Type string
	Started  time.Time
	Count    int
}

var customInvRe = regexp.MustCompile(`^(Custom:)([a-zA-Z0-9]{3,93})$`)

const invRule = "Type name is case sensitive, such as AWS:APpLICation is invalid; Type name must start with either AWS: or Custom:;  Custom inventory type name must satisfy regular expression pattern: ^(Custom:)([a-zA-Z0-9]{3,93})$"

// awsAttrs are the attributes of an AWS-defined inventory type, nil when AWS defines no such type.
func awsAttrs(name string) []string {
	for _, t := range awsInventory {
		if t.Type == name {
			var out []string
			for _, a := range strings.Split(t.Attrs, ",") {
				out = append(out, strings.TrimSuffix(a, ":N"))
			}
			return out
		}
	}
	return nil
}

// invTypeKnown says whether a type name is one pogi can tell about: an AWS one, or a custom one with a valid name.
func invTypeKnown(name string) bool { return awsAttrs(name) != nil || customInvRe.MatchString(name) }

func (s *Service) invAttrs(c *core.Ctx, name string) ([]string, bool) {
	if a := awsAttrs(name); a != nil {
		return a, true
	}
	if t := s.st.InvTypes[key(c.Account, c.Region, name)]; t != nil {
		return t.Attrs, true
	}
	return nil, false
}

func (s *Service) invLookup(c *core.Ctx, filters []inventoryFilter, aggregator bool) error {
	for _, f := range filters {
		if aggregator && f.Key == "TypeName" { // a group may count the nodes that have a type
			continue
		}
		typ, attr, ok := strings.Cut(f.Key, ".")
		if !ok {
			return core.Errorf(400, "InvalidFilter", "Invalid filter key %s. The key format must be TypeName.AttributeName, such as AWS:Application.Name.", f.Key)
		}
		if !invTypeKnown(typ) {
			return core.Errorf(400, "InvalidTypeNameException", "Type name [%s] of filter key [%s] is invalid.%s", typ, f.Key, invRule)
		}
		if attrs, ok := s.invAttrs(c, typ); ok && !slices.Contains(attrs, attr) {
			return core.Errorf(400, "InvalidFilter", "Attribute name '%s' is not defined for the given type", attr)
		}
		if f.Type == "Exists" && !aggregator {
			return core.Errorf(400, "InvalidFilter", "Exists operator can only be used in Aggregator filters.")
		}
	}
	return nil
}

type inventoryFilter struct {
	Key, Type string
	Values    []string
}

type inventoryGroup struct {
	Name    string
	Filters []inventoryFilter
}

type inventoryAggregator struct {
	Expression  string
	Aggregators []inventoryAggregator
	Groups      []inventoryGroup
}

func (s *Service) getInventory(c *core.Ctx, in *struct {
	Filters          []inventoryFilter
	Aggregators      []inventoryAggregator
	ResultAttributes []struct{ TypeName string }
	NextToken        string
	MaxResults       int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.invLookup(c, in.Filters, false); err != nil {
		return nil, err
	}
	for _, r := range in.ResultAttributes {
		if r.TypeName != "AWS:InstanceInformation" && r.TypeName != "AWS:PatchSummary" {
			return nil, core.Errorf(400, "InvalidResultAttributeException", "Result type name %s is not supported. Supported type names are: AWS:InstanceInformation, AWS:PatchSummary. Default result type name is AWS:InstanceInformation.", r.TypeName)
		}
	}
	if len(in.Aggregators) > 1 {
		multi := false
		for _, a := range in.Aggregators {
			multi = multi || len(a.Groups) > 0 || len(a.Aggregators) > 0
		}
		if multi {
			return nil, core.Errorf(400, "InvalidInventoryGroupException", "Groups, Filters, SubAggregators, AttributeNames and Expressions can't be used together in multiple Aggregators.")
		}
		return nil, core.Errorf(400, "InvalidAggregatorException", "One and only one top level count aggregator is supported.")
	}
	data := map[string]any{}
	for _, a := range in.Aggregators {
		if a.Expression != "" {
			typ, attr, ok := strings.Cut(a.Expression, ".")
			if !ok {
				return nil, core.Errorf(400, "InvalidAggregatorException", "Invalid aggregator expression: %s.", a.Expression)
			}
			if !invTypeKnown(typ) {
				return nil, core.Errorf(400, "InvalidTypeNameException", "Inventory type name [%s] is invalid. %s", typ, invRule)
			}
			if typ == "AWS:InstanceInformation" && attr == "InstanceStatus" {
				return nil, core.Errorf(400, "InvalidAggregatorException", "Attribute %s of type %s does not support count aggregator.", attr, typ)
			}
			data[typ] = map[string]any{"Content": []any{}}
		}
		for _, g := range a.Groups {
			if err := s.invLookup(c, g.Filters, true); err != nil {
				return nil, err
			}
			data[g.Name] = map[string]any{"Content": []map[string]string{{"notMatchingCount": "0"}, {"matchingCount": "0"}}}
		}
	}
	if len(data) > 0 { // pogi collects no inventory, so every count is zero
		return map[string]any{"Entities": []any{map[string]any{"Data": data}}}, nil
	}
	var ents []map[string]any
	for _, id := range core.SortedKeys(s.st.Inventory) {
		inst := s.st.Inventory[id]
		if !strings.HasPrefix(id, c.Account+"/"+c.Region+"/") {
			continue
		}
		ent := map[string]any{"Id": strings.TrimPrefix(id, c.Account+"/"+c.Region+"/"), "Data": map[string]any{}}
		for _, typ := range core.SortedKeys(inst) {
			it := inst[typ]
			ent["Data"].(map[string]any)[typ] = map[string]any{"TypeName": typ, "SchemaVersion": it.Version, "CaptureTime": it.Time, "Content": it.Content}
		}
		ents = append(ents, ent)
	}
	return map[string]any{"Entities": orEmpty(ents)}, nil
}

func (s *Service) getInventorySchema(c *core.Ctx, in *struct {
	TypeName, NextToken string
	MaxResults          int
	Aggregator          bool
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []map[string]any
	add := func(name, version string, attrs []string, nums map[string]bool) {
		if in.TypeName != "" && in.TypeName != name {
			return
		}
		as := make([]map[string]string, 0, len(attrs))
		for _, a := range attrs {
			t := "STRING"
			if nums[a] {
				t = "NUMBER"
			}
			as = append(as, map[string]string{"Name": a, "DataType": t})
		}
		out = append(out, map[string]any{"TypeName": name, "Version": version, "Attributes": as})
	}
	for _, t := range awsInventory {
		nums := map[string]bool{}
		for _, a := range strings.Split(t.Attrs, ",") {
			if n, isNum := strings.CutSuffix(a, ":N"); isNum {
				nums[n] = true
			}
		}
		add(t.Type, t.Version, awsAttrs(t.Type), nums)
	}
	for _, k := range core.SortedKeys(s.st.InvTypes) {
		if rest, ok := strings.CutPrefix(k, c.Account+"/"+c.Region+"/"); ok {
			add(rest, s.st.InvTypes[k].Version, s.st.InvTypes[k].Attrs, nil)
		}
	}
	if in.TypeName != "" && len(out) == 0 && !customInvRe.MatchString(in.TypeName) {
		return nil, core.Errorf(400, "InvalidTypeNameException", "Inventory type name [%s] is invalid. %s", in.TypeName, invRule)
	}
	a, b, next, err := page(len(out), in.NextToken, in.MaxResults, 50)
	if err != nil {
		return nil, err
	}
	res := map[string]any{"Schemas": orEmpty(out[a:b])}
	if next != "" {
		res["NextToken"] = next
	}
	return res, nil
}

func (s *Service) putInventory(c *core.Ctx, in *struct {
	InstanceId string
	Items      []struct {
		TypeName, SchemaVersion, CaptureTime, ContentHash string
		Content                                           []map[string]string
	}
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.running(in.InstanceId) { // only an instance that Systems Manager manages takes inventory
		return nil, core.Errorf(400, "InvalidInstanceId", "")
	}
	for _, it := range in.Items {
		if !strings.HasPrefix(it.TypeName, "Custom:") && awsAttrs(it.TypeName) == nil {
			return nil, core.Errorf(400, "ItemContentMismatchException", "The inventory item has invalid content: %s is not a known inventory type.", it.TypeName)
		}
		if strings.HasPrefix(it.TypeName, "Custom:") && !customInvRe.MatchString(it.TypeName) {
			return nil, core.Errorf(400, "InvalidTypeNameException", "Inventory type name [%s] is invalid. %s", it.TypeName, invRule)
		}
	}
	for _, it := range in.Items {
		if strings.HasPrefix(it.TypeName, "Custom:") {
			k := key(c.Account, c.Region, it.TypeName)
			t := s.st.InvTypes[k]
			if t == nil {
				t = &invType{Version: it.SchemaVersion}
				s.st.InvTypes[k] = t
			}
			for _, row := range it.Content {
				for a := range row {
					if !slices.Contains(t.Attrs, a) {
						t.Attrs = append(t.Attrs, a)
					}
				}
			}
		}
		ik := key(c.Account, c.Region, in.InstanceId)
		if s.st.Inventory[ik] == nil {
			s.st.Inventory[ik] = map[string]*invItem{}
		}
		s.st.Inventory[ik][it.TypeName] = &invItem{Version: it.SchemaVersion, Time: it.CaptureTime, Hash: it.ContentHash, Content: it.Content}
	}
	return map[string]any{}, nil
}

func (s *Service) listInventoryEntries(c *core.Ctx, in *struct {
	InstanceId, TypeName, NextToken string
	Filters                         []inventoryFilter
	MaxResults                      int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !invTypeKnown(in.TypeName) {
		return nil, core.Errorf(400, "InvalidTypeNameException", "Inventory type name [%s] is invalid. %s", in.TypeName, invRule)
	}
	if _, ok := s.invAttrs(c, in.TypeName); !ok {
		return nil, core.Errorf(400, "InvalidTypeNameException", "Inventory type name %s is not defined.", in.TypeName)
	}
	out := map[string]any{"TypeName": in.TypeName, "InstanceId": in.InstanceId, "Entries": []any{}}
	if it := s.st.Inventory[key(c.Account, c.Region, in.InstanceId)][in.TypeName]; it != nil {
		var rows []map[string]string
		for _, row := range it.Content {
			ok := true
			for _, f := range in.Filters {
				v, has := row[f.Key]
				switch f.Type {
				case "Equal":
					ok = ok && slices.Contains(f.Values, v)
				case "NotEqual":
					ok = ok && !slices.Contains(f.Values, v)
				case "BeginWith":
					ok = ok && slices.ContainsFunc(f.Values, func(p string) bool { return strings.HasPrefix(v, p) })
				case "Exists":
					ok = ok && has
				}
			}
			if ok {
				rows = append(rows, row)
			}
		}
		a, b, next, err := page(len(rows), in.NextToken, in.MaxResults, 50)
		if err != nil {
			return nil, err
		}
		out["Entries"], out["SchemaVersion"], out["CaptureTime"] = rows[a:b], it.Version, it.Time
		if next != "" {
			out["NextToken"] = next
		}
	}
	return out, nil
}

func (s *Service) deleteInventory(c *core.Ctx, in *struct {
	TypeName, SchemaDeleteOption, ClientToken string
	DryRun                                    bool
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := key(c.Account, c.Region, in.TypeName)
	if strings.HasPrefix(in.TypeName, "AWS:") {
		return nil, core.Errorf(400, "InvalidTypeNameException", "Deleting predefined type names is not allowed.")
	}
	if !customInvRe.MatchString(in.TypeName) {
		return nil, core.Errorf(400, "InvalidTypeNameException", "TypeName %s is not a valid type", in.TypeName)
	}
	t := s.st.InvTypes[k]
	if t == nil {
		return nil, core.Errorf(400, "InvalidTypeNameException", "The given TypeName %s is either deleted or doesn't exist", in.TypeName)
	}
	count := 0
	for ik, items := range s.st.Inventory {
		if strings.HasPrefix(ik, c.Account+"/"+c.Region+"/") && items[in.TypeName] != nil {
			count++
			if !in.DryRun {
				delete(items, in.TypeName)
			}
		}
	}
	id := orDefault(in.ClientToken, core.UUID())
	if !in.DryRun {
		if in.SchemaDeleteOption == "DeleteSchema" {
			delete(s.st.InvTypes, k)
		}
		s.st.InvDeletions[key(c.Account, c.Region, id)] = &invDeletion{ID: id, Type: in.TypeName, Started: time.Now().UTC(), Count: count}
	}
	return map[string]any{"DeletionId": id, "TypeName": in.TypeName, "DeletionSummary": map[string]any{"TotalCount": count, "RemainingCount": 0,
		"SummaryItems": []map[string]any{{"Version": t.Version, "Count": count, "RemainingCount": 0}}}}, nil
}

func (s *Service) describeInventoryDeletions(c *core.Ctx, in *struct {
	DeletionId, NextToken string
	MaxResults            int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	start := 0
	if in.NextToken != "" {
		n, err := strconv.Atoi(in.NextToken)
		if err != nil || n < 0 {
			return nil, core.Errorf(400, "InvalidNextToken", "")
		}
		start = n
	}
	var all []map[string]any
	for _, k := range core.SortedKeys(s.st.InvDeletions) {
		d := s.st.InvDeletions[k]
		if !strings.HasPrefix(k, c.Account+"/"+c.Region+"/") || in.DeletionId != "" && d.ID != in.DeletionId {
			continue
		}
		all = append(all, map[string]any{"DeletionId": d.ID, "TypeName": d.Type, "DeletionStartTime": core.Time(d.Started), "LastStatus": "Complete",
			"LastStatusMessage": "Deletion is complete", "LastStatusUpdateTime": core.Time(d.Started),
			"DeletionSummary": map[string]any{"TotalCount": d.Count, "RemainingCount": 0}})
	}
	a, b, next, err := page(len(all), strconv.Itoa(start), in.MaxResults, 50)
	if err != nil {
		return nil, err
	}
	res := map[string]any{"InventoryDeletions": orEmpty(all[a:b])}
	if next != "" {
		res["NextToken"] = next
	}
	return res, nil
}
