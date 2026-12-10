package generic

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Search looks through the resources pogi keeps for one type. A property is a member of the type's search
// record, or Tags.<key>, HyperParameters.<name> or Metrics.<name>.

var smSearchTypes = map[string]string{"ExperimentTrialComponent": "TrialComponent"}

func smProp(rec map[string]any, r *Resource, name string) (any, bool) {
	if k, ok := strings.CutPrefix(name, "Tags."); ok {
		v, has := r.Tags[k]
		return v, has
	}
	for _, p := range []string{"HyperParameters.", "Metrics."} {
		if k, ok := strings.CutPrefix(name, p); ok {
			if m := aiAmap(rec[strings.TrimSuffix(p, ".")]); m != nil {
				v, has := m[k]
				return v, has
			}
			return nil, false
		}
	}
	v, ok := rec[name]
	return v, ok
}

func smKnown(rec map[string]any, shapeNames []string, name string) bool {
	for _, p := range []string{"Tags.", "HyperParameters.", "Metrics."} {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	for _, n := range shapeNames {
		if n == name {
			return true
		}
	}
	return false
}

func smCompare(c *Call, name, op, want string, got any, isTime bool) (bool, error) {
	if isTime {
		w, err := time.Parse(time.RFC3339Nano, want)
		if err != nil {
			return false, c.Err("ValidationException", "%s cannot be parsed into a Date value.", name)
		}
		g, _ := time.Parse(time.RFC3339Nano, str(got))
		switch op {
		case "Equals":
			return g.Equal(w), nil
		case "NotEquals":
			return !g.Equal(w), nil
		case "LessThan":
			return g.Before(w), nil
		case "LessThanOrEqualTo":
			return !g.After(w), nil
		case "GreaterThan":
			return g.After(w), nil
		case "GreaterThanOrEqualTo":
			return !g.Before(w), nil
		}
		return false, c.Err("ValidationException", "Operation %s is unsupported for %s property of type DATETIME. Supported Operations are [Equals, NotEquals, LessThan, LessThanOrEqualTo, GreaterThan, GreaterThanOrEqualTo, Exists, NotExists].", op, name)
	}
	gs := fmt.Sprint(got)
	gf, gerr := strconv.ParseFloat(gs, 64)
	wf, werr := strconv.ParseFloat(want, 64)
	num := gerr == nil && werr == nil
	switch op {
	case "Equals":
		return gs == want, nil
	case "NotEquals":
		return gs != want, nil
	case "Contains":
		return strings.Contains(strings.ToLower(gs), strings.ToLower(want)), nil
	case "In":
		for _, v := range strings.Split(want, ",") {
			if gs == v {
				return true, nil
			}
		}
		return false, nil
	case "GreaterThan":
		return num && gf > wf || !num && gs > want, nil
	case "GreaterThanOrEqualTo":
		return num && gf >= wf || !num && gs >= want, nil
	case "LessThan":
		return num && gf < wf || !num && gs < want, nil
	case "LessThanOrEqualTo":
		return num && gf <= wf || !num && gs <= want, nil
	}
	return false, c.Err("ValidationException", "Unsupported operator %s", op)
}

// smMatch evaluates a search expression against one record.
func (s *smSearch) match(ex map[string]any, rec map[string]any, r *Resource) (bool, error) {
	or := str(ex["Operator"]) == "Or"
	ok := !or
	apply := func(v bool) { ok = or && (ok || v) || !or && ok && v }
	for _, f := range asList(ex["Filters"]) {
		fm := aiAmap(f)
		name, op := str(fm["Name"]), str(fm["Operator"])
		if !smKnown(rec, s.names, name) {
			return false, s.c.Err("ValidationException", "Unknown property name: %s", name)
		}
		got, has := smProp(rec, r, name)
		switch op {
		case "Exists":
			apply(has)
		case "NotExists":
			apply(!has)
		default:
			if !has {
				apply(false)
				continue
			}
			v, err := smCompare(s.c, name, op, str(fm["Value"]), got, s.times[name])
			if err != nil {
				return false, err
			}
			apply(v)
		}
	}
	for _, sub := range asList(ex["SubExpressions"]) {
		v, err := s.match(aiAmap(sub), rec, r)
		if err != nil {
			return false, err
		}
		apply(v)
	}
	return ok, nil
}

type smSearch struct {
	c     *Call
	names []string
	times map[string]bool
}

func init() {
	Override("sagemaker", "Search", func(c *Call) (map[string]any, error) {
		res := str(c.In["Resource"])
		typ := res
		if t, ok := smSearchTypes[res]; ok {
			typ = t
		}
		var shape *shape
		if rec := c.m.shapes["SearchRecord"]; rec != nil && rec.Members[res] != nil {
			shape = rec.Members[res].sh
		}
		s := &smSearch{c: c, times: map[string]bool{}}
		if shape != nil {
			s.names = shape.names
			for n, m := range shape.Members {
				s.times[n] = m.sh != nil && m.sh.Type == "timestamp"
			}
		}
		rs := c.List(typ)
		sort.Slice(rs, func(i, j int) bool { return rs[i].Created.Before(rs[j].Created) })
		var hits []*Resource
		recs := map[*Resource]map[string]any{}
		for _, r := range rs {
			rec := map[string]any{}
			if shape != nil {
				rec = c.fillItem(shape, r, "").(map[string]any)
			}
			recs[r] = rec
			ok := true
			if ex := aiAmap(c.In["SearchExpression"]); len(ex) > 0 {
				var err error
				if ok, err = s.match(ex, rec, r); err != nil {
					return nil, err
				}
			}
			if ok {
				hits = append(hits, r)
			}
		}
		if by := str(c.In["SortBy"]); by != "" {
			sort.SliceStable(hits, func(i, j int) bool {
				a, _ := smProp(recs[hits[i]], hits[i], by)
				b, _ := smProp(recs[hits[j]], hits[j], by)
				if str(c.In["SortOrder"]) == "Descending" {
					return fmt.Sprint(a) > fmt.Sprint(b)
				}
				return fmt.Sprint(a) < fmt.Sprint(b)
			})
		}
		start, err := tokenOffset(c, "NextToken", len(hits))
		if err != nil {
			return nil, err
		}
		max := int(aiNum(c.In["MaxResults"]))
		if max <= 0 {
			max = 100
		}
		out := map[string]any{"TotalHits": map[string]any{"Value": float64(len(hits)), "Relation": "EqualTo"}}
		results := []any{}
		for i := start; i < len(hits) && i < start+max; i++ {
			results = append(results, map[string]any{res: recs[hits[i]]})
		}
		if start+max < len(hits) {
			out["NextToken"] = strconv.Itoa(start + max)
		}
		out["Results"] = results
		return out, nil
	})
}

// Suggestions are made of the indexed properties only: the tags, hyperparameters and metrics that
// resources of the type carry.
func init() {
	Override("sagemaker", "GetSearchSuggestions", func(c *Call) (map[string]any, error) {
		res := str(c.In["Resource"])
		if t, ok := smSearchTypes[res]; ok {
			res = t
		}
		hint := strings.ToLower(str(aiAmap(aiAmap(c.In["SuggestionQuery"])["PropertyNameQuery"])["PropertyNameHint"]))
		seen := map[string]bool{}
		for _, r := range c.List(res) {
			for k := range r.Tags {
				seen["Tags."+k] = true
			}
			for _, group := range []string{"HyperParameters", "Metrics"} {
				for k := range aiAmap(r.Data[group]) {
					seen[group+"."+k] = true
				}
			}
		}
		var names []string
		for n := range seen {
			if strings.Contains(strings.ToLower(n), hint) {
				names = append(names, n)
			}
		}
		sort.Strings(names)
		out := []any{}
		for _, n := range names {
			out = append(out, map[string]any{"PropertyName": n})
		}
		return map[string]any{"PropertyNameSuggestions": out}, nil
	})
}
