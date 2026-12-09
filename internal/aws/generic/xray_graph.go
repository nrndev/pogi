package generic

import (
	"encoding/json"
	"math"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// The view of a stored trace that X-Ray's read calls work from: its segments, the services and calls they
// show, and the numbers worked out from them. Everything comes from the segments pogi really received.

type xsvc struct {
	name, typ string
	docs      []map[string]any // a service's segments, or the subsegments that name a remote callee
	root      bool
	client    bool
}

type xcall struct {
	from, to *xsvc
	docs     []map[string]any
}

func xrayDur(m map[string]any) float64 {
	st, _ := number(m["start_time"])
	en, ok := number(m["end_time"])
	if !ok {
		return 0
	}
	return en - st
}

func (t *xrayTrace) isSubDoc(m map[string]any) bool { return m["type"] == "subsegment" }

// nodes are the services of the trace: one per segment name and origin, one per remote callee, and one
// synthesised client for each root service.
func (t *xrayTrace) nodes() []*xsvc {
	if t.svcs != nil {
		return t.svcs
	}
	byKey := map[string]*xsvc{}
	var out []*xsvc
	get := func(name, typ string) *xsvc {
		k := name + "\x00" + typ
		if byKey[k] == nil {
			byKey[k] = &xsvc{name: name, typ: typ}
			out = append(out, byKey[k])
		}
		return byKey[k]
	}
	for _, d := range t.docs {
		if t.isSubDoc(d) {
			continue
		}
		n := get(str(d["name"]), str(d["origin"]))
		n.docs, n.root = append(n.docs, d), true
		get(str(d["name"]), "client").client = true
	}
	for _, d := range t.docs {
		caller := byKey[str(d["name"])+"\x00"+str(d["origin"])]
		if t.isSubDoc(d) || caller == nil {
			continue
		}
		xrayWalk(d, func(m map[string]any) {
			ns := str(m["namespace"])
			if ns != "remote" && ns != "aws" {
				return
			}
			typ := "remote"
			if ns == "aws" {
				typ = "AWS::" + str(m["name"])
			}
			callee := get(str(m["name"]), typ)
			for _, o := range out { // a callee that has segments of its own is that service
				if o.root && o.name == callee.name && callee != o {
					callee = o
					break
				}
			}
			callee.docs = append(callee.docs, m)
			t.calls = append(t.calls, &xcall{from: caller, to: callee, docs: []map[string]any{m}})
		})
	}
	for _, n := range out {
		if n.client {
			for _, o := range out {
				if o.root && o.name == n.name {
					t.calls = append(t.calls, &xcall{from: n, to: o, docs: o.docs})
				}
			}
		}
	}
	t.svcs = out
	return out
}

func (t *xrayTrace) edges() []*xcall {
	t.nodes()
	return t.calls
}

func (t *xrayTrace) responseOf(v *xview) float64 {
	r := 0.0
	for _, d := range v.docs {
		if d["parent_id"] == nil && d["type"] != "subsegment" || len(v.docs) == 1 {
			r = math.Max(r, xrayDur(d))
		}
	}
	return r
}

func (t *xrayTrace) durationOf(v *xview) float64 {
	lo, hi := math.Inf(1), math.Inf(-1)
	for _, d := range v.docs {
		xrayWalk(d, func(m map[string]any) {
			st, _ := number(m["start_time"])
			en, ok := number(m["end_time"])
			if !ok {
				en = st
			}
			lo, hi = math.Min(lo, st), math.Max(hi, en)
		})
	}
	if lo > hi {
		return 0
	}
	return hi - lo
}

// rootCause is the filter keyword rootcause.<kind>.<field> { ... }: it matches when some entity (service)
// of a root cause of that kind satisfies the block.
func (t *xrayTrace) rootCause(kw string, sub *xexpr, c *xrayCtx) bool {
	parts := strings.Split(kw, ".")
	if len(parts) < 3 {
		return false
	}
	var causes []any
	switch parts[1] {
	case "fault":
		causes = t.faultCauses()
	case "error":
		causes = t.errorCauses()
	default:
		causes = t.responseCauses()
	}
	for _, rc := range causes {
		for _, s := range asList(asMap(rc)["Services"]) {
			sm := asMap(s)
			if parts[2] == "service" {
				if sub == nil || xrayLeafMatch(sub, map[string]any{"name": str(sm["Name"])}) {
					return true
				}
				continue
			}
			for _, e := range asList(sm["EntityPath"]) {
				em := asMap(e)
				fields := map[string]any{"name": str(em["Name"]), "remote": em["Remote"], "coverage": em["Coverage"]}
				if sub == nil || xrayLeafMatch(sub, fields) {
					return true
				}
			}
		}
	}
	return false
}

// xrayLeafMatch judges the block of a rootcause keyword on one entity.
func xrayLeafMatch(x *xexpr, f map[string]any) bool {
	switch x.op {
	case "and":
		return xrayLeafMatch(x.kids[0], f) && xrayLeafMatch(x.kids[1], f)
	case "or":
		return xrayLeafMatch(x.kids[0], f) || xrayLeafMatch(x.kids[1], f)
	case "not":
		return !xrayLeafMatch(x.kids[0], f)
	case "bare":
		return f[x.field] == true
	case "cmp":
		switch have := f[x.field].(type) {
		case string:
			return xrayCmpStr(x.cmp, have, x.str)
		default:
			if n, ok := number(have); ok {
				return xrayCmpNum(x.cmp, n, x.num)
			}
		}
	}
	return false
}

func (t *xrayTrace) entity(path []map[string]any, rootName string) map[string]any {
	ents := []any{}
	for _, p := range path {
		ents = append(ents, map[string]any{"Name": str(p["name"]), "Coverage": 1.0, "Remote": p["namespace"] == "remote"})
	}
	return map[string]any{"Name": rootName, "Names": []any{rootName}, "EntityPath": ents, "Inferred": false}
}

// causes walks each segment for the deepest subsegments that carry the flag.
func (t *xrayTrace) flagCauses(flag string) []any {
	out := []any{}
	for _, d := range t.docs {
		if t.isSubDoc(d) {
			continue
		}
		var found [][]map[string]any
		var walk func(m map[string]any, path []map[string]any)
		walk = func(m map[string]any, path []map[string]any) {
			path = append(slices.Clone(path), m)
			deeper := false
			for _, s := range asList(m["subsegments"]) {
				if sm := asMap(s); sm != nil && xrayHasFlag(sm, flag) {
					deeper = true
					walk(sm, path)
				}
			}
			if !deeper {
				found = append(found, path)
			}
		}
		if xrayHasFlag(d, flag) {
			walk(d, nil)
		}
		for _, p := range found {
			last := p[len(p)-1]
			ex := []any{}
			for _, e := range asList(asMap(last["cause"])["exceptions"]) {
				em := asMap(e)
				ex = append(ex, map[string]any{"Name": str(em["type"]), "Message": str(em["message"])})
			}
			if len(ex) == 0 && last["cause"] == nil {
				continue // no cause block, no root cause
			}
			svc := t.entity(p, str(d["name"]))
			svc["EntityPath"].([]any)[len(p)-1].(map[string]any)["Exceptions"] = ex
			if str(d["origin"]) != "" {
				svc["Type"] = str(d["origin"])
			}
			out = append(out, map[string]any{"Services": []any{svc}, "ClientImpacting": len(p) == 1 || d["fault"] == true || d["error"] == true})
		}
	}
	return out
}

func xrayHasFlag(m map[string]any, flag string) bool {
	e, f, th, _, _ := xrayDocFlags(m)
	switch flag {
	case "fault":
		return f
	case "error":
		return e && !th
	}
	return th
}

func (t *xrayTrace) faultCauses() []any { return t.flagCauses("fault") }
func (t *xrayTrace) errorCauses() []any { return t.flagCauses("error") }

// responseCauses names, for each segment that has subsegments, the chain of subsegments that took the most time.
func (t *xrayTrace) responseCauses() []any {
	out := []any{}
	for _, d := range t.docs {
		if t.isSubDoc(d) || len(asList(d["subsegments"])) == 0 {
			continue
		}
		path := []map[string]any{d}
		cur := d
		for {
			var best map[string]any
			for _, s := range asList(cur["subsegments"]) {
				if sm := asMap(s); sm != nil && (best == nil || xrayDur(sm) > xrayDur(best)) {
					best = sm
				}
			}
			if best == nil {
				break
			}
			path = append(path, best)
			cur = best
		}
		out = append(out, map[string]any{"Services": []any{t.entity(path, str(d["name"]))}, "ClientImpacting": true})
	}
	return out
}

// ---- trace summaries

func xrayServiceIDs(t *xrayTrace) []any {
	ids := []any{}
	for _, n := range t.nodes() {
		if n.docs == nil && !n.client {
			continue
		}
		if !n.root && !n.client {
			continue // a remote callee is not one of the trace's own services
		}
		m := map[string]any{"Name": n.name, "Names": []any{n.name}}
		if n.typ != "" {
			m["Type"] = n.typ
		}
		ids = append(ids, m)
	}
	return ids
}

func (t *xrayTrace) summary(now time.Time) map[string]any {
	v := &xview{docs: t.docs}
	e, f, th, _ := v.flags()
	if th {
		e = false // a throttle is counted as a throttle, not as an error as well
	}
	s := map[string]any{"Id": t.id, "Duration": t.durationOf(v), "ResponseTime": t.responseOf(v), "HasError": e, "HasFault": f,
		"HasThrottle": th, "IsPartial": t.partial, "Revision": 1.0, "MatchedEventTime": t.updated.Format(time.RFC3339Nano),
		"StartTime":         time.Unix(0, int64(t.start*1e9)).UTC().Format(time.RFC3339Nano),
		"AvailabilityZones": []any{}, "InstanceIds": []any{}, "ResourceARNs": []any{}, "Users": []any{},
		"ServiceIds": xrayServiceIDs(t), "FaultRootCauses": t.faultCauses(), "ErrorRootCauses": t.errorCauses(), "ResponseTimeRootCauses": t.responseCauses()}
	if t.http != nil {
		s["Http"] = t.http
	}
	var root map[string]any
	for _, d := range t.docs {
		if !t.isSubDoc(d) && d["parent_id"] == nil && (root == nil || xrayDur(d) > xrayDur(root)) {
			root = d
		}
	}
	if root != nil {
		ep := map[string]any{"Name": str(root["name"]), "Names": []any{str(root["name"])}}
		if o := str(root["origin"]); o != "" {
			ep["Type"] = o
		}
		s["EntryPoint"] = ep
		if u := str(root["user"]); u != "" {
			s["Users"] = []any{map[string]any{"UserName": u, "ServiceIds": []any{}}}
		}
	}
	ann := map[string]any{}
	for _, d := range t.docs {
		xrayWalk(d, func(m map[string]any) {
			for k, val := range asMap(m["annotations"]) {
				av := map[string]any{}
				switch a := val.(type) {
				case string:
					av["StringValue"] = a
				case bool:
					av["BooleanValue"] = a
				default:
					if n, ok := number(val); ok {
						av["NumberValue"] = n
					}
				}
				ann[k] = append(asList(ann[k]), map[string]any{"AnnotationValue": av})
			}
		})
	}
	if len(ann) > 0 {
		s["Annotations"] = ann
	}
	return s
}

// ---- service graph

type xstat struct {
	total, ok, errN, throttle, fault int
	rt                               float64
	hist                             map[float64]int
}

func (s *xstat) add(m map[string]any) {
	e, f, th, _, _ := xrayDocFlags(m)
	s.total++
	switch {
	case th:
		s.throttle++
		s.errN++
	case f:
		s.fault++
	case e:
		s.errN++
	default:
		s.ok++
	}
	d := xrayDur(m)
	s.rt += d
	if s.hist == nil {
		s.hist = map[float64]int{}
	}
	s.hist[d]++
}

func (s *xstat) summary() map[string]any {
	other := s.errN - s.throttle
	return map[string]any{"OkCount": float64(s.ok), "TotalCount": float64(s.total), "TotalResponseTime": s.rt,
		"ErrorStatistics": map[string]any{"ThrottleCount": float64(s.throttle), "OtherCount": float64(other), "TotalCount": float64(s.errN)},
		"FaultStatistics": map[string]any{"OtherCount": float64(s.fault), "TotalCount": float64(s.fault)}}
}

func (s *xstat) histogram() []any {
	keys := make([]float64, 0, len(s.hist))
	for k := range s.hist {
		keys = append(keys, k)
	}
	sort.Float64s(keys)
	out := []any{}
	for _, k := range keys {
		out = append(out, map[string]any{"Value": k, "Count": float64(s.hist[k])})
	}
	return out
}

type xgnode struct {
	name, typ string
	root      bool
	client    bool
	active    bool
	stat      xstat
	edges     map[string]*xgedge // by the target's key
	start     float64
	end       float64
}

type xgedge struct {
	to         string
	stat       xstat
	start, end float64
}

func xrayKey(name, typ string) string { return name + "\x00" + typ }

// xrayGraph builds the service graph of some traces: the same nodes and edges the per-trace view shows,
// added up.
func xrayGraph(traces []*xrayTrace, keep func(n *xsvc) bool) map[string]any {
	nodes := map[string]*xgnode{}
	var order []string
	node := func(n *xsvc) *xgnode {
		k := xrayKey(n.name, n.typ)
		g := nodes[k]
		if g == nil {
			g = &xgnode{name: n.name, typ: n.typ, root: n.root, client: n.client, edges: map[string]*xgedge{}, start: math.Inf(1), end: math.Inf(-1)}
			nodes[k] = g
			order = append(order, k)
		}
		return g
	}
	for _, t := range traces {
		for _, n := range t.nodes() {
			if keep != nil && !keep(n) {
				continue
			}
			g := node(n)
			g.active = g.active || n.root || n.client
			for _, d := range n.docs {
				g.start, g.end = math.Min(g.start, t.start), math.Max(g.end, t.end)
				if n.root {
					g.stat.add(d)
				} else if !n.client {
					g.stat.add(d)
				}
			}
		}
		for _, c := range t.edges() {
			if keep != nil && !keep(c.from) {
				continue
			}
			f, to := node(c.from), node(c.to)
			e := f.edges[xrayKey(to.name, to.typ)]
			if e == nil {
				e = &xgedge{to: xrayKey(to.name, to.typ), start: math.Inf(1), end: math.Inf(-1)}
				f.edges[e.to] = e
			}
			e.start, e.end = math.Min(e.start, t.start), math.Max(e.end, t.end)
			for _, d := range c.docs {
				e.stat.add(d)
			}
		}
	}
	// a client node counts the requests of the service it calls
	for _, g := range nodes {
		if g.client {
			for _, e := range g.edges {
				g.stat = e.stat
			}
		}
	}
	keys := slices.Clone(order)
	sort.Strings(keys)
	ref := map[string]int{}
	for i, k := range keys {
		ref[k] = i
	}
	services := []any{}
	lo, hi := math.Inf(1), math.Inf(-1)
	ts := func(x float64) string { return time.Unix(0, int64(x*1e9)).UTC().Format(time.RFC3339Nano) }
	for _, k := range keys {
		g := nodes[k]
		state := "passive"
		if g.active {
			state = "active"
		}
		if g.client {
			state = "unknown"
		}
		edges := []any{}
		ekeys := make([]string, 0, len(g.edges))
		for ek := range g.edges {
			ekeys = append(ekeys, ek)
		}
		sort.Strings(ekeys)
		for _, ek := range ekeys {
			e := g.edges[ek]
			edges = append(edges, map[string]any{"ReferenceId": float64(ref[ek]), "StartTime": ts(e.start), "EndTime": ts(e.end),
				"SummaryStatistics": e.stat.summary(), "ResponseTimeHistogram": e.stat.histogram(), "Aliases": []any{}})
		}
		m := map[string]any{"ReferenceId": float64(ref[k]), "Name": g.name, "Names": []any{g.name}, "State": state, "Edges": edges,
			"SummaryStatistics": g.stat.summary(), "ResponseTimeHistogram": g.stat.histogram(), "DurationHistogram": g.stat.histogram()}
		if g.root {
			m["Root"] = true
		}
		if g.typ != "" {
			m["Type"] = g.typ
		}
		if !math.IsInf(g.start, 1) {
			m["StartTime"], m["EndTime"] = ts(g.start), ts(g.end)
			lo, hi = math.Min(lo, g.start), math.Max(hi, g.end)
		}
		services = append(services, m)
	}
	out := map[string]any{"Services": services, "ContainsOldGroupVersions": false}
	if !math.IsInf(lo, 1) {
		out["StartTime"], out["EndTime"] = ts(lo), ts(hi)
	}
	return out
}

// ---- time series

func xrayBuckets(traces []*xrayTrace, period int, match func(n *xsvc) bool, from, to time.Time) []any {
	type bucket struct{ stat xstat }
	bs := map[int64]*bucket{}
	for _, t := range traces {
		for _, n := range t.nodes() {
			if !n.root || !match(n) {
				continue
			}
			for _, d := range n.docs {
				st, _ := number(d["start_time"])
				at := int64(st) / int64(period) * int64(period)
				if bs[at] == nil {
					bs[at] = &bucket{}
				}
				bs[at].stat.add(d)
			}
		}
	}
	keys := make([]int64, 0, len(bs))
	for k := range bs {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	out := []any{}
	for _, k := range keys {
		at := time.Unix(k, 0).UTC()
		if at.Before(from.Truncate(time.Duration(period)*time.Second)) || at.After(to) {
			continue
		}
		b := bs[k]
		out = append(out, map[string]any{"Timestamp": at.Format(time.RFC3339), "ServiceSummaryStatistics": b.stat.summary(),
			"ResponseTimeHistogram": b.stat.histogram(), "EdgeSummaryStatistics": []any{}})
	}
	return out
}

// ---- loading

func xrayLoad(r *Resource) *xrayTrace {
	t := &xrayTrace{id: r.Key, start: math.Inf(1), end: math.Inf(-1), segments: asList(r.Data["Segments"]), updated: r.Updated}
	if len(r.Key) >= 10 {
		if n, err := strconv.ParseInt(r.Key[2:10], 16, 64); err == nil {
			t.idTime = time.Unix(n, 0).UTC()
		}
	}
	for _, s := range t.segments {
		var m map[string]any
		if json.Unmarshal([]byte(str(asMap(s)["Document"])), &m) != nil {
			continue
		}
		t.docs = append(t.docs, m)
		if _, ok := number(m["end_time"]); !ok {
			t.partial = true
		}
		xrayWalk(m, func(x map[string]any) {
			st, _ := number(x["start_time"])
			en, ok := number(x["end_time"])
			if !ok {
				en = st
			}
			t.start, t.end = math.Min(t.start, st), math.Max(t.end, en)
		})
	}
	if math.IsInf(t.start, 1) {
		t.start, t.end = 0, 0
	}
	t.response = t.responseOf(&xview{docs: t.docs})
	var root map[string]any
	for _, d := range t.docs {
		if !t.isSubDoc(d) && d["parent_id"] == nil && (root == nil || xrayDur(d) > xrayDur(root)) {
			root = d
		}
	}
	if h := asMap(root["http"]); h != nil {
		req, resp := asMap(h["request"]), asMap(h["response"])
		t.http = map[string]any{}
		for k, v := range map[string]any{"HttpURL": req["url"], "HttpMethod": req["method"], "UserAgent": req["user_agent"], "ClientIp": req["client_ip"], "HttpStatus": resp["status"]} {
			if v != nil {
				t.http[k] = v
			}
		}
	}
	return t
}
