package generic

import (
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strconv"
	"time"
)

// Proactive resource evaluations. An evaluation ends at once: it succeeds when a rule that runs in proactive
// mode covers the resource type, and fails with AWS's reason when none does. A ClientToken makes it idempotent.
// ponytail: the rule is never run, so a covered resource is reported COMPLIANT.
func init() {
	Override("config", "StartResourceEvaluation", func(c *Call) (map[string]any, error) {
		in := s2Clone(c.In)
		if mode := str(in["EvaluationMode"]); mode != "PROACTIVE" {
			return nil, s2Err("InvalidParameterValueException", "%s Evaluation Mode is not supported. The supported Evaluation Modes are: [PROACTIVE].", mode)
		}
		det := s2Map(in["ResourceDetails"])
		if !json.Valid([]byte(str(det["ResourceConfiguration"]))) {
			return nil, s2Err("InvalidParameterValueException", "The provided resource configuration is not a valid JSON. Provide a valid JSON and try again.")
		}
		tok := str(in["ClientToken"])
		same := map[string]any{"ResourceDetails": det, "EvaluationContext": in["EvaluationContext"], "EvaluationTimeout": in["EvaluationTimeout"]}
		if tok != "" {
			for _, e := range c.List("ResourceEvaluation") {
				if str(e.Data["_token"]) != tok {
					continue
				}
				if !reflect.DeepEqual(e.Data["_same"], same) {
					return nil, s2Err("IdempotentParameterMismatch", "The request inputs are not associated with the supplied client token %s. You are using the same client token with one or more different parameters. Specify a new client token with the parameter changes and try again.", tok)
				}
				return map[string]any{"ResourceEvaluationId": e.Key}, nil
			}
		}
		id := fmt.Sprintf("%s-%s-%s-%s-%s-%s", randHex(8), randHex(4), randHex(4), randHex(4), randHex(12), randHex(11))
		now := time.Now().UTC()
		st := map[string]any{"Status": "FAILED", "FailureReason": "No Config rule is enabled in proactive mode for the given resource type."}
		// A rule that covers the type is never run here, so the evaluation idles until its timeout (60 s by default).
		var due any
		for _, r := range c.List("ConfigRule") {
			if cfgProactiveFor(r, str(det["ResourceType"])) {
				secs := 60.0
				if n, ok := in["EvaluationTimeout"].(float64); ok && n > 0 {
					secs = n
				}
				due = float64(now.UnixMilli())/1000 + secs
				st = map[string]any{"Status": "IN_PROGRESS"}
				break
			}
		}
		d := map[string]any{"ResourceEvaluationId": id, "EvaluationMode": "PROACTIVE", "ResourceDetails": det, "EvaluationStatus": st,
			"Compliance": "NOT_APPLICABLE", "_due": due, "EvaluationStartTimestamp": s2Time(now), "_token": tok, "_same": same, "_start": float64(now.UnixMilli()) / 1000}
		if ctx := s2Map(in["EvaluationContext"]); len(ctx) > 0 {
			d["EvaluationContext"] = ctx
		}
		s2Store(c, "ResourceEvaluation", id, id, "", d)
		return map[string]any{"ResourceEvaluationId": id}, nil
	})
	Override("config", "GetResourceEvaluationSummary", func(c *Call) (map[string]any, error) {
		id := str(c.In["ResourceEvaluationId"])
		e := c.Get("ResourceEvaluation", id)
		if e == nil {
			return nil, s2Err("ResourceNotFoundException", "Provided ResourceEvaluationId %s not found.", id)
		}
		out := map[string]any{}
		for k, v := range e.Data {
			if k[0] != '_' {
				out[k] = v
			}
		}
		if due, ok := e.Data["_due"].(float64); ok {
			if float64(time.Now().UnixMilli())/1000 < due {
				out["EvaluationStatus"] = map[string]any{"Status": "IN_PROGRESS"}
				delete(out, "Compliance")
			} else {
				out["EvaluationStatus"] = map[string]any{"Status": "FAILED", "FailureReason": "Resource evaluation timed out."}
			}
		}
		return out, nil
	})
	Override("config", "ListResourceEvaluations", func(c *Call) (map[string]any, error) {
		f := s2Map(c.In["Filters"])
		if m := str(f["EvaluationMode"]); m != "" && m != "PROACTIVE" {
			return nil, s2Err("InvalidParameterValueException", "%s Evaluation Mode is not supported. The supported Evaluation Modes are: [PROACTIVE].", m)
		}
		w := s2Map(f["TimeWindow"])
		from, to := cfgEpoch(w["StartTime"]), cfgEpoch(w["EndTime"])
		if w["StartTime"] != nil && w["EndTime"] != nil && from > to {
			return nil, s2Err("InvalidTimeRangeException", "")
		}
		var es []*Resource
		for _, e := range c.List("ResourceEvaluation") {
			ts, _ := e.Data["_start"].(float64)
			if ctx := str(f["EvaluationContextIdentifier"]); ctx != "" && str(s2Map(e.Data["EvaluationContext"])["EvaluationContextIdentifier"]) != ctx {
				continue
			}
			if w["StartTime"] != nil && ts < from || w["EndTime"] != nil && ts > to {
				continue
			}
			es = append(es, e)
		}
		sort.Slice(es, func(i, j int) bool { return es[i].Created.Before(es[j].Created) })
		var items []any
		for _, e := range es {
			items = append(items, map[string]any{"ResourceEvaluationId": e.Key, "EvaluationStartTimestamp": e.Data["EvaluationStartTimestamp"]})
		}
		if tok := str(c.In["NextToken"]); tok != "" {
			if n, err := strconv.Atoi(tok); err != nil || n < 0 || n > len(items) {
				return nil, s2Err("InvalidNextTokenException", "The nextToken provided is invalid")
			}
		}
		page, next := s2Page(items, c.In["Limit"], str(c.In["NextToken"]))
		out := map[string]any{"ResourceEvaluations": orEmpty(page)}
		if next != "" {
			out["NextToken"] = next
		}
		return out, nil
	})
}

// cfgEpoch reads a request timestamp (epoch seconds).
func cfgEpoch(v any) float64 {
	s, ok := normTime(v)
	if !ok {
		return 0
	}
	t, _ := time.Parse(time.RFC3339Nano, s)
	return float64(t.UnixMicro()) / 1e6
}

// cfgProactiveFor says whether a rule runs in proactive mode and covers a resource type.
func cfgProactiveFor(r *Resource, typ string) bool {
	proactive := false
	for _, m := range asList(r.Data["EvaluationModes"]) {
		proactive = proactive || str(s2Map(m)["Mode"]) == "PROACTIVE"
	}
	types := asList(s2Map(r.Data["Scope"])["ComplianceResourceTypes"])
	if len(types) == 0 {
		return proactive
	}
	for _, t := range types {
		if str(t) == typ {
			return proactive
		}
	}
	return false
}
