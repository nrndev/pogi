package generic

import (
	"bytes"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// Bedrock Automated Reasoning policies: a policy has a DRAFT definition and numbered versions that freeze it
// (each with its own ARN, policyArn:N), test cases, and build workflows. The engine keeps nothing for these:
// everything is stored here under its own resource types.
//
// ponytail: a build workflow completes at once and builds nothing; test workflows and results are the
// engine's placeholders, and the annotation set stays empty.

const (
	arPolicy   = "AutomatedReasoningPolicy"
	arTest     = "ArTestCase"
	arWorkflow = "ArBuildWorkflow"
	arMarker   = ":automated-reasoning-policy/"
)

var arMu sync.Mutex

// The definition as AWS hashes it: SHA-512 of this JSON, fields in this order, absent members null.
type arDef struct {
	Version   string   `json:"version"`
	Types     []arType `json:"types"`
	Rules     []arRule `json:"rules"`
	Variables []arVar  `json:"variables"`
}
type arType struct {
	Name        string       `json:"name"`
	Description *string      `json:"description"`
	Values      []arTypeElem `json:"values"`
}
type arTypeElem struct {
	Value       string  `json:"value"`
	Description *string `json:"description"`
}
type arRule struct {
	ID                  string  `json:"id"`
	Expression          string  `json:"expression"`
	AlternateExpression *string `json:"alternateExpression"`
}
type arVar struct {
	Name        string  `json:"name"`
	Type        string  `json:"type"`
	Description *string `json:"description"`
}

func optStr(m map[string]any, k string) *string {
	if v, ok := m[k].(string); ok {
		return &v
	}
	return nil
}

// arDefinition reads a policyDefinition input. A definition AWS stores always has version 1.0.
func arDefinition(v any) arDef {
	in := aiAmap(v)
	d := arDef{Version: "1.0", Types: []arType{}, Rules: []arRule{}, Variables: []arVar{}}
	for _, x := range asList(in["types"]) {
		m := aiAmap(x)
		t := arType{Name: str(m["name"]), Description: optStr(m, "description"), Values: []arTypeElem{}}
		for _, e := range asList(m["values"]) {
			em := aiAmap(e)
			t.Values = append(t.Values, arTypeElem{str(em["value"]), optStr(em, "description")})
		}
		d.Types = append(d.Types, t)
	}
	for _, x := range asList(in["rules"]) {
		m := aiAmap(x)
		d.Rules = append(d.Rules, arRule{str(m["id"]), str(m["expression"]), optStr(m, "alternateExpression")})
	}
	for _, x := range asList(in["variables"]) {
		m := aiAmap(x)
		d.Variables = append(d.Variables, arVar{str(m["name"]), str(m["type"]), optStr(m, "description")})
	}
	return d
}

func (d arDef) hash() string {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false) // AWS leaves < > & as they are
	e.Encode(d)
	sum := sha512.Sum512(bytes.TrimRight(b.Bytes(), "\n"))
	return hex.EncodeToString(sum[:])
}

// asMap is the definition as the members a client reads (export shows version 1).
func (d arDef) asMap() map[string]any {
	b, _ := json.Marshal(d)
	var m map[string]any
	json.Unmarshal(b, &m)
	m["version"] = "1"
	return m
}

func loadDef(r *Resource, key string) arDef {
	b, _ := json.Marshal(r.Data[key])
	var d arDef
	json.Unmarshal(b, &d)
	return d
}

func lowerID(n int) string {
	const a = "abcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, n)
	for i := range b {
		b[i] = a[randInt(len(a))]
	}
	return string(b)
}

// arRef splits a policy ARN into the policy id and the version ("" for the DRAFT).
func arRef(arn string) (id, version string) {
	i := strings.Index(arn, arMarker)
	if i < 0 {
		return "", ""
	}
	id = arn[i+len(arMarker):]
	id, version, _ = strings.Cut(id, ":")
	return id, version
}

func arFind(c *Call, arn, missing string) (*Resource, string, error) {
	id, ver := arRef(arn)
	if r := c.Get(arPolicy, id); id != "" && r != nil {
		r.ID = id
		return r, ver, nil
	}
	return nil, "", c.NotFound("%s", missing)
}

func arVersions(r *Resource) []map[string]any {
	var out []map[string]any
	for _, v := range asList(r.Data["versions"]) {
		out = append(out, aiAmap(v))
	}
	return out
}

func arVersion(r *Resource, n string) map[string]any {
	for _, v := range arVersions(r) {
		if str(v["version"]) == n {
			return v
		}
	}
	return nil
}

func arStamp(t time.Time) string { return t.UTC().Format(timeFmt) }

// arTrunc cuts a time to the milliseconds clients see, so that a time read back compares equal.
func arTrunc(t time.Time) time.Time { return t.UTC().Truncate(time.Millisecond) }

func arSummary(c *Call, r *Resource, ver map[string]any) map[string]any {
	out := map[string]any{"policyArn": r.ARN, "name": r.Name, "description": r.Data["description"], "policyId": r.ID, "version": "DRAFT",
		"createdAt": arStamp(r.Created), "updatedAt": arStamp(r.Updated)}
	if ver != nil {
		out["policyArn"], out["version"], out["createdAt"], out["updatedAt"] = r.ARN+":"+str(ver["version"]), str(ver["version"]), str(ver["createdAt"]), str(ver["createdAt"])
	}
	return out
}

func arPage(c *Call, scope string, n int) (from, to int, next string, err error) {
	return rtPage(c, scope, n)
}

func init() {
	badTokenText["bedrock"] = "Next token for pagination is invalid"

	Override("bedrock", "CreateAutomatedReasoningPolicy", func(c *Call) (map[string]any, error) {
		arMu.Lock()
		defer arMu.Unlock()
		tok := str(c.In["clientRequestToken"])
		if tok != "" { // the same token gives back the policy it made
			for _, p := range c.List(arPolicy) {
				if p.Data["token"] == tok {
					return arCreateOut(p), nil
				}
			}
		}
		id := lowerID(12)
		now := c.now()
		def := arDefinition(c.In["policyDefinition"])
		r := &Resource{Type: arPolicy, Key: id, ID: id, Name: str(c.In["name"]), Account: c.Account, Region: c.Region, Created: now, Updated: now,
			ARN: core.ARN("bedrock", c.Region, c.Account, "automated-reasoning-policy/"+id), Tags: tagMap(c.In["tags"]),
			Data: map[string]any{"description": c.In["description"], "kmsKeyArn": c.In["kmsKeyId"], "token": tok, "definition": def, "hash": def.hash()}}
		if len(r.Tags) == 0 {
			r.Tags = nil
		}
		c.Put(r)
		return arCreateOut(r), nil
	})
	Override("bedrock", "GetAutomatedReasoningPolicy", func(c *Call) (map[string]any, error) {
		r, ver, err := arFind(c, str(c.In["policyArn"]), "Policy does not exist")
		if err != nil {
			return nil, err
		}
		out := arSummary(c, r, nil)
		out["definitionHash"], out["kmsKeyArn"] = r.Data["hash"], r.Data["kmsKeyArn"]
		if ver != "" {
			v := arVersion(r, ver)
			if v == nil {
				return nil, c.NotFound("Policy version does not exist")
			}
			out["policyArn"], out["version"], out["definitionHash"], out["createdAt"], out["updatedAt"] = r.ARN+":"+ver, ver, v["hash"], v["createdAt"], v["createdAt"]
			out["description"], out["name"] = v["description"], v["name"]
		}
		return out, nil
	})
	Override("bedrock", "ListAutomatedReasoningPolicies", func(c *Call) (map[string]any, error) {
		var sums []map[string]any
		if arn := str(c.In["policyArn"]); arn != "" {
			r, _, err := arFind(c, arn, "Policy does not exist.")
			if err != nil {
				return nil, err
			}
			sums = append(sums, arSummary(c, r, nil))
			for _, v := range arVersions(r) {
				sums = append(sums, arSummary(c, r, v))
			}
		} else {
			all := c.List(arPolicy)
			sort.SliceStable(all, func(i, j int) bool { return all[i].Created.Before(all[j].Created) })
			for _, r := range all {
				sums = append(sums, arSummary(c, r, nil))
			}
		}
		from, to, next, err := arPage(c, "policies", len(sums))
		if err != nil {
			return nil, err
		}
		items := []any{}
		for _, s := range sums[from:to] {
			items = append(items, s)
		}
		out := map[string]any{"automatedReasoningPolicySummaries": items}
		if next != "" {
			out["nextToken"] = next
		}
		return out, nil
	})
	Override("bedrock", "UpdateAutomatedReasoningPolicy", func(c *Call) (map[string]any, error) {
		arMu.Lock()
		defer arMu.Unlock()
		r, ver, err := arFind(c, str(c.In["policyArn"]), "Policy was not found")
		if err != nil {
			return nil, err
		}
		if ver != "" {
			return nil, c.Invalid("Only the DRAFT version of a policy can be updated.")
		}
		def := arDefinition(c.In["policyDefinition"])
		r.Data["definition"], r.Data["hash"] = def, def.hash()
		if v, ok := c.In["name"].(string); ok {
			r.Name = v
		}
		if v, ok := c.In["description"]; ok {
			r.Data["description"] = v
		}
		r.Updated = c.now()
		c.Put(r)
		return map[string]any{"definitionHash": r.Data["hash"], "name": r.Name, "policyArn": r.ARN, "updatedAt": arStamp(r.Updated)}, nil
	})
	Override("bedrock", "CreateAutomatedReasoningPolicyVersion", func(c *Call) (map[string]any, error) {
		arMu.Lock()
		defer arMu.Unlock()
		r, _, err := arFind(c, str(c.In["policyArn"]), "Policy does not exist")
		if err != nil {
			return nil, err
		}
		if str(c.In["lastUpdatedDefinitionHash"]) != str(r.Data["hash"]) {
			return nil, c.Exists("Provided definition hash does not match the DRAFT policy definition hash.")
		}
		n := strconv.Itoa(len(arVersions(r)) + 1)
		now := arStamp(c.now())
		v := map[string]any{"version": n, "hash": r.Data["hash"], "definition": r.Data["definition"], "name": r.Name, "description": r.Data["description"], "createdAt": now}
		r.Data["versions"] = append(asList(r.Data["versions"]), v)
		c.Put(r)
		return map[string]any{"policyArn": r.ARN + ":" + n, "version": n, "name": r.Name, "description": r.Data["description"], "definitionHash": r.Data["hash"], "createdAt": now}, nil
	})
	Override("bedrock", "ExportAutomatedReasoningPolicyVersion", func(c *Call) (map[string]any, error) {
		r, ver, err := arFind(c, str(c.In["policyArn"]), "Policy does not exist")
		if err != nil {
			return nil, err
		}
		key := "definition"
		src := r
		if ver != "" {
			v := arVersion(r, ver)
			if v == nil {
				return nil, c.NotFound("Policy version does not exist")
			}
			src = &Resource{Data: map[string]any{"definition": v["definition"]}}
		}
		return map[string]any{"policyDefinition": loadDef(src, key).asMap()}, nil
	})
	Override("bedrock", "DeleteAutomatedReasoningPolicy", func(c *Call) (map[string]any, error) {
		arMu.Lock()
		defer arMu.Unlock()
		r, ver, err := arFind(c, str(c.In["policyArn"]), "Policy was not found")
		if err != nil {
			return nil, err
		}
		if ver != "" { // a version goes alone
			if arVersion(r, ver) == nil {
				return nil, c.NotFound("Policy version does not exist")
			}
			var keep []any
			for _, v := range arVersions(r) {
				if str(v["version"]) != ver {
					keep = append(keep, v)
				}
			}
			r.Data["versions"] = keep
			c.Put(r)
			return map[string]any{}, nil
		}
		force := c.In["force"] == true
		wfs := arChildren(c, arWorkflow, r.ID)
		if len(wfs) > 0 && !force {
			return nil, c.Invalid("There are build workflow that have not been deleted.")
		}
		if len(arVersions(r)) > 0 && !force {
			return nil, c.Invalid("Cannot delete policy with existing versions.")
		}
		for _, t := range []string{arWorkflow, arTest} {
			for _, x := range arChildren(c, t, r.ID) {
				c.Svc.Delete(c.Account, c.Region, t, x.Key)
			}
		}
		c.Svc.Delete(c.Account, c.Region, arPolicy, r.ID)
		return map[string]any{}, nil
	})
	arTestCases()
	arWorkflows()
}

func arCreateOut(r *Resource) map[string]any {
	return map[string]any{"policyArn": r.ARN, "name": r.Name, "description": r.Data["description"], "version": "DRAFT", "definitionHash": r.Data["hash"],
		"createdAt": arStamp(r.Created), "updatedAt": arStamp(r.Updated)}
}

// arChildren are the test cases or workflows of a policy.
func arChildren(c *Call, typ, policyID string) []*Resource {
	var out []*Resource
	for _, x := range c.List(typ) {
		if x.Data["policyId"] == policyID {
			out = append(out, x)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Created.Before(out[j].Created) })
	return out
}

func upperID(n int) string {
	const a = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	b := make([]byte, n)
	for i := range b {
		b[i] = a[randInt(len(a))]
	}
	return string(b)
}

func arConflict(c *Call, format string, a ...any) error {
	return core.Errorf(http.StatusBadRequest, "ConflictException", format, a...)
}

func arTestOut(r *Resource) map[string]any {
	return map[string]any{"testCaseId": r.ID, "guardContent": r.Data["guardContent"], "queryContent": r.Data["queryContent"],
		"expectedAggregatedFindingsResult": r.Data["expected"], "confidenceThreshold": r.Data["confidenceThreshold"],
		"createdAt": arStamp(r.Created), "updatedAt": arStamp(r.Updated)}
}

func arTestCases() {
	find := func(c *Call) (*Resource, *Resource, error) {
		p, _, err := arFind(c, str(c.In["policyArn"]), "Policy does not exist")
		if err != nil {
			return nil, nil, err
		}
		id := str(c.In["testCaseId"])
		t := c.Get(arTest, p.ID, id)
		if t == nil {
			return nil, nil, c.NotFound("The TestCase with testCaseId: %s and policyArn: %s does not exist", id, p.ARN)
		}
		t.ID = id
		return p, t, nil
	}
	Override("bedrock", "CreateAutomatedReasoningPolicyTestCase", func(c *Call) (map[string]any, error) {
		arMu.Lock()
		defer arMu.Unlock()
		p, _, err := arFind(c, str(c.In["policyArn"]), "Policy does not exist")
		if err != nil {
			return nil, err
		}
		id := upperID(12)
		now := arTrunc(c.now())
		c.Put(&Resource{Type: arTest, Key: p.ID + "/" + id, ID: id, Account: c.Account, Region: c.Region, Created: now, Updated: now,
			Data: map[string]any{"policyId": p.ID, "guardContent": c.In["guardContent"], "queryContent": c.In["queryContent"], "expected": c.In["expectedAggregatedFindingsResult"], "confidenceThreshold": c.In["confidenceThreshold"]}})
		return map[string]any{"policyArn": p.ARN, "testCaseId": id}, nil
	})
	Override("bedrock", "GetAutomatedReasoningPolicyTestCase", func(c *Call) (map[string]any, error) {
		p, t, err := find(c)
		if err != nil {
			return nil, err
		}
		return map[string]any{"policyArn": p.ARN, "testCase": arTestOut(t)}, nil
	})
	Override("bedrock", "ListAutomatedReasoningPolicyTestCases", func(c *Call) (map[string]any, error) {
		p, _, err := arFind(c, str(c.In["policyArn"]), "Policy does not exist")
		if err != nil {
			return nil, err
		}
		all := arChildren(c, arTest, p.ID)
		from, to, next, err := arPage(c, p.ID, len(all))
		if err != nil {
			return nil, err
		}
		items := []any{}
		for _, t := range all[from:to] {
			t.ID = t.Key[strings.LastIndex(t.Key, "/")+1:]
			items = append(items, arTestOut(t))
		}
		out := map[string]any{"testCases": items}
		if next != "" {
			out["nextToken"] = next
		}
		return out, nil
	})
	stale := func(c *Call, t *Resource) bool {
		got, ok := normTime(c.In["lastUpdatedAt"])
		if !ok {
			return true
		}
		g, _ := time.Parse(time.RFC3339Nano, got)
		return !arTrunc(g).Equal(arTrunc(t.Updated))
	}
	Override("bedrock", "UpdateAutomatedReasoningPolicyTestCase", func(c *Call) (map[string]any, error) {
		arMu.Lock()
		defer arMu.Unlock()
		p, t, err := find(c)
		if err != nil {
			return nil, err
		}
		if stale(c, t) {
			return nil, arConflict(c, "Conflict with updating TestCase with testCaseId: %s and policyArn: %s", t.ID, p.ARN)
		}
		t.Data["guardContent"], t.Data["queryContent"], t.Data["expected"], t.Data["confidenceThreshold"] = c.In["guardContent"], c.In["queryContent"], c.In["expectedAggregatedFindingsResult"], c.In["confidenceThreshold"]
		t.Updated = arTrunc(c.now())
		c.Put(t)
		return map[string]any{"policyArn": p.ARN, "testCaseId": t.ID}, nil
	})
	Override("bedrock", "DeleteAutomatedReasoningPolicyTestCase", func(c *Call) (map[string]any, error) {
		arMu.Lock()
		defer arMu.Unlock()
		p, t, err := find(c)
		if err != nil {
			return nil, err
		}
		if stale(c, t) {
			return nil, arConflict(c, "Conflict with deleting TestCase with testCaseId: %s and policyArn: %s", t.ID, p.ARN)
		}
		c.Svc.Delete(c.Account, c.Region, arTest, t.Key)
		return map[string]any{}, nil
	})
	for _, op := range []string{"StartAutomatedReasoningPolicyTestWorkflow", "ListAutomatedReasoningPolicyTestResults", "GetAutomatedReasoningPolicyTestResult"} {
		Override("bedrock", op, func(c *Call) (map[string]any, error) {
			p, _, err := arFind(c, str(c.In["policyArn"]), "Policy was not found")
			if err != nil {
				return nil, err
			}
			if c.Get(arWorkflow, p.ID, str(c.In["buildWorkflowId"])) == nil {
				return nil, c.NotFound("Build workflow not found")
			}
			return c.Default()
		})
	}
}

// Build workflow types and the content each starts from.
var arNeedsDocuments = map[string]bool{"INGEST_CONTENT": true, "ITERATIVELY_REFINE_POLICY": true, "BUILD_FIXED_SCHEMA_POLICY": true}

func arWorkflows() {
	find := func(c *Call, missing string) (*Resource, *Resource, error) {
		p, _, err := arFind(c, str(c.In["policyArn"]), "Policy does not exist")
		if err != nil {
			return nil, nil, err
		}
		id := str(c.In["buildWorkflowId"])
		w := c.Get(arWorkflow, p.ID, id)
		if w == nil {
			return nil, nil, c.NotFound("%s", missing)
		}
		w.ID = id
		return p, w, nil
	}
	Override("bedrock", "StartAutomatedReasoningPolicyBuildWorkflow", func(c *Call) (map[string]any, error) {
		arMu.Lock()
		defer arMu.Unlock()
		arn := str(c.In["policyArn"])
		if _, v := arRef(arn); v != "" {
			return nil, c.Invalid("PolicyArn: +%s should not contain version.", arn)
		}
		p, _, err := arFind(c, arn, "Policy was not found")
		if err != nil {
			return nil, err
		}
		typ := str(c.In["buildWorkflowType"])
		src := aiAmap(c.In["sourceContent"])
		docs := aiAmap(src["workflowContent"])["documents"]
		if arNeedsDocuments[typ] && len(asList(docs)) == 0 || !arNeedsDocuments[typ] && src["policyDefinition"] == nil {
			return nil, c.Invalid("Invalid content for workflow type.")
		}
		id := rtUUID()
		id = id[:14] + "4" + id[15:19] + "89ab"[randInt(4):][:1] + id[20:] // a version 4 UUID, as the id pattern wants
		now := c.now()
		w := &Resource{Type: arWorkflow, Key: p.ID + "/" + id, ID: id, Account: c.Account, Region: c.Region, Created: now, Updated: now,
			Data: map[string]any{"policyId": p.ID, "type": typ, "status": "COMPLETED", "annotationHash": strings.Repeat("0", 128)}}
		if d := asList(docs); len(d) > 0 {
			dm := aiAmap(d[0])
			w.Data["documentName"], w.Data["documentContentType"], w.Data["documentDescription"] = dm["documentName"], dm["documentContentType"], dm["documentDescription"]
		}
		c.Put(w)
		return map[string]any{"policyArn": p.ARN, "buildWorkflowId": id}, nil
	})
	Override("bedrock", "GetAutomatedReasoningPolicyBuildWorkflow", func(c *Call) (map[string]any, error) {
		p, w, err := find(c, "Build WorkflowExecution not found")
		if err != nil {
			return nil, err
		}
		return map[string]any{"policyArn": p.ARN, "buildWorkflowId": w.ID, "status": w.Data["status"], "buildWorkflowType": w.Data["type"],
			"documentName": w.Data["documentName"], "documentContentType": w.Data["documentContentType"], "documentDescription": w.Data["documentDescription"],
			"createdAt": arStamp(w.Created), "updatedAt": arStamp(w.Updated)}, nil
	})
	Override("bedrock", "ListAutomatedReasoningPolicyBuildWorkflows", func(c *Call) (map[string]any, error) {
		p, _, err := arFind(c, str(c.In["policyArn"]), "Policy does not exist")
		if err != nil {
			return nil, err
		}
		all := arChildren(c, arWorkflow, p.ID)
		from, to, next, err := arPage(c, p.ID, len(all))
		if err != nil {
			return nil, err
		}
		items := []any{}
		for _, w := range all[from:to] {
			items = append(items, map[string]any{"policyArn": p.ARN, "buildWorkflowId": w.Key[strings.LastIndex(w.Key, "/")+1:], "status": w.Data["status"],
				"buildWorkflowType": w.Data["type"], "createdAt": arStamp(w.Created), "updatedAt": arStamp(w.Updated)})
		}
		out := map[string]any{"automatedReasoningPolicyBuildWorkflowSummaries": items}
		if next != "" {
			out["nextToken"] = next
		}
		return out, nil
	})
	Override("bedrock", "GetAutomatedReasoningPolicyAnnotations", func(c *Call) (map[string]any, error) {
		p, w, err := find(c, "Build WorkflowExecution not found")
		if err != nil {
			return nil, err
		}
		return map[string]any{"policyArn": p.ARN, "name": p.Name, "buildWorkflowId": w.ID, "annotations": []any{}, "annotationSetHash": w.Data["annotationHash"], "updatedAt": arStamp(w.Updated)}, nil
	})
	Override("bedrock", "UpdateAutomatedReasoningPolicyAnnotations", func(c *Call) (map[string]any, error) {
		p, w, err := find(c, "Build WorkflowExecution not found")
		if err != nil {
			return nil, err
		}
		if str(c.In["lastUpdatedAnnotationSetHash"]) != str(w.Data["annotationHash"]) {
			return nil, c.Exists("Provided annotation set hash does not match the current annotation set hash.")
		}
		return map[string]any{"policyArn": p.ARN, "buildWorkflowId": w.ID, "annotationSetHash": w.Data["annotationHash"], "updatedAt": arStamp(w.Updated)}, nil
	})
	Override("bedrock", "GetAutomatedReasoningPolicyNextScenario", func(c *Call) (map[string]any, error) {
		if _, _, err := find(c, "Build workflow not found"); err != nil {
			return nil, err
		}
		return c.Default()
	})
	Override("bedrock", "GetAutomatedReasoningPolicyBuildWorkflowResultAssets", func(c *Call) (map[string]any, error) {
		p, _, err := arFind(c, str(c.In["policyArn"]), "Policy does not exist")
		if err != nil {
			return nil, err
		}
		id := str(c.In["buildWorkflowId"])
		if c.Get(arWorkflow, p.ID, id) == nil {
			return nil, c.NotFound("Workflow execution not found for policy %s and execution ID %s", p.ARN, id)
		}
		return c.Default()
	})
	Override("bedrock", "CancelAutomatedReasoningPolicyBuildWorkflow", func(c *Call) (map[string]any, error) {
		arMu.Lock()
		defer arMu.Unlock()
		_, w, err := find(c, "Build WorkflowExecution not found")
		if err != nil {
			return nil, err
		}
		if str(w.Data["status"]) != "COMPLETED" {
			w.Data["status"], w.Updated = "CANCELLED", c.now()
			c.Put(w)
		}
		return map[string]any{}, nil
	})
	Override("bedrock", "DeleteAutomatedReasoningPolicyBuildWorkflow", func(c *Call) (map[string]any, error) {
		arMu.Lock()
		defer arMu.Unlock()
		_, w, err := find(c, "Build WorkflowExecution not found")
		if err != nil {
			return nil, err
		}
		c.Svc.Delete(c.Account, c.Region, arWorkflow, w.Key)
		return map[string]any{}, nil
	})
}
