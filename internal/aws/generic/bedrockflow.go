package generic

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Bedrock Agents flows and prompts: the draft, numbered versions that freeze it, and aliases of a flow.
// The versions of a flow or prompt are kept in its own data (_versions, _next).

func flowOf(c *Call, op, typ string) (*Resource, error) {
	id := str(c.In["flowIdentifier"])
	if i := strings.LastIndex(id, "flow/"); i >= 0 {
		id = id[i+len("flow/"):]
	}
	if r := c.Get("Flow", id); r != nil {
		r.ID = id
		return r, nil
	}
	return nil, c.NotFound("%s", flowMissing(op, typ))
}

// aliasesOf are the flow's aliases that someone made (not the built-in test alias).
func aliasesOf(c *Call, flow string) []*Resource {
	var out []*Resource
	for _, a := range c.List("FlowAlias") {
		if a.IDs["flowIdentifier"] == flow && a.IDs["aliasIdentifier"] != "TSTALIASID" {
			out = append(out, a)
		}
	}
	return out
}

func aliasRoutes(a *Resource, version string) bool {
	for _, x := range asList(a.Data["routingConfiguration"]) {
		if str(aiAmap(x)["flowVersion"]) == version {
			return true
		}
	}
	return false
}

func flowVersionOf(f *Resource, v string) map[string]any {
	for _, x := range asList(f.Data["_versions"]) {
		if m := aiAmap(x); str(m["version"]) == v {
			return m
		}
	}
	return nil
}

// flowVersionOut is how GetFlowVersion and CreateFlowVersion show a numbered version (its ARN is the flow's).
func flowVersionOut(f *Resource, v map[string]any) map[string]any {
	out := map[string]any{"arn": f.ARN, "id": f.ID, "name": str(v["name"]), "status": "Prepared", "version": str(v["version"]), "createdAt": v["createdAt"]}
	for _, k := range []string{"description", "definition", "executionRoleArn", "customerEncryptionKeyArn"} {
		if v[k] != nil {
			out[k] = v[k]
		}
	}
	return out
}

func init() {
	// ---- flows
	aiSeed(agentSvc, "CreateFlow", func(c *Call, r *Resource) {
		r.Data["status"], r.Data["version"] = "NotPrepared", "DRAFT"
		r.ID = r.IDs["flowIdentifier"]
		now := agentNow()
		aiNewFlowAlias(c, r, "TSTALIASID", map[string]any{"name": "TSTALIASID", "description": "TSTALIASID", "createdAt": now, "updatedAt": now,
			"routingConfiguration": []any{map[string]any{"flowVersion": "DRAFT"}}})
	})
	aiPatch(agentSvc, "UpdateFlow", func(c *Call, r *Resource) {
		r.Data["status"], r.Data["version"] = "NotPrepared", "DRAFT"
		delete(r.Data, "validations")
		delete(r.Data, "_preparingUntil")
	})
	Override(agentSvc, "PrepareFlow", func(c *Call) (map[string]any, error) {
		flowMu.Lock()
		defer flowMu.Unlock()
		r, err := flowOf(c, c.Op, "Flow")
		if err != nil {
			return nil, err
		}
		// A flow whose draft changed takes a moment to prepare: a second call in that moment, before anyone has
		// read the flow as Prepared, finds the first at work.
		if time.Now().UnixMilli() < int64(aiNum(r.Data["_preparingUntil"])) {
			return nil, c.Exists("Couldn't perform PrepareFlow operation. The resource is being updated by a concurrent request. Retry your request after the other request has completed.")
		}
		if str(r.Data["status"]) == "NotPrepared" {
			r.Data["_preparingUntil"] = float64(time.Now().Add(250 * time.Millisecond).UnixMilli())
		}
		v := flowValidations(aiAmap(r.Data["definition"]))
		r.Data["validations"], r.Data["status"] = v, "Prepared"
		for _, x := range v {
			if str(aiAmap(x)["severity"]) == "Error" {
				r.Data["status"] = "Failed"
			}
		}
		c.Put(r)
		return map[string]any{"id": r.ID, "status": "Preparing"}, nil
	})
	Override(agentSvc, "GetFlow", func(c *Call) (map[string]any, error) {
		out, err := c.Default()
		if r := c.Res; err == nil && r != nil && r.Data["_preparingUntil"] != nil { // read as Prepared: the preparation is over
			delete(r.Data, "_preparingUntil")
			c.Put(r)
		}
		return out, err
	})
	Override(agentSvc, "ValidateFlowDefinition", func(c *Call) (map[string]any, error) {
		return map[string]any{"validations": flowValidations(aiAmap(c.In["definition"]))}, nil
	})
	Override(agentSvc, "DeleteFlow", func(c *Call) (map[string]any, error) {
		f, err := flowOf(c, c.Op, "Flow")
		if err != nil {
			return nil, err
		}
		if used := aliasesOf(c, f.ID); len(used) > 0 && str(c.In["skipResourceInUseCheck"]) != "true" {
			return nil, c.Exists("Couldn't perform DeleteFlow operation. The Flow that you specified is currently in use by the following alias: %s. Retry your request after the alias has finished using the Flow.", used[0].IDs["aliasIdentifier"])
		}
		for _, a := range c.List("FlowAlias") {
			if a.IDs["flowIdentifier"] == f.ID {
				c.Svc.Delete(c.Account, c.Region, "FlowAlias", a.Key)
			}
		}
		c.Svc.Delete(c.Account, c.Region, "Flow", f.Key)
		return map[string]any{"id": f.ID}, nil
	})
	Override(agentSvc, "CreateFlowVersion", func(c *Call) (map[string]any, error) {
		f, err := flowOf(c, c.Op, "Flow")
		if err != nil {
			return nil, err
		}
		if st := str(f.Data["status"]); st != "Prepared" {
			return nil, c.Exists("Couldn't perform CreateFlowVersion operation. The resource that you specified is currently in status %s. Retry your request after the resource changes to a valid status.", st)
		}
		delete(f.Data, "_preparingUntil")
		n := int(aiNum(f.Data["_next"])) + 1
		v := map[string]any{"version": strconv.Itoa(n), "createdAt": agentNow(), "name": str(f.Data["name"])}
		for _, k := range []string{"definition", "executionRoleArn", "customerEncryptionKeyArn"} {
			if f.Data[k] != nil {
				v[k] = cloneAny(f.Data[k])
			}
		}
		if c.In["description"] != nil {
			v["description"] = c.In["description"]
		}
		f.Data["_next"] = float64(n)
		f.Data["_versions"] = append(asList(f.Data["_versions"]), v)
		c.Put(f)
		return flowVersionOut(f, v), nil
	})
	Override(agentSvc, "GetFlowVersion", func(c *Call) (map[string]any, error) {
		f, err := flowOf(c, c.Op, "FlowVersion")
		if err != nil {
			return nil, err
		}
		v := flowVersionOf(f, str(c.In["flowVersion"]))
		if v == nil {
			return nil, c.NotFound("%s", flowMissing(c.Op, "FlowVersion"))
		}
		return flowVersionOut(f, v), nil
	})
	Override(agentSvc, "ListFlowVersions", func(c *Call) (map[string]any, error) {
		f, err := flowOf(c, c.Op, "Flow")
		if err != nil {
			return nil, err
		}
		list := []any{map[string]any{"arn": f.ARN, "id": f.ID, "status": str(f.Data["status"]), "version": "DRAFT", "createdAt": f.Created.UTC().Format(agentTime)}}
		for _, x := range asList(f.Data["_versions"]) {
			v := aiAmap(x)
			list = append(list, map[string]any{"arn": f.ARN, "id": f.ID, "status": "Prepared", "version": str(v["version"]), "createdAt": v["createdAt"]})
		}
		return map[string]any{"flowVersionSummaries": list}, nil
	})
	Override(agentSvc, "DeleteFlowVersion", func(c *Call) (map[string]any, error) {
		f, err := flowOf(c, c.Op, "FlowVersion")
		if err != nil {
			return nil, err
		}
		ver := str(c.In["flowVersion"])
		v := flowVersionOf(f, ver)
		if v == nil {
			return nil, c.NotFound("%s", flowMissing(c.Op, "FlowVersion"))
		}
		if str(c.In["skipResourceInUseCheck"]) != "true" {
			for _, a := range aliasesOf(c, f.ID) {
				if aliasRoutes(a, ver) {
					return nil, c.Exists("Couldn't perform DeleteFlowVersion operation. The Flow that you specified is currently in use by the following alias: %s. Retry your request after the alias has finished using the Flow.", a.IDs["aliasIdentifier"])
				}
			}
		}
		var keep []any
		for _, x := range asList(f.Data["_versions"]) {
			if str(aiAmap(x)["version"]) != ver {
				keep = append(keep, x)
			}
		}
		f.Data["_versions"] = keep
		c.Put(f)
		return map[string]any{"id": f.ID, "version": ver}, nil
	})

	// ---- flow aliases
	aliasCheck := func(c *Call) error {
		if c.Op == "CreateFlowAlias" { // the engine would give every alias the id of the test alias
			c.In["aliasIdentifier"] = aiAlnum10()
		}
		f, err := flowOf(c, c.Op, "FlowVersion") // a missing flow is a missing version for an alias that routes to it
		for _, x := range asList(c.In["routingConfiguration"]) {
			ver := str(aiAmap(x)["flowVersion"])
			if err != nil || flowVersionOf(f, ver) == nil {
				return c.NotFound("%s", flowMissing(c.Op, "FlowVersion"))
			}
		}
		for _, a := range c.List("FlowAlias") {
			if a.IDs["flowIdentifier"] == f.ID && str(a.Data["name"]) == str(c.In["name"]) && a.IDs["aliasIdentifier"] != str(c.In["aliasIdentifier"]) {
				return c.Exists("Couldn't perform %s operation. The name %s already exists for id %s. Retry your request with a different name.", c.Op, str(a.Data["name"]), a.IDs["aliasIdentifier"])
			}
		}
		return nil
	}
	aiSeed(agentSvc, "CreateFlowAlias", func(c *Call, r *Resource) {
		f, _ := flowOf(c, c.Op, "Flow")
		r.ID, r.Name = r.IDs["aliasIdentifier"], str(c.In["name"])
		r.ARN = f.ARN + "/alias/" + r.ID
		r.Data["id"], r.Data["flowId"], r.Data["arn"] = r.ID, f.ID, r.ARN
	}, aliasCheck)
	Override(agentSvc, "UpdateFlowAlias", func(c *Call) (map[string]any, error) {
		if err := aliasCheck(c); err != nil {
			return nil, err
		}
		return c.Default()
	})

	// ---- prompts
	aiSeed(agentSvc, "CreatePrompt", func(c *Call, r *Resource) { r.Data["version"] = "DRAFT" }, func(c *Call) error {
		if d := str(c.In["defaultVariant"]); d != "" {
			found := false
			for _, v := range asList(c.In["variants"]) {
				found = found || str(aiAmap(v)["name"]) == d
			}
			if !found {
				return c.Invalid("Default variant must be present in the variants list. Retry your request with the correct default variant.")
			}
		}
		return nil
	})
	Override(agentSvc, "GetPrompt", func(c *Call) (map[string]any, error) {
		p, ver, err := promptOf(c, c.Op, "Prompt")
		if err != nil {
			return nil, err
		}
		if v := str(c.In["promptVersion"]); v != "" {
			ver = v
		}
		if ver == "" || ver == "DRAFT" {
			return c.Fill(p), nil
		}
		v := promptVersionOf(p, ver)
		if v == nil {
			return nil, c.NotFound("%s", flowMissing(c.Op, "PromptVersion"))
		}
		return promptVersionOut(c, p, v), nil
	})
	Override(agentSvc, "UpdatePrompt", func(c *Call) (map[string]any, error) {
		p, _, err := promptOf(c, c.Op, "Prompt") // a version in the identifier is ignored: the draft is what changes
		if err != nil {
			return nil, err
		}
		c.In["promptIdentifier"] = p.ID
		out, err := c.Default()
		if r := c.Res; err == nil && r != nil {
			r.Data["version"] = "DRAFT"
			c.Put(r)
			out = c.Fill(r)
		}
		return out, err
	})
	Override(agentSvc, "DeletePrompt", func(c *Call) (map[string]any, error) {
		p, _, err := promptOf(c, c.Op, "Prompt")
		if err != nil {
			return nil, err
		}
		if ver := str(c.In["promptVersion"]); ver != "" && ver != "DRAFT" {
			v := promptVersionOf(p, ver)
			if v == nil {
				return nil, c.NotFound("%s", flowMissing(c.Op, "PromptVersion"))
			}
			var keep []any
			for _, x := range asList(p.Data["_versions"]) {
				if str(aiAmap(x)["version"]) != ver {
					keep = append(keep, x)
				}
			}
			p.Data["_versions"] = keep
			c.Put(p)
			return map[string]any{"id": p.ID, "version": ver}, nil
		}
		c.Svc.Delete(c.Account, c.Region, "Prompt", p.Key)
		return map[string]any{"id": p.ID}, nil
	})
	Override(agentSvc, "CreatePromptVersion", func(c *Call) (map[string]any, error) {
		p, _, err := promptOf(c, c.Op, "Prompt")
		if err != nil {
			return nil, err
		}
		n := int(aiNum(p.Data["_next"])) + 1
		now := agentNow()
		v := map[string]any{"version": strconv.Itoa(n), "createdAt": now, "updatedAt": now}
		for _, k := range []string{"name", "defaultVariant", "variants", "customerEncryptionKeyArn"} {
			if p.Data[k] != nil {
				v[k] = cloneAny(p.Data[k])
			}
		}
		if c.In["description"] != nil {
			v["description"] = c.In["description"]
		}
		p.Data["_next"] = float64(n)
		p.Data["_versions"] = append(asList(p.Data["_versions"]), v)
		c.Put(p)
		return promptVersionOut(c, p, v), nil
	})
	Override(agentSvc, "ListPrompts", func(c *Call) (map[string]any, error) {
		out, err := c.Default()
		if err != nil || str(c.In["promptIdentifier"]) == "" {
			return out, err
		}
		p, _, perr := promptOf(c, c.Op, "Prompt")
		if perr != nil {
			return out, nil
		}
		list := asList(out["promptSummaries"])
		for _, x := range asList(p.Data["_versions"]) {
			v := aiAmap(x)
			s := map[string]any{"arn": p.ARN + ":" + str(v["version"]), "id": p.ID, "name": str(v["name"]), "version": str(v["version"]),
				"createdAt": v["createdAt"], "updatedAt": v["updatedAt"]}
			if v["description"] != nil {
				s["description"] = v["description"]
			}
			list = append(list, s)
		}
		out["promptSummaries"] = list
		return out, nil
	})
}

// flowMu makes a flow's prepare calls take turns: the second of two at once finds the first at work.
var flowMu sync.Mutex

// agentTime is the layout of the timestamps Bedrock Agents shows.
const agentTime = "2006-01-02T15:04:05.000Z"

// aiNewFlowAlias stores an alias that the engine did not make (the built-in test alias of a flow).
func aiNewFlowAlias(c *Call, f *Resource, id string, data map[string]any) {
	arn := f.ARN + "/alias/" + id
	data["id"], data["flowId"], data["arn"] = id, f.ID, arn
	now := time.Now().UTC()
	c.Put(&Resource{Type: "FlowAlias", Key: f.ID + "/" + id, IDs: map[string]string{"flowIdentifier": f.ID, "aliasIdentifier": id}, Name: id, ID: id, ARN: arn,
		Account: c.Account, Region: c.Svc.region(c.Region), Data: data, Created: now, Updated: now})
}

// promptOf finds a prompt by id or ARN; an ARN may end in :<version>, which is returned.
func promptOf(c *Call, op, typ string) (*Resource, string, error) {
	id, ver := str(c.In["promptIdentifier"]), ""
	if i := strings.LastIndex(id, "prompt/"); i >= 0 {
		id = id[i+len("prompt/"):]
	}
	if i := strings.Index(id, ":"); i >= 0 {
		id, ver = id[:i], id[i+1:]
	}
	if r := c.Get("Prompt", id); r != nil {
		r.ID = id
		return r, ver, nil
	}
	return nil, "", c.NotFound("%s", flowMissing(op, typ))
}

func promptVersionOf(p *Resource, v string) map[string]any {
	for _, x := range asList(p.Data["_versions"]) {
		if m := aiAmap(x); str(m["version"]) == v {
			return m
		}
	}
	return nil
}

func promptVersionOut(c *Call, p *Resource, v map[string]any) map[string]any {
	out := map[string]any{"arn": p.ARN + ":" + str(v["version"]), "id": p.ID, "version": str(v["version"]), "createdAt": v["createdAt"], "updatedAt": v["updatedAt"]}
	for _, k := range []string{"name", "defaultVariant", "variants", "description", "customerEncryptionKeyArn"} {
		if v[k] != nil {
			out[k] = v[k]
		}
	}
	return out
}

// flowValidations checks a flow definition as AWS does: connections to nodes that are not there, inputs
// nothing feeds, nodes the input cannot reach, and cycles.
func flowValidations(def map[string]any) []any {
	nodes := map[string]map[string]any{}
	for _, x := range asList(def["nodes"]) {
		n := aiAmap(x)
		nodes[str(n["name"])] = n
	}
	var out []map[string]any
	add := func(typ, sev, msg string, details map[string]any) {
		out = append(out, map[string]any{"type": typ, "severity": sev, "message": msg, "details": details})
	}
	next := map[string][]string{}
	fed := map[string]bool{}
	type edge struct{ name, from, to string }
	var edges []edge
	for _, x := range asList(def["connections"]) {
		cn := aiAmap(x)
		name, src, dst := str(cn["name"]), str(cn["source"]), str(cn["target"])
		_, okS := nodes[src]
		_, okD := nodes[dst]
		if !okS {
			add("UnknownConnectionSource", "Error", fmt.Sprintf("The connection between the nodes '%s' and '%s' references an unknown source node '%s'. Update the connection to reference a valid node that exists in the flow, or add the missing node to the flow.", src, dst, src),
				map[string]any{"unknownConnectionSource": map[string]any{"connection": name}})
		}
		if !okD {
			add("UnknownConnectionTarget", "Error", fmt.Sprintf("The connection between the nodes '%s' and '%s' references an unknown target node '%s'. Update the connection to reference a valid node that exists in the flow, or add the missing node to the flow.", src, dst, dst),
				map[string]any{"unknownConnectionTarget": map[string]any{"connection": name}})
		}
		if okS && okD {
			next[src] = append(next[src], dst)
			edges = append(edges, edge{name, src, dst})
			if str(cn["type"]) == "Data" {
				fed[dst+"\x00"+str(aiAmap(aiAmap(cn["configuration"])["data"])["targetInput"])] = true
			}
		}
	}
	for name, n := range nodes {
		for _, in := range asList(n["inputs"]) {
			iname := str(aiAmap(in)["name"])
			if !fed[name+"\x00"+iname] {
				add("UnfulfilledNodeInput", "Warning", fmt.Sprintf("The input '%s' in node '%s' is undefined. Connect a source value to this input.", iname, name),
					map[string]any{"unfulfilledNodeInput": map[string]any{"node": name, "input": iname}})
			}
		}
	}
	seen := map[string]bool{}
	var walk func(string)
	walk = func(n string) {
		if seen[n] {
			return
		}
		seen[n] = true
		for _, m := range next[n] {
			walk(m)
		}
	}
	for name, n := range nodes {
		if str(n["type"]) == "Input" {
			walk(name)
		}
	}
	for name, n := range nodes {
		if !seen[name] && str(n["type"]) != "Input" {
			add("UnreachableNode", "Warning", fmt.Sprintf("The node '%s' isn't connected to any other nodes. Attach this node to the flow or delete it.", name),
				map[string]any{"unreachableNode": map[string]any{"node": name}})
		}
	}
	// a connection that closes a cycle: its target can already reach its source
	reach := func(from, to string) bool {
		vis := map[string]bool{}
		var f func(string) bool
		f = func(n string) bool {
			if n == to {
				return true
			}
			if vis[n] {
				return false
			}
			vis[n] = true
			for _, m := range next[n] {
				if f(m) {
					return true
				}
			}
			return false
		}
		return f(from)
	}
	for _, e := range edges {
		if reach(e.to, e.from) {
			add("CyclicConnection", "Error", fmt.Sprintf("The connection '%s' between the nodes '%s' and '%s' is part of a cycle. Remove a connection to break the cycle.", e.name, e.from, e.to),
				map[string]any{"cyclicConnection": map[string]any{"connection": e.name}})
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if a, b := str(out[i]["type"]), str(out[j]["type"]); a != b {
			return a < b
		}
		return str(out[i]["message"]) < str(out[j]["message"])
	})
	res := make([]any, len(out))
	for i, m := range out {
		res[i] = m
	}
	return res
}
