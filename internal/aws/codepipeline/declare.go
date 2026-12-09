package codepipeline

import (
	_ "embed"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/nrndev/pogi/internal/core"
)

// catalog.json holds the action types AWS and its partners publish, and the
// rule types, as the CodePipeline recordings of the AWS evaluation suite
// (CC0) list them. "{{region}}" in it stands for the request's region.
//
//go:embed catalog.json
var catalogJSON []byte

type catalogT struct {
	AWS        []map[string]any `json:"AWS"`
	ThirdParty []map[string]any `json:"ThirdParty"`
	Rules      []map[string]any `json:"rules"`
}

var catalog = sync.OnceValue(func() (c catalogT) {
	if err := json.Unmarshal(catalogJSON, &c); err != nil {
		panic("codepipeline catalog.json: " + err.Error())
	}
	return
})

var urlHost = regexp.MustCompile(`https?://[^/"\\{]+`)

// render shows catalog entries for a request: "{{region}}" becomes its
// region, and the hosts of the console and partner URLs become pogi's own,
// the one host a caller of pogi can use.
func render(list []map[string]any, c *core.Ctx) json.RawMessage {
	b, _ := json.Marshal(list)
	out := strings.ReplaceAll(string(b), "{{region}}", c.Region)
	return json.RawMessage(urlHost.ReplaceAllString(out, "http://"+c.Host))
}

type typeID struct{ Category, Owner, Provider, Version string }

// publishedType finds an AWS or partner action type in the catalog.
func publishedType(id typeID) map[string]any {
	cat := catalog()
	for _, t := range append(append([]map[string]any{}, cat.AWS...), cat.ThirdParty...) {
		got, _ := t["id"].(map[string]any)
		if got["category"] == id.Category && got["owner"] == id.Owner && got["provider"] == id.Provider && got["version"] == id.Version {
			return t
		}
	}
	return nil
}

// count reads a minimumCount or maximumCount of an action type's artifact details.
func count(t map[string]any, details, field string) int {
	d, _ := t[details].(map[string]any)
	n, _ := d[field].(float64)
	return int(n)
}

// roleMissing asks IAM whether the role exists. Without IAM, or when IAM
// fails some other way, it says no.
func (s *Service) roleMissing(c *core.Ctx, arn string) bool {
	_, _, _, res, ok := core.ParseARN(arn)
	if !ok {
		return true
	}
	form := url.Values{"Action": {"GetRole"}, "Version": {"2010-05-08"}, "RoleName": {res[strings.LastIndex(res, "/")+1:]}}
	st, _, body := s.hub.Do(c.Account, c.Region, "iam", http.MethodPost, "/", http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}, []byte(form.Encode()))
	return st == http.StatusNotFound || st == http.StatusBadRequest && strings.Contains(string(body), "NoSuchEntity")
}

// declare checks a declaration as CreatePipeline and UpdatePipeline do and
// fills in what CodePipeline adds: pipeline type, execution mode, run
// orders, empty lists and the "__type" members its JSON carries.
func (s *Service) declare(c *core.Ctx, d map[string]any) error {
	var p decl
	copyJSON(&p, d)
	var v verrs
	v.name("pipeline.name", p.Name, 100)
	if err := v.err(); err != nil {
		return err
	}
	switch {
	case p.Name == "":
		return invalid("ValidationException", "pipeline.name must not be empty")
	case p.RoleArn == "":
		return invalid("InvalidStructureException", "pipeline.roleArn must not be empty")
	case s.roleMissing(c, p.RoleArn):
		return invalid("InvalidStructureException", "CodePipeline is not authorized to perform AssumeRole on role %s", p.RoleArn)
	case len(p.Stages) < 2:
		return invalid("InvalidStructureException", "Pipeline has only %d stage(s). There should be a minimum of 2 stages in a pipeline", len(p.Stages))
	}
	stages := map[string]bool{}
	for _, st := range p.Stages {
		if stages[st.Name] {
			return invalid("InvalidStageDeclarationException", "Stage name '%s' is used more than once", st.Name)
		}
		stages[st.Name] = true
		names := map[string]bool{}
		for _, a := range st.Actions {
			if names[a.Name] {
				return invalid("InvalidActionDeclarationException", "Action name '%s' is used more than once in pipeline stage '%s'", a.Name, st.Name)
			}
			names[a.Name] = true
		}
	}
	var nonSource bool
	for i, st := range p.Stages {
		for _, a := range st.Actions {
			isSource := a.ActionTypeId.Category == "Source"
			nonSource = nonSource || !isSource
			if isSource != (i == 0) && (i == 0 || isSource) {
				return invalid("InvalidStructureException", "Pipeline should start with a stage that only contains source actions")
			}
		}
	}
	if !nonSource {
		return invalid("InvalidStructureException", "Pipeline should contain at least 1 action whose category is not Source")
	}
	if p.ArtifactStore == nil && len(p.ArtifactStores) == 0 {
		return invalid("ValidationException", "Your pipeline must have an artifact store, such as an artifact bucket. Use 'pipeline.artifactStores' to specify an artifact store for each region where you have an action.")
	}
	if p.PipelineType == "" {
		p.PipelineType = "V2"
	}
	if p.PipelineType != "V2" {
		if len(p.Variables) > 0 {
			return invalid("InvalidStructureException", "Pipeline variable can only be used with V2 pipelines")
		}
		if m := p.ExecutionMode; m == "QUEUED" || m == "PARALLEL" {
			return invalid("InvalidStructureException", "QUEUED or PARALLEL mode can only be used with V2 pipelines")
		}
	}
	made := map[string]bool{} // artifacts produced so far
	for _, st := range p.Stages {
		byOrder := map[int][]string{}
		for _, a := range st.Actions {
			if err := s.checkAction(c, a); err != nil {
				return err
			}
		}
		// an action may read what earlier stages and earlier run orders made
		var orders []int
		for _, a := range st.Actions {
			o := max(a.RunOrder, 1)
			if byOrder[o] == nil {
				orders = append(orders, o)
			}
			byOrder[o] = append(byOrder[o], a.Name)
		}
		slices.Sort(orders)
		made2 := map[string]bool{}
		for _, o := range orders {
			for _, a := range st.Actions {
				if max(a.RunOrder, 1) != o {
					continue
				}
				for _, in := range a.InputArtifacts {
					if !made[in.Name] && !made2[in.Name] {
						return invalid("InvalidActionDeclarationException", "Input Artifact Bundle %s in action %s is not declared as Output Artifact Bundle in any of the preceding actions", in.Name, a.Name)
					}
				}
			}
			for _, a := range st.Actions {
				if max(a.RunOrder, 1) == o {
					for _, out := range a.OutputArtifacts {
						made2[out.Name] = true
					}
				}
			}
		}
		for k := range made2 {
			made[k] = true
		}
	}
	d["pipelineType"] = p.PipelineType
	if str(d["executionMode"]) == "" {
		d["executionMode"] = "SUPERSEDED"
	}
	for _, k := range []string{"artifactStore"} {
		markType(d[k], "EncryptionKey")
	}
	if m, ok := d["artifactStores"].(map[string]any); ok {
		for _, st := range m {
			markType(st, "EncryptionKey")
		}
	}
	for _, stage := range d["stages"].([]any) {
		for _, a := range stage.(map[string]any)["actions"].([]any) {
			a := a.(map[string]any)
			if a["runOrder"] == nil {
				a["runOrder"] = 1
			}
			for _, k := range []string{"inputArtifacts", "outputArtifacts"} {
				if a[k] == nil {
					a[k] = []any{}
				}
			}
			if a["configuration"] == nil {
				a["configuration"] = map[string]any{}
			}
			if id, ok := a["actionTypeId"].(map[string]any); ok {
				id["__type"] = "ActionTypeId"
			}
		}
	}
	return nil
}

// markType adds the "__type" member AWS's JSON carries in an artifact
// store's encryption key.
func markType(store any, name string) {
	if m, ok := store.(map[string]any); ok {
		if k, ok := m["encryptionKey"].(map[string]any); ok {
			k["__type"] = name
		}
	}
}

// checkAction checks that an action's type exists and its artifact counts fit.
func (s *Service) checkAction(c *core.Ctx, a action) error {
	id := typeID{a.ActionTypeId.Category, a.ActionTypeId.Owner, a.ActionTypeId.Provider, a.ActionTypeId.Version}
	var t map[string]any
	if id.Owner == "Custom" {
		s.mu.Lock()
		t = s.st.ActionTypes[key(c, id.Category, id.Provider, id.Version)]
		s.mu.Unlock()
		if t != nil {
			t = map[string]any{"inputArtifactDetails": rawMap(t["inputArtifactDetails"]), "outputArtifactDetails": rawMap(t["outputArtifactDetails"])}
		}
	} else {
		t = publishedType(id)
	}
	if t == nil {
		return invalid("InvalidActionDeclarationException", "ActionType (Category: '%s', Provider: '%s', Owner: '%s', Version: '%s') in action '%s' is not available in region '%s'",
			id.Category, id.Provider, id.Owner, id.Version, a.Name, strings.ToUpper(strings.ReplaceAll(c.Region, "-", "_")))
	}
	for _, x := range []struct {
		kind, details string
		n             int
	}{{"input", "inputArtifactDetails", len(a.InputArtifacts)}, {"output", "outputArtifactDetails", len(a.OutputArtifacts)}} {
		if hi := count(t, x.details, "maximumCount"); x.n > hi {
			return invalid("InvalidActionDeclarationException", "Action %s declares %d %s artifacts which is more than the maximum count (%d)", a.Name, x.n, x.kind, hi)
		}
		if lo := count(t, x.details, "minimumCount"); x.n < lo {
			return invalid("InvalidActionDeclarationException", "Action %s declares %d %s artifacts which is less than the minimum count (%d)", a.Name, x.n, x.kind, lo)
		}
	}
	return nil
}

// rawMap reads a stored JSON object.
func rawMap(v any) map[string]any {
	var m map[string]any
	switch x := v.(type) {
	case json.RawMessage:
		json.Unmarshal(x, &m)
	case map[string]any:
		m = x
	}
	return m
}
