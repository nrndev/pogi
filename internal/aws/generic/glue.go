package generic

import (
	"regexp"
	"strings"

	"github.com/nrndev/pogi/internal/core"
)

// Glue: the operations that have no code in internal/aws/glue are answered here, from Glue's model (that
// package hands them over). The engine keeps what a create call sends and reads it back; this file adds
// AWS's own wording for the errors, which is what a client matches on.

// glueErr is the error AWS answers with for an operation, by name: its code and its message, where {Member} is
// that member of the request, {acct} the account. It replaces an error of the same kind (not found, already
// exists) that the engine made, whatever its code or words.
var glueErr = map[string]struct{ code, msg string }{
	"CancelDataQualityRuleRecommendationRun": {"EntityNotFoundException", "Cannot find Data Quality Run in account {acct} with id {RunId}"},
	"CancelDataQualityRulesetEvaluationRun":  {"EntityNotFoundException", "Cannot find Data Quality Run in account {acct} with id {RunId}"},
	"CancelMLTaskRun":                        {"EntityNotFoundException", "Cannot find MLTransform in account {acct} with handle {TransformId}"},
	"CancelStatement":                        {"EntityNotFoundException", "Session ID {SessionId} not found"},
	"CreateBlueprint":                        {"AlreadyExistsException", "Blueprint with given name already exists"},
	"CreateClassifier":                       {"AlreadyExistsException", "Classifier {Name} already exists. already exists"},
	"CreateCustomEntityType":                 {"AlreadyExistsException", "A Custom Entity Type with the same name exist in this account"},
	"CreateDataQualityRuleset":               {"AlreadyExistsException", "Another ruleset with the same name already exists: {Name}"},
	"CreateGlossary":                         {"AlreadyExistsException", `{"Message":"A glossary with name '{Name}' already exists."}`},
	"CreateGlossaryTerm":                     {"EntityNotFoundException", `{"Message":"Business glossary {GlossaryIdentifier} not found."}`},
	"CreateWorkflow":                         {"AlreadyExistsException", "Workflow with given name already Exists"},
	"DeleteAttachment":                       {"EntityNotFoundException", `{"Message":"Asset not found: {AssetIdentifier}"}`},
	"DeleteCatalog":                          {"EntityNotFoundException", "Catalog not found."},
	"DeleteClassifier":                       {"EntityNotFoundException", "Classifier {acct}:{Name} not found."},
	"DeleteColumnStatisticsTaskSettings":     {"EntityNotFoundException", "ColumnStatisticsTaskSettings entry for input DatabaseName and TableName does not exist"},
	"DeleteConnectionType":                   {"EntityNotFoundException", "Connection type {ConnectionType} does not exist"},
	"DeleteCustomEntityType":                 {"EntityNotFoundException", "An existing Custom Entity Type: {Name} cannot be found for Account Id {acct}"},
	"DeleteDataQualityRuleset":               {"EntityNotFoundException", "Cannot find Data Quality Ruleset in account {acct} with name {Name}"},
	"DeleteGlueIdentityCenterConfiguration":  {"EntityNotFoundException", "Idc application not found. Need to create glue application first."},
	"DeleteIntegrationResourceProperty":      {"EntityNotFoundException", "Failed to find the resource property with arn {ResourceArn} in the table"},
	"DeleteIntegrationTableProperties":       {"EntityNotFoundException", "Failed to find the sourceTableProperties with sourceArn {ResourceArn} and tableName {TableName}"},
	"DeleteMLTransform":                      {"EntityNotFoundException", "Cannot find MLTransform in account {acct} with handle {TransformId}"},
	"DescribeInboundIntegrations":            {"EntityNotFoundException", "Integration with identifier [{IntegrationArn}] could not be found. The integration might have been deleted, or you provided an incorrect identifier. Check the integration identifier and try again."},
	"DescribeIntegrations":                   {"EntityNotFoundException", "Integration with identifier [{IntegrationIdentifier}] could not be found. The integration might have been deleted, or you provided an incorrect identifier. Check the integration identifier and try again."},
	"GetAsset":                               {"EntityNotFoundException", `{"Message":"Asset not found: {Identifier}"}`},
	"GetAssetType":                           {"EntityNotFoundException", `{"Message":"Asset type {Identifier} not found."}`},
	"GetBlueprint":                           {"EntityNotFoundException", "Blueprint with given name not found."},
	"GetBlueprintRun":                        {"EntityNotFoundException", "Blueprint run with id:{RunId} and blueprint name:{BlueprintName} not found"},
	"GetBlueprintRuns":                       {"EntityNotFoundException", "Entity not found"},
	"GetCatalog":                             {"EntityNotFoundException", "Catalog not found."},
	"GetClassifier":                          {"EntityNotFoundException", "Classifier {Name} not found. not found."},
	"GetColumnStatisticsTaskRun":             {"EntityNotFoundException", "For given input ColumnStatisticsTaskRunId, associated ColumnStatisticsTaskRun does not exist"},
	"GetColumnStatisticsTaskSettings":        {"EntityNotFoundException", "ColumnStatisticsTaskSettings entry for input DatabaseName and TableName does not exist"},
	"GetCustomEntityType":                    {"EntityNotFoundException", "An existing Custom Entity Type: {Name} cannot be found for Account Id {acct}"},
	"GetDashboardUrl":                        {"EntityNotFoundException", "Entity not found"},
	"GetDataQualityModel":                    {"EntityNotFoundException", "Unable to find Model Result"},
	"GetDataQualityResult":                   {"EntityNotFoundException", "Cannot find Data Quality Result in account {acct} with id {ResultId}"},
	"GetDataQualityResultV2":                 {"EntityNotFoundException", "Cannot find Data Quality Result in account {acct} with id {ResultId}"},
	"GetDataQualityRuleRecommendationRun":    {"EntityNotFoundException", "Cannot find Data Quality Run in account {acct} with id {RunId}"},
	"GetDataQualityRuleset":                  {"EntityNotFoundException", "Cannot find Data Quality Ruleset in account {acct} with name {Name}"},
	"GetDataQualityRulesetEvaluationRun":     {"EntityNotFoundException", "Cannot find Data Quality Run in account {acct} with id {RunId}"},
	"GetEntityRecords":                       {"EntityNotFoundException", "Entity Not Found. Please check that the table exists and you have permission to access it. For cross-account access, please set up a Lake Formation Resource link: Entity Not Found"},
	"GetFormType":                            {"EntityNotFoundException", `{"Message":"Metadata form type {Identifier} not found."}`},
	"GetGlossary":                            {"EntityNotFoundException", `{"Message":"Business glossary {Identifier} not found."}`},
	"GetGlossaryTerm":                        {"EntityNotFoundException", `{"Message":"Business glossary term {Identifier} not found."}`},
	"GetGlueIdentityCenterConfiguration":     {"EntityNotFoundException", "Idc application not found. Need to create glue application first."},
	"GetIntegrationTableProperties":          {"EntityNotFoundException", "Failed to find the sourceTableProperties with sourceArn {ResourceArn} and tableName {TableName}"},
	"GetJobBookmark":                         {"EntityNotFoundException", "Continuation for job {JobName} not found"},
	"GetMLTaskRun":                           {"EntityNotFoundException", "No ML Task Run found for {TaskRunId}: in account {acct} for transform {TransformId}"},
	"GetMLTaskRuns":                          {"EntityNotFoundException", "Cannot find MLTransform in account {acct} with handle {TransformId}"},
	"GetMLTransform":                         {"EntityNotFoundException", "Cannot find MLTransform in account {acct} with handle {TransformId}"},
	"GetMaterializedViewRefreshTaskRun":      {"EntityNotFoundException", "Materialized view refresh task run not found"},
	"GetSession":                             {"EntityNotFoundException", "Session {Id} not found."},
	"GetSessionEndpoint":                     {"EntityNotFoundException", "Session {SessionId} not found."},
	"GetStatement":                           {"EntityNotFoundException", "Session ID {SessionId} not found"},
	"GetSystemLogsForJobRun":                 {"EntityNotFoundException", "Job run id not found"},
	"GetSystemLogsForSession":                {"EntityNotFoundException", "Session id not found"},
	"GetUsageProfile":                        {"EntityNotFoundException", "UsageProfile {Name} does not exists"},
	"GetWorkflow":                            {"EntityNotFoundException", "Entity not found"},
	"GetWorkflowRunProperties":               {"EntityNotFoundException", "Entity not found"},
	"PutAttachment":                          {"EntityNotFoundException", `{"Message":"Asset not found: {AssetIdentifier}"}`},
	"PutDataQualityProfileAnnotation":        {"EntityNotFoundException", "Cannot find Data Profile in account {acct} with id {ProfileId}"},
	"ResetJobBookmark":                       {"EntityNotFoundException", "Continuation for job {JobName} not found"},
	"ResumeWorkflowRun":                      {"EntityNotFoundException", "Workflow run with workflow name: {Name} and runId: {RunId} not found"},
	"RunStatement":                           {"EntityNotFoundException", "Entity not found"},
	"StartColumnStatisticsTaskRunSchedule":   {"EntityNotFoundException", "ColumnStatisticsTaskSettings {acct}:{acct}:{DatabaseName}-{TableName} not found."},
	"StartExportLabelsTaskRun":               {"EntityNotFoundException", "Cannot find MLTransform in account {acct} with handle {TransformId}"},
	"StartImportLabelsTaskRun":               {"EntityNotFoundException", "Cannot find MLTransform in account {acct} with handle {TransformId}"},
	"StartMLEvaluationTaskRun":               {"EntityNotFoundException", "Cannot find MLTransform in account {acct} with handle {TransformId}"},
	"StartMLLabelingSetGenerationTaskRun":    {"EntityNotFoundException", "Cannot find MLTransform in account {acct} with handle {TransformId}"},
	"StartMaterializedViewRefreshTaskRun":    {"EntityNotFoundException", "Database {DatabaseName} and/or table {TableName} not found."},
	"StopColumnStatisticsTaskRunSchedule":    {"EntityNotFoundException", "ColumnStatisticsTaskSettings {acct}:{acct}:{DatabaseName}-{TableName} not found."},
	"StopWorkflowRun":                        {"EntityNotFoundException", "Entity not found"},
	"UpdateBlueprint":                        {"EntityNotFoundException", "Blueprint with given name not found."},
	"UpdateColumnStatisticsTaskSettings":     {"EntityNotFoundException", "ColumnStatisticsTaskSettings entry for input DatabaseName and TableName does not exist"},
	"UpdateGlueIdentityCenterConfiguration":  {"EntityNotFoundException", "Idc application not found. Need to create glue application first."},
	"UpdateIntegrationTableProperties":       {"EntityNotFoundException", "The target resource {ResourceArn} is not found."},
}

var gluePlaceholder = regexp.MustCompile(`\{(\w+)\}`)

func glueKind(code string) string {
	switch {
	case strings.Contains(code, "NotFound"):
		return "nf"
	case strings.Contains(code, "AlreadyExists"):
		return "ex"
	}
	return code
}

func init() {
	OnError("glue", func(c *Call, err error) error {
		e, ok := err.(*core.Error)
		want, has := glueErr[c.Op]
		if !ok || !has || glueKind(e.Code) != glueKind(want.code) {
			return err
		}
		msg := gluePlaceholder.ReplaceAllStringFunc(want.msg, func(m string) string {
			if m == "{acct}" {
				return c.Account
			}
			return str(c.In[m[1:len(m)-1]])
		})
		return core.Errorf(400, want.code, "%s", msg)
	})
}

// glueNeeds are operations on something another call made (a run, a statement): without it they are a
// not-found error. typ is the stored type and in the request members that name it.
var glueNeeds = map[string]struct {
	typ string
	in  []string
}{
	"CancelMLTaskRun":                      {"MLTransform", []string{"TransformId"}},
	"GetMLTaskRuns":                        {"MLTransform", []string{"TransformId"}},
	"StartImportLabelsTaskRun":             {"MLTransform", []string{"TransformId"}},
	"StartExportLabelsTaskRun":             {"MLTransform", []string{"TransformId"}},
	"StartMLEvaluationTaskRun":             {"MLTransform", []string{"TransformId"}},
	"StartMLLabelingSetGenerationTaskRun":  {"MLTransform", []string{"TransformId"}},
	"StartColumnStatisticsTaskRunSchedule": {"ColumnStatisticsTaskSetting", []string{"DatabaseName", "TableName"}},
	"StopColumnStatisticsTaskRunSchedule":  {"ColumnStatisticsTaskSetting", []string{"DatabaseName", "TableName"}},
	"GetStatement":                         {"Session", []string{"SessionId"}},
	"RunStatement":                         {"Session", []string{"SessionId"}},
	"CancelStatement":                      {"Session", []string{"SessionId"}},
	"GetSystemLogsForSession":              {"Session", []string{"Id"}},
	"GetBlueprintRuns":                     {"Blueprint", []string{"BlueprintName"}},
	"GetBlueprintRun":                      {"Blueprint", []string{"BlueprintName"}},
	"GetWorkflowRunProperties":             {"Workflow", []string{"Name"}},
	"StopWorkflowRun":                      {"Workflow", []string{"Name"}},
	"ResumeWorkflowRun":                    {"Workflow", []string{"Name"}},
}

// glueLists are operations whose answer is lists that are empty when nothing matches (the engine leaves a
// member nobody stored out).
var glueLists = []string{
	"GetColumnStatisticsTaskRuns", "ListColumnStatisticsTaskRuns", "ListMaterializedViewRefreshTaskRuns",
	"GetMLTaskRuns", "ListDataQualityRuleRecommendationRuns", "ListDataQualityRulesetEvaluationRuns",
	"ListDataQualityStatisticAnnotations", "ListDataQualityStatistics", "UpdateColumnStatisticsForPartition",
	"ListDataQualityResultsV2", "GetWorkflowRuns", "BatchGetDataQualityResult", "ListSessions",
}

func init() {
	for op, n := range glueNeeds {
		Override("glue", op, func(c *Call) (map[string]any, error) {
			ids := make([]string, len(n.in))
			for i, k := range n.in {
				ids[i] = str(c.In[k])
			}
			if c.Get(n.typ, ids...) == nil {
				return nil, c.NotFound("%s not found", n.typ)
			}
			return c.Default()
		})
	}
	for _, op := range glueLists {
		Override("glue", op, func(c *Call) (map[string]any, error) {
			out, err := c.Default()
			if err == nil {
				c.emptyLists(out)
			}
			return out, err
		})
	}
}

// emptyLists sets every list member of the output that the call left out to [].
func (c *Call) emptyLists(out map[string]any) {
	if c.op.out == nil {
		return
	}
	for name, m := range c.op.out.Members {
		if _, has := out[name]; !has && m.sh != nil && m.sh.Type == "list" {
			out[name] = []any{}
		}
	}
}

// ---- deletes that answer with the name, batch gets ----

func init() {
	// Deleting what is not there is not an error for these: AWS answers with the name either way.
	for op, member := range map[string]string{"DeleteWorkflow": "Name", "DeleteBlueprint": "Name", "DeleteSession": "Id"} {
		Override("glue", op, func(c *Call) (map[string]any, error) {
			if _, err := c.Default(); err != nil && glueKind(err.(*core.Error).Code) != "nf" {
				return nil, err
			}
			return map[string]any{member: c.In[member]}, nil
		})
	}
	for _, b := range []struct{ op, typ, in, found, gone string }{
		{"BatchGetBlueprints", "Blueprint", "Names", "Blueprints", "MissingBlueprints"},
		{"BatchGetCustomEntityTypes", "CustomEntityType", "Names", "CustomEntityTypes", "CustomEntityTypesNotFound"},
		{"BatchGetWorkflows", "Workflow", "Names", "Workflows", "MissingWorkflows"},
	} {
		Override("glue", b.op, func(c *Call) (map[string]any, error) {
			have, gone := []any{}, []any{}
			item := c.op.out.Members[b.found].sh.Member.sh
			names, _ := c.In[b.in].([]any)
			for _, n := range names {
				if r := c.Get(b.typ, str(n)); r != nil {
					have = append(have, c.fillItem(item, r, b.found))
				} else {
					gone = append(gone, n)
				}
			}
			return map[string]any{b.found: have, b.gone: gone}, nil
		})
	}
}

// ---- data quality runs ----

// glueRun is a run that a Start call makes and a Get, a Cancel and a List call look up.
type glueRun struct {
	typ, id, prefix          string
	start, get, cancel, list string
}

var glueRuns = []glueRun{
	{"DataQualityRuleRecommendationRun", "RunId", "dqrun-", "StartDataQualityRuleRecommendationRun", "GetDataQualityRuleRecommendationRun", "CancelDataQualityRuleRecommendationRun", "ListDataQualityRuleRecommendationRuns"},
	{"DataQualityRulesetEvaluationRun", "RunId", "dqrun-", "StartDataQualityRulesetEvaluationRun", "GetDataQualityRulesetEvaluationRun", "CancelDataQualityRulesetEvaluationRun", "ListDataQualityRulesetEvaluationRuns"},
}

func init() {
	for _, r := range glueRuns {
		checkID := func(c *Call) error {
			if id := str(c.In[r.id]); !strings.HasPrefix(id, r.prefix) {
				return c.Err("InvalidInputException", "Invalid RunId: must start with '%s'", r.prefix)
			}
			return nil
		}
		Override("glue", r.start, func(c *Call) (map[string]any, error) {
			switch r.typ {
			case "DataQualityRuleRecommendationRun":
				ds, _ := c.In["DataSource"].(map[string]any)
				if ds["GlueTable"] == nil && ds["DataQualityGlueTable"] == nil {
					return nil, c.Err("InvalidInputException", "Invalid DataSource: Must contain either GlueTable or DataQualityGlueTable")
				}
			case "DataQualityRulesetEvaluationRun":
				names, _ := c.In["RulesetNames"].([]any)
				if len(names) == 0 {
					return nil, c.Err("InvalidInputException", "At least one ruleset name must be provided.")
				}
				for _, n := range names {
					if c.Get("DataQualityRuleset", str(n)) == nil {
						return nil, c.Err("EntityNotFoundException", "Cannot find Data Quality Ruleset in account %s with name %s", c.Account, str(n))
					}
				}
			}
			id := r.prefix + strings.ReplaceAll(core.UUID(), "-", "")
			data := map[string]any{"Status": "RUNNING", r.id: id}
			for k, v := range c.In {
				data[k] = v
			}
			now := c.now()
			c.Put(&Resource{Type: r.typ, Key: id, Name: id, ID: id, Account: c.Account, Region: c.Region, Data: data, Created: now, Updated: now})
			return map[string]any{r.id: id}, nil
		})
		Override("glue", r.get, func(c *Call) (map[string]any, error) {
			if err := checkID(c); err != nil {
				return nil, err
			}
			run := c.Get(r.typ, str(c.In[r.id]))
			if run == nil {
				return nil, c.NotFound("Cannot find Data Quality Run in account %s with id %s", c.Account, str(c.In[r.id]))
			}
			return c.Fill(run), nil
		})
		Override("glue", r.cancel, func(c *Call) (map[string]any, error) {
			if err := checkID(c); err != nil {
				return nil, err
			}
			run := c.Get(r.typ, str(c.In[r.id]))
			if run == nil {
				return nil, c.NotFound("Cannot find Data Quality Run in account %s with id %s", c.Account, str(c.In[r.id]))
			}
			run.Data["Status"] = "STOPPED"
			c.Put(run)
			return map[string]any{r.id: run.ID, "Status": "STOPPED"}, nil
		})
	}
}

// ---- data quality rulesets ----

var dqdl = regexp.MustCompile(`(?s)^\s*(Rules|Metrics|Analyzers)\s*=\s*\[.*\]\s*(\z|(Rules|Metrics|Analyzers)\s*=)`)

// dqRuleCount counts the rules of a DQDL ruleset: the entries of its Rules list, split at the commas that are
// not inside brackets, parentheses or quotes.
func dqRuleCount(rs string) int {
	i := strings.Index(rs, "[")
	j := strings.LastIndex(rs, "]")
	if i < 0 || j < i || strings.TrimSpace(rs[i+1:j]) == "" {
		return 0
	}
	n, depth, quote := 1, 0, false
	for _, ch := range rs[i+1 : j] {
		switch {
		case ch == '"':
			quote = !quote
		case quote:
		case ch == '[' || ch == '(' || ch == '{':
			depth++
		case ch == ']' || ch == ')' || ch == '}':
			depth--
		case ch == ',' && depth == 0:
			n++
		}
	}
	return n
}

func init() {
	for _, op := range []string{"CreateDataQualityRuleset", "UpdateDataQualityRuleset"} {
		Override("glue", op, func(c *Call) (map[string]any, error) {
			if rs, has := c.In["Ruleset"].(string); has {
				if !dqdl.MatchString(rs) {
					return nil, c.Err("InvalidInputException", "DataQuality rules cannot be parsed")
				}
				c.In["RuleCount"] = float64(dqRuleCount(rs))
			}
			if op == "CreateDataQualityRuleset" {
				c.In["Identifier"] = "dqruleset-" + strings.ReplaceAll(core.UUID(), "-", "")
			}
			out, err := c.Default()
			if err != nil {
				return nil, err
			}
			if r := c.Get("DataQualityRuleset", str(c.In["Name"])); r != nil {
				c.dqOut(out, r)
			}
			return out, nil
		})
	}
	Override("glue", "GetDataQualityRuleset", func(c *Call) (map[string]any, error) {
		out, err := c.Default()
		if err == nil {
			if r := c.Get("DataQualityRuleset", str(c.In["Name"])); r != nil {
				c.dqOut(out, r)
			}
		}
		return out, err
	})
	Override("glue", "ListDataQualityRulesets", func(c *Call) (map[string]any, error) {
		out, err := c.Default()
		if err != nil {
			return nil, err
		}
		if f, _ := c.In["Filter"].(map[string]any); str(f["Name"]) != "" {
			var keep []any
			rs, _ := out["Rulesets"].([]any)
			for _, x := range rs {
				if m, _ := x.(map[string]any); strings.HasPrefix(str(m["Name"]), str(f["Name"])) {
					keep = append(keep, x)
				}
			}
			out["Rulesets"] = keep
		}
		c.emptyLists(out)
		return out, nil
	})
}

// dqOut adds what AWS answers with beyond the model for a ruleset: its text, target and times.
func (c *Call) dqOut(out map[string]any, r *Resource) {
	for _, k := range []string{"Description", "Ruleset", "TargetTable", "Identifier"} {
		if v, has := r.Data[k]; has && out[k] == nil {
			out[k] = v
		}
	}
	out["CreatedOn"], out["LastModifiedOn"] = float64(r.Created.UnixMilli())/1000, float64(r.Updated.UnixMilli())/1000
}
