package generic

import (
	"strings"
	"testing"

	"github.com/nrndev/pogi/internal/core"
)

// Glue's model answers what the hand-written package leaves out: AWS's wording for errors, and runs that
// a Start call makes and a Get call finds.
func TestGlueModelOps(t *testing.T) {
	s := New(nil, "glue")
	do := func(op string, in map[string]any) (map[string]any, error) {
		return s.Do("000000000000", "us-east-1", op, in)
	}
	_, err := do("GetBlueprint", map[string]any{"Name": "gone"})
	if e, _ := err.(*core.Error); e == nil || e.Code != "EntityNotFoundException" || e.Msg != "Blueprint with given name not found." {
		t.Fatalf("GetBlueprint: %v", err)
	}
	if _, err := do("GetDataQualityRulesetEvaluationRun", map[string]any{"RunId": "bad"}); err == nil || !strings.Contains(err.Error(), "must start with 'dqrun-'") {
		t.Fatalf("a run id without the prefix: %v", err)
	}
	if _, err := do("CreateDataQualityRuleset", map[string]any{"Name": "r", "Ruleset": "this is not dqdl"}); err == nil || !strings.Contains(err.Error(), "cannot be parsed") {
		t.Fatalf("bad ruleset: %v", err)
	}
	if _, err := do("CreateDataQualityRuleset", map[string]any{"Name": "r", "Ruleset": `Rules = [ RowCount > 0, IsComplete "id" ]`}); err != nil {
		t.Fatal(err)
	}
	if out, err := do("ListDataQualityRulesets", nil); err != nil || out["Rulesets"].([]any)[0].(map[string]any)["RuleCount"] != float64(2) {
		t.Fatalf("rule count: %v %v", out, err)
	}
	start := map[string]any{"Role": "r", "DataSource": map[string]any{"GlueTable": map[string]any{"DatabaseName": "d", "TableName": "t"}}}
	out, err := do("StartDataQualityRuleRecommendationRun", start)
	if err != nil {
		t.Fatal(err)
	}
	id := out["RunId"].(string)
	if out, err := do("CancelDataQualityRuleRecommendationRun", map[string]any{"RunId": id}); err != nil || out["Status"] != "STOPPED" {
		t.Fatalf("cancel: %v %v", out, err)
	}
	if _, err := do("CancelDataQualityRuleRecommendationRun", map[string]any{"RunId": "dqrun-absent"}); err == nil {
		t.Fatal("a run nobody started was cancelled")
	}
}
