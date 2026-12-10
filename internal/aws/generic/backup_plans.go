package generic

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strings"

	"github.com/nrndev/pogi/internal/core"
)

// AWS Backup plans, their versions, backup selections and the plan templates. A plan is stored with all its
// versions; each change of its content makes a new version, and the old ones stay readable by version ID.

const bkPlan, bkSel = "BackupPlan", "BackupSelection"

var (
	bkUUID = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	bkCron = regexp.MustCompile(`^cron\(\S+( \S+){5}\)$`)
	bkVArn = regexp.MustCompile(`^arn:aws[a-z-]*:backup:[a-z0-9-]+:\d{12}:backup-vault:[a-zA-Z0-9\-_]{2,50}$`)
)

func bkNewVersion() string { return base64.StdEncoding.EncodeToString([]byte(core.UUID())) }

func bkMap(v any) map[string]any { m, _ := v.(map[string]any); return m }

// bkClone copies JSON-shaped data deeply.
func bkClone(v any) any {
	b, _ := json.Marshal(v)
	var out any
	json.Unmarshal(b, &out)
	return out
}

// bkLifecycle checks a lifecycle: it must keep a vault's data in cold storage at least 90 days.
func bkLifecycle(l map[string]any) error {
	mv, hasMv := l["MoveToColdStorageAfterDays"].(float64)
	del, hasDel := l["DeleteAfterDays"].(float64)
	if hasMv && hasDel && del < mv+90 {
		return bkE(400, "InvalidParameterValueException", "ERROR_3011", "90", "Invalid lifecycle. DeleteAfterDays cannot be less than 90 days apart from MoveToColdStorageAfterDays")
	}
	return nil
}

// bkRules checks the rules of a plan and returns them in the form AWS stores them: defaults filled in, a RuleId
// for each rule (kept when an older version has a rule of that name).
// bkRuleLifecycle is bkLifecycle's refusal as a plan's rules word it.
func bkRuleLifecycle(l map[string]any) error {
	err := bkLifecycle(l)
	if err == nil {
		return nil
	}
	return bkE(400, "InvalidParameterValueException", "ERROR_3011", "90", "Error in some rules due to : %s", core.AsError(err).Msg)
}

func bkRules(c *Call, plan map[string]any, old []any) ([]any, error) {
	rules := asList(plan["Rules"])
	if len(rules) == 0 {
		return nil, bkE(400, "MissingParameterValueException", "ERROR_4202", "", "No rules are set")
	}
	var out []any
	for _, r := range rules {
		in := bkMap(r)
		if in == nil {
			continue
		}
		rule := bkClone(in).(map[string]any)
		if c.Get("BackupVault", str(rule["TargetBackupVaultName"])) == nil && str(rule["TargetLogicallyAirGappedBackupVaultArn"]) == "" {
			return nil, bkE(400, "InvalidParameterValueException", "ERROR_3201", "", "A Backup vault does not exist")
		}
		if _, ok := rule["ScheduleExpression"]; !ok {
			rule["ScheduleExpression"] = "cron(0 5 ? * * *)"
		}
		if s := str(rule["ScheduleExpression"]); !bkCron.MatchString(s) {
			return nil, bkE(400, "InvalidParameterValueException", "ERROR_3015", "Cron expression is not valid: Invalid cron expression", "Error in some rules due to : Cron expression is not valid: Invalid cron expression")
		}
		for k, v := range map[string]any{"ScheduleExpressionTimezone": "Etc/UTC", "StartWindowMinutes": float64(480), "CompletionWindowMinutes": float64(10080)} {
			if _, ok := rule[k]; !ok {
				rule[k] = v
			}
		}
		if l := bkMap(rule["Lifecycle"]); l != nil {
			if err := bkRuleLifecycle(l); err != nil {
				return nil, err
			}
		}
		for _, ca := range asList(rule["CopyActions"]) {
			m := bkMap(ca)
			if !bkVArn.MatchString(str(m["DestinationBackupVaultArn"])) {
				return nil, bkE(400, "InvalidParameterValueException", "ERROR_2307", "", "Invalid backup vault ARN")
			}
			if l := bkMap(m["Lifecycle"]); l != nil {
				if err := bkRuleLifecycle(l); err != nil {
					return nil, err
				}
			}
		}
		rule["RuleId"] = core.UUID()
		out = append(out, rule)
	}
	return out, nil
}

func bkPlanID(c *Call) (string, error) {
	id := str(c.In["BackupPlanId"])
	if !bkUUID.MatchString(id) {
		return "", bkE(400, "InvalidParameterValueException", "ERROR_3208", "", "Invalid Backup plan ID")
	}
	return id, nil
}

// bkPlanGone is the error of a plan that is not there.
func bkPlanGone() error {
	return bkE(400, "ResourceNotFoundException", "ERROR_2202", "", "Failed reading Backup plan with provided version")
}

func bkVersions(r *Resource) []map[string]any {
	var out []map[string]any
	for _, v := range asList(r.Data["_versions"]) {
		if m := bkMap(v); m != nil {
			out = append(out, m)
		}
	}
	return out
}

// bkPlanOut is the plan of a version, in the form of GetBackupPlan and the list calls.
func bkPlanHead(r *Resource, v map[string]any) map[string]any {
	out := map[string]any{"BackupPlanArn": r.ARN, "BackupPlanId": r.Key, "VersionId": v["VersionId"], "CreationDate": v["CreationDate"],
		"BackupPlanName": bkMap(v["Plan"])["BackupPlanName"]}
	if x := v["CreatorRequestId"]; x != nil {
		out["CreatorRequestId"] = x
	}
	if x := v["DeletionDate"]; x != nil {
		out["DeletionDate"] = x
	}
	if x := bkMap(v["Plan"])["AdvancedBackupSettings"]; x != nil {
		out["AdvancedBackupSettings"] = x
	}
	return out
}

func bkPlanInput(c *Call) (map[string]any, error) {
	plan := bkMap(c.In["BackupPlan"])
	if plan == nil {
		return nil, bkE(400, "MissingParameterValueException", "", "", "Missing required parameter BackupPlan")
	}
	return plan, nil
}

// bkTemplates are AWS's plan templates.
var bkTemplates = []struct{ id, name string }{
	{"87c0c1ef-254d-4180-8fef-2e76a2c38aaa", "Daily-35day-Retention"},
	{"87c0c1ef-254d-4180-8fef-2e76a2c38aab", "Daily-Monthly-1yr-Retention"},
	{"87c0c1ef-254d-4180-8fef-2e76a2c38aac", "Daily-Weekly-Monthly-5yr-Retention"},
	{"87c0c1ef-254d-4180-8fef-2e76a2c38aad", "Daily-Weekly-Monthly-7yr-Retention"},
}

func bkTemplateRules(name string) []any {
	rule := func(n, cron string, days float64) any {
		return map[string]any{"RuleName": n, "ScheduleExpression": cron, "StartWindowMinutes": float64(480), "Lifecycle": map[string]any{"DeleteAfterDays": days}}
	}
	rules := []any{rule("DailyBackups", "cron(0 5 ? * * *)", 35)}
	switch name {
	case "Daily-Monthly-1yr-Retention":
		rules = append(rules, rule("MonthlyBackups", "cron(0 5 1 * ? *)", 365))
	case "Daily-Weekly-Monthly-5yr-Retention":
		rules = append(rules, rule("WeeklyBackups", "cron(0 5 ? * 1 *)", 90), rule("MonthlyBackups", "cron(0 5 1 * ? *)", 1825))
	case "Daily-Weekly-Monthly-7yr-Retention":
		rules = append(rules, rule("WeeklyBackups", "cron(0 5 ? * 1 *)", 90), rule("MonthlyBackups", "cron(0 5 1 * ? *)", 2555))
	}
	return rules
}

// A plan template as JSON carries a signature over its rules, so that GetBackupPlanFromJSON refuses a template
// that was changed.
type bkTplRule struct {
	RuleName                   string  `json:"ruleName"`
	ScheduleExpression         string  `json:"scheduleExpression,omitempty"`
	ScheduleExpressionTimezone string  `json:"scheduleExpressionTimezone,omitempty"`
	StartWindowMinutes         float64 `json:"startWindowMinutes,omitempty"`
	CompletionWindowMinutes    float64 `json:"completionWindowMinutes,omitempty"`
	Lifecycle                  *struct {
		ToColdStorageAfterDays *float64 `json:"toColdStorageAfterDays,omitempty"`
		ToDeletedAfterDays     *float64 `json:"toDeletedAfterDays,omitempty"`
	} `json:"lifecycle,omitempty"`
}

func bkSign(rules []bkTplRule) string {
	b, _ := json.Marshal(rules)
	h := hmac.New(sha256.New, []byte("pogi-backup-template"))
	h.Write(b)
	sum := h.Sum(nil)
	return "rf6Z35zv1ufalwDeSZ47M" + base64.StdEncoding.EncodeToString(slices.Repeat(sum, 12))[:323]
}

func init() {
	Override("backup", "CreateBackupPlan", func(c *Call) (map[string]any, error) {
		plan, err := bkPlanInput(c)
		if err != nil {
			return nil, err
		}
		rules, err := bkRules(c, plan, nil)
		if err != nil {
			return nil, err
		}
		for _, p := range c.List(bkPlan) {
			if p.Name == str(plan["BackupPlanName"]) {
				return nil, bkE(400, "AlreadyExistsException", "ERROR_1201", "", "Backup plan with the same name already exists")
			}
		}
		id, ver, now := core.UUID(), bkNewVersion(), c.now().Format(time24)
		stored := bkClone(plan).(map[string]any)
		stored["Rules"] = rules
		v := map[string]any{"VersionId": ver, "CreationDate": now, "Plan": stored}
		if x := c.In["CreatorRequestId"]; x != nil {
			v["CreatorRequestId"] = x
		}
		arn := core.ARN("backup", c.Region, c.Account, "backup-plan:"+id)
		r := bkStore(c, bkPlan, id, str(plan["BackupPlanName"]), arn, map[string]any{"_versions": []any{v}}, "BackupPlanId")
		s2Tags(c, r)
		out := map[string]any{"BackupPlanArn": arn, "BackupPlanId": id, "CreationDate": now, "VersionId": ver}
		if a := plan["AdvancedBackupSettings"]; a != nil {
			out["AdvancedBackupSettings"] = a
		}
		return out, nil
	})
	Override("backup", "UpdateBackupPlan", func(c *Call) (map[string]any, error) {
		id, err := bkPlanID(c)
		if err != nil {
			return nil, err
		}
		r := c.Get(bkPlan, id)
		if r == nil {
			return nil, bkE(400, "ResourceNotFoundException", "ERROR_2204", "", "Cannot update the Backup plan. Backup plan does not exist or has been deleted")
		}
		plan, err := bkPlanInput(c)
		if err != nil {
			return nil, err
		}
		vs := bkVersions(r)
		cur := vs[len(vs)-1]
		rules, err := bkRules(c, plan, asList(bkMap(cur["Plan"])["Rules"]))
		if err != nil {
			return nil, err
		}
		stored := bkClone(plan).(map[string]any)
		stored["Rules"] = rules
		// a change of content makes new rule ids; the same content is the same version, so compare without them
		same := bkClone(stored).(map[string]any)
		for i, nr := range asList(same["Rules"]) {
			if old := asList(bkMap(cur["Plan"])["Rules"]); i < len(old) {
				bkMap(nr)["RuleId"] = bkMap(old[i])["RuleId"]
			}
		}
		if reflect.DeepEqual(same, cur["Plan"]) {
			return map[string]any{"BackupPlanArn": r.ARN, "BackupPlanId": id, "CreationDate": cur["CreationDate"], "VersionId": cur["VersionId"]}, nil
		}
		now := c.now().Format(time24)
		cur["DeletionDate"] = now
		vs = append(vs, map[string]any{"VersionId": bkNewVersion(), "CreationDate": now, "Plan": stored})
		r.Data["_versions"] = anyList(vs)
		r.Name = str(plan["BackupPlanName"])
		c.Put(r)
		out := map[string]any{"BackupPlanArn": r.ARN, "BackupPlanId": id, "CreationDate": now, "VersionId": vs[len(vs)-1]["VersionId"]}
		if a := plan["AdvancedBackupSettings"]; a != nil {
			out["AdvancedBackupSettings"] = a
		}
		return out, nil
	})
	Override("backup", "GetBackupPlan", func(c *Call) (map[string]any, error) {
		id, err := bkPlanID(c)
		if err != nil {
			return nil, err
		}
		r := c.Get(bkPlan, id)
		if r == nil {
			return nil, bkPlanGone()
		}
		vs := bkVersions(r)
		v := vs[len(vs)-1]
		if want := str(c.In["VersionId"]); want != "" {
			v = nil
			for _, x := range vs {
				if x["VersionId"] == want {
					v = x
				}
			}
			if v == nil {
				return nil, bkPlanGone()
			}
		}
		out := bkPlanHead(r, v)
		out["BackupPlan"] = v["Plan"]
		delete(out, "BackupPlanName")
		return out, nil
	})
	Override("backup", "DeleteBackupPlan", func(c *Call) (map[string]any, error) {
		id, err := bkPlanID(c)
		if err != nil {
			return nil, err
		}
		r := c.Get(bkPlan, id)
		if r == nil {
			return nil, bkE(400, "ResourceNotFoundException", "", "", "Failed reading latest version of backup plan %s - backup plan does not exist!", core.ARN("backup", c.Region, c.Account, "backup-plan:"+id))
		}
		for _, s := range c.List(bkSel) {
			if s.Data["BackupPlanId"] == id {
				return nil, bkE(400, "InvalidRequestException", "ERROR_9201", "", "Related backup plan selections must be deleted prior to backup plan deletion")
			}
		}
		vs := bkVersions(r)
		c.Svc.Delete(c.Account, c.Region, bkPlan, id)
		return map[string]any{"BackupPlanArn": r.ARN, "BackupPlanId": id, "DeletionDate": c.now().Format(time24), "VersionId": vs[len(vs)-1]["VersionId"]}, nil
	})
	Override("backup", "ListBackupPlans", func(c *Call) (map[string]any, error) {
		var rows []any
		for _, r := range c.List(bkPlan) {
			vs := bkVersions(r)
			rows = append(rows, bkPlanHead(r, vs[len(vs)-1]))
		}
		page, next, err := costPageOf(c, rows, c.In["NextToken"], c.In["MaxResults"], 1000)
		if err != nil {
			return nil, err
		}
		return map[string]any{"BackupPlansList": page, "NextToken": next}, nil
	})
	Override("backup", "ListBackupPlanVersions", func(c *Call) (map[string]any, error) {
		rows := []any{}
		if r := c.Get(bkPlan, str(c.In["BackupPlanId"])); r != nil {
			vs := bkVersions(r)
			for _, v := range slices.Backward(vs) {
				rows = append(rows, bkPlanHead(r, v))
			}
		}
		page, next, err := costPageOf(c, rows, c.In["NextToken"], c.In["MaxResults"], 1000)
		if err != nil {
			return nil, err
		}
		return map[string]any{"BackupPlanVersionsList": page, "NextToken": next}, nil
	})
	Override("backup", "ExportBackupPlanTemplate", func(c *Call) (map[string]any, error) {
		r := c.Get(bkPlan, str(c.In["BackupPlanId"]))
		if r == nil {
			return nil, bkE(400, "ResourceNotFoundException", "ERROR_2205", "", "Cannot find Backup plan")
		}
		vs := bkVersions(r)
		var rules []bkTplRule
		for _, x := range asList(bkMap(vs[len(vs)-1]["Plan"])["Rules"]) {
			m := bkMap(x)
			t := bkTplRule{RuleName: str(m["RuleName"]), ScheduleExpression: str(m["ScheduleExpression"]), ScheduleExpressionTimezone: str(m["ScheduleExpressionTimezone"])}
			t.StartWindowMinutes, _ = m["StartWindowMinutes"].(float64)
			t.CompletionWindowMinutes, _ = m["CompletionWindowMinutes"].(float64)
			if l := bkMap(m["Lifecycle"]); l != nil {
				t.Lifecycle = &struct {
					ToColdStorageAfterDays *float64 `json:"toColdStorageAfterDays,omitempty"`
					ToDeletedAfterDays     *float64 `json:"toDeletedAfterDays,omitempty"`
				}{}
				if f, ok := l["MoveToColdStorageAfterDays"].(float64); ok {
					t.Lifecycle.ToColdStorageAfterDays = &f
				}
				if f, ok := l["DeleteAfterDays"].(float64); ok {
					t.Lifecycle.ToDeletedAfterDays = &f
				}
			}
			rules = append(rules, t)
		}
		b, _ := json.Marshal(struct {
			TemplateRules []bkTplRule `json:"templateRules"`
			Signature     string      `json:"signature"`
		}{rules, bkSign(rules)})
		return map[string]any{"BackupPlanTemplateJson": string(b)}, nil
	})
	Override("backup", "GetBackupPlanFromJSON", func(c *Call) (map[string]any, error) {
		var doc struct {
			TemplateRules []bkTplRule `json:"templateRules"`
			Signature     string      `json:"signature"`
		}
		if json.Unmarshal([]byte(str(c.In["BackupPlanTemplateJson"])), &doc) != nil || doc.Signature != bkSign(doc.TemplateRules) {
			return nil, bkE(400, "InvalidRequestException", "ERROR_9203", "", "Invalid Backup plan signature")
		}
		var rules []any
		for _, t := range doc.TemplateRules {
			r := map[string]any{"RuleName": t.RuleName, "ScheduleExpression": t.ScheduleExpression, "ScheduleExpressionTimezone": t.ScheduleExpressionTimezone,
				"StartWindowMinutes": t.StartWindowMinutes, "CompletionWindowMinutes": t.CompletionWindowMinutes}
			if t.Lifecycle != nil {
				l := map[string]any{}
				if t.Lifecycle.ToColdStorageAfterDays != nil {
					l["MoveToColdStorageAfterDays"] = *t.Lifecycle.ToColdStorageAfterDays
				}
				if t.Lifecycle.ToDeletedAfterDays != nil {
					l["DeleteAfterDays"] = *t.Lifecycle.ToDeletedAfterDays
				}
				r["Lifecycle"] = l
			}
			rules = append(rules, r)
		}
		return map[string]any{"BackupPlan": map[string]any{"Rules": rules}}, nil
	})
	Override("backup", "ListBackupPlanTemplates", func(c *Call) (map[string]any, error) {
		var rows []any
		for _, t := range bkTemplates {
			rows = append(rows, map[string]any{"BackupPlanTemplateId": t.id, "BackupPlanTemplateName": t.name})
		}
		page, next, err := costPageOf(c, rows, c.In["NextToken"], c.In["MaxResults"], 1000)
		if err != nil {
			return nil, err
		}
		return map[string]any{"BackupPlanTemplatesList": page, "NextToken": next}, nil
	})
	Override("backup", "GetBackupPlanFromTemplate", func(c *Call) (map[string]any, error) {
		for _, t := range bkTemplates {
			if t.id == str(c.In["BackupPlanTemplateId"]) {
				return map[string]any{"BackupPlanDocument": map[string]any{"Rules": bkTemplateRules(t.name)}}, nil
			}
		}
		return nil, bkE(400, "InvalidParameterValueException", "ERROR_3215", "", "Invalid Backup plan template ID")
	})

	// Selections: which resources a plan protects.
	Override("backup", "CreateBackupSelection", func(c *Call) (map[string]any, error) {
		planID := str(c.In["BackupPlanId"])
		if c.Get(bkPlan, planID) == nil {
			return nil, bkE(400, "ResourceNotFoundException", "ERROR_2306", "", "Cannot find Backup plan with ID")
		}
		in := bkMap(c.In["BackupSelection"])
		if in == nil {
			return nil, bkE(400, "MissingParameterValueException", "", "", "Missing required parameter BackupSelection")
		}
		if err := bkCheckRole(c, str(in["IamRoleArn"]), len(asList(in["ListOfTags"])) > 0); err != nil {
			return nil, err
		}
		if len(asList(in["ListOfTags"])) == 0 && len(asList(in["Resources"])) == 0 && len(asList(in["NotResources"])) == 0 && len(bkMap(in["Conditions"])) == 0 {
			return nil, bkE(400, "InvalidParameterValueException", "", "", "Invalid backup selection. Either 'ListOfTags' or 'Resources' section must be non-empty.")
		}
		sel := bkClone(in).(map[string]any)
		for _, t := range asList(sel["ListOfTags"]) {
			if m := bkMap(t); m != nil {
				m["ConditionType"] = strings.ToUpper(str(m["ConditionType"]))
			}
		}
		for _, o := range c.List(bkSel) {
			if o.Data["BackupPlanId"] == planID && reflect.DeepEqual(o.Data["BackupSelection"], sel) {
				return nil, bkE(400, "AlreadyExistsException", "ERROR_1301", "", "Backup selection with the same selection document already exists")
			}
		}
		id, now := core.UUID(), c.now().Format(time24)
		d := map[string]any{"BackupPlanId": planID, "BackupSelection": sel, "SelectionId": id, "CreationDate": now}
		if x := c.In["CreatorRequestId"]; x != nil {
			d["CreatorRequestId"] = x
		}
		bkStore(c, bkSel, id, str(sel["SelectionName"]), "", d, "SelectionId")
		return map[string]any{"BackupPlanId": planID, "SelectionId": id, "CreationDate": now}, nil
	})
	Override("backup", "GetBackupSelection", func(c *Call) (map[string]any, error) {
		planID, selID := str(c.In["BackupPlanId"]), str(c.In["SelectionId"])
		if c.Get(bkPlan, planID) == nil {
			return nil, bkE(400, "InvalidParameterValueException", "ERROR_2304", "", "Cannot find Backup plan with ID")
		}
		if !bkUUID.MatchString(selID) {
			return nil, bkE(400, "InvalidParameterValueException", "ERROR_3314", "", "Invalid Backup selection ID")
		}
		r := c.Get(bkSel, selID)
		if r == nil || r.Data["BackupPlanId"] != planID {
			return nil, bkE(400, "ResourceNotFoundException", "ERROR_2303", "", "Cannot find Backup selection")
		}
		sel := bkClone(r.Data["BackupSelection"]).(map[string]any)
		for _, k := range []string{"ListOfTags", "Resources", "NotResources"} {
			if sel[k] == nil {
				sel[k] = []any{}
			}
		}
		cond := bkMap(sel["Conditions"])
		if cond == nil {
			cond = map[string]any{}
		}
		for _, k := range []string{"StringEquals", "StringLike", "StringNotEquals", "StringNotLike"} {
			if cond[k] == nil {
				cond[k] = []any{}
			}
		}
		sel["Conditions"] = cond
		out := map[string]any{"BackupPlanId": planID, "SelectionId": selID, "BackupSelection": sel, "CreationDate": r.Data["CreationDate"]}
		if x := r.Data["CreatorRequestId"]; x != nil {
			out["CreatorRequestId"] = x
		}
		return out, nil
	})
	Override("backup", "DeleteBackupSelection", func(c *Call) (map[string]any, error) {
		planID := str(c.In["BackupPlanId"])
		if c.Get(bkPlan, planID) == nil {
			return nil, bkE(400, "InvalidParameterValueException", "ERROR_2302", "", "Cannot find Backup plan with ID")
		}
		if r := c.Get(bkSel, str(c.In["SelectionId"])); r != nil && r.Data["BackupPlanId"] == planID {
			c.Svc.Delete(c.Account, c.Region, bkSel, r.Key)
		}
		return map[string]any{}, nil
	})
	Override("backup", "ListBackupSelections", func(c *Call) (map[string]any, error) {
		rows := []any{}
		for _, r := range c.List(bkSel) {
			if r.Data["BackupPlanId"] != c.In["BackupPlanId"] {
				continue
			}
			row := map[string]any{"BackupPlanId": r.Data["BackupPlanId"], "SelectionId": r.Key, "CreationDate": r.Data["CreationDate"],
				"SelectionName": bkMap(r.Data["BackupSelection"])["SelectionName"], "IamRoleArn": bkMap(r.Data["BackupSelection"])["IamRoleArn"]}
			if x := r.Data["CreatorRequestId"]; x != nil {
				row["CreatorRequestId"] = x
			}
			rows = append(rows, row)
		}
		page, next, err := costPageOf(c, rows, c.In["NextToken"], c.In["MaxResults"], 1000)
		if err != nil {
			return nil, err
		}
		return map[string]any{"BackupSelectionsList": page, "NextToken": next}, nil
	})
}

const time24 = "2006-01-02T15:04:05.000Z07:00"

func anyList(vs []map[string]any) []any {
	out := make([]any, len(vs))
	for i, v := range vs {
		out[i] = v
	}
	return out
}

// bkRoleTrust is what IAM offers: a role's trust policy.
type bkRoleTrust interface {
	RoleTrust(account, name string) (trust string, maxSession int, ok bool)
}

// bkCheckRole refuses a role that AWS Backup cannot assume. Without IAM it accepts every role. A selection by tag
// also needs a role that has a policy attached (the service role policy lets it call tag:GetResources).
func bkCheckRole(c *Call, arn string, byTag bool) error {
	h := c.Svc.h
	if h == nil {
		return nil
	}
	iam, ok := h.Service("iam").(bkRoleTrust)
	if !ok {
		return nil
	}
	_, _, acct, res, okArn := core.ParseARN(arn)
	if !okArn || !strings.HasPrefix(res, "role/") {
		return bkE(400, "InvalidParameterValueException", "ERROR_3017", "", "IAM Role cannot be assumed by AWS Backup")
	}
	name := res[strings.LastIndex(res, "/")+1:]
	trust, _, found := iam.RoleTrust(acct, name)
	if !found || !strings.Contains(trust, "backup.amazonaws.com") {
		return bkE(400, "InvalidParameterValueException", "ERROR_3017", "", "IAM Role cannot be assumed by AWS Backup")
	}
	if byTag {
		form := url.Values{"Action": {"ListAttachedRolePolicies"}, "Version": {"2010-05-08"}, "RoleName": {name}}
		st, _, body := h.Do(acct, c.Region, "iam", http.MethodPost, "/", http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}, []byte(form.Encode()))
		if st == http.StatusOK && !strings.Contains(string(body), "<PolicyArn>") {
			return bkE(400, "InvalidParameterValueException", "ERROR_3018", "", "IAM Role is not authorized to call tag:GetResources")
		}
	}
	return nil
}
