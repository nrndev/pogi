package generic

// Systems Manager's SDK model lacks some rules AWS enforces: the length bounds and patterns its recorded
// answers show. This adds them to the model, for the shared input check (limits.go). The shapes are named
// in the SDK model; limitrules.go says which of them AWS checks the pattern of.

type ssmRule struct {
	pattern  string
	min, max float64 // 0 leaves the model's bound as it is
}

var ssmRules = map[string]ssmRule{
	"CommandFilterList":              {max: 6}, // one filter for each of the six keys
	"CommandFilterValue":             {pattern: `^.{1,128}$`},
	"CommandId":                      {pattern: `^[A-Fa-f0-9]{8}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{12}$`},
	"CommandPluginName":              {pattern: `^.{4,128}$`, max: 128},
	"DocumentARN":                    {pattern: `^[a-zA-Z0-9_\-.:/]{3,200}$`, max: 200},
	"DocumentVersion":                {max: 8},
	"InstanceId":                     {min: 10, max: 20},
	"InventoryItemCaptureTime":       {max: 20},
	"InstanceInformationFilterValue": {pattern: `^.{1,100000}$`, max: 100000},
	"ParameterStringFilterKey":       {pattern: `tag:.+|Name|Type|KeyId|Path|Label|Tier|DataType`},
	"PatchComplianceMaxResults":      {min: 1, max: 50},
	"SessionFilterValue":             {pattern: `^.{1,400}$`},
	"SessionId":                      {pattern: `^[a-zA-Z0-9-_:+@.=,]{1,105}$`},
	"SessionManagerParameterName":    {pattern: `^.{1,255}$`},
	"SessionTarget":                  {pattern: `^[a-zA-Z0-9_:-]{1,400}$`},
	"BaselineId":                     {pattern: `^(pb-[0-9a-f]{17})|(arn.*)$`},
	"OpsItemArn":                     {pattern: `arn:(aws[a-zA-Z-]*)?:ssm:[a-z0-9-\.]{0,63}:[0-9]{12}:opsitem/(oi)-[0-9a-f]{12}`},
}

func init() {
	modelPatches["ssm"] = func(m *model) {
		for name, r := range ssmRules {
			sh := m.shapes[name]
			if sh == nil {
				continue
			}
			if r.pattern != "" {
				sh.Pattern = r.pattern
			}
			if r.min != 0 {
				sh.Min = &r.min
			}
			if r.max != 0 {
				max := r.max
				sh.Max = &max
			}
		}
		// A maintenance window's Automation task takes two more version keywords than other runbook calls do.
		if p, v := m.shapes["MaintenanceWindowAutomationParameters"], m.shapes["DocumentVersion"]; p != nil && v != nil {
			c := *v
			c.Name = "MaintenanceWindowAutomationDocumentVersion"
			c.Pattern = `([$]LATEST|[$]DEFAULT|[$]APPROVED|[$]PENDING_REVIEW|^[1-9][0-9]*$)`
			m.shapes[c.Name] = &c
			p.Members["DocumentVersion"].Shape, p.Members["DocumentVersion"].sh = c.Name, &c
		}
	}
}
