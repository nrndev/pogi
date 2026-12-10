package generic

import (
	"cmp"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// AWS Backup: account settings, legal holds, audit frameworks, report plans and report jobs.

const (
	bkHold      = "LegalHold"
	bkFramework = "Framework"
	bkReport    = "ReportPlan"
	bkReportJob = "ReportJob"
	bkSetting   = "BackupSetting"
)

var bkResourceTypeList = []any{"DynamoDB", "EBS", "RDS", "Storage Gateway", "EFS", "Aurora", "Redshift", "DocumentDB", "Neptune", "EC2", "FSx", "VirtualMachine", "SAP HANA on Amazon EC2", "S3", "Timestream", "CloudFormation", "Redshift Serverless", "DSQL", "EKS"}

// bkSettingOf is the settings record of an account and region ("global" or "region"), made on first use.
func bkSettingOf(c *Call, kind string) *Resource {
	if r := c.Get(bkSetting, kind); r != nil {
		return r
	}
	d := map[string]any{}
	if kind == "global" {
		d["GlobalSettings"] = map[string]any{"isCrossAccountBackupEnabled": "false", "isDelegatedAdministratorEnabled": "false", "isMpaEnabled": "false"}
	} else {
		opt := map[string]any{}
		for _, t := range bkResourceTypeList {
			opt[t.(string)] = true
		}
		d["ResourceTypeOptInPreference"] = opt
		d["ResourceTypeManagementPreference"] = map[string]any{"DynamoDB": true, "EFS": true}
	}
	d["LastUpdateTime"] = bkStamp(time.Now())
	return bkStore(c, bkSetting, kind, kind, "", d)
}

func init() {
	Override("backup", "GetSupportedResourceTypes", func(c *Call) (map[string]any, error) {
		return map[string]any{"ResourceTypes": bkResourceTypeList}, nil
	})
	Override("backup", "DescribeGlobalSettings", func(c *Call) (map[string]any, error) {
		r := bkSettingOf(c, "global")
		return map[string]any{"GlobalSettings": r.Data["GlobalSettings"], "LastUpdateTime": r.Data["LastUpdateTime"]}, nil
	})
	Override("backup", "UpdateGlobalSettings", func(c *Call) (map[string]any, error) {
		r := bkSettingOf(c, "global")
		g := bkMap(r.Data["GlobalSettings"])
		for k, v := range bkMap(c.In["GlobalSettings"]) {
			g[k] = v
		}
		r.Data["LastUpdateTime"] = bkStamp(time.Now())
		c.Put(r)
		return map[string]any{}, nil
	})
	Override("backup", "DescribeRegionSettings", func(c *Call) (map[string]any, error) {
		r := bkSettingOf(c, "region")
		return map[string]any{"ResourceTypeManagementPreference": r.Data["ResourceTypeManagementPreference"], "ResourceTypeOptInPreference": r.Data["ResourceTypeOptInPreference"]}, nil
	})
	Override("backup", "UpdateRegionSettings", func(c *Call) (map[string]any, error) {
		r := bkSettingOf(c, "region")
		for _, k := range []string{"ResourceTypeManagementPreference", "ResourceTypeOptInPreference"} {
			m := bkMap(r.Data[k])
			for n, v := range bkMap(c.In[k]) {
				m[n] = v
			}
		}
		c.Put(r)
		return map[string]any{}, nil
	})
}

// ---- legal holds ----

func bkHoldOr400(c *Call) (*Resource, error) {
	if r := c.Get(bkHold, strings.ToUpper(str(c.In["LegalHoldId"]))); r != nil {
		return r, nil
	}
	return nil, bkTableErr(c, false)
}

// bkEpoch is a request time (epoch seconds) as the stored text.
func bkEpoch(v any) any {
	if f, ok := v.(float64); ok {
		return bkStamp(time.Unix(int64(f), int64(f*1000)%1000*1e6))
	}
	return v
}

// bkHeld says whether an active legal hold covers the recovery point.
func bkHeld(c *Call, rp *Resource) bool {
	for _, h := range c.List(bkHold) {
		if h.Data["Status"] == "ACTIVE" && bkHoldCovers(h, rp) {
			return true
		}
	}
	return false
}

func bkHoldCovers(h, rp *Resource) bool {
	sel := bkMap(h.Data["RecoveryPointSelection"])
	vaults := s2Names(sel["VaultNames"])
	ids := s2Names(sel["ResourceIdentifiers"])
	if len(vaults) > 0 && !slices.Contains(vaults, "*") && !slices.Contains(vaults, str(rp.Data["BackupVaultName"])) {
		return false
	}
	if len(ids) > 0 && !slices.Contains(ids, str(rp.Data["ResourceArn"])) {
		return false
	}
	if len(vaults)+len(ids) == 0 {
		return false
	}
	created, _ := time.Parse(time24, str(rp.Data["CreationDate"]))
	dr := bkMap(sel["DateRange"])
	from, _ := time.Parse(time24, str(dr["FromDate"]))
	to, _ := time.Parse(time24, str(dr["ToDate"]))
	return (from.IsZero() || !created.Before(from)) && (to.IsZero() || !created.After(to))
}

func bkHoldRow(r *Resource, full bool) map[string]any {
	d := r.Data
	row := map[string]any{"LegalHoldArn": r.ARN, "LegalHoldId": r.Key, "Title": d["Title"], "Description": d["Description"], "Status": d["Status"], "CancellationDate": d["CancellationDate"]}
	if full {
		row["CreationDate"] = r.Created.UTC().Format(time24)
		row["CancelDescription"] = d["CancelDescription"]
		row["RetainRecordUntil"] = d["RetainRecordUntil"]
		row["RecoveryPointSelection"] = d["RecoveryPointSelection"]
		delete(row, "CancellationDate")
		row["CancellationDate"] = d["CancellationDate"]
	}
	return row
}

func init() {
	Override("backup", "CreateLegalHold", func(c *Call) (map[string]any, error) {
		sel := bkMap(c.In["RecoveryPointSelection"])
		if sel == nil {
			return nil, bkE(400, "MissingParameterValueException", "", "", "Missing Resource Selection.")
		}
		sel = bkClone(sel).(map[string]any)
		if dr := bkMap(sel["DateRange"]); dr != nil {
			dr["FromDate"], dr["ToDate"] = bkEpoch(dr["FromDate"]), bkEpoch(dr["ToDate"])
		}
		id := strings.ToUpper(core.UUID())
		d := map[string]any{"Title": c.In["Title"], "Description": c.In["Description"], "Status": "CREATING", "RecoveryPointSelection": sel}
		r := bkStore(c, bkHold, id, id, core.ARN("backup", c.Region, c.Account, "legal-hold:"+id), d, "LegalHoldId")
		s2Tags(c, r)
		return map[string]any{"Title": d["Title"], "Status": "CREATING", "Description": d["Description"], "LegalHoldId": id, "LegalHoldArn": r.ARN,
			"CreationDate": r.Created.UTC().Format(time24), "RecoveryPointSelection": sel}, nil
	})
	Override("backup", "GetLegalHold", func(c *Call) (map[string]any, error) {
		r, err := bkHoldOr400(c)
		if err != nil {
			return nil, err
		}
		return bkHoldRow(r, true), nil
	})
	Override("backup", "ListLegalHolds", func(c *Call) (map[string]any, error) {
		rows := []any{}
		for _, r := range c.List(bkHold) {
			rows = append(rows, bkHoldRow(r, false))
		}
		page, next, err := bkPage(c, rows)
		if err != nil {
			return nil, err
		}
		return map[string]any{"LegalHolds": page, "NextToken": next}, nil
	})
	Override("backup", "CancelLegalHold", func(c *Call) (map[string]any, error) {
		r, err := bkHoldOr400(c)
		if err != nil {
			return nil, err
		}
		if st := str(r.Data["Status"]); st != "ACTIVE" {
			return nil, bkE(400, "InvalidResourceStateException", "ERROR_22003", st, "Only ACTIVE legal holds can be canceled, the current state of provided legal hold is %s.", st)
		}
		now := time.Now()
		r.Data["Status"], r.Data["CancelDescription"], r.Data["CancellationDate"] = "CANCELING", c.In["CancelDescription"], bkStamp(now)
		if d, ok := c.In["RetainRecordInDays"].(float64); ok {
			r.Data["RetainRecordUntil"] = bkStamp(now.Add(time.Duration(d) * 24 * time.Hour))
		}
		c.Put(r)
		return map[string]any{}, nil
	})
	Override("backup", "ListRecoveryPointsByLegalHold", func(c *Call) (map[string]any, error) {
		h, err := bkHoldOr400(c)
		if err != nil {
			return nil, err
		}
		rows := []any{}
		for _, rp := range c.List(bkPoint) {
			if bkHoldCovers(h, rp) {
				rows = append(rows, map[string]any{"RecoveryPointArn": rp.Data["RecoveryPointArn"], "ResourceArn": rp.Data["ResourceArn"], "ResourceType": rp.Data["ResourceType"], "BackupVaultName": rp.Data["BackupVaultName"]})
			}
		}
		page, next, err := bkPage(c, rows)
		if err != nil {
			return nil, err
		}
		return map[string]any{"RecoveryPoints": page, "NextToken": next}, nil
	})
}

// bkDeploy marks a framework as deploying its controls; the tick settles it after a short while (AWS deploys the
// controls to AWS Config in the background).
func bkDeploy(d map[string]any, state string) {
	d["_deploy"] = state
	d["_deployUntil"] = bkStamp(time.Now().Add(2 * time.Second))
}

func stepFramework(r *Resource, now time.Time) {
	if u, err := time.Parse(time24, str(r.Data["_deployUntil"])); err == nil && strings.HasSuffix(str(r.Data["_deploy"]), "_IN_PROGRESS") && !now.Before(u) {
		r.Data["_deploy"] = "COMPLETED"
	}
}

// stepHold moves a hold along: CREATING becomes ACTIVE and CANCELING becomes CANCELED on the next tick.
func stepHold(r *Resource) {
	switch r.Data["Status"] {
	case "CREATING":
		r.Data["Status"] = "ACTIVE"
	case "CANCELING":
		r.Data["Status"] = "CANCELED"
	}
}

// ---- audit frameworks ----

var bkControls = []string{"BACKUP_PLAN_MIN_FREQUENCY_AND_MIN_RETENTION_CHECK", "BACKUP_RECOVERY_POINT_ENCRYPTED", "BACKUP_RECOVERY_POINT_MANUAL_DELETION_DISABLED",
	"BACKUP_RESOURCES_PROTECTED_BY_BACKUP_PLAN", "BACKUP_RESOURCES_PROTECTED_BY_BACKUP_VAULT_LOCK", "BACKUP_LAST_RECOVERY_POINT_CREATED",
	"BACKUP_RESOURCES_PROTECTED_BY_CROSS_REGION", "BACKUP_RESOURCES_PROTECTED_BY_CROSS_ACCOUNT", "BACKUP_RECOVERY_POINT_MINIMUM_RETENTION_CHECK"}

func bkControlsOf(c *Call) ([]any, error) {
	var out []any
	for _, v := range asList(c.In["FrameworkControls"]) {
		m := bkClone(v).(map[string]any)
		if n := str(m["ControlName"]); !slices.Contains(bkControls, n) {
			return nil, bkE(400, "InvalidParameterValueException", "", "", "You can't create the framework control %s because it is unsupported.", n)
		}
		if m["ControlInputParameters"] == nil {
			m["ControlInputParameters"] = []any{}
		}
		sc := bkMap(m["ControlScope"])
		if sc == nil {
			sc = map[string]any{}
		}
		for _, k := range []string{"ComplianceResourceIds", "ComplianceResourceTypes", "Tags"} {
			if sc[k] == nil {
				sc[k] = nil
			}
		}
		m["ControlScope"] = sc
		out = append(out, m)
	}
	return out, nil
}

func bkFrameworkRow(r *Resource, full bool) map[string]any {
	d := r.Data
	row := map[string]any{"FrameworkName": r.Name, "FrameworkArn": r.ARN, "FrameworkDescription": d["FrameworkDescription"], "CreationTime": r.Created.UTC().Format(time24), "DeploymentStatus": cmp.Or(str(d["_deploy"]), "COMPLETED")}
	if full {
		row["FrameworkControls"] = d["FrameworkControls"]
		row["FrameworkStatus"] = "ACTIVE"
		row["IdempotencyToken"] = d["IdempotencyToken"]
	} else {
		row["NumberOfControls"] = float64(len(asList(d["FrameworkControls"])))
	}
	return row
}

var bkNameOK = regexp.MustCompile(`^[a-zA-Z][_a-zA-Z0-9]{0,255}$`)

func bkConflict(kind, name, account string) error {
	return bkE(http.StatusConflict, "ConflictException", "", "", "Operation failed because of a concurrent update for the %s %s in account %s. Try again later.", kind, name, account)
}

func init() {
	Override("backup", "CreateFramework", func(c *Call) (map[string]any, error) {
		name := str(c.In["FrameworkName"])
		if !bkNameOK.MatchString(name) {
			return nil, bkE(400, "InvalidParameterValueException", "", "", "Invalid framework name %s. Framework names must be between 1 and 256 characters, start with a letter (A-Z and a-z), and consist only of letters, numbers (0-9), and underscores (_). Type a valid framework name.", name)
		}
		ctl, err := bkControlsOf(c)
		if err != nil {
			return nil, err
		}
		if c.Get(bkFramework, name) != nil {
			return nil, c.Exists("%s", name)
		}
		d := map[string]any{"FrameworkDescription": c.In["FrameworkDescription"], "FrameworkControls": ctl, "IdempotencyToken": c.In["IdempotencyToken"]}
		bkDeploy(d, "CREATE_IN_PROGRESS")
		r := bkStore(c, bkFramework, name, name, core.ARN("backup", c.Region, c.Account, "framework:"+name+"-"+core.UUID()), d, "FrameworkName")
		s2Tags(c, r)
		return map[string]any{"FrameworkName": name, "FrameworkArn": r.ARN}, nil
	})
	Override("backup", "DescribeFramework", func(c *Call) (map[string]any, error) {
		r := c.Get(bkFramework, str(c.In["FrameworkName"]))
		if r == nil {
			return nil, c.NotFound("%s", str(c.In["FrameworkName"]))
		}
		return bkFrameworkRow(r, true), nil
	})
	Override("backup", "ListFrameworks", func(c *Call) (map[string]any, error) {
		rows := []any{}
		for _, r := range c.List(bkFramework) {
			rows = append(rows, bkFrameworkRow(r, false))
		}
		page, next, err := bkPage(c, rows)
		if err != nil {
			return nil, err
		}
		return map[string]any{"Frameworks": page, "NextToken": next}, nil
	})
	Override("backup", "UpdateFramework", func(c *Call) (map[string]any, error) {
		r := c.Get(bkFramework, str(c.In["FrameworkName"]))
		if r == nil {
			return nil, c.NotFound("%s", str(c.In["FrameworkName"]))
		}
		if strings.HasSuffix(str(r.Data["_deploy"]), "_IN_PROGRESS") {
			return nil, bkConflict("framework", r.Name, c.Account)
		}
		if c.In["FrameworkControls"] != nil {
			ctl, err := bkControlsOf(c)
			if err != nil {
				return nil, err
			}
			r.Data["FrameworkControls"] = ctl
		}
		if v, ok := c.In["FrameworkDescription"]; ok {
			r.Data["FrameworkDescription"] = v
		}
		bkDeploy(r.Data, "UPDATE_IN_PROGRESS")
		r.Updated = time.Now().UTC()
		c.Put(r)
		return map[string]any{"FrameworkName": r.Name, "FrameworkArn": r.ARN, "CreationTime": r.Created.UTC().Format(time24)}, nil
	})
	Override("backup", "DeleteFramework", func(c *Call) (map[string]any, error) {
		r := c.Get(bkFramework, str(c.In["FrameworkName"]))
		if r == nil {
			return nil, c.NotFound("%s", str(c.In["FrameworkName"]))
		}
		if strings.HasSuffix(str(r.Data["_deploy"]), "_IN_PROGRESS") {
			return nil, bkConflict("framework", r.Name, c.Account)
		}
		for _, p := range c.List(bkReport) {
			if slices.Contains(s2Names(bkMap(p.Data["ReportSetting"])["FrameworkArns"]), r.ARN) {
				return nil, bkConflict("framework", r.Name, c.Account)
			}
		}
		c.Svc.Delete(c.Account, c.Region, bkFramework, r.Key)
		return map[string]any{}, nil
	})
}

// ---- report plans and jobs ----

var bkReportTemplates = []string{"RESOURCE_COMPLIANCE_REPORT", "CONTROL_COMPLIANCE_REPORT", "BACKUP_JOB_REPORT", "COPY_JOB_REPORT", "RESTORE_JOB_REPORT", "SCAN_JOB_REPORT"}

func bkPlanName(name string) error {
	if !bkNameOK.MatchString(name) {
		return bkE(400, "InvalidParameterValueException", "", "", "Invalid report plan name %s. Report plan names must be between 1 and 256 characters, start with a letter (A-Z and a-z), and consist only of letters, numbers (0-9), and underscores (_). Type a valid report plan name.", name)
	}
	return nil
}

// bkReportParts checks and fills the members a report plan carries; old is the plan's current data on update.
func bkReportParts(c *Call, d map[string]any) error {
	if v := c.In["ReportDeliveryChannel"]; v != nil {
		ch := bkClone(v).(map[string]any)
		for _, f := range s2Names(ch["Formats"]) {
			if f != "CSV" && f != "JSON" {
				return bkE(400, "InvalidParameterValueException", "", "", "Invalid delivery format %s. Choose one or both of the valid formats, JSON and/or CSV.", f)
			}
		}
		if ch["S3KeyPrefix"] == nil {
			ch["S3KeyPrefix"] = nil
		}
		d["ReportDeliveryChannel"] = ch
	}
	if v := c.In["ReportSetting"]; v != nil {
		s := bkClone(v).(map[string]any)
		if t := str(s["ReportTemplate"]); !slices.Contains(bkReportTemplates, t) {
			return bkE(400, "InvalidParameterValueException", "", "", "Invalid report template %s. Choose a valid report template.", t)
		}
		d["ReportSetting"] = s
	}
	if v := c.In["ReportPlanDescription"]; v != nil {
		d["ReportPlanDescription"] = v
	}
	return nil
}

func bkReportRow(r *Resource, full bool) map[string]any {
	d := r.Data
	set := bkClone(d["ReportSetting"]).(map[string]any)
	n := float64(len(asList(set["FrameworkArns"])))
	if full {
		for _, k := range []string{"Accounts", "FrameworkArns", "OrganizationUnits", "Regions"} {
			if set[k] == nil {
				set[k] = []any{}
			}
		}
	}
	set["NumberOfFrameworks"] = n
	timing := d["ReportTiming"]
	if timing == nil {
		timing = map[string]any{"ReportFrequencyHours": float64(24), "ReportStartHour": float64(0)}
	}
	return map[string]any{"ReportPlanArn": r.ARN, "ReportPlanName": r.Name, "ReportPlanDescription": d["ReportPlanDescription"], "ReportSetting": set,
		"ReportDeliveryChannel": d["ReportDeliveryChannel"], "ReportTiming": timing, "DeploymentStatus": "COMPLETED", "CreationTime": r.Created.UTC().Format(time24),
		"LastAttemptedExecutionTime": d["LastAttemptedExecutionTime"], "LastSuccessfulExecutionTime": d["LastSuccessfulExecutionTime"]}
}

func bkReportJobRow(r *Resource) map[string]any {
	d := r.Data
	return map[string]any{"ReportJobId": r.Key, "ReportPlanArn": d["ReportPlanArn"], "ReportTemplate": d["ReportTemplate"], "CreationTime": d["CreationTime"], "CompletionTime": d["CompletionTime"],
		"Status": d["Status"], "StatusMessage": d["StatusMessage"], "ReportDestination": d["ReportDestination"]}
}

func init() {
	Override("backup", "CreateReportPlan", func(c *Call) (map[string]any, error) {
		name := str(c.In["ReportPlanName"])
		if err := bkPlanName(name); err != nil {
			return nil, err
		}
		if c.Get(bkReport, name) != nil {
			return nil, c.Exists("%s", name)
		}
		bkReportsRole(c)
		d := map[string]any{}
		if err := bkReportParts(c, d); err != nil {
			return nil, err
		}
		if d["ReportSetting"] == nil || d["ReportDeliveryChannel"] == nil {
			return nil, bkE(400, "MissingParameterValueException", "", "", "Missing Resource Selection.")
		}
		if t := bkMap(c.In["ReportTiming"]); t != nil {
			d["ReportTiming"] = t
		}
		r := bkStore(c, bkReport, name, name, core.ARN("backup", c.Region, c.Account, "report-plan:"+name+"-"+core.UUID()), d, "ReportPlanName")
		s2Tags(c, r)
		return map[string]any{"ReportPlanName": name, "ReportPlanArn": r.ARN, "CreationTime": r.Created.UTC().Format(time24)}, nil
	})
	Override("backup", "DescribeReportPlan", func(c *Call) (map[string]any, error) {
		r := c.Get(bkReport, str(c.In["ReportPlanName"]))
		if r == nil {
			return nil, c.NotFound("%s", str(c.In["ReportPlanName"]))
		}
		return map[string]any{"ReportPlan": bkReportRow(r, true)}, nil
	})
	Override("backup", "ListReportPlans", func(c *Call) (map[string]any, error) {
		rows := []any{}
		for _, r := range c.List(bkReport) {
			rows = append(rows, bkReportRow(r, false))
		}
		page, next, err := bkPage(c, rows)
		if err != nil {
			return nil, err
		}
		return map[string]any{"ReportPlans": page, "NextToken": next}, nil
	})
	Override("backup", "UpdateReportPlan", func(c *Call) (map[string]any, error) {
		r := c.Get(bkReport, str(c.In["ReportPlanName"]))
		if r == nil {
			return nil, c.NotFound("%s", str(c.In["ReportPlanName"]))
		}
		if err := bkReportParts(c, r.Data); err != nil {
			return nil, err
		}
		if t := bkMap(c.In["ReportTiming"]); t != nil {
			r.Data["ReportTiming"] = t
		}
		r.Updated = time.Now().UTC()
		c.Put(r)
		return map[string]any{"ReportPlanName": r.Name, "ReportPlanArn": r.ARN, "CreationTime": r.Created.UTC().Format(time24)}, nil
	})
	Override("backup", "DeleteReportPlan", func(c *Call) (map[string]any, error) {
		r := c.Get(bkReport, str(c.In["ReportPlanName"]))
		if r == nil {
			return nil, c.NotFound("%s", str(c.In["ReportPlanName"]))
		}
		c.Svc.Delete(c.Account, c.Region, bkReport, r.Key)
		return map[string]any{}, nil
	})
	Override("backup", "StartReportJob", func(c *Call) (map[string]any, error) {
		name := str(c.In["ReportPlanName"])
		if err := bkPlanName(name); err != nil {
			return nil, err
		}
		p := c.Get(bkReport, name)
		if p == nil {
			return nil, bkE(400, "ResourceNotFoundException", "", "", "Report plan %s not found in account %s.", name, c.Account)
		}
		id := core.UUID()
		now := time.Now().UTC()
		ch := bkMap(p.Data["ReportDeliveryChannel"])
		bucket, tpl := str(ch["S3BucketName"]), str(bkMap(p.Data["ReportSetting"])["ReportTemplate"])
		var keys []any
		status, msg := "COMPLETED", any(nil)
		formats := s2Names(ch["Formats"])
		if len(formats) == 0 {
			formats = []string{"CSV"}
		}
		for _, f := range formats {
			key := strings.Trim(str(ch["S3KeyPrefix"])+"/", "/") + "/Backup/" + c.Region + "/" + now.Format("2006/01/02") + "/" + tpl + "-" + id + "." + strings.ToLower(f)
			key = strings.TrimPrefix(key, "/")
			if h := c.Svc.h; h != nil {
				body := []byte(fmt.Sprintf(`{"reportPlan":%q,"template":%q,"rows":[]}`, name, tpl))
				if f == "CSV" {
					body = []byte("ReportPlan,Template\n" + name + "," + tpl + "\n")
				}
				if st, _, _ := h.Do(c.Account, c.Region, "s3", http.MethodPut, "/"+bucket+"/"+key, http.Header{"Content-Type": {"application/octet-stream"}}, body); st/100 != 2 {
					status, msg = "FAILED", "Unable to deliver the report to the S3 bucket "+bucket+"."
					continue
				}
			}
			keys = append(keys, key)
		}
		d := map[string]any{"ReportPlanArn": p.ARN, "ReportTemplate": tpl, "CreationTime": bkStamp(now), "CompletionTime": bkStamp(now.Add(time.Second)), "Status": status, "StatusMessage": msg,
			"ReportDestination": map[string]any{"S3BucketName": bucket, "S3Keys": keys}}
		bkStore(c, bkReportJob, id, id, "", d, "ReportJobId")
		p.Data["LastAttemptedExecutionTime"] = bkStamp(now)
		if status == "COMPLETED" {
			p.Data["LastSuccessfulExecutionTime"] = bkStamp(now)
		}
		c.Put(p)
		return map[string]any{"ReportJobId": id}, nil
	})
	Override("backup", "DescribeReportJob", func(c *Call) (map[string]any, error) {
		if id := str(c.In["ReportJobId"]); !bkUUIDRe.MatchString(id) {
			return nil, bkE(400, "InvalidParameterValueException", "", "", "Invalid report job ID %s. The report job ID must be a valid UUID.", id)
		}
		r := c.Get(bkReportJob, str(c.In["ReportJobId"]))
		if r == nil {
			return nil, c.NotFound("%s", str(c.In["ReportJobId"]))
		}
		return map[string]any{"ReportJob": bkReportJobRow(r)}, nil
	})
	Override("backup", "ListReportJobs", func(c *Call) (map[string]any, error) {
		rows := []any{}
		plan := str(c.In["ReportPlanName"])
		var pa string
		if plan != "" {
			if p := c.Get(bkReport, plan); p != nil {
				pa = p.ARN
			} else {
				pa = "-"
			}
		}
		list := c.List(bkReportJob)
		slices.SortFunc(list, func(a, b *Resource) int { return cmp.Compare(str(a.Data["CreationTime"]), str(b.Data["CreationTime"])) })
		for _, r := range list {
			if pa != "" && r.Data["ReportPlanArn"] != pa || str(c.In["Status"]) != "" && r.Data["Status"] != c.In["Status"] {
				continue
			}
			created, _ := time.Parse(time24, str(r.Data["CreationTime"]))
			if t, err := time.Parse(time.RFC3339Nano, str(c.In["CreationBefore"])); err == nil && !created.Before(t) {
				continue
			}
			if t, err := time.Parse(time.RFC3339Nano, str(c.In["CreationAfter"])); err == nil && !created.After(t) {
				continue
			}
			rows = append(rows, bkReportJobRow(r))
		}
		page, next, err := bkPage(c, rows)
		if err != nil {
			return nil, err
		}
		return map[string]any{"ReportJobs": page, "NextToken": next}, nil
	})
}

// bkReportsRole makes the service-linked role that delivers reports, as AWS does with the first report plan.
func bkReportsRole(c *Call) {
	if h := c.Svc.h; h != nil {
		h.Do(c.Account, c.Region, "iam", http.MethodPost, "/", http.Header{"Content-Type": {"application/x-www-form-urlencoded"}},
			[]byte("Action=CreateServiceLinkedRole&Version=2010-05-08&AWSServiceName=reports.backup.amazonaws.com"))
	}
}
