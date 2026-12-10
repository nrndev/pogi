package generic

import (
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// AWS Backup: tiering configurations, restore testing plans and selections, backup access points and scan jobs.

const (
	bkTier     = "TieringConfiguration"
	bkRTPlan   = "RestoreTestingPlan"
	bkRTSel    = "RestoreTestingSelection"
	bkAccessPt = "BackupAccessPoint"
	bkScan     = "ScanJob"
	bkScanOK   = "COMPLETED"
)

// bkWrite serialises the calls that create or change a named record, so that two racing calls cannot both win.
var bkWrite sync.Mutex

func bkT(r *Resource) string { return r.Created.UTC().Format(time24) }

// ---- tiering configurations ----

func bkTierCheck(c *Call, t map[string]any) error {
	for _, v := range asList(t["ResourceSelection"]) {
		m := bkMap(v)
		if rt := str(m["ResourceType"]); rt != "S3" {
			return bkE(400, "InvalidParameterValueException", "ERROR_3C05", "", "Tiering configuration is only supported for S3")
		}
		if d, ok := m["TieringDownSettingsInDays"].(float64); ok && (d < 60 || d > 36500) {
			return bkE(400, "InvalidParameterValueException", "", "", "Invalid TieringDownSettingsInDays. Days must be between 60 and 36500")
		}
	}
	return nil
}

func bkTierOut(r *Resource, full bool) map[string]any {
	row := map[string]any{"TieringConfigurationName": r.Name, "TieringConfigurationArn": r.ARN, "BackupVaultName": r.Data["BackupVaultName"],
		"CreationTime": bkT(r), "LastUpdatedTime": r.Updated.UTC().Format(time24)}
	if full {
		row["ResourceSelection"] = r.Data["ResourceSelection"]
		row["CreatorRequestId"] = r.Data["CreatorRequestId"]
	}
	return row
}

func init() {
	Override("backup", "CreateTieringConfiguration", func(c *Call) (map[string]any, error) {
		t := bkMap(c.In["TieringConfiguration"])
		name := str(t["TieringConfigurationName"])
		if err := bkTierCheck(c, t); err != nil {
			return nil, err
		}
		bkWrite.Lock()
		defer bkWrite.Unlock()
		if c.Get(bkTier, name) != nil {
			return nil, c.Exists("%s", name)
		}
		d := map[string]any{"BackupVaultName": t["BackupVaultName"], "ResourceSelection": bkClone(t["ResourceSelection"]), "CreatorRequestId": c.In["CreatorRequestId"]}
		r := bkStore(c, bkTier, name, name, core.ARN("backup", c.Region, c.Account, "tiering-configuration:"+name), d, "TieringConfigurationName")
		if tags := bkMap(c.In["TieringConfigurationTags"]); len(tags) > 0 {
			r.Tags = map[string]string{}
			for k, v := range tags {
				r.Tags[k] = str(v)
			}
			c.Put(r)
		}
		return map[string]any{"TieringConfigurationName": name, "TieringConfigurationArn": r.ARN, "CreationTime": bkT(r)}, nil
	})
	Override("backup", "GetTieringConfiguration", func(c *Call) (map[string]any, error) {
		r := c.Get(bkTier, str(c.In["TieringConfigurationName"]))
		if r == nil {
			return nil, c.NotFound("%s", str(c.In["TieringConfigurationName"]))
		}
		return map[string]any{"TieringConfiguration": bkTierOut(r, true)}, nil
	})
	Override("backup", "ListTieringConfigurations", func(c *Call) (map[string]any, error) {
		rows := []any{}
		for _, r := range c.List(bkTier) {
			if v := str(c.In["BackupVaultName"]); v != "" && v != r.Data["BackupVaultName"] {
				continue
			}
			rows = append(rows, bkTierOut(r, false))
		}
		page, next, err := bkPage(c, rows)
		if err != nil {
			return nil, err
		}
		return map[string]any{"TieringConfigurations": page, "NextToken": next}, nil
	})
	Override("backup", "UpdateTieringConfiguration", func(c *Call) (map[string]any, error) {
		t := bkMap(c.In["TieringConfiguration"])
		if err := bkTierCheck(c, t); err != nil {
			return nil, err
		}
		bkWrite.Lock()
		defer bkWrite.Unlock()
		r := c.Get(bkTier, str(c.In["TieringConfigurationName"]))
		if r == nil {
			return nil, c.NotFound("%s", str(c.In["TieringConfigurationName"]))
		}
		for _, k := range []string{"BackupVaultName", "ResourceSelection"} {
			if v := t[k]; v != nil {
				r.Data[k] = bkClone(v)
			}
		}
		r.Updated = time.Now().UTC()
		c.Put(r)
		return map[string]any{"TieringConfigurationName": r.Name, "TieringConfigurationArn": r.ARN, "CreationTime": bkT(r), "LastUpdatedTime": r.Updated.UTC().Format(time24)}, nil
	})
	Override("backup", "DeleteTieringConfiguration", func(c *Call) (map[string]any, error) {
		bkWrite.Lock()
		defer bkWrite.Unlock()
		r := c.Get(bkTier, str(c.In["TieringConfigurationName"]))
		if r == nil {
			return nil, c.NotFound("%s", str(c.In["TieringConfigurationName"]))
		}
		c.Svc.Delete(c.Account, c.Region, bkTier, r.Key)
		return map[string]any{}, nil
	})
}

// ---- restore testing ----

func bkRTErr(code, format string, a ...any) error {
	return bkE(http.StatusBadRequest, "ResourceNotFoundException", code, "", format, a...)
}

func bkRTPlanOr400(c *Call) (*Resource, error) {
	if r := c.Get(bkRTPlan, str(c.In["RestoreTestingPlanName"])); r != nil {
		return r, nil
	}
	return nil, bkRTErr("ERROR_RT_5000", "Restore testing plan does not exist.")
}

func bkRTSelKey(plan, sel string) string { return plan + "/" + sel }

func bkRTSelOr400(c *Call) (*Resource, *Resource, error) {
	p, err := bkRTPlanOr400(c)
	if err != nil {
		return nil, nil, err
	}
	if r := c.Get(bkRTSel, p.Name, str(c.In["RestoreTestingSelectionName"])); r != nil {
		return p, r, nil
	}
	return p, nil, bkRTErr("ERROR_RT_5001", "Restore testing selection does not exist.")
}

// bkRTPlanFill sets the members of a restore testing plan from a request, with AWS's defaults for a new plan.
func bkRTPlanFill(d, in map[string]any, isNew bool) {
	for _, k := range []string{"ScheduleExpression", "ScheduleExpressionTimezone", "StartWindowHours"} {
		if v := in[k]; v != nil {
			d[k] = v
		}
	}
	if isNew {
		if d["ScheduleExpressionTimezone"] == nil {
			d["ScheduleExpressionTimezone"] = "Etc/UTC"
		}
		if d["StartWindowHours"] == nil {
			d["StartWindowHours"] = float64(24)
		}
	}
	if v := bkMap(in["RecoveryPointSelection"]); v != nil {
		sel := bkClone(v).(map[string]any)
		if sel["ExcludeVaults"] == nil {
			sel["ExcludeVaults"] = []any{}
		}
		if sel["SelectionWindowDays"] == nil {
			sel["SelectionWindowDays"] = float64(30)
		}
		d["RecoveryPointSelection"] = sel
	}
}

func bkRTPlanOut(r *Resource, full bool) map[string]any {
	d := r.Data
	row := map[string]any{"RestoreTestingPlanName": r.Name, "RestoreTestingPlanArn": r.ARN, "ScheduleExpression": d["ScheduleExpression"], "ScheduleExpressionTimezone": d["ScheduleExpressionTimezone"],
		"StartWindowHours": d["StartWindowHours"], "CreationTime": bkT(r), "LastUpdateTime": r.Updated.UTC().Format(time24)}
	if full {
		row["RecoveryPointSelection"] = d["RecoveryPointSelection"]
		row["CreatorRequestId"] = d["CreatorRequestId"]
	}
	return row
}

func bkRTSelOut(r *Resource, full bool) map[string]any {
	d := r.Data
	row := map[string]any{"RestoreTestingPlanName": d["RestoreTestingPlanName"], "RestoreTestingSelectionName": r.Name, "IamRoleArn": d["IamRoleArn"],
		"ProtectedResourceType": d["ProtectedResourceType"], "ValidationWindowHours": d["ValidationWindowHours"], "CreationTime": bkT(r)}
	if full {
		for _, k := range []string{"ProtectedResourceArns", "ProtectedResourceConditions", "RestoreMetadataOverrides", "CreatorRequestId"} {
			row[k] = d[k]
		}
	}
	return row
}

func init() {
	Override("backup", "CreateRestoreTestingPlan", func(c *Call) (map[string]any, error) {
		in := bkMap(c.In["RestoreTestingPlan"])
		name := str(in["RestoreTestingPlanName"])
		bkWrite.Lock()
		defer bkWrite.Unlock()
		if c.Get(bkRTPlan, name) != nil {
			return nil, bkE(400, "AlreadyExistsException", "ERROR_RT_3000", "", "Restore testing plan [%s] already exists in account [%s].", name, c.Account)
		}
		d := map[string]any{"CreatorRequestId": c.In["CreatorRequestId"]}
		bkRTPlanFill(d, in, true)
		r := bkStore(c, bkRTPlan, name, name, core.ARN("backup", c.Region, c.Account, "restore-testing-plan:"+name+"-"+core.UUID()), d, "RestoreTestingPlanName")
		if tags := bkMap(c.In["Tags"]); len(tags) > 0 {
			r.Tags = map[string]string{}
			for k, v := range tags {
				r.Tags[k] = str(v)
			}
			c.Put(r)
		}
		return map[string]any{"RestoreTestingPlanName": name, "RestoreTestingPlanArn": r.ARN, "CreationTime": bkT(r)}, nil
	})
	Override("backup", "GetRestoreTestingPlan", func(c *Call) (map[string]any, error) {
		r, err := bkRTPlanOr400(c)
		if err != nil {
			return nil, err
		}
		return map[string]any{"RestoreTestingPlan": bkRTPlanOut(r, true)}, nil
	})
	Override("backup", "ListRestoreTestingPlans", func(c *Call) (map[string]any, error) {
		rows := []any{}
		for _, r := range c.List(bkRTPlan) {
			rows = append(rows, bkRTPlanOut(r, false))
		}
		page, next, err := bkPage(c, rows)
		if err != nil {
			return nil, err
		}
		return map[string]any{"RestoreTestingPlans": page, "NextToken": next}, nil
	})
	Override("backup", "UpdateRestoreTestingPlan", func(c *Call) (map[string]any, error) {
		bkWrite.Lock()
		defer bkWrite.Unlock()
		r, err := bkRTPlanOr400(c)
		if err != nil {
			return nil, err
		}
		bkRTPlanFill(r.Data, bkMap(c.In["RestoreTestingPlan"]), false)
		r.Updated = time.Now().UTC()
		c.Put(r)
		return map[string]any{"RestoreTestingPlanName": r.Name, "RestoreTestingPlanArn": r.ARN, "CreationTime": bkT(r), "UpdateTime": r.Updated.UTC().Format(time24)}, nil
	})
	Override("backup", "DeleteRestoreTestingPlan", func(c *Call) (map[string]any, error) {
		bkWrite.Lock()
		defer bkWrite.Unlock()
		if r := c.Get(bkRTPlan, str(c.In["RestoreTestingPlanName"])); r != nil {
			for _, s := range c.List(bkRTSel) {
				if s.Data["RestoreTestingPlanName"] == r.Name {
					c.Svc.Delete(c.Account, c.Region, bkRTSel, s.Key)
				}
			}
			c.Svc.Delete(c.Account, c.Region, bkRTPlan, r.Key)
		}
		return map[string]any{}, nil
	})
	Override("backup", "CreateRestoreTestingSelection", func(c *Call) (map[string]any, error) {
		bkWrite.Lock()
		defer bkWrite.Unlock()
		p, err := bkRTPlanOr400(c)
		if err != nil {
			return nil, err
		}
		in := bkMap(c.In["RestoreTestingSelection"])
		name := str(in["RestoreTestingSelectionName"])
		if c.Get(bkRTSel, p.Name, name) != nil {
			return nil, bkE(400, "AlreadyExistsException", "ERROR_RT_3001", "", "Restore testing plan [%s] in account [%s] already contains selection [%s].", p.Name, c.Account, name)
		}
		d := map[string]any{"RestoreTestingPlanName": p.Name, "CreatorRequestId": c.In["CreatorRequestId"]}
		bkRTSelFill(d, in, true)
		r := bkStore(c, bkRTSel, bkRTSelKey(p.Name, name), name, "", d, "RestoreTestingSelectionName")
		return map[string]any{"RestoreTestingPlanName": p.Name, "RestoreTestingPlanArn": p.ARN, "RestoreTestingSelectionName": name, "CreationTime": bkT(r)}, nil
	})
	Override("backup", "GetRestoreTestingSelection", func(c *Call) (map[string]any, error) {
		_, r, err := bkRTSelOr400(c)
		if err != nil {
			return nil, err
		}
		return map[string]any{"RestoreTestingSelection": bkRTSelOut(r, true)}, nil
	})
	Override("backup", "ListRestoreTestingSelections", func(c *Call) (map[string]any, error) {
		p, err := bkRTPlanOr400(c)
		if err != nil {
			return nil, err
		}
		rows := []any{}
		for _, r := range c.List(bkRTSel) {
			if r.Data["RestoreTestingPlanName"] == p.Name {
				rows = append(rows, bkRTSelOut(r, false))
			}
		}
		page, next, err := bkPage(c, rows)
		if err != nil {
			return nil, err
		}
		return map[string]any{"RestoreTestingSelections": page, "NextToken": next}, nil
	})
	Override("backup", "UpdateRestoreTestingSelection", func(c *Call) (map[string]any, error) {
		bkWrite.Lock()
		defer bkWrite.Unlock()
		p, r, err := bkRTSelOr400(c)
		if err != nil {
			return nil, err
		}
		bkRTSelFill(r.Data, bkMap(c.In["RestoreTestingSelection"]), false)
		r.Updated = time.Now().UTC()
		c.Put(r)
		return map[string]any{"RestoreTestingPlanName": p.Name, "RestoreTestingPlanArn": p.ARN, "RestoreTestingSelectionName": r.Name, "CreationTime": bkT(r), "UpdateTime": r.Updated.UTC().Format(time24)}, nil
	})
	Override("backup", "DeleteRestoreTestingSelection", func(c *Call) (map[string]any, error) {
		bkWrite.Lock()
		defer bkWrite.Unlock()
		p, err := bkRTPlanOr400(c)
		if err != nil {
			return nil, err
		}
		c.Svc.Delete(c.Account, c.Region, bkRTSel, bkRTSelKey(p.Name, str(c.In["RestoreTestingSelectionName"])))
		return map[string]any{}, nil
	})
}

func bkRTSelFill(d, in map[string]any, isNew bool) {
	for _, k := range []string{"IamRoleArn", "ProtectedResourceType", "ProtectedResourceArns", "ValidationWindowHours"} {
		if v := in[k]; v != nil {
			d[k] = bkClone(v)
		}
	}
	if v := bkMap(in["ProtectedResourceConditions"]); v != nil {
		cond := bkClone(v).(map[string]any)
		for _, k := range []string{"StringEquals", "StringNotEquals"} {
			if cond[k] == nil {
				cond[k] = []any{}
			}
		}
		d["ProtectedResourceConditions"] = cond
	}
	if v := in["RestoreMetadataOverrides"]; v != nil {
		d["RestoreMetadataOverrides"] = bkClone(v)
	}
	if isNew {
		if d["ProtectedResourceConditions"] == nil {
			d["ProtectedResourceConditions"] = map[string]any{"StringEquals": []any{}, "StringNotEquals": []any{}}
		}
		if d["RestoreMetadataOverrides"] == nil {
			d["RestoreMetadataOverrides"] = map[string]any{}
		}
		if d["ProtectedResourceArns"] == nil {
			d["ProtectedResourceArns"] = []any{"*"}
		}
		if d["ValidationWindowHours"] == nil {
			d["ValidationWindowHours"] = float64(0)
		}
	}
}

// ---- backup access points ----

func bkAPDenied(c *Call, arn string) error {
	return bkE(http.StatusForbidden, "AccessDeniedException", "", "", "User: arn:aws:iam::%s:root is not authorized to perform: backup:%s on resource: %s because no resource-based policy allows the backup:%s action", c.Account, c.Op, arn, c.Op)
}

func init() {
	Override("backup", "ListBackupAccessPoints", func(c *Call) (map[string]any, error) {
		rows := []any{}
		for _, r := range c.List(bkAccessPt) {
			rows = append(rows, r.Data["row"])
		}
		page, next, err := bkPage(c, rows)
		if err != nil {
			return nil, err
		}
		return map[string]any{"BackupAccessPoints": page, "NextToken": next}, nil
	})
	Override("backup", "CreateBackupAccessPoint", func(c *Call) (map[string]any, error) {
		var rp *Resource
		for _, r := range c.List(bkPoint) {
			if r.Data["RecoveryPointArn"] == c.In["RecoveryPointArn"] {
				rp = r
			}
		}
		if rp == nil {
			return nil, bkE(400, "ResourceNotFoundException", "", "", "Cannot find recovery point")
		}
		name := str(c.In["Name"])
		arn := core.ARN("backup", c.Region, c.Account, "accesspoint/"+name)
		if c.Get(bkAccessPt, arn) != nil {
			return nil, c.Exists("%s", name)
		}
		row := map[string]any{"AccessPointArn": arn, "Name": name, "BackupVaultName": rp.Data["BackupVaultName"], "BackupVaultArn": rp.Data["BackupVaultArn"], "RecoveryPointArn": rp.Data["RecoveryPointArn"],
			"ResourceArn": rp.Data["ResourceArn"], "ResourceType": rp.Data["ResourceType"], "Status": "ACTIVE"}
		r := bkStore(c, bkAccessPt, arn, name, arn, map[string]any{"row": row}, "AccessPointArn")
		row["CreationTime"] = bkT(r)
		r.Data["row"] = row
		c.Put(r)
		return map[string]any{"AccessPointArn": arn, "Status": "ACTIVE"}, nil
	})
	Override("backup", "DescribeBackupAccessPoint", func(c *Call) (map[string]any, error) {
		arn := str(c.In["AccessPointArn"])
		if r := c.Get(bkAccessPt, arn); r != nil {
			return bkMap(bkClone(r.Data["row"])), nil
		}
		return nil, bkAPDenied(c, arn)
	})
	Override("backup", "DeleteBackupAccessPoint", func(c *Call) (map[string]any, error) {
		arn := str(c.In["AccessPointArn"])
		if r := c.Get(bkAccessPt, arn); r != nil {
			c.Svc.Delete(c.Account, c.Region, bkAccessPt, r.Key)
			return map[string]any{}, nil
		}
		return nil, bkAPDenied(c, arn)
	})
}

// ---- scan jobs ----

var bkUUIDRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// bkScanInvalid is AWS's validation error for a StartScanJob that lacks required members or has a bad scan mode;
// it hands back the engine's error when the request is fine.
func bkScanInvalid(c *Call, err error) error {
	var bad []string
	for _, m := range [][2]string{{"MalwareScanner", "malwareScanner"}, {"RecoveryPointArn", "recoveryPointArn"}, {"IamRoleArn", "iamRoleArn"}, {"ScannerRoleArn", "scannerRoleArn"}, {"ScanMode", "scanMode"}, {"BackupVaultName", "backupVaultName"}} {
		if c.In[m[0]] == nil {
			bad = append(bad, "Value at '"+m[1]+"' failed to satisfy constraint: Member must not be null")
		}
	}
	if len(bad) == 0 {
		if m := str(c.In["ScanMode"]); m != "INCREMENTAL_SCAN" && m != "FULL_SCAN" {
			bad = append(bad, "Value at 'scanMode' failed to satisfy constraint: Member must satisfy enum value set: [INCREMENTAL_SCAN, FULL_SCAN]")
		}
	}
	switch len(bad) {
	case 0:
		return err
	case 1:
		return bkPlain("1 validation error detected: " + bad[0])
	}
	return bkPlain(strconv.Itoa(len(bad)) + " validation errors detected: " + strings.Join(bad, "; "))
}

// bkPlain is a ValidationException that carries only a lowercase message, as AWS's scan service does.
func bkPlain(msg string) error {
	return &core.ErrorWith{E: core.Errorf(400, "ValidationException", "%s", msg), Extra: map[string]any{"_plain": true}}
}

func init() {
	Override("backup", "StartScanJob", func(c *Call) (map[string]any, error) {
		if err := bkScanInvalid(c, nil); err != nil {
			return nil, err
		}
		if str(c.In["BackupVaultName"]) == "" {
			return nil, bkE(400, "InvalidParameterValueException", "", "", "BackupVaultName is invalid")
		}
		if str(c.In["RecoveryPointArn"]) == "" {
			return nil, bkE(400, "MissingParameterValueException", "", "", "Parameter Recovery Point ARN is null or empty")
		}
		var rp *Resource
		for _, r := range c.List(bkPoint) {
			if r.Data["RecoveryPointArn"] == c.In["RecoveryPointArn"] && r.Data["BackupVaultName"] == c.In["BackupVaultName"] {
				rp = r
			}
		}
		if rp == nil {
			return nil, bkE(400, "ResourceNotFoundException", "", "", "Recovery Point not found")
		}
		id := core.UUID()
		now := bkStamp(time.Now())
		d := map[string]any{"AccountId": c.Account, "BackupVaultName": rp.Data["BackupVaultName"], "BackupVaultArn": rp.Data["BackupVaultArn"], "CreationDate": now,
			"IamRoleArn": c.In["IamRoleArn"], "ScannerRoleArn": c.In["ScannerRoleArn"], "MalwareScanner": c.In["MalwareScanner"], "ScanMode": c.In["ScanMode"],
			"RecoveryPointArn": rp.Data["RecoveryPointArn"], "ResourceArn": rp.Data["ResourceArn"], "ResourceName": rp.Data["ResourceName"], "ResourceType": rp.Data["ResourceType"],
			"ScanJobId": id, "ScanId": core.UUID(), "ScanBaseRecoveryPointArn": c.In["ScanBaseRecoveryPointArn"], "State": bkScanOK, "ScanResult": map[string]any{"ScanResultStatus": "NO_THREATS_FOUND"}, "CompletionDate": now}
		bkStore(c, bkScan, id, id, "", d, "ScanJobId")
		return map[string]any{"ScanJobId": id, "CreationDate": now}, nil
	})
	Override("backup", "DescribeScanJob", func(c *Call) (map[string]any, error) {
		id := str(c.In["ScanJobId"])
		if !bkUUIDRe.MatchString(id) {
			return nil, bkE(400, "InvalidParameterValueException", "", "", "Scan Job Id is invalid")
		}
		r := c.Get(bkScan, id)
		if r == nil {
			return nil, bkE(400, "ResourceNotFoundException", "", "", "Scan job not found")
		}
		return maps0(r.Data), nil
	})
	Override("backup", "ListScanJobs", func(c *Call) (map[string]any, error) {
		rows := []any{}
		for _, r := range c.List(bkScan) {
			if v := str(c.In["ByState"]); v != "" && v != r.Data["State"] {
				continue
			}
			rows = append(rows, maps0(r.Data))
		}
		page, next, err := bkPage(c, rows)
		if err != nil {
			return nil, err
		}
		return map[string]any{"ScanJobs": page, "NextToken": next}, nil
	})
}

// maps0 is a copy of a record's data.
func maps0(d map[string]any) map[string]any { return bkClone(d).(map[string]any) }
