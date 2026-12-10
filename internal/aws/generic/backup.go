package generic

import (
	"cmp"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// Backup jobs, copy jobs and restore jobs. Starting one stores a job; a background tick moves it to RUNNING and
// then COMPLETED (or FAILED), makes the recovery point, tells the vault's SNS topic and puts a state change event
// on the default event bus. A job takes no copy of the resource's data: a backup of a resource is a recovery point
// record. Jobs and recovery points are resources of the service, so they are saved with it and a job that was not
// done when pogi stopped finishes after the restart.

const bkJob, bkPoint, bkCopy, bkRestore = "BackupJob", "RecoveryPoint", "CopyJob", "RestoreJob"

var bkTerminal = []string{"COMPLETED", "FAILED", "ABORTED", "EXPIRED"}

// bkResourceTypes maps the service part of a resource ARN to AWS Backup's resource type name.
var bkResourceTypes = map[string]string{"dynamodb": "DynamoDB", "s3": "S3", "rds": "RDS", "ec2": "EC2", "elasticfilesystem": "EFS",
	"fsx": "FSx", "storagegateway": "Storage Gateway", "docdb": "DocumentDB", "neptune": "Neptune", "redshift": "Redshift"}

func bkVault(s *Service, account, region, name string) *Resource {
	return s.st.Res[skey(account, region, "BackupVault", name)]
}

// bkPoints counts the recovery points of a vault; lock not held.
func bkPoints(s *Service, account, region, vault string) int {
	n := 0
	for _, r := range s.List(account, region, bkPoint) {
		if r.Data["BackupVaultName"] == vault {
			n++
		}
	}
	return n
}

// bkJobOut is the stored members of a job or recovery point that are not private ones.
func bkJobOut(r *Resource) map[string]any {
	out := map[string]any{}
	for k, v := range r.Data {
		if k[0] != '_' {
			out[k] = v
		}
	}
	return out
}

// ---- events and notifications of the tick, sent after the lock is let go

type bkNote struct {
	topic, subject, body string
	event                *core.Message
	bus                  string
}

// bkEvent is a "... State Change" event of a job, on the default bus of the job's account and region.
func bkEvent(r *Resource, detailType string, extra map[string]any) bkNote {
	detail := map[string]any{}
	for k, v := range r.Data {
		if k[0] != '_' && v != nil {
			detail[strings.ToLower(k[:1])+k[1:]] = v
		}
	}
	for k, v := range extra {
		detail[k] = v
	}
	delete(detail, "recoveryPointLifecycle")
	body, _ := json.Marshal(detail)
	arn := cmp.Or(str(r.Data["BackupVaultArn"]), r.ARN)
	res := cmp.Or(str(r.Data["ResourceArn"]), arn)
	if detailType == "Backup Job State Change" && r.Data["State"] == "COMPLETED" {
		res = cmp.Or(str(r.Data["RecoveryPointArn"]), res)
	}
	return bkNote{bus: core.ARN("events", r.Region, r.Account, "event-bus/default"),
		event: &core.Message{Body: string(body), Source: "aws.backup", DetailType: detailType, From: arn, Resources: []string{res}}}
}

func bkStamp(t time.Time) string { return t.UTC().Format(time24) }

// bkRoleOK says whether AWS Backup can assume the role (it exists and trusts backup.amazonaws.com). Without IAM
// every role is fine.
func bkRoleOK(c *Call, arn string) bool {
	h := c.Svc.h
	if h == nil {
		return true
	}
	iam, ok := h.Service("iam").(bkRoleTrust)
	if !ok {
		return true
	}
	_, _, acct, res, okArn := core.ParseARN(arn)
	if !okArn || !strings.HasPrefix(res, "role/") {
		return false
	}
	trust, _, found := iam.RoleTrust(acct, res[strings.LastIndex(res, "/")+1:])
	return found && strings.Contains(trust, "backup.amazonaws.com")
}

// bkRoleHasPolicy says whether the role has a policy attached; a role with none cannot do the backup.
func bkRoleHasPolicy(s *Service, account, region, arn string) bool {
	if s.h == nil || s.h.Service("iam") == nil {
		return true
	}
	_, _, _, res, ok := core.ParseARN(arn)
	if !ok {
		return true
	}
	st, _, body := s.h.Do(account, region, "iam", http.MethodPost, "/", http.Header{"Content-Type": {"application/x-www-form-urlencoded"}},
		[]byte("Action=ListAttachedRolePolicies&Version=2010-05-08&RoleName="+res[strings.LastIndex(res, "/")+1:]))
	return st != http.StatusOK || strings.Contains(string(body), "<PolicyArn>")
}

// bkResourceMissing says whether a resource that Backup protects is known to not exist. Only DynamoDB tables
// and S3 buckets are looked up; every other resource is taken to be there.
func bkResourceMissing(s *Service, account, region, arn string) bool {
	svc, _, acct, res, ok := core.ParseARN(arn)
	if !ok || s.h == nil || s.h.Service(svc) == nil {
		return false
	}
	switch svc {
	case "dynamodb":
		if !strings.HasPrefix(res, "table/") {
			return false
		}
		st, _, _ := s.h.Do(acct, region, "dynamodb", http.MethodPost, "/", http.Header{"X-Amz-Target": {"DynamoDB_20120810.DescribeTable"}, "Content-Type": {"application/x-amz-json-1.0"}},
			[]byte(fmt.Sprintf(`{"TableName":%q}`, strings.Split(res, "/")[1])))
		return st == http.StatusBadRequest
	case "s3":
		st, _, _ := s.h.Do(acct, region, "s3", http.MethodHead, "/"+res, nil, nil)
		return st == http.StatusNotFound
	}
	return false
}

func init() {
	Override("backup", "StartBackupJob", func(c *Call) (map[string]any, error) {
		vault, arn := str(c.In["BackupVaultName"]), str(c.In["ResourceArn"])
		v := c.Get("BackupVault", vault)
		if v == nil {
			return nil, bkDenied()
		}
		if str(c.In["IamRoleArn"]) == "" {
			return nil, bkDenied()
		}
		svc, _, _, res, ok := core.ParseARN(arn)
		if !ok || res == "" {
			return nil, bkDenied()
		}
		if !bkRoleOK(c, str(c.In["IamRoleArn"])) {
			return nil, bkE(400, "InvalidParameterValueException", "ERROR_3020", "", "IAM Role does not have sufficient permissions to execute the backup")
		}
		id := core.UUID()
		now := bkStamp(c.now())
		rpID := core.UUID()
		rpArn := core.ARN("backup", c.Region, c.Account, "recovery-point:"+rpID)
		d := map[string]any{"BackupJobId": id, "BackupVaultName": vault, "BackupVaultArn": v.ARN, "ResourceArn": arn, "RecoveryPointArn": rpArn,
			"ResourceType": cmp.Or(bkResourceTypes[svc], svc), "ResourceName": res[strings.LastIndexAny(res, "/:")+1:],
			"IamRoleArn": c.In["IamRoleArn"], "AccountId": c.Account, "State": "CREATED", "CreationDate": now, "PercentDone": "0.0",
			"BackupSizeInBytes": float64(0), "BytesTransferred": float64(0), "IsParent": false, "IsEncrypted": false}
		if sb, ok := c.In["StartWindowMinutes"].(float64); ok {
			d["StartBy"] = bkStamp(c.now().Add(time.Duration(sb) * time.Minute))
		} else {
			d["StartBy"] = bkStamp(c.now().Add(8 * time.Hour))
		}
		d["RecoveryPointLifecycle"] = map[string]any{}
		if l, ok := c.In["Lifecycle"]; ok {
			d["_lifecycle"] = l
			d["RecoveryPointLifecycle"] = l
		}
		if t, ok := c.In["RecoveryPointTags"]; ok {
			d["_tags"] = t
		}
		if svc == "dynamodb" {
			d["_restoreMetadata"] = bkTableMetadata(c, res, id)
		}
		bkStore(c, bkJob, id, id, "", d, "BackupJobId")
		return map[string]any{"BackupJobId": id, "CreationDate": now, "IsParent": false, "RecoveryPointArn": rpArn}, nil
	})
	Override("backup", "DescribeBackupJob", func(c *Call) (map[string]any, error) {
		r := c.Get(bkJob, str(c.In["BackupJobId"]))
		if r == nil {
			return nil, bkE(400, "ResourceNotFoundException", "ERROR_2403", "", "Cannot find Backup job")
		}
		return bkJobOut(r), nil
	})
	Override("backup", "StopBackupJob", func(c *Call) (map[string]any, error) {
		if !bkUUID.MatchString(str(c.In["BackupJobId"])) {
			return nil, bkE(400, "InvalidParameterValueException", "ERROR_3406", "", "The BackupJobID must be a Universally Unique Identifier (UUID) in this format: xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx. Recheck the ID and try again.")
		}
		r := c.Get(bkJob, str(c.In["BackupJobId"]))
		if r == nil {
			return nil, bkE(400, "ResourceNotFoundException", "ERROR_2405", "", "BackupJob not found")
		}
		if st := str(r.Data["State"]); slices.Contains(bkTerminal, st) {
			return nil, bkE(400, "InvalidRequestException", "", "", "Cannot update the backup job to ABORTING state")
		}
		r.Data["State"], r.Data["CompletionDate"] = "ABORTED", bkStamp(c.now())
		r.Data["StatusMessage"], r.Data["MessageCategory"] = "Backup job was stopped by user.", "CANCELLED"
		c.Put(r)
		n := bkEvent(r, "Backup Job State Change", nil)
		core.Go("backup.event", func() { c.Svc.deliverNotes([]bkNote{n}) })
		return map[string]any{}, nil
	})
	Override("backup", "ListBackupJobs", func(c *Call) (map[string]any, error) {
		rows := []any{}
		for _, r := range c.List(bkJob) {
			if bkJobMatch(c, r, map[string]string{"ByBackupVaultName": "BackupVaultName", "ByState": "State", "ByResourceArn": "ResourceArn", "ByResourceType": "ResourceType", "ByAccountId": "AccountId", "ByMessageCategory": "MessageCategory"}) {
				rows = append(rows, bkJobOut(r))
			}
		}
		page, next, err := bkPage(c, rows)
		if err != nil {
			return nil, err
		}
		return map[string]any{"BackupJobs": page, "NextToken": next}, nil
	})

	// ---- recovery points

	Override("backup", "DescribeRecoveryPoint", func(c *Call) (map[string]any, error) {
		r, err := bkPointOr403(c)
		if err != nil {
			return nil, err
		}
		return bkJobOut(r), nil
	})
	Override("backup", "ListRecoveryPointsByBackupVault", func(c *Call) (map[string]any, error) {
		if _, err := bkVaultOr403(c); err != nil {
			return nil, err
		}
		if a := str(c.In["BackupVaultAccountId"]); a != "" && a != c.Account {
			return nil, bkDenied()
		}
		rows := []any{}
		for _, r := range c.List(bkPoint) {
			if r.Data["BackupVaultName"] == c.In["BackupVaultName"] && bkJobMatch(c, r, map[string]string{"ByResourceArn": "ResourceArn", "ByResourceType": "ResourceType"}) {
				rows = append(rows, bkJobOut(r))
			}
		}
		page, next, err := bkPage(c, rows)
		if err != nil {
			return nil, err
		}
		return map[string]any{"RecoveryPoints": page, "NextToken": next}, nil
	})
	Override("backup", "ListRecoveryPointsByResource", func(c *Call) (map[string]any, error) {
		rows := []any{}
		for _, r := range c.List(bkPoint) {
			if r.Data["ResourceArn"] == c.In["ResourceArn"] {
				rows = append(rows, bkJobOut(r))
			}
		}
		page, next, err := bkPage(c, rows)
		if err != nil {
			return nil, err
		}
		return map[string]any{"RecoveryPoints": page, "NextToken": next}, nil
	})
	Override("backup", "ListIndexedRecoveryPoints", func(c *Call) (map[string]any, error) {
		return map[string]any{"IndexedRecoveryPoints": []any{}}, nil
	})
	Override("backup", "GetRecoveryPointIndexDetails", func(c *Call) (map[string]any, error) {
		return nil, bkE(400, "ResourceNotFoundException", "ERROR_2608", "", "A backup index was not found for the specified recovery point. Verify the recovery point ARN and retry the operation, or create a recovery point index.")
	})
	Override("backup", "DeleteRecoveryPoint", func(c *Call) (map[string]any, error) {
		r, err := bkPointOr403(c)
		if err != nil {
			return nil, err
		}
		if v := c.Get("BackupVault", str(r.Data["BackupVaultName"])); v != nil && v.Data["Locked"] == true {
			created, _ := time.Parse(time24, str(r.Data["CreationDate"]))
			if min, ok := v.Data["MinRetentionDays"].(float64); ok && time.Since(created) < time.Duration(min*24)*time.Hour {
				return nil, bkE(400, "InvalidRequestException", "", "", "RecoveryPoint cannot be deleted or updated (Backup vault configured with Lock)")
			}
		}
		if bkHeld(c, r) {
			return nil, bkE(400, "InvalidRequestException", "", "", "The recovery point cannot be deleted because it has active legal hold(s).")
		}
		c.Svc.Delete(c.Account, c.Region, bkPoint, r.Key)
		return map[string]any{}, nil
	})
	for _, op := range []string{"DisassociateRecoveryPoint", "DisassociateRecoveryPointFromParent"} {
		Override("backup", op, func(c *Call) (map[string]any, error) {
			if _, err := bkPointOr403(c); err != nil {
				return nil, err
			}
			return map[string]any{}, nil
		})
	}
	Override("backup", "GetRecoveryPointRestoreMetadata", func(c *Call) (map[string]any, error) {
		r, err := bkPointOr403(c)
		if err != nil {
			return nil, err
		}
		meta := bkMap(r.Data["_restoreMetadata"])
		if meta == nil {
			meta = map[string]any{}
		}
		return map[string]any{"BackupVaultArn": r.Data["BackupVaultArn"], "RecoveryPointArn": r.Data["RecoveryPointArn"], "ResourceType": r.Data["ResourceType"], "RestoreMetadata": meta}, nil
	})

	// A vault shows its recovery points (the vault code does) and cannot be deleted while it has any.
	Override("backup", "DeleteBackupVault", func(c *Call) (map[string]any, error) {
		r, err := bkVaultOr403(c)
		if err != nil {
			return nil, err
		}
		if bkPoints(c.Svc, c.Account, c.Region, r.Name) > 0 {
			return nil, bkE(400, "InvalidRequestException", "", "", "Backup vault cannot be deleted because it contains recovery points.")
		}
		c.Svc.Delete(c.Account, c.Region, "BackupVault", r.Key)
		return map[string]any{}, nil
	})

	// ---- copy jobs

	Override("backup", "StartCopyJob", func(c *Call) (map[string]any, error) {
		in := c.In
		switch {
		case str(in["DestinationBackupVaultArn"]) == "":
			return nil, bkE(400, "MissingParameterValueException", "ERROR_41005", "", "Backup Vault ARN is null")
		case str(in["RecoveryPointArn"]) == "":
			return nil, bkE(400, "MissingParameterValueException", "ERROR_4603", "", "Recovery Point ARN is null")
		case str(in["SourceBackupVaultName"]) == "":
			return nil, bkE(400, "MissingParameterValueException", "ERROR_4002", "", "Backup vault name is null")
		case str(in["IamRoleArn"]) == "":
			return nil, bkE(400, "InvalidParameterValueException", "", "", "Provided IamRoleArn is invalid.")
		}
		if _, _, _, res, ok := core.ParseARN(str(in["RecoveryPointArn"])); !ok || !strings.HasPrefix(res, "recovery-point:") {
			return nil, bkE(400, "InvalidParameterValueException", "ERROR_3603", "", "Invalid recovery point ARN")
		}
		if !bkVArn.MatchString(str(in["DestinationBackupVaultArn"])) {
			return nil, bkE(400, "InvalidParameterValueException", "ERROR_2307", "", "Invalid backup vault ARN")
		}
		if _, _, _, res, ok := core.ParseARN(str(in["IamRoleArn"])); !ok || !strings.HasPrefix(res, "role/") {
			return nil, bkE(400, "InvalidParameterValueException", "", "", "Provided IamRoleArn is invalid.")
		}
		if n := str(in["SourceBackupVaultName"]); len(n) < 2 {
			return nil, bkE(400, "InvalidParameterValueException", "ERROR_3001", "", "Backup vault name is not valid")
		}
		if !bkRoleOK(c, str(in["IamRoleArn"])) {
			return nil, bkE(400, "InvalidParameterValueException", "ERROR_3017", str(in["IamRoleArn"]), "IAM Role cannot be assumed by AWS Backup")
		}
		src := c.Get("BackupVault", str(in["SourceBackupVaultName"]))
		var rp *Resource
		for _, r := range c.List(bkPoint) {
			if r.Data["RecoveryPointArn"] == in["RecoveryPointArn"] && r.Data["BackupVaultName"] == in["SourceBackupVaultName"] {
				rp = r
			}
		}
		if src == nil || rp == nil {
			return nil, bkE(400, "ResourceNotFoundException", "ERROR_2603", str(in["RecoveryPointArn"]), "Cannot find recovery point")
		}
		id, now := core.UUID(), bkStamp(c.now())
		_, _, dacct, dres, _ := core.ParseARN(str(in["DestinationBackupVaultArn"]))
		d := map[string]any{"CopyJobId": id, "SourceBackupVaultArn": src.ARN, "SourceRecoveryPointArn": rp.Data["RecoveryPointArn"], "DestinationBackupVaultArn": in["DestinationBackupVaultArn"],
			"ResourceArn": rp.Data["ResourceArn"], "ResourceType": rp.Data["ResourceType"], "ResourceName": rp.Data["ResourceName"], "IamRoleArn": in["IamRoleArn"], "State": "CREATED", "CreationDate": now,
			"AccountId": c.Account, "IsParent": false, "_dest": dres[strings.Index(dres, ":")+1:], "_destAccount": dacct}
		if l, ok := in["Lifecycle"]; ok {
			d["_lifecycle"] = l
		}
		bkStore(c, bkCopy, id, id, "", d, "CopyJobId")
		return map[string]any{"CopyJobId": id, "CreationDate": now, "IsParent": false}, nil
	})
	Override("backup", "DescribeCopyJob", func(c *Call) (map[string]any, error) {
		r := c.Get(bkCopy, str(c.In["CopyJobId"]))
		if r == nil {
			return nil, bkE(400, "ResourceNotFoundException", "ERROR_21001", "", "Copy job not found")
		}
		return map[string]any{"CopyJob": bkJobOut(r)}, nil
	})
	Override("backup", "ListCopyJobs", func(c *Call) (map[string]any, error) {
		rows := []any{}
		for _, r := range c.List(bkCopy) {
			if bkJobMatch(c, r, map[string]string{"ByState": "State", "ByResourceArn": "ResourceArn", "ByResourceType": "ResourceType", "ByDestinationVaultArn": "DestinationBackupVaultArn", "ByAccountId": "AccountId"}) {
				rows = append(rows, bkJobOut(r))
			}
		}
		page, next, err := bkPage(c, rows)
		if err != nil {
			return nil, err
		}
		return map[string]any{"CopyJobs": page, "NextToken": next}, nil
	})

	// ---- restore jobs

	Override("backup", "StartRestoreJob", func(c *Call) (map[string]any, error) {
		in := c.In
		var rp *Resource
		for _, r := range c.List(bkPoint) {
			if r.Data["RecoveryPointArn"] == in["RecoveryPointArn"] {
				rp = r
			}
		}
		svc, _, _, _, _ := core.ParseARN(str(in["RecoveryPointArn"]))
		if svc == "backup" && rp == nil { // a recovery point of AWS Backup is looked up before the role
			return nil, bkE(400, "InvalidParameterValueException", "ERROR_3806", "", "Cannot find recovery point")
		}
		if str(in["IamRoleArn"]) == "" {
			return nil, bkE(400, "MissingParameterValueException", "ERROR_4003", "", "IAM Role is null")
		}
		if rp == nil {
			return nil, bkE(400, "InvalidParameterValueException", "ERROR_3806", "", "Cannot find recovery point")
		}
		target := ""
		for k, v := range bkMap(in["Metadata"]) {
			if strings.EqualFold(k, "targetTableName") {
				target = str(v)
			}
		}
		if rp.Data["ResourceType"] == "DynamoDB" && target == "" {
			return nil, bkE(400, "InvalidParameterValueException", "", "", "Invalid restore metadata. Target table name must be provided with restore metadata. Restore metadata validation failed for DynamoDB with recoveryPoint %s.", str(in["RecoveryPointArn"]))
		}
		id, now := core.UUID(), bkStamp(c.now())
		d := map[string]any{"RestoreJobId": id, "RecoveryPointArn": in["RecoveryPointArn"], "ResourceType": cmp.Or(str(in["ResourceType"]), str(rp.Data["ResourceType"])), "IamRoleArn": in["IamRoleArn"],
			"Status": "PENDING", "CreationDate": now, "AccountId": c.Account, "BackupSizeInBytes": float64(0), "PercentDone": "0.00%",
			"BackupVaultArn": rp.Data["BackupVaultArn"], "SourceResourceArn": rp.Data["ResourceArn"], "_metadata": in["Metadata"]}
		if target != "" && rp.Data["ResourceType"] == "DynamoDB" {
			d["CreatedResourceArn"] = core.ARN("dynamodb", c.Region, c.Account, "table/"+target)
		}
		bkStore(c, bkRestore, id, id, "", d, "RestoreJobId")
		return map[string]any{"RestoreJobId": id, "CreationDate": now}, nil
	})
	Override("backup", "DescribeRestoreJob", func(c *Call) (map[string]any, error) {
		r := c.Get(bkRestore, str(c.In["RestoreJobId"]))
		if r == nil {
			return nil, bkE(400, "ResourceNotFoundException", "ERROR_2801", "", "Cannot find restore job")
		}
		return bkJobOut(r), nil
	})
	Override("backup", "GetRestoreJobMetadata", func(c *Call) (map[string]any, error) {
		r := c.Get(bkRestore, str(c.In["RestoreJobId"]))
		if r == nil {
			return nil, bkE(400, "ResourceNotFoundException", "ERROR_2801", "", "Cannot find restore job")
		}
		meta := map[string]any{}
		for k, v := range bkMap(r.Data["_metadata"]) {
			if strings.EqualFold(k, "targetTableName") {
				v = "VALUE_NOT_DISPLAYED"
			}
			meta[k] = v
		}
		return map[string]any{"RestoreJobId": r.Key, "Metadata": meta}, nil
	})
	Override("backup", "PutRestoreValidationResult", func(c *Call) (map[string]any, error) {
		r := c.Get(bkRestore, str(c.In["RestoreJobId"]))
		if r == nil {
			return nil, bkE(400, "ResourceNotFoundException", "ERROR_2801", "", "Cannot find restore job")
		}
		if st := str(r.Data["Status"]); st != "COMPLETED" {
			return nil, bkE(400, "InvalidRequestException", "", "", "Restore job must be in COMPLETED state to receive a validation result. Current state: %s", st)
		}
		r.Data["ValidationStatus"], r.Data["ValidationStatusMessage"] = c.In["ValidationStatus"], c.In["ValidationStatusMessage"]
		c.Put(r)
		return map[string]any{}, nil
	})
	Override("backup", "ListRestoreJobs", func(c *Call) (map[string]any, error) {
		rows := []any{}
		for _, r := range c.List(bkRestore) {
			if bkJobMatch(c, r, map[string]string{"ByStatus": "Status", "ByResourceType": "ResourceType", "ByAccountId": "AccountId"}) {
				rows = append(rows, bkJobOut(r))
			}
		}
		page, next, err := bkPage(c, rows)
		if err != nil {
			return nil, err
		}
		return map[string]any{"RestoreJobs": page, "NextToken": next}, nil
	})

	// ---- job summaries

	for _, k := range []struct{ op, list, typ, state string }{{"ListBackupJobSummaries", "BackupJobSummaries", bkJob, "State"}, {"ListCopyJobSummaries", "CopyJobSummaries", bkCopy, "State"},
		{"ListRestoreJobSummaries", "RestoreJobSummaries", bkRestore, "Status"}} {
		Override("backup", k.op, func(c *Call) (map[string]any, error) {
			period := cmp.Or(str(c.In["AggregationPeriod"]), "SEVEN_DAYS")
			days, ok := map[string]int{"ONE_DAY": 1, "SEVEN_DAYS": 7, "FOURTEEN_DAYS": 14}[period]
			if !ok {
				return nil, bkE(400, "InvalidParameterValueException", "", "", "Invalid input aggregation id %s. Input aggregation period must be within ONE_DAY, SEVEN_DAYS, FOURTEEN_DAYS", period)
			}
			end := c.now()
			start := end.Add(-time.Duration(days) * 24 * time.Hour)
			count := map[[2]string]int{}
			for _, r := range c.List(k.typ) {
				if t, err := time.Parse(time24, str(r.Data["CreationDate"])); err != nil || t.Before(start) {
					continue
				}
				if f := str(c.In["State"]); f != "" && f != "AGGREGATE_ALL" && f != str(r.Data[k.state]) {
					continue
				}
				if f := str(c.In["ResourceType"]); f != "" && f != str(r.Data["ResourceType"]) {
					continue
				}
				count[[2]string{str(r.Data[k.state]), str(r.Data["ResourceType"])}]++
			}
			rows := []any{}
			for _, key := range slices.SortedFunc(func(yield func([2]string) bool) {
				for x := range count {
					if !yield(x) {
						return
					}
				}
			}, func(a, b [2]string) int { return cmp.Or(strings.Compare(a[0], b[0]), strings.Compare(a[1], b[1])) }) {
				rows = append(rows, map[string]any{"Region": c.Region, "AccountId": c.Account, "State": key[0], "ResourceType": key[1], "Count": float64(count[key]),
					"StartTime": bkStamp(start), "EndTime": bkStamp(end)})
			}
			page, next, err := bkPage(c, rows)
			if err != nil {
				return nil, err
			}
			return map[string]any{"AggregationPeriod": period, k.list: page, "NextToken": next}, nil
		})
	}

	// ---- protected resources: the resources that have a recovery point

	Override("backup", "ListProtectedResources", func(c *Call) (map[string]any, error) {
		return bkProtected(c, "")
	})
	Override("backup", "ListProtectedResourcesByBackupVault", func(c *Call) (map[string]any, error) {
		if _, err := bkVaultOr403(c); err != nil {
			return nil, err
		}
		return bkProtected(c, str(c.In["BackupVaultName"]))
	})
	Override("backup", "DescribeProtectedResource", func(c *Call) (map[string]any, error) {
		arn := str(c.In["ResourceArn"])
		if _, _, _, res, ok := core.ParseARN(arn); !ok || res == "" {
			return nil, bkE(400, "InvalidParameterValueException", "ERROR_3005", "", "Resource ARN is not valid")
		}
		for _, p := range bkProtectedRows(c, "") {
			if p["ResourceArn"] == arn {
				return p, nil
			}
		}
		return nil, bkE(400, "ResourceNotFoundException", "ERROR_2501", "", "Cannot find protected resource")
	})

	starters["backup"] = append(starters["backup"], func(s *Service) { s.Every("jobs", 500*time.Millisecond, s.backupJobs) })
}

func bkProtectedRows(c *Call, vault string) []map[string]any {
	last := map[string]*Resource{}
	for _, r := range c.List(bkPoint) {
		if vault != "" && r.Data["BackupVaultName"] != vault {
			continue
		}
		arn := str(r.Data["ResourceArn"])
		if o := last[arn]; o == nil || str(r.Data["CreationDate"]) >= str(o.Data["CreationDate"]) {
			last[arn] = r
		}
	}
	var rows []map[string]any
	for _, arn := range core.SortedKeys(last) {
		r := last[arn]
		rows = append(rows, map[string]any{"ResourceArn": arn, "ResourceType": r.Data["ResourceType"], "ResourceName": r.Data["ResourceName"], "LastBackupTime": r.Data["CreationDate"],
			"LastBackupVaultArn": r.Data["BackupVaultArn"], "LastRecoveryPointArn": r.Data["RecoveryPointArn"]})
	}
	return rows
}

func bkProtected(c *Call, vault string) (map[string]any, error) {
	if n, ok := c.In["MaxResults"].(float64); ok && (n < 1 || n > 1000) {
		return nil, bkE(400, "InvalidParameterValueException", "ERROR_3607", "", "Max Results is invalid")
	}
	rows := []any{}
	for _, p := range bkProtectedRows(c, vault) {
		rows = append(rows, p)
	}
	page, next, err := bkPage(c, rows)
	if err != nil {
		return nil, err
	}
	return map[string]any{"Results": page, "NextToken": next}, nil
}

// bkPage pages a list by the call's MaxResults and NextToken.
func bkPage(c *Call, rows []any) ([]any, any, error) {
	if n, ok := c.In["MaxResults"].(float64); ok && (n < 1 || n > 1000) {
		return rows, nil, nil
	}
	if rows == nil {
		rows = []any{}
	}
	return costPageOf(c, rows, c.In["NextToken"], c.In["MaxResults"], 1000)
}

// bkJobMatch applies the list calls' filters: each input member in members must equal the stored member, and
// the created-before and created-after times bound the creation date.
func bkJobMatch(c *Call, r *Resource, members map[string]string) bool {
	for in, member := range members {
		if v := str(c.In[in]); v != "" && v != str(r.Data[member]) {
			return false
		}
	}
	created, _ := time.Parse(time24, str(r.Data["CreationDate"]))
	for _, k := range []string{"ByCreatedBefore", "ByCreatedAfter", "ByCompleteBefore", "ByCompleteAfter"} {
		v, ok := c.In[k].(string)
		if !ok {
			continue
		}
		t, err := time.Parse(time.RFC3339Nano, v)
		if err != nil {
			continue
		}
		if strings.HasSuffix(k, "Before") && !created.Before(t) || strings.HasSuffix(k, "After") && !created.After(t) {
			return false
		}
	}
	return true
}

// bkPointOr403 is the recovery point a call names. AWS answers AccessDenied when the vault is not there or
// belongs to another account, and when the recovery point is of another account; a recovery point of this account
// that is not in the vault is not found.
func bkPointOr403(c *Call) (*Resource, error) {
	if _, err := bkVaultOr403(c); err != nil {
		return nil, err
	}
	if a := str(c.In["BackupVaultAccountId"]); a != "" && a != c.Account {
		return nil, bkDenied()
	}
	arn := str(c.In["RecoveryPointArn"])
	for _, r := range c.List(bkPoint) {
		if r.Data["RecoveryPointArn"] == arn && r.Data["BackupVaultName"] == c.In["BackupVaultName"] {
			return r, nil
		}
	}
	if _, _, acct, _, ok := core.ParseARN(arn); !ok || acct != c.Account {
		return nil, bkE(http.StatusForbidden, "AccessDeniedException", "", "",
			"User: arn:aws:iam::%s:root is not authorized to perform: backup:%s on resource: %s because no resource-based policy allows the backup:%s action", c.Account, c.Op, arn, c.Op)
	}
	return nil, bkE(400, "ResourceNotFoundException", "ERROR_2603", arn, "Cannot find recovery point")
}

func (s *Service) deliverNotes(notes []bkNote) {
	if s.h == nil {
		return
	}
	for _, n := range notes {
		if n.event != nil {
			s.h.Deliver(n.bus, n.event)
		} else {
			s.h.Deliver(n.topic, &core.Message{Subject: n.subject, Body: n.body, From: "backup"})
		}
	}
}

// backupJobs moves the jobs of every account and region along. A job is RUNNING from the first tick and
// COMPLETED once the lifecycle delay has passed.
func (s *Service) backupJobs(now time.Time) {
	var notes []bkNote
	s.mu.Lock()
	d := time.Duration(lifecycleDelay.Load())
	for _, k := range core.SortedKeys(s.st.Res) {
		r := s.st.Res[k]
		switch r.Type {
		case bkJob:
			notes = s.stepBackupJob(r, now, d, notes)
		case bkCopy:
			notes = s.stepCopyJob(r, now, d, notes)
		case bkRestore:
			notes = s.stepRestoreJob(r, now, d, notes)
		case bkHold:
			stepHold(r)
		case bkFramework:
			stepFramework(r, now)
		}
	}
	s.mu.Unlock()
	s.deliverNotes(notes)
}

func (s *Service) stepBackupJob(r *Resource, now time.Time, d time.Duration, notes []bkNote) []bkNote {
	st := str(r.Data["State"])
	if slices.Contains(bkTerminal, st) {
		return notes
	}
	if st == "CREATED" {
		r.Data["State"], r.Data["PercentDone"], r.Data["InitiationDate"] = "RUNNING", "50.0", bkStamp(now)
		r.Updated = now
		notes = append(notes, bkEvent(r, "Backup Job State Change", nil))
	}
	if now.Sub(r.Created) < d {
		return notes
	}
	fail := func(msg, cat string) []bkNote {
		r.Data["State"], r.Data["StatusMessage"], r.Data["MessageCategory"], r.Data["CompletionDate"] = "FAILED", msg, cat, bkStamp(now)
		r.Updated = now
		return append(notes, bkEvent(r, "Backup Job State Change", nil))
	}
	// The locks are let go for the calls to other services.
	s.mu.Unlock()
	missing := bkResourceMissing(s, r.Account, r.Region, str(r.Data["ResourceArn"]))
	noPolicy := !bkRoleHasPolicy(s, r.Account, r.Region, str(r.Data["IamRoleArn"]))
	s.mu.Lock()
	if slices.Contains(bkTerminal, str(r.Data["State"])) {
		return notes
	}
	vault := bkVault(s, r.Account, r.Region, str(r.Data["BackupVaultName"]))
	switch {
	case vault == nil:
		return fail("Backup vault not found", "RESOURCE_NOT_FOUND")
	case missing:
		return fail(fmt.Sprintf("Requested resource not found: ResourceArn: %s not found", r.Data["ResourceArn"]), "RESOURCE_NOT_FOUND")
	case noPolicy:
		return fail("AccessDeniedException: the role does not have the permissions AWS Backup needs to back up the resource", "ACCESS_DENIED")
	}
	arn := str(r.Data["RecoveryPointArn"])
	id := arn[strings.LastIndex(arn, ":")+1:]
	done := bkStamp(now)
	rp := map[string]any{"RecoveryPointArn": arn, "BackupVaultName": r.Data["BackupVaultName"], "BackupVaultArn": r.Data["BackupVaultArn"],
		"ResourceArn": r.Data["ResourceArn"], "ResourceType": r.Data["ResourceType"], "ResourceName": r.Data["ResourceName"],
		"IamRoleArn": r.Data["IamRoleArn"], "Status": "COMPLETED", "CreationDate": r.Data["CreationDate"], "InitiationDate": r.Data["InitiationDate"], "CompletionDate": done,
		"BackupSizeInBytes": float64(0), "IsEncrypted": true, "IsParent": false, "VaultType": vault.Data["VaultType"], "EncryptionKeyArn": vault.Data["EncryptionKeyArn"],
		"CalculatedLifecycle": map[string]any{}}
	if m := r.Data["_restoreMetadata"]; m != nil {
		rp["_restoreMetadata"] = m
	}
	rp["Lifecycle"] = map[string]any{}
	if l := r.Data["_lifecycle"]; l != nil {
		rp["Lifecycle"] = l
	}
	s.st.Res[skey(r.Account, r.Region, bkPoint, id)] = &Resource{Type: bkPoint, Key: id, IDs: map[string]string{"RecoveryPointArn": id}, ARN: arn,
		Account: r.Account, Region: r.Region, Data: rp, Created: now, Updated: now}
	r.Data["State"], r.Data["PercentDone"], r.Data["CompletionDate"], r.Data["MessageCategory"] = "COMPLETED", "100.0", done, "SUCCESS"
	r.Updated = now
	notes = append(notes, bkEvent(r, "Backup Job State Change", nil))
	if n := vault.Data["_notify"]; n != nil {
		m := bkMap(n)
		events := asList(m["BackupVaultEvents"])
		if slices.Contains(events, any("BACKUP_JOB_COMPLETED")) || slices.Contains(events, any("BACKUP_JOB_SUCCESSFUL")) {
			notes = append(notes, bkNote{topic: str(m["SNSTopicArn"]), subject: "Notification from AWS Backup",
				body: fmt.Sprintf("An AWS Backup job was completed successfully. Recovery point ARN: %s. Resource ARN : %s. BackupJob ID : %s", arn, r.Data["ResourceArn"], r.Key)})
		}
	}
	return notes
}

// stepCopyJob finishes a copy job: the recovery point lands in the destination vault, when pogi holds it.
func (s *Service) stepCopyJob(r *Resource, now time.Time, d time.Duration, notes []bkNote) []bkNote {
	st := str(r.Data["State"])
	if slices.Contains(bkTerminal, st) {
		return notes
	}
	if st == "CREATED" {
		r.Data["State"] = "RUNNING"
		r.Updated = now
		return notes
	}
	if now.Sub(r.Created) < d {
		return notes
	}
	_, destRegion, _, _, _ := core.ParseARN(str(r.Data["DestinationBackupVaultArn"]))
	dv := s.st.Res[skey(str(r.Data["_destAccount"]), destRegion, "BackupVault", str(r.Data["_dest"]))]
	if dv == nil {
		r.Data["State"], r.Data["StatusMessage"], r.Data["CompletionDate"] = "FAILED", "Destination backup vault not found", bkStamp(now)
		r.Updated = now
		return append(notes, bkEvent(r, "Copy Job State Change", nil))
	}
	id := core.UUID()
	arn := core.ARN("backup", dv.Region, dv.Account, "recovery-point:"+id)
	var src *Resource
	for _, p := range s.st.Res {
		if p.Type == bkPoint && p.Account == r.Account && p.Data["RecoveryPointArn"] == r.Data["SourceRecoveryPointArn"] {
			src = p
		}
	}
	rp := map[string]any{"RecoveryPointArn": arn, "BackupVaultName": dv.Name, "BackupVaultArn": dv.ARN, "SourceBackupVaultArn": r.Data["SourceBackupVaultArn"],
		"ResourceArn": r.Data["ResourceArn"], "ResourceType": r.Data["ResourceType"], "ResourceName": r.Data["ResourceName"], "IamRoleArn": r.Data["IamRoleArn"],
		"Status": "COMPLETED", "CreationDate": bkStamp(now), "CompletionDate": bkStamp(now), "BackupSizeInBytes": float64(0), "IsEncrypted": true, "IsParent": false,
		"VaultType": dv.Data["VaultType"], "EncryptionKeyArn": dv.Data["EncryptionKeyArn"], "CalculatedLifecycle": map[string]any{}}
	if src != nil {
		rp["BackupSizeInBytes"] = src.Data["BackupSizeInBytes"]
	}
	s.st.Res[skey(dv.Account, dv.Region, bkPoint, id)] = &Resource{Type: bkPoint, Key: id, IDs: map[string]string{"RecoveryPointArn": id}, ARN: arn,
		Account: dv.Account, Region: dv.Region, Data: rp, Created: now, Updated: now}
	r.Data["State"], r.Data["DestinationRecoveryPointArn"], r.Data["CompletionDate"] = "COMPLETED", arn, bkStamp(now)
	r.Updated = now
	return append(notes, bkEvent(r, "Copy Job State Change", nil))
}

func (s *Service) stepRestoreJob(r *Resource, now time.Time, d time.Duration, notes []bkNote) []bkNote {
	st := str(r.Data["Status"])
	if slices.Contains([]string{"COMPLETED", "FAILED", "ABORTED"}, st) {
		return notes
	}
	if st == "PENDING" {
		r.Data["Status"], r.Data["PercentDone"] = "RUNNING", "50.00%"
		r.Updated = now
		return append(notes, bkEvent(r, "Restore Job State Change", map[string]any{"status": "RUNNING"}))
	}
	if now.Sub(r.Created) < d {
		return notes
	}
	r.Data["Status"], r.Data["PercentDone"], r.Data["CompletionDate"] = "COMPLETED", "100.00%", bkStamp(now)
	r.Updated = now
	return append(notes, bkEvent(r, "Restore Job State Change", map[string]any{"status": "COMPLETED"}))
}

// bkTableMetadata is the restore metadata of a DynamoDB table's recovery point, read from the table when the job
// starts (a missing table gives only the names; the job then fails on its own).
func bkTableMetadata(c *Call, res, jobID string) map[string]any {
	name := strings.TrimPrefix(res, "table/")
	m := map[string]any{"aws:backup:request-id": jobID, "originalTableName": name, "targetTableName": name, "encryptionType": "Default", "kmsMasterKeyArn": "",
		"autoScaling": "false", "stream": "false", "provisionedReadCapacityUnits": "0", "provisionedWriteCapacityUnits": "0", "secondaryIndices": "[]", "primaryPartitionKey": "", "sortKey": ""}
	h := c.Svc.h
	if h == nil {
		return m
	}
	st, _, body := h.Do(c.Account, c.Region, "dynamodb", http.MethodPost, "/", http.Header{"X-Amz-Target": {"DynamoDB_20120810.DescribeTable"}, "Content-Type": {"application/x-amz-json-1.0"}}, []byte(fmt.Sprintf(`{"TableName":%q}`, name)))
	var out struct {
		Table struct {
			KeySchema              []struct{ AttributeName, KeyType string }
			GlobalSecondaryIndexes []map[string]any
			ProvisionedThroughput  struct{ ReadCapacityUnits, WriteCapacityUnits float64 }
			StreamSpecification    struct{ StreamEnabled bool }
		}
	}
	if st != http.StatusOK || json.Unmarshal(body, &out) != nil {
		return m
	}
	for _, k := range out.Table.KeySchema {
		if k.KeyType == "HASH" {
			m["primaryPartitionKey"] = k.AttributeName
		} else {
			m["sortKey"] = k.AttributeName
		}
	}
	m["provisionedReadCapacityUnits"] = strconv.FormatFloat(out.Table.ProvisionedThroughput.ReadCapacityUnits, 'f', -1, 64)
	m["provisionedWriteCapacityUnits"] = strconv.FormatFloat(out.Table.ProvisionedThroughput.WriteCapacityUnits, 'f', -1, 64)
	m["stream"] = strconv.FormatBool(out.Table.StreamSpecification.StreamEnabled)
	if g, err := json.Marshal(out.Table.GlobalSecondaryIndexes); err == nil && len(out.Table.GlobalSecondaryIndexes) > 0 {
		m["secondaryIndices"] = string(g)
	}
	return m
}
