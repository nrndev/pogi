package generic

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// AWS Backup vaults: standard and logically air-gapped vaults, vault locks, access policies, notifications,
// and the restore access vaults of an air-gapped vault.

const bkLAG = "LOGICALLY_AIR_GAPPED_BACKUP_VAULT"

var bkDenied = func() error {
	return bkE(http.StatusForbidden, "AccessDeniedException", "", "", "Insufficient privileges to perform this action.")
}

// bkManagedKey is the ARN of the AWS managed key for Backup (KMS makes it on first use).
func bkManagedKey(c *Call) string {
	if h := c.Svc.h; h != nil {
		st, _, body := h.Do(c.Account, c.Region, "kms", http.MethodPost, "/", http.Header{"X-Amz-Target": {"TrentService.DescribeKey"}, "Content-Type": {"application/x-amz-json-1.1"}}, []byte(`{"KeyId":"alias/aws/backup"}`))
		var out struct{ KeyMetadata struct{ Arn string } }
		if st == http.StatusOK && json.Unmarshal(body, &out) == nil && out.KeyMetadata.Arn != "" {
			return out.KeyMetadata.Arn
		}
	}
	return core.ARN("kms", c.Region, c.Account, "key/"+core.UUID())
}

// bkVaultOr403 is the vault a call names; AWS answers AccessDenied for a vault that is not there.
func bkVaultOr403(c *Call) (*Resource, error) {
	if r := c.Get("BackupVault", str(c.In["BackupVaultName"])); r != nil {
		return r, nil
	}
	return nil, bkDenied()
}

func bkVaultRow(c *Call, r *Resource, full bool) map[string]any {
	d := r.Data
	row := map[string]any{"BackupVaultName": r.Name, "BackupVaultArn": r.ARN, "CreationDate": r.Created.UTC().Format(time24), "Locked": d["Locked"] == true,
		"NumberOfRecoveryPoints": float64(bkPoints(c.Svc, c.Account, c.Region, r.Name)), "VaultType": d["VaultType"], "EncryptionKeyArn": d["EncryptionKeyArn"]}
	for _, k := range []string{"CreatorRequestId", "MinRetentionDays", "MaxRetentionDays", "LockDate", "EncryptionKeyType", "VaultState"} {
		if v := d[k]; v != nil {
			row[k] = v
		}
	}
	if full {
		for _, k := range []string{"SourceBackupVaultArn", "MpaApprovalTeamArn"} {
			if v := d[k]; v != nil {
				row[k] = v
			}
		}
	}
	return row
}

func bkNewVault(c *Call, typ string, locked bool) (*Resource, error) {
	name := str(c.In["BackupVaultName"])
	if len(name) < 2 || len(name) > 50 || strings.Trim(name, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_") != "" {
		return nil, bkE(400, "InvalidParameterValueException", "", "", "Backup vault name is not valid")
	}
	if c.Get("BackupVault", name) != nil {
		return nil, c.Exists("%s already exists", name)
	}
	d := map[string]any{"VaultType": typ, "Locked": locked, "EncryptionKeyArn": c.In["EncryptionKeyArn"]}
	if d["EncryptionKeyArn"] == nil {
		d["EncryptionKeyArn"] = bkManagedKey(c)
	}
	if x := c.In["CreatorRequestId"]; x != nil {
		d["CreatorRequestId"] = x
	}
	r := bkStore(c, "BackupVault", name, name, core.ARN("backup", c.Region, c.Account, "backup-vault:"+name), d, "BackupVaultName")
	s2Tags(c, r)
	return r, nil
}

func init() {
	Override("backup", "CreateBackupVault", func(c *Call) (map[string]any, error) {
		r, err := bkNewVault(c, "BACKUP_VAULT", false)
		if err != nil {
			return nil, err
		}
		return map[string]any{"BackupVaultName": r.Name, "BackupVaultArn": r.ARN, "CreationDate": r.Created.UTC().Format(time24)}, nil
	})
	Override("backup", "CreateLogicallyAirGappedBackupVault", func(c *Call) (map[string]any, error) {
		min, max := c.In["MinRetentionDays"], c.In["MaxRetentionDays"]
		if min == nil || max == nil {
			return nil, bkE(400, "MissingParameterValueException", "", "", "Missing required parameter")
		}
		r, err := bkNewVault(c, bkLAG, true)
		if err != nil {
			return nil, err
		}
		r.Data["MinRetentionDays"], r.Data["MaxRetentionDays"] = min, max
		r.Data["EncryptionKeyType"], r.Data["VaultState"] = "AWS_OWNED_KMS_KEY", "AVAILABLE"
		r.Data["LockDate"] = r.Created.UTC().Format(time24)
		c.Put(r)
		return map[string]any{"BackupVaultName": r.Name, "BackupVaultArn": r.ARN, "CreationDate": r.Created.UTC().Format(time24), "VaultState": "CREATING"}, nil
	})
	Override("backup", "DescribeBackupVault", func(c *Call) (map[string]any, error) {
		r, err := bkVaultOr403(c)
		if err != nil {
			return nil, err
		}
		return bkVaultRow(c, r, true), nil
	})
	Override("backup", "ListBackupVaults", func(c *Call) (map[string]any, error) {
		rows := []any{}
		for _, r := range c.List("BackupVault") {
			if t := str(c.In["ByVaultType"]); t == "" && r.Data["VaultType"] != "BACKUP_VAULT" && r.Data["VaultType"] != bkLAG || t != "" && t != r.Data["VaultType"] {
				continue
			}
			rows = append(rows, bkVaultRow(c, r, false))
		}
		page, next, err := costPageOf(c, rows, c.In["NextToken"], c.In["MaxResults"], 1000)
		if err != nil {
			return nil, err
		}
		return map[string]any{"BackupVaultList": page, "NextToken": next}, nil
	})
	Override("backup", "PutBackupVaultLockConfiguration", func(c *Call) (map[string]any, error) {
		r, err := bkVaultOr403(c)
		if err != nil {
			return nil, err
		}
		if r.Data["VaultType"] == bkLAG {
			return nil, bkE(400, "InvalidRequestException", "", "", "Backup vault Lock configuration is immutable and cannot be updated")
		}
		if d, ok := c.In["ChangeableForDays"].(float64); ok && (d < 3 || d > 36500) {
			return nil, bkE(400, "InvalidParameterValueException", "", "", "Backup vault Lock configuration changeable days must be between 3 and 36,500.")
		}
		lo, hi := 1.0, 36500.0
		if v, ok := c.In["MinRetentionDays"].(float64); ok {
			lo = v
		}
		if v, ok := c.In["MaxRetentionDays"].(float64); ok {
			hi = v
		}
		if lo < 1 || hi > 36500 || lo > hi {
			return nil, bkE(400, "InvalidParameterValueException", "", "", "Backup vault Lock configuration retention days must be between 1 and 36,500, and minimum must be less than or equal to maximum.")
		}
		if bkLockFinal(r) {
			return nil, bkE(400, "InvalidRequestException", "ERROR_3902", "", "Backup vault Lock configuration is immutable and cannot be updated")
		}
		r.Data["Locked"] = true
		for _, k := range []string{"MinRetentionDays", "MaxRetentionDays"} {
			if v := c.In[k]; v != nil {
				r.Data[k] = v
			} else {
				delete(r.Data, k)
			}
		}
		delete(r.Data, "LockDate")
		if d, ok := c.In["ChangeableForDays"].(float64); ok {
			r.Data["LockDate"] = time.Now().UTC().Add(time.Duration(d) * 24 * time.Hour).Format(time24)
		}
		c.Put(r)
		return map[string]any{}, nil
	})
	Override("backup", "DeleteBackupVaultLockConfiguration", func(c *Call) (map[string]any, error) {
		r, err := bkVaultOr403(c)
		if err != nil {
			return nil, err
		}
		if r.Data["VaultType"] == bkLAG || bkLockFinal(r) {
			return nil, bkE(400, "InvalidRequestException", "ERROR_3902", "", "Backup vault Lock configuration is immutable and cannot be deleted")
		}
		for _, k := range []string{"MinRetentionDays", "MaxRetentionDays", "LockDate"} {
			delete(r.Data, k)
		}
		r.Data["Locked"] = false
		c.Put(r)
		return map[string]any{}, nil
	})

	Override("backup", "GetBackupVaultAccessPolicy", func(c *Call) (map[string]any, error) {
		r, err := bkVaultOr403(c)
		if err != nil {
			return nil, err
		}
		if r.Data["_policy"] == nil {
			return nil, bkE(400, "ResourceNotFoundException", "", "", "Vault %s has no associated vault policy", r.ARN)
		}
		return map[string]any{"BackupVaultName": r.Name, "BackupVaultArn": r.ARN, "Policy": r.Data["_policy"]}, nil
	})
	Override("backup", "PutBackupVaultAccessPolicy", func(c *Call) (map[string]any, error) {
		r, err := bkVaultOr403(c)
		if err != nil {
			return nil, err
		}
		var b bytes.Buffer
		if json.Compact(&b, []byte(str(c.In["Policy"]))) != nil {
			return nil, bkE(400, "InvalidParameterValueException", "", "", "Provided Policy is not valid. Please input a valid policy and retry the request.")
		}
		r.Data["_policy"] = b.String()
		c.Put(r)
		return map[string]any{}, nil
	})
	Override("backup", "DeleteBackupVaultAccessPolicy", func(c *Call) (map[string]any, error) {
		r, err := bkVaultOr403(c)
		if err != nil {
			return nil, err
		}
		delete(r.Data, "_policy")
		c.Put(r)
		return map[string]any{}, nil
	})

	Override("backup", "GetBackupVaultNotifications", func(c *Call) (map[string]any, error) {
		r, err := bkVaultOr403(c)
		if err != nil {
			return nil, err
		}
		n := bkMap(r.Data["_notify"])
		if n == nil {
			return nil, bkE(400, "ResourceNotFoundException", "ERROR_2106", "", "Failed reading notifications from database for Backup vault")
		}
		return map[string]any{"BackupVaultName": r.Name, "BackupVaultArn": r.ARN, "SNSTopicArn": n["SNSTopicArn"], "BackupVaultEvents": n["BackupVaultEvents"]}, nil
	})
	Override("backup", "PutBackupVaultNotifications", func(c *Call) (map[string]any, error) {
		r, err := bkVaultOr403(c)
		if err != nil {
			return nil, err
		}
		if str(c.In["SNSTopicArn"]) == "" || len(asList(c.In["BackupVaultEvents"])) == 0 {
			return nil, bkE(400, "MissingParameterValueException", "", "", "Missing required parameter")
		}
		r.Data["_notify"] = map[string]any{"SNSTopicArn": c.In["SNSTopicArn"], "BackupVaultEvents": c.In["BackupVaultEvents"]}
		c.Put(r)
		return map[string]any{}, nil
	})
	Override("backup", "DeleteBackupVaultNotifications", func(c *Call) (map[string]any, error) {
		r, err := bkVaultOr403(c)
		if err != nil {
			return nil, err
		}
		delete(r.Data, "_notify")
		c.Put(r)
		return map[string]any{}, nil
	})

	Override("backup", "AssociateBackupVaultMpaApprovalTeam", func(c *Call) (map[string]any, error) {
		if _, err := bkVaultOr403(c); err != nil {
			return nil, err
		}
		return nil, bkE(400, "InvalidParameterValueException", "INVALID_PARAMETER_VALUE", "MpaApprovalTeamArn", "Parameter MpaApprovalTeamArn is invalid.")
	})
	Override("backup", "DisassociateBackupVaultMpaApprovalTeam", func(c *Call) (map[string]any, error) {
		r, err := bkVaultOr403(c)
		if err != nil {
			return nil, err
		}
		if r.Data["VaultType"] == bkLAG {
			r.Data["MpaApprovalTeamArn"] = nil
			delete(r.Data, "MpaApprovalTeamArn")
			c.Put(r)
			return map[string]any{}, nil
		}
		return nil, bkE(400, "InvalidParameterValueException", "ERROR_3935", "", "Operation not supported for the provided vault type")
	})

	Override("backup", "ListRestoreAccessBackupVaults", func(c *Call) (map[string]any, error) {
		r, err := bkVaultOr403(c)
		if err != nil {
			return nil, err
		}
		if r.Data["VaultType"] != bkLAG {
			return nil, bkE(400, "InvalidParameterValueException", "ERROR_3936", "", "The vault type is invalid. Accepted type is LOGICALLY_AIR_GAPPED_BACKUP_VAULT.")
		}
		rows := []any{}
		for _, v := range c.List("BackupVault") {
			if v.Data["SourceBackupVaultArn"] == r.ARN {
				rows = append(rows, map[string]any{"RestoreAccessBackupVaultArn": v.ARN, "CreationDate": v.Created.UTC().Format(time24), "VaultState": v.Data["VaultState"], "ApprovalDate": v.Data["ApprovalDate"]})
			}
		}
		page, next, err := costPageOf(c, rows, c.In["NextToken"], c.In["MaxResults"], 1000)
		if err != nil {
			return nil, err
		}
		return map[string]any{"RestoreAccessBackupVaults": page, "NextToken": next}, nil
	})
	Override("backup", "CreateRestoreAccessBackupVault", func(c *Call) (map[string]any, error) {
		var src *Resource
		for _, v := range c.List("BackupVault") {
			if v.ARN == str(c.In["SourceBackupVaultArn"]) {
				src = v
			}
		}
		if src == nil || src.Data["VaultType"] != bkLAG {
			return nil, bkE(400, "InvalidParameterValueException", "ERROR_4134", "", "Provided backup vault does not support this operation.")
		}
		if src.Data["MpaApprovalTeamArn"] == nil {
			return nil, bkE(400, "InvalidRequestException", "", "", "Cannot create restore access backup vault. No MPA approval team associated with the backup vault.")
		}
		name := str(c.In["BackupVaultName"])
		if name == "" {
			name = "restore-access-" + strings.ReplaceAll(core.UUID(), "-", "")[:12]
		}
		d := map[string]any{"VaultType": "RESTORE_ACCESS_BACKUP_VAULT", "SourceBackupVaultArn": src.ARN, "VaultState": "AVAILABLE", "Locked": false, "EncryptionKeyArn": src.Data["EncryptionKeyArn"]}
		r := bkStore(c, "BackupVault", name, name, core.ARN("backup", c.Region, c.Account, "backup-vault:"+name), d, "BackupVaultName")
		s2Tags(c, r)
		return map[string]any{"RestoreAccessBackupVaultArn": r.ARN, "RestoreAccessBackupVaultName": name, "CreationDate": r.Created.UTC().Format(time24), "VaultState": "CREATING"}, nil
	})
}

// bkLockFinal says whether a vault lock is in compliance mode: its changeable-for period has ended, so the lock
// can no longer be changed or removed.
func bkLockFinal(r *Resource) bool {
	lock, ok := r.Data["LockDate"].(string)
	if !ok || r.Data["Locked"] != true {
		return false
	}
	t, _ := time.Parse(time.RFC3339Nano, lock)
	return !t.After(time.Now())
}

func init() {
	Override("backup", "RevokeRestoreAccessBackupVault", func(c *Call) (map[string]any, error) {
		if _, err := bkVaultOr403(c); err != nil {
			return nil, err
		}
		arn := str(c.In["RestoreAccessBackupVaultArn"])
		if v := c.Get("BackupVault", arn[strings.LastIndex(arn, ":")+1:]); v == nil || !strings.Contains(arn, ":backup-vault:") || v.Data["SourceBackupVaultArn"] == nil {
			return nil, bkE(400, "InvalidParameterValueException", "", "", "The provided restore access backup vault ARN is not valid.")
		}
		return map[string]any{}, nil
	})
}
