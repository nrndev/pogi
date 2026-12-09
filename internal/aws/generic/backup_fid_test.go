package generic

import (
	"strings"
	"testing"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// A lifecycle must keep data in cold storage 90 days; a vault lock is final once its changeable period ends.
func TestBackupRules(t *testing.T) {
	if bkLifecycle(map[string]any{"MoveToColdStorageAfterDays": 30.0, "DeleteAfterDays": 60.0}) == nil {
		t.Error("30d cold + 60d delete should be refused")
	}
	if err := bkLifecycle(map[string]any{"MoveToColdStorageAfterDays": 30.0, "DeleteAfterDays": 120.0}); err != nil {
		t.Errorf("30d cold + 120d delete: %v", err)
	}
	past := &Resource{Data: map[string]any{"Locked": true, "LockDate": bkStamp(time.Now().Add(-time.Hour))}}
	soon := &Resource{Data: map[string]any{"Locked": true, "LockDate": bkStamp(time.Now().Add(time.Hour))}}
	if !bkLockFinal(past) || bkLockFinal(soon) {
		t.Error("lock finality follows the lock date")
	}
}

// A legal hold covers the recovery points of its vaults created inside its date range.
func TestBackupHoldCovers(t *testing.T) {
	h := &Resource{Data: map[string]any{"RecoveryPointSelection": map[string]any{"VaultNames": []any{"v"},
		"DateRange": map[string]any{"FromDate": bkStamp(time.Now().Add(-time.Hour)), "ToDate": bkStamp(time.Now().Add(time.Hour))}}}}
	in := &Resource{Data: map[string]any{"BackupVaultName": "v", "CreationDate": bkStamp(time.Now())}}
	other := &Resource{Data: map[string]any{"BackupVaultName": "w", "CreationDate": bkStamp(time.Now())}}
	old := &Resource{Data: map[string]any{"BackupVaultName": "v", "CreationDate": bkStamp(time.Now().Add(-48 * time.Hour))}}
	if !bkHoldCovers(h, in) || bkHoldCovers(h, other) || bkHoldCovers(h, old) {
		t.Error("hold coverage by vault and date range")
	}
}

// StartScanJob names each missing member, in AWS's order, in one message.
func TestBackupScanInvalid(t *testing.T) {
	c := &Call{In: map[string]any{"IamRoleArn": "x", "ScanMode": "FULL_SCAN"}}
	err := bkScanInvalid(c, core.Errorf(400, "X", "engine"))
	if msg := core.AsError(err).Msg; !strings.HasPrefix(msg, "4 validation errors detected: Value at 'malwareScanner'") {
		t.Errorf("message = %q", msg)
	}
	full := &Call{In: map[string]any{"MalwareScanner": "G", "RecoveryPointArn": "a", "IamRoleArn": "r", "ScannerRoleArn": "r", "ScanMode": "FULL_SCAN", "BackupVaultName": "v"}}
	if bkScanInvalid(full, nil) != nil {
		t.Error("a complete request is valid")
	}
}
