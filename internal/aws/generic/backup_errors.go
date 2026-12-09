package generic

import (
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strings"

	"github.com/nrndev/pogi/internal/core"
)

// AWS Backup's errors have a Code member (ERROR_2403 and the like, null for some) and a Context member, and
// no Type. The codes and words are from AWS's recorded errors.

// bkE is an AWS Backup error: shape is the error's name, code and ctx are its Code and Context members.
func bkE(status int, shape, code, ctx, format string, a ...any) error {
	return &core.ErrorWith{E: core.Errorf(status, shape, format, a...), Extra: map[string]any{"Code": nilIfEmpty(code), "Context": nilIfEmpty(ctx)}}
}

func nilIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func bkWriteErr(w http.ResponseWriter, c *core.Ctx, err error) {
	e := core.AsError(err)
	c.ErrCode = e.Code
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Amzn-ErrorType", e.Code)
	w.Header().Set("x-amzn-RequestId", c.RequestID)
	w.WriteHeader(e.Status)
	body := map[string]any{"__type": e.Code, "message": e.Msg, "Message": e.Msg}
	var x *core.ErrorWith
	if errors.As(err, &x) {
		if x.Extra["_plain"] == true {
			body = map[string]any{"message": e.Msg}
		}
		for k, v := range x.Extra {
			if k[0] != '_' {
				body[k] = v
			}
		}
	}
	json.NewEncoder(w).Encode(body)
}

// The errors of not-found and already-exists cases, by operation. A line is: operation | shape | code | message
// ("!" after the operation: the already-exists error). {Member} is the input's value, {account} the call's.
// An operation of a vault that is not there says AccessDenied, as AWS does.
const bkErrTable = `
DescribeBackupVault|AccessDeniedException||Insufficient privileges to perform this action.
DeleteBackupVault|AccessDeniedException||Insufficient privileges to perform this action.
PutBackupVaultLockConfiguration|AccessDeniedException||Insufficient privileges to perform this action.
DeleteBackupVaultLockConfiguration|AccessDeniedException||Insufficient privileges to perform this action.
ListProtectedResourcesByBackupVault|AccessDeniedException||Insufficient privileges to perform this action.
CreateBackupVault!|AlreadyExistsException|ERROR_1101|Backup vault with the same name already exists
DescribeBackupJob|ResourceNotFoundException|ERROR_2403|Cannot find Backup job
DescribeCopyJob|ResourceNotFoundException|ERROR_21001|Copy job not found
DescribeRestoreJob|ResourceNotFoundException|ERROR_2801|Cannot find restore job
GetRestoreJobMetadata|ResourceNotFoundException|ERROR_2801|Cannot find restore job
PutRestoreValidationResult|ResourceNotFoundException|ERROR_2801|Cannot find restore job
DescribeFramework|ResourceNotFoundException||Framework {FrameworkName} not found in account {account}.
DeleteFramework|ResourceNotFoundException||Framework {FrameworkName} not found in account {account}.
UpdateFramework|ResourceNotFoundException||Framework {FrameworkName} not found in account {account}.
DescribeReportPlan|ResourceNotFoundException||Report plan {ReportPlanName} not found in account {account}.
DeleteReportPlan|ResourceNotFoundException||Report plan {ReportPlanName} not found in account {account}.
UpdateReportPlan|ResourceNotFoundException||Report plan {ReportPlanName} not found in account {account}.
DescribeReportJob|ResourceNotFoundException||Report job {ReportJobId} not found in account {account}.
CreateReportPlan!|AlreadyExistsException||Report plan with name {ReportPlanName} already exists in account {account} .
CreateFramework!|AlreadyExistsException||A framework with these controls and configurations already exists in this account {account}. To create new framework {FrameworkName}, change the number or scope of the controls.
GetTieringConfiguration|ResourceNotFoundException|ERROR_2C01|Cannot find tiering configuration
DeleteTieringConfiguration|ResourceNotFoundException|ERROR_2C01|Cannot find tiering configuration
UpdateTieringConfiguration|ResourceNotFoundException|ERROR_2C01|Cannot find tiering configuration
CreateTieringConfiguration!|AlreadyExistsException|ERROR_1C01|Tiering configuration with the same name already exists
DescribeProtectedResource|ResourceNotFoundException|ERROR_2501|Cannot find protected resource
GetLegalHold|InvalidParameterValueException|ERROR_4218|Can not find Legal Hold ARN.
CancelLegalHold|InvalidParameterValueException|ERROR_4218|Can not find Legal Hold ARN.
ListRecoveryPointsByLegalHold|InvalidParameterValueException|ERROR_4218|Can not find Legal Hold ARN.
GetRestoreTestingPlan|ResourceNotFoundException|ERROR_RT_5000|Restore testing plan does not exist.
UpdateRestoreTestingPlan|ResourceNotFoundException|ERROR_RT_5000|Restore testing plan does not exist.
DeleteRestoreTestingPlan|ResourceNotFoundException|ERROR_RT_5000|Restore testing plan does not exist.
GetRestoreTestingSelection|ResourceNotFoundException|ERROR_RT_5001|Restore testing selection does not exist.
UpdateRestoreTestingSelection|ResourceNotFoundException|ERROR_RT_5001|Restore testing selection does not exist.
DeleteRestoreTestingSelection|ResourceNotFoundException|ERROR_RT_5001|Restore testing selection does not exist.
CreateRestoreTestingPlan!|AlreadyExistsException|ERROR_RT_3000|Restore testing plan [{RestoreTestingPlanName}] already exists in account [{account}].
DescribeScanJob|ResourceNotFoundException||Scan job not found
GetPITRMalwareScanResults|ResourceNotFoundException||Recovery Point not found
GetRestoreTestingInferredMetadata|AccessDeniedException||Insufficient privileges to perform this action.
`

var bkErrDefs = func() map[string][4]string {
	m := map[string][4]string{}
	for _, l := range strings.Split(strings.TrimSpace(bkErrTable), "\n") {
		f := strings.SplitN(l, "|", 4)
		m[f[0]] = [4]string{f[0], f[1], f[2], f[3]}
	}
	return m
}()

var bkSub = regexp.MustCompile(`\{(\w+)\}`)

func bkTableErr(c *Call, dup bool) error {
	key := c.Op
	if dup {
		key += "!"
	}
	d, ok := bkErrDefs[key]
	if !ok {
		return nil
	}
	msg := bkSub.ReplaceAllStringFunc(d[3], func(m string) string {
		if m == "{account}" {
			return c.Account
		}
		return str(c.In[m[1:len(m)-1]])
	})
	status := http.StatusBadRequest
	if d[1] == "AccessDeniedException" {
		status = http.StatusForbidden
	}
	return bkE(status, d[1], d[2], "", "%s", msg)
}

func init() { errText["backup"] = bkTableErr }

// The engine checks required members, enums and ranges before an operation runs, in the model's words. AWS
// Backup words some of these in its own way, so the engine's error is replaced for them.
func init() {
	OnError("backup", func(c *Call, err error) error {
		var x *core.ErrorWith
		if errors.As(err, &x) {
			return err
		}
		e := core.AsError(err)
		has := func(s string) bool { return strings.Contains(e.Msg, "'"+s+"'") }
		switch c.Op {
		case "StartBackupJob":
			if has("iamRoleArn") {
				return bkDenied()
			}
		case "StartCopyJob":
			switch {
			case has("destinationBackupVaultArn"):
				return bkE(400, "MissingParameterValueException", "ERROR_41005", "", "Backup Vault ARN is null")
			case has("recoveryPointArn"):
				return bkE(400, "MissingParameterValueException", "ERROR_4603", "", "Recovery Point ARN is null")
			case has("sourceBackupVaultName"):
				return bkE(400, "MissingParameterValueException", "ERROR_4002", "", "Backup vault name is null")
			case has("iamRoleArn"):
				return bkE(400, "InvalidParameterValueException", "", "", "Provided IamRoleArn is invalid.")
			}
		case "ListBackupJobSummaries", "ListCopyJobSummaries", "ListRestoreJobSummaries":
			if has("aggregationPeriod") {
				return bkE(400, "InvalidParameterValueException", "", "", "Invalid input aggregation id %s. Input aggregation period must be within ONE_DAY, SEVEN_DAYS, FOURTEEN_DAYS", str(c.In["AggregationPeriod"]))
			}
		case "ListTags":
			if strings.Contains(str(c.In["ResourceArn"]), ":backup-vault:") {
				return bkDenied()
			}
		case "CreateTieringConfiguration", "UpdateTieringConfiguration":
			if strings.Contains(e.Msg, "ieringDownSettingsInDays") {
				return bkE(400, "InvalidParameterValueException", "", "", "Invalid TieringDownSettingsInDays. Days must be between 60 and 36500")
			}
		case "StartScanJob":
			return bkScanInvalid(c, err)
		case "StartReportJob":
			if has("reportPlanName") {
				return bkPlanName(str(c.In["ReportPlanName"]))
			}
		case "ListProtectedResources", "ListProtectedResourcesByBackupVault":
			if has("maxResults") {
				return bkE(400, "InvalidParameterValueException", "ERROR_3607", "", "Max Results is invalid")
			}
		}
		return err
	})
}

// Calls that no resource of pogi can answer: AWS's refusal for a recovery point it does not hold.
func init() {
	for _, op := range []string{"GetPITRMalwareScanResults", "GetRestoreTestingInferredMetadata"} {
		Override("backup", op, func(c *Call) (map[string]any, error) { return nil, bkTableErr(c, false) })
	}
}

// bkStore stores a resource and sets it as the call's resource, as the hooks of an operation expect.
func bkStore(c *Call, typ, key, name, arn string, data map[string]any, idName ...string) *Resource {
	r := s2Store(c, typ, key, name, arn, data, idName...)
	r.ID = key
	c.Put(r)
	c.Res = r
	return r
}
