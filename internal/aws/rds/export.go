package rds

// Snapshot and cluster exports to S3. pogi checks what RDS checks before it starts one (the key, the role, the
// bucket and what the role may do there), then writes the two summary files RDS writes. It has no table data to
// turn into Parquet, so every database is reported as empty.

import (
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// ExportTask is a run of StartExportTask.
type ExportTask struct {
	ExportTaskIdentifier, SourceArn string
	ExportOnly                      []string `query:",empty"`
	SnapshotTime                    *time.Time
	TaskStartTime, TaskEndTime      *time.Time
	S3Bucket, S3Prefix, IamRoleArn  string
	KmsKeyId, Status                string
	PercentProgress                 int
	TotalExtractedDataInGB          int
	FailureCause, WarningMessage    string
	SourceType                      string
	Canceled                        bool `json:",omitempty" query:"-"`
}

// exportRuns is how long an export takes. Its files are written when it ends, a little before COMPLETE shows.
const exportRuns = 2500 * time.Millisecond

// view gives the task its status for now: a new export shows STARTING, then IN_PROGRESS, then COMPLETE.
func (t *ExportTask) view() *ExportTask {
	v := *t
	age := time.Since(*t.TaskStartTime)
	switch {
	case t.Canceled:
		v.Status = "CANCELED"
	case age < time.Second:
		v.Status, v.PercentProgress = "STARTING", 0
	case age < exportRuns:
		v.Status, v.PercentProgress = "IN_PROGRESS", 50
	default:
		v.Status, v.PercentProgress = "COMPLETE", 100
	}
	switch v.Status {
	case "COMPLETE":
		end := t.TaskStartTime.Add(exportRuns)
		v.TaskEndTime = &end
	case "CANCELED":
	default:
		v.TaskEndTime = nil
	}
	return &v
}

type exportInput struct {
	ExportTaskIdentifier, SourceArn, S3BucketName, IamRoleArn, KmsKeyId, S3Prefix, Marker string
	ExportOnly                                                                            []string
	Filters                                                                               []Filter
	MaxRecords                                                                            int
}

var exportName = regexp.MustCompile(`^[A-Za-z0-9$_]+$`)

func kmsRefused(c *core.Ctx, ref string) error { // RDS words it with the key's ARN
	return core.Errorf(400, "KMSKeyNotAccessibleFault", "The specified KMS key [%s] does not exist, is not enabled or you do not have permissions to access it.", keyARN(c, ref))
}

// keyARN turns a key id, alias or ARN into an ARN.
func keyARN(c *core.Ctx, ref string) string {
	switch {
	case strings.HasPrefix(ref, "arn:"):
		return ref
	case strings.HasPrefix(ref, "alias/"):
		return c.ARN("kms", ref)
	}
	return c.ARN("kms", "key/"+ref)
}

// simulate asks pogi's IAM whether the role may do the action on the resource, with the resource's own policy
// taken into account. It returns allowed, explicitDeny or implicitDeny, or "" when IAM cannot say (no such role).
func (s *Service) simulate(c *core.Ctx, role, action, resource, policy string) string {
	form := url.Values{"Action": {"SimulatePrincipalPolicy"}, "Version": {"2010-05-08"}, "PolicySourceArn": {role},
		"ActionNames.member.1": {action}, "ResourceArns.member.1": {resource}}
	if policy != "" {
		form.Set("ResourcePolicy", policy)
	}
	code, _, body := s.hub.Do(c.Account, "us-east-1", "iam", http.MethodPost, "/",
		http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}, []byte(form.Encode()))
	b := string(body)
	if code != 200 || !strings.Contains(b, "<EvalDecision>") {
		return ""
	}
	_, rest, _ := strings.Cut(b, "<EvalDecision>")
	decision, _, _ := strings.Cut(rest, "<")
	return decision
}

// checkExportAccess runs RDS's checks in its order: the key, the role, the bucket, then the role's S3 rights.
func (s *Service) checkExportAccess(c *core.Ctx, in *exportInput) error {
	kms, _ := s.hub.Service("kms").(interface {
		KeyEnabled(arn string) (exists, enabled bool)
		ResourcePolicy(arn string) (doc string, exists bool)
	})
	arn := keyARN(c, in.KmsKeyId)
	if kms != nil {
		if exists, enabled := kms.KeyEnabled(arn); !exists || !enabled {
			return kmsRefused(c, in.KmsKeyId)
		}
		// RDS creates a KMS grant for the role: that needs the key to be usable and the role to exist. The role
		// needs no KMS rights of its own, but a key policy that denies it is refused.
		if _, ok := s.roleTrust(c, in.IamRoleArn); !ok && s.hub.Service("iam") != nil {
			return kmsRefused(c, in.KmsKeyId)
		}
		policy, _ := kms.ResourcePolicy(arn)
		if s.simulate(c, in.IamRoleArn, "kms:CreateGrant", arn, policy) == "explicitDeny" {
			return core.Errorf(400, "KMSKeyNotAccessibleFault", "The KMS key %s doesn't exist or is disabled.", in.KmsKeyId)
		}
	}
	if trust, ok := s.roleTrust(c, in.IamRoleArn); !ok || !strings.Contains(trust, `"export.rds.amazonaws.com"`) {
		return core.Errorf(400, "IamRoleNotFound", "The principal export.rds.amazonaws.com isn't allowed to assume the IAM role %s or the IAM role %s doesn't exist.", in.IamRoleArn, in.IamRoleArn)
	}
	s3, _ := s.hub.Service("s3").(core.Inspectable)
	if s3 == nil {
		return nil
	}
	b, _ := s3.Inspect("Buckets", in.S3BucketName).(map[string]any)
	switch {
	case b == nil:
		return core.Errorf(400, "InvalidS3BucketFault", "The S3 bucket %s isn't valid. Either it isn't located in the current AWS Region or it doesn't exist.", in.S3BucketName)
	case b["region"] != c.Region:
		return invalid("The S3 bucket %s isn't located in the current AWS Region.", in.S3BucketName)
	}
	_, _, policy := s.hub.Do(c.Account, c.Region, "s3", http.MethodGet, "/"+in.S3BucketName+"?policy", nil, nil)
	if !strings.HasPrefix(string(policy), "{") {
		policy = nil
	}
	for _, a := range []struct{ action, resource string }{
		{"s3:GetBucketLocation", "arn:aws:s3:::" + in.S3BucketName},
		{"s3:PutObject", "arn:aws:s3:::" + in.S3BucketName + "/" + exportBase(in.S3Prefix, in.ExportTaskIdentifier) + "export_info_" + in.ExportTaskIdentifier + ".json"}, // a policy may deny only a prefix
	} {
		if s.simulate(c, in.IamRoleArn, a.action, a.resource, string(policy)) != "allowed" {
			return core.Errorf(400, "IamRoleMissingPermissions", "The IAM role %s isn't authorized to call %s on the S3 bucket %s.", in.IamRoleArn, a.action, in.S3BucketName)
		}
	}
	return nil
}

// roleTrust is the trust policy of the role, and false when pogi's IAM has no such role.
func (s *Service) roleTrust(c *core.Ctx, arn string) (string, bool) {
	_, _, _, res, ok := core.ParseARN(arn)
	if !ok || !strings.HasPrefix(res, "role/") || s.hub.Service("iam") == nil {
		return "", false
	}
	form := url.Values{"Action": {"GetRole"}, "Version": {"2010-05-08"}, "RoleName": {res[strings.LastIndex(res, "/")+1:]}}
	code, _, body := s.hub.Do(c.Account, "us-east-1", "iam", http.MethodPost, "/",
		http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}, []byte(form.Encode()))
	trust, _ := url.QueryUnescape(string(body))
	return trust, code == 200
}

func (s *Service) startExportTask(c *core.Ctx, in *exportInput) (any, error) {
	for name, v := range map[string]string{"ExportTaskIdentifier": in.ExportTaskIdentifier, "SourceArn": in.SourceArn, "S3BucketName": in.S3BucketName,
		"IamRoleArn": in.IamRoleArn, "KmsKeyId": in.KmsKeyId} {
		if v == "" {
			return nil, core.Errorf(400, "MissingParameter", "The request must contain the parameter %s.", name)
		}
	}
	for _, n := range in.ExportOnly {
		db, table, _ := strings.Cut(n, ".")
		if !exportName.MatchString(db) || table != "" && !exportName.MatchString(strings.ReplaceAll(table, ".", "_")) {
			return nil, invalid("%s isn't a valid valid table name for the export table task. Table names can contain only basic Latin letters, digits 0-9, dollar symbols ($), and underscores (_).", n)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	k := key(c, strings.ToLower(in.ExportTaskIdentifier))
	if s.st.Exports[k] != nil {
		return nil, core.Errorf(400, "ExportTaskAlreadyExists", "The export task %s already exists.", in.ExportTaskIdentifier)
	}
	t := &ExportTask{ExportTaskIdentifier: in.ExportTaskIdentifier, SourceArn: in.SourceArn, ExportOnly: in.ExportOnly, S3Bucket: in.S3BucketName,
		S3Prefix: in.S3Prefix, IamRoleArn: in.IamRoleArn, KmsKeyId: in.KmsKeyId}
	_, _, _, res, _ := core.ParseARN(in.SourceArn)
	kind, id, _ := strings.Cut(res, ":")
	snap := time.Now().UTC()
	switch kind {
	case "snapshot":
		sn := s.st.Snapshots[key(c, ident(id))]
		if sn == nil {
			return nil, core.Errorf(404, "DBSnapshotNotFound", "DBSnapshot not found: %s", id)
		}
		t.SourceType, snap = "SNAPSHOT", sn.SnapshotCreateTime
	case "cluster-snapshot":
		sn := s.st.ClusterSnapshots[key(c, ident(id))]
		if sn == nil {
			return nil, core.Errorf(404, "DBClusterSnapshotNotFoundFault", "DBClusterSnapshot %s not found.", id)
		}
		t.SourceType, snap = "SNAPSHOT", sn.SnapshotCreateTime
	case "cluster":
		cl := s.st.Clusters[key(c, ident(id))]
		if cl == nil {
			return nil, core.Errorf(404, "DBClusterNotFoundFault", "DB cluster %s was not found.", id)
		}
		if len(s.clusterView(c, cl).DBClusterMembers) == 0 {
			return nil, core.Errorf(400, "InvalidExportSourceState", "The source cluster %s can't be exported because it doesn't have an instance.", in.SourceArn)
		}
		t.SourceType = "CLUSTER"
	default:
		return nil, invalid("The source ARN %s isn't a snapshot or a DB cluster.", in.SourceArn)
	}
	if err := s.checkExportAccess(c, in); err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	t.SnapshotTime, t.TaskStartTime, t.TaskEndTime = &snap, &now, &now
	s.st.Exports[k] = t
	acct, region := c.Account, c.Region
	time.AfterFunc(exportRuns, func() {
		s.mu.Lock()
		gone := s.st.Exports[k] != t || t.Canceled
		s.mu.Unlock()
		if !gone {
			s.writeExport(&core.Ctx{Account: acct, Region: region}, t)
		}
	})
	return t.view(), nil
}

// exportBase is the key prefix of an export's files: the S3Prefix, then the task identifier, then a slash.
func exportBase(prefix, id string) string {
	if p := strings.Trim(prefix, "/"); p != "" {
		return p + "/" + id + "/"
	}
	return id + "/"
}

// writeExport puts the two summary files of an export in its bucket: export_info and export_tables_info.
func (s *Service) writeExport(c *core.Ctx, t *ExportTask) {
	base := exportBase(t.S3Prefix, t.ExportTaskIdentifier)
	dbs := map[string]bool{}
	for _, n := range t.ExportOnly {
		dbs[strings.SplitN(n, ".", 2)[0]] = true
	}
	var per []map[string]any
	for _, db := range core.SortedKeys(dbs) {
		per = append(per, map[string]any{"target": db, "warningMessage": map[string]any{"skippedDatabase": []map[string]string{{"reason": "DATABASE_IS_EMPTY"}}}})
	}
	only := t.ExportOnly
	if only == nil {
		only = []string{}
	}
	info, _ := json.Marshal(map[string]any{"exportTaskIdentifier": t.ExportTaskIdentifier, "sourceArn": t.SourceArn, "s3Bucket": t.S3Bucket,
		"s3Prefix": t.S3Prefix, "iamRoleArn": t.IamRoleArn, "kmsKeyId": t.KmsKeyId, "exportOnly": only, "snapshotTime": t.SnapshotTime,
		"taskStartTime": t.TaskStartTime, "taskEndTime": time.Now().UTC(), "status": "COMPLETE", "percentProgress": 100, "totalExportedDataInGB": 0})
	tables, _ := json.Marshal(map[string]any{"perTableStatus": per})
	for name, body := range map[string][]byte{"export_info_" + t.ExportTaskIdentifier + ".json": info,
		"export_tables_info_" + t.ExportTaskIdentifier + "_from_1_to_1.json": tables} {
		s.hub.Do(c.Account, c.Region, "s3", http.MethodPut, "/"+t.S3Bucket+"/"+base+name, http.Header{"Content-Type": {"application/json"}}, body)
	}
}

func (s *Service) describeExportTasks(c *core.Ctx, in *exportInput) (any, error) {
	if in.MaxRecords != 0 && in.MaxRecords < 20 {
		return nil, invalid("1 validation error detected: Value '%d' at 'maxRecords' failed to satisfy constraint: Member must have value greater than or equal to 20", in.MaxRecords)
	}
	if in.MaxRecords > 100 {
		return nil, invalid("1 validation error detected: Value '%d' at 'maxRecords' failed to satisfy constraint: Member must have value less than or equal to 100", in.MaxRecords)
	}
	field := map[string]func(*ExportTask) string{"export-task-identifier": func(t *ExportTask) string { return t.ExportTaskIdentifier },
		"s3-bucket": func(t *ExportTask) string { return t.S3Bucket }, "source-arn": func(t *ExportTask) string { return t.SourceArn },
		"source-type": func(t *ExportTask) string { return t.SourceType }, "status": func(t *ExportTask) string { return t.Status }}
	for _, f := range in.Filters {
		if field[f.Name] == nil {
			return nil, invalid("Unrecognized filter name: %s", f.Name)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var list []*ExportTask
	for k, t := range s.st.Exports {
		v := t.view()
		keep := mine(c, k) && (in.ExportTaskIdentifier == "" || strings.EqualFold(in.ExportTaskIdentifier, t.ExportTaskIdentifier)) &&
			(in.SourceArn == "" || in.SourceArn == t.SourceArn)
		for _, f := range in.Filters {
			keep = keep && slices.ContainsFunc(f.Values, func(x string) bool { return strings.EqualFold(x, field[f.Name](v)) })
		}
		if keep {
			list = append(list, v)
		}
	}
	list, marker := Page(list, func(t *ExportTask) string { return t.ExportTaskIdentifier }, in.Marker, in.MaxRecords)
	return map[string]any{"ExportTasks": L(list), "Marker": marker}, nil
}

func (s *Service) cancelExportTask(c *core.Ctx, in *exportInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t := s.st.Exports[key(c, strings.ToLower(in.ExportTaskIdentifier))]
	if t == nil {
		return nil, core.Errorf(404, "ExportTaskNotFound", "The export task %s doesn't exist.", in.ExportTaskIdentifier)
	}
	if st := t.view().Status; st == "COMPLETE" || st == "CANCELED" {
		return nil, core.Errorf(400, "InvalidExportTaskStateFault", "The export %s can’t be canceled.", t.ExportTaskIdentifier)
	}
	t.Canceled = true
	now := time.Now().UTC()
	t.TaskEndTime = &now
	v := t.view()
	v.Status = "CANCELING"
	return v, nil
}
