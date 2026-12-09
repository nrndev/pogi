package generic

import (
	"encoding/json"
	"path"
	"strings"

	"github.com/nrndev/pogi/internal/core"
)

// An explicit Deny in a table bucket's or table's resource policy refuses the call, as AWS does. Allow
// statements are not evaluated: the caller's own IAM policy decides those (the --iam setting).
//
// ponytail: Principal, Action and Resource are matched with "*" wildcards only; Condition and NotAction are
// not read. The policy calls themselves are never refused, so a deny cannot lock a policy in place.
func init() {
	for _, op := range []string{"CreateNamespace", "CreateTable", "DeleteNamespace", "DeleteTable", "DeleteTableBucket", "DeleteTableBucketEncryption",
		"DeleteTableBucketMetricsConfiguration", "DeleteTableBucketReplication", "DeleteTableReplication", "GetNamespace", "GetTable", "GetTableBucket",
		"GetTableBucketEncryption", "GetTableBucketMaintenanceConfiguration", "GetTableBucketMetricsConfiguration", "GetTableBucketReplication",
		"GetTableBucketStorageClass", "GetTableEncryption", "GetTableMaintenanceConfiguration", "GetTableMaintenanceJobStatus", "GetTableMetadataLocation",
		"GetTableRecordExpirationConfiguration", "GetTableRecordExpirationJobStatus", "GetTableReplication", "GetTableReplicationStatus", "GetTableStorageClass",
		"ListNamespaces", "ListTables", "PutTableBucketEncryption", "PutTableBucketMaintenanceConfiguration", "PutTableBucketMetricsConfiguration",
		"PutTableBucketReplication", "PutTableBucketStorageClass", "PutTableMaintenanceConfiguration", "PutTableRecordExpirationConfiguration",
		"PutTableReplication", "RenameTable", "UpdateTableMetadataLocation"} {
		Check("s3tables", op, func(c *Call) error { return s3tDenied(c, op) })
	}
}

// s3tDenied refuses a call that a Deny statement of the bucket's or the table's policy names.
func s3tDenied(c *Call, op string) error {
	if c.Core == nil { // a call from Cloud Control, not a request
		return nil
	}
	var bucket, table *Resource
	if arn := str(c.In["tableArn"]); arn != "" {
		if s3tTableARN.MatchString(arn) {
			table, _ = s3tTableByARN(c, arn)
		}
	} else if b := s3tBucketARN.FindStringSubmatch(str(c.In["tableBucketARN"])); b != nil {
		bucket = c.Get("TableBucket", b[2])
		if bucket != nil && str(c.In["namespace"]) != "" && str(c.In["name"]) != "" {
			table = c.Get("Table", bucket.Name+"/"+str(c.In["namespace"])+"/"+str(c.In["name"]))
		}
	}
	if table != nil && bucket == nil {
		bucket = c.Get("TableBucket", s3tBucketName(table.Data["_bucketARN"]))
	}
	res := ""
	switch {
	case table != nil:
		res = table.ARN
	case bucket != nil:
		res = bucket.ARN
	default:
		return nil
	}
	for _, holder := range []*Resource{bucket, table} {
		if holder != nil && s3tPolicyDenies(str(holder.Data["_policy"]), c.Core.Principal, "s3tables:"+op, res) {
			return core.Errorf(403, "AccessDeniedException", "User: %s is not authorized to perform: s3tables:%s on resource: %s with an explicit deny in a resource-based policy", c.Core.Principal, op, res)
		}
	}
	return nil
}

func s3tPolicyDenies(doc, principal, action, resource string) bool {
	var p struct{ Statement any }
	if json.Unmarshal([]byte(doc), &p) != nil {
		return false
	}
	stmts, ok := p.Statement.([]any)
	if !ok {
		stmts = []any{p.Statement}
	}
	for _, s := range stmts {
		m := s2Map(s)
		if m["Effect"] != "Deny" || m["Condition"] != nil || !s3tAny(m["Action"], action) || !s3tAny(m["Resource"], resource) {
			continue
		}
		who := m["Principal"]
		if aws, ok := who.(map[string]any); ok {
			who = aws["AWS"]
		}
		if s3tAny(who, principal) || s3tAny(who, accountRoot(principal)) {
			return true
		}
	}
	return false
}

// accountRoot is the root principal of the account of an ARN.
func accountRoot(arn string) string {
	parts := strings.Split(arn, ":")
	if len(parts) < 5 {
		return ""
	}
	return "arn:" + parts[1] + ":iam::" + parts[4] + ":root"
}

// s3tAny says whether a policy's string or list of strings has a pattern (with * and ?) that matches v.
func s3tAny(pattern any, v string) bool {
	for _, p := range append(asList(pattern), pattern) {
		if s, ok := p.(string); ok && v != "" {
			if ok, _ := path.Match(strings.ReplaceAll(s, "/", "\x00"), strings.ReplaceAll(v, "/", "\x00")); ok || s == "*" {
				return true
			}
		}
	}
	return false
}
