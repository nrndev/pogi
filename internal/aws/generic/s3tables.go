package generic

import (
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/nrndev/pogi/internal/aws/s3io"
	"github.com/nrndev/pogi/internal/core"
)

// S3 Tables: table buckets hold namespaces, which hold Iceberg tables. A table's warehouse is a real
// bucket in pogi's S3 (<uuid>--table-s3), and a table made with metadata has its first metadata file as a
// real object in it, so a metadataLocation can be read back with the S3 API. UpdateTableMetadataLocation
// honours the version token. The wording of every error is AWS's (from the recorded exchanges).
//
// ponytail: the Iceberg REST catalog endpoint is not served, replication does not copy tables, and
// resource policies are stored but not enforced.

const (
	s3tNoBucket    = "The specified bucket does not exist."
	s3tNoTable     = "The specified table does not exist."
	s3tNoNamespace = "The specified namespace does not exist."
	s3tNoRepl      = "The specified replication configuration does not exist."
	s3tStaleToken  = "Provided version token does not match the table version token."
	s3tBothArn     = "Invalid input: Must provide either table arn alone OR all of (table bucket arn, namespace, table name) together"
	s3tNotAllowed  = "Table record expiration configuration API calls to this table are not allowed"
)

var (
	s3tBucketARN = regexp.MustCompile(`^arn:aws[-a-z0-9]*:s3tables:([-a-z0-9]*):[0-9]{12}:bucket/([a-z0-9_-]{3,63})$`)
	s3tTableARN  = regexp.MustCompile(`^arn:aws[-a-z0-9]*:s3tables:([-a-z0-9]*):[0-9]{12}:bucket/([a-z0-9_-]{3,63})/table/[A-Za-z0-9_-]{1,255}$`)
	s3tKmsARN    = regexp.MustCompile(`^arn:aws[-a-z0-9]*:kms:[-a-z0-9]*:[0-9]{12}:key/.+$`)
	s3tDestARN   = regexp.MustCompile(`^arn:aws[-a-z0-9]*:[a-z0-9]+:[-a-z0-9]*:[0-9]{12}:bucket/[a-z0-9_-]{3,63}$`)
	s3tTagKey    = regexp.MustCompile(`^[\p{L}\p{N} _.:/=+@-]+$`)
	s3tBucketNm  = regexp.MustCompile(`^[0-9a-z][0-9a-z-]{1,61}[0-9a-z]$`)
	s3tName      = regexp.MustCompile(`^[0-9a-z_]{1,255}$`)
	s3tIceType   = regexp.MustCompile(`^(boolean|int|long|float|double|date|time|timestamp|timestamptz|timestamp_ns|timestamptz_ns|string|uuid|binary|decimal\([0-9]+, ?[0-9]+\)|fixed\[[0-9]+\]|struct|list|map)$`)
)

// s3tMu makes the read-check-write of the version-token and configuration calls atomic.
var s3tMu sync.Mutex

func s3tBad(format string, a ...any) error {
	return core.Errorf(400, "BadRequestException", format, a...)
}

func init() {
	// a model check fails as ValidationException, as AWS words it
	OnError("s3tables", func(c *Call, err error) error {
		var e *core.Error
		if errors.As(err, &e) && strings.Contains(e.Msg, " validation error") && strings.HasPrefix(e.Msg, "1 ") {
			return core.Errorf(400, "ValidationException", "%s", e.Msg)
		}
		return err
	})

	Override("s3tables", "CreateTableBucket", func(c *Call) (map[string]any, error) {
		name := str(c.In["name"])
		if !s3tBucketNm.MatchString(name) {
			return nil, c.Invalid("The specified bucket name isn't valid. Specify a different bucket name, and then try again.")
		}
		if c.Get("TableBucket", name) != nil {
			return nil, c.Exists("The bucket that you tried to create already exists, and you own it.")
		}
		arn := c.arnOf("bucket/"+name, nil)
		data := map[string]any{"arn": arn, "name": name, "createdAt": s2Time(time.Now()), "ownerAccountId": c.Account,
			"tableBucketId": core.UUID(), "type": "customer"}
		if v := c.In["encryptionConfiguration"]; v != nil {
			if err := s3tCheckEncryption(c, s2Map(v)); err != nil {
				return nil, err
			}
			data["_encryption"] = v
		}
		if v := c.In["storageClassConfiguration"]; v != nil {
			data["_storageClass"] = v
		}
		c.Res = s2Store(c, "TableBucket", name, name, arn, data)
		s2Tags(c, c.Res)
		return map[string]any{"arn": arn}, nil
	})
	Override("s3tables", "GetTableBucket", func(c *Call) (map[string]any, error) {
		b, err := s3tBucket(c, str(c.In["tableBucketARN"]))
		if err != nil {
			return nil, err
		}
		return b.Data, nil
	})
	Override("s3tables", "ListTableBuckets", func(c *Call) (map[string]any, error) {
		var items []any
		for _, b := range c.List("TableBucket") {
			if strings.HasPrefix(b.Name, str(c.In["prefix"])) {
				items = append(items, b.Data)
			}
		}
		return s3tPage(c, "tableBuckets", items, "maxBuckets")
	})
	Override("s3tables", "DeleteTableBucket", func(c *Call) (map[string]any, error) {
		b, err := s3tBucket(c, str(c.In["tableBucketARN"]))
		if err != nil {
			return nil, err
		}
		if len(s3tIn(c, "Namespace", b.Name)) > 0 {
			return nil, s3tBad("The bucket that you tried to delete is not empty.")
		}
		c.Svc.Delete(c.Account, c.Region, "TableBucket", b.Name)
		return map[string]any{}, nil
	})

	// resource policies
	for _, isTable := range []bool{false, true} {
		on, miss := "TableBucketPolicy", "The specified bucket policy does not exist."
		if isTable {
			on, miss = "TablePolicy", "The specified table policy does not exist."
		}
		Override("s3tables", "Put"+on, func(c *Call) (map[string]any, error) {
			r, err := s3tTarget(c, isTable)
			if err != nil {
				return nil, err
			}
			var doc map[string]any
			if json.Unmarshal([]byte(str(c.In["resourcePolicy"])), &doc) != nil || doc == nil {
				return nil, s3tBad("The specified policy is malformed")
			}
			r.Data["_policy"] = c.In["resourcePolicy"]
			c.Put(r)
			return map[string]any{}, nil
		})
		Override("s3tables", "Get"+on, func(c *Call) (map[string]any, error) {
			r, err := s3tTarget(c, isTable)
			if err != nil {
				return nil, err
			}
			if r.Data["_policy"] == nil {
				return nil, c.NotFound("%s", miss)
			}
			return map[string]any{"resourcePolicy": r.Data["_policy"]}, nil
		})
		Override("s3tables", "Delete"+on, func(c *Call) (map[string]any, error) {
			r, err := s3tTarget(c, isTable)
			if err != nil {
				return nil, err
			}
			delete(r.Data, "_policy") // deleting a policy that is not there is not an error
			c.Put(r)
			return map[string]any{}, nil
		})
	}

	// encryption and storage class: a bucket has defaults, and a table takes the bucket's at creation
	Override("s3tables", "PutTableBucketEncryption", func(c *Call) (map[string]any, error) {
		b, err := s3tBucket(c, str(c.In["tableBucketARN"]))
		if err != nil {
			return nil, err
		}
		cfg := s2Map(c.In["encryptionConfiguration"])
		if err := s3tCheckEncryption(c, cfg); err != nil {
			return nil, err
		}
		b.Data["_encryption"] = cfg
		c.Put(b)
		return map[string]any{}, nil
	})
	Override("s3tables", "GetTableBucketEncryption", func(c *Call) (map[string]any, error) {
		b, err := s3tBucket(c, str(c.In["tableBucketARN"]))
		if err != nil {
			return nil, err
		}
		return map[string]any{"encryptionConfiguration": s3tEncryption(b)}, nil
	})
	Override("s3tables", "DeleteTableBucketEncryption", func(c *Call) (map[string]any, error) {
		b, err := s3tBucket(c, str(c.In["tableBucketARN"]))
		if err != nil {
			return nil, err
		}
		if b.Data["_encryption"] == nil {
			return nil, c.NotFound("The specified encryption configuration does not exist.")
		}
		delete(b.Data, "_encryption")
		c.Put(b)
		return map[string]any{}, nil
	})
	Override("s3tables", "PutTableBucketStorageClass", func(c *Call) (map[string]any, error) {
		b, err := s3tBucket(c, str(c.In["tableBucketARN"]))
		if err != nil {
			return nil, err
		}
		b.Data["_storageClass"] = c.In["storageClassConfiguration"]
		c.Put(b)
		return map[string]any{}, nil
	})
	Override("s3tables", "GetTableBucketStorageClass", func(c *Call) (map[string]any, error) {
		b, err := s3tBucket(c, str(c.In["tableBucketARN"]))
		if err != nil {
			return nil, err
		}
		return map[string]any{"storageClassConfiguration": s3tStorageClass(b)}, nil
	})
	Override("s3tables", "GetTableEncryption", func(c *Call) (map[string]any, error) {
		t, err := s3tFind(c)
		if err != nil {
			return nil, err
		}
		return map[string]any{"encryptionConfiguration": s3tEncryption(t)}, nil
	})
	Override("s3tables", "GetTableStorageClass", func(c *Call) (map[string]any, error) {
		t, err := s3tFind(c)
		if err != nil {
			return nil, err
		}
		return map[string]any{"storageClassConfiguration": s3tStorageClass(t)}, nil
	})

	// the metrics configuration has no settings: it is on or off, and has an id
	Override("s3tables", "PutTableBucketMetricsConfiguration", func(c *Call) (map[string]any, error) {
		s3tMu.Lock()
		defer s3tMu.Unlock()
		b, err := s3tBucket(c, str(c.In["tableBucketARN"]))
		if err != nil {
			return nil, err
		}
		if b.Data["_metrics"] == nil {
			b.Data["_metrics"] = "EntireBucket"
			c.Put(b)
		}
		return map[string]any{}, nil
	})
	Override("s3tables", "GetTableBucketMetricsConfiguration", func(c *Call) (map[string]any, error) {
		b, err := s3tBucket(c, str(c.In["tableBucketARN"]))
		if err != nil {
			return nil, err
		}
		if b.Data["_metrics"] == nil {
			return nil, c.NotFound("No such metric configuration exists")
		}
		return map[string]any{"tableBucketARN": b.ARN, "id": b.Data["_metrics"]}, nil
	})
	Override("s3tables", "DeleteTableBucketMetricsConfiguration", func(c *Call) (map[string]any, error) {
		s3tMu.Lock()
		defer s3tMu.Unlock()
		b, err := s3tBucket(c, str(c.In["tableBucketARN"]))
		if err != nil {
			return nil, err
		}
		delete(b.Data, "_metrics") // idempotent
		c.Put(b)
		return map[string]any{}, nil
	})

	s3tMaintenance()
	s3tReplication()

	// record expiration is for AWS-managed tables: a table made by a user is refused, after the call's own checks
	for _, op := range []string{"GetTableRecordExpirationConfiguration", "PutTableRecordExpirationConfiguration", "GetTableRecordExpirationJobStatus"} {
		Override("s3tables", op, func(c *Call) (map[string]any, error) {
			if d, ok := s3tNum(s2Map(s2Map(c.In["value"])["settings"])["days"]); ok && d < 1 { // the range comes before the table's eligibility
				return nil, core.Errorf(400, "ValidationException", "1 validation error detected: Value at 'value.settings.days' failed to satisfy constraint: Member must have value greater than or equal to 1")
			}
			if _, err := s3tFind(c); err != nil {
				return nil, err
			}
			return nil, c.Err("MethodNotAllowedException", "%s", s3tNotAllowed)
		})
	}

	Override("s3tables", "CreateNamespace", func(c *Call) (map[string]any, error) {
		b, err := s3tBucket(c, str(c.In["tableBucketARN"]))
		if err != nil {
			return nil, err
		}
		l, ok := c.In["namespace"].([]any)
		if !ok {
			return nil, c.Invalid("Invalid input. Consult the S3 Tables and/or Iceberg REST Catalog API reference for constraints on request parameters.")
		}
		ns := s2Names(l)
		if len(ns) > 1 {
			return nil, c.Invalid("Multipart namespaces are not supported.")
		}
		if len(ns) != 1 || !s3tName.MatchString(ns[0]) {
			return nil, c.Invalid("The specified namespace name isn\u2019t valid. Specify a different namespace name, and then try again.")
		}
		key := b.Name + "/" + ns[0]
		if c.Get("Namespace", key) != nil {
			return nil, c.Exists("A namespace with an identical name already exists in the bucket.")
		}
		c.Res = s2Store(c, "Namespace", key, ns[0], "", map[string]any{"namespace": []any{ns[0]}, "createdAt": s2Time(time.Now()), "createdBy": c.Account,
			"ownerAccountId": c.Account, "namespaceId": core.UUID(), "tableBucketId": b.Data["tableBucketId"], "_bucketARN": b.ARN})
		return map[string]any{"namespace": []any{ns[0]}, "tableBucketARN": b.ARN}, nil
	})
	Override("s3tables", "GetNamespace", func(c *Call) (map[string]any, error) {
		_, r, err := s3tNamespace(c)
		if err != nil {
			return nil, err
		}
		return r.Data, nil
	})
	Override("s3tables", "ListNamespaces", func(c *Call) (map[string]any, error) {
		b, err := s3tBucket(c, str(c.In["tableBucketARN"]))
		if err != nil {
			return nil, err
		}
		var items []any
		for _, r := range s3tIn(c, "Namespace", b.Name) {
			if strings.HasPrefix(r.Name, str(c.In["prefix"])) {
				items = append(items, r.Data)
			}
		}
		return s3tPage(c, "namespaces", items, "maxNamespaces")
	})
	Override("s3tables", "DeleteNamespace", func(c *Call) (map[string]any, error) {
		b, r, err := s3tNamespace(c)
		if err != nil {
			return nil, err
		}
		if len(s3tTables(c, b.Name, r.Name)) > 0 {
			return nil, s3tBad("The namespace that you tried to delete is not empty.")
		}
		c.Svc.Delete(c.Account, c.Region, "Namespace", r.Key)
		return map[string]any{}, nil
	})

	Override("s3tables", "CreateTable", func(c *Call) (map[string]any, error) {
		b, ns, err := s3tNamespace(c)
		if err != nil {
			return nil, err
		}
		name := str(c.In["name"])
		if !s3tName.MatchString(name) {
			return nil, c.Invalid("The specified table name is not valid.")
		}
		if str(c.In["format"]) != "ICEBERG" {
			return nil, c.Invalid("The specified open table format is not valid")
		}
		hasSort, ok := s3tCheckMetadata(c.In["metadata"])
		if !ok {
			return nil, c.Invalid("The specified metadata is not valid")
		}
		key := b.Name + "/" + ns.Name + "/" + name
		if c.Get("Table", key) != nil {
			return nil, c.Exists("A table with an identical name already exists in the namespace.")
		}
		id := core.UUID()
		arn := b.ARN + "/table/" + id
		warehouse := "s3://" + id + "--table-s3"
		token := randHex(20)
		now := s2Time(time.Now())
		data := map[string]any{"tableARN": arn, "name": name, "namespace": []any{ns.Name}, "format": "ICEBERG",
			"createdAt": now, "modifiedAt": now, "createdBy": c.Account, "ownerAccountId": c.Account, "type": "customer",
			"namespaceId": ns.Data["namespaceId"], "tableBucketId": b.Data["tableBucketId"], "warehouseLocation": warehouse,
			"versionToken": token, "_id": id, "_sort": hasSort, "_bucketARN": b.ARN,
			"_encryption": s3tEncryption(b), "_storageClass": s3tStorageClass(b)}
		if v := c.In["encryptionConfiguration"]; v != nil {
			data["_encryption"] = v
		}
		if v := c.In["storageClassConfiguration"]; v != nil {
			data["_storageClass"] = v
		}
		if c.In["metadata"] != nil {
			meta := warehouse + "/metadata/00000-" + core.UUID() + ".metadata.json"
			s3tWriteMetadata(c, meta, id, warehouse, c.In["metadata"])
			data["metadataLocation"] = meta
		}
		r := s2Store(c, "Table", key, name, arn, data)
		c.Res = r
		s2Tags(c, r)
		if repl := s2Map(b.Data["_repl"]); repl["configuration"] != nil {
			s3tReplicate(c, r, repl["configuration"])
		}
		return map[string]any{"tableARN": arn, "versionToken": token}, nil
	})
	Override("s3tables", "GetTable", func(c *Call) (map[string]any, error) {
		t, err := s3tFind(c)
		if err != nil {
			return nil, err
		}
		return t.Data, nil
	})
	Override("s3tables", "ListTables", func(c *Call) (map[string]any, error) {
		b, err := s3tBucket(c, str(c.In["tableBucketARN"]))
		if err != nil {
			return nil, err
		}
		if ns := str(c.In["namespace"]); ns != "" && c.Get("Namespace", b.Name+"/"+ns) == nil {
			return nil, c.NotFound("%s", s3tNoNamespace)
		}
		var items []any
		for _, r := range s3tIn(c, "Table", b.Name) {
			if ns := str(c.In["namespace"]); (ns == "" || slices.Contains(s2Names(r.Data["namespace"]), ns)) && strings.HasPrefix(r.Name, str(c.In["prefix"])) {
				items = append(items, r.Data)
			}
		}
		return s3tPage(c, "tables", items, "maxTables")
	})
	Override("s3tables", "GetTableMetadataLocation", func(c *Call) (map[string]any, error) {
		t, err := s3tFind(c)
		if err != nil {
			return nil, err
		}
		return t.Data, nil
	})
	Override("s3tables", "UpdateTableMetadataLocation", func(c *Call) (map[string]any, error) {
		s3tMu.Lock()
		defer s3tMu.Unlock()
		t, err := s3tFind(c)
		if err != nil {
			return nil, err
		}
		if str(c.In["versionToken"]) != str(t.Data["versionToken"]) {
			return nil, c.Exists("%s", s3tStaleToken)
		}
		if loc := str(c.In["metadataLocation"]); !strings.HasPrefix(loc, str(t.Data["warehouseLocation"])+"/") {
			return nil, c.Invalid("The specified metadata location is not valid.")
		}
		t.Data["metadataLocation"], t.Data["versionToken"] = c.In["metadataLocation"], randHex(20)
		s3tTouch(c, t)
		return map[string]any{"metadataLocation": t.Data["metadataLocation"], "name": t.Name, "namespace": t.Data["namespace"], "tableARN": t.ARN, "versionToken": t.Data["versionToken"]}, nil
	})
	Override("s3tables", "RenameTable", func(c *Call) (map[string]any, error) {
		s3tMu.Lock()
		defer s3tMu.Unlock()
		b, err := s3tBucket(c, str(c.In["tableBucketARN"]))
		if err != nil {
			return nil, err
		}
		if str(c.In["newNamespaceName"]) == "" && str(c.In["newName"]) == "" {
			return nil, c.Invalid("Neither a new namespace name nor a new table name is specified.")
		}
		if c.Get("Namespace", b.Name+"/"+str(c.In["namespace"])) == nil {
			return nil, c.NotFound("The specified destination namespace does not exist.")
		}
		t, err := s3tFind(c)
		if err != nil {
			return nil, err
		}
		if v := str(c.In["versionToken"]); v != "" && v != str(t.Data["versionToken"]) {
			return nil, c.Exists("%s", s3tStaleToken)
		}
		ns := s2Names(t.Data["namespace"])[0]
		if n := str(c.In["newNamespaceName"]); n != "" {
			if c.Get("Namespace", b.Name+"/"+n) == nil {
				return nil, c.NotFound("The specified destination namespace does not exist.")
			}
			ns = n
		}
		name := t.Name
		if n := str(c.In["newName"]); n != "" {
			if !s3tName.MatchString(n) {
				return nil, c.Invalid("The specified table name is not valid.")
			}
			name = n
		}
		key := b.Name + "/" + ns + "/" + name
		if c.Get("Table", key) != nil {
			return nil, c.Exists("A table with an identical name already exists in the namespace.")
		}
		nsRes := c.Get("Namespace", b.Name+"/"+ns)
		c.Svc.Delete(c.Account, c.Region, "Table", t.Key)
		t.Key, t.Name, t.IDs = key, name, map[string]string{"Table": key}
		t.Data["name"], t.Data["namespace"], t.Data["namespaceId"] = name, []any{ns}, nsRes.Data["namespaceId"]
		s3tTouch(c, t) // a rename keeps the version token: the name is not part of the Iceberg metadata
		return map[string]any{}, nil
	})
	Override("s3tables", "DeleteTable", func(c *Call) (map[string]any, error) {
		s3tMu.Lock()
		defer s3tMu.Unlock()
		if _, _, err := s3tNamespace(c); err != nil {
			return nil, err
		}
		t, err := s3tFind(c)
		if err != nil {
			return nil, err
		}
		if v := str(c.In["versionToken"]); v != "" && v != str(t.Data["versionToken"]) {
			return nil, c.Exists("%s", s3tStaleToken)
		}
		c.Svc.Delete(c.Account, c.Region, "Table", t.Key)
		if bucket, _, ok := s3io.Split(str(t.Data["warehouseLocation"])); ok { // the warehouse goes with the table
			s3 := s3io.Client{Hub: c.Hub(), Account: c.Account, Region: c.Region}
			objs, _, _ := s3.List(bucket, "", "")
			for _, o := range objs {
				s3.Delete(bucket, o.Key)
			}
			s3.DeleteBucket(bucket)
		}
		return map[string]any{}, nil
	})

	// tags of a table bucket or a table
	Override("s3tables", "TagResource", func(c *Call) (map[string]any, error) {
		r, err := s3tTagged(c)
		if err != nil {
			return nil, err
		}
		tags := map[string]string{}
		for k, v := range s2Map(c.In["tags"]) {
			if strings.HasPrefix(strings.ToLower(k), "aws:") {
				return nil, s3tBad("Tags beginning with 'aws:' are reserved for system use.")
			}
			if !s3tTagKey.MatchString(k) {
				return nil, s3tBad("The provided tags are invalid. Tag key can only contain alphanumeric characters, spaces, and _.:/=+@-")
			}
			tags[k] = str(v)
		}
		s3tMu.Lock()
		defer s3tMu.Unlock()
		r = c.Svc.Get(c.Account, c.Region, r.Type, r.Key)
		if r.Tags == nil {
			r.Tags = map[string]string{}
		}
		for k, v := range tags {
			r.Tags[k] = v
		}
		c.Put(r)
		return map[string]any{}, nil
	})
	Override("s3tables", "UntagResource", func(c *Call) (map[string]any, error) {
		r, err := s3tTagged(c)
		if err != nil {
			return nil, err
		}
		s3tMu.Lock()
		defer s3tMu.Unlock()
		r = c.Svc.Get(c.Account, c.Region, r.Type, r.Key)
		for _, k := range s2Names(c.In["tagKeys"]) {
			delete(r.Tags, k) // a key that is not there is skipped
		}
		c.Put(r)
		return map[string]any{}, nil
	})
	Override("s3tables", "ListTagsForResource", func(c *Call) (map[string]any, error) {
		r, err := s3tTagged(c)
		if err != nil {
			return nil, err
		}
		tags := map[string]any{}
		for k, v := range r.Tags {
			tags[k] = v
		}
		return map[string]any{"tags": tags}, nil
	})
}

// s3tTouch stores a table that was changed, and stamps who changed it and when.
func s3tTouch(c *Call, t *Resource) {
	t.Data["modifiedAt"], t.Data["modifiedBy"] = s2Time(time.Now()), c.Account
	t.Updated = time.Now().UTC()
	c.Put(t)
}

// s3tTagged finds the table bucket or table a tag call names.
func s3tTagged(c *Call) (*Resource, error) {
	arn := str(c.In["resourceArn"])
	if s3tTableARN.MatchString(arn) {
		return s3tTableByARN(c, arn)
	}
	if !s3tBucketARN.MatchString(arn) {
		return nil, c.Invalid("The specified resourceArn is not valid.")
	}
	return s3tBucket(c, arn)
}

func s3tTableByARN(c *Call, arn string) (*Resource, error) {
	if m := s3tTableARN.FindStringSubmatch(arn); m[1] != c.Region && c.Region != "" {
		return nil, c.Invalid("The provided Region does not match the Region of the resource.")
	}
	for _, r := range c.List("Table") {
		if r.ARN == arn {
			return r, nil
		}
	}
	if c.Get("TableBucket", s3tTableARN.FindStringSubmatch(arn)[2]) == nil {
		return nil, c.NotFound("%s", s3tNoBucket)
	}
	return nil, c.NotFound("%s", s3tNoTable)
}

// s3tEncryption is the encryption of a bucket or table: what was put, or the AES256 default.
func s3tEncryption(r *Resource) map[string]any {
	if v, ok := r.Data["_encryption"].(map[string]any); ok {
		return v
	}
	return map[string]any{"sseAlgorithm": "AES256"}
}

func s3tStorageClass(r *Resource) map[string]any {
	if v, ok := r.Data["_storageClass"].(map[string]any); ok {
		return v
	}
	return map[string]any{"storageClass": "STANDARD"}
}

func s3tCheckEncryption(c *Call, cfg map[string]any) error {
	switch alg := str(cfg["sseAlgorithm"]); alg {
	case "AES256":
	case "aws:kms":
		if !s3tKmsARN.MatchString(str(cfg["kmsKeyArn"])) {
			return c.Invalid("The specified KMS key ARN is invalid. Only key ARN format 'arn:<partition>:kms:<region>:<account-id>:key/<key-id>' is supported.")
		}
	default:
		return c.Invalid("The specified SSE algorithm is invalid.")
	}
	return nil
}

// s3tCheckMetadata checks the Iceberg schema and write order of a CreateTable call. It reports whether the
// table has a sort order, and whether the metadata is valid.
func s3tCheckMetadata(md any) (hasSort, ok bool) {
	ice := s2Map(s2Map(md)["iceberg"])
	seen := map[string]bool{}
	fields := asList(s2Map(ice["schema"])["fields"])
	for _, f := range fields {
		fm := s2Map(f)
		n := str(fm["name"])
		if n == "" || seen[n] || !s3tIceType.MatchString(str(fm["type"])) {
			return false, false
		}
		seen[n] = true
	}
	wo := s2Map(ice["writeOrder"])
	sorts := asList(wo["fields"])
	if len(sorts) == 0 {
		return false, true
	}
	if id, _ := s3tNum(wo["orderId"]); id == 0 {
		return false, false
	}
	for _, s := range sorts {
		if id, _ := s3tNum(s2Map(s)["sourceId"]); id < 1 || int(id) > len(fields) {
			return false, false
		}
	}
	return true, true
}

func s3tNum(v any) (float64, bool) {
	f, ok := v.(float64)
	return f, ok
}

// s3tMaintenance registers the maintenance configuration calls of table buckets and tables: what is on by
// default, what was put (merged over it), and the job status that follows from it.
func s3tMaintenance() {
	defaults := func(table bool) map[string]any {
		if !table {
			return map[string]any{"icebergUnreferencedFileRemoval": map[string]any{"status": "enabled",
				"settings": map[string]any{"icebergUnreferencedFileRemoval": map[string]any{"unreferencedDays": 3.0, "nonCurrentDays": 10.0}}}}
		}
		return map[string]any{
			"icebergCompaction":         map[string]any{"status": "enabled", "settings": map[string]any{"icebergCompaction": map[string]any{"targetFileSizeMB": 512.0, "strategy": "auto"}}},
			"icebergSnapshotManagement": map[string]any{"status": "enabled", "settings": map[string]any{"icebergSnapshotManagement": map[string]any{"minSnapshotsToKeep": 1.0, "maxSnapshotAgeHours": 120.0}}}}
	}
	current := func(r *Resource, table bool) map[string]any {
		conf := s2Clone(defaults(table))
		for k, v := range s2Map(r.Data["_maintenance"]) {
			conf[k] = v
		}
		return conf
	}
	for _, table := range []bool{false, true} {
		op := "TableBucket"
		if table {
			op = "Table"
		}
		Override("s3tables", "Get"+op+"MaintenanceConfiguration", func(c *Call) (map[string]any, error) {
			r, err := s3tTarget(c, table)
			if err != nil {
				return nil, err
			}
			if table {
				return map[string]any{"configuration": current(r, table), "tableARN": r.ARN}, nil
			}
			return map[string]any{"configuration": current(r, table), "tableBucketARN": r.ARN}, nil
		})
		Override("s3tables", "Put"+op+"MaintenanceConfiguration", func(c *Call) (map[string]any, error) {
			s3tMu.Lock()
			defer s3tMu.Unlock()
			r, err := s3tTarget(c, table)
			if err != nil {
				return nil, err
			}
			typ := str(c.In["type"])
			conf := current(r, table)
			if table && conf[typ] == nil {
				return nil, c.Invalid("Invalid table maintenance type: %s", typ)
			}
			val, ok := c.In["value"].(map[string]any)
			if !ok {
				return nil, c.Invalid("The table maintenance configuration value is not specified.")
			}
			if err := s3tCheckMaintenance(c, r, typ, val); err != nil {
				return nil, err
			}
			cur := s2Map(conf[typ])
			if st := str(val["status"]); st != "" {
				cur["status"] = st
			}
			set := s2Map(s2Map(val["settings"])[typ])
			merged := s2Map(s2Map(cur["settings"])[typ])
			for k, v := range set {
				merged[k] = v
			}
			cur["settings"] = map[string]any{typ: merged}
			saved := s2Map(r.Data["_maintenance"])
			saved[typ] = cur
			r.Data["_maintenance"] = saved
			c.Put(r)
			return map[string]any{}, nil
		})
	}
	Override("s3tables", "GetTableMaintenanceJobStatus", func(c *Call) (map[string]any, error) {
		t, err := s3tFind(c)
		if err != nil {
			return nil, err
		}
		out := map[string]any{"icebergUnreferencedFileRemoval": map[string]any{"status": "Not_Yet_Run"}}
		for typ, v := range current(t, true) {
			st := "Not_Yet_Run"
			if str(s2Map(v)["status"]) == "disabled" {
				st = "Disabled"
			}
			out[typ] = map[string]any{"status": st}
		}
		return map[string]any{"tableARN": t.ARN, "status": out}, nil
	})
}

// s3tCheckMaintenance checks a maintenance value the way AWS words it. The model's own limits do not apply to
// these members (see the s3tables line of gen_limit_rules.py).
func s3tCheckMaintenance(c *Call, r *Resource, typ string, val map[string]any) error {
	if st := str(val["status"]); st != "" && st != "enabled" && st != "disabled" {
		return c.Invalid("The specified status is invalid. Value must be either 'enabled' or 'disabled.'")
	}
	set := s2Map(s2Map(val["settings"])[typ])
	if sz, ok := s3tNum(set["targetFileSizeMB"]); ok && (sz < 64 || sz > 512) {
		return c.Invalid("The specified compaction file size is invalid. Minimum value: 64 MB, maximum value: 512 MB.")
	}
	if st := str(set["strategy"]); st != "" {
		if !slices.Contains([]string{"auto", "binpack", "sort", "z-order"}, st) {
			return c.Invalid("The compaction strategy specified is not valid.")
		}
		if (st == "sort" || st == "z-order") && r.Data["_sort"] != true {
			return c.Invalid("The specified compaction strategy requires sort order in the table metadata. Please refer to the S3 Tables documentation for steps on configuring sort order.")
		}
	}
	for _, k := range []string{"minSnapshotsToKeep", "maxSnapshotAgeHours"} { // set is this type's own settings
		if n, ok := s3tNum(set[k]); ok && n < 1 {
			return c.Invalid("The specified %s is invalid. Value must be a positive integer.", k)
		}
	}
	return nil
}

// s3tReplication registers the replication calls of table buckets and tables. The configuration has a version
// token: a put or delete that names a token other than the current one fails.
func s3tReplication() {
	for _, table := range []bool{false, true} {
		on := "TableBucketReplication"
		if table {
			on = "TableReplication"
		}
		Override("s3tables", "Put"+on, func(c *Call) (map[string]any, error) {
			s3tMu.Lock()
			defer s3tMu.Unlock()
			r, err := s3tTarget(c, table)
			if err != nil {
				return nil, err
			}
			cfg := s2Map(c.In["configuration"])
			for i, rule := range asList(cfg["rules"]) {
				for j, d := range asList(s2Map(rule)["destinations"]) {
					if a := str(s2Map(d)["destinationTableBucketARN"]); !s3tDestARN.MatchString(a) {
						return nil, core.Errorf(400, "ValidationException", "1 validation error detected: Value at 'configuration.rules.%d.member.destinations.%d.member.destinationTableBucketARN' failed to satisfy constraint: Member must satisfy regular expression pattern: (%s)",
							i+1, j+1, "arn:aws[-a-z0-9]*:[a-z0-9]+:[-a-z0-9]*:[0-9]{12}:bucket/[a-z0-9_-]{3,63}")
					}
				}
			}
			old := s2Map(r.Data["_repl"])
			if v := str(c.In["versionToken"]); v != "" {
				if old["versionToken"] == nil {
					return nil, c.NotFound("%s", s3tNoRepl)
				}
				if v != old["versionToken"] {
					return nil, c.Exists("The specified version token does not match the configuration.")
				}
			}
			token := randHex(20)
			r.Data["_repl"] = map[string]any{"configuration": cfg, "versionToken": token, "at": time.Now().UnixNano()}
			c.Put(r)
			if table {
				s3tReplicate(c, r, cfg)
			} else {
				for _, t := range s3tIn(c, "Table", r.Name) {
					s3tReplicate(c, t, cfg)
				}
			}
			return map[string]any{"status": "success", "versionToken": token}, nil
		})
		Override("s3tables", "Get"+on, func(c *Call) (map[string]any, error) {
			r, err := s3tTarget(c, table)
			if err != nil {
				return nil, err
			}
			repl := s2Map(r.Data["_repl"])
			if repl["configuration"] == nil {
				return nil, c.NotFound("%s", s3tNoRepl)
			}
			return map[string]any{"configuration": repl["configuration"], "versionToken": repl["versionToken"]}, nil
		})
		Override("s3tables", "Delete"+on, func(c *Call) (map[string]any, error) {
			s3tMu.Lock()
			defer s3tMu.Unlock()
			r, err := s3tTarget(c, table)
			if err != nil {
				return nil, err
			}
			repl := s2Map(r.Data["_repl"])
			if repl["configuration"] == nil {
				return nil, c.NotFound("%s", s3tNoRepl)
			}
			if v := str(c.In["versionToken"]); v != "" && v != repl["versionToken"] {
				return nil, c.Exists("%s", s3tStaleToken)
			}
			delete(r.Data, "_repl")
			c.Put(r)
			return map[string]any{}, nil
		})
	}
	// the destinations show up once the replication has started, a moment after the put
	Override("s3tables", "GetTableReplicationStatus", func(c *Call) (map[string]any, error) {
		t, err := s3tFind(c)
		if err != nil {
			return nil, err
		}
		repl := s2Map(t.Data["_repl"])
		if repl["configuration"] == nil { // a table follows its bucket's replication
			if bk := c.Get("TableBucket", s3tBucketName(t.Data["_bucketARN"])); bk != nil {
				repl = s2Map(bk.Data["_repl"])
			}
		}
		if repl["configuration"] == nil {
			return nil, c.NotFound("%s", s3tNoRepl)
		}
		dests := []any{}
		var at int64
		switch v := repl["at"].(type) {
		case int64:
			at = v
		case float64:
			at = int64(v)
		}
		if time.Since(time.Unix(0, at)) > 1500*time.Millisecond {
			for _, d := range s3tDestinations(repl["configuration"]) {
				st := map[string]any{"replicationStatus": "failed", "destinationTableBucketArn": d, "failureMessage": "The destination table bucket does not exist."}
				if r := s3tReplica(c, t, d); r != nil {
					st = map[string]any{"replicationStatus": "completed", "destinationTableBucketArn": d, "destinationTableArn": r.ARN}
				}
				dests = append(dests, st)
			}
		}
		return map[string]any{"sourceTableArn": t.ARN, "destinations": dests}, nil
	})
}

func s3tBucketName(arn any) string {
	if m := s3tBucketARN.FindStringSubmatch(str(arn)); m != nil {
		return m[2]
	}
	return ""
}

// s3tDestinations are the destination table bucket ARNs of a replication configuration.
func s3tDestinations(cfg any) []string {
	var out []string
	for _, rule := range asList(s2Map(cfg)["rules"]) {
		for _, d := range asList(s2Map(rule)["destinations"]) {
			out = append(out, str(s2Map(d)["destinationTableBucketARN"]))
		}
	}
	return out
}

// s3tReplica is the copy of a table in a destination bucket, under the same namespace and name: it finds it.
func s3tReplica(c *Call, t *Resource, destARN string) *Resource {
	m := s3tBucketARN.FindStringSubmatch(destARN)
	if m == nil {
		return nil
	}
	return c.Get("Table", m[2]+"/"+s2Names(t.Data["namespace"])[0]+"/"+t.Name)
}

// s3tReplicate copies a table (and its namespace) into the destination buckets of a replication
// configuration. A destination that is not there is skipped: the status then reports it as failed.
//
// ponytail: the copy is the table's entry, with no metadata: the data is not copied.
func s3tReplicate(c *Call, t *Resource, cfg any) {
	ns := s2Names(t.Data["namespace"])[0]
	for _, d := range s3tDestinations(cfg) {
		m := s3tBucketARN.FindStringSubmatch(d)
		var db *Resource
		if m != nil {
			db = c.Get("TableBucket", m[2])
		}
		if db == nil || s3tReplica(c, t, d) != nil {
			continue
		}
		nsRes := c.Get("Namespace", db.Name+"/"+ns)
		if nsRes == nil {
			nsRes = s2Store(c, "Namespace", db.Name+"/"+ns, ns, "", map[string]any{"namespace": []any{ns}, "createdAt": s2Time(time.Now()), "createdBy": c.Account,
				"ownerAccountId": c.Account, "namespaceId": core.UUID(), "tableBucketId": db.Data["tableBucketId"], "_bucketARN": db.ARN})
		}
		id := core.UUID()
		arn := db.ARN + "/table/" + id
		now := s2Time(time.Now())
		s2Store(c, "Table", db.Name+"/"+ns+"/"+t.Name, t.Name, arn, map[string]any{"tableARN": arn, "name": t.Name, "namespace": []any{ns}, "format": "ICEBERG",
			"createdAt": now, "modifiedAt": now, "createdBy": c.Account, "ownerAccountId": c.Account, "type": "customer",
			"namespaceId": nsRes.Data["namespaceId"], "tableBucketId": db.Data["tableBucketId"], "warehouseLocation": "s3://" + id + "--table-s3",
			"versionToken": randHex(20), "_id": id, "_bucketARN": db.ARN, "_encryption": s3tEncryption(db), "_storageClass": s3tStorageClass(db)})
	}
}

// s3tBucket finds the table bucket an ARN names.
func s3tBucket(c *Call, arn string) (*Resource, error) {
	m := s3tBucketARN.FindStringSubmatch(arn)
	if m == nil {
		return nil, c.Invalid("The specified table bucket ARN is not valid.")
	}
	if m[1] != c.Region && c.Region != "" {
		return nil, c.Invalid("The provided Region does not match the Region of the resource.")
	}
	if b := c.Get("TableBucket", m[2]); b != nil {
		return b, nil
	}
	return nil, c.NotFound("%s", s3tNoBucket)
}

// s3tNamespace finds the table bucket and the namespace a call names.
func s3tNamespace(c *Call) (b, ns *Resource, err error) {
	if b, err = s3tBucket(c, str(c.In["tableBucketARN"])); err != nil {
		return
	}
	n := str(c.In["namespace"])
	if l := s2Names(c.In["namespace"]); len(l) == 1 { // CreateNamespace takes a list
		n = l[0]
	}
	if ns = c.Get("Namespace", b.Name+"/"+n); ns == nil {
		err = c.NotFound("%s", s3tNoNamespace)
	}
	return
}

// s3tIn lists the namespaces or tables of a bucket.
func s3tIn(c *Call, typ, bucket string) []*Resource {
	var out []*Resource
	for _, r := range c.List(typ) {
		if strings.HasPrefix(r.Key, bucket+"/") {
			out = append(out, r)
		}
	}
	return out
}

func s3tTables(c *Call, bucket, ns string) []*Resource {
	var out []*Resource
	for _, r := range s3tIn(c, "Table", bucket) {
		if s2Names(r.Data["namespace"])[0] == ns {
			out = append(out, r)
		}
	}
	return out
}

// s3tFind finds a table by ARN alone, or by bucket, namespace and name together.
func s3tFind(c *Call) (*Resource, error) {
	arn, bucket, ns, name := str(c.In["tableArn"]), str(c.In["tableBucketARN"]), str(c.In["namespace"]), str(c.In["name"])
	if (arn != "") == (bucket != "" || ns != "" || name != "") || arn == "" && (bucket == "" || ns == "" || name == "") {
		return nil, c.Invalid("%s", s3tBothArn)
	}
	if arn != "" {
		if !s3tTableARN.MatchString(arn) {
			return nil, c.Invalid("The specified table ARN is not valid.")
		}
		return s3tTableByARN(c, arn)
	}
	b, err := s3tBucket(c, bucket)
	if err != nil {
		if strings.Contains(err.Error(), "does not exist") { // a table in a missing bucket is just a missing table
			return nil, c.NotFound("%s", s3tNoTable)
		}
		return nil, err
	}
	if t := c.Get("Table", b.Name+"/"+ns+"/"+name); t != nil {
		return t, nil
	}
	return nil, c.NotFound("%s", s3tNoTable)
}

// s3tTarget is the table bucket or the table a policy-like call is about. A table ARN names its bucket too,
// so a call by ARN does not need the bucket to be spelled out.
func s3tTarget(c *Call, table bool) (*Resource, error) {
	if table {
		return s3tFind(c)
	}
	return s3tBucket(c, str(c.In["tableBucketARN"]))
}

// s3tPage lists items under a name with this API's paging: a max and a continuation token.
func s3tPage(c *Call, member string, items []any, limit string) (map[string]any, error) {
	page, next, ok := s2Page(items, c.In[limit], str(c.In["continuationToken"]))
	if !ok {
		return nil, s2Err("BadRequestException", "The continuationToken is not valid.")
	}
	out := map[string]any{member: orEmpty(page)}
	if next != "" {
		out["continuationToken"] = next
	}
	return out, nil
}

// s3tWriteMetadata writes the first Iceberg metadata file of a table into its warehouse, when S3 is there.
func s3tWriteMetadata(c *Call, loc, id, warehouse string, md any) {
	bucket, key, _ := s3io.Split(loc)
	s3 := s3io.Client{Hub: c.Hub(), Account: c.Account, Region: c.Region}
	if s3.MakeBucket(bucket) == nil {
		s3.Put(bucket, key, s3tMetadataDoc(id, warehouse, md))
	}
}

// s3tMetadataDoc is the Iceberg (format version 2) metadata of a new table: its columns numbered 1 to N in the
// order given, no snapshot, and the sort order of the call's writeOrder (order 0 is always the unsorted one).
func s3tMetadataDoc(id, warehouse string, md any) []byte {
	ice := s2Map(s2Map(md)["iceberg"])
	var fields []any
	for i, f := range asList(s2Map(ice["schema"])["fields"]) {
		fm := s2Map(f)
		fields = append(fields, map[string]any{"id": i + 1, "name": fm["name"], "required": fm["required"] == true, "type": fm["type"]})
	}
	if fields == nil {
		fields = []any{}
	}
	orders, def := []any{map[string]any{"order-id": 0, "fields": []any{}}}, 0.0
	if wo := s2Map(ice["writeOrder"]); len(asList(wo["fields"])) > 0 {
		var sf []any
		for _, f := range asList(wo["fields"]) {
			fm := s2Map(f)
			sf = append(sf, map[string]any{"source-id": fm["sourceId"], "transform": fm["transform"], "direction": fm["direction"], "null-order": fm["nullOrder"]})
		}
		def, _ = s3tNum(wo["orderId"])
		orders = append(orders, map[string]any{"order-id": def, "fields": sf})
	}
	b, _ := json.Marshal(map[string]any{"format-version": 2, "table-uuid": id, "location": warehouse, "last-sequence-number": 0,
		"last-updated-ms": time.Now().UnixMilli(), "last-column-id": len(fields),
		"current-schema-id": 0, "schemas": []any{map[string]any{"type": "struct", "schema-id": 0, "fields": fields}},
		"default-spec-id": 0, "partition-specs": []any{map[string]any{"spec-id": 0, "fields": []any{}}}, "last-partition-id": 999,
		"default-sort-order-id": def, "sort-orders": orders,
		"properties": map[string]any{"write.parquet.compression-codec": "zstd"}, "current-snapshot-id": -1, "snapshots": []any{}, "snapshot-log": []any{}, "metadata-log": []any{}})
	return b
}
