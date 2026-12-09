package generic

import (
	"strconv"
	"strings"
)

func atof(s string) (float64, bool) { f, err := strconv.ParseFloat(s, 64); return f, err == nil }

// The CloudFormation types of S3 Tables (AWS::S3Tables::TableBucket, Namespace and Table), which Cloud Control
// makes through the engine. Their property names differ from the API's members, so each has an adapter.
//
// ponytail: the policy types and the table's Iceberg partition and sort settings are not mapped.
func init() {
	tags := func(p map[string]any) map[string]any {
		out := map[string]any{}
		for _, t := range asList(p["Tags"]) {
			out[str(s2Map(t)["Key"])] = str(s2Map(t)["Value"])
		}
		return out
	}
	ccAdapters["AWS::S3Tables::TableBucket"] = &ccAdapter{
		In: func(c *Call, p map[string]any) (map[string]any, error) {
			in := map[string]any{"name": p["TableBucketName"], "tags": tags(p)}
			if e := s2Map(p["EncryptionConfiguration"]); len(e) > 0 {
				in["encryptionConfiguration"] = map[string]any{"sseAlgorithm": e["SSEAlgorithm"], "kmsKeyArn": e["KMSKeyArn"]}
			}
			if sc := s2Map(p["StorageClassConfiguration"]); len(sc) > 0 {
				in["storageClassConfiguration"] = map[string]any{"storageClass": sc["StorageClass"]}
			}
			return in, nil
		},
		Props: func(r *Resource) map[string]any {
			return map[string]any{"TableBucketARN": r.ARN, "TableBucketName": r.Name}
		},
		Delete: func(r *Resource) map[string]any { return map[string]any{"tableBucketARN": r.ARN} },
		ID:     func(r *Resource) string { return r.ARN },
		Key:    func(svc *Service, c *Call, id string) string { return s3tBucketName(id) },
	}
	ccAdapters["AWS::S3Tables::Namespace"] = &ccAdapter{
		In: func(c *Call, p map[string]any) (map[string]any, error) {
			return map[string]any{"tableBucketARN": p["TableBucketARN"], "namespace": []any{p["Namespace"]}}, nil
		},
		Props: func(r *Resource) map[string]any {
			return map[string]any{"TableBucketARN": r.Data["_bucketARN"], "Namespace": r.Name}
		},
		Delete: func(r *Resource) map[string]any {
			return map[string]any{"tableBucketARN": r.Data["_bucketARN"], "namespace": r.Name}
		},
	}
	ccAdapters["AWS::S3Tables::Table"] = &ccAdapter{
		In: func(c *Call, p map[string]any) (map[string]any, error) {
			in := map[string]any{"tableBucketARN": p["TableBucketARN"], "namespace": p["Namespace"], "name": p["TableName"],
				"format": p["OpenTableFormat"], "tags": tags(p)}
			var fields []any
			for _, f := range asList(s2Map(s2Map(p["IcebergMetadata"])["IcebergSchema"])["SchemaFieldList"]) {
				fm := s2Map(f)
				fields = append(fields, map[string]any{"name": fm["Name"], "type": fm["Type"], "required": fm["Required"] == true || str(fm["Required"]) == "true"})
			}
			if fields != nil {
				in["metadata"] = map[string]any{"iceberg": map[string]any{"schema": map[string]any{"fields": fields}}}
			}
			return in, nil
		},
		After: func(c *Call, r *Resource, p map[string]any) error {
			for typ, cfg := range map[string]map[string]any{"icebergCompaction": s2Map(p["Compaction"]), "icebergSnapshotManagement": s2Map(p["SnapshotManagement"])} {
				if len(cfg) == 0 {
					continue
				}
				val, set := map[string]any{}, map[string]any{}
				if v := str(cfg["Status"]); v != "" {
					val["status"] = strings.ToLower(v)
				}
				for from, to := range map[string]string{"TargetFileSizeMB": "targetFileSizeMB", "Strategy": "strategy", "MaxSnapshotAgeHours": "maxSnapshotAgeHours", "MinimumSnapshots": "minSnapshotsToKeep"} {
					if v, ok := cfg[from]; ok {
						if f, isNum := v.(float64); isNum {
							set[to] = f
						} else if f, ok := atof(str(v)); ok { // a template number may be a string
							set[to] = f
						} else {
							set[to] = v
						}
					}
				}
				if len(set) > 0 {
					val["settings"] = map[string]any{typ: set}
				}
				op := &Call{Svc: c.Svc, Account: c.Account, Region: c.Region, Op: "PutTableMaintenanceConfiguration", m: c.m, op: c.m.ops["PutTableMaintenanceConfiguration"],
					In: map[string]any{"tableBucketARN": p["TableBucketARN"], "namespace": p["Namespace"], "name": p["TableName"], "type": typ, "value": val}}
				if _, err := c.Svc.run(op); err != nil {
					return err
				}
			}
			return nil
		},
		Props: func(r *Resource) map[string]any {
			return map[string]any{"TableARN": r.ARN, "TableName": r.Name, "Namespace": s2Names(r.Data["namespace"])[0],
				"TableBucketARN": r.Data["_bucketARN"], "WarehouseLocation": r.Data["warehouseLocation"], "VersionToken": r.Data["versionToken"]}
		},
		Delete: func(r *Resource) map[string]any {
			return map[string]any{"tableBucketARN": r.Data["_bucketARN"], "namespace": s2Names(r.Data["namespace"])[0], "name": r.Name}
		},
		ID: func(r *Resource) string { return r.ARN },
		Key: func(svc *Service, c *Call, id string) string {
			for _, r := range svc.List(c.Account, c.Region, "Table") {
				if r.ARN == id {
					return r.Key
				}
			}
			return ""
		},
	}
}
