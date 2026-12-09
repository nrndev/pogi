package generic

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/aws/s3io"
	"github.com/nrndev/pogi/internal/core"
)

// The Iceberg REST catalog of S3 Tables, under /iceberg on the s3tables endpoint. The warehouse is a table
// bucket ARN, which is also the catalog's prefix (percent-encoded). A table's metadata is the JSON file its
// metadataLocation names in pogi's S3; a commit writes the next numbered file and moves the control plane to it.
//
// ponytail: only config, the namespace and table listings, loading a table and the sort-order commit
// (assert-table-uuid, add-sort-order, set-default-sort-order) are served; other updates are refused.
func init() { Raw("s3tables", s3tIcebergServe) }

func s3tIcebergError(w http.ResponseWriter, status int, typ, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"message": msg, "type": typ, "code": status}})
}

func s3tIcebergReply(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

func s3tIcebergServe(s *Service, w http.ResponseWriter, r *http.Request) bool {
	path, ok := strings.CutPrefix(r.URL.EscapedPath(), "/iceberg/v1/")
	if !ok {
		return false
	}
	cx := core.C(r)
	if err := cx.Intercept(); err != nil {
		e, _ := err.(*core.Error)
		s3tIcebergError(w, e.Status, e.Code, e.Msg)
		return true
	}
	c := &Call{Svc: s, Core: cx, Account: cx.Account, Region: cx.Region}
	if path == "config" {
		warehouse := r.URL.Query().Get("warehouse")
		s3tIcebergReply(w, map[string]any{"overrides": map[string]any{}, "defaults": map[string]any{
			"prefix": url.QueryEscape(warehouse), "io-impl": "org.apache.iceberg.aws.s3.S3FileIO",
			"write.object-storage.enabled": "true", "write.object-storage.partitioned-paths": "false", "s3.delete-enabled": "false"}})
		return true
	}
	var parts []string
	for _, p := range strings.Split(path, "/") {
		u, err := url.PathUnescape(p)
		if err != nil {
			s3tIcebergError(w, 400, "BadRequestException", "malformed path")
			return true
		}
		parts = append(parts, u)
	}
	// <prefix>/namespaces[/<ns>[/tables[/<table>]]]
	if len(parts) < 2 || parts[1] != "namespaces" {
		s3tIcebergError(w, 404, "NoSuchRouteException", "pogi does not implement "+r.Method+" "+r.URL.Path)
		return true
	}
	b, err := s3tBucket(c, parts[0])
	if err != nil {
		s3tIcebergError(w, 404, "NoSuchWarehouseException", "The specified bucket does not exist.")
		return true
	}
	switch {
	case len(parts) == 2 && r.Method == http.MethodGet:
		ns := []any{}
		for _, n := range s3tIn(c, "Namespace", b.Name) {
			ns = append(ns, []any{n.Name})
		}
		s3tIcebergReply(w, map[string]any{"namespaces": ns})
	case len(parts) == 4 && parts[3] == "tables" && r.Method == http.MethodGet:
		ids := []any{}
		for _, t := range s3tTables(c, b.Name, parts[2]) {
			ids = append(ids, map[string]any{"namespace": []any{parts[2]}, "name": t.Name})
		}
		s3tIcebergReply(w, map[string]any{"identifiers": ids})
	case len(parts) == 5 && parts[3] == "tables" && (r.Method == http.MethodGet || r.Method == http.MethodPost):
		t := c.Get("Table", b.Name+"/"+parts[2]+"/"+parts[4])
		if t == nil || t.Data["metadataLocation"] == nil {
			s3tIcebergError(w, 404, "NoSuchTableException", "Table does not exist: "+parts[2]+"."+parts[4])
			return true
		}
		if r.Method == http.MethodGet {
			md, err := s3tReadMetadata(c, str(t.Data["metadataLocation"]))
			if err != nil {
				s3tIcebergError(w, 500, "InternalServerError", err.Error())
				return true
			}
			s3tIcebergReply(w, map[string]any{"metadata-location": t.Data["metadataLocation"], "metadata": md, "config": map[string]any{}})
			return true
		}
		s3tIcebergCommit(c, w, r, b, parts[2], parts[4])
	default:
		s3tIcebergError(w, 404, "NoSuchRouteException", "pogi does not implement "+r.Method+" "+r.URL.Path)
	}
	return true
}

func s3tReadMetadata(c *Call, loc string) (map[string]any, error) {
	bucket, key, _ := s3io.Split(loc)
	data, err := (s3io.Client{Hub: c.Hub(), Account: c.Account, Region: c.Region}).Get(bucket, key, 0, -1)
	if err != nil {
		return nil, err
	}
	md := map[string]any{}
	return md, json.Unmarshal(data, &md)
}

// s3tIcebergCommit applies a commit to a table under the control plane's lock: the requirements are checked
// first, and a refused commit changes nothing.
func s3tIcebergCommit(c *Call, w http.ResponseWriter, r *http.Request, b *Resource, ns, name string) {
	var req struct {
		Requirements []map[string]any `json:"requirements"`
		Updates      []map[string]any `json:"updates"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		s3tIcebergError(w, 400, "BadRequestException", "the commit is not valid JSON: "+err.Error())
		return
	}
	s3tMu.Lock()
	defer s3tMu.Unlock()
	t := c.Get("Table", b.Name+"/"+ns+"/"+name)
	if t == nil {
		s3tIcebergError(w, 404, "NoSuchTableException", "Table does not exist: "+ns+"."+name)
		return
	}
	md, err := s3tReadMetadata(c, str(t.Data["metadataLocation"]))
	if err != nil {
		s3tIcebergError(w, 500, "InternalServerError", err.Error())
		return
	}
	for _, rq := range req.Requirements {
		if str(rq["type"]) == "assert-table-uuid" && str(rq["uuid"]) != str(md["table-uuid"]) {
			s3tIcebergError(w, 409, "CommitFailedException", "Requirement failed: UUID does not match: expected "+str(rq["uuid"])+" != "+str(md["table-uuid"]))
			return
		}
	}
	orders, _ := md["sort-orders"].([]any)
	last := -1.0
	for _, u := range req.Updates {
		switch str(u["action"]) {
		case "add-sort-order":
			so := s2Map(u["sort-order"])
			orders = append(orders, so)
			last, _ = s3tNum(so["order-id"])
		case "set-default-sort-order":
			id, _ := s3tNum(u["sort-order-id"])
			if id == -1 {
				id = last
			}
			md["default-sort-order-id"] = id
		default:
			s3tIcebergError(w, 400, "BadRequestException", "pogi does not apply the update "+str(u["action"]))
			return
		}
	}
	md["sort-orders"] = orders
	old := str(t.Data["metadataLocation"])
	now := time.Now().UnixMilli()
	log, _ := md["metadata-log"].([]any)
	md["metadata-log"] = append(log, map[string]any{"metadata-file": old, "timestamp-ms": now})
	md["last-updated-ms"] = now
	warehouse := str(t.Data["warehouseLocation"])
	loc := warehouse + "/metadata/" + s3tNextNumber(len(log)+1) + "-" + core.UUID() + ".metadata.json"
	data, _ := json.Marshal(md)
	bucket, key, _ := s3io.Split(loc)
	if err := (s3io.Client{Hub: c.Hub(), Account: c.Account, Region: c.Region}).Put(bucket, key, data); err != nil {
		s3tIcebergError(w, 500, "InternalServerError", err.Error())
		return
	}
	t.Data["metadataLocation"], t.Data["versionToken"] = loc, randHex(20)
	t.Data["_sort"] = md["default-sort-order-id"] != 0.0
	s3tTouch(c, t)
	s3tIcebergReply(w, map[string]any{"metadata-location": loc, "metadata": md})
}

// s3tNextNumber is a metadata file's sequence number: five digits, as Iceberg writes them.
func s3tNextNumber(n int) string { return fmt.Sprintf("%05d", n) }
