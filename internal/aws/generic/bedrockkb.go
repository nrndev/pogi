package generic

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"
)

// Bedrock Agents knowledge bases: statuses AWS answers with, data sources, documents and ingestion
// jobs. Documents and jobs are kept in the data source's own data (under keys that start with _).

const agentSvc = "bedrock-agent"

func agentNow() string { return time.Now().UTC().Format("2006-01-02T15:04:05.000Z") }

// cloneAny copies a JSON-like value.
func cloneAny(v any) any {
	b, _ := json.Marshal(v)
	var out any
	json.Unmarshal(b, &out)
	return out
}

// jsonText renders a value as compact JSON without escaping <, > or &.
func jsonText(v any) string {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.Encode(v)
	return strings.TrimSpace(b.String())
}

// agentSet sets out[a][b]... to v when the maps exist.
func agentSet(out map[string]any, v any, path ...string) {
	m := out
	for _, p := range path[:len(path)-1] {
		if m = aiAmap(m[p]); m == nil {
			return
		}
	}
	m[path[len(path)-1]] = v
}

// agentGuard runs pre before an operation that is already registered (or the engine's own).
func agentGuard(op string, pre func(c *Call) error) {
	next := override(agentSvc, op)
	Override(agentSvc, op, func(c *Call) (map[string]any, error) {
		if err := pre(c); err != nil {
			return nil, err
		}
		if next != nil {
			return next(c)
		}
		return c.Default()
	})
}

func agentKBMissing(c *Call, id string) error {
	return c.NotFound("KnowledgeBase with id %s is not found.", id)
}

func agentKB(c *Call) (*Resource, error) {
	id := str(c.In["knowledgeBaseId"])
	for _, r := range c.List("KnowledgeBase") {
		if r.ID == id || r.IDs["knowledgeBaseId"] == id {
			return r, nil
		}
	}
	return nil, agentKBMissing(c, id)
}

func agentDS(c *Call) (*Resource, error) {
	id := str(c.In["dataSourceId"])
	if r := c.Get("DataSource", str(c.In["knowledgeBaseId"]), id); r != nil {
		return r, nil
	}
	return nil, c.NotFound("DataSource with id %s is not found.", id)
}

// agentKBOf is the guard of a call on something inside a knowledge base.
func agentKBOf(c *Call) error { _, err := agentKB(c); return err }

// agentDSOf is the guard of a call on a data source: the knowledge base first, then the data source.
func agentDSOf(c *Call) error {
	if _, err := agentKB(c); err != nil {
		return err
	}
	_, err := agentDS(c)
	return err
}

func init() {
	notFoundText[agentSvc] = agentMissing
	badTokenText[agentSvc] = "The request contains an invalid next token"
	respCodes[agentSvc+"/TagResource"] = http.StatusNoContent
	respCodes[agentSvc+"/UntagResource"] = http.StatusNoContent

	// a resource with no tags still answers with an empty map
	Override(agentSvc, "ListTagsForResource", func(c *Call) (map[string]any, error) {
		out, err := c.Default()
		if err == nil && out["tags"] == nil {
			out["tags"] = map[string]any{}
		}
		return out, err
	})

	// ---- knowledge bases
	kbCheck := func(c *Call) error {
		cfg := aiAmap(c.In["knowledgeBaseConfiguration"])
		if str(cfg["type"]) == "VECTOR" && c.In["storageConfiguration"] == nil {
			return c.Invalid("You must provide a storage configuration if you create a VECTOR knowledge base.")
		}
		return nil
	}
	aiSeed(agentSvc, "CreateKnowledgeBase", func(c *Call, r *Resource) { r.Data["status"] = "ACTIVE" }, kbCheck)
	// the reply of Create, Update and Delete shows the state the knowledge base is entering
	createKB := override(agentSvc, "CreateKnowledgeBase")
	Override(agentSvc, "CreateKnowledgeBase", func(c *Call) (map[string]any, error) {
		out, err := createKB(c)
		if err == nil {
			agentSet(out, "CREATING", "knowledgeBase", "status")
		}
		return out, err
	})
	Override(agentSvc, "UpdateKnowledgeBase", func(c *Call) (map[string]any, error) {
		r, err := agentKB(c)
		if err != nil {
			return nil, err
		}
		if err := kbCheck(c); err != nil {
			return nil, err
		}
		if t := str(aiAmap(c.In["knowledgeBaseConfiguration"])["type"]); t != "" && t != str(aiAmap(r.Data["knowledgeBaseConfiguration"])["type"]) {
			return nil, c.Invalid("You can't modify the type of the knowledge base after creation.")
		}
		out, err := c.Default()
		if err != nil {
			return nil, err
		}
		if r = c.Res; r != nil {
			if c.In["description"] == nil { // an update that leaves the description out clears it
				delete(r.Data, "description")
			}
			r.Data["status"] = "ACTIVE"
			c.Put(r)
			out = c.Fill(r)
		}
		agentSet(out, "UPDATING", "knowledgeBase", "status")
		return out, nil
	})
	Override(agentSvc, "DeleteKnowledgeBase", func(c *Call) (map[string]any, error) {
		out, err := c.Default()
		if err != nil {
			return nil, err
		}
		id := str(c.In["knowledgeBaseId"])
		for _, t := range []string{"DataSource", "VpcConfiguration"} {
			for _, r := range c.List(t) {
				if r.IDs["knowledgeBaseId"] == id {
					c.Svc.Delete(c.Account, c.Region, t, r.Key)
				}
			}
		}
		out["status"] = "DELETING"
		return out, nil
	})

	// ---- data sources
	dsKB := func(c *Call) error {
		r, err := agentKB(c)
		if err != nil {
			return err
		}
		cfg := aiAmap(c.In["dataSourceConfiguration"])
		if str(aiAmap(r.Data["knowledgeBaseConfiguration"])["type"]) == "MANAGED" && str(cfg["type"]) != "MANAGED_KNOWLEDGE_BASE_CONNECTOR" {
			return c.Invalid("Unsupported data source type for MANAGED knowledge base type.")
		}
		return nil
	}
	aiSeed(agentSvc, "CreateDataSource", func(c *Call, r *Resource) {
		if r.Data["dataDeletionPolicy"] == nil {
			r.Data["dataDeletionPolicy"] = "DELETE"
		}
		r.Data["status"] = "AVAILABLE"
		if b := agentBucket(r); b != "" && !agentBucketExists(c, b) { // a connector to a bucket that is not there fails
			r.Data["status"] = "FAILED"
		}
		agentNormalize(r)
	}, dsKB)
	createDS := override(agentSvc, "CreateDataSource")
	Override(agentSvc, "CreateDataSource", func(c *Call) (map[string]any, error) {
		out, err := createDS(c)
		in := &Resource{Data: map[string]any{"dataSourceConfiguration": c.In["dataSourceConfiguration"]}}
		if t := agentConnector(in); err == nil && t != "" && t != "CUSTOM" { // other connectors take a moment to come up
			agentSet(out, "CREATING", "dataSource", "status")
		}
		return out, err
	})
	Override(agentSvc, "UpdateDataSource", func(c *Call) (map[string]any, error) {
		ds, err := agentDS(c)
		if err != nil {
			return nil, err
		}
		was := aiAmap(ds.Data["vectorIngestionConfiguration"])["chunkingConfiguration"]
		if now := aiAmap(c.In["vectorIngestionConfiguration"])["chunkingConfiguration"]; jsonText(was) != jsonText(now) {
			return nil, c.Invalid("vectorIngestionConfiguration.chunkingConfiguration cannot be updated once created.")
		}
		out, err := c.Default()
		if err != nil {
			return nil, err
		}
		if r := c.Res; r != nil {
			agentNormalize(r)
			r.Data["status"] = "AVAILABLE"
			c.Put(r)
			out = c.Fill(r)
		}
		agentSet(out, "UPDATING", "dataSource", "status")
		return out, nil
	})
	Override(agentSvc, "DeleteDataSource", func(c *Call) (map[string]any, error) {
		out, err := c.Default()
		if err != nil {
			return nil, err
		}
		out["status"] = "DELETING"
		return out, nil
	})

	// ---- documents
	Override(agentSvc, "IngestKnowledgeBaseDocuments", agentIngest)
	Override(agentSvc, "GetKnowledgeBaseDocuments", func(c *Call) (map[string]any, error) { return agentDocs(c, "") })
	Override(agentSvc, "ListKnowledgeBaseDocuments", func(c *Call) (map[string]any, error) { return agentDocs(c, "list") })
	Override(agentSvc, "DeleteKnowledgeBaseDocuments", func(c *Call) (map[string]any, error) { return agentDocs(c, "delete") })

	// ---- ingestion jobs
	Override(agentSvc, "StartIngestionJob", agentStartJob)
	Override(agentSvc, "GetIngestionJob", func(c *Call) (map[string]any, error) { return agentJob(c, "") })
	Override(agentSvc, "StopIngestionJob", func(c *Call) (map[string]any, error) { return agentJob(c, "stop") })
	Override(agentSvc, "ListIngestionJobs", func(c *Call) (map[string]any, error) {
		r, err := agentDS(c)
		if err != nil {
			return nil, err
		}
		list := []any{}
		for _, j := range asList(r.Data["_jobs"]) {
			list = append(list, j)
		}
		return map[string]any{"ingestionJobSummaries": list}, nil
	})

	// ---- guards: a call inside a knowledge base finds the knowledge base first
	for _, op := range []string{"ListDataSources", "CreateVpcConfiguration", "ListVpcConfigurations", "GetVpcConfiguration", "DeleteVpcConfiguration"} {
		agentGuard(op, agentKBOf)
	}
	for _, op := range []string{"StartIngestionJob", "ListIngestionJobs", "IngestKnowledgeBaseDocuments", "GetKnowledgeBaseDocuments",
		"ListKnowledgeBaseDocuments", "DeleteKnowledgeBaseDocuments"} {
		agentGuard(op, agentDSOf)
	}
	agentGuard("GetIngestionJob", func(c *Call) error { _, err := agentDS(c); return err })
	for _, op := range []string{"GetResourcePolicy", "PutResourcePolicy", "DeleteResourcePolicy"} {
		agentGuard(op, func(c *Call) error {
			arn := str(c.In["resourceArn"])
			if i := strings.Index(arn, ":knowledge-base/"); i >= 0 {
				id := arn[i+len(":knowledge-base/"):]
				for _, r := range c.List("KnowledgeBase") {
					if r.ID == id {
						if str(aiAmap(r.Data["knowledgeBaseConfiguration"])["type"]) != "MANAGED" {
							return c.Invalid("Resource policies are only supported for MANAGED type knowledge bases.")
						}
						return nil
					}
				}
				return agentKBMissing(c, id)
			}
			return nil
		})
	}
}

// agentConnector is the connector type of a managed knowledge base data source ("" for other data sources).
func agentConnector(r *Resource) string {
	cfg := aiAmap(aiAmap(r.Data["dataSourceConfiguration"])["managedKnowledgeBaseConnectorConfiguration"])
	if cfg == nil {
		return ""
	}
	switch p := cfg["connectorParameters"].(type) {
	case map[string]any:
		return str(p["type"])
	case string:
		var m map[string]any
		json.Unmarshal([]byte(p), &m)
		return str(m["type"])
	}
	return ""
}

// agentKind is the data source type documents are checked against: the connector's type for a managed one.
func agentKind(r *Resource) string {
	if t := agentConnector(r); t != "" {
		return t
	}
	return str(aiAmap(r.Data["dataSourceConfiguration"])["type"])
}

func agentConnParams(r *Resource) map[string]any {
	cfg := aiAmap(aiAmap(r.Data["dataSourceConfiguration"])["managedKnowledgeBaseConnectorConfiguration"])
	switch p := cfg["connectorParameters"].(type) {
	case map[string]any:
		return p
	case string:
		var m map[string]any
		json.Unmarshal([]byte(p), &m)
		return m
	}
	return nil
}

func agentBucket(r *Resource) string {
	return str(aiAmap(agentConnParams(r)["connectionConfiguration"])["bucketName"])
}

func agentBucketExists(c *Call, bucket string) bool {
	h := c.Hub()
	if h == nil {
		return true
	}
	status, _, _ := h.Do(c.Account, c.Region, "s3", http.MethodHead, "/"+bucket, nil, nil)
	return status == http.StatusOK
}

// agentNormalize gives a managed connector data source the shape AWS stores: the connector parameters as
// one JSON text with the defaults filled in, and the media extraction setting.
func agentNormalize(r *Resource) {
	cfg := aiAmap(aiAmap(r.Data["dataSourceConfiguration"])["managedKnowledgeBaseConnectorConfiguration"])
	if cfg == nil {
		return
	}
	p := agentConnParams(r)
	if p == nil {
		return
	}
	fc := aiAmap(p["filterConfiguration"])
	if fc == nil {
		fc = map[string]any{}
	}
	if fc["maxFileSizeInMegaBytes"] == nil {
		fc["maxFileSizeInMegaBytes"] = "500"
	}
	acl := p["aclEnabled"]
	if acl == nil {
		acl = false
	}
	parts := []string{}
	add := func(k string, v any) {
		if v != nil {
			parts = append(parts, jsonText(k)+":"+jsonText(v))
		}
	}
	add("type", p["type"])
	if str(p["type"]) == "S3" {
		add("filterConfiguration", fc)
		add("connectionConfiguration", p["connectionConfiguration"])
		add("aclEnabled", acl)
	} else {
		add("aclEnabled", acl)
		add("connectionConfiguration", p["connectionConfiguration"])
		add("filterConfiguration", fc)
	}
	add("version", p["version"])
	cfg["connectorParameters"] = "{" + strings.Join(parts, ",") + "}"
	if cfg["mediaExtractionConfiguration"] == nil {
		cfg["mediaExtractionConfiguration"] = map[string]any{"imageExtractionConfiguration": map[string]any{"imageExtractionStatus": "ENABLED"}}
	}
}

// ---- documents

func agentDocKey(doc map[string]any) (string, map[string]any) {
	content := aiAmap(doc["content"])
	if cu := aiAmap(content["custom"]); cu != nil {
		id := str(aiAmap(cu["customDocumentIdentifier"])["id"])
		return "custom:" + id, map[string]any{"custom": map[string]any{"id": id}, "dataSourceType": "CUSTOM"}
	}
	if s3 := aiAmap(content["s3"]); s3 != nil {
		uri := str(aiAmap(s3["s3Location"])["uri"])
		return "s3:" + uri, map[string]any{"s3": map[string]any{"uri": uri}, "dataSourceType": "S3"}
	}
	return "", nil
}

func agentIdent(id map[string]any) string {
	if cu := aiAmap(id["custom"]); cu != nil {
		return "custom:" + str(cu["id"])
	}
	return "s3:" + str(aiAmap(id["s3"])["uri"])
}

func agentDetail(c *Call, id map[string]any, status string, at any) map[string]any {
	d := map[string]any{"dataSourceId": str(c.In["dataSourceId"]), "knowledgeBaseId": str(c.In["knowledgeBaseId"]), "identifier": id, "status": status}
	if at != nil {
		d["updatedAt"] = at
	}
	return d
}

func agentIngest(c *Call) (map[string]any, error) {
	kb, err := agentKB(c)
	if err != nil {
		return nil, err
	}
	ds, err := agentDS(c)
	if err != nil {
		return nil, err
	}
	docs := asList(c.In["documents"])
	if str(aiAmap(kb.Data["knowledgeBaseConfiguration"])["type"]) == "MANAGED" && len(docs) > 10 {
		return nil, c.Invalid("The number of documents (%d) exceeds the maximum allowed (10) for MANAGED knowledge base type.", len(docs))
	}
	if len(docs) > 25 { // ponytail: AWS prints each document in Java style in this message; the value is left out here
		return nil, c.Invalid("1 validation error detected: Value at 'documents' failed to satisfy constraint: Member must have length less than or equal to 25")
	}
	kind := agentKind(ds)
	for _, d := range docs {
		doc := aiAmap(d)
		content := aiAmap(doc["content"])
		if t := str(content["dataSourceType"]); t != "" && kind != "" && t != kind {
			return nil, c.Invalid("The dataSourceType that you specified in %s doesn't match the type of the data source specified in the request header. Check that both types match and retry your request.", t)
		}
		if str(aiAmap(content["custom"])["sourceType"]) == "IN_LINE" && str(aiAmap(doc["metadata"])["type"]) == "S3_LOCATION" {
			return nil, c.Invalid("Because your document's content was defined inline, you must also define its metadata inline. Retry your request with the metadata defined inline.")
		}
	}
	store := aiAmap(ds.Data["_docs"])
	if store == nil {
		store = map[string]any{}
	}
	now := agentNow()
	out := []any{}
	for _, d := range docs {
		key, id := agentDocKey(aiAmap(d))
		if key == "" {
			continue
		}
		store[key] = map[string]any{"identifier": id, "status": "INDEXED", "updatedAt": now}
		out = append(out, agentDetail(c, id, "STARTING", now))
	}
	ds.Data["_docs"] = store
	c.Put(ds)
	return map[string]any{"documentDetails": out}, nil
}

func agentDocs(c *Call, mode string) (map[string]any, error) {
	ds, err := agentDS(c)
	if err != nil {
		return nil, err
	}
	store := aiAmap(ds.Data["_docs"])
	if store == nil {
		store = map[string]any{}
	}
	out := []any{}
	switch mode {
	case "list":
		for _, k := range sortedKeys(store) {
			e := aiAmap(store[k])
			if str(e["status"]) == "NOT_FOUND" && time.Now().UnixMilli() > int64(aiNum(e["goneAt"]))+2000 { // a deleted document is listed for a moment
				continue
			}
			out = append(out, agentDetail(c, aiAmap(e["identifier"]), str(e["status"]), e["updatedAt"]))
		}
	default:
		now := agentNow()
		for _, x := range asList(c.In["documentIdentifiers"]) {
			id := aiAmap(x)
			shown := map[string]any{}
			if cu := aiAmap(id["custom"]); cu != nil {
				shown["custom"] = map[string]any{"id": str(cu["id"])}
			}
			if s3 := aiAmap(id["s3"]); s3 != nil {
				shown["s3"] = map[string]any{"uri": str(s3["uri"])}
			}
			shown["dataSourceType"] = str(id["dataSourceType"])
			e := aiAmap(store[agentIdent(id)])
			switch {
			case mode == "delete":
				if e != nil && str(e["status"]) != "NOT_FOUND" { // deleting what is gone changes nothing
					store[agentIdent(id)] = map[string]any{"identifier": shown, "status": "NOT_FOUND", "updatedAt": now, "goneAt": float64(time.Now().UnixMilli())}
				}
				out = append(out, agentDetail(c, shown, "DELETING", now))
			case e == nil:
				out = append(out, agentDetail(c, shown, "NOT_FOUND", nil))
			default:
				out = append(out, agentDetail(c, shown, str(e["status"]), e["updatedAt"]))
			}
		}
		ds.Data["_docs"] = store
		c.Put(ds)
	}
	return map[string]any{"documentDetails": out}, nil
}

func sortedKeys(m map[string]any) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

// ---- ingestion jobs

func agentStartJob(c *Call) (map[string]any, error) {
	ds, err := agentDS(c)
	if err != nil {
		return nil, err
	}
	if st := str(ds.Data["status"]); st == "FAILED" {
		return nil, c.Exists("You cannot start an ingestion job on a data source with status %s.", st)
	}
	if agentKind(ds) == "CUSTOM" {
		return nil, c.Invalid("CUSTOM data sources don't support the StartIngestionJob operation.")
	}
	now := agentNow()
	zero := map[string]any{"numberOfDocumentsScanned": 0.0, "numberOfNewDocumentsIndexed": 0.0, "numberOfModifiedDocumentsIndexed": 0.0,
		"numberOfDocumentsDeleted": 0.0, "numberOfDocumentsFailed": 0.0, "numberOfMetadataDocumentsScanned": 0.0, "numberOfMetadataDocumentsModified": 0.0}
	job := map[string]any{"ingestionJobId": aiAlnum10(), "knowledgeBaseId": str(c.In["knowledgeBaseId"]), "dataSourceId": str(c.In["dataSourceId"]),
		"status": "COMPLETE", "statistics": zero, "startedAt": now, "updatedAt": now}
	if d := str(c.In["description"]); d != "" {
		job["description"] = d
	}
	ds.Data["_jobs"] = append(asList(ds.Data["_jobs"]), job)
	c.Put(ds)
	shown := cloneAny(job).(map[string]any)
	shown["status"] = "STARTING"
	return map[string]any{"ingestionJob": shown}, nil
}

func agentJob(c *Call, mode string) (map[string]any, error) {
	id := str(c.In["ingestionJobId"])
	var ds *Resource
	if mode == "stop" { // a stop names the job first, whatever else is missing
		ds = c.Get("DataSource", str(c.In["knowledgeBaseId"]), str(c.In["dataSourceId"]))
	} else {
		var err error
		if ds, err = agentDS(c); err != nil {
			return nil, err
		}
	}
	if ds != nil {
		jobs := asList(ds.Data["_jobs"])
		for i, j := range jobs {
			if m := aiAmap(j); str(m["ingestionJobId"]) == id {
				if mode == "stop" {
					m["status"], m["updatedAt"] = "STOPPING", agentNow()
					jobs[i] = m
					ds.Data["_jobs"] = jobs
					c.Put(ds)
				}
				return map[string]any{"ingestionJob": m}, nil
			}
		}
	}
	return nil, c.NotFound("IngestionJob with id %s is not found.", id)
}

// agentMissing words the engine's not-found errors of Bedrock Agents.
func agentMissing(c *Call, typ string) string {
	ids, _, _ := c.ids(c.op.typ)
	switch typ {
	case "KnowledgeBase":
		return fmt.Sprintf("KnowledgeBase with id %s is not found.", ids["knowledgeBaseId"])
	case "DataSource":
		if strings.HasPrefix(c.Op, "Delete") {
			return fmt.Sprintf("DataSource with id %s in knowledgeBase with id %s is not found.", ids["dataSourceId"], ids["knowledgeBaseId"])
		}
		return fmt.Sprintf("DataSource with id %s is not found.", ids["dataSourceId"])
	case "VpcConfiguration":
		return fmt.Sprintf("VpcConfiguration with id %s is not found.", ids["vpcConfigurationId"])
	case "Flow", "FlowAlias", "FlowVersion", "Prompt", "PromptVersion":
		return flowMissing(c.Op, typ)
	}
	return ""
}

func flowMissing(op, typ string) string {
	return fmt.Sprintf("Couldn't perform %s operation. Failed to retrieve resource type %s because it doesn't exist. Check the resource ID and retry your request.", op, typ)
}
