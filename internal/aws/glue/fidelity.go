package glue

import (
	"bytes"
	"cmp"
	"crypto/md5"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/nrndev/pogi/internal/core"
)

// This file holds the details that make Glue's answers read like AWS's: its wording for a missing or
// duplicate object, the fields AWS fills in, job defaults, and the smaller operations built on them.

// missing is the not-found error for an object, in AWS's words.
func missing(c *core.Ctx, kind, name string) error {
	switch kind {
	case "Job":
		return notFound("Job not found.")
	case "Trigger":
		return notFound("Trigger not found.")
	case "Crawler":
		return notFound("Crawler entry with name %s does not exist", name)
	case "Connection":
		return notFound("Connection with name %s in account %s is not found", name, c.Account)
	case "JobRun":
		return notFound("Job run not found for the given job name and runId.")
	case "Function":
		return notFound("Cannot find function.")
	}
	return notFound("%s %s not found.", kind, name)
}

// dup is the error for creating an object that exists.
func dup(kind, name string) error {
	switch kind {
	case "Job", "Trigger":
		return core.Errorf(400, "IdempotentParameterMismatchException", "%s already submitted with different configuration.", kind)
	case "Connection":
		return exists("Connection already exists.")
	case "Database":
		return exists("Database already exists.")
	case "Function":
		return exists("Function already exists.")
	}
	return exists("%s %s already exists.", kind, name)
}

// shaped adds what AWS shows on an object that it was not given: the catalog name, ids and defaults.
func shaped(c *core.Ctx, kind string, o obj) obj {
	switch kind {
	case "Database":
		o = maps.Clone(o)
		o["CatalogIdentifier"] = cmp.Or(o["CatalogId"], any(c.Account))
		if o["DatabaseId"] == nil {
			sum := md5.Sum([]byte(c.Account + str(o["Name"])))
			o["DatabaseId"] = fmt.Sprintf("%x", sum)
		}
	case "Function":
		o = maps.Clone(o)
		o["FunctionType"] = cmp.Or(o["FunctionType"], any("REGULAR_FUNCTION"))
		o["ResourceUris"] = cmp.Or(o["ResourceUris"], any([]any{}))
		o["OwnerType"] = cmp.Or(o["OwnerType"], any("USER"))
		o["GovernanceMode"] = cmp.Or(o["GovernanceMode"], any("IAM_ONLY"))
	}
	return o
}

// tableOut is a table as AWS shows it: the ids, the flags and the storage defaults it adds. Lock held.
func (s *Service) tableOut(c *core.Ctx, t obj) obj {
	t = maps.Clone(t)
	db := s.st.Objects["Database/"+key(c, str(t["DatabaseName"]))]
	t["CatalogIdentifier"] = cmp.Or(t["CatalogId"], any(c.Account))
	if db != nil {
		t["DatabaseId"] = shaped(c, "Database", db)["DatabaseId"]
	}
	for _, f := range []string{"IsMaterializedView", "IsMultiDialectView", "IsRowFilteringEnabled"} {
		if t[f] == nil {
			t[f] = false
		}
	}
	if t["Retention"] == nil {
		t["Retention"] = 0
	}
	if sd, ok := t["StorageDescriptor"].(obj); ok {
		t["StorageDescriptor"] = sdDefaults(sd)
	}
	return t
}

// partOut is a partition with the storage defaults AWS adds.
func partOut(p obj) obj {
	if sd, ok := p["StorageDescriptor"].(obj); ok {
		p = maps.Clone(p)
		p["StorageDescriptor"] = sdDefaults(sd)
	}
	return p
}

func sdDefaults(sd obj) obj {
	sd = maps.Clone(sd)
	for k, v := range map[string]any{"Columns": []any{}, "Compressed": false, "NumberOfBuckets": 0, "SortColumns": []any{}, "StoredAsSubDirectories": false} {
		if sd[k] == nil {
			sd[k] = v
		}
	}
	return sd
}

// ---- jobs ----

var glueVersions = []string{"0.9", "1.0", "2.0", "3.0", "4.0", "5.0", "6.0"}

// dpus is how many DPUs one worker of a type has.
var dpus = map[string]float64{"Standard": 1, "G.025X": 0.25, "G.1X": 1, "G.2X": 2, "G.4X": 4, "G.8X": 8, "G.12X": 12, "G.16X": 16, "Z.2X": 2}

// normalizeJob fills a job definition the way Glue does: the Python version, Glue version, timeout and capacity
// that the request left out depend on the job type and on whether it named a Glue version.
func normalizeJob(j obj) error {
	cmd, _ := j["Command"].(obj)
	cmd = maps.Clone(cmd)
	typ := str(cmd["Name"])
	gv := str(j["GlueVersion"])
	if gv != "" && !slices.Contains(glueVersions, gv) {
		return invalid("Glue version: %s is invalid", gv)
	}
	if cmd != nil {
		if cmd["PythonVersion"] == nil && typ != "pythonshell" {
			cmd["PythonVersion"] = map[bool]string{true: "3", false: "2"}[gv != "" && gv >= "2.0"]
		}
		j["Command"] = cmd
	}
	if gv == "" {
		j["GlueVersion"] = map[bool]string{true: "6.0", false: "0.9"}[typ == "pythonshell"]
	}
	if j["Timeout"] == nil {
		j["Timeout"] = map[bool]int{true: 2880, false: 480}[gv != ""]
	}
	j["MaxRetries"] = cmp.Or(j["MaxRetries"], any(0))
	j["ExecutionProperty"] = cmp.Or(j["ExecutionProperty"], any(obj{"MaxConcurrentRuns": 1}))
	j["JobMode"] = cmp.Or(j["JobMode"], any("SCRIPT"))
	j["JobRunQueuingEnabled"] = cmp.Or(j["JobRunQueuingEnabled"], any(false))
	workers, wt := num(j["NumberOfWorkers"]), str(j["WorkerType"])
	mc, hasMC := j["MaxCapacity"].(float64)
	switch {
	case wt != "" && workers > 0:
		mc = dpus[wt] * float64(workers)
	case typ == "pythonshell":
		if !hasMC {
			mc = 0.0625
		}
	default:
		if !hasMC {
			mc = 10
		} else { // a job sized by capacity only is shown as that many G.1X workers
			j["NumberOfWorkers"], j["WorkerType"] = int(mc), "G.1X"
		}
	}
	j["MaxCapacity"], j["AllocatedCapacity"] = mc, int(mc)
	return nil
}

func (s *Service) updateJob(c *core.Ctx, in *struct {
	JobName   string
	JobUpdate obj
}) (any, error) {
	if in.JobUpdate["Command"] == nil {
		return nil, invalid("Command should not be null.")
	}
	_, err := s.change(c, "Job", in.JobName, func(j obj) error {
		// What the update names replaces what the job had; the rest stays. The capacity AWS derived from the
		// old settings is worked out again.
		n := maps.Clone(j)
		delete(n, "AllocatedCapacity")
		if in.JobUpdate["MaxCapacity"] != nil {
			delete(n, "NumberOfWorkers")
			delete(n, "WorkerType")
		}
		if in.JobUpdate["MaxCapacity"] == nil {
			delete(n, "MaxCapacity")
		}
		maps.Copy(n, in.JobUpdate)
		n["LastModifiedOn"] = now()
		if in.JobUpdate["GlueVersion"] == nil && in.JobUpdate["Timeout"] == nil {
			n["Timeout"] = j["Timeout"]
		}
		if err := normalizeJob(n); err != nil {
			return err
		}
		clear(j)
		maps.Copy(j, n)
		return nil
	})
	return obj{"JobName": in.JobName}, err
}

// checkToken refuses a page token this service did not make.
func checkToken(token, msg string) error {
	if _, err := strconv.Atoi(token); token != "" && err != nil {
		return invalid("%s", msg)
	}
	return nil
}

func (s *Service) listJobs(c *core.Ctx, in *struct {
	Tags map[string]string
	pageInput
}) (any, error) {
	if err := checkToken(in.NextToken, "Invalid pagination token."); err != nil {
		return nil, err
	}
	names := []string{}
	for _, j := range s.all(c, "Job", "") {
		t := s.tagsOf(c, "job", str(j["Name"]))
		if len(in.Tags) == 0 || func() bool {
			for k, v := range in.Tags {
				if got, ok := t[k]; !ok || got != v {
					return false
				}
			}
			return true
		}() {
			names = append(names, str(j["Name"]))
		}
	}
	items, next, err := page(names, in.NextToken, in.MaxResults)
	if err != nil {
		return nil, err
	}
	return listOut("JobNames", items, next), nil
}

func (s *Service) tagsOf(c *core.Ctx, kind, name string) map[string]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.st.Tags[key(c, kind, name)]
}

// batchGet serves BatchGet<Kind>s: the objects that exist, and the names that do not.
func (s *Service) batchGet(kind, in, found, notFound string) core.Handler {
	return core.H(func(c *core.Ctx, req *obj) (any, error) {
		have, gone := []obj{}, []string{}
		for _, n := range strs((*req)[in]) {
			if o, err := s.get(c, kind, n); err == nil {
				have = append(have, shaped(c, kind, o))
			} else {
				gone = append(gone, n)
			}
		}
		return obj{found: have, notFound: gone}, nil
	})
}

// jobRunDefaults copies what a run shows from its job.
func jobRunDefaults(run, j obj) {
	run["AllocatedCapacity"], run["MaxCapacity"] = j["AllocatedCapacity"], j["MaxCapacity"]
	run["JobMode"], run["JobRunQueuingEnabled"] = j["JobMode"], j["JobRunQueuingEnabled"]
	run["GlueVersion"] = j["GlueVersion"]
	run["ExecutionArguments"] = cmp.Or(run["Arguments"], any(obj{}))
	run["PredecessorRuns"] = []any{}
	run["LogGroupName"] = "/aws-glue/jobs"
	if cmd, _ := j["Command"].(obj); str(cmd["Name"]) == "pythonshell" {
		run["LogGroupName"] = "/aws-glue/python-jobs"
	}
}

// ---- crawlers ----

// normalizeCrawler fills the crawler settings Glue shows even when none were given.
func normalizeCrawler(c *core.Ctx, cr obj) {
	if r := str(cr["Role"]); strings.HasPrefix(r, "arn:aws:iam::"+c.Account+":role/") { // Glue shows a crawler's role by name
		cr["Role"] = strings.TrimPrefix(r, "arn:aws:iam::"+c.Account+":role/")
	}
	cr["Classifiers"] = cmp.Or(cr["Classifiers"], any([]any{}))
	cr["LakeFormationConfiguration"] = cmp.Or(cr["LakeFormationConfiguration"], any(obj{"AccountId": "", "UseLakeFormationCredentials": false}))
	cr["LineageConfiguration"] = cmp.Or(cr["LineageConfiguration"], any(obj{"CrawlerLineageSettings": "DISABLE"}))
	cr["TableProfilingConfiguration"] = cmp.Or(cr["TableProfilingConfiguration"], any(obj{"CollectTableStatistics": false}))
	t, _ := cr["Targets"].(obj)
	t = maps.Clone(t)
	for _, k := range []string{"S3Targets", "JdbcTargets", "MongoDBTargets", "DynamoDBTargets", "CatalogTargets", "DeltaTargets", "IcebergTargets", "HudiTargets", "RestCatalogTargets"} {
		t[k] = cmp.Or(t[k], any([]any{}))
	}
	cr["Targets"] = t
}

func (s *Service) updateCrawlerSchedule(c *core.Ctx, in *struct {
	CrawlerName string
	Schedule    string
}) (any, error) {
	_, err := s.change(c, "Crawler", in.CrawlerName, func(cr obj) error {
		if cr["State"] != "READY" {
			return running(in.CrawlerName)
		}
		cr["Schedule"] = in.Schedule
		schedule(cr)
		cr["Version"], cr["LastUpdated"] = num(cr["Version"])+1, now()
		return nil
	})
	if code(err) == "EntityNotFoundException" {
		err = notFound("Crawler %s:%s not found.", c.Account, in.CrawlerName)
	}
	return obj{}, err
}

func (s *Service) listCrawlers(c *core.Ctx, in *struct {
	Tags map[string]string
	pageInput
}) (any, error) {
	names := []string{}
	for _, cr := range s.all(c, "Crawler", "") {
		t := s.tagsOf(c, "crawler", str(cr["Name"]))
		ok := true
		for k, v := range in.Tags {
			if got, has := t[k]; !has || got != v {
				ok = false
			}
		}
		if ok {
			names = append(names, str(cr["Name"]))
		}
	}
	items, next, err := page(names, in.NextToken, in.MaxResults)
	if err != nil {
		return nil, err
	}
	return listOut("CrawlerNames", items, next), nil
}

// ---- tables and partition indexes ----

func (s *Service) createPartitionIndex(c *core.Ctx, in *struct {
	DatabaseName   string
	TableName      string
	PartitionIndex obj
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, err := s.table(c, in.DatabaseName, in.TableName)
	if err != nil {
		return nil, err
	}
	keys := t.keys()
	var bad []string
	for _, k := range strs(in.PartitionIndex["Keys"]) {
		if !slices.Contains(keys, k) {
			bad = append(bad, k)
		}
	}
	if len(bad) > 0 {
		return nil, invalid("IndexKeys not a part of PartitionColumns. Verify the indexKeys : [%s]", strings.Join(bad, ", "))
	}
	for _, ix := range t.Indexes {
		if ix["IndexName"] == in.PartitionIndex["IndexName"] {
			return nil, exists("Index with the given indexName : %s already exists.", str(ix["IndexName"]))
		}
	}
	t.Indexes = append(slices.Clone(t.Indexes), maps.Clone(in.PartitionIndex))
	return obj{}, nil
}

func (s *Service) deletePartitionIndex(c *core.Ctx, in *struct {
	DatabaseName string
	TableName    string
	IndexName    string
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, err := s.table(c, in.DatabaseName, in.TableName)
	if err != nil {
		return nil, notFound("Table %s not found.", in.TableName)
	}
	i := slices.IndexFunc(t.Indexes, func(ix obj) bool { return ix["IndexName"] == in.IndexName })
	if i < 0 {
		return nil, notFound("Index with the given indexName : %s does not exist.", in.IndexName)
	}
	t.Indexes = slices.Delete(slices.Clone(t.Indexes), i, i+1)
	return obj{}, nil
}

func (s *Service) deleteTableVersion(c *core.Ctx, in *tableInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, err := s.table(c, in.DatabaseName, in.TableName)
	if err != nil {
		return nil, err
	}
	if err := t.dropVersion(in.VersionId); err != nil {
		return nil, err
	}
	return obj{}, nil
}

// dropVersion removes a stored version; the current one stays.
func (t *table) dropVersion(id string) error {
	i := slices.IndexFunc(t.Versions, func(v obj) bool { return v["VersionId"] == id })
	switch {
	case i < 0:
		if n, err := strconv.Atoi(id); err == nil && n < curVersion(t) {
			return notFound("Table version (%s) not found", id)
		}
		return notFound("Version not found.")
	case i == len(t.Versions)-1:
		return invalid("Cannot delete the current table version (%s)", id)
	}
	t.Versions = slices.Delete(slices.Clone(t.Versions), i, i+1)
	return nil
}

func (s *Service) batchDeleteTableVersion(c *core.Ctx, in *struct {
	DatabaseName string
	TableName    string
	VersionIds   []string
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, err := s.table(c, in.DatabaseName, in.TableName)
	if err != nil {
		return nil, err
	}
	errs := []obj{}
	for _, id := range in.VersionIds {
		if err := t.dropVersion(id); err != nil {
			e := core.AsError(err)
			errs = append(errs, obj{"TableName": in.TableName, "DatabaseName": in.DatabaseName, "VersionId": id,
				"ErrorDetail": obj{"__type": "ErrorDetail", "ErrorCode": e.Code, "ErrorMessage": e.Msg}})
		}
	}
	return obj{"Errors": errs}, nil
}

func (s *Service) batchDeleteConnection(c *core.Ctx, in *struct{ ConnectionNameList []string }) (any, error) {
	done, errs := []string{}, obj{}
	for _, n := range in.ConnectionNameList {
		if err := s.drop(c, "Connection", n); err != nil {
			e := core.AsError(err)
			errs[n] = obj{"ErrorCode": e.Code, "ErrorMessage": "Connection not found"}
			continue
		}
		done = append(done, n)
	}
	return obj{"Succeeded": done, "Errors": errs}, nil
}

func (s *Service) getCatalogImportStatus(c *core.Ctx, _ *struct{}) (any, error) {
	return obj{"ImportStatus": obj{"ImportCompleted": true, "ImportTime": now(), "ImportedBy": "StatusSetByDefault"}}, nil
}

// ---- the Data Catalog resource policy ----

func (s *Service) putResourcePolicy(c *core.Ctx, in *struct {
	PolicyInJson          string
	PolicyHashCondition   string
	PolicyExistsCondition string
	ResourceArn           string
	EnableHybrid          string
}) (any, error) {
	pretty, err := jacksonPretty(in.PolicyInJson)
	if err != nil {
		return nil, invalid("Invalid input policy: %v", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	k := "Policy/" + key(c, "catalog")
	old := s.st.Objects[k]
	if in.PolicyHashCondition != "" && (old == nil || old["PolicyHash"] != in.PolicyHashCondition) {
		return nil, core.Errorf(400, "ConditionCheckFailureException", "Policy hash condition failed")
	}
	if in.PolicyExistsCondition == "MUST_EXIST" && old == nil || in.PolicyExistsCondition == "NOT_EXIST" && old != nil {
		return nil, core.Errorf(400, "ConditionCheckFailureException", "Policy exists condition failed")
	}
	sum := md5.Sum([]byte(pretty))
	hash := base64.StdEncoding.EncodeToString(sum[:])
	at := now()
	p := obj{"PolicyInJson": pretty, "PolicyHash": hash, "CreateTime": at, "UpdateTime": at}
	if old != nil {
		p["CreateTime"] = old["CreateTime"]
	}
	s.st.Objects[k] = p
	return obj{"PolicyHash": hash}, nil
}

func (s *Service) getResourcePolicy(c *core.Ctx, _ *struct{ ResourceArn string }) (any, error) {
	p, err := s.get(c, "Policy", "catalog")
	if err != nil {
		return nil, notFound("Policy not found")
	}
	return p, nil
}

func (s *Service) deleteResourcePolicy(c *core.Ctx, in *struct{ PolicyHashCondition, ResourceArn string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := "Policy/" + key(c, "catalog")
	old := s.st.Objects[k]
	if old == nil {
		return nil, notFound("Policy not found")
	}
	if in.PolicyHashCondition != "" && old["PolicyHash"] != in.PolicyHashCondition {
		return nil, core.Errorf(400, "ConditionCheckFailureException", "Policy hash condition failed")
	}
	delete(s.st.Objects, k)
	return obj{}, nil
}

// jacksonPretty rewrites JSON the way Glue stores a policy (Jackson's default pretty printer), keeping key order.
func jacksonPretty(doc string) (string, error) {
	d := json.NewDecoder(strings.NewReader(doc))
	d.UseNumber()
	var b bytes.Buffer
	if err := prettyValue(d, &b, 0); err != nil {
		return "", err
	}
	if _, err := d.Token(); err == nil {
		return "", fmt.Errorf("unexpected content after the policy")
	}
	return b.String(), nil
}

func prettyValue(d *json.Decoder, b *bytes.Buffer, level int) error {
	tok, err := d.Token()
	if err != nil {
		return err
	}
	ind := func(n int) string { return strings.Repeat("  ", n) }
	switch t := tok.(type) {
	case json.Delim:
		if t == '{' {
			if !d.More() {
				d.Token()
				b.WriteString("{ }")
				return nil
			}
			b.WriteString("{\n")
			for first := true; d.More(); first = false {
				if !first {
					b.WriteString(",\n")
				}
				k, err := d.Token()
				if err != nil {
					return err
				}
				var kb bytes.Buffer
				e := json.NewEncoder(&kb)
				e.SetEscapeHTML(false)
				e.Encode(k)
				b.WriteString(ind(level+1) + string(bytes.TrimSpace(kb.Bytes())) + " : ")
				if err := prettyValue(d, b, level+1); err != nil {
					return err
				}
			}
			d.Token()
			b.WriteString("\n" + ind(level) + "}")
			return nil
		}
		if !d.More() {
			d.Token()
			b.WriteString("[ ]")
			return nil
		}
		b.WriteString("[ ")
		for first := true; d.More(); first = false {
			if !first {
				b.WriteString(", ")
			}
			if err := prettyValue(d, b, level); err != nil {
				return err
			}
		}
		d.Token()
		b.WriteString(" ]")
	default:
		var vb bytes.Buffer
		e := json.NewEncoder(&vb)
		e.SetEscapeHTML(false)
		e.Encode(t)
		b.Write(bytes.TrimSpace(vb.Bytes()))
	}
	return nil
}

func curVersion(t *table) int {
	n, _ := strconv.Atoi(str(t.cur()["VersionId"]))
	return n
}
