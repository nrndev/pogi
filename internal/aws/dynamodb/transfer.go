package dynamodb

import (
	"bufio"
	"bytes"
	"cmp"
	"compress/gzip"
	"crypto/md5"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/aws/s3"
	"github.com/nrndev/pogi/internal/core"
)

// Export to S3 and import from S3. Both read and write pogi's real S3, and run at once: the call answers
// IN_PROGRESS as AWS does, and DescribeExport / DescribeImport then say COMPLETED or FAILED.
//
// ponytail: an incremental export writes no changes (pogi keeps none), and ION is read and written as
// JSON text, which is valid ION for what DynamoDB exports.

// Export is one ExportTableToPointInTime call.
type Export struct {
	Arn, Account, Region string
	TableArn, TableID    string
	ClientToken, Hash    string
	Format, Type         string // Type is empty when the caller did not name one
	Bucket, Owner        string
	Prefix, Kms          string
	Incremental          map[string]any `json:",omitempty"`
	Time, Start, End     time.Time
	Status               string
	FailCode, FailMsg    string
	Items, Bytes         int
	Manifest             string
}

func (e *Export) description(full bool) map[string]any {
	d := map[string]any{"ExportArn": e.Arn, "ExportStatus": e.Status, "ExportType": cmp.Or(e.Type, "FULL_EXPORT")}
	if !full {
		d["DestinationType"] = "S3"
		return d
	}
	d = map[string]any{"ExportArn": e.Arn, "ExportStatus": e.Status, "StartTime": core.Unix(e.Start), "ExportTime": core.Unix(e.Time),
		"TableArn": e.TableArn, "TableId": e.TableID, "ClientToken": e.ClientToken, "S3Bucket": e.Bucket, "S3SseAlgorithm": "AES256",
		"ExportFormat": e.Format, "DestinationType": "S3"}
	set := func(k string, v any) {
		if v != "" && v != nil {
			d[k] = v
		}
	}
	set("ExportType", e.Type)
	set("S3BucketOwner", e.Owner)
	set("S3Prefix", e.Prefix)
	if e.Kms != "" {
		d["S3SseAlgorithm"], d["S3SseKmsKeyId"] = "KMS", e.Kms
	}
	if e.Incremental != nil {
		d["IncrementalExportSpecification"] = e.Incremental
	}
	switch e.Status {
	case "COMPLETED":
		d["EndTime"], d["ItemCount"], d["BilledSizeBytes"], d["ExportManifest"] = core.Unix(e.End), e.Items, e.Bytes, e.Manifest
	case "FAILED":
		d["EndTime"], d["FailureCode"], d["FailureMessage"] = core.Unix(e.End), e.FailCode, e.FailMsg
	}
	return d
}

// Import is one ImportTable call.
type Import struct {
	Arn, Account, Region string
	TableArn, TableID    string
	ClientToken          string
	Format, Compression  string
	Options              map[string]any `json:",omitempty"`
	Bucket, Owner        string
	Prefix               string
	Params               map[string]any
	Start, End           time.Time
	Status               string
	FailCode, FailMsg    string
	Processed, Imported  int
	Errors               int
	Size                 int
}

func (m *Import) description(full bool) map[string]any {
	src := map[string]any{"S3Bucket": m.Bucket}
	if !full {
		d := map[string]any{"ImportArn": m.Arn, "ImportStatus": m.Status, "TableArn": m.TableArn, "S3BucketSource": src,
			"InputFormat": m.Format, "StartTime": core.Unix(m.Start)}
		if m.Status != "IN_PROGRESS" {
			d["EndTime"], d["CloudWatchLogGroupArn"] = core.Unix(m.End), m.logGroup()
		}
		return d
	}
	if m.Owner != "" {
		src["S3BucketOwner"] = m.Owner
	}
	if m.Prefix != "" {
		src["S3KeyPrefix"] = m.Prefix
	}
	d := map[string]any{"ImportArn": m.Arn, "ImportStatus": m.Status, "TableArn": m.TableArn, "TableId": m.TableID, "ClientToken": m.ClientToken,
		"S3BucketSource": src, "ErrorCount": m.Errors, "InputFormat": m.Format, "InputCompressionType": m.Compression,
		"TableCreationParameters": m.Params, "StartTime": core.Unix(m.Start), "ProcessedItemCount": m.Processed, "ImportedItemCount": m.Imported}
	if m.Options != nil {
		d["InputFormatOptions"] = m.Options
	}
	if m.Status != "IN_PROGRESS" {
		d["EndTime"], d["CloudWatchLogGroupArn"], d["ProcessedSizeBytes"] = core.Unix(m.End), m.logGroup(), m.Size
	}
	if m.Status == "FAILED" {
		d["FailureCode"], d["FailureMessage"] = m.FailCode, m.FailMsg
	}
	return d
}

func (m *Import) logGroup() string {
	return core.ARN("logs", m.Region, m.Account, "log-group:/aws-dynamodb/imports:*")
}

func (s *Service) s3() (*s3.Service, error) {
	if svc, _ := s.hub.Service("s3").(*s3.Service); svc != nil {
		return svc, nil
	}
	return nil, core.Errorf(400, "ValidationException", "S3 is not enabled")
}

// s3Failure turns an S3 error into the code and message of a failed export or import.
func s3Failure(err error) (code, msg string) {
	e := core.AsError(err)
	return "S3" + e.Code, e.Msg + " (Service: Amazon S3; Status Code: " + fmt.Sprint(e.Status) + "; Error Code: " + e.Code + ")"
}

// jobID is the ARN tail of an export or import: "01" and the start in milliseconds, a dash, 8 hex digits.
func jobID(at time.Time) string { return fmt.Sprintf("%014d-%s", at.UnixMilli(), core.RandHex(4)) }

const invalid = "Invalid Request: "

var exportToken = regexp.MustCompile(`^([0-9a-f]{16})+$`)

// listToken checks a NextToken of ListExports / ListImports and returns the position it holds.
func listToken(tok string) (int, error) {
	if tok == "" {
		return 0, nil
	}
	if !exportToken.MatchString(tok) {
		return 0, errVal(invalid+"1 validation error detected: Value '%s' at 'nextToken' failed to satisfy constraint: Member must satisfy regular expression pattern: ([0-9a-f]{16})+", tok)
	}
	var n int
	if _, err := fmt.Sscanf(tok, "%016x", &n); err != nil || len(tok) != 16 {
		return 0, errVal(invalid+"Provided nextToken is invalid: %s", tok)
	}
	return n, nil
}

func page[T any](all []T, max, from int) (out []T, next string) {
	from = min(from, len(all))
	end := min(from+max, len(all))
	if end < len(all) {
		next = fmt.Sprintf("%016x", end)
	}
	return all[from:end], next
}

// ---- export ----

type exportInput struct {
	TableArn, S3Bucket, S3BucketOwner, S3Prefix, S3SseAlgorithm, S3SseKmsKeyId string
	ExportTime                                                                 *float64
	ClientToken, ExportFormat, ExportType                                      string
	IncrementalExportSpecification                                             map[string]any
}

func (s *Service) exportTable(c *core.Ctx, in *exportInput) (any, error) {
	if in.TableArn == "" {
		return nil, errVal("Invalid TableArn: Invalid Table ARN")
	}
	if in.ClientToken == "" {
		return nil, errVal(invalid + "1 validation error detected: Value null at 'clientToken' failed to satisfy constraint: Member must not be null")
	}
	if len(in.S3Prefix) > 0 && len(in.S3Prefix) < 3 {
		return nil, errVal(invalid+"1 validation error detected: Value '%s' at 's3Prefix' failed to satisfy constraint: Member must have length greater than or equal to 3", in.S3Prefix)
	}
	hash, _ := json.Marshal(in)
	s.mu.Lock()
	defer s.mu.Unlock()
	if e := s.st.Exports[in.ClientToken]; e != nil && e.Account == c.Account { // the same request again
		if e.Hash != string(hash) {
			return nil, core.Errorf(400, "ExportConflictException", "Export conflict: Duplicate request detected with conflicting parameters")
		}
		return map[string]any{"ExportDescription": e.description(true)}, nil
	}
	_, region, account, res, ok := core.ParseARN(in.TableArn)
	t := s.st.Tables[tkey(account, region, strings.TrimPrefix(res, "table/"))]
	if !ok || t == nil {
		return nil, core.Errorf(400, "TableNotFoundException", "Table not found: %s", in.TableArn)
	}
	now := time.Now().UTC()
	e := &Export{Account: c.Account, Region: t.Region, TableArn: t.arn(), TableID: t.ID, ClientToken: in.ClientToken, Hash: string(hash),
		Format: cmp.Or(in.ExportFormat, "DYNAMODB_JSON"), Type: in.ExportType, Bucket: in.S3Bucket, Owner: in.S3BucketOwner, Prefix: in.S3Prefix,
		Start: now, Time: now, Status: "IN_PROGRESS"}
	if in.S3SseAlgorithm == "KMS" {
		e.Kms = in.S3SseKmsKeyId
	}
	if err := checkExport(t, in, e, now); err != nil {
		return nil, err
	}
	id := jobID(now)
	e.Arn = t.arn() + "/export/" + id
	resp := e.description(true)
	s.runExport(e, t, id)
	s.st.Exports[in.ClientToken] = e
	s.j.Put("e/"+in.ClientToken, e)
	return map[string]any{"ExportDescription": resp}, nil
}

func checkExport(t *Table, in *exportInput, e *Export, now time.Time) error {
	if !t.PITR {
		return core.Errorf(400, "PointInTimeRecoveryUnavailableException", "Point in time recovery is not enabled for table '%s'", t.Name)
	}
	at := func(v any) time.Time { f, _ := v.(float64); return time.UnixMilli(int64(f * 1000)).UTC() }
	spec := in.IncrementalExportSpecification
	switch {
	case in.ExportType == "INCREMENTAL_EXPORT" && spec == nil:
		return errVal(invalid + "Incremental Export Specification expected when export type is set as Incremental Export")
	case in.ExportType == "INCREMENTAL_EXPORT" && spec["ExportFromTime"] == nil:
		return errVal(invalid + "ExportFromTime must be provided in IncrementalExportSpecification")
	case in.ExportType != "INCREMENTAL_EXPORT" && spec != nil && in.ExportType != "":
		return errVal(invalid + "When Export Type is Full Export , Incremental Export Specification should not be provided")
	}
	if spec != nil && in.ExportType == "INCREMENTAL_EXPORT" {
		from, to := at(spec["ExportFromTime"]), now
		if spec["ExportToTime"] != nil {
			to = at(spec["ExportToTime"])
		}
		switch {
		case to.After(now):
			return core.Errorf(400, "InvalidExportTimeException", "Incremental export period to time cannot be greater than the current time : %s", to.Format(time.RFC3339))
		case from.Before(t.Created):
			return core.Errorf(400, "InvalidExportTimeException", "Incremental export period from time cannot be less than the table creation time : %s", from.Format(time.RFC3339))
		case !from.Before(to):
			return core.Errorf(400, "InvalidExportTimeException", "Incremental export period from time should not be greater or equal to incremental export period to time")
		}
		e.Incremental = map[string]any{"ExportFromTime": core.Unix(from), "ExportToTime": core.Unix(to), "ExportViewType": cmp.Or(fmt.Sprint(spec["ExportViewType"]), "NEW_AND_OLD_IMAGES")}
		if spec["ExportViewType"] == nil {
			e.Incremental["ExportViewType"] = "NEW_AND_OLD_IMAGES"
		}
		return nil
	}
	if in.ExportTime != nil {
		et := at(*in.ExportTime)
		if et.After(now) || et.Before(t.Created) {
			return core.Errorf(400, "InvalidExportTimeException", "Export Time is invalid")
		}
		e.Time = et
	}
	return nil
}

// runExport writes the table to the bucket: data files and the two manifests, where AWS puts them.
func (s *Service) runExport(e *Export, t *Table, id string) {
	fail := func(err error) {
		e.Status, e.End = "FAILED", time.Now().UTC()
		e.FailCode, e.FailMsg = s3Failure(err)
	}
	svc, err := s.s3()
	if err != nil {
		fail(err)
		return
	}
	base := e.Prefix
	if base != "" && !strings.HasSuffix(base, "/") {
		base += "/"
	}
	base += "AWSDynamoDB/" + id + "/"
	var data bytes.Buffer
	if e.Incremental == nil { // ponytail: an incremental export has no changes to write
		for _, k := range slices.Sorted(func(yield func(string) bool) {
			for k := range t.Items {
				if !yield(k) {
					return
				}
			}
		}) {
			b, _ := json.Marshal(map[string]any{"Item": t.Items[k]})
			data.Write(append(b, '\n'))
			e.Items++
		}
	}
	var files []string
	if e.Items > 0 {
		var gz bytes.Buffer
		zw := gzip.NewWriter(&gz)
		zw.Write(data.Bytes())
		zw.Close()
		ext := map[string]string{"ION": ".ion.gz"}[e.Format]
		key := base + "data/" + core.RandHex(13) + cmp.Or(ext, ".json.gz")
		sum := md5.Sum(gz.Bytes())
		if err := svc.Put(e.Bucket, key, "application/octet-stream", gz.Bytes()); err != nil {
			fail(err)
			return
		}
		b, _ := json.Marshal(map[string]any{"itemCount": e.Items, "md5Checksum": hex.EncodeToString(sum[:]), "etag": hex.EncodeToString(sum[:]), "dataFileS3Key": key})
		files = append(files, string(b))
		e.Bytes = data.Len()
	}
	summary, _ := json.Marshal(map[string]any{"version": "2020-06-30", "exportArn": e.Arn, "startTime": e.Start.Format("2006-01-02T15:04:05.000Z"),
		"endTime": time.Now().UTC().Format("2006-01-02T15:04:05.000Z"), "tableArn": e.TableArn, "tableId": e.TableID,
		"exportTime": e.Time.Format("2006-01-02T15:04:05.000Z"), "s3Bucket": e.Bucket, "s3Prefix": e.Prefix, "s3SseAlgorithm": "AES256",
		"manifestFilesS3Key": base + "manifest-files.json", "billedSizeBytes": e.Bytes, "itemCount": e.Items, "outputFormat": e.Format})
	e.Manifest = base + "manifest-summary.json"
	if err := svc.Put(e.Bucket, e.Manifest, "application/json", summary); err != nil {
		fail(err)
		return
	}
	if err := svc.Put(e.Bucket, base+"manifest-files.json", "application/json", []byte(strings.Join(files, "\n"))); err != nil {
		fail(err)
		return
	}
	e.Status, e.End = "COMPLETED", time.Now().UTC()
}

func (s *Service) export(c *core.Ctx, arn string) (*Export, error) {
	for _, e := range s.st.Exports {
		if e.Arn == arn && e.Account == c.Account {
			return e, nil
		}
	}
	if _, _, _, res, ok := core.ParseARN(arn); !ok || !strings.Contains(res, "/export/") {
		return nil, errVal("Invalid Export ARN")
	}
	return nil, core.Errorf(400, "ExportNotFoundException", "Export not found: Export not found: %s", arn)
}

func (s *Service) describeExport(c *core.Ctx, in *struct{ ExportArn string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, err := s.export(c, in.ExportArn)
	if err != nil {
		return nil, err
	}
	return map[string]any{"ExportDescription": e.description(true)}, nil
}

func (s *Service) listExports(c *core.Ctx, in *struct {
	TableArn, NextToken string
	MaxResults          int
}) (any, error) {
	from, err := listToken(in.NextToken)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var all []*Export
	for _, e := range s.st.Exports {
		if e.Account == c.Account && (in.TableArn == "" || e.TableArn == in.TableArn) {
			all = append(all, e)
		}
	}
	slices.SortFunc(all, func(a, b *Export) int { return cmp.Compare(a.Arn, b.Arn) })
	got, next := page(all, cmp.Or(in.MaxResults, 25), from)
	sums := []map[string]any{}
	for _, e := range got {
		sums = append(sums, e.description(false))
	}
	out := map[string]any{"ExportSummaries": sums}
	if next != "" {
		out["NextToken"] = next
	}
	return out, nil
}

// ---- import ----

func (s *Service) importTable(c *core.Ctx, in *struct {
	ClientToken             string
	S3BucketSource          struct{ S3Bucket, S3BucketOwner, S3KeyPrefix string }
	InputFormat             string
	InputFormatOptions      map[string]any
	InputCompressionType    string
	TableCreationParameters createTableInput
}) (any, error) {
	if m := s.importFor(c, in.ClientToken); m != nil { // the same request again
		return map[string]any{"ImportTableDescription": m.description(true)}, nil
	}
	p := in.TableCreationParameters
	params, _ := json.Marshal(p)
	var echo map[string]any
	json.Unmarshal(params, &echo)
	if _, err := s.createTable(c, &p); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	t := s.st.Tables[tkey(c.Account, c.Region, p.TableName)]
	now := time.Now().UTC()
	m := &Import{Account: c.Account, Region: c.Region, TableArn: t.arn(), TableID: t.ID, ClientToken: in.ClientToken, Format: in.InputFormat,
		Compression: cmp.Or(in.InputCompressionType, "NONE"), Options: in.InputFormatOptions, Bucket: in.S3BucketSource.S3Bucket,
		Owner: in.S3BucketSource.S3BucketOwner, Prefix: in.S3BucketSource.S3KeyPrefix, Params: echo, Start: now, Status: "IN_PROGRESS"}
	m.Arn = t.arn() + "/import/" + jobID(now)
	resp := m.description(true)
	s.runImport(m, t)
	s.st.Imports[m.Arn] = m
	s.j.Put("m/"+m.Arn, m)
	return map[string]any{"ImportTableDescription": resp}, nil
}

func (s *Service) importFor(c *core.Ctx, token string) *Import {
	if token == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, m := range s.st.Imports {
		if m.Account == c.Account && m.ClientToken == token {
			return m
		}
	}
	return nil
}

// objects lists the keys under a prefix, however deep.
func objects(svc *s3.Service, bucket, prefix string) ([]string, error) {
	dirs, objs, err := svc.Browse(bucket, prefix)
	if err != nil {
		return nil, err
	}
	var keys []string
	for _, o := range objs {
		keys = append(keys, o.Key)
	}
	for _, d := range dirs {
		sub, err := objects(svc, bucket, d)
		if err != nil {
			return nil, err
		}
		keys = append(keys, sub...)
	}
	slices.Sort(keys)
	return keys, nil
}

// runImport reads the objects under the prefix and puts their items into the new table; lock held.
func (s *Service) runImport(m *Import, t *Table) {
	done := func(code, msg string) {
		m.Status, m.End = "COMPLETED", time.Now().UTC()
		if code != "" {
			m.Status, m.FailCode, m.FailMsg = "FAILED", code, msg
		}
	}
	svc, err := s.s3()
	if err != nil {
		done(s3Failure(err))
		return
	}
	keys, err := objects(svc, m.Bucket, m.Prefix)
	if err != nil {
		done(s3Failure(err))
		return
	}
	if len(keys) == 0 {
		done("S3NoSuchKey", "No objects found in bucket "+m.Bucket+" under the prefix '"+m.Prefix+"'")
		return
	}
	for _, k := range keys {
		o, err := svc.Get(m.Bucket, k)
		if err != nil {
			done(s3Failure(err))
			return
		}
		m.Size += len(o.Data)
		items, err := readItems(o.Data, m, t)
		if err != nil {
			done("ItemValidationError", err.Error())
			return
		}
		for _, it := range items {
			m.Processed++
			if err := checkItem(it); err == nil {
				err = t.fits(it)
				if err == nil {
					ch := &change{t: t, k: t.key(it), new: it}
					s.commit(ch)
					m.Imported++
					continue
				}
			}
			m.Errors++
		}
	}
	done("", "")
}

// readItems decodes one file of an import in the format and compression the caller named.
func readItems(data []byte, m *Import, t *Table) ([]Item, error) {
	r := io.Reader(bytes.NewReader(data))
	switch m.Compression {
	case "GZIP":
		zr, err := gzip.NewReader(r)
		if err != nil {
			return nil, fmt.Errorf("the file is not valid GZIP: %v", err)
		}
		r = zr
	case "ZSTD":
		return nil, fmt.Errorf("ZSTD files are not supported by pogi")
	}
	var items []Item
	if m.Format == "CSV" {
		return readCSV(r, m.Options, t)
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		if strings.TrimSpace(sc.Text()) == "" {
			continue
		}
		var line struct{ Item Item }
		if err := json.Unmarshal(sc.Bytes(), &line); err != nil || line.Item == nil {
			return nil, fmt.Errorf("a line is not an item in %s format", m.Format)
		}
		items = append(items, line.Item)
	}
	return items, sc.Err()
}

func readCSV(r io.Reader, opts map[string]any, t *Table) ([]Item, error) {
	cfg, _ := opts["Csv"].(map[string]any)
	cr := csv.NewReader(r)
	cr.Comma = ','
	if d, _ := cfg["Delimiter"].(string); d != "" {
		cr.Comma = rune(d[0])
	}
	cr.FieldsPerRecord = -1
	var header []string
	if hl, _ := cfg["HeaderList"].([]any); len(hl) > 0 {
		for _, h := range hl {
			header = append(header, fmt.Sprint(h))
		}
	}
	var items []Item
	for first := true; ; first = false {
		rec, err := cr.Read()
		if err == io.EOF {
			return items, nil
		}
		if err != nil {
			return nil, fmt.Errorf("the CSV file cannot be read: %v", err)
		}
		if first && header == nil {
			header = rec
			continue
		}
		it := Item{}
		for i := range rec {
			if i >= len(header) {
				break
			}
			val := &Value{S: &rec[i]}
			if t.attrType(header[i]) == "N" {
				val = &Value{N: &rec[i]}
			}
			it[header[i]] = val
		}
		items = append(items, it)
	}
}

func (s *Service) importArn(c *core.Ctx, arn string) (*Import, error) {
	if m := s.st.Imports[arn]; m != nil && m.Account == c.Account {
		return m, nil
	}
	return nil, core.Errorf(400, "ImportNotFoundException", "Import not found: Import with arn: %s doesn't exist", arn)
}

func (s *Service) describeImport(c *core.Ctx, in *struct{ ImportArn string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, err := s.importArn(c, in.ImportArn)
	if err != nil {
		return nil, err
	}
	return map[string]any{"ImportTableDescription": m.description(true)}, nil
}

func (s *Service) listImports(c *core.Ctx, in *struct {
	TableArn, NextToken string
	PageSize            int
}) (any, error) {
	from, err := listToken(in.NextToken)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var all []*Import
	for _, m := range s.st.Imports {
		if m.Account == c.Account && (in.TableArn == "" || m.TableArn == in.TableArn) {
			all = append(all, m)
		}
	}
	slices.SortFunc(all, func(a, b *Import) int { return cmp.Compare(a.Arn, b.Arn) })
	got, next := page(all, cmp.Or(in.PageSize, 25), from)
	sums := []map[string]any{}
	for _, m := range got {
		sums = append(sums, m.description(false))
	}
	out := map[string]any{"ImportSummaryList": sums}
	if next != "" {
		out["NextToken"] = next
	}
	return out, nil
}
