package ssm

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
	"go.yaml.in/yaml/v3"
)

// Document is a document with its versions, oldest first.
type Document struct {
	ID          string            `json:"id,omitempty"`
	DisplayName string            `json:"displayName,omitempty"`
	Name        string            `json:"name"`
	Account     string            `json:"account"`
	Region      string            `json:"region"`
	Type        string            `json:"type"`
	TargetType  string            `json:"targetType,omitempty"`
	Default     int               `json:"default"`
	Versions    []*DocVersion     `json:"versions"`
	Tags        map[string]string `json:"tags,omitempty"`
	Shared      []string          `json:"shared,omitempty"` // account ids it is shared with
	Requires    []DocRequire      `json:"requires,omitempty"`
	SharedVer   map[string]string `json:"sharedVer,omitempty"` // the version each account was given
	Owner       string            `json:"owner,omitempty"`     // "Amazon" for the built-in ones
}

// DocRequire is a document another document needs (CreateDocument's Requires).
type DocRequire struct {
	Name        string `json:"name"`
	Version     string `json:"version,omitempty"`
	RequireType string `json:"requireType,omitempty"`
	VersionName string `json:"versionName,omitempty"`
}

// DocVersion is one revision of a document.
type DocVersion struct {
	Version int       `json:"version"`
	Name    string    `json:"name,omitempty"` // VersionName
	Content string    `json:"content"`
	Format  string    `json:"format"`
	Created time.Time `json:"created"`
}

// docSpec is the part of a document's content that pogi reads.
type docSpec struct {
	SchemaVersion string `json:"schemaVersion"`
	Description   string `json:"description"`
	Parameters    map[string]struct {
		Type        string   `json:"type"`
		Description string   `json:"description"`
		Default     any      `json:"default"`
		Allowed     []string `json:"allowedValues"`
	} `json:"parameters"`
	MainSteps []stepDef `json:"mainSteps"`
	Outputs   []string  `json:"outputs"`
}

// stepDef is a step of a runbook, as its author wrote it.
type stepDef struct {
	Action         string         `json:"action"`
	Name           string         `json:"name"`
	Inputs         map[string]any `json:"inputs"`
	NextStep       string         `json:"nextStep"`
	IsEnd          bool           `json:"isEnd"`
	OnFailure      string         `json:"onFailure"`
	IsCritical     *bool          `json:"isCritical"`
	TimeoutSeconds any            `json:"timeoutSeconds"`
	Outputs        []struct {
		Name, Selector, Type string
	} `json:"outputs"`
}

var docTypes = []string{"Command", "Policy", "Automation", "Session", "Package", "ApplicationConfiguration", "ApplicationConfigurationSchema",
	"DeploymentStrategy", "ChangeCalendar", "Automation.ChangeTemplate", "ProblemAnalysis", "ProblemAnalysisTemplate", "CloudFormation",
	"ConformancePackTemplate", "QuickSetup"}

var docNameRe = regexp.MustCompile(`^[a-zA-Z0-9_\-.:/]{3,128}$`)

// parseDoc reads the content of a JSON or YAML document.
func parseDoc(content, format string) (*docSpec, error) {
	var spec docSpec
	switch format {
	case "JSON":
		if err := json.Unmarshal([]byte(content), &spec); err != nil {
			return nil, core.Errorf(400, "InvalidDocumentContent", "The content for the document is not valid: %v", err)
		}
	case "YAML":
		var v any
		if err := yaml.Unmarshal([]byte(content), &v); err != nil {
			return nil, core.Errorf(400, "InvalidDocumentContent", "The content for the document is not valid: %v", err)
		}
		b, err := json.Marshal(v)
		if err == nil {
			err = json.Unmarshal(b, &spec)
		}
		if err != nil {
			return nil, core.Errorf(400, "InvalidDocumentContent", "The content for the document is not valid: %v", err)
		}
	}
	return &spec, nil
}

// ---- the built-in documents ----

const shellDoc = `{"schemaVersion":"2.2","description":"Run a shell script or specify the commands to run.",
"parameters":{"commands":{"type":"StringList","description":"(Required) Specify a shell script or a command to run."},
"workingDirectory":{"type":"String","default":"","description":"(Optional) The path to the working directory on your instance."},
"executionTimeout":{"type":"String","default":"3600","description":"(Optional) The time in seconds for a command to complete before it is considered to have failed."}},
"mainSteps":[{"action":"aws:runShellScript","name":"runShellScript","inputs":{"timeoutSeconds":"{{ executionTimeout }}","runCommand":"{{ commands }}"}}]}`

const powershellDoc = `{"schemaVersion":"2.2","description":"Run a PowerShell script or specify the commands to run.",
"parameters":{"commands":{"type":"StringList","description":"(Required) Specify a shell script or a command to run."},
"workingDirectory":{"type":"String","default":"","description":"(Optional) The path to the working directory on your instance."},
"executionTimeout":{"type":"String","default":"3600","description":"(Optional) The time in seconds for a command to complete before it is considered to have failed."}},
"mainSteps":[{"action":"aws:runPowerShellScript","name":"runPowerShellScript","inputs":{"timeoutSeconds":"{{ executionTimeout }}","runCommand":"{{ commands }}"}}]}`

const patchBaselineDoc = `{"schemaVersion":"2.2","description":"Scan for or install the patches a patch baseline approves.",
"parameters":{"Operation":{"type":"String","allowedValues":["Scan","Install"],"description":"(Required) Scan or install patches."},
"RebootOption":{"type":"String","default":"RebootIfNeeded","allowedValues":["RebootIfNeeded","NoReboot"],"description":"(Optional) Reboot behavior after a patch Install operation."},
"SnapshotId":{"type":"String","default":"","description":"(Optional) The snapshot ID to use to retrieve a patch baseline snapshot."},
"InstallOverrideList":{"type":"String","default":"","description":"(Optional) An https URL or an Amazon S3 path-style URL to the list of patches to be installed."}},
"mainSteps":[{"action":"aws:runPatchBaseline","name":"PatchLinux","inputs":{"Operation":"{{ Operation }}"}}]}`

// builtinDocs are the AWS-owned documents that SendCommand most often names.
// ponytail: only the two script documents run; the others exist to be listed and read.
var builtinDocs = func() map[string]*Document {
	m := map[string]*Document{}
	for name, content := range map[string]string{"AWS-RunShellScript": shellDoc, "AWS-RunPowerShellScript": powershellDoc,
		"AWS-RunPatchBaseline":        patchBaselineDoc,
		"AWS-UpdateSSMAgent":          `{"schemaVersion":"2.0","description":"Update the SSM Agent.","mainSteps":[{"action":"aws:updateSsmAgent","name":"update","inputs":{}}]}`,
		"AWS-ConfigureAWSPackage":     `{"schemaVersion":"2.0","description":"Install or uninstall a Distributor package.","mainSteps":[{"action":"aws:configurePackage","name":"configure","inputs":{}}]}`,
		"AWS-GatherSoftwareInventory": `{"schemaVersion":"1.2","description":"Gather software inventory.","runtimeConfig":{"aws:softwareInventory":{"properties":[{}]}}}`} {
		m[name] = &Document{Name: name, Owner: "Amazon", Type: "Command", Default: 1,
			Versions: []*DocVersion{{Version: 1, Content: content, Format: "JSON", Created: publicDate}}}
	}
	return m
}()

// document finds a document of the caller or a built-in one. Lock held.
func (s *Service) document(c *core.Ctx, name string) *Document {
	if d := builtinDocs[name]; d != nil {
		return d
	}
	if i := strings.LastIndex(name, "/"); i >= 0 && strings.HasPrefix(name, "arn:") { // an ARN: .../document/<name>
		name = name[i+1:]
	}
	return s.st.Docs[key(c.Account, c.Region, name)]
}

func errNoDocument(name string) error {
	return core.Errorf(400, "InvalidDocument", "Document with name %s does not exist.", name)
}

// version picks a version by number, "$LATEST", "$DEFAULT" or VersionName; empty means the default.
func (d *Document) version(v, name string) *DocVersion {
	switch {
	case v == "" && name == "", v == "$DEFAULT":
		return d.Versions[d.index(d.Default)]
	case v == "$LATEST":
		return d.Versions[len(d.Versions)-1]
	}
	for _, x := range d.Versions {
		if v != "" && strconv.Itoa(x.Version) == v || v == "" && name == x.Name {
			return x
		}
	}
	return nil
}

func (d *Document) index(version int) int {
	if i := slices.IndexFunc(d.Versions, func(x *DocVersion) bool { return x.Version == version }); i >= 0 {
		return i
	}
	return 0
}

func (d *Document) owner() string {
	if d.Owner != "" {
		return d.Owner
	}
	return d.Account
}

type docParam struct {
	Name         string
	Type         string
	Description  string `json:",omitempty"`
	DefaultValue string `json:",omitempty"`
}

// docDesc is DocumentDescription.
type docDesc struct {
	DocumentId      string `json:",omitempty"`
	DisplayName     string `json:",omitempty"`
	Hash            string
	HashType        string
	Name            string
	Owner           string
	VersionName     string `json:",omitempty"`
	CreatedDate     core.Time
	Status          string
	DocumentVersion string
	Description     string `json:",omitempty"`
	Parameters      []docParam
	PlatformTypes   []string
	DocumentType    string
	SchemaVersion   string
	LatestVersion   string
	DefaultVersion  string
	DocumentFormat  string
	TargetType      string `json:",omitempty"`
	Tags            []tag
	Requires        []map[string]string `json:",omitempty"`
}

func platforms(spec *docSpec) []string {
	linux, windows := false, false
	all := []string{"Windows", "Linux", "MacOS"}
	for _, st := range spec.MainSteps {
		switch {
		case strings.HasSuffix(st.Action, "PowerShellScript"):
			windows = true
		case strings.HasSuffix(st.Action, "runShellScript"):
			linux = true
		default:
			return all
		}
	}
	switch {
	case linux && !windows:
		return []string{"Linux", "MacOS"}
	case windows && !linux:
		return []string{"Windows"}
	}
	return all
}

// platformsOf is the platforms a document runs on: none for the configuration documents, which no node runs.
func platformsOf(typ string, spec *docSpec) []string {
	if strings.HasPrefix(typ, "ApplicationConfiguration") {
		return []string{}
	}
	return platforms(spec)
}

// uuidOf is a UUID made from a name, so the same name always gives the same id.
func uuidOf(name string) string {
	h := sha256.Sum256([]byte(name))
	x := hex.EncodeToString(h[:16])
	return x[:8] + "-" + x[8:12] + "-" + x[12:16] + "-" + x[16:20] + "-" + x[20:32]
}

func (d *Document) describe(v *DocVersion) docDesc {
	spec, _ := parseDoc(v.Content, v.Format)
	if spec == nil {
		spec = &docSpec{}
	}
	sum := sha256.Sum256([]byte(v.Content))
	if d.ID == "" { // documents saved before ids existed get a stable one
		d.ID = uuidOf(d.Account + "/" + d.Region + "/" + d.Name)
	}
	out := docDesc{DocumentId: d.ID, DisplayName: d.DisplayName, Hash: hex.EncodeToString(sum[:]), HashType: "Sha256", Name: d.Name, Owner: d.owner(), VersionName: v.Name,
		CreatedDate: core.Time(v.Created), Status: "Active", DocumentVersion: strconv.Itoa(v.Version), Description: spec.Description,
		Parameters: []docParam{}, PlatformTypes: platformsOf(d.Type, spec), DocumentType: d.Type, SchemaVersion: spec.SchemaVersion,
		LatestVersion: strconv.Itoa(d.Versions[len(d.Versions)-1].Version), DefaultVersion: strconv.Itoa(d.Default),
		DocumentFormat: v.Format, TargetType: d.TargetType, Tags: []tag{}}
	for _, r := range d.Requires {
		m := map[string]string{"Name": r.Name}
		for k, v := range map[string]string{"Version": r.Version, "RequireType": r.RequireType, "VersionName": r.VersionName} {
			if v != "" {
				m[k] = v
			}
		}
		out.Requires = append(out.Requires, m)
	}
	for _, name := range core.SortedKeys(spec.Parameters) {
		p := spec.Parameters[name]
		def := ""
		switch x := p.Default.(type) {
		case nil:
		case string:
			def = x
		default:
			b, _ := json.Marshal(x)
			def = string(b)
		}
		out.Parameters = append(out.Parameters, docParam{name, p.Type, p.Description, def})
	}
	for _, k := range core.SortedKeys(d.Tags) {
		out.Tags = append(out.Tags, tag{k, d.Tags[k]})
	}
	return out
}

// checkContent validates the content of a document the way CreateDocument does.
func checkContent(typ, content, format string) error {
	if content == "" {
		return validation("1 validation error detected: Value at 'content' failed to satisfy constraint: Member must have length greater than or equal to 1")
	}
	spec, err := parseDoc(content, format)
	if err != nil {
		return err
	}
	if (typ == "Command" || typ == "Automation" || typ == "Session") && format != "TEXT" && spec.SchemaVersion == "" {
		return core.Errorf(400, "InvalidDocumentContent", "The content for the document is not valid: schemaVersion is required.")
	}
	if typ == "Automation" {
		for _, st := range spec.MainSteps {
			if st.Action == "aws:loop" {
				if err := checkLoop(st); err != nil {
					return err
				}
			}
			if n, err := strconv.Atoi(fmt.Sprint(st.Inputs["MaxIterations"])); st.Action == "aws:loop" && st.Inputs["MaxIterations"] != nil && (err != nil || n < 1 || n > 100) {
				return core.Errorf(400, "InvalidDocumentContent", "In step %s, the 'MaxIterations' input must be at least 1 and not greater than 100. Provided value was %v.", st.Name, st.Inputs["MaxIterations"])
			}
		}
	}
	return nil
}

func (s *Service) createDocument(c *core.Ctx, in *struct {
	Name, Content, DocumentType, DocumentFormat, TargetType, VersionName, DisplayName string
	Tags                                                                              []tag
	Requires                                                                          []DocRequire
}) (any, error) {
	typ, format := orDefault(in.DocumentType, "Command"), orDefault(in.DocumentFormat, "JSON")
	low := strings.ToLower(in.Name)
	switch {
	case !docNameRe.MatchString(in.Name) || strings.HasPrefix(low, "aws") || strings.HasPrefix(low, "amazon") || strings.HasPrefix(low, "amzn"):
		return nil, core.Errorf(400, "ValidationException", "Document name %s is invalid: use 3 to 128 letters, numbers and _ - . : /, and not a name that starts with aws, amazon or amzn.", in.Name)
	case !slices.Contains(docTypes, typ):
		return nil, validation("1 validation error detected: Value '%s' at 'documentType' failed to satisfy constraint: Member must satisfy enum value set: %v", typ, docTypes)
	case !slices.Contains([]string{"JSON", "YAML", "TEXT"}, format):
		return nil, validation("1 validation error detected: Value '%s' at 'documentFormat' failed to satisfy constraint: Member must satisfy enum value set: [YAML, TEXT, JSON]", format)
	}
	if err := checkContent(typ, in.Content, format); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	reqs, err := s.checkRequires(c, typ, in.Requires)
	if err != nil {
		return nil, err
	}
	k := key(c.Account, c.Region, in.Name)
	if s.st.Docs[k] != nil {
		return nil, core.Errorf(400, "DocumentAlreadyExists", "Document with same name %s already exists", in.Name)
	}
	d := &Document{ID: core.UUID(), DisplayName: in.DisplayName, Name: in.Name, Account: c.Account, Region: c.Region, Type: typ, TargetType: in.TargetType, Default: 1, Tags: map[string]string{}, Requires: reqs,
		Versions: []*DocVersion{{Version: 1, Name: in.VersionName, Content: in.Content, Format: format, Created: time.Now().UTC()}}}
	for _, t := range in.Tags {
		d.Tags[t.Key] = t.Value
	}
	s.st.Docs[k] = d
	desc := d.describe(d.Versions[0])
	desc.Status = "Creating" // the next read shows Active
	out := map[string]any{}
	b, _ := json.Marshal(desc)
	_ = json.Unmarshal(b, &out)
	if strings.HasPrefix(typ, "ApplicationConfiguration") || typ == "Automation" && strings.Contains(in.Content, "aws:loop") {
		out["CloudProviders"] = []string{"AWS"}
	}
	return map[string]any{"DocumentDescription": out}, nil
}

// checkRequires validates the documents a new document needs: each must exist (a name or a document ARN names it),
// and an ApplicationConfiguration document may not name a version by VersionName. The caller holds the lock.
func (s *Service) checkRequires(c *core.Ctx, typ string, in []DocRequire) ([]DocRequire, error) {
	var out []DocRequire
	for _, r := range in {
		if typ == "ApplicationConfiguration" && r.VersionName != "" {
			return nil, validation("VersionName under Requires is not supported for ApplicationConfiguration document.")
		}
		name := r.Name
		if i := strings.LastIndex(name, ":document/"); strings.HasPrefix(name, "arn:") && i >= 0 {
			name = name[i+len(":document/"):]
		}
		if s.document(c, name) == nil {
			return nil, validation("Document with name %s does not exist.", name)
		}
		r.Name = name
		out = append(out, r)
	}
	return out, nil
}

func orDefault(v, def string) string {
	if v == "" {
		return def
	}
	return v
}

// owned finds a document of the caller that they may change. Lock held.
func (s *Service) ownedDoc(c *core.Ctx, name string) (*Document, error) {
	d := s.document(c, name)
	switch {
	case d == nil:
		return nil, errNoDocument(name)
	case d.Owner == "Amazon":
		return nil, core.Errorf(400, "InvalidDocumentOperation", "You can't change the AWS-owned document %s.", name)
	}
	return d, nil
}

func (s *Service) updateDocument(c *core.Ctx, in *struct {
	Name, Content, DocumentVersion, DocumentFormat, TargetType, VersionName string
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.document(c, in.Name)
	if d == nil { // AWS gives no message here
		return nil, core.Errorf(400, "InvalidDocument", "")
	}
	d, err := s.ownedDoc(c, in.Name)
	if err != nil {
		return nil, err
	}
	latest := d.Versions[len(d.Versions)-1]
	format := orDefault(in.DocumentFormat, latest.Format)
	if !slices.Contains([]string{"JSON", "YAML", "TEXT"}, format) {
		return nil, validation("1 validation error detected: Value '%s' at 'documentFormat' failed to satisfy constraint: Member must satisfy enum value set: [YAML, TEXT, JSON]", format)
	}
	if err := checkContent(d.Type, in.Content, format); err != nil {
		return nil, err
	}
	switch {
	case in.DocumentVersion != "" && in.DocumentVersion != "$LATEST" && in.DocumentVersion != strconv.Itoa(latest.Version):
		return nil, core.Errorf(400, "InvalidDocumentVersion", "The document version is not valid or does not exist.")
	case in.Content == latest.Content && format == latest.Format:
		return nil, core.Errorf(400, "DuplicateDocumentContent", "The content of the association document matches another document. Change the content of the document and try again.")
	case in.VersionName != "" && slices.ContainsFunc(d.Versions, func(v *DocVersion) bool { return v.Name == in.VersionName }):
		return nil, core.Errorf(400, "DuplicateDocumentVersionName", "The specified version name is a duplicate.")
	case len(d.Versions) >= 1000:
		return nil, core.Errorf(400, "DocumentVersionLimitExceeded", "The document has too many versions. Delete one and try again.")
	}
	v := &DocVersion{Version: latest.Version + 1, Name: in.VersionName, Content: in.Content, Format: format, Created: time.Now().UTC()}
	d.Versions = append(d.Versions, v)
	if in.TargetType != "" {
		d.TargetType = in.TargetType
	}
	return map[string]any{"DocumentDescription": d.describe(v)}, nil
}

func (s *Service) updateDocumentDefaultVersion(c *core.Ctx, in *struct{ Name, DocumentVersion string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.ownedDoc(c, in.Name)
	if err != nil {
		return nil, err
	}
	v := d.version(in.DocumentVersion, "")
	if in.DocumentVersion == "" || v == nil {
		return nil, core.Errorf(400, "InvalidDocumentVersion", "Document with name %s with version %s does not exist.", d.Name, in.DocumentVersion)
	}
	d.Default = v.Version
	return map[string]any{"Description": map[string]any{"Name": d.Name, "DefaultVersion": strconv.Itoa(v.Version), "DefaultVersionName": v.Name}}, nil
}

// pick finds a document and one of its versions for the read operations. Lock held.
func (s *Service) pick(c *core.Ctx, name, version, versionName string) (*Document, *DocVersion, error) {
	d := s.document(c, name)
	if d == nil {
		return nil, nil, errNoDocument(name)
	}
	v := d.version(version, versionName)
	if v == nil {
		return nil, nil, core.Errorf(400, "InvalidDocument", "Document with name %s with version %s does not exist.", name, orDefault(version, versionName))
	}
	return d, v, nil
}

func (s *Service) describeDocument(c *core.Ctx, in *struct{ Name, DocumentVersion, VersionName string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, v, err := s.pick(c, in.Name, in.DocumentVersion, in.VersionName)
	if err != nil {
		return nil, err
	}
	out := map[string]any{}
	b, _ := json.Marshal(d.describe(v))
	json.Unmarshal(b, &out)
	out["Category"], out["CategoryEnum"] = []string{}, []string{}
	if d.TargetType == "" {
		out["CloudProviders"] = []string{"AWS"}
	}
	return map[string]any{"Document": out}, nil
}

func (s *Service) getDocument(c *core.Ctx, in *struct{ Name, DocumentVersion, VersionName, DocumentFormat string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, v, err := s.pick(c, in.Name, in.DocumentVersion, in.VersionName)
	if err != nil {
		if d := s.document(c, in.Name); d != nil {
			if n, e := strconv.Atoi(in.DocumentVersion); e == nil {
				return nil, core.Errorf(400, "InvalidDocumentVersion", "Document version: %d is invalid, latest version is %d", n, d.Versions[len(d.Versions)-1].Version)
			}
		}
		return nil, err
	}
	content, format := v.Content, v.Format
	if want := orDefault(in.DocumentFormat, "JSON"); want != format && (want == "JSON" || want == "YAML") {
		if conv, err := convertDoc(content, want); err == nil {
			content, format = conv, want
		}
	}
	out := map[string]any{"Name": d.Name, "CreatedDate": core.Time(v.Created), "DocumentVersion": strconv.Itoa(v.Version), "Status": "Active",
		"Content": content, "DocumentType": d.Type, "DocumentFormat": format, "AllowInvalidContent": false}
	if v.Name != "" {
		out["VersionName"] = v.Name
	}
	return out, nil
}

type docFilter struct {
	Key    string
	Values []string
}

func (s *Service) listDocuments(c *core.Ctx, in *struct {
	DocumentFilterList []struct{ Key, Value string }
	Filters            []docFilter
	MaxResults         int
	NextToken          string
}) (any, error) {
	filters := slices.Clone(in.Filters)
	for _, f := range in.DocumentFilterList { // the older filter list, keys Name, Owner, PlatformTypes and DocumentType
		filters = append(filters, docFilter{f.Key, []string{f.Value}})
	}
	tagFilters := 0
	for _, f := range filters {
		switch {
		case strings.HasPrefix(f.Key, "tag:"):
			tagFilters++
		case !slices.Contains([]string{"Name", "Owner", "PlatformTypes", "DocumentType", "TargetType", "TagKey"}, f.Key):
			return nil, validation("%s is not a known filter key.", f.Key)
		}
	}
	if tagFilters > 1 {
		return nil, validation("tag: should not be specified more than one time.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var all []*Document
	for _, d := range builtinDocs {
		all = append(all, d)
	}
	for _, d := range s.st.Docs {
		if d.Account == c.Account && d.Region == c.Region {
			all = append(all, d)
		}
	}
	for _, d := range s.st.Docs { // documents others shared with the caller
		if d.Account != c.Account && d.Region == c.Region && slices.Contains(d.Shared, c.Account) {
			all = append(all, d)
		}
	}
	slices.SortFunc(all, func(a, b *Document) int { return strings.Compare(a.Name, b.Name) })
	match := func(d *Document, f docFilter) bool {
		spec, _ := parseDoc(d.Versions[d.index(d.Default)].Content, d.Versions[d.index(d.Default)].Format)
		switch k := f.Key; {
		case k == "Name":
			return slices.Contains(f.Values, d.Name)
		case k == "Owner":
			return slices.ContainsFunc(f.Values, func(v string) bool {
				switch v {
				case "Self":
					return d.Owner == "" && d.Account == c.Account
				case "Amazon":
					return d.Owner == "Amazon"
				case "Private":
					return d.Owner == "" && slices.Contains(d.Shared, c.Account) || d.Owner == "" && d.Account == c.Account
				}
				return false
			})
		case k == "DocumentType":
			return slices.Contains(f.Values, d.Type)
		case k == "TargetType":
			return slices.Contains(f.Values, d.TargetType)
		case k == "PlatformTypes" && spec != nil:
			return slices.ContainsFunc(platforms(spec), func(p string) bool { return slices.Contains(f.Values, p) })
		case k == "TagKey":
			return slices.ContainsFunc(f.Values, func(v string) bool { _, ok := d.Tags[v]; return ok })
		case strings.HasPrefix(k, "tag:"):
			v, ok := d.Tags[strings.TrimPrefix(k, "tag:")]
			return ok && slices.Contains(f.Values, v)
		}
		return false
	}
	var list []*Document
	for _, d := range all {
		if !slices.ContainsFunc(filters, func(f docFilter) bool { return !match(d, f) }) {
			list = append(list, d)
		}
	}
	start, end, next, err := page(len(list), in.NextToken, in.MaxResults, 10)
	if err != nil {
		return nil, err
	}
	out := []map[string]any{}
	for _, d := range list[start:end] {
		v := d.Versions[d.index(d.Default)]
		desc := d.describe(v)
		m := map[string]any{"Name": d.Name, "CreatedDate": desc.CreatedDate, "Owner": desc.Owner, "PlatformTypes": desc.PlatformTypes, "CloudProviders": []string{"AWS"},
			"DocumentVersion": desc.DefaultVersion, "DocumentType": d.Type, "SchemaVersion": desc.SchemaVersion, "DocumentFormat": v.Format, "Tags": desc.Tags}
		if v.Name != "" {
			m["VersionName"] = v.Name
		}
		if d.TargetType != "" {
			m["TargetType"] = d.TargetType
		}
		if d.DisplayName != "" {
			m["DisplayName"] = d.DisplayName
		}
		out = append(out, m)
	}
	return map[string]any{"DocumentIdentifiers": out, "NextToken": next}, nil
}

func (s *Service) listDocumentVersions(c *core.Ctx, in *struct {
	Name       string
	MaxResults int
	NextToken  string
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.document(c, in.Name)
	if d == nil {
		return nil, errNoDocument(in.Name)
	}
	start, end, next, err := page(len(d.Versions), in.NextToken, in.MaxResults, 50)
	if err != nil {
		return nil, err
	}
	out := []map[string]any{}
	for _, v := range d.Versions[start:end] {
		m := map[string]any{"Name": d.Name, "DocumentVersion": strconv.Itoa(v.Version), "CreatedDate": core.Time(v.Created),
			"IsDefaultVersion": v.Version == d.Default, "DocumentFormat": v.Format, "Status": "Active"}
		if v.Name != "" {
			m["VersionName"] = v.Name
		}
		out = append(out, m)
	}
	return map[string]any{"DocumentVersions": out, "NextToken": next}, nil
}

func (s *Service) deleteDocument(c *core.Ctx, in *struct {
	Name, DocumentVersion, VersionName string
	Force                              bool
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.document(c, in.Name) == nil {
		return nil, core.Errorf(400, "InvalidDocument", "Document %s does not exist in your account", in.Name)
	}
	d, err := s.ownedDoc(c, in.Name)
	if err != nil {
		return nil, err
	}
	if in.DocumentVersion == "" && in.VersionName == "" {
		for _, a := range s.st.Assocs {
			if a.Name == d.Name && a.Account == d.Account && a.Region == d.Region && !in.Force {
				return nil, core.Errorf(400, "AssociatedInstances", "You must disassociate the document from all instances before you delete it.")
			}
		}
		delete(s.st.Docs, key(d.Account, d.Region, d.Name))
		return map[string]any{}, nil
	}
	v := d.version(in.DocumentVersion, in.VersionName)
	switch {
	case v == nil:
		return nil, core.Errorf(400, "InvalidDocumentVersion", "The document version is not valid or does not exist.")
	case v.Version == d.Default:
		return nil, core.Errorf(400, "InvalidDocumentOperation", "You can't delete the default version of a document. Make another version the default first.")
	}
	d.Versions = slices.DeleteFunc(d.Versions, func(x *DocVersion) bool { return x == v })
	return map[string]any{}, nil
}

func (s *Service) describeDocumentPermission(c *core.Ctx, in *struct{ Name, PermissionType string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.ownedDoc(c, in.Name)
	if err != nil {
		return nil, err
	}
	if in.PermissionType != "Share" {
		return nil, validation("1 validation error detected: Value '%s' at 'permissionType' failed to satisfy constraint: Member must satisfy enum value set: [Share]", in.PermissionType)
	}
	ids, info := []string{}, []map[string]any{}
	for _, a := range d.Shared {
		ids = append(ids, a)
		info = append(info, map[string]any{"AccountId": a, "SharedDocumentVersion": orDefault(d.SharedVer[a], "$DEFAULT")})
	}
	return map[string]any{"AccountIds": ids, "AccountSharingInfoList": info}, nil
}

var accountRe = regexp.MustCompile(`^(\d{12}|all)$`)

func (s *Service) modifyDocumentPermission(c *core.Ctx, in *struct {
	Name, PermissionType, SharedDocumentVersion string
	AccountIdsToAdd, AccountIdsToRemove         []string
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.ownedDoc(c, in.Name)
	if err != nil {
		return nil, err
	}
	if in.PermissionType != "Share" {
		return nil, validation("1 validation error detected: Value '%s' at 'permissionType' failed to satisfy constraint: Member must satisfy enum value set: [Share]", in.PermissionType)
	}
	for _, a := range in.AccountIdsToAdd {
		if !accountRe.MatchString(a) {
			return nil, core.Errorf(400, "InvalidPermissionType", "The account id %s is not valid.", a)
		}
	}
	for _, a := range in.AccountIdsToAdd {
		if !slices.Contains(d.Shared, a) {
			d.Shared = append(d.Shared, a)
		}
		if in.SharedDocumentVersion != "" {
			if d.SharedVer == nil {
				d.SharedVer = map[string]string{}
			}
			d.SharedVer[a] = in.SharedDocumentVersion
		}
	}
	d.Shared = slices.DeleteFunc(d.Shared, func(a string) bool { return slices.Contains(in.AccountIdsToRemove, a) })
	return map[string]any{}, nil
}

// ---- associations ----

type target struct {
	Key    string
	Values []string
}

// Association ties a document to targets. pogi keeps the latest version only.
type Association struct {
	ID                      string                `json:"id"`
	Account                 string                `json:"account"`
	Region                  string                `json:"region"`
	Name                    string                `json:"name"`
	DocumentVersion         string                `json:"documentVersion,omitempty"`
	InstanceID              string                `json:"instanceId,omitempty"`
	Targets                 []target              `json:"targets"`
	Parameters              map[string][]string   `json:"parameters,omitempty"`
	ScheduleExpression      string                `json:"scheduleExpression,omitempty"`
	AssociationName         string                `json:"associationName,omitempty"`
	ApplyOnlyAtCronInterval bool                  `json:"applyOnlyAtCronInterval,omitempty"`
	ScheduleOffset          int                   `json:"scheduleOffset,omitempty"`
	ComplianceSeverity      string                `json:"complianceSeverity,omitempty"`
	SyncCompliance          string                `json:"syncCompliance,omitempty"`
	MaxConcurrency          string                `json:"maxConcurrency,omitempty"`
	MaxErrors               string                `json:"maxErrors,omitempty"`
	OutputLocation          json.RawMessage       `json:"outputLocation,omitempty"`
	Version                 int                   `json:"version"`
	Created                 time.Time             `json:"created"`
	Updated                 time.Time             `json:"updated"`
	Status                  string                `json:"status"` // Pending, Success or Failed
	LastRun                 *time.Time            `json:"lastRun,omitempty"`
	Tags                    map[string]string     `json:"tags,omitempty"`
	Execs                   []*assocExec          `json:"execs,omitempty"`
	TargetLocations         []map[string]any      `json:"targetLocations,omitempty"`
	TargetMaps              []map[string][]string `json:"targetMaps,omitempty"`
	Hist                    []*Association        `json:"hist,omitempty"` // earlier versions, oldest first
}

type assocIn struct {
	Name, DocumentVersion, InstanceId, ScheduleExpression, AssociationName, ComplianceSeverity, SyncCompliance, MaxConcurrency, MaxErrors string
	Targets                                                                                                                               []target
	Parameters                                                                                                                            map[string][]string
	ApplyOnlyAtCronInterval                                                                                                               bool
	ScheduleOffset                                                                                                                        int
	OutputLocation                                                                                                                        json.RawMessage
	Tags                                                                                                                                  []tag
	TargetLocations                                                                                                                       []map[string]any
	TargetMaps                                                                                                                            []map[string][]string
}

// overview is the Overview of an association: Pending reads "Creating" until the first run ends.
func (a *Association) overview(fresh bool) map[string]any {
	switch {
	case fresh || a.Status == "Pending":
		return map[string]any{"Status": "Pending", "DetailedStatus": "Creating"}
	case a.Status == "Failed":
		return map[string]any{"Status": "Failed", "DetailedStatus": "Failed", "AssociationStatusAggregatedCount": map[string]int{"Failed": 1}}
	}
	return map[string]any{"Status": a.Status, "DetailedStatus": a.Status, "AssociationStatusAggregatedCount": map[string]int{}}
}

// out is AssociationDescription. fresh is the answer to Create and Update, which show the run as not yet done.
func (a *Association) out(fresh bool) map[string]any {
	m := map[string]any{"Name": a.Name, "AssociationVersion": strconv.Itoa(a.Version), "Date": core.Time(a.Created), "LastUpdateAssociationDate": core.Time(a.Updated),
		"Overview": a.overview(fresh), "DocumentVersion": orDefault(a.DocumentVersion, "$DEFAULT"),
		"AssociationId": a.ID, "Targets": orEmptyTargets(a.Targets), "ApplyOnlyAtCronInterval": a.ApplyOnlyAtCronInterval}
	if a.InstanceID != "" { // only an association with an instance id has a status of its own
		m["Status"] = map[string]any{"Date": core.Time(a.Updated), "Name": "Associated", "Message": "Associated with " + a.Name}
	}
	for k, v := range map[string]string{"InstanceId": a.InstanceID, "ScheduleExpression": a.ScheduleExpression,
		"AssociationName": a.AssociationName, "ComplianceSeverity": a.ComplianceSeverity, "SyncCompliance": a.SyncCompliance,
		"MaxConcurrency": a.MaxConcurrency, "MaxErrors": a.MaxErrors} {
		if v != "" {
			m[k] = v
		}
	}
	if a.ScheduleOffset > 0 {
		m["ScheduleOffset"] = a.ScheduleOffset
	}
	if len(a.Parameters) > 0 {
		m["Parameters"] = a.Parameters
	}
	if len(a.OutputLocation) > 0 {
		m["OutputLocation"] = a.OutputLocation
	}
	if len(a.TargetLocations) > 0 {
		m["TargetLocations"] = a.TargetLocations
	}
	if len(a.TargetMaps) > 0 {
		m["TargetMaps"] = a.TargetMaps
	}
	if a.LastRun != nil {
		m["LastExecutionDate"] = core.Time(*a.LastRun)
		if a.Status == "Success" {
			m["LastSuccessfulExecutionDate"] = core.Time(*a.LastRun)
		}
	}
	return m
}

func orEmptyTargets(t []target) []target {
	if t == nil {
		return []target{}
	}
	return t
}

func (s *Service) createAssociation(c *core.Ctx, in *assocIn) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, err := s.newAssociation(c, in)
	if err != nil {
		return nil, err
	}
	return map[string]any{"AssociationDescription": a.out(true)}, nil
}

// newAssociation makes and stores an association and starts its first run. Lock held.
func (s *Service) newAssociation(c *core.Ctx, in *assocIn) (*Association, error) {
	d := s.document(c, in.Name)
	if d != nil && d.Type == "Automation" && len(in.Targets) == 0 && in.InstanceId == "" { // AWS gives a runbook with no target a placeholder one
		in.Targets = []target{{"aws:NoOpAutomationTag", []string{"AWS-NoOpAutomationTarget-Value"}}}
	}
	switch {
	case d == nil:
		return nil, core.Errorf(400, "InvalidDocument", "Document does not exist: %s", in.Name)
	case in.InstanceId == "" && len(in.Targets) == 0:
		return nil, core.Errorf(400, "InvalidTarget", "The association must name an InstanceId or Targets.")
	case in.InstanceId != "" && len(in.Targets) > 0:
		return nil, validation("Use either InstanceId or Targets, not both.")
	case in.DocumentVersion != "" && in.DocumentVersion != "$LATEST" && in.DocumentVersion != "$DEFAULT" && d.version(in.DocumentVersion, "") == nil:
		return nil, core.Errorf(400, "InvalidDocumentVersion", "The document version is not valid or does not exist.")
	}
	if in.ScheduleOffset > 0 && !in.ApplyOnlyAtCronInterval {
		return nil, validation("ScheduleOffset is not supported for non ApplyOnlyAtCronInterval associations.")
	}
	a := &Association{ScheduleOffset: in.ScheduleOffset, ID: core.UUID(), Account: c.Account, Region: c.Region, Name: d.Name, DocumentVersion: in.DocumentVersion, InstanceID: in.InstanceId,
		Targets: in.Targets, Parameters: in.Parameters, ScheduleExpression: in.ScheduleExpression, AssociationName: in.AssociationName,
		ApplyOnlyAtCronInterval: in.ApplyOnlyAtCronInterval, ComplianceSeverity: in.ComplianceSeverity, SyncCompliance: in.SyncCompliance,
		MaxConcurrency: in.MaxConcurrency, MaxErrors: in.MaxErrors, OutputLocation: in.OutputLocation, Version: 1, TargetMaps: in.TargetMaps, TargetLocations: normLocations(in.TargetLocations),
		Created: time.Now().UTC(), Status: "Pending", Tags: map[string]string{}}
	a.Updated = a.Created
	for _, t := range in.Tags {
		a.Tags[t.Key] = t.Value
	}
	for _, o := range s.st.Assocs {
		if o.Account == c.Account && o.Region == c.Region && o.sameAs(a) {
			return nil, core.Errorf(400, "AssociationAlreadyExists", "The specified association already exists.")
		}
	}
	s.st.Assocs[key(c.Account, c.Region, a.ID)] = a
	if !a.ApplyOnlyAtCronInterval {
		s.applyAssociation(c, a, d)
	}
	return a, nil
}

// normLocations fills in the one flag that AWS always shows in a target location.
func normLocations(l []map[string]any) []map[string]any {
	for _, m := range l {
		if _, ok := m["IncludeChildOrganizationUnits"]; !ok {
			m["IncludeChildOrganizationUnits"] = false
		}
	}
	return l
}

// sameAs: an association with the same document, targets, parameters, schedule and name is a duplicate.
func (a *Association) sameAs(b *Association) bool {
	return a.Name == b.Name && a.InstanceID == b.InstanceID && a.ScheduleExpression == b.ScheduleExpression && a.AssociationName == b.AssociationName &&
		fmt.Sprint(a.Targets) == fmt.Sprint(b.Targets) && maps.EqualFunc(a.Parameters, b.Parameters, slices.Equal)
}

func (s *Service) assocOf(c *core.Ctx, id, name, instance string) (*Association, error) {
	if id != "" {
		if a := s.st.Assocs[key(c.Account, c.Region, id)]; a != nil {
			return a, nil
		}
	} else {
		for _, k := range core.SortedKeys(s.st.Assocs) {
			if a := s.st.Assocs[k]; a.Account == c.Account && a.Region == c.Region && a.Name == name && a.InstanceID == instance && instance != "" {
				return a, nil
			}
		}
	}
	return nil, core.Errorf(400, "AssociationDoesNotExist", "Association %s does not exist.", id)
}

var assocVersionRe = regexp.MustCompile(`^(\$LATEST|[1-9][0-9]*)$`)

func (s *Service) describeAssociation(c *core.Ctx, in *struct{ AssociationId, Name, InstanceId, AssociationVersion string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if in.AssociationVersion != "" && !assocVersionRe.MatchString(in.AssociationVersion) {
		return nil, validation("1 validation error detected: Value '%s' at 'associationVersion' failed to satisfy constraint: Member must satisfy regular expression pattern: ([$]LATEST)|([1-9][0-9]*)", in.AssociationVersion)
	}
	a, err := s.assocOf(c, in.AssociationId, in.Name, in.InstanceId)
	if err != nil {
		return nil, err
	}
	if v, err := strconv.Atoi(in.AssociationVersion); err == nil && v != a.Version {
		if v > a.Version {
			return nil, core.Errorf(400, "InvalidAssociationVersion", "Association version %d does not exist for association %s. Association version must be greater than 0 and less than or equal to the latest version. The latest version is %d.", v, a.ID, a.Version)
		}
		return map[string]any{"AssociationDescription": a.Hist[v-1].out(false)}, nil
	}
	return map[string]any{"AssociationDescription": a.out(false)}, nil
}

func (s *Service) listAssociations(c *core.Ctx, in *struct {
	AssociationFilterList []struct{ Key, Value string }
	MaxResults            int
	NextToken             string
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var list []*Association
	for _, k := range core.SortedKeys(s.st.Assocs) {
		a := s.st.Assocs[k]
		if a.Account != c.Account || a.Region != c.Region {
			continue
		}
		ok := true
		for _, f := range in.AssociationFilterList {
			switch f.Key {
			case "Name":
				ok = ok && a.Name == f.Value
			case "InstanceId":
				ok = ok && (a.InstanceID == f.Value || slices.ContainsFunc(a.Targets, func(t target) bool { return t.Key == "InstanceIds" && slices.Contains(t.Values, f.Value) }))
			case "AssociationId":
				ok = ok && a.ID == f.Value
			case "AssociationStatusName":
				ok = ok && a.Status == f.Value
			case "AssociationName":
				ok = ok && a.AssociationName == f.Value
			}
		}
		if ok {
			list = append(list, a)
		}
	}
	start, end, next, err := page(len(list), in.NextToken, in.MaxResults, 50)
	if err != nil {
		return nil, err
	}
	out := []map[string]any{}
	for _, a := range list[start:end] {
		m := map[string]any{"Name": a.Name, "AssociationId": a.ID, "AssociationVersion": strconv.Itoa(a.Version), "Targets": orEmptyTargets(a.Targets),
			"Overview": a.overview(false)}
		if a.LastRun != nil {
			m["LastExecutionDate"] = core.Time(*a.LastRun)
		}
		for k, v := range map[string]string{"DocumentVersion": a.DocumentVersion, "InstanceId": a.InstanceID, "ScheduleExpression": a.ScheduleExpression, "AssociationName": a.AssociationName} {
			if v != "" {
				m[k] = v
			}
		}
		out = append(out, m)
	}
	return map[string]any{"Associations": out, "NextToken": next}, nil
}

func (s *Service) updateAssociation(c *core.Ctx, in *struct {
	AssociationId string
	assocIn
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, err := s.assocOf(c, in.AssociationId, "", "")
	if err != nil {
		return nil, err
	}
	snap := *a // the version this update replaces
	snap.Execs, snap.Hist = nil, nil
	a.Hist = append(a.Hist, &snap)
	if in.TargetLocations != nil {
		a.TargetLocations = normLocations(in.TargetLocations)
	}
	if in.TargetMaps != nil {
		a.TargetMaps = in.TargetMaps
	}
	for _, f := range []struct {
		in string
		to *string
	}{{in.DocumentVersion, &a.DocumentVersion}, {in.ScheduleExpression, &a.ScheduleExpression}, {in.AssociationName, &a.AssociationName},
		{in.ComplianceSeverity, &a.ComplianceSeverity}, {in.SyncCompliance, &a.SyncCompliance}, {in.MaxConcurrency, &a.MaxConcurrency}, {in.MaxErrors, &a.MaxErrors}} {
		if f.in != "" {
			*f.to = f.in
		}
	}
	if in.Targets != nil {
		a.Targets = in.Targets
	}
	if in.Parameters != nil {
		a.Parameters = in.Parameters
	}
	if in.OutputLocation != nil {
		a.OutputLocation = in.OutputLocation
	}
	if in.Name != "" {
		if s.document(c, in.Name) == nil {
			return nil, errNoDocument(in.Name)
		}
		a.Name = in.Name
	}
	a.ApplyOnlyAtCronInterval = in.ApplyOnlyAtCronInterval
	a.Version++
	a.Updated = time.Now().UTC()
	return map[string]any{"AssociationDescription": a.out(true)}, nil
}

func (s *Service) deleteAssociation(c *core.Ctx, in *struct{ AssociationId, Name, InstanceId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, err := s.assocOf(c, in.AssociationId, in.Name, in.InstanceId)
	if err != nil {
		return nil, err
	}
	delete(s.st.Assocs, key(a.Account, a.Region, a.ID))
	return map[string]any{}, nil
}

// convertDoc turns document text from one format to the other, as GetDocument does when the format asked for
// is not the one the document was made in. The YAML it writes is AWS's style: a "---" line, quoted strings
// and sequences that are not indented under their key.
func convertDoc(content, to string) (string, error) {
	var n yaml.Node
	if err := yaml.Unmarshal([]byte(content), &n); err != nil {
		return "", err
	}
	if to == "JSON" {
		var v any
		if err := n.Decode(&v); err != nil {
			return "", err
		}
		b, err := json.MarshalIndent(v, "", "  ")
		return string(b), err
	}
	var sb strings.Builder
	sb.WriteString("---\n")
	if len(n.Content) > 0 {
		writeYAML(&sb, n.Content[0], 0, false)
	}
	return sb.String(), nil
}

// writeYAML writes a node. inSeq means the first line of a mapping starts after a "- ".
func writeYAML(sb *strings.Builder, n *yaml.Node, indent int, inSeq bool) {
	pad := strings.Repeat(" ", indent)
	switch n.Kind {
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			if i > 0 || !inSeq {
				sb.WriteString(pad)
			}
			sb.WriteString(n.Content[i].Value + ":")
			v := n.Content[i+1]
			if (v.Kind == yaml.MappingNode || v.Kind == yaml.SequenceNode) && len(v.Content) > 0 {
				sb.WriteString("\n")
				writeYAML(sb, v, indent+map[bool]int{true: 0, false: 2}[v.Kind == yaml.SequenceNode], false)
				continue
			}
			sb.WriteString(" " + yamlScalar(v) + "\n")
		}
	case yaml.SequenceNode:
		for _, it := range n.Content {
			sb.WriteString(pad + "- ")
			if it.Kind == yaml.MappingNode && len(it.Content) > 0 {
				writeYAML(sb, it, indent+2, true)
			} else if it.Kind == yaml.SequenceNode && len(it.Content) > 0 {
				sb.WriteString("\n")
				writeYAML(sb, it, indent+2, false)
			} else {
				sb.WriteString(yamlScalar(it) + "\n")
			}
		}
	}
}

func yamlScalar(n *yaml.Node) string {
	switch {
	case n.Kind == yaml.MappingNode:
		return "{}"
	case n.Kind == yaml.SequenceNode:
		return "[]"
	case n.Tag == "!!str":
		b, _ := json.Marshal(n.Value)
		return string(b)
	}
	return n.Value
}

// checkLoop refuses an aws:loop step whose inputs do not fit one of its two forms: LoopCondition with
// MaxIterations, or Iterators.
func checkLoop(st stepDef) error {
	_, cond := st.Inputs["LoopCondition"]
	_, iters := st.Inputs["Iterators"]
	_, dtype := st.Inputs["IteratorDataType"]
	_, max := st.Inputs["MaxIterations"]
	switch {
	case cond && (iters || dtype):
		return core.Errorf(400, "InvalidDocumentContent", "In step %s, inputs LoopCondition and {Iterators, IteratorDataType} must not be provided together.", st.Name)
	case !(cond && max) && !iters:
		names := core.SortedKeys(st.Inputs)
		return core.Errorf(400, "InvalidDocumentContent", "In step %s, missing required input names. Required={LoopCondition, MaxIterations} or Iterators, Provided =[ [%s] ].", st.Name, strings.Join(names, ", "))
	}
	return nil
}
