package iot

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"maps"
	"net/http"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// Doc is a simple IoT resource kept as the JSON fields it was sent (audit settings, authorizers, mitigation actions
// and the like). The handlers in this file and in docs2.go add what AWS adds (ARN, id, dates) and check what AWS
// checks, then answer with the fields AWS answers with.
type Doc struct {
	Name     string         `json:"name"`
	Arn      string         `json:"arn"`
	Id       string         `json:"id"`
	Created  core.Time      `json:"created"`
	Modified core.Time      `json:"modified"`
	Version  int64          `json:"version"`
	F        map[string]any `json:"f"`
}

type obj = map[string]any

type op struct {
	name string
	fn   func(*core.Ctx, *http.Request) (any, error)
}

func dkey(c *core.Ctx, kind, name string) string { return kind + "/" + key(c, name) }

// doc finds a resource; lock held.
func (s *Service) doc(c *core.Ctx, kind, name string) *Doc { return s.st.Docs[dkey(c, kind, name)] }

// docs lists the resources of a kind of the caller, by name; lock held.
func (s *Service) docs(c *core.Ctx, kind string) []*Doc {
	var all []*Doc
	for k, d := range s.st.Docs {
		if strings.HasPrefix(k, kind+"/"+key(c, "")) {
			all = append(all, d)
		}
	}
	slices.SortFunc(all, func(a, b *Doc) int { return strings.Compare(a.Name, b.Name) })
	return all
}

// newDoc stores a new resource; lock held. arnKind is the resource part of its ARN ("authorizer").
func (s *Service) newDoc(c *core.Ctx, kind, arnKind, name string, f obj) *Doc {
	now := core.Time(time.Now())
	if f == nil {
		f = obj{}
	}
	d := &Doc{Name: name, Arn: c.ARN("iot", arnKind+"/"+name), Id: core.UUID(), Created: now, Modified: now, Version: 1, F: f}
	s.st.Docs[dkey(c, kind, name)] = d
	return d
}

func (s *Service) drop(c *core.Ctx, kind, name string) {
	if d := s.doc(c, kind, name); d != nil {
		delete(s.st.Docs, dkey(c, kind, name))
		delete(s.st.Tags, d.Arn)
	}
}

// fields reads the JSON body of a request as an object.
func fields(r *http.Request) (obj, error) {
	f := obj{}
	return f, decode(r, &f)
}

func str(m obj, k string) string { s, _ := m[k].(string); return s }

// sub is the members of m named in keys that are set.
func sub(m obj, keys ...string) obj {
	out := obj{}
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			out[k] = v
		}
	}
	return out
}

func validation(format string, a ...any) error {
	return invalid("1 validation error detected: "+format, a...)
}

// same reports whether two JSON values mean the same.
func same(a, b any) bool { return reflect.DeepEqual(a, b) }

// hexId is a 32-digit hex id, the form of an action id or an audit task id.
func hexId() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// idChecked checks a task id the way AWS's validation does, before the lookup.
var idRe = regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)

func checkTaskId(id string) error {
	switch {
	case len(id) > 128:
		return validation("Value '%s' at 'taskId' failed to satisfy constraint: Member must have length less than or equal to 128", id)
	case !idRe.MatchString(id):
		return validation("Value '%s' at 'taskId' failed to satisfy constraint: Member must satisfy regular expression pattern: [a-zA-Z0-9_-]+", id)
	}
	return nil
}

// ---- the routes of this file ----

func (s *Service) docRoutes() map[string]op {
	return map[string]op{
		"GET /audit/configuration":                       {"DescribeAccountAuditConfiguration", s.describeAuditConfig},
		"PATCH /audit/configuration":                     {"UpdateAccountAuditConfiguration", s.updateAuditConfig},
		"DELETE /audit/configuration":                    {"DeleteAccountAuditConfiguration", s.deleteAuditConfig},
		"POST /audit/scheduledaudits/{name}":             {"CreateScheduledAudit", s.createScheduledAudit},
		"GET /audit/scheduledaudits/{name}":              {"DescribeScheduledAudit", s.describeScheduledAudit},
		"PATCH /audit/scheduledaudits/{name}":            {"UpdateScheduledAudit", s.updateScheduledAudit},
		"DELETE /audit/scheduledaudits/{name}":           {"DeleteScheduledAudit", s.deleteScheduledAudit},
		"GET /audit/scheduledaudits":                     {"ListScheduledAudits", s.listScheduledAudits},
		"POST /audit/tasks":                              {"StartOnDemandAuditTask", s.startAuditTask},
		"GET /audit/tasks/{id}":                          {"DescribeAuditTask", s.describeAuditTask},
		"PUT /audit/tasks/{id}/cancel":                   {"CancelAuditTask", s.cancelAuditTask},
		"GET /audit/tasks":                               {"ListAuditTasks", s.listAuditTasks},
		"POST /audit/findings":                           {"ListAuditFindings", s.listAuditFindings},
		"GET /audit/findings/{id}":                       {"DescribeAuditFinding", s.describeAuditFinding},
		"GET /audit/relatedResources":                    {"ListRelatedResourcesForAuditFinding", s.relatedResources},
		"POST /audit/suppressions/create":                {"CreateAuditSuppression", s.createSuppression},
		"POST /audit/suppressions/describe":              {"DescribeAuditSuppression", s.describeSuppression},
		"PATCH /audit/suppressions/update":               {"UpdateAuditSuppression", s.updateSuppression},
		"POST /audit/suppressions/delete":                {"DeleteAuditSuppression", s.deleteSuppression},
		"POST /audit/suppressions/list":                  {"ListAuditSuppressions", s.listSuppressions},
		"POST /mitigationactions/actions/{name}":         {"CreateMitigationAction", s.createMitigation},
		"GET /mitigationactions/actions/{name}":          {"DescribeMitigationAction", s.describeMitigation},
		"PATCH /mitigationactions/actions/{name}":        {"UpdateMitigationAction", s.updateMitigation},
		"DELETE /mitigationactions/actions/{name}":       {"DeleteMitigationAction", s.deleteMitigation},
		"GET /mitigationactions/actions":                 {"ListMitigationActions", s.listMitigations},
		"POST /audit/mitigationactions/tasks/{id}":       {"StartAuditMitigationActionsTask", s.startMitigationTask},
		"GET /audit/mitigationactions/tasks/{id}":        {"DescribeAuditMitigationActionsTask", s.describeMitigationTask},
		"PUT /audit/mitigationactions/tasks/{id}/cancel": {"CancelAuditMitigationActionsTask", s.cancelMitigationTask},
		"GET /audit/mitigationactions/tasks":             {"ListAuditMitigationActionsTasks", s.listMitigationTasks},
		"GET /audit/mitigationactions/executions":        {"ListAuditMitigationActionsExecutions", s.listMitigationExecutions},
		"POST /authorizer/{name}":                        {"CreateAuthorizer", s.createAuthorizer},
		"GET /authorizer/{name}":                         {"DescribeAuthorizer", s.describeAuthorizer},
		"PUT /authorizer/{name}":                         {"UpdateAuthorizer", s.updateAuthorizer},
		"DELETE /authorizer/{name}":                      {"DeleteAuthorizer", s.deleteAuthorizer},
		"GET /authorizers":                               {"ListAuthorizers", s.listAuthorizers},
		"POST /default-authorizer":                       {"SetDefaultAuthorizer", s.setDefaultAuthorizer},
		"GET /default-authorizer":                        {"DescribeDefaultAuthorizer", s.describeDefaultAuthorizer},
		"DELETE /default-authorizer":                     {"ClearDefaultAuthorizer", s.clearDefaultAuthorizer},
		"POST /authorizer/{name}/test":                   {"TestInvokeAuthorizer", s.testInvokeAuthorizer},
	}
}

// ---- account audit configuration ----

var auditChecks = strings.Fields(`AUTHENTICATED_COGNITO_ROLE_OVERLY_PERMISSIVE_CHECK CA_CERTIFICATE_EXPIRING_CHECK
	CA_CERTIFICATE_KEY_QUALITY_CHECK CONFLICTING_CLIENT_IDS_CHECK DEVICE_CERTIFICATE_AGE_CHECK DEVICE_CERTIFICATE_EXPIRING_CHECK
	DEVICE_CERTIFICATE_KEY_QUALITY_CHECK DEVICE_CERTIFICATE_SHARED_CHECK INTERMEDIATE_CA_REVOKED_FOR_ACTIVE_DEVICE_CERTIFICATES_CHECK
	IOT_POLICY_OVERLY_PERMISSIVE_CHECK IOT_POLICY_POTENTIAL_MISCONFIGURATION_CHECK IOT_ROLE_ALIAS_ALLOWS_ACCESS_TO_UNUSED_SERVICES_CHECK
	IOT_ROLE_ALIAS_OVERLY_PERMISSIVE_CHECK LOGGING_DISABLED_CHECK REVOKED_CA_CERTIFICATE_STILL_ACTIVE_CHECK
	REVOKED_DEVICE_CERTIFICATE_STILL_ACTIVE_CHECK UNAUTHENTICATED_COGNITO_ROLE_OVERLY_PERMISSIVE_CHECK`)

const auditCfg = "account"

func (s *Service) describeAuditConfig(c *core.Ctx, r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	checks := obj{}
	for _, n := range auditChecks {
		checks[n] = obj{"enabled": false}
	}
	out := obj{"auditCheckConfigurations": checks}
	if d := s.doc(c, "auditcfg", auditCfg); d != nil {
		maps.Copy(checks, d.F["checks"].(obj))
		maps.Copy(out, sub(d.F, "roleArn", "auditNotificationTargetConfigurations"))
	}
	return out, nil
}

func (s *Service) updateAuditConfig(c *core.Ctx, r *http.Request) (any, error) {
	in, err := fields(r)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.doc(c, "auditcfg", auditCfg)
	if d == nil {
		if str(in, "roleArn") == "" {
			return nil, invalid("Missing required configuration argument: RoleArn.")
		}
		d = s.newDoc(c, "auditcfg", "auditcfg", auditCfg, obj{"checks": obj{}})
	}
	maps.Copy(d.F, sub(in, "roleArn", "auditNotificationTargetConfigurations"))
	// a value that is not an object (an unfilled template in a teardown) changes nothing
	if m, ok := in["auditCheckConfigurations"].(obj); ok {
		checks := d.F["checks"].(obj)
		for n, v := range m {
			if !slices.Contains(auditChecks, n) {
				return nil, invalid("Invalid audit check name: %s", n)
			}
			e, _ := v.(obj)
			cfg := obj{"enabled": e["enabled"] == true}
			if e["configuration"] != nil {
				cfg["configuration"] = e["configuration"]
			} else if n == "DEVICE_CERTIFICATE_EXPIRING_CHECK" && e["enabled"] == true {
				cfg["configuration"] = obj{"CERT_EXPIRATION_THRESHOLD_IN_DAYS": "30"}
			}
			checks[n] = cfg
		}
	}
	return nil, nil
}

func (s *Service) deleteAuditConfig(c *core.Ctx, r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.drop(c, "auditcfg", auditCfg)
	if r.URL.Query().Get("deleteScheduledAudits") == "true" {
		for _, d := range s.docs(c, "saudit") {
			s.drop(c, "saudit", d.Name)
		}
	}
	return nil, nil
}

// needAuditConfig fails as AWS does when the account audit configuration was never set; lock held.
func (s *Service) needAuditConfig(c *core.Ctx) error {
	if s.doc(c, "auditcfg", auditCfg) == nil {
		return invalid("Account Audit Configuration for your account have not been set up yet")
	}
	return nil
}

// ---- scheduled audits ----

var dayOfMonthRe = regexp.MustCompile(`^([1-9]|[12][0-9]|3[01])$|^LAST$`)

func (s *Service) createScheduledAudit(c *core.Ctx, r *http.Request) (any, error) {
	in, err := fields(r)
	if err != nil {
		return nil, err
	}
	name := r.PathValue("name")
	if v := str(in, "dayOfMonth"); v != "" && !dayOfMonthRe.MatchString(v) {
		return nil, validation("Value '%s' at 'dayOfMonth' failed to satisfy constraint: Member must satisfy regular expression pattern: ^([1-9]|[12][0-9]|3[01])$|^LAST$", v)
	}
	if f := str(in, "frequency"); !slices.Contains([]string{"DAILY", "WEEKLY", "BIWEEKLY", "MONTHLY"}, f) {
		return nil, validation("Value '%s' at 'frequency' failed to satisfy constraint: Member must satisfy enum value set: [DAILY, WEEKLY, BIWEEKLY, MONTHLY]", f)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.needAuditConfig(c); err != nil {
		return nil, err
	}
	f := sub(in, "frequency", "dayOfMonth", "dayOfWeek", "targetCheckNames")
	if d := s.doc(c, "saudit", name); d != nil {
		if !same(d.F, f) {
			return nil, exists("Resource already exists for account with different attributes, %s", d.Arn)
		}
		return obj{"scheduledAuditArn": d.Arn}, nil
	}
	d := s.newDoc(c, "saudit", "scheduledaudit", name, f)
	s.tag(d.Arn, tagsOf(in))
	return obj{"scheduledAuditArn": d.Arn}, nil
}

// tagsOf reads the "tags" member of a request.
func tagsOf(in obj) []tag {
	var out []tag
	b, _ := json.Marshal(in["tags"])
	_ = json.Unmarshal(b, &out)
	return out
}

func (s *Service) scheduledAudit(c *core.Ctx, name string) (*Doc, error) {
	if d := s.doc(c, "saudit", name); d != nil {
		return d, nil
	}
	return nil, notFound("Resource scheduledAuditName=%s was not found", name)
}

func (s *Service) describeScheduledAudit(c *core.Ctx, r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.scheduledAudit(c, r.PathValue("name"))
	if err != nil {
		return nil, err
	}
	out := sub(d.F, "frequency", "dayOfMonth", "dayOfWeek", "targetCheckNames")
	out["scheduledAuditArn"], out["scheduledAuditName"] = d.Arn, d.Name
	return out, nil
}

func (s *Service) updateScheduledAudit(c *core.Ctx, r *http.Request) (any, error) {
	in, err := fields(r)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.scheduledAudit(c, r.PathValue("name"))
	if err != nil {
		return nil, err
	}
	f := maps.Clone(d.F)
	maps.Copy(f, sub(in, "frequency", "dayOfMonth", "dayOfWeek", "targetCheckNames"))
	nd := *d
	nd.F, nd.Modified = f, core.Time(time.Now())
	s.st.Docs[dkey(c, "saudit", d.Name)] = &nd
	return obj{"scheduledAuditArn": d.Arn}, nil
}

func (s *Service) deleteScheduledAudit(c *core.Ctx, r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.scheduledAudit(c, r.PathValue("name"))
	if err != nil {
		return nil, err
	}
	s.drop(c, "saudit", d.Name)
	return nil, nil
}

func (s *Service) listScheduledAudits(c *core.Ctx, r *http.Request) (any, error) {
	q := r.URL.Query()
	s.mu.Lock()
	var all []obj
	for _, d := range s.docs(c, "saudit") {
		o := sub(d.F, "frequency", "dayOfMonth", "dayOfWeek")
		o["scheduledAuditArn"], o["scheduledAuditName"] = d.Arn, d.Name
		all = append(all, o)
	}
	s.mu.Unlock()
	items, next, err := pageAt(all, q.Get("nextToken"), q.Get("maxResults"))
	if err != nil {
		return nil, err
	}
	return obj{"scheduledAudits": items, "nextToken": next}, nil
}

// ---- audit tasks and findings ----
// ponytail: an audit task never runs: it stays IN_PROGRESS until it is canceled, and there are no findings.

func (s *Service) startAuditTask(c *core.Ctx, r *http.Request) (any, error) {
	in, err := fields(r)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.needAuditConfig(c); err != nil {
		return nil, err
	}
	checks, _ := in["targetCheckNames"].([]any)
	if len(checks) == 0 {
		return nil, validation("Value at 'targetCheckNames' failed to satisfy constraint: Member must not be null")
	}
	id := hexId()
	d := s.newDoc(c, "atask", "audittask", id, obj{"checks": checks, "status": "IN_PROGRESS"})
	d.F["scheduled"] = nil
	return obj{"taskId": id}, nil
}

func (s *Service) auditTask(c *core.Ctx, id string) (*Doc, error) {
	if d := s.doc(c, "atask", id); d != nil {
		return d, nil
	}
	return nil, notFound("Audit task with TaskId=%s was not found", id)
}

func (s *Service) describeAuditTask(c *core.Ctx, r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.auditTask(c, r.PathValue("id"))
	if err != nil {
		return nil, err
	}
	status := d.F["status"].(string)
	run, stats := status, obj{"canceledChecks": 0, "compliantChecks": 0, "failedChecks": 0, "inProgressChecks": 0, "nonCompliantChecks": 0, "waitingForDataCollectionChecks": 0}
	n := len(d.F["checks"].([]any))
	stats["totalChecks"] = n
	if status == "CANCELED" {
		stats["canceledChecks"] = n
	} else {
		stats["inProgressChecks"] = n
	}
	details := obj{}
	for _, ch := range d.F["checks"].([]any) {
		details[ch.(string)] = obj{"checkRunStatus": run, "nonCompliantResourcesCount": 0, "suppressedNonCompliantResourcesCount": 0, "totalResourcesCount": 0}
	}
	return obj{"taskStatus": status, "taskType": "ON_DEMAND_AUDIT_TASK", "taskStartTime": d.Created, "taskStatistics": stats, "auditDetails": details}, nil
}

func (s *Service) cancelAuditTask(c *core.Ctx, r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.auditTask(c, r.PathValue("id"))
	if err != nil {
		return nil, err
	}
	if d.F["status"] != "IN_PROGRESS" {
		return nil, invalid("Audit task %s cannot be canceled in status %s", d.Name, d.F["status"])
	}
	d.F["status"] = "CANCELED"
	return nil, nil
}

func (s *Service) listAuditTasks(c *core.Ctx, r *http.Request) (any, error) {
	q := r.URL.Query()
	s.mu.Lock()
	var all []obj
	for _, d := range s.docs(c, "atask") {
		all = append(all, obj{"taskId": d.Name, "taskStatus": d.F["status"], "taskType": "ON_DEMAND_AUDIT_TASK"})
	}
	s.mu.Unlock()
	items, next, err := pageAt(all, q.Get("nextToken"), q.Get("maxResults"))
	if err != nil {
		return nil, err
	}
	return obj{"tasks": items, "nextToken": next}, nil
}

func (s *Service) listAuditFindings(c *core.Ctx, r *http.Request) (any, error) {
	return obj{"findings": []obj{}, "nextToken": nil}, nil
}

func (s *Service) describeAuditFinding(c *core.Ctx, r *http.Request) (any, error) {
	return nil, notFound("Audit finding with Id=%s was not found", r.PathValue("id"))
}

func (s *Service) relatedResources(c *core.Ctx, r *http.Request) (any, error) {
	return nil, notFound("Audit finding with Id=%s was not found", r.URL.Query().Get("findingId"))
}

// ---- audit suppressions ----

func suppressionName(f obj) string {
	b, _ := json.Marshal(f["resourceIdentifier"]) // map keys are sorted
	return str(f, "checkName") + "|" + string(b)
}

func (s *Service) createSuppression(c *core.Ctx, r *http.Request) (any, error) {
	in, err := fields(r)
	if err != nil {
		return nil, err
	}
	_, hasDate := in["expirationDate"]
	if indef := in["suppressIndefinitely"] == true; indef == hasDate {
		return nil, invalid("Definition for suppression's expiration in request is invalid. Either set isSuppressIndefinitely flag to true or provide a valid expiration date but not both.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	name := suppressionName(in)
	if s.doc(c, "asupp", name) != nil {
		b, _ := json.Marshal(in["resourceIdentifier"])
		return nil, exists("Audit Suppression with checkName=%s and ResourceIdentifier=%s already exists", str(in, "checkName"), b)
	}
	s.newDoc(c, "asupp", "auditsuppression", name, sub(in, "checkName", "resourceIdentifier", "description", "expirationDate", "suppressIndefinitely"))
	return nil, nil
}

func (s *Service) suppression(c *core.Ctx, in obj) (*Doc, error) {
	if d := s.doc(c, "asupp", suppressionName(in)); d != nil {
		return d, nil
	}
	b, _ := json.Marshal(in["resourceIdentifier"])
	return nil, notFound("Audit Suppression with checkName=%s and ResourceIdentifier=%s was not found", str(in, "checkName"), b)
}

func (s *Service) describeSuppression(c *core.Ctx, r *http.Request) (any, error) {
	in, err := fields(r)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.suppression(c, in)
	if err != nil {
		return nil, err
	}
	return d.F, nil
}

func (s *Service) updateSuppression(c *core.Ctx, r *http.Request) (any, error) {
	in, err := fields(r)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.suppression(c, in)
	if err != nil {
		return nil, err
	}
	maps.Copy(d.F, sub(in, "description", "expirationDate", "suppressIndefinitely"))
	return nil, nil
}

func (s *Service) deleteSuppression(c *core.Ctx, r *http.Request) (any, error) {
	in, err := fields(r)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.suppression(c, in)
	if err != nil {
		return nil, err
	}
	s.drop(c, "asupp", d.Name)
	return nil, nil
}

func (s *Service) listSuppressions(c *core.Ctx, r *http.Request) (any, error) {
	in, err := fields(r)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	all := []obj{}
	for _, d := range s.docs(c, "asupp") {
		if n := str(in, "checkName"); n == "" || n == d.F["checkName"] {
			all = append(all, d.F)
		}
	}
	s.mu.Unlock()
	items, next, err := pageAt(all, str(in, "nextToken"), "")
	if err != nil {
		return nil, err
	}
	return obj{"suppressions": items, "nextToken": next}, nil
}

// ---- mitigation actions ----

var actionTypes = map[string]string{
	"addThingsToThingGroupParams": "ADD_THINGS_TO_THING_GROUP", "enableIoTLoggingParams": "ENABLE_IOT_LOGGING",
	"publishFindingToSnsParams": "PUBLISH_FINDING_TO_SNS", "replaceDefaultPolicyVersionParams": "REPLACE_DEFAULT_POLICY_VERSION",
	"updateCACertificateParams": "UPDATE_CA_CERTIFICATE", "updateDeviceCertificateParams": "UPDATE_DEVICE_CERTIFICATE",
}

// mitigationFields checks the roleArn and actionParams of a mitigation action and returns what is kept.
func mitigationFields(in obj) (obj, error) {
	if _, _, _, _, ok := core.ParseARN(str(in, "roleArn")); !ok {
		return nil, invalid("Invalid Role ARN:: %s", str(in, "roleArn"))
	}
	p, _ := in["actionParams"].(obj)
	if len(p) != 1 {
		return nil, invalid("Expected only one action parameter to be set")
	}
	return sub(in, "roleArn", "actionParams"), nil
}

func (s *Service) createMitigation(c *core.Ctx, r *http.Request) (any, error) {
	in, err := fields(r)
	if err != nil {
		return nil, err
	}
	f, err := mitigationFields(in)
	if err != nil {
		return nil, err
	}
	name := r.PathValue("name")
	s.mu.Lock()
	defer s.mu.Unlock()
	if d := s.doc(c, "mact", name); d != nil {
		if !same(d.F, f) {
			return nil, exists("Resource already exists for account with different attributes, %s", d.Arn)
		}
		return obj{"actionArn": d.Arn, "actionId": d.Id}, nil
	}
	d := s.newDoc(c, "mact", "mitigationaction", name, f)
	d.Id = hexId()
	s.tag(d.Arn, tagsOf(in))
	return obj{"actionArn": d.Arn, "actionId": d.Id}, nil
}

func (s *Service) describeMitigation(c *core.Ctx, r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.doc(c, "mact", r.PathValue("name"))
	if d == nil {
		return nil, notFound("No action with name %s is found", r.PathValue("name"))
	}
	var t string
	for k := range d.F["actionParams"].(obj) {
		t = actionTypes[k]
	}
	return obj{"actionName": d.Name, "actionType": t, "actionArn": d.Arn, "actionId": d.Id, "roleArn": d.F["roleArn"], "actionParams": d.F["actionParams"],
		"creationDate": d.Created, "lastModifiedDate": d.Modified}, nil
}

func (s *Service) updateMitigation(c *core.Ctx, r *http.Request) (any, error) {
	in, err := fields(r)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.doc(c, "mact", r.PathValue("name"))
	if d == nil {
		return nil, notFound("Resource findingActionName=%s was not found", r.PathValue("name"))
	}
	f := maps.Clone(d.F)
	maps.Copy(f, sub(in, "roleArn", "actionParams"))
	if f, err = mitigationFields(f); err != nil {
		return nil, err
	}
	nd := *d
	nd.F, nd.Modified = f, core.Time(time.Now())
	s.st.Docs[dkey(c, "mact", d.Name)] = &nd
	return obj{"actionArn": d.Arn, "actionId": d.Id}, nil
}

func (s *Service) deleteMitigation(c *core.Ctx, r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.drop(c, "mact", r.PathValue("name"))
	return nil, nil
}

func (s *Service) listMitigations(c *core.Ctx, r *http.Request) (any, error) {
	q := r.URL.Query()
	s.mu.Lock()
	var all []obj
	for _, d := range s.docs(c, "mact") {
		all = append(all, obj{"actionName": d.Name, "actionArn": d.Arn, "creationDate": d.Created})
	}
	s.mu.Unlock()
	items, next, err := pageAt(all, q.Get("nextToken"), q.Get("maxResults"))
	if err != nil {
		return nil, err
	}
	return obj{"actionIdentifiers": items, "nextToken": next}, nil
}

// ---- audit mitigation actions tasks ----

func (s *Service) startMitigationTask(c *core.Ctx, r *http.Request) (any, error) {
	in, err := fields(r)
	if err != nil {
		return nil, err
	}
	id := r.PathValue("id")
	if err := checkTaskId(id); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	m, _ := in["auditCheckToActionsMapping"].(obj)
	for _, chk := range core.SortedKeys(m) {
		names, _ := m[chk].([]any)
		for _, n := range names {
			if s.doc(c, "mact", n.(string)) == nil {
				return nil, invalid("actionName=%s does not exist.", n)
			}
		}
	}
	if s.doc(c, "amtask", id) != nil {
		return nil, exists("Task with taskId %s already exists.", id)
	}
	s.newDoc(c, "amtask", "mitigationactionstask", id, sub(in, "target", "auditCheckToActionsMapping")).F["status"] = "IN_PROGRESS"
	return obj{"taskId": id}, nil
}

func (s *Service) describeMitigationTask(c *core.Ctx, r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.doc(c, "amtask", r.PathValue("id"))
	if d == nil {
		return nil, notFound("Task doesn't exist with taskId: %s", r.PathValue("id"))
	}
	return obj{"taskStatus": d.F["status"], "startTime": d.Created, "target": d.F["target"], "auditCheckToActionsMapping": d.F["auditCheckToActionsMapping"],
		"taskStatistics": obj{}}, nil
}

func (s *Service) cancelMitigationTask(c *core.Ctx, r *http.Request) (any, error) {
	id := r.PathValue("id")
	if err := checkTaskId(id); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.doc(c, "amtask", id)
	if d == nil {
		return nil, notFound("Mitigation actions task with Id=%s was not found", id)
	}
	d.F["status"] = "CANCELED"
	return nil, nil
}

func (s *Service) listMitigationTasks(c *core.Ctx, r *http.Request) (any, error) {
	q := r.URL.Query()
	s.mu.Lock()
	var all []obj
	for _, d := range s.docs(c, "amtask") {
		all = append(all, obj{"taskId": d.Name, "taskStatus": d.F["status"]})
	}
	s.mu.Unlock()
	items, next, err := pageAt(all, q.Get("nextToken"), q.Get("maxResults"))
	if err != nil {
		return nil, err
	}
	return obj{"tasks": items, "nextToken": next}, nil
}

func (s *Service) listMitigationExecutions(c *core.Ctx, r *http.Request) (any, error) {
	if f := r.URL.Query().Get("findingId"); f != "" {
		return nil, invalid("FindingId=%s was not found", f)
	}
	return obj{"actionsExecutions": []obj{}, "nextToken": nil}, nil
}
