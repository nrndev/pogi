package iam

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// Role templates are AWS-owned data, so pogi carries only the ones seen in recordings of AWS.
// ponytail: two templates; add more rows here when a check needs them.

type tmplParam struct {
	IsRequired, Immutable bool
	Name, Description     string
	Type, DefaultValue    string
}

type roleTemplate struct {
	service, name, desc, path, trust, descPattern string
	policies                                      []string
	params                                        []tmplParam
}

var roleTemplates = []roleTemplate{{
	service: "iam.amazonaws.com", name: "PowerUserRoleTemplate", path: "/",
	desc:        "Creates a role that grants PowerUser permissions to the calling AWS service, allowing it to create and manage most AWS resources on your behalf. Intended for services that require wide-ranging permissions. The trusted service is configurable via the AWSServiceName parameter.",
	descPattern: "Power user role for @{AWSServiceName}",
	trust:       `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"@{AWSServiceName}"},"Action":"sts:AssumeRole"}]}`,
	policies:    []string{"arn:aws:iam::aws:policy/PowerUserAccess"},
	params: []tmplParam{
		{IsRequired: true, Name: "AWSServiceName", Description: "Service principal of the service", Type: "String"},
		{Name: "RoleName", Description: "Customized name for the role", Type: "String", DefaultValue: "PowerUserRole"},
	},
}, {
	service: "backup.amazonaws.com", name: "AWSBackupDefaultServiceRoleTemplate", path: "/service-role/",
	desc:        "Standard service role the provides AWS Backup service permission to create and restore backups on your behalf across AWS services",
	descPattern: "Standard service role the provides AWS Backup service permission to create and restore backups on your behalf across AWS services",
	trust:       `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"backup.amazonaws.com"},"Action":"sts:AssumeRole","Condition":{"StringEquals":{"aws:SourceAccount":"@{accountId}"}}}]}`,
	policies: []string{"arn:aws:iam::aws:policy/service-role/AWSBackupServiceRolePolicyForRestores",
		"arn:aws:iam::aws:policy/service-role/AWSBackupServiceRolePolicyForBackup"},
	params: []tmplParam{
		{IsRequired: true, Name: "accountId", Description: "Account that owns the backups", Type: "String"},
		{Name: "RoleName", Description: "Customized name for the role", Type: "String", DefaultValue: "AWSBackupDefaultServiceRole"},
	},
}}

var templateArn = regexp.MustCompile(`^arn:aws[a-z-]*:iam::aws:role-template/([^/]+)/([^/:]+):([1-9][0-9]*)$`)

// findTemplate checks a role template ARN and finds the template; notFound words the error for a missing one.
func findTemplate(arn string, notFound string) (*roleTemplate, error) {
	m := templateArn.FindStringSubmatch(arn)
	if m == nil {
		if _, _, acct, res, ok := core.ParseARN(arn); ok && acct != "aws" && strings.HasPrefix(res, "role-template/") {
			return nil, core.Errorf(400, "ValidationError", "The specified role template ARN is not valid. The ARN must use 'aws' as the account field (e.g., arn:aws:iam::aws:role-template/...).")
		}
		return nil, core.Errorf(400, "ValidationError", "The specified role template ARN is not valid. Expected format is: arn:{partition}:iam::aws:role-template/{servicePrincipal}/{templateName}:{majorVersion} (majorVersion must be a positive integer with no leading zeros).")
	}
	for i := range roleTemplates {
		if t := &roleTemplates[i]; t.service == m[1] && t.name == m[2] && m[3] == "1" {
			return t, nil
		}
	}
	return nil, core.Errorf(404, "NoSuchEntity", notFound, arn)
}

type templateVersion struct {
	ManagedByType, RoleNamePattern, TemplateVersionId, Description, ManagedByValue string
	MajorVersion                                                                   int
	Enabled                                                                        bool
	UpdateTimestamp, CreateTimestamp                                               core.Time
	VersionEnabled                                                                 bool
	AssumeRolePolicyDocumentTemplate                                               string
	DefaultMinorVersion                                                            int
	TemplateName                                                                   string
	ManagedPolicyArns                                                              []string
	MaxSessionDuration                                                             int
	RoleDescriptionPattern, TemplateArn                                            string
	MinorVersion                                                                   int
	ParametersDefinition                                                           []tmplParam
}

func (s *Service) getRoleTemplateVersion(c *core.Ctx, in *struct {
	TemplateArn  string
	MinorVersion *int
}) (any, error) {
	t, err := findTemplate(in.TemplateArn, "Role Template %s cannot be found.")
	if err != nil {
		return nil, err
	}
	if in.MinorVersion != nil && *in.MinorVersion != 0 {
		return nil, core.Errorf(404, "NoSuchEntity", "Role template not found: %s", in.TemplateArn)
	}
	var pretty bytes.Buffer
	_ = json.Indent(&pretty, []byte(t.trust), "", "  ")
	stamp := core.Time(time.Date(2026, 6, 12, 2, 57, 8, 0, time.UTC))
	return map[string]any{"RoleTemplateVersion": templateVersion{
		ManagedByType: "Service", RoleNamePattern: "@{RoleName}", TemplateVersionId: "AVTAZKAPJZG4N6BGA67NU", Description: t.desc,
		ManagedByValue: t.service, MajorVersion: 1, Enabled: true, UpdateTimestamp: stamp, CreateTimestamp: stamp, VersionEnabled: true,
		AssumeRolePolicyDocumentTemplate: strings.ReplaceAll(pretty.String(), "\n", "\r\n"), TemplateName: t.name,
		ManagedPolicyArns: t.policies, MaxSessionDuration: 3600, RoleDescriptionPattern: t.descPattern,
		TemplateArn: in.TemplateArn, ParametersDefinition: t.params,
	}}, nil
}

func (s *Service) acquireRole(c *core.Ctx, in *struct {
	TemplateArn          string
	TemplateMinorVersion *int
	ReplacementValues    map[string]struct{ Values []string }
}) (any, error) {
	t, err := findTemplate(in.TemplateArn, "Role template not found: %s")
	if err != nil {
		return nil, err
	}
	if in.TemplateMinorVersion != nil && *in.TemplateMinorVersion != 0 {
		return nil, core.Errorf(404, "NoSuchEntity", "Role template not found: %s", in.TemplateArn)
	}
	vals := map[string]string{}
	for _, p := range t.params {
		v := p.DefaultValue
		if given := in.ReplacementValues[p.Name].Values; len(given) > 0 {
			v = given[0]
		}
		if v == "" && p.IsRequired {
			return nil, core.Errorf(400, "ValidationError", "Missing required replacement value for parameter %s.", p.Name)
		}
		vals[p.Name] = v
	}
	fill := func(text string) string {
		for k, v := range vals {
			text = strings.ReplaceAll(text, "@{"+k+"}", v)
		}
		return text
	}
	name := vals["RoleName"]
	if err := checkName("roleName", name, 64); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.acct(c.Account)
	if old := a.Roles[lower(name)]; old != nil { // acquiring again returns the role the template made
		if old.SourceRoleTemplate == nil || old.SourceRoleTemplate.TemplateArn != in.TemplateArn {
			return nil, exists("Role", name)
		}
		return acquired(old), nil
	}
	r := &Role{Path: t.path, RoleName: name, RoleId: newID("AROA"), Arn: iamARN(c, "role", t.path, name), CreateDate: now(),
		AssumeRolePolicyDocument: fill(t.trust), Description: fill(t.descPattern), MaxSessionDuration: 3600,
		SourceRoleTemplate: &sourceTemplate{in.TemplateArn, 0}}
	r.Attached = append(r.Attached, t.policies...)
	a.Roles[lower(name)] = r
	return acquired(r), nil
}

func acquired(r *Role) map[string]any {
	return map[string]any{"Role": struct {
		AssumeRolePolicyDocument, RoleId, Path, RoleName, Arn string
		CreateDate                                            core.Time
	}{enc(compact(r.AssumeRolePolicyDocument)), r.RoleId, r.Path, r.RoleName, r.Arn, r.CreateDate}}
}

type sourceTemplate struct {
	TemplateArn          string
	TemplateMinorVersion int
}

// Delegation requests are made from AWS-owned policy templates, which pogi has none of, so none can exist:
// the list is empty and every lookup says not found. Create checks what AWS checks before the template.

func (s *Service) listDelegationRequests(*core.Ctx, *struct{}) (any, error) {
	return map[string]any{"isTruncated": false, "DelegationRequests": core.Listed[string]{}}, nil
}

func (s *Service) delegationNotFound(c *core.Ctx, in *struct{ DelegationRequestId string }) (any, error) {
	word := "Delegation request"
	if c.Op == "GetDelegationRequest" || c.Op == "AcceptDelegationRequest" {
		word = "DelegationRequest"
	}
	return nil, core.Errorf(404, "NoSuchEntity", "%s not found: %s", word, in.DelegationRequestId)
}

func (s *Service) createDelegationRequest(c *core.Ctx, in *struct {
	Description, RequestorWorkflowId, NotificationChannel string
	Permissions                                           struct{ PolicyTemplateArn string }
}) (any, error) {
	if _, _, account, _, ok := core.ParseARN(in.Permissions.PolicyTemplateArn); ok && account != "aws" {
		return nil, core.Errorf(400, "ValidationError", "Invalid ARN: account numbers are not acceptable for template ARNs!")
	}
	return nil, core.Errorf(404, "NoSuchEntity", "Policy template not found: %s", in.Permissions.PolicyTemplateArn)
}

func (s *Service) getHumanReadableSummary(c *core.Ctx, in *struct{ EntityArn string }) (any, error) {
	_, _, _, res, _ := core.ParseARN(in.EntityArn)
	if id, ok := strings.CutPrefix(res, "delegation-request/"); ok {
		return nil, core.Errorf(404, "NoSuchEntity", "DelegationRequest not found: %s", id)
	}
	return nil, core.Errorf(400, "ValidationError", "Invalid resource type in ARN")
}

type policyGrant struct{ PolicyName, PolicyType, PolicyArn string }

func (s *Service) listPoliciesGrantingServiceAccess(c *core.Ctx, in *struct {
	Arn               string
	ServiceNamespaces []string
	Marker            string
}) (any, error) {
	_, _, _, res, ok := core.ParseARN(in.Arn)
	if kind, _, _ := strings.Cut(res, "/"); !ok || (kind != "user" && kind != "role" && kind != "group") {
		return nil, core.Errorf(400, "InvalidInput", "Invalid Entity Arn: %s is not supported.", in.Arn)
	}
	cat := s.catalog()
	var bad []string
	for _, ns := range in.ServiceNamespaces {
		if _, known := cat[strings.ToLower(ns)]; !known {
			bad = append(bad, ns)
		}
	}
	if len(bad) > 0 {
		return nil, core.Errorf(400, "InvalidInput", "Invalid service namespace: [%s]", strings.Join(bad, ", "))
	}
	docs, err := s.entityDocs(c, in.Arn)
	if err != nil {
		return nil, err
	}
	type access struct {
		ServiceNamespace string
		Policies         []policyGrant `query:",empty"`
	}
	var out []access
	for _, ns := range in.ServiceNamespaces {
		a := access{ServiceNamespace: ns}
		for _, d := range docs {
			if grants(d.body, strings.ToLower(ns)) {
				g := policyGrant{PolicyName: d.pname, PolicyType: "INLINE"}
				if d.arn != "" {
					g.PolicyType, g.PolicyArn = "MANAGED", d.arn
				}
				a.Policies = append(a.Policies, g)
			}
		}
		out = append(out, a)
	}
	return map[string]any{"PoliciesGrantingServiceAccess": core.Listed[access](out), "IsTruncated": false}, nil
}

// grants reports whether a policy allows some action of the service namespace.
func grants(doc, ns string) bool {
	for _, st := range statements(doc) {
		if st["Effect"] != "Allow" {
			continue
		}
		if na, ok := st["NotAction"]; ok {
			if !matchAny(asStrings(na), ns+":*", true, nil) {
				return true
			}
			continue
		}
		for _, a := range asStrings(st["Action"]) {
			if glob(strings.ToLower(strings.SplitN(a, ":", 2)[0]), ns) {
				return true
			}
		}
	}
	return false
}

func (s *Service) getServiceLastAccessedDetailsWithEntities(c *core.Ctx, in *struct{ JobId, ServiceNamespace string }) (any, error) {
	s.mu.Lock()
	j, ok := s.jobs[in.JobId]
	s.mu.Unlock()
	if !ok {
		return nil, core.Errorf(404, "NoSuchEntity", "Job %s does not exist.", in.JobId)
	}
	type entityInfo struct{ Arn, Id, Name, Path, Type string }
	type entity struct{ EntityInfo entityInfo }
	list := core.Listed[entity]{}
	_, _, account, res, _ := core.ParseARN(j.Arn)
	kind, rest, _ := strings.Cut(res, "/")
	name := rest[strings.LastIndex(rest, "/")+1:]
	listed := false
	for _, sa := range j.Services {
		listed = listed || sa.ServiceNamespace == in.ServiceNamespace
	}
	if listed {
		s.mu.Lock()
		a := s.acct(account)
		switch kind {
		case "role":
			if r := a.Roles[lower(name)]; r != nil {
				list = append(list, entity{entityInfo{r.Arn, r.RoleId, r.RoleName, r.Path, "ROLE"}})
			}
		case "user":
			if u := a.Users[lower(name)]; u != nil {
				list = append(list, entity{entityInfo{u.Arn, u.UserId, u.UserName, u.Path, "USER"}})
			}
		}
		s.mu.Unlock()
	}
	created := core.Time(j.Created.UTC().Truncate(time.Second))
	return map[string]any{"JobStatus": "COMPLETED", "JobCreationDate": created, "JobCompletionDate": created, "EntityDetailsList": list, "IsTruncated": false}, nil
}
