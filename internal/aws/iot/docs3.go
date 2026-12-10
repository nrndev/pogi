package iot

import (
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

func (s *Service) docRoutes3() map[string]op {
	return map[string]op{
		"GET /encryption-configuration":                   {"DescribeEncryptionConfiguration", s.describeEncryption},
		"POST /encryption-configuration":                  {"UpdateEncryptionConfiguration", s.updateEncryption},
		"POST /v2LoggingOptions":                          {"SetV2LoggingOptions", s.setLoggingOptions},
		"GET /v2LoggingOptions":                           {"GetV2LoggingOptions", s.getLoggingOptions},
		"POST /v2LoggingLevel":                            {"SetV2LoggingLevel", s.setLoggingLevel},
		"GET /v2LoggingLevel":                             {"ListV2LoggingLevels", s.listLoggingLevels},
		"DELETE /v2LoggingLevel":                          {"DeleteV2LoggingLevel", s.deleteLoggingLevel},
		"PUT /packages/{name}":                            {"CreatePackage", s.createPackage},
		"GET /packages/{name}":                            {"GetPackage", s.getPackage},
		"PATCH /packages/{name}":                          {"UpdatePackage", s.updatePackage},
		"DELETE /packages/{name}":                         {"DeletePackage", s.deletePackage},
		"GET /packages":                                   {"ListPackages", s.listPackages},
		"PUT /packages/{name}/versions/{v}":               {"CreatePackageVersion", s.createPackageVersion},
		"GET /packages/{name}/versions/{v}":               {"GetPackageVersion", s.getPackageVersion},
		"PATCH /packages/{name}/versions/{v}":             {"UpdatePackageVersion", s.updatePackageVersion},
		"DELETE /packages/{name}/versions/{v}":            {"DeletePackageVersion", s.deletePackageVersion},
		"GET /packages/{name}/versions":                   {"ListPackageVersions", s.listPackageVersions},
		"PUT /packages/{name}/versions/{v}/sbom":          {"AssociateSbomWithPackageVersion", s.associateSbom},
		"POST /billing-groups/{name}":                     {"CreateBillingGroup", s.createBillingGroup},
		"GET /billing-groups/{name}":                      {"DescribeBillingGroup", s.describeBillingGroup},
		"PATCH /billing-groups/{name}":                    {"UpdateBillingGroup", s.updateBillingGroup},
		"DELETE /billing-groups/{name}":                   {"DeleteBillingGroup", s.deleteBillingGroup},
		"GET /billing-groups":                             {"ListBillingGroups", s.listBillingGroups},
		"PUT /billing-groups/addThingToBillingGroup":      {"AddThingToBillingGroup", s.billingMember},
		"PUT /billing-groups/removeThingFromBillingGroup": {"RemoveThingFromBillingGroup", s.billingMember},
		"GET /billing-groups/{name}/things":               {"ListThingsInBillingGroup", s.billingThings},
		"POST /role-aliases/{name}":                       {"CreateRoleAlias", s.createRoleAlias},
		"GET /role-aliases/{name}":                        {"DescribeRoleAlias", s.describeRoleAlias},
		"PUT /role-aliases/{name}":                        {"UpdateRoleAlias", s.updateRoleAlias},
		"DELETE /role-aliases/{name}":                     {"DeleteRoleAlias", s.deleteRoleAlias},
		"GET /role-aliases":                               {"ListRoleAliases", s.listRoleAliases},
		"POST /streams/{name}":                            {"CreateStream", s.createStream},
		"GET /streams/{name}":                             {"DescribeStream", s.describeStream},
		"PUT /streams/{name}":                             {"UpdateStream", s.updateStream},
		"DELETE /streams/{name}":                          {"DeleteStream", s.deleteStream},
		"GET /streams":                                    {"ListStreams", s.listStreams},
		"POST /destinations":                              {"CreateTopicRuleDestination", s.createDestination},
		"GET /destinations/{arn...}":                      {"GetTopicRuleDestination", s.getDestination},
		"DELETE /destinations/{arn...}":                   {"DeleteTopicRuleDestination", s.deleteDestination},
		"PATCH /destinations":                             {"UpdateTopicRuleDestination", s.updateDestination},
		"GET /destinations":                               {"ListTopicRuleDestinations", s.listDestinations},
		"GET /confirmdestination/{token...}":              {"ConfirmTopicRuleDestination", s.confirmDestination},
		"POST /certificate-providers/{name}":              {"CreateCertificateProvider", s.createCertProvider},
		"GET /certificate-providers/{name}":               {"DescribeCertificateProvider", s.describeCertProvider},
		"PUT /certificate-providers/{name}":               {"UpdateCertificateProvider", s.updateCertProvider},
		"DELETE /certificate-providers/{name}":            {"DeleteCertificateProvider", s.deleteCertProvider},
		"GET /certificate-providers":                      {"ListCertificateProviders", s.listCertProviders},
	}
}

// ---- encryption configuration ----

func (s *Service) describeEncryption(c *core.Ctx, r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.doc(c, "encryption", "account")
	if d == nil { // the default is kept from the first look, which gives it its date
		d = s.newDoc(c, "encryption", "encryption", "account", obj{"encryptionType": "AWS_OWNED_KMS_KEY"})
	}
	out := sub(d.F, "encryptionType", "kmsKeyArn", "kmsAccessRoleArn")
	out["lastModifiedDate"] = d.Modified
	return out, nil
}

func (s *Service) updateEncryption(c *core.Ctx, r *http.Request) (any, error) {
	in, err := fields(r)
	if err != nil {
		return nil, err
	}
	t := str(in, "encryptionType")
	if !slices.Contains([]string{"CUSTOMER_MANAGED_KMS_KEY", "AWS_OWNED_KMS_KEY"}, t) {
		return nil, validation("Value '%s' at 'encryptionType' failed to satisfy constraint: Member must satisfy enum value set: [CUSTOMER_MANAGED_KMS_KEY, AWS_OWNED_KMS_KEY]", t)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.drop(c, "encryption", "account")
	s.newDoc(c, "encryption", "encryption", "account", sub(in, "encryptionType", "kmsKeyArn", "kmsAccessRoleArn"))
	return nil, nil
}

// ---- logging ----

func (s *Service) setLoggingOptions(c *core.Ctx, r *http.Request) (any, error) {
	in, err := fields(r)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.drop(c, "logopts", "account")
	s.newDoc(c, "logopts", "logopts", "account", sub(in, "roleArn", "defaultLogLevel", "disableAllLogs"))
	return nil, nil
}

func (s *Service) getLoggingOptions(c *core.Ctx, r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.doc(c, "logopts", "account")
	if d == nil {
		return nil, core.Errorf(404, "NotConfiguredException", "SetV2LoggingOptions was not previously called. No logging options have been set.")
	}
	out := obj{"disableAllLogs": false}
	maps.Copy(out, d.F)
	return out, nil
}

var logTargetTypes = []string{"DEFAULT", "THING_GROUP", "CLIENT_ID", "SOURCE_IP", "PRINCIPAL_ID"}

func (s *Service) setLoggingLevel(c *core.Ctx, r *http.Request) (any, error) {
	in, err := fields(r)
	if err != nil {
		return nil, err
	}
	t, _ := in["logTarget"].(obj)
	name := str(t, "targetType") + "|" + str(t, "targetName")
	s.mu.Lock()
	defer s.mu.Unlock()
	s.drop(c, "loglevel", name)
	s.newDoc(c, "loglevel", "loglevel", name, sub(in, "logTarget", "logLevel"))
	return nil, nil
}

func (s *Service) listLoggingLevels(c *core.Ctx, r *http.Request) (any, error) {
	q := r.URL.Query()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.doc(c, "logopts", "account") == nil && len(s.docs(c, "loglevel")) == 0 {
		return nil, core.Errorf(404, "NotConfiguredException", "SetV2LoggingOptions was not previously called. No logging levels have been set.")
	}
	all := []obj{}
	for _, d := range s.docs(c, "loglevel") {
		all = append(all, d.F)
	}
	items, next, err := pageAt(all, q.Get("nextToken"), q.Get("maxResults"))
	if err != nil {
		return nil, err
	}
	return obj{"logTargetConfigurations": items, "nextToken": next}, nil
}

func (s *Service) deleteLoggingLevel(c *core.Ctx, r *http.Request) (any, error) {
	q := r.URL.Query()
	t := q.Get("targetType")
	if !slices.Contains(append(slices.Clone(logTargetTypes), "DEVICE_DEFENDER"), t) {
		return nil, validation("Value '%s' at 'targetType' failed to satisfy constraint: Member must satisfy enum value set: [DEFAULT, SOURCE_IP, DEVICE_DEFENDER, PRINCIPAL_ID, THING_GROUP, CLIENT_ID]", t)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.drop(c, "loglevel", t+"|"+q.Get("targetName"))
	return nil, nil
}

// ---- packages (kind "package", versions "pkgver" named package|version) ----

func (s *Service) pkg(c *core.Ctx, name string) (*Doc, error) {
	if d := s.doc(c, "package", name); d != nil {
		return d, nil
	}
	return nil, notFound("Package %s not found", name)
}

func (s *Service) createPackage(c *core.Ctx, r *http.Request) (any, error) {
	in, err := fields(r)
	if err != nil {
		return nil, err
	}
	name := r.PathValue("name")
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.doc(c, "package", name) != nil {
		return nil, &core.ErrorWith{E: core.Errorf(409, "ConflictException", "Conditional check failure: Received duplicate request for package %s", name), Extra: obj{"resourceId": nil}}
	}
	d := s.newDoc(c, "package", "package", name, sub(in, "description"))
	s.tag(d.Arn, tagsOf(in))
	return obj{"packageName": name, "packageArn": d.Arn, "description": in["description"]}, nil
}

func (s *Service) getPackage(c *core.Ctx, r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.pkg(c, r.PathValue("name"))
	if err != nil {
		return nil, err
	}
	return pkgSummary(d, true), nil
}

func pkgSummary(d *Doc, full bool) obj {
	out := obj{"packageName": d.Name, "creationDate": d.Created, "lastModifiedDate": d.Modified, "defaultVersionName": d.F["defaultVersionName"]}
	if full {
		out["packageArn"], out["description"] = d.Arn, d.F["description"]
	}
	return out
}

func (s *Service) updatePackage(c *core.Ctx, r *http.Request) (any, error) {
	in, err := fields(r)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.pkg(c, r.PathValue("name"))
	if err != nil {
		return nil, err
	}
	if v := str(in, "defaultVersionName"); v != "" {
		if s.doc(c, "pkgver", d.Name+"|"+v) == nil {
			return nil, notFound("PackageVersion %s for package %s not found", v, d.Name)
		}
		d.F["defaultVersionName"] = v
	}
	if in["unsetDefaultVersion"] == true {
		delete(d.F, "defaultVersionName")
	}
	maps.Copy(d.F, sub(in, "description"))
	d.Modified = core.Time(time.Now())
	return nil, nil
}

func (s *Service) deletePackage(c *core.Ctx, r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	name := r.PathValue("name")
	for _, v := range s.docs(c, "pkgver") {
		if strings.HasPrefix(v.Name, name+"|") {
			s.drop(c, "pkgver", v.Name)
		}
	}
	s.drop(c, "package", name)
	return nil, nil
}

func (s *Service) listPackages(c *core.Ctx, r *http.Request) (any, error) {
	q := r.URL.Query()
	s.mu.Lock()
	all := []obj{}
	for _, d := range s.docs(c, "package") {
		all = append(all, pkgSummary(d, false))
	}
	s.mu.Unlock()
	items, next, err := pageAt(all, q.Get("nextToken"), q.Get("maxResults"))
	if err != nil {
		return nil, err
	}
	return obj{"packageSummaries": items, "nextToken": next}, nil
}

func (s *Service) pkgVersion(c *core.Ctx, name, v string) (*Doc, error) {
	if d := s.doc(c, "pkgver", name+"|"+v); d != nil {
		return d, nil
	}
	return nil, notFound("PackageVersion %s for package %s not found", v, name)
}

func (s *Service) createPackageVersion(c *core.Ctx, r *http.Request) (any, error) {
	in, err := fields(r)
	if err != nil {
		return nil, err
	}
	name, v := r.PathValue("name"), r.PathValue("v")
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.pkg(c, name); err != nil {
		return nil, err
	}
	if s.doc(c, "pkgver", name+"|"+v) != nil {
		return nil, &core.ErrorWith{E: core.Errorf(409, "ConflictException", "Conditional check failure: Received duplicate request for package version %s", v), Extra: obj{"resourceId": nil}}
	}
	f := sub(in, "description", "attributes", "artifact", "recipe")
	f["status"] = "DRAFT"
	d := s.newDoc(c, "pkgver", "package", name+"|"+v, f)
	d.Arn = c.ARN("iot", "package/"+name+"/version/"+v)
	s.tag(d.Arn, tagsOf(in))
	return obj{"packageVersionArn": d.Arn, "packageName": name, "versionName": v, "description": f["description"], "attributes": nil, "status": "DRAFT"}, nil
}

func (s *Service) getPackageVersion(c *core.Ctx, r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.pkgVersion(c, r.PathValue("name"), r.PathValue("v"))
	if err != nil {
		return nil, err
	}
	out := sub(d.F, "description", "attributes", "artifact", "recipe", "sbom", "sbomValidationStatus", "errorReason", "status")
	out["packageName"], out["versionName"], out["packageVersionArn"] = r.PathValue("name"), r.PathValue("v"), d.Arn
	out["creationDate"], out["lastModifiedDate"] = d.Created, d.Modified
	return out, nil
}

func (s *Service) updatePackageVersion(c *core.Ctx, r *http.Request) (any, error) {
	in, err := fields(r)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.pkgVersion(c, r.PathValue("name"), r.PathValue("v"))
	if err != nil {
		return nil, err
	}
	maps.Copy(d.F, sub(in, "description", "attributes", "artifact", "recipe"))
	switch str(in, "action") {
	case "PUBLISH":
		d.F["status"] = "PUBLISHED"
	case "DEPRECATE":
		d.F["status"] = "DEPRECATED"
	}
	d.Modified = core.Time(time.Now())
	return nil, nil
}

func (s *Service) deletePackageVersion(c *core.Ctx, r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	name := r.PathValue("name")
	s.drop(c, "pkgver", name+"|"+r.PathValue("v"))
	if p := s.doc(c, "package", name); p != nil && p.F["defaultVersionName"] == r.PathValue("v") {
		delete(p.F, "defaultVersionName")
	}
	return nil, nil
}

func (s *Service) listPackageVersions(c *core.Ctx, r *http.Request) (any, error) {
	q := r.URL.Query()
	name := r.PathValue("name")
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.pkg(c, name); err != nil {
		return nil, err
	}
	all := []obj{}
	for _, d := range slices.Backward(s.docs(c, "pkgver")) {
		if v, ok := strings.CutPrefix(d.Name, name+"|"); ok && (q.Get("status") == "" || q.Get("status") == d.F["status"]) {
			all = append(all, obj{"packageName": name, "versionName": v, "status": d.F["status"], "creationDate": d.Created, "lastModifiedDate": d.Modified})
		}
	}
	items, next, err := pageAt(all, q.Get("nextToken"), q.Get("maxResults"))
	if err != nil {
		return nil, err
	}
	return obj{"packageVersionSummaries": items, "nextToken": next}, nil
}

// associateSbom checks the S3 location as AWS does. ponytail: pogi does not read the object, so a location that
// is complete is always reported as not accessible.
func (s *Service) associateSbom(c *core.Ctx, r *http.Request) (any, error) {
	in, err := fields(r)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.pkgVersion(c, r.PathValue("name"), r.PathValue("v")); err != nil {
		return nil, err
	}
	loc, _ := in["sbom"].(obj)["s3Location"].(obj)
	if str(loc, "version") == "" {
		return nil, core.Errorf(400, "ValidationException", "S3 object version for SBOM cannot be null")
	}
	return nil, core.Errorf(400, "ValidationException", "SBOM not accessible by the service. Please make sure the bucket/key/version exists and S3 permission is granted.")
}

// ---- billing groups (kind "bgroup"; F holds the properties and the things) ----

func (s *Service) billingGroup(c *core.Ctx, name string) (*Doc, error) {
	if d := s.doc(c, "bgroup", name); d != nil {
		return d, nil
	}
	return nil, notFound("BillingGroup %s:%s not found.", c.Account, name)
}

func (s *Service) createBillingGroup(c *core.Ctx, r *http.Request) (any, error) {
	in, err := fields(r)
	if err != nil {
		return nil, err
	}
	name := r.PathValue("name")
	s.mu.Lock()
	defer s.mu.Unlock()
	f := obj{"billingGroupProperties": in["billingGroupProperties"], "things": []any{}}
	if d := s.doc(c, "bgroup", name); d != nil {
		if !same(d.F["billingGroupProperties"], f["billingGroupProperties"]) {
			return nil, exists("Billing Group %s already exists in current account with different properties", name)
		}
		return obj{"billingGroupName": name, "billingGroupArn": d.Arn, "billingGroupId": d.Id}, nil
	}
	d := s.newDoc(c, "bgroup", "billinggroup", name, f)
	s.tag(d.Arn, tagsOf(in))
	return obj{"billingGroupName": name, "billingGroupArn": d.Arn, "billingGroupId": d.Id}, nil
}

func (s *Service) describeBillingGroup(c *core.Ctx, r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.billingGroup(c, r.PathValue("name"))
	if err != nil {
		return nil, err
	}
	return obj{"billingGroupName": d.Name, "billingGroupId": d.Id, "billingGroupArn": d.Arn, "version": d.Version, "billingGroupProperties": d.F["billingGroupProperties"],
		"billingGroupMetadata": obj{"creationDate": d.Created}}, nil
}

func (s *Service) updateBillingGroup(c *core.Ctx, r *http.Request) (any, error) {
	in, err := fields(r)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.billingGroup(c, r.PathValue("name"))
	if err != nil {
		return nil, err
	}
	if v, ok := in["expectedVersion"].(float64); ok && int64(v) != d.Version {
		return nil, core.Errorf(409, "VersionConflictException", "The version for billing group %s does not match the expected version.", d.Name)
	}
	d.F["billingGroupProperties"] = in["billingGroupProperties"]
	d.Version++
	return obj{"version": d.Version}, nil
}

func (s *Service) deleteBillingGroup(c *core.Ctx, r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.doc(c, "bgroup", r.PathValue("name"))
	if d == nil {
		return nil, nil
	}
	if v := r.URL.Query().Get("expectedVersion"); v != "" && v != itoa(d.Version) {
		return nil, core.Errorf(409, "VersionConflictException", "The version for billing group %s does not match the expected version.", d.Name)
	}
	s.drop(c, "bgroup", d.Name)
	return nil, nil
}

func (s *Service) listBillingGroups(c *core.Ctx, r *http.Request) (any, error) {
	q := r.URL.Query()
	s.mu.Lock()
	all := []obj{}
	for _, d := range s.docs(c, "bgroup") {
		if p := q.Get("namePrefixFilter"); strings.HasPrefix(d.Name, p) {
			all = append(all, obj{"groupName": d.Name, "groupArn": d.Arn})
		}
	}
	s.mu.Unlock()
	items, next, err := pageAt(all, q.Get("nextToken"), q.Get("maxResults"))
	if err != nil {
		return nil, err
	}
	return obj{"billingGroups": items, "nextToken": next}, nil
}

func (s *Service) billingMember(c *core.Ctx, r *http.Request) (any, error) {
	in, err := fields(r)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.billingGroup(c, last(str(in, "billingGroupName")))
	if err != nil {
		return nil, err
	}
	t, err := s.thing(c, last(str(in, "thingName")))
	if err != nil {
		return nil, err
	}
	things, _ := d.F["things"].([]any)
	things = slices.DeleteFunc(slices.Clone(things), func(x any) bool { return x == t.ThingName })
	if c.Op == "AddThingToBillingGroup" {
		things = append(things, t.ThingName)
	}
	d.F["things"] = things
	return nil, nil
}

func (s *Service) billingThings(c *core.Ctx, r *http.Request) (any, error) {
	q := r.URL.Query()
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.billingGroup(c, r.PathValue("name"))
	if err != nil {
		return nil, err
	}
	things, _ := d.F["things"].([]any)
	items, next, err := pageAt(append([]any{}, things...), q.Get("nextToken"), q.Get("maxResults"))
	if err != nil {
		return nil, err
	}
	return obj{"things": items, "nextToken": next}, nil
}

// ---- role aliases ----

func (s *Service) roleAlias(c *core.Ctx, name string) (*Doc, error) {
	if d := s.doc(c, "ralias", name); d != nil {
		return d, nil
	}
	return nil, notFound("Role alias %s not found", name)
}

func (s *Service) createRoleAlias(c *core.Ctx, r *http.Request) (any, error) {
	in, err := fields(r)
	if err != nil {
		return nil, err
	}
	name := r.PathValue("name")
	s.mu.Lock()
	defer s.mu.Unlock()
	if d := s.doc(c, "ralias", name); d != nil {
		return nil, &core.ErrorWith{E: core.Errorf(409, "ResourceAlreadyExistsException", "Role alias %s already exists for this account", name), Extra: obj{"resourceArn": d.Arn, "resourceId": name}}
	}
	f := sub(in, "roleArn", "credentialDurationSeconds")
	if f["credentialDurationSeconds"] == nil {
		f["credentialDurationSeconds"] = float64(3600)
	}
	d := s.newDoc(c, "ralias", "rolealias", name, f)
	s.tag(d.Arn, tagsOf(in))
	return obj{"roleAlias": name, "roleAliasArn": d.Arn}, nil
}

func (s *Service) describeRoleAlias(c *core.Ctx, r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.roleAlias(c, r.PathValue("name"))
	if err != nil {
		return nil, err
	}
	return obj{"roleAliasDescription": obj{"roleAlias": d.Name, "roleAliasArn": d.Arn, "roleArn": d.F["roleArn"], "owner": c.Account,
		"credentialDurationSeconds": d.F["credentialDurationSeconds"], "creationDate": d.Created, "lastModifiedDate": d.Modified}}, nil
}

func (s *Service) updateRoleAlias(c *core.Ctx, r *http.Request) (any, error) {
	in, err := fields(r)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.roleAlias(c, r.PathValue("name"))
	if err != nil {
		return nil, err
	}
	maps.Copy(d.F, sub(in, "roleArn", "credentialDurationSeconds"))
	d.Modified = core.Time(time.Now())
	return obj{"roleAlias": d.Name, "roleAliasArn": d.Arn}, nil
}

func (s *Service) deleteRoleAlias(c *core.Ctx, r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.roleAlias(c, r.PathValue("name"))
	if err != nil {
		return nil, err
	}
	s.drop(c, "ralias", d.Name)
	return nil, nil
}

func (s *Service) listRoleAliases(c *core.Ctx, r *http.Request) (any, error) {
	q := r.URL.Query()
	s.mu.Lock()
	all := []string{}
	for _, d := range s.docs(c, "ralias") {
		all = append(all, d.Name)
	}
	s.mu.Unlock()
	items, next, err := pageAt(all, q.Get("marker"), q.Get("pageSize"))
	if err != nil {
		return nil, err
	}
	return obj{"roleAliases": items, "nextMarker": next}, nil
}

// ---- streams ----

func (s *Service) stream(c *core.Ctx, id string) (*Doc, error) {
	if d := s.doc(c, "stream", id); d != nil {
		return d, nil
	}
	return nil, notFound("Requested stream %s does not exist in given account %s", id, c.Account)
}

func streamInfo(d *Doc) obj {
	out := sub(d.F, "description", "files", "roleArn")
	out["streamId"], out["streamArn"], out["streamVersion"] = d.Name, d.Arn, d.Version
	out["createdAt"], out["lastUpdatedAt"] = d.Created, d.Modified
	return out
}

// ponytail: the role of a stream is not checked for a trust policy that lets IoT assume it.
func (s *Service) createStream(c *core.Ctx, r *http.Request) (any, error) {
	in, err := fields(r)
	if err != nil {
		return nil, err
	}
	id := r.PathValue("name")
	s.mu.Lock()
	defer s.mu.Unlock()
	if d := s.doc(c, "stream", id); d != nil {
		return nil, &core.ErrorWith{E: core.Errorf(409, "ResourceAlreadyExistsException", "Stream %s already exists", id), Extra: obj{"resourceArn": d.Arn, "resourceId": id}}
	}
	d := s.newDoc(c, "stream", "stream", id, sub(in, "description", "files", "roleArn"))
	s.tag(d.Arn, tagsOf(in))
	return obj{"streamId": id, "streamArn": d.Arn, "description": in["description"], "streamVersion": d.Version}, nil
}

func (s *Service) describeStream(c *core.Ctx, r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.stream(c, r.PathValue("name"))
	if err != nil {
		return nil, err
	}
	return obj{"streamInfo": streamInfo(d)}, nil
}

func (s *Service) updateStream(c *core.Ctx, r *http.Request) (any, error) {
	in, err := fields(r)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.stream(c, r.PathValue("name"))
	if err != nil {
		return nil, err
	}
	maps.Copy(d.F, sub(in, "description", "files", "roleArn"))
	d.Version++
	d.Modified = core.Time(time.Now())
	return obj{"streamId": d.Name, "streamArn": d.Arn, "description": d.F["description"], "streamVersion": d.Version}, nil
}

func (s *Service) deleteStream(c *core.Ctx, r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.stream(c, r.PathValue("name"))
	if err != nil {
		return nil, err
	}
	s.drop(c, "stream", d.Name)
	return nil, nil
}

func (s *Service) listStreams(c *core.Ctx, r *http.Request) (any, error) {
	q := r.URL.Query()
	s.mu.Lock()
	all := []obj{}
	for _, d := range s.docs(c, "stream") {
		all = append(all, obj{"streamId": d.Name, "streamArn": d.Arn, "streamVersion": d.Version, "description": d.F["description"]})
	}
	s.mu.Unlock()
	items, next, err := pageAt(all, q.Get("nextToken"), q.Get("maxResults"))
	if err != nil {
		return nil, err
	}
	return obj{"streams": items, "nextToken": next}, nil
}

// ---- topic rule destinations (kind "destination", named by the id at the end of its ARN) ----

// destination finds a destination by ARN, with AWS's refusals of an ARN that is not the caller's; lock held.
func (s *Service) destination(c *core.Ctx, arn string) (*Doc, error) {
	_, _, acct, res, ok := core.ParseARN(arn)
	switch {
	case !strings.HasPrefix(arn, "arn:"):
		return nil, invalid("ARNs must start with 'arn:': %s", arn)
	case ok && acct != c.Account:
		return nil, invalid("Resource account (%s) doesn't match account from ARN: %s", c.Account, arn)
	}
	if d := s.doc(c, "destination", last(res)); d != nil && d.Arn == arn {
		return d, nil
	}
	return nil, core.Errorf(401, "UnauthorizedException", "Access to TopicRuleDestination '%s' was denied", arn)
}

func destProps(d *Doc, created bool) obj {
	out := obj{"arn": d.Arn, "status": d.F["status"], "statusReason": d.F["statusReason"], "httpUrlProperties": d.F["httpUrlProperties"]}
	if created {
		out["createdAt"], out["lastUpdatedAt"] = d.Created, d.Modified
	}
	return out
}

func (s *Service) createDestination(c *core.Ctx, r *http.Request) (any, error) {
	in, err := fields(r)
	if err != nil {
		return nil, err
	}
	cfg, _ := in["destinationConfiguration"].(obj)
	http1, _ := cfg["httpUrlConfiguration"].(obj)
	u := str(http1, "confirmationUrl")
	if u == "" && cfg["vpcConfiguration"] == nil {
		return nil, invalid("Destination configuration is required.")
	}
	if u != "" && !strings.HasPrefix(u, "https://") {
		return nil, invalid("Invalid confirmationUrl: '%s' is not a valid HTTPS URL", u)
	}
	id := core.UUID()
	s.mu.Lock()
	defer s.mu.Unlock()
	f := obj{"status": "IN_PROGRESS", "statusReason": "Awaiting confirmation. The confirmation message has not been sent to the destination endpoint yet."}
	if u != "" {
		f["httpUrlProperties"] = obj{"confirmationUrl": u}
	}
	d := s.newDoc(c, "destination", "ruledestination/http", id, f)
	return obj{"topicRuleDestination": destProps(d, false)}, nil
}

func (s *Service) getDestination(c *core.Ctx, r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.destination(c, r.PathValue("arn"))
	if err != nil {
		return nil, err
	}
	return obj{"topicRuleDestination": destProps(d, true)}, nil
}

func (s *Service) deleteDestination(c *core.Ctx, r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.destination(c, r.PathValue("arn"))
	if err != nil {
		return nil, err
	}
	s.drop(c, "destination", d.Name)
	return nil, nil
}

func (s *Service) updateDestination(c *core.Ctx, r *http.Request) (any, error) {
	in, err := fields(r)
	if err != nil {
		return nil, err
	}
	st := str(in, "status")
	if !slices.Contains([]string{"ENABLED", "IN_PROGRESS", "DISABLED"}, st) {
		return nil, validation("Value '%s' at 'status' failed to satisfy constraint: Member must satisfy enum value set: [ENABLED, IN_PROGRESS, DISABLED, ERROR, DELETING]", st)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.destination(c, str(in, "arn"))
	if err != nil {
		return nil, err
	}
	d.F["status"] = st
	d.Modified = core.Time(time.Now())
	return nil, nil
}

func (s *Service) listDestinations(c *core.Ctx, r *http.Request) (any, error) {
	q := r.URL.Query()
	s.mu.Lock()
	all := []obj{}
	for _, d := range s.docs(c, "destination") {
		all = append(all, obj{"arn": d.Arn, "status": d.F["status"], "statusReason": d.F["statusReason"], "httpUrlSummary": d.F["httpUrlProperties"]})
	}
	s.mu.Unlock()
	items, next, err := pageAt(all, q.Get("nextToken"), q.Get("maxResults"))
	if err != nil {
		return nil, err
	}
	return obj{"destinationSummaries": items, "nextToken": next}, nil
}

// confirmDestination: pogi never sends a confirmation message, so no token is valid.
func (s *Service) confirmDestination(c *core.Ctx, r *http.Request) (any, error) {
	return nil, invalid("Invalid confirmation token.")
}

// ---- certificate providers ----
// ponytail: the provider's Lambda function is not checked to exist.

func (s *Service) certProvider(c *core.Ctx, name string) (*Doc, error) {
	if d := s.doc(c, "certprov", name); d != nil {
		return d, nil
	}
	return nil, notFound("Certificate provider with name [%s] not found", name)
}

func (s *Service) createCertProvider(c *core.Ctx, r *http.Request) (any, error) {
	in, err := fields(r)
	if err != nil {
		return nil, err
	}
	name := r.PathValue("name")
	f := sub(in, "lambdaFunctionArn", "accountDefaultForOperations")
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.doc(c, "certprov", name)
	if d == nil {
		d = s.newDoc(c, "certprov", "certificateprovider", name, f)
		s.tag(d.Arn, tagsOf(in))
	} else if !same(d.F, f) {
		return nil, exists("Certificate provider %s already exists with different attributes", name)
	}
	return obj{"certificateProviderName": name, "certificateProviderArn": d.Arn}, nil
}

func (s *Service) describeCertProvider(c *core.Ctx, r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.certProvider(c, r.PathValue("name"))
	if err != nil {
		return nil, err
	}
	out := maps.Clone(d.F)
	out["certificateProviderName"], out["certificateProviderArn"], out["creationDate"], out["lastModifiedDate"] = d.Name, d.Arn, d.Created, d.Modified
	return out, nil
}

func (s *Service) updateCertProvider(c *core.Ctx, r *http.Request) (any, error) {
	in, err := fields(r)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.certProvider(c, r.PathValue("name"))
	if err != nil {
		return nil, err
	}
	maps.Copy(d.F, sub(in, "lambdaFunctionArn", "accountDefaultForOperations"))
	d.Modified = core.Time(time.Now())
	return obj{"certificateProviderName": d.Name, "certificateProviderArn": d.Arn}, nil
}

func (s *Service) deleteCertProvider(c *core.Ctx, r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.drop(c, "certprov", r.PathValue("name"))
	return nil, nil
}

func (s *Service) listCertProviders(c *core.Ctx, r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	all := []obj{}
	for _, d := range s.docs(c, "certprov") {
		all = append(all, obj{"certificateProviderName": d.Name, "certificateProviderArn": d.Arn})
	}
	return obj{"certificateProviders": all}, nil
}
