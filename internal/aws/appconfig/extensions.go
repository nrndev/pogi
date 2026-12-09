package appconfig

import (
	"cmp"
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/nrndev/pogi/internal/core"
)

// awsExtensions are the extensions AWS offers in every account and region; pogi lists them but
// does not run their actions.
var awsExtensions = []struct{ id, name, desc string }{
	{"AWS.AppConfig.FeatureFlags", "AppConfig Feature Flags Helper", `Validates AppConfig feature flag data automatically against a JSON schema that includes structure and constraints. Also transforms feature flag data prior to sending to the client. This extension is automatically associated to configuration profiles with type "AWS.AppConfig.FeatureFlags".`},
	{"AWS.AppConfig.JiraIntegration", "AppConfig integration with Atlassian Jira", "Exports feature flag data from AWS AppConfig into Jira. The lifecycle of each feature flag in AppConfig is tracked in Jira as an individual issue. Customers can see in Jira when flags are updated, turned on or off. Works in conjunction with the AppConfig app in the Atlassian Marketplace and is automatically associated to configuration profiles configured within that app."},
	{"AWS.Evidently.ProjectImporter", "Amazon CloudWatch Evidently Project importer", "Imports Evidently Project data for use with its client-side evaluation feature, powered by AppConfig. This extension is automatically associated to ConfigurationProfiles created by Evidently."},
	{"AWS.AppConfig.DeploymentNotificationsToEventBridge", "AppConfig deployment events to Amazon EventBridge", "Sends events to Amazon EventBridge when a deployment of configuration data in AppConfig is started, completed, or rolled back. Can be associated to the following resources in AppConfig: Application, Environment, Configuration Profile."},
	{"AWS.AppConfig.DeploymentNotificationsToSqs", "AppConfig deployment events to Amazon SQS", "Sends messages to the configured Amazon SQS queue when a deployment of configuration data in AppConfig is started, completed, or rolled back. Can be associated to the following resources in AppConfig: Application, Environment, Configuration Profile."},
	{"AWS.AppConfig.DeploymentNotificationsToSns", "AppConfig deployment events to Amazon SNS", "Sends events to the configured Amazon SNS topic when a deployment of configuration data in AppConfig is started, completed, or rolled back. Can be associated to the following resources in AppConfig: Application, Environment, Configuration Profile."},
}

// awsExtension is AWS's extension with that id, in the caller's region, or nil.
func awsExtension(c *core.Ctx, id string) *Extension {
	for _, x := range awsExtensions {
		if x.id == id {
			return &Extension{Id: id, Name: x.name, VersionNumber: 1, Description: x.desc, Arn: "arn:aws:appconfig:" + c.Region + "::extension/" + id + "/1"}
		}
	}
	return nil
}

func (x *extension) latest() *Extension { return x.Versions[len(x.Versions)-1] }

// version is the extension's version n, or its latest when n is 0.
func (x *extension) version(n int) *Extension {
	if n == 0 {
		return x.latest()
	}
	if i := slices.IndexFunc(x.Versions, func(v *Extension) bool { return v.VersionNumber == n }); i >= 0 {
		return x.Versions[i]
	}
	return nil
}

// extension finds an extension by id, name or ARN; lock held.
func (s *Service) extension(c *core.Ctx, ident string) (*extension, error) {
	if _, _, _, res, ok := core.ParseARN(ident); ok { // extension/{id}/{version}
		if p := strings.Split(res, "/"); len(p) > 1 {
			ident = p[1]
		}
	}
	if x := find(s.st.Extensions, scope(c), ident, func(x *extension) string { return x.Name }); x != nil {
		return x, nil
	}
	return nil, notFound("Extension could not be found for account %s.", c.Account)
}

// checkParameters refuses a parameter that is both required and dynamic.
func checkParameters(ps map[string]Parameter) error {
	for _, k := range core.SortedKeys(ps) {
		if ps[k].Required && ps[k].Dynamic {
			return badRequest("Extension parameters %s can not be both required and dynamic", k)
		}
	}
	return nil
}

// createExtension makes an extension, or a new version of the one with that name.
func (s *Service) createExtension(c *core.Ctx, r *http.Request) (any, error) {
	var in struct {
		Name, Description   string
		Actions             json.RawMessage
		Parameters          map[string]Parameter
		Tags                map[string]string
		LatestVersionNumber *int
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	if lv := r.Header.Get("Latest-Version-Number"); lv != "" && in.LatestVersionNumber == nil {
		n, err := strconv.Atoi(lv)
		if err != nil {
			return nil, badRequest("LatestVersionNumber %s is not a number.", lv)
		}
		in.LatestVersionNumber = &n
	}
	if in.Name == "" {
		return nil, badRequest("Name is required.")
	}
	if err := checkParameters(in.Parameters); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	x, _ := s.extension(c, in.Name)
	switch {
	case x == nil:
		x = &extension{Id: newID(), Name: in.Name, Tags: in.Tags}
		s.st.Extensions[scope(c)+x.Id] = x
	case in.LatestVersionNumber == nil:
		return nil, badRequest("LatestVersionNumber not populated and an extension with name %s already exists.", x.Name)
	case *in.LatestVersionNumber != x.latest().VersionNumber:
		return nil, conflict("LatestVersionNumber supplied in request %d does not match latest version %d.", *in.LatestVersionNumber, x.latest().VersionNumber)
	}
	n := len(x.Versions) + 1
	v := &Extension{Id: x.Id, Name: x.Name, VersionNumber: n, Arn: c.ARN("appconfig", "extension/"+x.Id+"/"+strconv.Itoa(n)),
		Description: in.Description, Actions: in.Actions, Parameters: in.Parameters}
	x.Versions = append(x.Versions, v)
	return v, nil
}

func (s *Service) listExtensions(c *core.Ctx, r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	name := r.URL.Query().Get("name")
	out := []Extension{}
	for _, a := range awsExtensions {
		if name == "" || name == a.name {
			x := awsExtension(c, a.id)
			x.Description = a.desc
			out = append(out, *x)
		}
	}
	for _, k := range core.SortedKeys(s.st.Extensions) {
		x := s.st.Extensions[k]
		if strings.HasPrefix(k, scope(c)) && cmp.Or(name, x.Name) == x.Name {
			sum := *x.latest()
			sum.Actions, sum.Parameters = nil, nil
			out = append(out, sum)
		}
	}
	return page(out, r)
}

func (s *Service) getExtension(c *core.Ctx, r *http.Request) (any, error) {
	n, _ := strconv.Atoi(r.URL.Query().Get("version_number"))
	s.mu.Lock()
	defer s.mu.Unlock()
	ident := r.PathValue("ExtensionIdentifier")
	if x := awsExtension(c, ident); x != nil {
		return x, nil
	}
	x, err := s.extension(c, ident)
	if err != nil {
		return nil, err
	}
	v := x.version(n)
	if v == nil {
		return nil, notFound("Extension could not be found for account %s.", c.Account)
	}
	return v, nil
}

// updateExtension changes the description, actions or parameters of a version in place.
func (s *Service) updateExtension(c *core.Ctx, r *http.Request) (any, error) {
	var in struct {
		Description   *string
		Actions       json.RawMessage
		Parameters    map[string]Parameter
		VersionNumber int
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	if err := checkParameters(in.Parameters); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	x, err := s.extension(c, r.PathValue("ExtensionIdentifier"))
	if err != nil {
		return nil, err
	}
	v := x.version(in.VersionNumber)
	if v == nil {
		return nil, notFound("Extension could not be found for account %s.", c.Account)
	}
	set(&v.Description, in.Description)
	if in.Actions != nil {
		v.Actions = in.Actions
	}
	if in.Parameters != nil {
		v.Parameters = in.Parameters
	}
	return v, nil
}

func (s *Service) deleteExtension(c *core.Ctx, r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	x, err := s.extension(c, r.PathValue("ExtensionIdentifier"))
	if err != nil {
		return nil, err
	}
	n := 0
	for _, as := range s.st.Assocs {
		if i := strings.Index(as.ExtensionArn, "extension/"+x.Id+"/"); i >= 0 {
			n++
		}
	}
	if n > 0 {
		return nil, badRequest("Cannot delete extension %s, version %d, for account %s, as there are %d associations of the extension still existing.",
			x.Id, x.latest().VersionNumber, c.Account, n)
	}
	delete(s.st.Extensions, scope(c)+x.Id)
	return nil, nil
}

func (s *Service) association(c *core.Ctx, id string) (*association, error) {
	if as := s.st.Assocs[scope(c)+id]; as != nil {
		return as, nil
	}
	return nil, notFound("ExtensionAssociation could not be found for account %s.", c.Account)
}

// checkRequired refuses parameters that leave out one the extension version requires.
func checkRequired(v *Extension, given map[string]string, extName string) error {
	for _, k := range core.SortedKeys(v.Parameters) {
		if !v.Parameters[k].Required {
			continue
		}
		if len(given) == 0 {
			return badRequest("Extension %s version %d has required parameters, but no parameters have been supplied", extName, v.VersionNumber)
		}
		if _, ok := given[k]; !ok {
			return badRequest("Parameter %s  is required for extension %s version %d, but a value has not been supplied.", k, v.Id, v.VersionNumber)
		}
	}
	return nil
}

func (s *Service) createAssociation(c *core.Ctx, r *http.Request) (any, error) {
	var in struct {
		ExtensionIdentifier, ResourceIdentifier string
		ExtensionVersionNumber                  int
		Parameters, Tags                        map[string]string
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var v *Extension
	if v = awsExtension(c, in.ExtensionIdentifier); v == nil {
		x, err := s.extension(c, in.ExtensionIdentifier)
		if err != nil {
			return nil, err
		}
		if v = x.version(in.ExtensionVersionNumber); v == nil {
			return nil, notFound("Extension could not be found for account %s.", c.Account)
		}
	}
	if _, err := s.tagsOf(c, in.ResourceIdentifier); err != nil { // the resource must exist
		return nil, err
	}
	if err := checkRequired(v, in.Parameters, v.Name); err != nil {
		return nil, err
	}
	id := newID()
	as := &association{Association{id, v.Arn, in.ResourceIdentifier, c.ARN("appconfig", "extensionassociation/"+id), in.Parameters, v.VersionNumber}, in.Tags}
	s.st.Assocs[scope(c)+id] = as
	return as.Association, nil
}

// associationSummary is what ListExtensionAssociations says of an association.
type associationSummary struct{ ExtensionArn, Id, ResourceArn string }

func (s *Service) listAssociations(c *core.Ctx, r *http.Request) (any, error) {
	q := r.URL.Query()
	s.mu.Lock()
	defer s.mu.Unlock()
	ext := ""
	if id := q.Get("extension_identifier"); id != "" {
		x, err := s.extension(c, id)
		if err != nil {
			return nil, err
		}
		ext = x.Id
	}
	out := []associationSummary{}
	for _, k := range core.SortedKeys(s.st.Assocs) {
		as := s.st.Assocs[k].Association
		version := strconv.Itoa(as.ExtensionVersionNumber)
		if !strings.HasPrefix(k, scope(c)) || cmp.Or(q.Get("resource_identifier"), as.ResourceArn) != as.ResourceArn ||
			ext != "" && !strings.Contains(as.ExtensionArn, "extension/"+ext+"/") || cmp.Or(q.Get("extension_version_number"), version) != version {
			continue
		}
		out = append(out, associationSummary{as.ExtensionArn, as.Id, as.ResourceArn})
	}
	return page(out, r)
}

func (s *Service) getAssociation(c *core.Ctx, r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	as, err := s.association(c, r.PathValue("ExtensionAssociationId"))
	if err != nil {
		return nil, err
	}
	return as.Association, nil
}

func (s *Service) updateAssociation(c *core.Ctx, r *http.Request) (any, error) {
	var in struct{ Parameters map[string]string }
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	as, err := s.association(c, r.PathValue("ExtensionAssociationId"))
	if err != nil {
		return nil, err
	}
	if in.Parameters != nil {
		if x, err := s.extension(c, as.ExtensionArn); err == nil {
			if v := x.version(as.ExtensionVersionNumber); v != nil {
				if err := checkRequired(v, in.Parameters, v.Name); err != nil {
					return nil, err
				}
			}
		}
		as.Parameters = in.Parameters
	}
	return as.Association, nil
}

func (s *Service) deleteAssociation(c *core.Ctx, r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	as, err := s.association(c, r.PathValue("ExtensionAssociationId"))
	if err != nil {
		return nil, err
	}
	delete(s.st.Assocs, scope(c)+as.Id)
	return nil, nil
}
