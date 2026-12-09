package codedeploy

import (
	"cmp"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// This file holds the calls that keep records beside the applications:
// on-premises instances, application revisions and GitHub token names.

// Instance is a registered on-premises instance.
type Instance struct {
	InstanceName   string     `json:"instanceName"`
	IamUserArn     string     `json:"iamUserArn,omitempty"`
	IamSessionArn  string     `json:"iamSessionArn,omitempty"`
	InstanceArn    string     `json:"instanceArn"`
	RegisterTime   core.Time  `json:"registerTime"`
	DeregisterTime *core.Time `json:"deregisterTime,omitempty"`
	Tags           []Tag      `json:"tags"`
}

// Revision is a registered application revision.
type Revision struct {
	Location     json.RawMessage `json:"revisionLocation"`
	Description  string          `json:"description,omitempty"`
	RegisterTime core.Time       `json:"registerTime"`
	FirstUsed    *core.Time      `json:"firstUsedTime,omitempty"`
	LastUsed     *core.Time      `json:"lastUsedTime,omitempty"`
}

var instanceNameRE = regexp.MustCompile(`^[A-Za-z0-9+=,.@_-]+$`)

// checkInstanceName applies the rules CodeDeploy has for an instance name.
func checkInstanceName(name string) error {
	switch {
	case name == "":
		return invalid("InstanceNameRequiredException", "Instance name is missing")
	case strings.HasPrefix(name, "i-"):
		return invalid("InvalidInstanceNameException", `Host name cannot start with "i-"`)
	case !instanceNameRE.MatchString(name) || len(name) > 100:
		return invalid("InvalidInstanceNameException", "Instance name contains invalid characters.")
	}
	return nil
}

func (s *Service) instance(c *core.Ctx, name string) (*Instance, error) {
	if err := checkInstanceName(name); err != nil {
		return nil, err
	}
	if i := s.st.Instances[key(c, name)]; i != nil {
		return i, nil
	}
	return nil, invalid("InstanceNotRegisteredException", "The requested host does not exist. Host: %s", name)
}

func (s *Service) registerInstance(c *core.Ctx, in *struct{ InstanceName, IamUserArn, IamSessionArn string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := checkInstanceName(in.InstanceName); err != nil {
		return nil, err
	}
	switch {
	case in.IamUserArn != "" && in.IamSessionArn != "":
		return nil, invalid("MultipleIamArnsProvidedException", "The on-premises instance could not be registered because both an IAM session ARN and an IAM user ARN were included in the request. Include only one IAM ARN in the request, and then try again.")
	case in.IamUserArn == "" && in.IamSessionArn == "":
		return nil, invalid("IamArnRequiredException", "The on-premises instance could not be registered because no IAM ARN was included in the request. Include either an IAM session ARN or IAM user ARN in the request, and then try again.")
	case in.IamUserArn != "" && !strings.Contains(in.IamUserArn, ":user/"):
		return nil, invalid("InvalidIamUserArnException", "The IAM user ARN %s is not valid.", in.IamUserArn)
	case in.IamSessionArn != "" && !strings.Contains(in.IamSessionArn, ":assumed-role/"):
		return nil, invalid("InvalidIamSessionArnException", "The IAM session ARN %s is not valid.", in.IamSessionArn)
	case s.st.Instances[key(c, in.InstanceName)] != nil:
		return nil, invalid("InstanceNameAlreadyRegisteredException", "Host name has already been registered or recently deregistered")
	}
	for _, o := range s.st.Instances { // one IAM identity registers one instance
		if !strings.HasPrefix(o.InstanceArn, c.ARN("codedeploy", "instance/")) {
			continue
		}
		if in.IamUserArn != "" && o.IamUserArn == in.IamUserArn {
			return nil, invalid("IamUserArnAlreadyRegisteredException", "The on-premises instance could not be registered because the request included an IAM user ARN that has already been used to register an instance. Include either a different IAM user ARN or IAM session ARN in the request, and then try again.")
		}
		if in.IamSessionArn != "" && o.IamSessionArn == in.IamSessionArn {
			return nil, invalid("IamSessionArnAlreadyRegisteredException", "The on-premises instance could not be registered because the request included an IAM session ARN that has already been used to register a different instance. Include either a different IAM session ARN or IAM user ARN in the request, and then try again.")
		}
	}
	arn := c.ARN("codedeploy", "instance/"+in.InstanceName+"_"+core.UUID())
	s.st.Instances[key(c, in.InstanceName)] = &Instance{InstanceName: in.InstanceName, IamUserArn: in.IamUserArn, IamSessionArn: in.IamSessionArn,
		InstanceArn: arn, RegisterTime: core.Time(time.Now()), Tags: []Tag{}}
	return nil, nil
}

func (s *Service) deregisterInstance(c *core.Ctx, in *struct{ InstanceName string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := checkInstanceName(in.InstanceName); err != nil {
		return nil, err
	}
	delete(s.st.Instances, key(c, in.InstanceName))
	return nil, nil
}

func (s *Service) getInstance(c *core.Ctx, in *struct{ InstanceName string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	i, err := s.instance(c, in.InstanceName)
	if err != nil {
		return nil, err
	}
	return map[string]any{"instanceInfo": snap(i)}, nil
}

func (s *Service) batchGetInstances(c *core.Ctx, in *struct{ InstanceNames []string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case len(in.InstanceNames) == 0:
		return nil, invalid("InstanceNameRequiredException", "Instance name is missing")
	case len(in.InstanceNames) > 100:
		return nil, invalid("BatchLimitExceededException", "BatchGet size limit is 100")
	}
	list := []*Instance{}
	for _, n := range in.InstanceNames {
		if i := s.st.Instances[key(c, n)]; i != nil {
			list = append(list, i)
		}
	}
	return map[string]any{"instanceInfos": snap(list)}, nil
}

// TagFilter selects instances by tag key and value.
type TagFilter struct{ Key, Value, Type string }

func (f TagFilter) matches(tags []Tag) bool {
	return slices.ContainsFunc(tags, func(t Tag) bool {
		switch f.Type {
		case "KEY_ONLY":
			return t.Key == f.Key
		case "VALUE_ONLY":
			return t.Value == f.Value
		}
		return t.Key == f.Key && t.Value == f.Value
	})
}

func (s *Service) listInstances(c *core.Ctx, in *struct {
	RegistrationStatus string
	TagFilters         []TagFilter
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if in.RegistrationStatus != "" && in.RegistrationStatus != "Registered" && in.RegistrationStatus != "Deregistered" {
		return nil, invalid("InvalidRegistrationStatusException", "Registration status %s is not valid.", in.RegistrationStatus)
	}
	names := []string{}
	// Deregistering purges the record, so "Deregistered" never lists anything.
	for _, k := range core.SortedKeys(s.st.Instances) {
		i := s.st.Instances[k]
		if !strings.HasPrefix(k, key(c)) || in.RegistrationStatus == "Deregistered" {
			continue
		}
		if slices.ContainsFunc(in.TagFilters, func(f TagFilter) bool { return !f.matches(i.Tags) }) {
			continue
		}
		names = append(names, i.InstanceName)
	}
	return map[string]any{"instanceNames": names}, nil
}

// instanceTags checks the names and tags of a tag change and returns the instances.
func (s *Service) instanceTags(c *core.Ctx, names []string, tags []Tag, needValue bool) ([]*Instance, error) {
	switch {
	case len(names) == 0:
		return nil, invalid("InstanceNameRequiredException", "Instance name is missing")
	case len(tags) == 0:
		return nil, invalid("TagRequiredException", "A tag was not specified.")
	case len(names) > 10:
		return nil, invalid("InstanceLimitExceededException", "The maximum number of allowed on-premises instances in a single call was exceeded.")
	}
	for _, t := range tags {
		if t.Key == "" {
			return nil, invalid("InvalidTagException", "The specified tag is not valid: key is empty.")
		}
	}
	list := []*Instance{}
	for _, n := range names {
		if err := checkInstanceName(n); err != nil {
			return nil, err
		}
		i := s.st.Instances[key(c, n)]
		if i == nil {
			return nil, invalid("InstanceNotRegisteredException", "Host %s is not registered", n)
		}
		list = append(list, i)
	}
	return list, nil
}

func (s *Service) addInstanceTags(c *core.Ctx, in *struct {
	InstanceNames []string
	Tags          []Tag
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	list, err := s.instanceTags(c, in.InstanceNames, in.Tags, true)
	if err != nil {
		return nil, err
	}
	for _, i := range list {
		for _, t := range in.Tags {
			i.Tags = append(slices.DeleteFunc(i.Tags, func(x Tag) bool { return x.Key == t.Key }), t)
		}
	}
	return nil, nil
}

func (s *Service) removeInstanceTags(c *core.Ctx, in *struct {
	InstanceNames []string
	Tags          []Tag
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	list, err := s.instanceTags(c, in.InstanceNames, in.Tags, false)
	if err != nil {
		return nil, err
	}
	for _, i := range list {
		for _, t := range in.Tags {
			i.Tags = slices.DeleteFunc(i.Tags, func(x Tag) bool { return x.Key == t.Key && x.Value == t.Value })
		}
	}
	return nil, nil
}

// ---- GitHub account tokens ----

// No call adds a token (it needs a GitHub OAuth flow), so the list is always
// empty and a delete echoes the name.

func (s *Service) listTokens(*core.Ctx, *struct{}) (any, error) {
	return map[string]any{"tokenNameList": []string{}}, nil
}

func (s *Service) deleteToken(_ *core.Ctx, in *struct{ TokenName string }) (any, error) {
	if in.TokenName == "" {
		return nil, invalid("GitHubAccountTokenNameRequiredException", "Token name is missing")
	}
	return map[string]any{"tokenName": in.TokenName}, nil
}

// ---- application revisions ----

// revisionID is what makes two revision locations the same revision.
func revisionID(raw json.RawMessage) (string, error) {
	var r struct {
		RevisionType string
		S3Location   struct{ Bucket, Key, BundleType, Version, ETag string }
		GitHub       struct{ Repository, CommitID string } `json:"gitHubLocation"`
		AppSpec      struct{ Sha256, Content string }      `json:"appSpecContent"`
		String       struct{ Sha256, Content string }
	}
	if len(raw) == 0 || json.Unmarshal(raw, &r) != nil {
		return "", invalid("RevisionRequiredException", "The revision was not specified.")
	}
	switch r.RevisionType {
	case "S3":
		l := r.S3Location
		if l.Bucket == "" || l.Key == "" {
			return "", invalid("InvalidRevisionException", "The revision is not valid: an S3 revision needs a bucket and a key.")
		}
		return strings.Join([]string{"S3", l.Bucket, l.Key, l.Version, l.ETag}, "\x00"), nil
	case "GitHub":
		if r.GitHub.Repository == "" || r.GitHub.CommitID == "" {
			return "", invalid("InvalidRevisionException", "The revision is not valid: a GitHub revision needs a repository and a commit ID.")
		}
		return "GitHub\x00" + r.GitHub.Repository + "\x00" + r.GitHub.CommitID, nil
	case "AppSpecContent":
		return "AppSpecContent\x00" + cmp.Or(r.AppSpec.Sha256, r.AppSpec.Content), nil
	case "String":
		return "String\x00" + cmp.Or(r.String.Sha256, r.String.Content), nil
	}
	return "", invalid("InvalidRevisionException", "The revision is not valid: revisionType %q is not supported.", r.RevisionType)
}

// revision finds a registered revision; lock held.
func (s *Service) revision(c *core.Ctx, app string, raw json.RawMessage) (*Revision, error) {
	id, err := revisionID(raw)
	if err != nil {
		return nil, err
	}
	for _, r := range s.st.Revisions[key(c, app)] {
		if rid, _ := revisionID(r.Location); rid == id {
			return r, nil
		}
	}
	return nil, invalid("RevisionDoesNotExistException", "No application revision found for revision.")
}

// useRevision registers a revision, or marks it used; lock held.
func (s *Service) useRevision(c *core.Ctx, app string, raw json.RawMessage, desc string, used bool) {
	r, err := s.revision(c, app, raw)
	now := core.Time(time.Now())
	if err != nil {
		r = &Revision{Location: raw, RegisterTime: now}
		s.st.Revisions[key(c, app)] = append(s.st.Revisions[key(c, app)], r)
	}
	if desc != "" {
		r.Description = desc
	}
	if used {
		r.FirstUsed, r.LastUsed = cmp.Or(r.FirstUsed, &now), &now
	}
}

func (s *Service) registerRevision(c *core.Ctx, in *struct {
	ApplicationName, Description string
	Revision                     json.RawMessage
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.app(c, in.ApplicationName); err != nil {
		return nil, err
	}
	if len(in.Description) > 512 {
		return nil, invalid("DescriptionTooLongException", "Revision description has a maximum length of 512")
	}
	if _, err := revisionID(in.Revision); err != nil {
		return nil, err
	}
	s.useRevision(c, in.ApplicationName, in.Revision, in.Description, false)
	return nil, nil
}

// info is a revision's GenericRevisionInfo, with the groups that deployed it.
func (r *Revision) info() map[string]any {
	m := map[string]any{"description": r.Description, "registerTime": r.RegisterTime, "deploymentGroups": []string{}}
	if r.FirstUsed != nil {
		m["firstUsedTime"], m["lastUsedTime"] = r.FirstUsed, r.LastUsed
	}
	return m
}

func (s *Service) getRevision(c *core.Ctx, in *struct {
	ApplicationName string
	Revision        json.RawMessage
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.app(c, in.ApplicationName); err != nil {
		return nil, err
	}
	r, err := s.revision(c, in.ApplicationName, in.Revision)
	if err != nil {
		return nil, err
	}
	return map[string]any{"applicationName": in.ApplicationName, "revision": snap(r.Location), "revisionInfo": snap(r.info())}, nil
}

func (s *Service) batchGetRevisions(c *core.Ctx, in *struct {
	ApplicationName string
	Revisions       []json.RawMessage
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.app(c, in.ApplicationName); err != nil {
		return nil, err
	}
	if len(in.Revisions) == 0 {
		return nil, invalid("RevisionRequiredException", "The revision was not specified.")
	}
	list := []map[string]any{}
	for _, raw := range in.Revisions {
		if r, err := s.revision(c, in.ApplicationName, raw); err == nil {
			list = append(list, map[string]any{"revisionLocation": snap(r.Location), "genericRevisionInfo": snap(r.info())})
		}
	}
	return map[string]any{"applicationName": in.ApplicationName, "revisions": list, "errorMessage": ""}, nil
}

func (s *Service) listRevisions(c *core.Ctx, in *struct {
	ApplicationName, SortBy, SortOrder, S3Bucket, S3KeyPrefix, Deployed string
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.app(c, in.ApplicationName); err != nil {
		return nil, err
	}
	if in.S3KeyPrefix != "" && in.S3Bucket == "" {
		return nil, invalid("BucketNameFilterRequiredException", "S3 object key prefix filter specified without specifying bucket name")
	}
	list := []*Revision{}
	for _, r := range s.st.Revisions[key(c, in.ApplicationName)] {
		var l struct {
			S3Location struct{ Bucket, Key string }
		}
		json.Unmarshal(r.Location, &l)
		if in.S3Bucket != "" && l.S3Location.Bucket != in.S3Bucket || !strings.HasPrefix(l.S3Location.Key, in.S3KeyPrefix) {
			continue
		}
		list = append(list, r)
	}
	at := func(r *Revision) time.Time {
		switch {
		case in.SortBy == "firstUsedTime" && r.FirstUsed != nil:
			return time.Time(*r.FirstUsed)
		case in.SortBy == "lastUsedTime" && r.LastUsed != nil:
			return time.Time(*r.LastUsed)
		}
		return time.Time(r.RegisterTime)
	}
	slices.SortStableFunc(list, func(a, b *Revision) int {
		if in.SortOrder == "descending" {
			return at(b).Compare(at(a))
		}
		return at(a).Compare(at(b))
	})
	out := []json.RawMessage{}
	for _, r := range list {
		out = append(out, r.Location)
	}
	return map[string]any{"revisions": out}, nil
}
