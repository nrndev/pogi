package redshift

// Resources that are settings in pogi: resource policies, HSM, authentication profiles, usage limits,
// scheduled actions, event subscriptions, endpoint access and partners. They keep state, and fail as AWS does.

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/aws/rds"
	"github.com/nrndev/pogi/internal/core"
)

type extras struct {
	Policies  map[string]string           `json:"policies"` // resource ARN → policy
	HsmCerts  map[string]*HsmCert         `json:"hsmCerts"`
	HsmConfs  map[string]*HsmConf         `json:"hsmConfs"`
	AuthProf  map[string]*AuthProfile     `json:"authProfiles"`
	Limits    map[string]*UsageLimit      `json:"usageLimits"`
	Actions   map[string]*ScheduledAction `json:"scheduledActions"`
	Subs      map[string]*EventSub        `json:"eventSubscriptions"`
	Endpoints map[string]*EndpointAccess  `json:"endpoints"`
	Auths     map[string]*EndpointAuth    `json:"endpointAuthorizations"`
	Partners  map[string]*Partner         `json:"partners"`
	Domains   map[string]*Domain          `json:"customDomains"`
}

func newExtras() extras {
	return extras{map[string]string{}, map[string]*HsmCert{}, map[string]*HsmConf{}, map[string]*AuthProfile{}, map[string]*UsageLimit{},
		map[string]*ScheduledAction{}, map[string]*EventSub{}, map[string]*EndpointAccess{}, map[string]*EndpointAuth{}, map[string]*Partner{}, map[string]*Domain{}}
}

type HsmCert struct {
	HsmClientCertificateIdentifier, HsmClientCertificatePublicKey string
	Tags                                                          []rds.Tag `query:",empty"`
}
type HsmConf struct {
	HsmConfigurationIdentifier, Description, HsmIpAddress, HsmPartitionName string
	Tags                                                                    []rds.Tag `query:",empty"`
}
type AuthProfile struct{ AuthenticationProfileName, AuthenticationProfileContent string }
type UsageLimit struct {
	UsageLimitId, ClusterIdentifier, FeatureType, LimitType string
	Amount                                                  int64
	Period, BreachAction                                    string
	Tags                                                    []rds.Tag `query:",empty"`
}
type ScheduledAction struct {
	ScheduledActionName        string
	TargetAction               *ActionType
	Schedule, IamRole          string
	ScheduledActionDescription string
	State                      string
	NextInvocations            []time.Time `query:",empty"`
	StartTime, EndTime         *time.Time  `json:",omitempty"`
}
type ActionType struct {
	ResizeCluster *struct {
		ClusterIdentifier, ClusterType, NodeType string
		NumberOfNodes                            int
		Classic                                  bool
	} `json:",omitempty"`
	PauseCluster  *struct{ ClusterIdentifier string } `json:",omitempty"`
	ResumeCluster *struct{ ClusterIdentifier string } `json:",omitempty"`
}
type EventSub struct {
	CustomerAwsId, CustSubscriptionId, SnsTopicArn, Status string
	SubscriptionCreationTime                               time.Time
	SourceType                                             string
	SourceIdsList, EventCategoriesList                     []string
	Severity                                               string
	Enabled                                                bool
	Tags                                                   []rds.Tag `query:",empty"`
}
type EndpointAccess struct {
	ClusterIdentifier, ResourceOwner, SubnetGroupName, EndpointStatus, EndpointName string
	EndpointCreateTime                                                              time.Time
	Port                                                                            int
	Address                                                                         string
	VpcSecurityGroups                                                               []rds.VpcSecurityGroup `query:",empty"`
	VpcEndpoint                                                                     *VpcEndpoint
}
type EndpointAuth struct {
	Grantor, Grantee, ClusterIdentifier string
	AuthorizeTime                       time.Time
	ClusterStatus, Status               string
	AllowedAllVPCs                      bool
	AllowedVPCs                         []string `query:",empty"`
	EndpointCount                       int
}
type Partner struct {
	DatabaseName, PartnerName, Status, StatusMessage string
	CreatedAt, UpdatedAt                             time.Time
	Cluster                                          string `json:"cluster" query:"-"`
}
type Domain struct {
	CustomDomainName, CustomDomainCertificateArn, ClusterIdentifier string
	CustomDomainCertExpiryTime                                      time.Time
}

// ---- resource policies ----

// pretty writes JSON the way AWS stores a policy (Jackson's pretty printer): "key" : value, arrays in one line.
func pretty(raw string) (string, error) {
	d := json.NewDecoder(strings.NewReader(raw))
	var b strings.Builder
	var val func(depth int, key string) error
	val = func(depth int, key string) error {
		tok, err := d.Token()
		if err != nil {
			return err
		}
		switch t := tok.(type) {
		case json.Delim:
			ind := strings.Repeat("  ", depth+1)
			if t == '{' {
				if !d.More() {
					d.Token()
					b.WriteString("{ }")
					return nil
				}
				b.WriteString("{")
				for first := true; d.More(); first = false {
					if !first {
						b.WriteString(",")
					}
					k, _ := d.Token()
					kb := jsonText(k)
					b.WriteString("\n" + ind + kb + " : ")
					if err := val(depth+1, k.(string)); err != nil {
						return err
					}
				}
				d.Token()
				b.WriteString("\n" + strings.Repeat("  ", depth) + "}")
				return nil
			}
			// AWS stores a one-element Action, Resource or Principal array as a plain value.
			outer := b.String()
			b.Reset()
			n := 0
			for d.More() {
				if n > 0 {
					b.WriteString(", ")
				}
				n++
				if err := val(depth, ""); err != nil {
					return err
				}
			}
			d.Token()
			items := b.String()
			b.Reset()
			b.WriteString(outer)
			if n == 1 && slices.Contains([]string{"Action", "NotAction", "Resource", "NotResource", "AWS"}, key) {
				b.WriteString(items)
			} else {
				b.WriteString("[ " + items + " ]")
			}
		default:
			b.WriteString(jsonText(t))
		}
		return nil
	}
	if err := val(0, ""); err != nil {
		return "", err
	}
	if _, err := d.Token(); err != io.EOF {
		return "", fmt.Errorf("trailing data")
	}
	return b.String(), nil
}

// policyArn checks that an ARN names a resource a policy can be attached to.
func policyArn(arn string) error {
	svc, _, _, res, ok := core.ParseARN(arn)
	kind, _, _ := strings.Cut(strings.ReplaceAll(res, "/", ":"), ":")
	if ok && (svc == "redshift" || svc == "redshift-serverless") && (kind == "cluster" || kind == "snapshot") {
		return invalid("Resource type %s isn't supported for the resource policy. Choose another resource type.", kind)
	}
	if !ok || (svc != "redshift" && svc != "redshift-serverless") || !slices.Contains([]string{"namespace", "snapshotgroup"}, kind) {
		return invalid("Tagging is not supported for this type of resource: '%s' (the ARN is potentially malformed, please check the ARN documentation for more information)", kind)
	}
	return nil
}

type policyInput struct{ ResourceArn, Policy string }

type resourcePolicy struct{ ResourceArn, Policy string }

func (s *Service) putPolicy(c *core.Ctx, in *policyInput) (any, error) {
	if err := policyArn(in.ResourceArn); err != nil {
		return nil, err
	}
	p, err := pretty(in.Policy)
	if err != nil || !strings.HasPrefix(p, "{") {
		return nil, fault("InvalidPolicyFault", 400, "The resource policy can't be parsed.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.st.Extra.Policies[in.ResourceArn] = p
	return map[string]any{"ResourcePolicy": resourcePolicy{in.ResourceArn, p}}, nil
}

func (s *Service) getPolicy(c *core.Ctx, in *policyInput) (any, error) {
	if err := policyArn(in.ResourceArn); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.st.Extra.Policies[in.ResourceArn]
	if !ok {
		return nil, fault("ResourceNotFoundFault", 404, "The requested resource policy doesn\u2019t exist.")
	}
	return map[string]any{"ResourcePolicy": resourcePolicy{in.ResourceArn, p}}, nil
}

func (s *Service) deletePolicy(c *core.Ctx, in *policyInput) (any, error) {
	if err := policyArn(in.ResourceArn); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.st.Extra.Policies[in.ResourceArn]; !ok {
		return nil, fault("ResourceNotFoundFault", 404, "The requested resource policy doesn\u2019t exist.")
	}
	delete(s.st.Extra.Policies, in.ResourceArn)
	return nil, nil
}

// ---- HSM ----

func (s *Service) createHsmCert(c *core.Ctx, in *struct {
	HsmClientCertificateIdentifier string
	Tags                           []rds.Tag
}) (any, error) {
	if err := checkNewTags(in.Tags); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	k := key(c, in.HsmClientCertificateIdentifier)
	if s.st.Extra.HsmCerts[k] != nil {
		return nil, fault("HsmClientCertificateAlreadyExistsFault", 400, "Cannot create the HSM client certificate because a certificate with the identifier %s already exists.", in.HsmClientCertificateIdentifier)
	}
	h := &HsmCert{in.HsmClientCertificateIdentifier, "-----BEGIN CERTIFICATE-----\n" + core.RandString(64, core.AlphaNum) + "\n-----END CERTIFICATE-----\n", rds.AddTags(nil, in.Tags)}
	s.st.Extra.HsmCerts[k] = h
	return map[string]any{"HsmClientCertificate": rds.Clone(h)}, nil
}

func (s *Service) describeHsmCerts(c *core.Ctx, in *describeInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var list []*HsmCert
	for k, h := range s.st.Extra.HsmCerts {
		if mine(c, k) && (in.HsmClientCertificateIdentifier == "" || strings.EqualFold(h.HsmClientCertificateIdentifier, in.HsmClientCertificateIdentifier)) {
			list = append(list, h)
		}
	}
	return listPage(list, "HsmClientCertificates", func(h *HsmCert) string { return h.HsmClientCertificateIdentifier }, in, len(list) == 0 && in.HsmClientCertificateIdentifier != "",
		fault("HsmClientCertificateNotFoundFault", 400, "HSM client certificate '%s' not found.", in.HsmClientCertificateIdentifier))
}

func (s *Service) deleteHsmCert(c *core.Ctx, in *struct{ HsmClientCertificateIdentifier string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := key(c, in.HsmClientCertificateIdentifier)
	if s.st.Extra.HsmCerts[k] == nil {
		return nil, fault("HsmClientCertificateNotFoundFault", 400, "HSM client certificate not found: %s", in.HsmClientCertificateIdentifier)
	}
	delete(s.st.Extra.HsmCerts, k)
	return nil, nil
}

func (s *Service) createHsmConf(c *core.Ctx, in *struct {
	HsmConfigurationIdentifier, Description, HsmIpAddress, HsmPartitionName string
	Tags                                                                    []rds.Tag
}) (any, error) {
	if err := checkNewTags(in.Tags); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	k := key(c, in.HsmConfigurationIdentifier)
	if s.st.Extra.HsmConfs[k] != nil {
		return nil, fault("HsmConfigurationAlreadyExistsFault", 400, "Cannot create the HSM configuration because a configuration with the identifier %s already exists.", in.HsmConfigurationIdentifier)
	}
	n := 0
	for k := range s.st.Extra.HsmConfs {
		if mine(c, k) {
			n++
		}
	}
	if n >= 10 { // AWS's default quota
		return nil, fault("HsmConfigurationQuotaExceededFault", 400, "Cannot create more than %d HSM configurations.", n)
	}
	h := &HsmConf{in.HsmConfigurationIdentifier, in.Description, in.HsmIpAddress, in.HsmPartitionName, rds.AddTags(nil, in.Tags)}
	s.st.Extra.HsmConfs[k] = h
	return map[string]any{"HsmConfiguration": rds.Clone(h)}, nil
}

func (s *Service) describeHsmConfs(c *core.Ctx, in *describeInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var list []*HsmConf
	for k, h := range s.st.Extra.HsmConfs {
		if mine(c, k) && (in.HsmConfigurationIdentifier == "" || strings.EqualFold(h.HsmConfigurationIdentifier, in.HsmConfigurationIdentifier)) {
			list = append(list, h)
		}
	}
	return listPage(list, "HsmConfigurations", func(h *HsmConf) string { return h.HsmConfigurationIdentifier }, in, len(list) == 0 && in.HsmConfigurationIdentifier != "",
		fault("HsmConfigurationNotFoundFault", 400, "HSM configuration '%s' not found.", in.HsmConfigurationIdentifier))
}

func (s *Service) deleteHsmConf(c *core.Ctx, in *struct{ HsmConfigurationIdentifier string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := key(c, in.HsmConfigurationIdentifier)
	if s.st.Extra.HsmConfs[k] == nil {
		return nil, fault("HsmConfigurationNotFoundFault", 400, "HSM configuration not found: %s", in.HsmConfigurationIdentifier)
	}
	delete(s.st.Extra.HsmConfs, k)
	return nil, nil
}

// listPage pages a list under name, or answers notFound when missing is true.
func listPage[T any](list []T, name string, key func(T) string, in *describeInput, missing bool, notFound error) (any, error) {
	if missing {
		return nil, notFound
	}
	list, marker, err := page(list, key, in.Marker, in.MaxRecords)
	if err != nil {
		return nil, err
	}
	return map[string]any{name: listed(each(list, func(v T) T { return v })), "Marker": marker}, nil
}

// ---- authentication profiles ----

const badProfile = "The profile map file doesn't contain valid content in JSON format. Edit the map file to add valid content in JSON format or specify another map file that contains valid content in JSON format. You can include a path to the file. Instead of a file, you can specify a JSON string."

func checkProfile(content string) error {
	var m map[string]any
	if json.Unmarshal([]byte(content), &m) != nil || len(m) == 0 {
		return fault("InvalidAuthenticationProfileRequestFault", 400, "%s", badProfile)
	}
	return nil
}

func (s *Service) createProfile(c *core.Ctx, in *AuthProfile) (any, error) {
	if err := checkProfile(in.AuthenticationProfileContent); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	k := key(c, in.AuthenticationProfileName)
	if s.st.Extra.AuthProf[k] != nil {
		return nil, fault("AuthenticationProfileAlreadyExistsFault", 400, "The authentication profile already exists.")
	}
	s.st.Extra.AuthProf[k] = in
	return rds.Clone(in), nil
}

func (s *Service) modifyProfile(c *core.Ctx, in *AuthProfile) (any, error) {
	if err := checkProfile(in.AuthenticationProfileContent); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	k := key(c, in.AuthenticationProfileName)
	if s.st.Extra.AuthProf[k] == nil {
		return nil, fault("AuthenticationProfileNotFoundFault", 404, "The authentication profile does not exist. Check the name and try the operation again.")
	}
	s.st.Extra.AuthProf[k] = in
	return rds.Clone(in), nil
}

func (s *Service) describeProfiles(c *core.Ctx, in *struct{ AuthenticationProfileName string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var list []*AuthProfile
	for k, p := range s.st.Extra.AuthProf {
		if mine(c, k) && (in.AuthenticationProfileName == "" || p.AuthenticationProfileName == strings.ToLower(in.AuthenticationProfileName) || p.AuthenticationProfileName == in.AuthenticationProfileName) {
			list = append(list, p)
		}
	}
	if len(list) == 0 && in.AuthenticationProfileName != "" {
		return nil, fault("AuthenticationProfileNotFoundFault", 404, "The authentication profile does not exist. Check the name and try the operation again.")
	}
	slices.SortFunc(list, func(a, b *AuthProfile) int {
		return strings.Compare(a.AuthenticationProfileName, b.AuthenticationProfileName)
	})
	return map[string]any{"AuthenticationProfiles": listed(list)}, nil
}

func (s *Service) deleteProfile(c *core.Ctx, in *struct{ AuthenticationProfileName string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := key(c, in.AuthenticationProfileName)
	if s.st.Extra.AuthProf[k] == nil {
		return nil, fault("AuthenticationProfileNotFoundFault", 404, "The authentication profile does not exist. Check the name and try the operation again.")
	}
	delete(s.st.Extra.AuthProf, k)
	return map[string]string{"AuthenticationProfileName": in.AuthenticationProfileName}, nil
}

// ---- usage limits ----

func (s *Service) createLimit(c *core.Ctx, in *struct {
	ClusterIdentifier, FeatureType, LimitType, Period, BreachAction string
	Amount                                                          int64
	Tags                                                            []rds.Tag
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.cluster(c, in.ClusterIdentifier); err != nil {
		return nil, err
	}
	if !slices.Contains([]string{"spectrum", "concurrency-scaling", "cross-region-datasharing"}, in.FeatureType) {
		return nil, invalid("Invalid feature type: %s", in.FeatureType)
	}
	if !slices.Contains([]string{"time", "data-scanned"}, in.LimitType) {
		return nil, invalid("Invalid limit type: %s", in.LimitType)
	}
	if in.Amount <= 0 {
		return nil, fault("InvalidUsageLimit", 400, "Usage limit amount must be positive.")
	}
	id := core.UUID()
	u := &UsageLimit{id, strings.ToLower(in.ClusterIdentifier), in.FeatureType, in.LimitType, in.Amount, cmp.Or(in.Period, "monthly"), cmp.Or(in.BreachAction, "log"), rds.AddTags(nil, in.Tags)}
	s.st.Extra.Limits[key(c, id)] = u
	return rds.Clone(u), nil
}

func (s *Service) describeLimits(c *core.Ctx, in *struct {
	UsageLimitId, ClusterIdentifier, FeatureType, Marker string
	MaxRecords                                           int
	TagKeys, TagValues                                   []string
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var list []*UsageLimit
	for k, u := range s.st.Extra.Limits {
		if mine(c, k) && (in.UsageLimitId == "" || u.UsageLimitId == in.UsageLimitId) && (in.ClusterIdentifier == "" || u.ClusterIdentifier == strings.ToLower(in.ClusterIdentifier)) &&
			(in.FeatureType == "" || u.FeatureType == in.FeatureType) && hasTags(u.Tags, in.TagKeys, in.TagValues) {
			list = append(list, u)
		}
	}
	list, marker, err := page(list, func(u *UsageLimit) string { return u.UsageLimitId }, in.Marker, in.MaxRecords)
	if err != nil {
		return nil, err
	}
	return map[string]any{"UsageLimits": listed(each(list, rds.Clone[UsageLimit])), "Marker": marker}, nil
}

func (s *Service) modifyLimit(c *core.Ctx, in *struct {
	UsageLimitId, BreachAction string
	Amount                     *int64
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u := s.st.Extra.Limits[key(c, in.UsageLimitId)]
	if u == nil {
		return nil, fault("UsageLimitNotFound", 404, "Usage limit %s is not found", in.UsageLimitId)
	}
	if in.Amount != nil {
		if *in.Amount <= 0 {
			return nil, fault("InvalidUsageLimit", 400, "Usage limit amount must be positive.")
		}
		u.Amount = *in.Amount
	}
	u.BreachAction = cmp.Or(in.BreachAction, u.BreachAction)
	return rds.Clone(u), nil
}

func (s *Service) deleteLimit(c *core.Ctx, in *struct{ UsageLimitId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := key(c, in.UsageLimitId)
	if s.st.Extra.Limits[k] == nil {
		return nil, fault("UsageLimitNotFound", 404, "Usage limit %s is not found", in.UsageLimitId)
	}
	delete(s.st.Extra.Limits, k)
	return nil, nil
}

// ---- scheduled actions ----

var actionSchedule = regexp.MustCompile(`^(at\(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\)|cron\(.+\))$`)

// roleTrustsScheduler asks IAM whether a role exists and lets the Redshift scheduler assume it. Without IAM it says yes.
func (s *Service) roleTrustsScheduler(c *core.Ctx, arn string) bool {
	_, _, _, res, ok := core.ParseARN(arn)
	if !ok {
		return false
	}
	form := url.Values{"Action": {"GetRole"}, "Version": {"2010-05-08"}, "RoleName": {res[strings.LastIndex(res, "/")+1:]}}
	st, _, body := s.hub.Do(c.Account, c.Region, "iam", http.MethodPost, "/", http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}, []byte(form.Encode()))
	switch {
	case st == http.StatusOK:
		doc, _ := url.QueryUnescape(string(bytes.ReplaceAll(body, []byte("+"), []byte("%2B"))))
		return strings.Contains(doc, "scheduler.redshift.amazonaws.com")
	case st == http.StatusNotFound || st == http.StatusBadRequest && bytes.Contains(body, []byte("NoSuchEntity")):
		return false
	}
	return true
}

type actionInput struct {
	ScheduledActionName, Schedule, IamRole, ScheduledActionDescription string
	TargetAction                                                       *ActionType
	Enable                                                             *bool
	StartTime, EndTime                                                 *time.Time
}

func (s *Service) createAction(c *core.Ctx, in *actionInput) (any, error) {
	if !s.roleTrustsScheduler(c, in.IamRole) {
		return nil, invalid("The IAM role %s is not valid. The IAM role must delegate access to Amazon Redshift scheduler.", in.IamRole)
	}
	if !actionSchedule.MatchString(in.Schedule) {
		return nil, fault("InvalidSchedule", 400, "The schedule %s is not valid.", in.Schedule)
	}
	if in.TargetAction == nil || in.TargetAction.ResizeCluster == nil && in.TargetAction.PauseCluster == nil && in.TargetAction.ResumeCluster == nil {
		return nil, fault("InvalidScheduledAction", 400, "The target action must be a resize, pause or resume of a cluster.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	k := key(c, in.ScheduledActionName)
	if s.st.Extra.Actions[k] != nil {
		return nil, fault("ScheduledActionAlreadyExists", 400, "The scheduled action %s already exists.", in.ScheduledActionName)
	}
	a := &ScheduledAction{ScheduledActionName: in.ScheduledActionName, TargetAction: in.TargetAction, Schedule: in.Schedule, IamRole: in.IamRole,
		ScheduledActionDescription: in.ScheduledActionDescription, State: onOff(in.Enable == nil || *in.Enable, "ACTIVE", "DISABLED"), StartTime: in.StartTime, EndTime: in.EndTime}
	s.st.Extra.Actions[k] = a
	return rds.Clone(a), nil
}

func (s *Service) modifyAction(c *core.Ctx, in *actionInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.st.Extra.Actions[key(c, in.ScheduledActionName)]
	if a == nil {
		return nil, fault("ScheduledActionNotFound", 400, "The scheduled action %s was not found.", in.ScheduledActionName)
	}
	if in.Schedule != "" && !actionSchedule.MatchString(in.Schedule) {
		return nil, fault("InvalidSchedule", 400, "The schedule %s is not valid.", in.Schedule)
	}
	a.Schedule, a.IamRole = cmp.Or(in.Schedule, a.Schedule), cmp.Or(in.IamRole, a.IamRole)
	a.ScheduledActionDescription = cmp.Or(in.ScheduledActionDescription, a.ScheduledActionDescription)
	if in.TargetAction != nil {
		a.TargetAction = in.TargetAction
	}
	if in.Enable != nil {
		a.State = onOff(*in.Enable, "ACTIVE", "DISABLED")
	}
	return rds.Clone(a), nil
}

func (s *Service) describeActions(c *core.Ctx, in *struct {
	ScheduledActionName, TargetActionType, Marker string
	Active                                        *bool
	MaxRecords                                    int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var list []*ScheduledAction
	for k, a := range s.st.Extra.Actions {
		if mine(c, k) && (in.ScheduledActionName == "" || a.ScheduledActionName == in.ScheduledActionName) && (in.Active == nil || *in.Active == (a.State == "ACTIVE")) {
			list = append(list, a)
		}
	}
	if len(list) == 0 && in.ScheduledActionName != "" {
		return nil, fault("ScheduledActionNotFound", 400, "The scheduled action %s was not found.", in.ScheduledActionName)
	}
	list, marker, err := page(list, func(a *ScheduledAction) string { return a.ScheduledActionName }, in.Marker, in.MaxRecords)
	if err != nil {
		return nil, err
	}
	return map[string]any{"ScheduledActions": listed(each(list, rds.Clone[ScheduledAction])), "Marker": marker}, nil
}

func (s *Service) deleteAction(c *core.Ctx, in *struct{ ScheduledActionName string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := key(c, in.ScheduledActionName)
	if s.st.Extra.Actions[k] == nil {
		return nil, fault("ScheduledActionNotFound", 400, "The scheduled action %s was not found.", in.ScheduledActionName)
	}
	delete(s.st.Extra.Actions, k)
	return nil, nil
}

// ---- event subscriptions and events ----

func (s *Service) topicExists(c *core.Ctx, arn string) bool {
	_, region, account, _, ok := core.ParseARN(arn)
	if !ok {
		return false
	}
	form := url.Values{"Action": {"GetTopicAttributes"}, "Version": {"2010-03-31"}, "TopicArn": {arn}}
	st, _, body := s.hub.Do(account, region, "sns", http.MethodPost, "/", http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}, []byte(form.Encode()))
	return st == http.StatusOK || !bytes.Contains(body, []byte("NotFound"))
}

type subInput struct {
	SubscriptionName, SnsTopicArn, SourceType, Severity string
	SourceIds, EventCategories                          []string
	Enabled                                             *bool
	Tags                                                []rds.Tag
}

func (s *Service) checkSub(c *core.Ctx, in *subInput) error {
	switch {
	case in.SourceType != "" && !slices.Contains(eventSourceTypes, in.SourceType):
		return invalid("Invalid event source type. Valid types are '%s'", strings.Join(eventSourceTypes, "', '"))
	case len(in.SourceIds) > 0 && in.SourceType == "":
		return combo("Cannot specify source ids without a source type")
	case in.Severity != "" && in.Severity != "INFO" && in.Severity != "ERROR":
		return fault("SubscriptionSeverityNotFound", 404, "Severity '%s' was not recognized.", in.Severity)
	}
	for _, cat := range in.EventCategories {
		found := false
		for _, src := range eventCatalog {
			for _, e := range src.Events {
				found = found || e.Category == cat && (in.SourceType == "" || in.SourceType == src.SourceType)
			}
		}
		if !found {
			return fault("SubscriptionCategoryNotFound", 404, "Category '%s' was not recognized.", cat)
		}
	}
	return nil
}

func (s *Service) createSub(c *core.Ctx, in *subInput) (any, error) {
	if err := s.checkSub(c, in); err != nil {
		return nil, err
	}
	if !s.topicExists(c, in.SnsTopicArn) {
		return nil, fault("SNSTopicArnNotFound", 404, "Failed to create Subscription. Topic: %s not found.", in.SnsTopicArn)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	k := key(c, in.SubscriptionName)
	if s.st.Extra.Subs[k] != nil {
		return nil, fault("SubscriptionAlreadyExist", 400, "Subscription %s already exists.", in.SubscriptionName)
	}
	sub := &EventSub{c.Account, in.SubscriptionName, in.SnsTopicArn, "active", time.Now().UTC(), in.SourceType, in.SourceIds, in.EventCategories, in.Severity, in.Enabled == nil || *in.Enabled, rds.AddTags(nil, in.Tags)}
	s.st.Extra.Subs[k] = sub
	return map[string]any{"EventSubscription": rds.Clone(sub)}, nil
}

func (s *Service) sub(c *core.Ctx, name string) (*EventSub, error) {
	if sub := s.st.Extra.Subs[key(c, name)]; sub != nil {
		return sub, nil
	}
	return nil, fault("SubscriptionNotFound", 404, "Event Subscription %s not found", name)
}

func (s *Service) modifySub(c *core.Ctx, in *subInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sub, err := s.sub(c, in.SubscriptionName)
	if err != nil {
		return nil, err
	}
	if err := s.checkSub(c, in); err != nil {
		return nil, err
	}
	if in.SnsTopicArn != "" {
		if !s.topicExists(c, in.SnsTopicArn) {
			return nil, fault("SNSTopicArnNotFound", 404, "Failed to modify Subscription. Topic: %s not found.", in.SnsTopicArn)
		}
		sub.SnsTopicArn = in.SnsTopicArn
	}
	sub.SourceType, sub.Severity = cmp.Or(in.SourceType, sub.SourceType), cmp.Or(in.Severity, sub.Severity)
	if in.SourceIds != nil {
		sub.SourceIdsList = in.SourceIds
	}
	if in.EventCategories != nil {
		sub.EventCategoriesList = in.EventCategories
	}
	if in.Enabled != nil {
		sub.Enabled = *in.Enabled
	}
	return map[string]any{"EventSubscription": rds.Clone(sub)}, nil
}

func (s *Service) describeSubs(c *core.Ctx, in *struct {
	SubscriptionName, Marker string
	MaxRecords               int
	TagKeys, TagValues       []string
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var list []*EventSub
	if in.SubscriptionName != "" {
		sub, err := s.sub(c, in.SubscriptionName)
		if err != nil {
			return nil, err
		}
		list = append(list, sub)
	}
	for k, sub := range s.st.Extra.Subs {
		if in.SubscriptionName == "" && mine(c, k) && hasTags(sub.Tags, in.TagKeys, in.TagValues) {
			list = append(list, sub)
		}
	}
	list, marker, err := page(list, func(e *EventSub) string { return e.CustSubscriptionId }, in.Marker, in.MaxRecords)
	if err != nil {
		return nil, err
	}
	return map[string]any{"EventSubscriptionsList": listed(each(list, rds.Clone[EventSub])), "Marker": marker}, nil
}

func (s *Service) deleteSub(c *core.Ctx, in *struct{ SubscriptionName string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.sub(c, in.SubscriptionName); err != nil {
		return nil, err
	}
	delete(s.st.Extra.Subs, key(c, in.SubscriptionName))
	return nil, nil
}

// describeEvents checks the scoping AWS checks. ponytail: pogi records no events, so the list is empty.
func (s *Service) describeEvents(c *core.Ctx, in *struct {
	SourceIdentifier, SourceType, Marker string
	StartTime, EndTime                   *time.Time
	Duration, MaxRecords                 *int
	EventCategories                      []string
}) (any, error) {
	switch {
	case in.SourceType != "" && !slices.Contains([]string{"cluster-security-group", "cluster-parameter-group", "scheduled-action", "cluster-snapshot", "cluster"}, in.SourceType):
		return nil, core.Errorf(400, "ValidationError", "1 validation error detected: Value '%s' at 'sourceType' failed to satisfy constraint: Member must satisfy enum value set: [cluster-security-group, cluster-parameter-group, scheduled-action, cluster-snapshot, cluster]", in.SourceType)
	case in.SourceIdentifier != "" && in.SourceType == "":
		return nil, combo("Cannot specify source identifier without source type")
	case in.Duration != nil && *in.Duration > 14*24*60:
		return nil, combo("Events occurring more than 14 days in the past are not available.")
	case in.StartTime != nil && in.EndTime != nil && in.EndTime.Before(*in.StartTime):
		return nil, combo("End time must not precede start time")
	case in.StartTime != nil && time.Since(*in.StartTime) > 14*24*time.Hour:
		return nil, combo("Events occurring more than 14 days in the past are not available.")
	}
	if in.MaxRecords != nil {
		if err := checkMax(*in.MaxRecords); err != nil {
			return nil, err
		}
	}
	return map[string]any{"Events": listed[struct{}](nil)}, nil
}

// checkNewTags refuses the tag sets a create call rejects: a reserved prefix or a key used twice.
func checkNewTags(tags []rds.Tag) error {
	seen := map[string]bool{}
	for _, t := range tags {
		if strings.HasPrefix(strings.ToLower(t.Key), "aws:") {
			return fault("InvalidTagFault", 400, "Tag key: '%s' uses the reserved prefix 'aws:'.", t.Key)
		}
		if seen[t.Key] {
			return fault("InvalidTagFault", 400, "Tag key: '%s' has been used more than once. You must use a unique set of keys per api call.", t.Key)
		}
		seen[t.Key] = true
	}
	return nil
}

// checkLogBucket asks S3 whether the bucket exists and lets Redshift write logs to it. Without S3 it says yes.
func (s *Service) checkLogBucket(c *core.Ctx, bucket string) error {
	st, _, body := s.hub.Do(c.Account, c.Region, "s3", http.MethodGet, "/"+bucket+"?policy", nil, nil)
	switch {
	case st == http.StatusOK && bytes.Contains(body, []byte("redshift.amazonaws.com")):
		return nil
	case bytes.Contains(body, []byte("NoSuchBucketPolicy")) || st == http.StatusOK:
		return fault("InsufficientS3BucketPolicyFault", 400, "Cannot read ACLs of bucket %s. Please ensure that your IAM permissions are set up correctly.", bucket)
	case bytes.Contains(body, []byte("NoSuchBucket")):
		return fault("BucketNotFoundFault", 400, "Could not find bucket with name %s", bucket)
	}
	return nil
}

// jsonText encodes a JSON scalar without escaping <, > and &.
func jsonText(v any) string {
	var b strings.Builder
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	e.Encode(v)
	return strings.TrimSuffix(b.String(), "\n")
}
