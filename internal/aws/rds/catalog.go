package rds

// Small RDS resources that are only metadata in pogi: DB security groups, event subscriptions and events,
// and the fixed catalogs (event categories, CA certificates, account quotas, engine default parameters).

import (
	"cmp"
	"slices"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// maxRecords checks the MaxRecords of a Describe call the way RDS does.
func maxRecords(n, lo, hi int) error {
	if n != 0 && (n < lo || n > hi) {
		return invalid("Invalid value %d for MaxRecords. Must be between %d and %d", n, lo, hi)
	}
	return nil
}

// ---- DB security groups (VPC-only accounts: they exist but cannot be changed) ----

// DBSecurityGroup is an EC2-Classic DB security group; on a VPC account it is an empty shell.
type DBSecurityGroup struct {
	OwnerId, DBSecurityGroupName, DBSecurityGroupDescription, VpcId string
	EC2SecurityGroups                                               []struct{} `query:",empty"`
	IPRanges                                                        []struct{} `query:",empty"`
	DBSecurityGroupArn                                              string
	Tags                                                            []Tag `json:",omitempty" query:"-"`
}

type secGroupInput struct {
	DBSecurityGroupName, DBSecurityGroupDescription, Marker string
	MaxRecords                                              int
	Tags                                                    []Tag
}

func (s *Service) createDBSecurityGroup(c *core.Ctx, in *secGroupInput) (any, error) {
	name := in.DBSecurityGroupName
	if name == "" || in.DBSecurityGroupDescription == "" {
		return nil, invalid("The parameter %s must be provided and must not be blank.", cmp.Or(map[bool]string{true: "DBSecurityGroupName"}[name == ""], "DBSecurityGroupDescription"))
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.st.SecGroups[key(c, strings.ToLower(name))] != nil {
		return nil, core.Errorf(400, "DBSecurityGroupAlreadyExists", "A security group named %s already exists", name)
	}
	g := &DBSecurityGroup{OwnerId: c.Account, DBSecurityGroupName: strings.ToLower(name), DBSecurityGroupDescription: in.DBSecurityGroupDescription,
		VpcId: "vpc-" + core.RandString(17, "0123456789abcdef"), DBSecurityGroupArn: c.ARN("rds", "secgrp:"+strings.ToLower(name)), Tags: AddTags(nil, in.Tags)}
	s.st.SecGroups[key(c, g.DBSecurityGroupName)] = g
	return map[string]any{"DBSecurityGroup": g}, nil
}

func (s *Service) describeDBSecurityGroups(c *core.Ctx, in *secGroupInput) (any, error) {
	if err := maxRecords(in.MaxRecords, 20, 100); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var list []*DBSecurityGroup
	if in.DBSecurityGroupName != "" {
		g := s.st.SecGroups[key(c, strings.ToLower(in.DBSecurityGroupName))]
		if g == nil {
			return nil, core.Errorf(404, "DBSecurityGroupNotFound", "DBSecurityGroup %s not found.", in.DBSecurityGroupName)
		}
		list = append(list, g)
	}
	for k, g := range s.st.SecGroups {
		if mine(c, k) && in.DBSecurityGroupName == "" {
			list = append(list, g)
		}
	}
	list, marker := Page(list, func(g *DBSecurityGroup) string { return g.DBSecurityGroupName }, in.Marker, in.MaxRecords)
	return map[string]any{"DBSecurityGroups": L(list), "Marker": marker}, nil
}

// changeDBSecurityGroup is Authorize/Revoke: a security group of a VPC account refuses every change.
func (s *Service) changeDBSecurityGroup(c *core.Ctx, in *secGroupInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.st.SecGroups[key(c, strings.ToLower(in.DBSecurityGroupName))] == nil {
		return nil, core.Errorf(404, "DBSecurityGroupNotFound", "DBSecurityGroup not found: %s", in.DBSecurityGroupName)
	}
	return nil, invalid("VPC DB Security Groups cannot be modified with this API version.  Please use an API version between 2012-01-15 and 2012-10-31 to modify this group.")
}

func (s *Service) deleteDBSecurityGroup(c *core.Ctx, in *secGroupInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := key(c, strings.ToLower(in.DBSecurityGroupName))
	if s.st.SecGroups[k] == nil {
		return nil, core.Errorf(404, "DBSecurityGroupNotFound", "DBSecurityGroup not found: %s", in.DBSecurityGroupName)
	}
	delete(s.st.SecGroups, k)
	return nil, nil
}

// ---- event categories and events ----

var eventCategories = []struct {
	Type string
	Cats []string
}{
	{"db-snapshot", []string{"notification", "creation", "deletion", "restoration"}},
	{"db-cluster-snapshot", []string{"backup", "notification"}},
	{"db-instance", []string{"backup", "deletion", "availability", "creation", "low storage", "restoration", "configuration change", "failover", "maintenance", "failure", "notification", "read replica", "recovery", "security", "backtrack", "security patching"}},
	{"db-parameter-group", []string{"configuration change"}},
	{"db-security-group", []string{"configuration change", "failure"}},
	{"db-cluster", []string{"failover", "migration", "failure", "notification", "serverless", "creation", "deletion", "maintenance", "configuration change", "global-failover"}},
	{"custom-engine-version", []string{"failure"}},
	{"db-proxy", []string{"creation", "configuration change", "deletion", "failure"}},
	{"blue-green-deployment", []string{"creation", "failure", "deletion", "notification"}},
	{"db-shard-group", []string{"creation", "deletion", "availability", "maintenance", "failure", "notification"}},
	{"zero-etl", []string{"creation", "deletion", "failure", "notification"}},
}

func sourceTypes() string {
	var q []string
	for _, e := range eventCategories {
		q = append(q, "'"+e.Type+"'")
	}
	return strings.Join(q, ", ")
}

type eventCategoriesMap struct {
	SourceType      string
	EventCategories []string
}

func (s *Service) describeEventCategories(c *core.Ctx, in *struct{ SourceType string }) (any, error) {
	var out []eventCategoriesMap
	for _, e := range eventCategories {
		if in.SourceType == "" || in.SourceType == e.Type {
			out = append(out, eventCategoriesMap{e.Type, e.Cats})
		}
	}
	if out == nil {
		return nil, invalid("Invalid event source type. Feature may be disabled. Valid types are %s", sourceTypes())
	}
	return map[string]any{"EventCategoriesMapList": L(out)}, nil
}

// Event is an RDS event.
type Event struct {
	SourceIdentifier, SourceType, Message string
	EventCategories                       []string `query:",empty"`
	Date                                  time.Time
	SourceArn                             string
}

type eventsInput struct {
	SourceIdentifier, SourceType, Marker string
	MaxRecords, Duration                 int
}

// note records an event of a resource (a snapshot's completion, for example); lock held.
func (s *Service) note(typ, id, arn, msg string, cats ...string) {
	s.st.Events = append(s.st.Events, &Event{SourceIdentifier: id, SourceType: typ, Message: msg, EventCategories: cats, Date: time.Now().UTC(), SourceArn: arn})
	if len(s.st.Events) > 1000 {
		s.st.Events = s.st.Events[len(s.st.Events)-1000:]
	}
}

func (s *Service) describeEvents(c *core.Ctx, in *eventsInput) (any, error) {
	if err := maxRecords(in.MaxRecords, 20, 100); err != nil {
		return nil, err
	}
	if in.SourceType != "" && !slices.ContainsFunc(eventCategories, func(e struct {
		Type string
		Cats []string
	}) bool {
		return e.Type == in.SourceType
	}) {
		return nil, invalid("Invalid source type: %s", in.SourceType)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	since := time.Now().Add(-time.Duration(cmp.Or(in.Duration, 60)) * time.Minute)
	list := []*Event{}
	for _, e := range s.st.Events {
		if strings.Contains(e.SourceArn, ":"+c.Region+":"+c.Account+":") && e.Date.After(since) &&
			(in.SourceType == "" || e.SourceType == in.SourceType) && (in.SourceIdentifier == "" || e.SourceIdentifier == in.SourceIdentifier) {
			list = append(list, e)
		}
	}
	return map[string]any{"Events": L(list)}, nil
}

// ---- event subscriptions ----

// EventSubscription is an RDS event notification subscription.
type EventSubscription struct {
	CustomerAwsId, CustSubscriptionId, SnsTopicArn, Status string
	SubscriptionCreationTime                               string
	SourceType                                             string `json:",omitempty"`
	SourceIdsList                                          []string
	EventCategoriesList                                    []string
	Enabled                                                bool
	EventSubscriptionArn                                   string
	Tags                                                   []Tag `json:",omitempty" query:"-"`
}

type subscriptionInput struct {
	SubscriptionName, SnsTopicArn, SourceType, SourceIdentifier, Marker string
	MaxRecords                                                          int
	Enabled                                                             *bool
	SourceIds, EventCategories                                          []string
	Tags                                                                []Tag
}

func subNotFound(name string) error {
	return core.Errorf(404, "SubscriptionNotFound", "Event Subscription %s not found.", name)
}

func (s *Service) createEventSubscription(c *core.Ctx, in *subscriptionInput) (any, error) {
	if in.SubscriptionName == "" || in.SnsTopicArn == "" {
		return nil, invalid("The parameter %s must be provided and must not be blank.", cmp.Or(map[bool]string{true: "SubscriptionName"}[in.SubscriptionName == ""], "SnsTopicArn"))
	}
	if in.SourceType != "" && !slices.ContainsFunc(eventCategories, func(e struct {
		Type string
		Cats []string
	}) bool {
		return e.Type == in.SourceType
	}) {
		return nil, invalid("Invalid source type: %s", in.SourceType)
	}
	if t, ok := s.hub.Service("sns").(core.Inspectable); ok && t.Inspect("Topics", in.SnsTopicArn) == nil {
		return nil, core.Errorf(404, "SNSTopicArnNotFound", "Failed to create Subscription because of Topic %s Not Found.", in.SnsTopicArn)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	k := key(c, in.SubscriptionName)
	if s.st.Subs[k] != nil {
		return nil, core.Errorf(400, "SubscriptionAlreadyExist", "Subscription already exists")
	}
	sub := &EventSubscription{CustomerAwsId: c.Account, CustSubscriptionId: in.SubscriptionName, SnsTopicArn: in.SnsTopicArn, Status: "active",
		SubscriptionCreationTime: time.Now().UTC().Format("Mon Jan 02 15:04:05 MST 2006"), SourceType: in.SourceType, SourceIdsList: in.SourceIds,
		EventCategoriesList: in.EventCategories, Enabled: in.Enabled == nil || *in.Enabled,
		EventSubscriptionArn: c.ARN("rds", "es:"+in.SubscriptionName), Tags: AddTags(nil, in.Tags)}
	s.st.Subs[k] = sub
	return map[string]any{"EventSubscription": sub}, nil
}

func (s *Service) describeEventSubscriptions(c *core.Ctx, in *subscriptionInput) (any, error) {
	if err := maxRecords(in.MaxRecords, 20, 100); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var list []*EventSubscription
	if in.SubscriptionName != "" {
		sub := s.st.Subs[key(c, in.SubscriptionName)]
		if sub == nil {
			return nil, subNotFound(in.SubscriptionName)
		}
		list = append(list, sub)
	} else {
		for k, sub := range s.st.Subs {
			if mine(c, k) {
				list = append(list, sub)
			}
		}
	}
	list, marker := Page(list, func(e *EventSubscription) string { return e.CustSubscriptionId }, in.Marker, in.MaxRecords)
	return map[string]any{"EventSubscriptionsList": L(list), "Marker": marker}, nil
}

func (s *Service) modifyEventSubscription(c *core.Ctx, in *subscriptionInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sub := s.st.Subs[key(c, in.SubscriptionName)]
	if sub == nil {
		return nil, subNotFound(in.SubscriptionName)
	}
	if in.SnsTopicArn != "" {
		sub.SnsTopicArn = in.SnsTopicArn
	}
	if in.SourceType != "" {
		sub.SourceType = in.SourceType
	}
	if in.EventCategories != nil {
		sub.EventCategoriesList = in.EventCategories
	}
	if in.Enabled != nil {
		sub.Enabled = *in.Enabled
	}
	return map[string]any{"EventSubscription": sub}, nil
}

func (s *Service) deleteEventSubscription(c *core.Ctx, in *subscriptionInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sub := s.st.Subs[key(c, in.SubscriptionName)]
	if sub == nil {
		return nil, subNotFound(in.SubscriptionName)
	}
	delete(s.st.Subs, key(c, in.SubscriptionName))
	return map[string]any{"EventSubscription": sub}, nil
}

// sourceExists says whether a source of the subscription's type exists; lock held.
func (s *Service) sourceExists(c *core.Ctx, typ, id string) bool {
	id = strings.ToLower(id)
	switch typ {
	case "db-instance":
		return s.st.Instances[key(c, id)] != nil
	case "db-cluster":
		return s.st.Clusters[key(c, id)] != nil
	case "db-parameter-group":
		return s.st.Params[pgKey(c, id, false)] != nil
	case "db-security-group":
		return s.st.SecGroups[key(c, id)] != nil
	case "db-snapshot":
		return s.st.Snapshots[key(c, id)] != nil
	case "db-cluster-snapshot":
		return s.st.ClusterSnapshots[key(c, id)] != nil
	}
	return true
}

// changeSource is Add/RemoveSourceIdentifier. Adding a source twice keeps it once.
func (s *Service) changeSource(c *core.Ctx, in *subscriptionInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sub := s.st.Subs[key(c, in.SubscriptionName)]
	if sub == nil {
		return nil, subNotFound(in.SubscriptionName)
	}
	if strings.HasPrefix(c.Op, "Add") {
		if !s.sourceExists(c, sub.SourceType, in.SourceIdentifier) {
			return nil, core.Errorf(404, "SourceNotFound", "Could not find source :%s", in.SourceIdentifier)
		}
		if !slices.Contains(sub.SourceIdsList, in.SourceIdentifier) {
			sub.SourceIdsList = append(sub.SourceIdsList, in.SourceIdentifier)
		}
	} else {
		if !slices.Contains(sub.SourceIdsList, in.SourceIdentifier) {
			return nil, core.Errorf(404, "SourceNotFound", "Could not find source :%s", in.SourceIdentifier)
		}
		sub.SourceIdsList = slices.DeleteFunc(sub.SourceIdsList, func(x string) bool { return x == in.SourceIdentifier })
	}
	return map[string]any{"EventSubscription": sub}, nil
}

// ---- certificates, account attributes, maintenance ----

// Certificate is an RDS CA certificate.
type Certificate struct {
	CertificateIdentifier, CertificateType, Thumbprint, ValidFrom, ValidTill, CertificateArn string
	CustomerOverride                                                                         bool
}

var certificates = []Certificate{
	{"rds-ca-ecc384-g1", "CA", "2ee3dcc06e50192559b13929e73484354f23387d", "2021-05-24T22:06:59Z", "2121-05-24T23:06:59Z", "", false},
	{"rds-ca-rsa4096-g1", "CA", "19da4f2af579a8ae1f6a0fa77aa5befd874b4cab", "2021-05-24T22:03:20Z", "2121-05-24T23:03:20Z", "", false},
	{"rds-ca-rsa2048-g1", "CA", "7c40cb42714b6fdb2b296f9bbd0e8bb364436a76", "2021-05-24T21:59:00Z", "2061-05-24T22:59:00Z", "", false},
}

func (s *Service) describeCertificates(c *core.Ctx, in *struct {
	CertificateIdentifier, Marker string
	MaxRecords                    int
}) (any, error) {
	if err := maxRecords(in.MaxRecords, 20, 100); err != nil {
		return nil, err
	}
	var list []Certificate
	for _, ct := range certificates {
		if in.CertificateIdentifier == "" || in.CertificateIdentifier == ct.CertificateIdentifier {
			ct.CertificateArn = "arn:aws:rds:" + c.Region + "::cert:" + ct.CertificateIdentifier
			list = append(list, ct)
		}
	}
	if list == nil {
		return nil, core.Errorf(404, "CertificateNotFound", "Certificate %s not found", in.CertificateIdentifier)
	}
	return map[string]any{"Certificates": L(list), "DefaultCertificateForNewLaunches": "rds-ca-rsa2048-g1"}, nil
}

type quota struct {
	AccountQuotaName string
	Used, Max        int
}

// countMine counts the resources of the caller's account and region.
func countMine[T any](c *core.Ctx, m map[string]T) (n int) {
	for k := range m {
		if mine(c, k) {
			n++
		}
	}
	return n
}

func (s *Service) describeAccountAttributes(c *core.Ctx, in *struct{}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	pgs, cpgs := 0, 0
	for k, g := range s.st.Params {
		if mine(c, k) {
			if g.Cluster {
				cpgs++
			} else {
				pgs++
			}
		}
	}
	alloc, manual := 0, 0
	for k, i := range s.st.Instances {
		if mine(c, k) && i.DBClusterIdentifier == "" {
			alloc += i.AllocatedStorage
		}
	}
	for k, sn := range s.st.Snapshots {
		if mine(c, k) && sn.SnapshotType == "manual" {
			manual++
		}
	}
	return map[string]any{"AccountQuotas": []quota{
		{"DBInstances", countMine(c, s.st.Instances), 40}, {"ReservedDBInstances", 0, 40}, {"AllocatedStorage", alloc, 100000},
		{"DBSecurityGroups", countMine(c, s.st.SecGroups), 25}, {"AuthorizationsPerDBSecurityGroup", 0, 20},
		{"DBParameterGroups", pgs, 50}, {"ManualSnapshots", manual, 100}, {"ManualClusterSnapshots", countMine(c, s.st.ClusterSnapshots), 100},
		{"EventSubscriptions", countMine(c, s.st.Subs), 20}, {"DBSubnetGroups", countMine(c, s.st.Subnets), 50},
		{"OptionGroups", countMine(c, s.st.OptionGroups), 20}, {"SubnetsPerDBSubnetGroup", 0, 20}, {"ReadReplicasPerMaster", 0, 15},
		{"DBInstanceRoles", 0, 5}, {"DBClusters", countMine(c, s.st.Clusters), 40}, {"DBClusterParameterGroups", cpgs, 50},
		{"CustomEndpointsPerDBCluster", 0, 5}, {"DBClusterRoles", 0, 5}, {"Integrations", 0, 100},
	}}, nil
}

func (s *Service) describePendingMaintenanceActions(c *core.Ctx, in *struct {
	Filters []Filter
	Marker  string
}) (any, error) {
	for _, f := range in.Filters {
		if f.Name != "db-instance-id" && f.Name != "db-cluster-id" {
			return nil, core.Errorf(400, "InvalidParameterValue", "Unrecognized filter name: %s", f.Name)
		}
	}
	return map[string]any{"PendingMaintenanceActions": core.Listed[any]{}}, nil
}

func (s *Service) applyPendingMaintenanceAction(c *core.Ctx, in *struct{ ResourceIdentifier, ApplyAction, OptInType string }) (any, error) {
	_, region, account, res, ok := core.ParseARN(in.ResourceIdentifier)
	kind, id, _ := strings.Cut(res, ":")
	if !ok || region != c.Region || account != c.Account || kind != "db" && kind != "cluster" {
		return nil, invalid("Unknown resource: %s", in.ResourceIdentifier)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if kind == "db" && s.st.Instances[key(c, id)] == nil || kind == "cluster" && s.st.Clusters[key(c, id)] == nil {
		return nil, core.Errorf(404, "ResourceNotFoundFault", "Resource not found: %s", id)
	}
	return map[string]any{"ResourcePendingMaintenanceActions": map[string]any{"ResourceIdentifier": in.ResourceIdentifier}}, nil
}

// ---- engine default parameters ----

func (s *Service) describeEngineDefaults(c *core.Ctx, in *struct {
	DBParameterGroupFamily, Marker string
	MaxRecords                     int
}) (any, error) {
	if err := maxRecords(in.MaxRecords, 20, 100); err != nil {
		return nil, err
	}
	if in.DBParameterGroupFamily == "" {
		return nil, invalid("The parameter DBParameterGroupFamily must be provided and must not be blank.")
	}
	var params []Parameter
	switch {
	case strings.Contains(in.DBParameterGroupFamily, "postgres"):
		params = []Parameter{{"max_connections", "", "Sets the maximum number of concurrent connections.", "engine-default", "static", "integer", true, ""},
			{"shared_buffers", "", "Sets the number of shared memory buffers used by the server.", "engine-default", "static", "integer", true, ""},
			{"work_mem", "4096", "Sets the maximum memory to be used for query workspaces.", "engine-default", "dynamic", "integer", true, ""},
			{"log_statement", "none", "Sets the type of statements logged.", "engine-default", "dynamic", "string", true, ""}}
	case strings.Contains(in.DBParameterGroupFamily, "mysql"), strings.Contains(in.DBParameterGroupFamily, "mariadb"):
		params = []Parameter{{"max_connections", "", "The number of simultaneous client connections allowed.", "engine-default", "dynamic", "integer", true, ""},
			{"innodb_buffer_pool_size", "", "The size in bytes of the buffer pool.", "engine-default", "dynamic", "integer", true, ""},
			{"character_set_server", "utf8mb4", "The server character set.", "engine-default", "dynamic", "string", true, ""},
			{"time_zone", "UTC", "The server time zone.", "engine-default", "dynamic", "string", true, ""}}
	default:
		params = []Parameter{{"max_connections", "", "The maximum number of concurrent connections.", "engine-default", "dynamic", "integer", true, ""}}
	}
	params, marker := Page(params, func(p Parameter) string { return p.ParameterName }, in.Marker, in.MaxRecords)
	return map[string]any{"EngineDefaults": struct {
		DBParameterGroupFamily, Marker string
		Parameters                     []Parameter `query:",empty"`
	}{in.DBParameterGroupFamily, marker, params}}, nil
}

func (s *Service) describeRecommendations(c *core.Ctx, in *struct{ Filters []Filter }) (any, error) {
	for i, f := range in.Filters {
		if !slices.Contains([]string{"recommendation-id", "dbi-resource-id", "cluster-resource-id", "pg-arn", "status", "severity", "type-id", "types", "cluster-arn", "source-arn"}, f.Name) {
			return nil, invalid("1 validation error detected: Value '%s' at 'filters.%d.member.name' failed to satisfy constraint: Member must satisfy regular expression pattern: [a-z-]+", f.Name, i+1)
		}
	}
	return map[string]any{"DBRecommendations": core.Listed[any]{}}, nil
}

// DBMajorEngineVersion is a major version of an engine.
type DBMajorEngineVersion struct {
	MajorEngineVersion, Engine string
	SupportedEngineLifecycles  []struct {
		LifecycleSupportName, LifecycleSupportStartDate, LifecycleSupportEndDate string
	} `query:",empty"`
}

func (s *Service) describeMajorEngineVersions(c *core.Ctx, in *struct {
	Engine, Marker string
	MaxRecords     int
}) (any, error) {
	if in.MaxRecords > 100 {
		return nil, invalid("1 validation error detected: Value '%d' at 'maxRecords' failed to satisfy constraint: Member must have value less than or equal to 100", in.MaxRecords)
	}
	var list []DBMajorEngineVersion
	for name := range engines {
		if in.Engine != "" && in.Engine != name {
			continue
		}
		seen := map[string]bool{}
		for _, v := range engines[name].versions {
			if m := major(name, v); !seen[m] {
				seen[m] = true
				list = append(list, DBMajorEngineVersion{MajorEngineVersion: m, Engine: name})
			}
		}
	}
	if in.Engine != "" && list == nil {
		return nil, invalid("unrecognized engine name: %s", in.Engine)
	}
	list, marker := Page(list, func(m DBMajorEngineVersion) string { return m.Engine + "/" + m.MajorEngineVersion }, in.Marker, in.MaxRecords)
	return map[string]any{"DBMajorEngineVersions": L(list), "Marker": marker}, nil
}
