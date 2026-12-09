// Package elasticache emulates Amazon ElastiCache over the Query protocol and
// runs the real thing: Redis, Valkey and Memcached cache clusters,
// replication groups and serverless caches start as Docker containers on
// localhost. Without Docker the API still answers and Inspect says so.
package elasticache

import (
	"cmp"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nrndev/pogi/internal/aws/rds"
	"github.com/nrndev/pogi/internal/core"
)

// Service is the ElastiCache emulator.
type Service struct {
	hub *core.Hub
	h   http.Handler
	box *rds.Box
	mu  sync.Mutex
	st  state

	applied map[string]string   // container → the users script it last got (users.go)
	proxies map[string]*proxy   // container → its IAM proxy (proxy.go)
	ghosts  map[string]ghostRec // resources deleted a moment ago, still shown as "deleting" (ghost.go)
}

type state struct {
	Clusters   map[string]*CacheCluster        `json:"cacheClusters"` // account/region/id
	Groups     map[string]*ReplicationGroup    `json:"replicationGroups"`
	Serverless map[string]*ServerlessCache     `json:"serverlessCaches"`
	Subnets    map[string]*CacheSubnetGroup    `json:"subnetGroups"`
	Params     map[string]*CacheParameterGroup `json:"parameterGroups"`
	Users      map[string]*User                `json:"users"`
	UserGroups map[string]*UserGroup           `json:"userGroups"`

	Snapshots           map[string]*Snapshot                `json:"snapshots"`
	ServerlessSnapshots map[string]*ServerlessCacheSnapshot `json:"serverlessSnapshots"`
	Reserved            map[string]*ReservedCacheNode       `json:"reservedNodes"`
	Globals             map[string]*GlobalGroup             `json:"globalGroups"`
}

func newState() state {
	return state{Clusters: map[string]*CacheCluster{}, Groups: map[string]*ReplicationGroup{}, Serverless: map[string]*ServerlessCache{},
		Subnets: map[string]*CacheSubnetGroup{}, Params: map[string]*CacheParameterGroup{}, Users: map[string]*User{}, UserGroups: map[string]*UserGroup{},
		Snapshots: map[string]*Snapshot{}, ServerlessSnapshots: map[string]*ServerlessCacheSnapshot{},
		Reserved: map[string]*ReservedCacheNode{}, Globals: map[string]*GlobalGroup{}}
}

// servers calls f with every server of the state and its container spec.
func (st *state) servers(f func(*rds.Server, func() rds.Spec)) {
	for _, c := range st.Clusters {
		f(&c.Pogi, c.spec)
	}
	for _, g := range st.Groups {
		f(&g.Pogi, g.spec)
	}
	for _, sc := range st.Serverless {
		f(&sc.Pogi, sc.spec)
	}
}

func (st *state) containers() map[string]bool {
	out := map[string]bool{}
	st.servers(func(srv *rds.Server, _ func() rds.Spec) {
		if srv.Container != "" {
			out[srv.Container] = true
		}
	})
	return out
}

// engines pogi runs; versions are newest first and the first is the default.
var engines = map[string]struct {
	image, hello, desc string
	port               int
	versions           []string
}{
	"redis":     {"redis:7-alpine", "PING\r\n", "Redis", 6379, []string{"7.1.0", "7.0.7", "6.2.6"}},
	"valkey":    {"valkey/valkey:8-alpine", "PING\r\n", "Valkey", 6379, []string{"8.1.0", "8.0.1", "7.2.6"}},
	"memcached": {"memcached:1-alpine", "version\r\n", "memcached", 11211, []string{"1.6.22", "1.6.17"}},
}

// items names the list items of ElastiCache responses (see rds.Lists).
var items = map[string]string{
	"CacheClusters": "CacheCluster", "CacheNodes": "CacheNode", "ReplicationGroups": "ReplicationGroup", "MemberClusters": "ClusterId",
	"NodeGroups": "NodeGroup", "NodeGroupMembers": "NodeGroupMember", "CacheSubnetGroups": "CacheSubnetGroup", "Subnets": "Subnet",
	"CacheParameterGroups": "CacheParameterGroup", "Parameters": "Parameter", "CacheEngineVersions": "CacheEngineVersion",
	"TagList": "Tag", "SecurityGroupIds": "SecurityGroupId", "SubnetIds": "SubnetId", "CacheNodeTypeSpecificParameters": "CacheNodeTypeSpecificParameter",
	"CacheNodeTypeSpecificValues": "CacheNodeTypeSpecificValue", "Snapshots": "Snapshot", "NodeSnapshots": "NodeSnapshot",
	"ServerlessCacheSnapshots": "ServerlessCacheSnapshot", "UserIds": "member", "UserGroupIds": "member", "RecurringCharges": "RecurringCharge", "Members": "GlobalReplicationGroupMember", "GlobalNodeGroups": "GlobalNodeGroup", "ReservedCacheNodes": "ReservedCacheNode",
	"ReservedCacheNodesOfferings": "ReservedCacheNodesOffering", "ServiceUpdates": "ServiceUpdate", "GlobalReplicationGroups": "GlobalReplicationGroup", "ScaleUpModifications": "member",
	"ScaleDownModifications": "member", "Events": "Event", "UpdateActions": "UpdateAction", "ProcessedUpdateActions": "ProcessedUpdateAction", "UnprocessedUpdateActions": "UnprocessedUpdateAction",
}

// New creates the ElastiCache service.
func New(hub *core.Hub) *Service {
	s := &Service{hub: hub, st: newState(), applied: map[string]string{}, proxies: map[string]*proxy{}}
	s.box = rds.NewBox(hub, "elasticache", "create-failed", &s.mu, s.owns)
	s.h = rds.Lists(&core.RPC{XMLNS: "http://elasticache.amazonaws.com/doc/2015-02-02/", Ops: map[string]core.Handler{
		"CreateCacheCluster":                         core.H(s.createCacheCluster),
		"DescribeCacheClusters":                      core.H(s.describeCacheClusters),
		"ModifyCacheCluster":                         core.H(s.modifyCacheCluster),
		"DeleteCacheCluster":                         core.H(s.deleteCacheCluster),
		"RebootCacheCluster":                         core.H(s.rebootCacheCluster),
		"CreateReplicationGroup":                     core.H(s.createReplicationGroup),
		"DescribeReplicationGroups":                  core.H(s.describeReplicationGroups),
		"ModifyReplicationGroup":                     core.H(s.modifyReplicationGroup),
		"DeleteReplicationGroup":                     core.H(s.deleteReplicationGroup),
		"CreateServerlessCache":                      core.H(s.createServerlessCache),
		"DescribeServerlessCaches":                   core.H(s.describeServerlessCaches),
		"DeleteServerlessCache":                      core.H(s.deleteServerlessCache),
		"ModifyServerlessCache":                      core.H(s.modifyServerlessCache),
		"CreateCacheSubnetGroup":                     core.H(s.createCacheSubnetGroup),
		"DescribeCacheSubnetGroups":                  core.H(s.describeCacheSubnetGroups),
		"ModifyCacheSubnetGroup":                     core.H(s.modifyCacheSubnetGroup),
		"DeleteCacheSubnetGroup":                     core.H(s.deleteCacheSubnetGroup),
		"CreateCacheParameterGroup":                  core.H(s.createCacheParameterGroup),
		"DescribeCacheParameterGroups":               core.H(s.describeCacheParameterGroups),
		"ModifyCacheParameterGroup":                  core.H(s.modifyCacheParameterGroup),
		"ResetCacheParameterGroup":                   core.H(s.modifyCacheParameterGroup),
		"DeleteCacheParameterGroup":                  core.H(s.deleteCacheParameterGroup),
		"DescribeCacheParameters":                    core.H(s.describeCacheParameters),
		"DescribeCacheEngineVersions":                core.H(s.describeCacheEngineVersions),
		"DescribeEngineDefaultParameters":            core.H(s.describeEngineDefaultParameters),
		"CreateSnapshot":                             core.H(s.createSnapshot),
		"DescribeSnapshots":                          core.H(s.describeSnapshots),
		"DeleteSnapshot":                             core.H(s.deleteSnapshot),
		"CopySnapshot":                               core.H(s.copySnapshot),
		"CreateServerlessCacheSnapshot":              core.H(s.createServerlessCacheSnapshot),
		"DescribeServerlessCacheSnapshots":           core.H(s.describeServerlessCacheSnapshots),
		"DeleteServerlessCacheSnapshot":              core.H(s.deleteServerlessCacheSnapshot),
		"CopyServerlessCacheSnapshot":                core.H(s.copyServerlessCacheSnapshot),
		"ExportServerlessCacheSnapshot":              core.H(s.exportServerlessCacheSnapshot),
		"AddTagsToResource":                          core.H(s.addTags),
		"RemoveTagsFromResource":                     core.H(s.removeTags),
		"ListTagsForResource":                        core.H(s.listTags),
		"CreateUser":                                 core.H(s.createUser),
		"DescribeUsers":                              core.H(s.describeUsers),
		"ModifyUser":                                 core.H(s.modifyUser),
		"DeleteUser":                                 core.H(s.deleteUser),
		"CreateUserGroup":                            core.H(s.createUserGroup),
		"DescribeUserGroups":                         core.H(s.describeUserGroups),
		"ModifyUserGroup":                            core.H(s.modifyUserGroup),
		"DeleteUserGroup":                            core.H(s.deleteUserGroup),
		"DescribeEvents":                             core.H(s.describeEvents),
		"DescribeReservedCacheNodesOfferings":        core.H(s.describeReservedCacheNodesOfferings),
		"PurchaseReservedCacheNodesOffering":         core.H(s.purchaseReservedCacheNodesOffering),
		"DescribeReservedCacheNodes":                 core.H(s.describeReservedCacheNodes),
		"DescribeServiceUpdates":                     core.H(s.describeServiceUpdates),
		"DescribeUpdateActions":                      core.H(s.describeUpdateActions),
		"BatchApplyUpdateAction":                     core.H(s.batchUpdateAction),
		"BatchStopUpdateAction":                      core.H(s.batchUpdateAction),
		"ListAllowedNodeTypeModifications":           core.H(s.listAllowedNodeTypeModifications),
		"IncreaseReplicaCount":                       core.H(s.increaseReplicaCount),
		"DecreaseReplicaCount":                       core.H(s.decreaseReplicaCount),
		"ModifyReplicationGroupShardConfiguration":   core.H(s.modifyReplicationGroupShardConfiguration),
		"TestFailover":                               core.H(s.testFailover),
		"StartMigration":                             core.H(s.startMigration),
		"TestMigration":                              core.H(s.testMigration),
		"CompleteMigration":                          core.H(s.completeMigration),
		"PrepareMigration":                           core.H(s.serverlessMigration),
		"StopMigration":                              core.H(s.serverlessMigration),
		"CreateCacheSecurityGroup":                   core.H(s.cacheSecurityGroupOp),
		"DescribeCacheSecurityGroups":                core.H(s.cacheSecurityGroupOp),
		"DeleteCacheSecurityGroup":                   core.H(s.cacheSecurityGroupOp),
		"AuthorizeCacheSecurityGroupIngress":         core.H(s.cacheSecurityGroupOp),
		"RevokeCacheSecurityGroupIngress":            core.H(s.cacheSecurityGroupOp),
		"CreateGlobalReplicationGroup":               core.H(s.createGlobalReplicationGroup),
		"DescribeGlobalReplicationGroups":            core.H(s.describeGlobalReplicationGroups),
		"ModifyGlobalReplicationGroup":               core.H(s.modifyGlobalReplicationGroup),
		"DeleteGlobalReplicationGroup":               core.H(s.deleteGlobalReplicationGroup),
		"DisassociateGlobalReplicationGroup":         core.H(s.disassociateGlobalReplicationGroup),
		"FailoverGlobalReplicationGroup":             core.H(s.failoverGlobalReplicationGroup),
		"IncreaseNodeGroupsInGlobalReplicationGroup": core.H(s.increaseGlobalNodeGroups),
		"DecreaseNodeGroupsInGlobalReplicationGroup": core.H(s.decreaseGlobalNodeGroups),
		"RebalanceSlotsInGlobalReplicationGroup":     core.H(s.rebalanceGlobal),
	}}, items)
	return s
}

func (s *Service) Info() core.Info {
	return core.Info{Name: "elasticache", Cloud: core.AWS, Title: "ElastiCache", Signing: []string{"elasticache"}, Protocol: "query"}
}

func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) { s.h.ServeHTTP(w, r) }

// ---- API shapes (stored as is; Pogi and query:"-" fields are pogi's) ----

// CacheCluster is a cache cluster: standalone with its own container, or a
// member of a replication group sharing the group's.
type CacheCluster struct {
	CacheClusterId                     string
	ConfigurationEndpoint              *rds.Endpoint `json:",omitempty"`
	CacheNodeType                      string
	Engine                             string
	EngineVersion                      string
	CacheClusterStatus                 string
	NumCacheNodes                      int
	PreferredAvailabilityZone          string
	CacheClusterCreateTime             time.Time
	PreferredMaintenanceWindow         string
	PendingModifiedValues              struct{}
	CacheParameterGroup                ParameterGroupStatus
	CacheSubnetGroupName               string      `json:",omitempty"`
	CacheNodes                         []CacheNode `json:",omitempty"`
	AutoMinorVersionUpgrade            bool
	SecurityGroups                     []SecurityGroupMembership `json:",omitempty"`
	ReplicationGroupId                 string                    `json:",omitempty"`
	SnapshotRetentionLimit             int
	SnapshotWindow                     string
	AuthTokenEnabled                   bool
	TransitEncryptionEnabled           bool
	AtRestEncryptionEnabled            bool
	ARN                                string
	NetworkType                        string
	IpDiscovery                        string
	CacheSecurityGroups                []SecurityGroupMembership `query:",empty"`
	LogDeliveryConfigurations          []LogDelivery             `query:",empty"`
	ClientDownloadLandingPage          string
	DeleteProtection                   bool
	ReplicationGroupLogDeliveryEnabled bool
	CrossAZ                            bool       `query:"-"`
	Tags                               []rds.Tag  `json:",omitempty" query:"-"`
	Pogi                               rds.Server `json:"pogi" query:"-"`
}

// ParameterGroupStatus is the parameter group of a cache cluster.
type ParameterGroupStatus struct {
	CacheParameterGroupName, ParameterApplyStatus string
	CacheNodeIdsToReboot                          []string `query:",empty"`
}

// LogDelivery is a log delivery configuration of a cache (pogi records none yet).
type LogDelivery struct{ LogType, DestinationType, LogFormat, Status string }

// CacheNode is a node of a cache cluster (all nodes share the one container).
type CacheNode struct {
	CacheNodeId              string
	CacheNodeStatus          string
	CacheNodeCreateTime      time.Time
	Endpoint                 *rds.Endpoint `json:",omitempty"`
	ParameterGroupStatus     string
	CustomerAvailabilityZone string
}

// SecurityGroupMembership is a VPC security group of a cache cluster.
type SecurityGroupMembership struct{ SecurityGroupId, Status string }

// ReplicationGroup is a Redis or Valkey replication group; one container
// serves all of its member clusters (and, in cluster mode, all of its shards).
type ReplicationGroup struct {
	ReplicationGroupId         string
	Description                string
	Status                     string
	PendingModifiedValues      struct{}
	MemberClusters             []string
	NodeGroups                 []NodeGroup `json:",omitempty"`
	AutomaticFailover          string
	MultiAZ                    string
	ConfigurationEndpoint      *rds.Endpoint `json:",omitempty"`
	SnapshotRetentionLimit     int
	SnapshotWindow             string
	ClusterEnabled             bool
	CacheNodeType              string
	AuthTokenEnabled           bool
	TransitEncryptionEnabled   bool
	AtRestEncryptionEnabled    bool
	KmsKeyId                   string `json:",omitempty"`
	ARN                        string
	ReplicationGroupCreateTime time.Time
	DataTiering                string
	AutoMinorVersionUpgrade    bool
	NetworkType                string
	IpDiscovery                string
	ClusterMode                string
	Engine                     string
	DeleteProtection           bool
	StorageEncryptionType      string
	LogDeliveryConfigurations  []LogDelivery `query:",empty"`
	GlobalReplicationGroupInfo GlobalInfo
	UserGroupIds               []string
	Shards                     int        `query:"-"`
	FailoverUntil              time.Time  `json:"-" query:"-"` // a test failover is under way until then
	Tags                       []rds.Tag  `json:",omitempty" query:"-"`
	Pogi                       rds.Server `json:"pogi" query:"-"`
}

// GlobalInfo says which global datastore a replication group belongs to, and in which role.
type GlobalInfo struct{ GlobalReplicationGroupId, GlobalReplicationGroupMemberRole string }

// NodeGroup is a shard of a replication group.
type NodeGroup struct {
	NodeGroupId      string
	Status           string
	PrimaryEndpoint  *rds.Endpoint `json:",omitempty"`
	ReaderEndpoint   *rds.Endpoint `json:",omitempty"`
	Slots            string        `json:",omitempty"`
	NodeGroupMembers []NodeGroupMember
}

// NodeGroupMember is a member cluster of a shard.
type NodeGroupMember struct {
	CacheClusterId            string
	CacheNodeId               string
	ReadEndpoint              *rds.Endpoint `json:",omitempty"`
	PreferredAvailabilityZone string
	CurrentRole               string `json:",omitempty"`
}

// ServerlessCache is a serverless cache.
type ServerlessCache struct {
	ServerlessCacheName    string
	Description            string
	CreateTime             time.Time
	Status                 string
	Engine                 string
	MajorEngineVersion     string
	FullEngineVersion      string
	CacheUsageLimits       *CacheUsageLimits `json:",omitempty"`
	KmsKeyId               string            `json:",omitempty"`
	SecurityGroupIds       []string
	Endpoint               *rds.Endpoint `json:",omitempty"`
	ReaderEndpoint         *rds.Endpoint `json:",omitempty"`
	ARN                    string
	UserGroupId            string `json:",omitempty"`
	SubnetIds              []string
	SnapshotRetentionLimit int
	DailySnapshotTime      string
	ConnectionType         string
	NetworkType            string
	StorageEncryptionType  string
	Tags                   []rds.Tag  `json:",omitempty" query:"-"`
	Pogi                   rds.Server `json:"pogi" query:"-"`
}

// CacheUsageLimits caps a serverless cache (recorded, not enforced).
type CacheUsageLimits struct {
	DataStorage   *Limit `json:",omitempty"`
	ECPUPerSecond *Limit `json:",omitempty"`
}

// Limit is a usage range.
type Limit struct {
	Maximum, Minimum *int
	Unit             string `json:",omitempty"`
}

// CacheSubnetGroup is a cache subnet group.
type CacheSubnetGroup struct {
	CacheSubnetGroupName        string
	CacheSubnetGroupDescription string
	VpcId                       string
	Subnets                     []Subnet
	ARN                         string
	SupportedNetworkTypes       []string
	Tags                        []rds.Tag `json:",omitempty" query:"-"`
}

// Subnet is a subnet of a cache subnet group.
type Subnet struct {
	SubnetIdentifier       string
	SubnetAvailabilityZone struct{ Name string }
	SupportedNetworkTypes  []string
}

// CacheParameterGroup is a cache parameter group.
type CacheParameterGroup struct {
	CacheParameterGroupName   string
	CacheParameterGroupFamily string
	Description               string
	IsGlobal                  bool
	ARN                       string
	Params                    map[string]string `json:",omitempty" query:"-"`
	Tags                      []rds.Tag         `json:",omitempty" query:"-"`
}

// CacheEngineVersion is an engine version pogi offers.
type CacheEngineVersion struct {
	Engine, EngineVersion, CacheParameterGroupFamily, CacheEngineDescription, CacheEngineVersionDescription string
}

// ---- helpers ----

func invalid(format string, a ...any) error {
	return core.Errorf(400, "InvalidParameterValue", format, a...)
}

func combo(format string, a ...any) error {
	return core.Errorf(400, "InvalidParameterCombination", format, a...)
}

func key(c *core.Ctx, id string) string { return c.Account + "/" + c.Region + "/" + id }
func mine(c *core.Ctx, k string) bool   { return strings.HasPrefix(k, c.Account+"/"+c.Region+"/") }

func ctxOf(k string) *core.Ctx {
	p := strings.SplitN(k, "/", 3)
	return &core.Ctx{Account: p[0], Region: p[1]}
}

func set[T any](dst *T, src *T) {
	if src != nil {
		*dst = *src
	}
}

func onOff(b *bool, def bool) string {
	if b != nil {
		def = *b
	}
	if def {
		return "enabled"
	}
	return "disabled"
}

func sgs(ids []string) []SecurityGroupMembership {
	out := make([]SecurityGroupMembership, len(ids))
	for i, id := range ids {
		out[i] = SecurityGroupMembership{id, "active"}
	}
	return out
}

// family is the parameter group family of an engine version: redis7, redis6.x, valkey8, memcached1.6.
func family(engine, v string) string {
	p := strings.SplitN(v, ".", 3)
	switch {
	case engine == "memcached" && len(p) > 1:
		return engine + p[0] + "." + p[1]
	case engine == "redis" && p[0] == "6":
		return "redis6.x"
	}
	return engine + p[0]
}

// Spec is the container of an engine. Cluster mode runs a one-node Redis
// cluster that owns every slot and announces the published port, so cluster
// clients on the host follow it.
func Spec(engine string, host int, cluster bool) rds.Spec {
	e := engines[engine]
	sp := rds.Spec{Image: e.image, Port: e.port, Host: host, Hello: e.hello}
	if engine != "memcached" { // memcached keeps nothing on disk
		sp.Data = "/data"
	}
	if cluster {
		sp.Args = []string{"--cluster-enabled", "yes", "--cluster-announce-ip", "127.0.0.1", "--cluster-announce-port", "{port}"}
		sp.Init = []string{engine + "-cli", "cluster", "addslotsrange", "0", "16383"}
	}
	return sp
}

// Image is the image of an engine ("" when pogi does not run it); Images lists them all, for pogi pull.
func Image(engine string) string { return engines[engine].image }

func Images() []string {
	var out []string
	for _, e := range engines {
		out = append(out, e.image)
	}
	slices.Sort(out)
	return out
}

func (cl *CacheCluster) spec() rds.Spec      { return Spec(cl.Engine, cl.Pogi.HostPort, false) }
func (g *ReplicationGroup) spec() rds.Spec   { return Spec(g.Engine, g.Pogi.HostPort, g.ClusterEnabled) }
func (sc *ServerlessCache) spec() rds.Spec   { return Spec(sc.Engine, sc.Pogi.HostPort, false) }
func (s *Service) owns(srv *rds.Server) bool { return s.st.has(srv) }

func (st *state) has(target *rds.Server) (found bool) {
	st.servers(func(srv *rds.Server, _ func() rds.Spec) { found = found || srv == target })
	return found
}

// ---- lookups (lock held) ----

func (s *Service) cluster(c *core.Ctx, id string) (*CacheCluster, error) {
	if cl := s.st.Clusters[key(c, strings.ToLower(id))]; cl != nil {
		return cl, nil
	}
	return nil, core.Errorf(404, "CacheClusterNotFound", "CacheCluster not found: %s", id)
}

func (s *Service) group(c *core.Ctx, id string) (*ReplicationGroup, error) {
	return s.groupMsg(c, id, 404, "ReplicationGroupNotFoundFault", "ReplicationGroup %s not found.")
}

// groupMsg finds a replication group; the operations word "not found" in their own ways.
func (s *Service) groupMsg(c *core.Ctx, id string, status int, code, msg string) (*ReplicationGroup, error) {
	if g := s.st.Groups[key(c, strings.ToLower(id))]; g != nil {
		return g, nil
	}
	return nil, core.Errorf(status, code, msg, id)
}

func (s *Service) serverless(c *core.Ctx, name string) (*ServerlessCache, error) {
	if sc := s.st.Serverless[key(c, strings.ToLower(name))]; sc != nil {
		return sc, nil
	}
	return nil, core.Errorf(404, "ServerlessCacheNotFoundFault", "Serverless cache with name %s not found.", name)
}

func (s *Service) subnetGroup(c *core.Ctx, name string) (*CacheSubnetGroup, error) {
	return s.subnetGroupMsg(c, name, "Cache subnet group %s not found.")
}

// subnetGroupMsg finds a cache subnet group; Describe, Modify and Delete word "not found" differently.
func (s *Service) subnetGroupMsg(c *core.Ctx, name, msg string) (*CacheSubnetGroup, error) {
	if g := s.st.Subnets[key(c, strings.ToLower(name))]; g != nil {
		return g, nil
	}
	return nil, core.Errorf(400, "CacheSubnetGroupNotFoundFault", msg, strings.ToLower(name))
}

// paramGroup finds a parameter group; default.<family> and default.<family>.cluster.on always exist.
func (s *Service) paramGroup(c *core.Ctx, name string) (*CacheParameterGroup, error) {
	return s.paramGroupMsg(c, name, "CacheParameterGroup not found: %s")
}

// paramGroupMsg is paramGroup with the operation's own wording of "not found".
func (s *Service) paramGroupMsg(c *core.Ctx, name, msg string) (*CacheParameterGroup, error) {
	lname := strings.ToLower(name)
	if g := s.st.Params[key(c, lname)]; g != nil {
		return g, nil
	}
	if d, ok := defaultGroups()[lname]; ok {
		fam, _ := familyOf(lname)
		return &CacheParameterGroup{CacheParameterGroupName: lname, CacheParameterGroupFamily: fam, Description: d, ARN: c.ARN("elasticache", "parametergroup:"+lname)}, nil
	}
	return nil, core.Errorf(404, "CacheParameterGroupNotFound", msg, name)
}

// checkNew validates a new cache cluster id and the groups it refers to; lock held.
func (s *Service) checkNew(c *core.Ctx, id, subnets, params string) error {
	if s.st.Clusters[key(c, id)] != nil {
		return core.Errorf(400, "CacheClusterAlreadyExists", "Cache cluster already exists")
	}
	return s.checkRefs(c, subnets, params, "Cache Subnet Group %s does not exist.")
}

// checkRefs checks that the subnet and parameter groups a cache names exist; lock held.
func (s *Service) checkRefs(c *core.Ctx, subnets, params, subnetMsg string) error {
	if subnets != "" {
		if _, err := s.subnetGroupMsg(c, subnets, subnetMsg); err != nil {
			return err
		}
	}
	if params != "" {
		if _, err := s.paramGroup(c, params); err != nil {
			return err
		}
	}
	return nil
}

// view is the API shape of a cache cluster; members show their group's server. Lock held.
func (s *Service) view(c *core.Ctx, cl *CacheCluster, nodes bool) *CacheCluster {
	v := rds.Clone(cl)
	srv, _ := s.server(c, cl)
	ep := s.endpoint(srv)
	v.CacheClusterStatus = srv.State
	if cl.Engine == "memcached" {
		v.ConfigurationEndpoint = ep
	}
	for n := 0; nodes && n < cl.NumCacheNodes; n++ {
		az := cl.PreferredAvailabilityZone
		if cl.CrossAZ { // spread over the zones, as AWS does for AZMode cross-az
			az = c.Region + string(rune('a'+n%3))
		}
		v.CacheNodes = append(v.CacheNodes, CacheNode{fmt.Sprintf("%04d", n+1), srv.State, cl.CacheClusterCreateTime, ep, "in-sync", az})
	}
	return v
}

// server is the server behind a cache cluster: its own, or its replication group's. Lock held.
func (s *Service) server(c *core.Ctx, cl *CacheCluster) (*rds.Server, func() rds.Spec) {
	if g := s.st.Groups[key(c, cl.ReplicationGroupId)]; g != nil {
		return &g.Pogi, g.spec
	}
	return &cl.Pogi, cl.spec
}

// groupView is the API shape of a replication group; lock held.
func (s *Service) groupView(c *core.Ctx, g *ReplicationGroup) *ReplicationGroup {
	v := rds.Clone(g)
	v.Status = g.Pogi.State
	ep, az := s.endpoint(&g.Pogi), c.Region+"a"
	if !g.ClusterEnabled {
		ng := NodeGroup{NodeGroupId: "0001", Status: g.Pogi.State, PrimaryEndpoint: ep, ReaderEndpoint: ep}
		for n, m := range g.MemberClusters {
			role := "replica"
			if n == 0 {
				role = "primary"
			}
			ng.NodeGroupMembers = append(ng.NodeGroupMembers, NodeGroupMember{m, "0001", ep, az, role})
		}
		v.NodeGroups = []NodeGroup{ng}
		return v
	}
	v.ConfigurationEndpoint = ep
	for sh := 1; sh <= g.Shards; sh++ {
		ng := NodeGroup{NodeGroupId: fmt.Sprintf("%04d", sh), Status: g.Pogi.State, Slots: fmt.Sprintf("%d-%d", (sh-1)*16384/g.Shards, sh*16384/g.Shards-1)}
		for _, m := range g.MemberClusters {
			if strings.HasPrefix(m, fmt.Sprintf("%s-%04d-", g.ReplicationGroupId, sh)) {
				ng.NodeGroupMembers = append(ng.NodeGroupMembers, NodeGroupMember{CacheClusterId: m, CacheNodeId: "0001", PreferredAvailabilityZone: az})
			}
		}
		v.NodeGroups = append(v.NodeGroups, ng)
	}
	return v
}

func (s *Service) serverlessView(sc *ServerlessCache) *ServerlessCache {
	v := rds.Clone(sc)
	v.Status, v.Endpoint, v.ReaderEndpoint = sc.Pogi.State, s.endpoint(&sc.Pogi), s.endpoint(&sc.Pogi)
	return v
}

// ---- cache clusters ----

// cacheInput is the input of the cache cluster and replication group operations.
type cacheInput struct {
	CacheClusterId, ReplicationGroupId, ReplicationGroupDescription, PrimaryClusterId, Engine, EngineVersion string
	CacheNodeType, CacheParameterGroupName, CacheSubnetGroupName, PreferredAvailabilityZone                  string
	PreferredMaintenanceWindow, SnapshotWindow, ClusterMode, KmsKeyId, Marker, AuthToken, AZMode             string
	NumCacheNodes, NumNodeGroups, ReplicasPerNodeGroup, Port, MaxRecords                                     int
	NumCacheClusters                                                                                         *int // a pointer: an explicit 0 is refused
	SnapshotRetentionLimit                                                                                   *int
	AutoMinorVersionUpgrade, AutomaticFailoverEnabled, MultiAZEnabled                                        *bool
	TransitEncryptionEnabled, AtRestEncryptionEnabled, ShowCacheNodeInfo                                     bool
	ShowCacheClustersNotInReplicationGroups, RetainPrimaryCluster, ApplyImmediately                          bool
	SecurityGroupIds, UserGroupIds, UserGroupIdsToAdd, UserGroupIdsToRemove, CacheSecurityGroupNames         []string
	PreferredAvailabilityZones                                                                               []string
	RemoveUserGroups                                                                                         bool
	NodeGroupConfiguration                                                                                   []struct{ ReplicaCount int }
	Tags                                                                                                     []rds.Tag
}

// maxRecords checks the MaxRecords of a Describe call: 20 to 100 when given.
func maxRecords(n int) error {
	if n != 0 && (n < 20 || n > 100) {
		return invalid("Invalid value for max records. Must be between 20 and 100")
	}
	return nil
}

// creating shows a new resource as "creating" once, the way the Create call answers; a later Describe shows its real state.
func creating(status *string, state string) {
	if state == "available" {
		*status = "creating"
	}
}

// newCluster builds a cache cluster from a create request.
func newCluster(c *core.Ctx, id, engine string, in *cacheInput) *CacheCluster {
	ver := version(engine, in.EngineVersion)
	cl := &CacheCluster{CacheClusterId: id, CacheNodeType: cmp.Or(in.CacheNodeType, "cache.t3.micro"), Engine: engine, EngineVersion: ver,
		NumCacheNodes: cmp.Or(in.NumCacheNodes, 1), PreferredAvailabilityZone: cmp.Or(in.PreferredAvailabilityZone, c.Region+"a"),
		CacheClusterCreateTime: time.Now().UTC(), PreferredMaintenanceWindow: cmp.Or(in.PreferredMaintenanceWindow, "sun:05:00-sun:06:00"),
		CacheParameterGroup:     ParameterGroupStatus{CacheParameterGroupName: cmp.Or(strings.ToLower(in.CacheParameterGroupName), "default."+family(engine, ver)), ParameterApplyStatus: "in-sync"},
		CacheSubnetGroupName:    strings.ToLower(in.CacheSubnetGroupName),
		AutoMinorVersionUpgrade: in.AutoMinorVersionUpgrade == nil || *in.AutoMinorVersionUpgrade, SecurityGroups: sgs(in.SecurityGroupIds),
		SnapshotWindow: cmp.Or(in.SnapshotWindow, "03:00-04:00"), TransitEncryptionEnabled: in.TransitEncryptionEnabled,
		AtRestEncryptionEnabled: in.AtRestEncryptionEnabled, ARN: c.ARN("elasticache", "cluster:"+id), NetworkType: "ipv4", IpDiscovery: "ipv4",
		ClientDownloadLandingPage: "https://console.aws.amazon.com/elasticache/home#client-download:", CrossAZ: in.AZMode == "cross-az", AuthTokenEnabled: in.AuthToken != "", Tags: rds.AddTags(nil, in.Tags)}
	set(&cl.SnapshotRetentionLimit, in.SnapshotRetentionLimit)
	return cl
}

func (s *Service) createCacheCluster(c *core.Ctx, in *cacheInput) (any, error) {
	id, engine := strings.ToLower(in.CacheClusterId), cmp.Or(in.Engine, "redis")
	e, known := engines[engine]
	switch err := clusterID(id); {
	case err != nil:
		return nil, err
	case in.ReplicationGroupId != "":
		return s.addReplica(c, id, in)
	case !known:
		return nil, invalid("Invalid Cache engine: %s.", in.Engine)
	case in.CacheNodeType == "":
		return nil, invalid("The parameter CacheNodeType must be provided and must not be null.")
	case engine != "memcached" && in.NumCacheNodes > 1:
		return nil, invalid("Cannot create a Redis cluster with a NumCacheNodes parameter greater than 1.")
	}
	for _, err := range []error{checkNodeType(in.CacheNodeType), checkVersion(engine, in.EngineVersion), checkWindow(in.PreferredMaintenanceWindow),
		checkSnapWindow(in.SnapshotWindow)} {
		if err != nil {
			return nil, err
		}
	}
	if len(in.CacheSecurityGroupNames) > 0 {
		return nil, errNoCacheSG
	}
	docker := s.box.Available()
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkNew(c, id, in.CacheSubnetGroupName, in.CacheParameterGroupName); err != nil {
		return nil, err
	}
	if err := s.checkParamEngine(c, engine, in.CacheParameterGroupName); err != nil {
		return nil, err
	}
	if err := s.checkSecurityGroups(c, in.SecurityGroupIds); err != nil {
		return nil, err
	}
	cl := newCluster(c, id, engine, in)
	s.st.Clusters[key(c, id)] = cl
	s.box.Serve(&cl.Pogi, c.Account, c.Region, id, in.Port, e.port, cl.spec, docker)
	v := s.view(c, cl, false)
	creating(&v.CacheClusterStatus, cl.Pogi.State)
	return map[string]any{"CacheCluster": v}, nil
}

var errNoCacheSG = invalid("Use of cache security groups is not permitted in this API version for your account.")

// checkParamEngine refuses a parameter group made for another engine; lock held.
func (s *Service) checkParamEngine(c *core.Ctx, engine, group string) error {
	if group == "" {
		return nil
	}
	g, err := s.paramGroup(c, group)
	if err != nil {
		return err
	}
	if e := famEngine(g.CacheParameterGroupFamily); e != engine {
		return combo("%s parameter group is not applicable to engine %s", e, engine)
	}
	return nil
}

// addReplica adds a member cluster to a replication group (CreateCacheCluster with ReplicationGroupId).
func (s *Service) addReplica(c *core.Ctx, id string, in *cacheInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g, err := s.group(c, in.ReplicationGroupId)
	if err != nil {
		return nil, err
	}
	if g.ClusterEnabled {
		return nil, combo("Cache clusters cannot be added to the cluster mode enabled replication group %s.", g.ReplicationGroupId)
	}
	if err := s.checkNew(c, id, "", ""); err != nil {
		return nil, err
	}
	first := s.st.Clusters[key(c, g.MemberClusters[0])]
	cl := rds.Clone(first)
	cl.CacheClusterId, cl.ARN, cl.CacheClusterCreateTime, cl.Tags = id, c.ARN("elasticache", "cluster:"+id), time.Now().UTC(), rds.AddTags(nil, in.Tags)
	g.MemberClusters = append(g.MemberClusters, id)
	s.st.Clusters[key(c, id)] = cl
	return map[string]any{"CacheCluster": s.view(c, cl, false)}, nil
}

func (s *Service) describeCacheClusters(c *core.Ctx, in *cacheInput) (any, error) {
	id := strings.ToLower(in.CacheClusterId)
	if err := maxRecords(in.MaxRecords); err != nil {
		return nil, err
	}
	if id != "" {
		if err := clusterID(id); err != nil {
			return nil, err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if id != "" {
		if _, err := s.cluster(c, in.CacheClusterId); err != nil {
			if gv := ghostOf[CacheCluster](s, c, "cluster", id); gv != nil {
				return map[string]any{"CacheClusters": core.Listed[*CacheCluster]([]*CacheCluster{gv})}, nil
			}
			return nil, err
		}
	}
	var list []*CacheCluster
	for k, cl := range s.st.Clusters {
		if mine(c, k) && (id == "" || cl.CacheClusterId == id) && !(in.ShowCacheClustersNotInReplicationGroups && cl.ReplicationGroupId != "") {
			list = append(list, cl)
		}
	}
	list, marker := rds.Page(list, func(cl *CacheCluster) string { return cl.CacheClusterId }, in.Marker, in.MaxRecords)
	out := make([]*CacheCluster, len(list))
	for n, cl := range list {
		out[n] = s.view(c, cl, in.ShowCacheNodeInfo)
	}
	if id == "" {
		out = append(out, ghostsOf[CacheCluster](s, c, "cluster")...)
	}
	return map[string]any{"CacheClusters": core.Listed[*CacheCluster](out), "Marker": marker}, nil
}

// apply sets the modifiable settings of a cache cluster; lock held.
func apply(cl *CacheCluster, in *cacheInput) {
	cl.CacheNodeType = cmp.Or(in.CacheNodeType, cl.CacheNodeType)
	if in.EngineVersion != "" { // the image stays: one per engine
		cl.EngineVersion = version(cl.Engine, in.EngineVersion)
	}
	if in.CacheParameterGroupName != "" {
		cl.CacheParameterGroup.CacheParameterGroupName = strings.ToLower(in.CacheParameterGroupName)
	}
	if in.SecurityGroupIds != nil {
		cl.SecurityGroups = sgs(in.SecurityGroupIds)
	}
	cl.PreferredMaintenanceWindow = cmp.Or(in.PreferredMaintenanceWindow, cl.PreferredMaintenanceWindow)
	cl.SnapshotWindow = cmp.Or(in.SnapshotWindow, cl.SnapshotWindow)
	set(&cl.SnapshotRetentionLimit, in.SnapshotRetentionLimit)
	set(&cl.AutoMinorVersionUpgrade, in.AutoMinorVersionUpgrade)
}

// checkModify validates the settings of a modify call against a cluster or replication group of an engine.
func (s *Service) checkModify(c *core.Ctx, engine string, in *cacheInput) error {
	for _, err := range []error{checkWindow(in.PreferredMaintenanceWindow), checkSnapWindow(in.SnapshotWindow)} {
		if err != nil {
			return err
		}
	}
	if in.CacheNodeType != "" {
		if err := checkNodeType(in.CacheNodeType); err != nil {
			return err
		}
	}
	if len(in.CacheSecurityGroupNames) > 0 {
		return errNoCacheSG
	}
	if err := checkVersion(engine, in.EngineVersion); err != nil {
		return err
	}
	if err := s.checkParamEngine(c, engine, in.CacheParameterGroupName); err != nil {
		return err
	}
	return s.checkSecurityGroups(c, in.SecurityGroupIds)
}

func (s *Service) modifyCacheCluster(c *core.Ctx, in *cacheInput) (any, error) {
	if err := clusterID(strings.ToLower(in.CacheClusterId)); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cl, err := s.cluster(c, in.CacheClusterId)
	if err == nil {
		err = s.checkModify(c, cl.Engine, in)
	}
	switch {
	case err != nil:
		return nil, err
	case in.NumCacheNodes > 1 && cl.Engine != "memcached":
		return nil, invalid("Cannot create a Redis cluster with a NumCacheNodes parameter greater than 1.")
	}
	cl.NumCacheNodes = cmp.Or(in.NumCacheNodes, cl.NumCacheNodes)
	apply(cl, in)
	return map[string]any{"CacheCluster": s.view(c, cl, false)}, nil
}

func (s *Service) deleteCacheCluster(c *core.Ctx, in *cacheInput) (any, error) {
	if err := clusterID(strings.ToLower(in.CacheClusterId)); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cl, err := s.cluster(c, in.CacheClusterId)
	if err != nil {
		if ghostOf[CacheCluster](s, c, "cluster", in.CacheClusterId) != nil {
			return nil, core.Errorf(400, "InvalidCacheClusterState", "Can only delete cache clusters with state in: available, failed, incompatible-parameters, incompatible-network, restore-failed, recovering. Cluster %s has state: deleting.", strings.ToLower(in.CacheClusterId))
		}
		return nil, err
	}
	if g := s.st.Groups[key(c, cl.ReplicationGroupId)]; g != nil {
		if len(g.MemberClusters) == 1 {
			return nil, core.Errorf(400, "InvalidCacheClusterState",
				"Cache cluster %s is the last member of replication group %s; delete the replication group instead.", cl.CacheClusterId, g.ReplicationGroupId)
		}
		if g.AutomaticFailover == "enabled" && g.MemberClusters[0] == cl.CacheClusterId {
			return nil, core.Errorf(400, "InvalidCacheClusterState",
				"Cache cluster %s is serving as primary for replication group %s and cannot be deleted. To delete the entire replication group, use DeleteReplicationGroup.",
				cl.CacheClusterId, g.ReplicationGroupId)
		}
		g.MemberClusters = slices.DeleteFunc(g.MemberClusters, func(m string) bool { return m == cl.CacheClusterId })
	}
	v := s.view(c, cl, false)
	v.CacheClusterStatus = "deleting"
	delete(s.st.Clusters, key(c, cl.CacheClusterId))
	s.ghost(c, "cluster", cl.CacheClusterId, v)
	if cl.Pogi.Container != "" {
		s.box.Remove(cl.Pogi.Container)
	}
	return map[string]any{"CacheCluster": v}, nil
}

func (s *Service) rebootCacheCluster(c *core.Ctx, in *cacheInput) (any, error) {
	if err := clusterID(strings.ToLower(in.CacheClusterId)); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cl, err := s.cluster(c, in.CacheClusterId)
	if err != nil {
		return nil, err
	}
	srv, sp := s.server(c, cl)
	if srv.State != "available" {
		return nil, core.Errorf(400, "InvalidCacheClusterState",
			"Can only reboot cache clusters with state in: available, incompatible-parameters, snapshotting. Cluster %s has state: %s.", cl.CacheClusterId, srv.State)
	}
	if srv.Container != "" {
		srv.State = "rebooting cache cluster nodes"
		s.box.Up(srv, sp(), "restart")
		delete(s.applied, srv.Container) // its users went with it
		s.sync()
	}
	return map[string]any{"CacheCluster": s.view(c, cl, false)}, nil
}

// ---- replication groups ----

func (s *Service) createReplicationGroup(c *core.Ctx, in *cacheInput) (any, error) {
	id, engine := strings.ToLower(in.ReplicationGroupId), cmp.Or(in.Engine, "redis")
	clustered := in.ClusterMode == "enabled" || in.NumNodeGroups > 1 || len(in.NodeGroupConfiguration) > 1 ||
		strings.Contains(in.CacheParameterGroupName, "cluster.on")
	replicas := in.ReplicasPerNodeGroup
	if len(in.NodeGroupConfiguration) > 0 {
		replicas = cmp.Or(replicas, in.NodeGroupConfiguration[0].ReplicaCount)
	}
	shards, count := cmp.Or(in.NumNodeGroups, len(in.NodeGroupConfiguration), 1), cmp.Or(derefInt(in.NumCacheClusters), replicas+1)
	switch err := rgID(id, rgCreate); {
	case err != nil:
		return nil, err
	case in.ReplicationGroupDescription == "":
		return nil, invalid("The parameter ReplicationGroupDescription must be provided and must not be blank.")
	case in.NumCacheClusters != nil && in.NumNodeGroups > 1:
		return nil, combo("NumCacheClusters can only be specified for one node group.")
	case in.PrimaryClusterId != "":
		return nil, invalid("pogi does not create replication groups from existing clusters (PrimaryClusterId).")
	case engine != "redis" && engine != "valkey":
		return nil, invalid("Replication groups support the redis and valkey engines, not %s.", engine)
	case in.CacheNodeType != "" && !validNodeType(in.CacheNodeType):
		return nil, invalid("Cache Node Type specified is not a valid node type.")
	case in.ReplicasPerNodeGroup < 0 || in.ReplicasPerNodeGroup > 5 || replicas > 5 || in.NumCacheClusters != nil && *in.NumCacheClusters < 1:
		return nil, invalid("The number of replicas per node group must be within 0 and 5.")
	case in.NumNodeGroups < 0 || in.NumNodeGroups > 500:
		return nil, invalid("The number of node groups must be within 1 and 500.")
	case !clustered && (in.AutomaticFailoverEnabled != nil && *in.AutomaticFailoverEnabled || in.MultiAZEnabled != nil && *in.MultiAZEnabled) && count < 2:
		return nil, combo("When using automatic failover, there must be at least 2 cache clusters in the replication group.")
	case len(in.CacheSecurityGroupNames) > 0:
		return nil, errNoCacheSG
	}
	for _, err := range []error{checkVersion(engine, in.EngineVersion), checkWindow(in.PreferredMaintenanceWindow), checkSnapWindow(in.SnapshotWindow),
		checkAuthToken(in.AuthToken, in.TransitEncryptionEnabled)} {
		if err != nil {
			return nil, err
		}
	}
	var ids []string
	for sh := 1; sh <= shards && clustered; sh++ {
		for r := 1; r <= replicas+1; r++ {
			ids = append(ids, fmt.Sprintf("%s-%04d-%03d", id, sh, r))
		}
	}
	for r := 1; r <= count && !clustered; r++ {
		ids = append(ids, fmt.Sprintf("%s-%03d", id, r))
	}
	docker := s.box.Available()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.st.Groups[key(c, id)] != nil {
		return nil, core.Errorf(400, "ReplicationGroupAlreadyExists", "Replication group with specified name already exists.")
	}
	if err := s.checkRefs(c, in.CacheSubnetGroupName, in.CacheParameterGroupName, "Cache subnet group '%s' does not exist."); err != nil {
		return nil, err
	}
	for _, m := range ids {
		if s.st.Clusters[key(c, m)] != nil {
			return nil, core.Errorf(400, "CacheClusterAlreadyExists", "Cache cluster already exists")
		}
	}
	if err := s.checkParamEngine(c, engine, in.CacheParameterGroupName); err != nil {
		return nil, err
	}
	if err := s.checkSecurityGroups(c, in.SecurityGroupIds); err != nil {
		return nil, err
	}
	if in.CacheSubnetGroupName != "" && len(in.SecurityGroupIds) > 0 {
		if err := s.checkSameVPC(c, in.CacheSubnetGroupName, in.SecurityGroupIds); err != nil {
			return nil, err
		}
	}
	if err := s.checkGroups(c, in.UserGroupIds); err != nil {
		return nil, err
	}
	if err := s.checkIAM(c, in.UserGroupIds, engine, version(engine, in.EngineVersion)); err != nil {
		return nil, err
	}
	tmpl := newCluster(c, "", engine, &cacheInput{EngineVersion: in.EngineVersion, CacheNodeType: in.CacheNodeType,
		CacheParameterGroupName: in.CacheParameterGroupName, CacheSubnetGroupName: in.CacheSubnetGroupName,
		PreferredMaintenanceWindow: in.PreferredMaintenanceWindow, SnapshotWindow: in.SnapshotWindow, SnapshotRetentionLimit: in.SnapshotRetentionLimit,
		AutoMinorVersionUpgrade: in.AutoMinorVersionUpgrade, TransitEncryptionEnabled: in.TransitEncryptionEnabled,
		AtRestEncryptionEnabled: in.AtRestEncryptionEnabled, SecurityGroupIds: in.SecurityGroupIds, AuthToken: in.AuthToken})
	for _, m := range ids {
		cl := rds.Clone(tmpl)
		cl.CacheClusterId, cl.ARN, cl.ReplicationGroupId = m, c.ARN("elasticache", "cluster:"+m), id
		s.st.Clusters[key(c, m)] = cl
	}
	g := &ReplicationGroup{ReplicationGroupId: id, Description: in.ReplicationGroupDescription, MemberClusters: ids,
		AutomaticFailover: onOff(in.AutomaticFailoverEnabled, clustered), MultiAZ: onOff(in.MultiAZEnabled, false),
		SnapshotRetentionLimit: tmpl.SnapshotRetentionLimit, SnapshotWindow: tmpl.SnapshotWindow, ClusterEnabled: clustered,
		CacheNodeType: tmpl.CacheNodeType, TransitEncryptionEnabled: in.TransitEncryptionEnabled, AtRestEncryptionEnabled: in.AtRestEncryptionEnabled,
		AuthTokenEnabled: in.AuthToken != "", KmsKeyId: in.KmsKeyId, ARN: c.ARN("elasticache", "replicationgroup:"+id), ReplicationGroupCreateTime: time.Now().UTC(),
		DataTiering: "disabled", AutoMinorVersionUpgrade: tmpl.AutoMinorVersionUpgrade, NetworkType: "ipv4", IpDiscovery: "ipv4",
		ClusterMode: onOff(&clustered, false), Engine: engine, StorageEncryptionType: storageEncryption(in.AtRestEncryptionEnabled, in.KmsKeyId), UserGroupIds: lower(in.UserGroupIds), Shards: shards, Tags: rds.AddTags(nil, in.Tags)}
	s.st.Groups[key(c, id)] = g
	s.box.Serve(&g.Pogi, c.Account, c.Region, id, in.Port, engines[engine].port, g.spec, docker)
	s.sync()
	v := s.groupView(c, g)
	creating(&v.Status, g.Pogi.State)
	return map[string]any{"ReplicationGroup": v}, nil
}

// checkSameVPC refuses security groups of another VPC than the subnet group's; lock held.
func (s *Service) checkSameVPC(c *core.Ctx, subnetGroup string, sgIDs []string) error {
	g, err := s.subnetGroup(c, subnetGroup)
	if err != nil {
		return err
	}
	b, ok := s.ec2(c, url.Values{"Action": {"DescribeSecurityGroups"}, "GroupId.1": {sgIDs[0]}})
	var got struct {
		VPC string `xml:"securityGroupInfo>item>vpcId"`
	}
	if ok && xml.Unmarshal(b, &got) == nil && got.VPC != "" && g.VpcId != "" && got.VPC != g.VpcId {
		return combo("Subnet group [%s] belongs to a different VPC [%s] than [%s]", g.CacheSubnetGroupName, g.VpcId, got.VPC)
	}
	return nil
}

func (s *Service) describeReplicationGroups(c *core.Ctx, in *cacheInput) (any, error) {
	id := strings.ToLower(in.ReplicationGroupId)
	if err := maxRecords(in.MaxRecords); err != nil {
		return nil, err
	}
	if id != "" {
		if err := rgID(id, rgDescribe); err != nil {
			return nil, err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if id != "" {
		if _, err := s.group(c, id); err != nil {
			if gv := ghostOf[ReplicationGroup](s, c, "rg", id); gv != nil {
				return map[string]any{"ReplicationGroups": core.Listed[*ReplicationGroup]([]*ReplicationGroup{gv})}, nil
			}
			return nil, err
		}
	}
	var list []*ReplicationGroup
	for k, g := range s.st.Groups {
		if mine(c, k) && (id == "" || g.ReplicationGroupId == id) {
			list = append(list, g)
		}
	}
	list, marker := rds.Page(list, func(g *ReplicationGroup) string { return g.ReplicationGroupId }, in.Marker, in.MaxRecords)
	out := make([]*ReplicationGroup, len(list))
	for n, g := range list {
		out[n] = s.groupView(c, g)
	}
	if id == "" {
		out = append(out, ghostsOf[ReplicationGroup](s, c, "rg")...)
	}
	return map[string]any{"ReplicationGroups": core.Listed[*ReplicationGroup](out), "Marker": marker}, nil
}

func (s *Service) modifyReplicationGroup(c *core.Ctx, in *cacheInput) (any, error) {
	if err := rgID(strings.ToLower(in.ReplicationGroupId), rgModify); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	g, err := s.groupMsg(c, in.ReplicationGroupId, 404, "ReplicationGroupNotFoundFault", "Replication group '%s' not found")
	if err == nil {
		err = s.checkModify(c, g.Engine, in)
	}
	if err == nil {
		err = s.checkGroups(c, in.UserGroupIdsToAdd)
	}
	if err == nil && len(g.MemberClusters) > 0 {
		if m := s.st.Clusters[key(c, g.MemberClusters[0])]; m != nil {
			err = s.checkIAM(c, in.UserGroupIdsToAdd, g.Engine, m.EngineVersion)
		}
	}
	if err != nil {
		return nil, err
	}
	if g.Pogi.State != "available" {
		return nil, core.Errorf(400, "InvalidReplicationGroupStateFault", "Replication group must be in available state to modify.")
	}
	if in.RemoveUserGroups {
		g.UserGroupIds = nil
	}
	g.UserGroupIds = slices.DeleteFunc(slices.Compact(slices.Sorted(slices.Values(append(g.UserGroupIds, lower(in.UserGroupIdsToAdd)...)))),
		func(id string) bool { return slices.Contains(lower(in.UserGroupIdsToRemove), id) })
	g.Description = cmp.Or(in.ReplicationGroupDescription, g.Description)
	g.CacheNodeType = cmp.Or(in.CacheNodeType, g.CacheNodeType)
	g.SnapshotWindow = cmp.Or(in.SnapshotWindow, g.SnapshotWindow)
	if in.AutomaticFailoverEnabled != nil {
		g.AutomaticFailover = onOff(in.AutomaticFailoverEnabled, false)
	}
	if in.MultiAZEnabled != nil {
		g.MultiAZ = onOff(in.MultiAZEnabled, false)
	}
	set(&g.SnapshotRetentionLimit, in.SnapshotRetentionLimit)
	set(&g.AutoMinorVersionUpgrade, in.AutoMinorVersionUpgrade)
	for _, m := range g.MemberClusters {
		if cl := s.st.Clusters[key(c, m)]; cl != nil {
			apply(cl, in)
		}
	}
	s.sync()
	return map[string]any{"ReplicationGroup": s.groupView(c, g)}, nil
}

func (s *Service) deleteReplicationGroup(c *core.Ctx, in *cacheInput) (any, error) {
	if err := rgID(strings.ToLower(in.ReplicationGroupId), rgCreate); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	g, err := s.groupMsg(c, in.ReplicationGroupId, 404, "ReplicationGroupNotFoundFault", "Specified replication group does not exist%.0s")
	if err != nil {
		return nil, err
	}
	if in.RetainPrimaryCluster {
		return nil, invalid("pogi does not support RetainPrimaryCluster; delete the replication group without it.")
	}
	if g.Pogi.State != "available" {
		return nil, core.Errorf(400, "InvalidReplicationGroupState", "Replication group %s has status %s which is not valid for deletion.", g.ReplicationGroupId, g.Pogi.State)
	}
	v := s.groupView(c, g)
	v.Status = "deleting"
	for _, m := range g.MemberClusters {
		delete(s.st.Clusters, key(c, m))
	}
	delete(s.st.Groups, key(c, g.ReplicationGroupId))
	s.ghost(c, "rg", g.ReplicationGroupId, v)
	if g.Pogi.Container != "" {
		s.box.Remove(g.Pogi.Container)
		delete(s.applied, g.Pogi.Container)
	}
	s.sync()
	return map[string]any{"ReplicationGroup": v}, nil
}

// ---- serverless caches ----

type serverlessInput struct {
	ServerlessCacheName, Description, Engine, MajorEngineVersion, KmsKeyId, UserGroupId, DailySnapshotTime, NextToken string
	CacheUsageLimits                                                                                                  *CacheUsageLimits
	SecurityGroupIds, SubnetIds                                                                                       []string
	SnapshotRetentionLimit                                                                                            *int
	MaxResults                                                                                                        int
	RemoveUserGroup                                                                                                   bool
	Tags                                                                                                              []rds.Tag
}

// checkLimits validates serverless usage limits: DataStorage 1 to 5000 (0 removes the limit), ECPUPerSecond 1000 to 15000000, min below max.
func checkLimits(l *CacheUsageLimits) error {
	if l == nil {
		return nil
	}
	for _, x := range []struct {
		name     string
		l        *Limit
		lo, hi   int
		describe string
	}{{"DataStorage", l.DataStorage, 1, 5000, "Invalid value for DataStorage limit. Must be between 1 and 5000. You can set the value to zero to remove the limit."},
		{"ECPUPerSecond", l.ECPUPerSecond, 1000, 15000000, "Invalid value for ECPUPerSecond limit. Must be between 1000 and 15000000. You can set the value to zero to remove the limit."}} {
		if x.l == nil {
			continue
		}
		for _, v := range []*int{x.l.Maximum, x.l.Minimum} {
			if v != nil && *v != 0 && (*v < x.lo || *v > x.hi) {
				return invalid("%s", x.describe)
			}
		}
		if x.l.Maximum != nil && x.l.Minimum != nil && *x.l.Maximum != 0 && *x.l.Minimum > *x.l.Maximum {
			return invalid("Invalid values for %s. Minimum must not be greater than Maximum.", x.name)
		}
	}
	return nil
}

// serverlessDefault is the engine version a serverless cache gets when none is asked for.
var serverlessDefault = map[string]string{"redis": "7.1", "valkey": "9.0", "memcached": "1.6"}

// storageEncryption names how a cache's data is encrypted at rest.
func storageEncryption(atRest bool, kms string) string {
	switch {
	case kms != "":
		return "customer-managed-kms-key"
	case atRest:
		return "sse-elasticache"
	}
	return "none"
}

func derefInt(p *int) int {
	if p == nil {
		return 0
	}
	return *p
}

func checkRetention(n int) error {
	if n < 0 || n > 35 {
		return invalid("Invalid snapshot retention limit: %d. Snapshot retention limit must be between 0 and 35.", n)
	}
	return nil
}

func (s *Service) createServerlessCache(c *core.Ctx, in *serverlessInput) (any, error) {
	name := strings.ToLower(in.ServerlessCacheName)
	e, known := engines[in.Engine]
	switch err := rds.ValidID("ServerlessCacheName", name, 40); {
	case !known:
		return nil, invalid("Specified engine does not support serverless cache.")
	case err != nil:
		return nil, err
	case in.MajorEngineVersion != "" && !engineVersionOK(in.Engine, in.MajorEngineVersion):
		return nil, invalid("Specified engine does not support major engine version (%s).", in.MajorEngineVersion)
	}
	for _, err := range []error{checkLimits(in.CacheUsageLimits), checkRetention(derefInt(in.SnapshotRetentionLimit)), checkTags(in.Tags)} {
		if err != nil {
			return nil, err
		}
	}
	ver := version(in.Engine, in.MajorEngineVersion)
	if in.MajorEngineVersion == "" {
		ver = serverlessDefault[in.Engine]
	}
	sgIDs := in.SecurityGroupIds
	if len(sgIDs) == 0 {
		sgIDs = s.defaultSecurityGroup(c, in.SubnetIds)
	}
	docker := s.box.Available()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.st.Serverless[key(c, name)] != nil {
		return nil, core.Errorf(400, "ServerlessCacheAlreadyExistsFault", "Serverless Cache already exists")
	}
	if in.UserGroupId != "" {
		if err := s.checkGroups(c, []string{in.UserGroupId}); err != nil {
			return nil, err
		}
	}
	sc := &ServerlessCache{ServerlessCacheName: name, Description: cmp.Or(in.Description, " "), CreateTime: time.Now().UTC(), Engine: in.Engine,
		MajorEngineVersion: strings.SplitN(ver, ".", 2)[0], FullEngineVersion: ver,
		CacheUsageLimits: in.CacheUsageLimits, KmsKeyId: in.KmsKeyId, SecurityGroupIds: sgIDs, ConnectionType: "vpc", NetworkType: "ipv4",
		StorageEncryptionType: storageEncryption(true, in.KmsKeyId),
		ARN:                   c.ARN("elasticache", "serverlesscache:"+name), UserGroupId: strings.ToLower(in.UserGroupId), SubnetIds: in.SubnetIds,
		SnapshotRetentionLimit: derefInt(in.SnapshotRetentionLimit), DailySnapshotTime: cmp.Or(in.DailySnapshotTime, "04:00"), Tags: rds.AddTags(nil, in.Tags)}
	s.st.Serverless[key(c, name)] = sc
	s.box.Serve(&sc.Pogi, c.Account, c.Region, name, 0, e.port, sc.spec, docker)
	s.sync()
	v := s.serverlessView(sc)
	creating(&v.Status, sc.Pogi.State)
	return map[string]any{"ServerlessCache": v}, nil
}

// modifyServerlessCache changes the settings of a serverless cache.
func (s *Service) modifyServerlessCache(c *core.Ctx, in *serverlessInput) (any, error) {
	if err := checkLimits(in.CacheUsageLimits); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sc, err := s.serverless(c, in.ServerlessCacheName)
	if err != nil {
		return nil, err
	}
	if in.SnapshotRetentionLimit != nil {
		if err := checkRetention(*in.SnapshotRetentionLimit); err != nil {
			return nil, err
		}
		sc.SnapshotRetentionLimit = *in.SnapshotRetentionLimit
	}
	if in.UserGroupId != "" || in.RemoveUserGroup {
		if err := s.checkGroups(c, []string{in.UserGroupId}); in.UserGroupId != "" && err != nil {
			return nil, err
		}
		sc.UserGroupId = strings.ToLower(in.UserGroupId)
	}
	if in.CacheUsageLimits != nil {
		sc.CacheUsageLimits = in.CacheUsageLimits
	}
	sc.Description = cmp.Or(in.Description, sc.Description)
	sc.DailySnapshotTime = cmp.Or(in.DailySnapshotTime, sc.DailySnapshotTime)
	if in.SecurityGroupIds != nil {
		sc.SecurityGroupIds = in.SecurityGroupIds
	}
	s.sync()
	return map[string]any{"ServerlessCache": s.serverlessView(sc)}, nil
}

func (s *Service) describeServerlessCaches(c *core.Ctx, in *serverlessInput) (any, error) {
	name := strings.ToLower(in.ServerlessCacheName)
	s.mu.Lock()
	defer s.mu.Unlock()
	if name != "" {
		if _, err := s.serverless(c, name); err != nil {
			if gv := ghostOf[ServerlessCache](s, c, "serverless", name); gv != nil {
				return map[string]any{"ServerlessCaches": core.Listed[*ServerlessCache]([]*ServerlessCache{gv})}, nil
			}
			return nil, err
		}
	}
	var list []*ServerlessCache
	for k, sc := range s.st.Serverless {
		if mine(c, k) && (name == "" || sc.ServerlessCacheName == name) {
			list = append(list, sc)
		}
	}
	list, next := rds.Page(list, func(sc *ServerlessCache) string { return sc.ServerlessCacheName }, in.NextToken, in.MaxResults)
	out := make([]*ServerlessCache, len(list))
	for n, sc := range list {
		out[n] = s.serverlessView(sc)
	}
	if name == "" {
		out = append(out, ghostsOf[ServerlessCache](s, c, "serverless")...)
	}
	return map[string]any{"ServerlessCaches": core.Listed[*ServerlessCache](out), "NextToken": next}, nil
}

func (s *Service) deleteServerlessCache(c *core.Ctx, in *serverlessInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sc, err := s.serverless(c, in.ServerlessCacheName)
	if err != nil {
		return nil, err
	}
	v := s.serverlessView(sc)
	v.Status = "deleting"
	delete(s.st.Serverless, key(c, sc.ServerlessCacheName))
	s.ghost(c, "serverless", sc.ServerlessCacheName, v)
	if sc.Pogi.Container != "" {
		s.box.Remove(sc.Pogi.Container)
		delete(s.applied, sc.Pogi.Container)
	}
	s.sync()
	return map[string]any{"ServerlessCache": v}, nil
}

// ---- subnet groups ----

type subnetInput struct {
	CacheSubnetGroupName, CacheSubnetGroupDescription, Marker string
	SubnetIds                                                 []string
	Tags                                                      []rds.Tag
	MaxRecords                                                int
}

// subnetsView describes subnets for the API.
func subnetsView(subs []subnetDesc, region string) []Subnet {
	out := make([]Subnet, len(subs))
	for i, sn := range subs {
		out[i].SubnetIdentifier, out[i].SupportedNetworkTypes = sn.id, []string{"ipv4"}
		out[i].SubnetAvailabilityZone.Name = cmp.Or(sn.az, region+string(rune('a'+i%3)))
	}
	return out
}

func (s *Service) createCacheSubnetGroup(c *core.Ctx, in *subnetInput) (any, error) {
	name := strings.ToLower(in.CacheSubnetGroupName)
	switch {
	case name == "" || name == "default":
		return nil, invalid("CacheSubnetGroupName must be given and must not be default.")
	case len(in.SubnetIds) == 0:
		return nil, invalid("The parameter SubnetIds must be provided.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.st.Subnets[key(c, name)] != nil {
		return nil, core.Errorf(400, "CacheSubnetGroupAlreadyExists", "Cache subnet group %s already exists.", name)
	}
	vpc, subs, err := s.subnetsOf(c, in.SubnetIds)
	if err != nil {
		return nil, err
	}
	g := &CacheSubnetGroup{CacheSubnetGroupName: name, CacheSubnetGroupDescription: in.CacheSubnetGroupDescription, VpcId: cmp.Or(vpc, rds.DefaultVPC),
		Subnets: subnetsView(subs, c.Region), ARN: c.ARN("elasticache", "subnetgroup:"+name), SupportedNetworkTypes: []string{"ipv4"},
		Tags: rds.AddTags(nil, in.Tags)}
	s.st.Subnets[key(c, name)] = g
	return map[string]any{"CacheSubnetGroup": rds.Clone(g)}, nil
}

func (s *Service) describeCacheSubnetGroups(c *core.Ctx, in *subnetInput) (any, error) {
	if err := maxRecords(in.MaxRecords); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var list []*CacheSubnetGroup
	if in.CacheSubnetGroupName != "" {
		g, err := s.subnetGroup(c, in.CacheSubnetGroupName)
		if err != nil {
			return nil, err
		}
		list = append(list, g)
	} else {
		for k, g := range s.st.Subnets {
			if mine(c, k) {
				list = append(list, g)
			}
		}
	}
	list, marker := rds.Page(list, func(g *CacheSubnetGroup) string { return g.CacheSubnetGroupName }, in.Marker, in.MaxRecords)
	out := make([]*CacheSubnetGroup, len(list))
	for n, g := range list {
		out[n] = rds.Clone(g)
	}
	return map[string]any{"CacheSubnetGroups": core.Listed[*CacheSubnetGroup](out), "Marker": marker}, nil
}

func (s *Service) modifyCacheSubnetGroup(c *core.Ctx, in *subnetInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g, err := s.subnetGroupMsg(c, in.CacheSubnetGroupName, "Cache Subnet Group %s does not exist.")
	if err != nil {
		return nil, err
	}
	if len(in.SubnetIds) > 0 {
		vpc, subs, err := s.subnetsOf(c, in.SubnetIds)
		if err != nil {
			return nil, err
		}
		if vpc != "" && g.VpcId != "" && vpc != g.VpcId && s.subnetGroupUsed(c, g.CacheSubnetGroupName) {
			return nil, core.Errorf(400, "InvalidSubnet", "Subnet group %s is in use, so its subnets cannot move to another VPC.", g.CacheSubnetGroupName)
		}
		g.Subnets, g.VpcId = subnetsView(subs, c.Region), cmp.Or(vpc, g.VpcId)
	}
	g.CacheSubnetGroupDescription = cmp.Or(in.CacheSubnetGroupDescription, g.CacheSubnetGroupDescription)
	return map[string]any{"CacheSubnetGroup": rds.Clone(g)}, nil
}

// subnetGroupUsed reports whether a cache cluster uses the subnet group; lock held.
func (s *Service) subnetGroupUsed(c *core.Ctx, name string) bool {
	for k, cl := range s.st.Clusters {
		if mine(c, k) && cl.CacheSubnetGroupName == name {
			return true
		}
	}
	return false
}

func (s *Service) deleteCacheSubnetGroup(c *core.Ctx, in *subnetInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g, err := s.subnetGroupMsg(c, in.CacheSubnetGroupName, "Cache Subnet Group %s does not exist.")
	if err != nil {
		return nil, err
	}
	if s.subnetGroupUsed(c, g.CacheSubnetGroupName) {
		return nil, core.Errorf(400, "CacheSubnetGroupInUse", "Cache subnet group %s is currently in use by a cache cluster.", g.CacheSubnetGroupName)
	}
	delete(s.st.Subnets, key(c, g.CacheSubnetGroupName))
	return nil, nil
}

// ---- parameter groups and engine versions ----

// EngineDefaults is the answer of DescribeEngineDefaultParameters.
type EngineDefaults struct {
	CacheParameterGroupFamily, Marker string
	Parameters                        core.Listed[Parameter]
	CacheNodeTypeSpecificParameters   core.Listed[NodeParameter]
}

type paramInput struct {
	CacheParameterGroupName, CacheParameterGroupFamily, Description, Source, Engine, EngineVersion, Marker string
	ParameterNameValues                                                                                    []struct{ ParameterName, ParameterValue string }
	Tags                                                                                                   []rds.Tag
	MaxRecords                                                                                             int
	DefaultOnly, ResetAllParameters                                                                        bool
}

func (s *Service) createCacheParameterGroup(c *core.Ctx, in *paramInput) (any, error) {
	name := strings.ToLower(in.CacheParameterGroupName)
	switch {
	case name == "" || !idOK(name) || len(name) > 255:
		return nil, badID("CacheParameterGroupName")
	case in.CacheParameterGroupFamily == "":
		return nil, invalid("The parameter CacheParameterGroupFamily must be provided and must not be blank.")
	case !validFamily(in.CacheParameterGroupFamily) || strings.HasSuffix(in.CacheParameterGroupFamily, ".cluster.on"):
		return nil, invalid("CacheParameterGroupFamily %s is not a valid parameter group family.", in.CacheParameterGroupFamily)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.st.Params[key(c, name)] != nil {
		return nil, core.Errorf(400, "CacheParameterGroupAlreadyExists", "Parameter group %s already exists", name)
	}
	g := &CacheParameterGroup{CacheParameterGroupName: name, CacheParameterGroupFamily: in.CacheParameterGroupFamily,
		Description: cmp.Or(in.Description, " "), ARN: c.ARN("elasticache", "parametergroup:"+name), Tags: rds.AddTags(nil, in.Tags)}
	s.st.Params[key(c, name)] = g
	return map[string]any{"CacheParameterGroup": rds.Clone(g)}, nil
}

func (s *Service) describeCacheParameterGroups(c *core.Ctx, in *paramInput) (any, error) {
	if err := maxRecords(in.MaxRecords); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var list []*CacheParameterGroup
	if in.CacheParameterGroupName != "" {
		g, err := s.paramGroupMsg(c, in.CacheParameterGroupName, "CacheParameterGroup %s not found.")
		if err != nil {
			return nil, err
		}
		list = append(list, g)
	} else {
		for _, name := range core.SortedKeys(defaultGroups()) {
			g, _ := s.paramGroup(c, name)
			list = append(list, g)
		}
		for k, g := range s.st.Params {
			if mine(c, k) {
				list = append(list, g)
			}
		}
	}
	list, marker := rds.Page(list, func(g *CacheParameterGroup) string { return g.CacheParameterGroupName }, in.Marker, in.MaxRecords)
	out := make([]*CacheParameterGroup, len(list))
	for n, g := range list {
		out[n] = rds.Clone(g)
	}
	return map[string]any{"CacheParameterGroups": core.Listed[*CacheParameterGroup](out), "Marker": marker}, nil
}

var rangeRe = regexp.MustCompile(`^(-?[0-9]+)-([0-9]*)$`)

// checkParamValue checks a value against a parameter's data type and allowed values.
func checkParamValue(allowed, dataType, v string) error {
	if m := rangeRe.FindStringSubmatch(allowed); m != nil {
		n, err := strconv.ParseFloat(v, 64)
		if err != nil && dataType == "integer" {
			return invalid("invalid integer value: %s", v)
		}
		lo, _ := strconv.ParseFloat(m[1], 64)
		hi, herr := strconv.ParseFloat(m[2], 64)
		if err != nil || n < lo || (herr == nil && n > hi) {
			return invalid("value:%s is outside of range:%s", v, allowed)
		}
	} else if strings.Contains(allowed, ",") && !slices.Contains(strings.Split(allowed, ","), v) {
		return invalid("invalid parameter value, allowed values are:%s", allowed)
	}
	if dataType == "integer" && allowed == "" {
		if _, err := strconv.Atoi(v); err != nil {
			return invalid("invalid integer value: %s", v)
		}
	}
	return nil
}

// modifyCacheParameterGroup sets parameters, or (Reset) drops them back to the engine defaults. A batch is all or nothing.
func (s *Service) modifyCacheParameterGroup(c *core.Ctx, in *paramInput) (any, error) {
	reset := c.Op == "ResetCacheParameterGroup"
	if err := checkParamGroupName(in.CacheParameterGroupName); err != nil && reset {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	msg := "CacheParameterGroup not found: %s"
	if reset {
		msg = "CacheParameterGroupnot found: %s"
	}
	g, err := s.paramGroupMsg(c, in.CacheParameterGroupName, msg)
	if err != nil {
		return nil, err
	}
	if strings.HasPrefix(g.CacheParameterGroupName, "default.") {
		return nil, invalid("Cannot modify a default parameter group.")
	}
	ps, ns, _ := familyParams(g.CacheParameterGroupFamily, false, nil)
	find := func(name string) (allowed, dataType string, modifiable, ok bool) {
		for _, p := range ps {
			if p.ParameterName == name {
				return p.AllowedValues, p.DataType, p.IsModifiable, true
			}
		}
		for _, p := range ns {
			if p.ParameterName == name {
				return p.AllowedValues, p.DataType, p.IsModifiable, true
			}
		}
		return "", "", false, false
	}
	for _, p := range in.ParameterNameValues {
		allowed, dt, mod, ok := find(p.ParameterName)
		switch {
		case !ok:
			return nil, invalid("Could not find parameter with name: %s", p.ParameterName)
		case !mod:
			return nil, invalid("The parameter %s cannot be modified.", p.ParameterName)
		case !reset:
			if err := checkParamValue(allowed, dt, p.ParameterValue); err != nil {
				return nil, err
			}
		}
	}
	if g.Params == nil || in.ResetAllParameters {
		g.Params = map[string]string{}
	}
	for _, p := range in.ParameterNameValues {
		if reset {
			delete(g.Params, p.ParameterName)
		} else {
			g.Params[p.ParameterName] = p.ParameterValue
		}
	}
	return map[string]string{"CacheParameterGroupName": g.CacheParameterGroupName}, nil
}

// checkParamGroupName refuses a name that is not an identifier (default.x groups have dots, so Reset and Delete cannot reach them).
func checkParamGroupName(name string) error {
	if !idOK(name) {
		return badID("CacheParameterGroupName")
	}
	return nil
}

func (s *Service) deleteCacheParameterGroup(c *core.Ctx, in *paramInput) (any, error) {
	if err := checkParamGroupName(in.CacheParameterGroupName); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	g, err := s.paramGroupMsg(c, in.CacheParameterGroupName, "CacheParameterGroupnot found: %s")
	if err != nil {
		return nil, err
	}
	for k, cl := range s.st.Clusters {
		if mine(c, k) && cl.CacheParameterGroup.CacheParameterGroupName == g.CacheParameterGroupName {
			return nil, core.Errorf(400, "InvalidCacheParameterGroupState", "Parameter group %s is in use by cache cluster %s.", g.CacheParameterGroupName, cl.CacheClusterId)
		}
	}
	delete(s.st.Params, key(c, g.CacheParameterGroupName))
	return nil, nil
}

// paramsResult lists a family's parameters as DescribeCacheParameters and DescribeEngineDefaultParameters answer.
func paramsResult(fam string, clusterOn bool, user map[string]string, source, marker string, max int) (ps []Parameter, ns []NodeParameter, next string) {
	ps, ns, _ = familyParams(fam, clusterOn, user)
	if source != "" {
		ps = slices.DeleteFunc(ps, func(p Parameter) bool { return p.Source != source })
		ns = slices.DeleteFunc(ns, func(p NodeParameter) bool { return p.Source != source })
	}
	return pageParams(ps, ns, marker, max)
}

// describeCacheParameters lists the parameters of a group: the family's, with the group's own values as source user.
func (s *Service) describeCacheParameters(c *core.Ctx, in *paramInput) (any, error) {
	if err := maxRecords(in.MaxRecords); err != nil {
		return nil, err
	}
	switch in.Source {
	case "", "user", "system", "engine-default":
	default:
		return nil, invalid("Invalid Source: %s. Allowed values are: engine-default, system, user", in.Source)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	g, err := s.paramGroupMsg(c, in.CacheParameterGroupName, "CacheParameterGroupnot found: %s")
	if err != nil {
		return nil, err
	}
	fam, on := familyOf(g.CacheParameterGroupName)
	if !strings.HasPrefix(g.CacheParameterGroupName, "default.") {
		fam, on = g.CacheParameterGroupFamily, false
	}
	ps, ns, next := paramsResult(fam, on, g.Params, in.Source, in.Marker, in.MaxRecords)
	return map[string]any{"Parameters": core.Listed[Parameter](ps), "CacheNodeTypeSpecificParameters": core.Listed[NodeParameter](ns), "Marker": next}, nil
}

func (s *Service) describeEngineDefaultParameters(c *core.Ctx, in *paramInput) (any, error) {
	if err := maxRecords(in.MaxRecords); err != nil {
		return nil, err
	}
	fam := in.CacheParameterGroupFamily
	if !validFamily(fam) || strings.HasSuffix(fam, ".cluster.on") {
		return nil, invalid("CacheParameterGroupFamily %s is not a valid parameter group family.", fam)
	}
	ps, ns, next := paramsResult(fam, false, nil, "", in.Marker, in.MaxRecords)
	return map[string]any{"EngineDefaults": EngineDefaults{fam, next, ps, ns}}, nil
}

func (s *Service) describeCacheEngineVersions(c *core.Ctx, in *paramInput) (any, error) {
	if err := maxRecords(in.MaxRecords); err != nil {
		return nil, err
	}
	if _, ok := engines[in.Engine]; in.Engine != "" && !ok {
		return nil, invalid("Invalid engine name: %s", in.Engine)
	}
	var list []CacheEngineVersion
	for _, e := range catalog().EngineVersions {
		if in.Engine != "" && in.Engine != e[0] || in.EngineVersion != "" && in.EngineVersion != e[1] || in.CacheParameterGroupFamily != "" && in.CacheParameterGroupFamily != e[2] {
			continue
		}
		list = append(list, CacheEngineVersion{e[0], e[1], e[2], e[4], e[3]})
	}
	if in.DefaultOnly { // the newest version of each engine (of the family, when one is asked for)
		var newest []CacheEngineVersion
		for _, v := range list {
			if n := len(newest); n > 0 && newest[n-1].Engine == v.Engine {
				if verLess(newest[n-1].EngineVersion, v.EngineVersion) {
					newest[n-1] = v
				}
				continue
			}
			newest = append(newest, v)
		}
		list = newest
	}
	list, marker := rds.Page(list, func(v CacheEngineVersion) string { return v.Engine + "/" + v.EngineVersion }, in.Marker, in.MaxRecords)
	return map[string]any{"CacheEngineVersions": list, "Marker": marker}, nil
}

// ---- tags ----

type tagsInput struct {
	ResourceName string
	Tags         []rds.Tag
	TagKeys      []string
}

// tags finds the tag list of the resource an ARN names; lock held.
func (s *Service) tags(arn string) (*[]rds.Tag, error) {
	if len(strings.Split(arn, ":")) < 7 {
		return nil, invalidARN("Input ARN string does not have 7 components.")
	}
	svc, region, account, res, ok := core.ParseARN(arn)
	kind, name, _ := strings.Cut(res, ":")
	c := &core.Ctx{Account: account, Region: region}
	absent := func(code string) error { return core.Errorf(404, code, "%s is not present", name) }
	if ok && svc == "elasticache" && name != "" {
		switch kind {
		case "cluster":
			if cl := s.st.Clusters[key(c, strings.ToLower(name))]; cl != nil {
				return &cl.Tags, nil
			}
			return nil, absent("CacheClusterNotFound")
		case "replicationgroup":
			if g := s.st.Groups[key(c, strings.ToLower(name))]; g != nil {
				return &g.Tags, nil
			}
			return nil, absent("ReplicationGroupNotFoundFault")
		case "serverlesscache":
			if sc := s.st.Serverless[key(c, strings.ToLower(name))]; sc != nil {
				return &sc.Tags, nil
			}
			return nil, absent("ServerlessCacheNotFoundFault")
		case "subnetgroup":
			if g := s.st.Subnets[key(c, strings.ToLower(name))]; g != nil {
				return &g.Tags, nil
			}
			return nil, absent("CacheSubnetGroupNotFoundFault")
		case "parametergroup":
			if g := s.st.Params[key(c, strings.ToLower(name))]; g != nil {
				return &g.Tags, nil
			}
			return nil, absent("CacheParameterGroupNotFound")
		case "user":
			if u := s.st.Users[key(c, name)]; u != nil {
				return &u.Tags, nil
			}
			return nil, absent("UserNotFound")
		case "usergroup":
			if g := s.st.UserGroups[key(c, strings.ToLower(name))]; g != nil {
				return &g.Tags, nil
			}
			return nil, absent("UserGroupNotFound")
		case "snapshot":
			if sn := s.st.Snapshots[key(c, strings.ToLower(name))]; sn != nil {
				return &sn.Tags, nil
			}
			return nil, absent("SnapshotNotFoundFault")
		case "serverlesscachesnapshot":
			if sn := s.st.ServerlessSnapshots[key(c, strings.ToLower(name))]; sn != nil {
				return &sn.Tags, nil
			}
			return nil, absent("ServerlessCacheSnapshotNotFoundFault")
		}
	}
	return nil, invalidARN("The ARN %s is not valid.", arn)
}

func invalidARN(format string, a ...any) error { return core.Errorf(400, "InvalidARN", format, a...) }

var tagValueRe = regexp.MustCompile(`^[\p{L}\p{N}\s_.:/=+\\@-]*$`)

// checkTags validates tags the way ElastiCache does: key and value lengths, the reserved aws: prefix, the characters of a value.
func checkTags(tags []rds.Tag) error {
	for _, t := range tags {
		switch k := []rune(t.Key); {
		case len(k) < 1 || len(k) > 128:
			return invalid("Tag keys must be between 1 and 128 characters in length.")
		case strings.HasPrefix(strings.ToLower(t.Key), "aws:"):
			return invalid("Tag keys cannot start with the reserved prefix \"aws:\".")
		case len([]rune(t.Value)) > 256:
			return invalid("Tag values must be between 0 and 256 characters in length.")
		case !tagValueRe.MatchString(t.Value):
			return invalid(`Tag values may only contain unicode letters, digits, whitespace, or one of these symbols: _ . : / = + \\ - @"`)
		}
	}
	return nil
}

func (s *Service) addTags(c *core.Ctx, in *tagsInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, err := s.tags(in.ResourceName)
	if err != nil {
		return nil, err
	}
	if err := checkTags(in.Tags); err != nil {
		return nil, err
	}
	*t = rds.AddTags(*t, in.Tags)
	return map[string]any{"TagList": core.Listed[rds.Tag](slices.Clone(*t))}, nil
}

func (s *Service) removeTags(c *core.Ctx, in *tagsInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, err := s.tags(in.ResourceName)
	if err != nil {
		return nil, err
	}
	var missing []string
	for _, k := range in.TagKeys {
		if !slices.ContainsFunc(*t, func(tag rds.Tag) bool { return tag.Key == k }) {
			missing = append(missing, k)
		}
	}
	if len(missing) > 0 {
		return nil, core.Errorf(404, "TagNotFound", "Failing request. These tags are not present : %s", strings.Join(missing, ", "))
	}
	*t = rds.RemoveTags(*t, in.TagKeys)
	return map[string]any{"TagList": core.Listed[rds.Tag](slices.Clone(*t))}, nil
}

func (s *Service) listTags(c *core.Ctx, in *tagsInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, err := s.tags(in.ResourceName)
	if err != nil {
		return nil, err
	}
	return map[string]any{"TagList": core.Listed[rds.Tag](slices.Clone(*t))}, nil
}

// ---- persistence, console, shutdown ----

func (s *Service) Save() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return json.Marshal(s.st)
}

// Load restores state and reconnects to the containers by name (--persist
// leaves them behind on shutdown); containers of dropped resources go.
func (s *Service) Load(b []byte) error {
	st := newState()
	if err := json.Unmarshal(b, &st); err != nil {
		return err
	}
	keep := st.containers()
	docker := len(keep) > 0 && s.box.Available()
	s.mu.Lock()
	old := s.st
	s.st = st
	st.servers(func(srv *rds.Server, sp func() rds.Spec) { s.box.Resume(srv, sp(), docker) })
	for name, p := range s.proxies { // the new state's servers get their own
		p.ln.Close()
		delete(s.proxies, name)
	}
	clear(s.applied) // a resumed server lost its users
	if docker {
		s.sync()
	}
	s.mu.Unlock()
	for n := range old.containers() {
		if !keep[n] {
			s.box.Remove(n)
		}
	}
	return nil
}

func (s *Service) Reset() { s.Load([]byte("{}")) }

// Close removes the containers, except those persisted state resumes next run.
func (s *Service) Close() error {
	s.mu.Lock()
	keep := s.st.containers()
	for _, p := range s.proxies {
		p.ln.Close()
	}
	s.mu.Unlock()
	s.box.Close(keep)
	return nil
}

func lower(ids []string) []string {
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = strings.ToLower(id)
	}
	return out
}

func addr(e *rds.Endpoint) string {
	if e == nil {
		return ""
	}
	return fmt.Sprintf("%s:%d", e.Address, e.Port)
}

// Resources lists cache clusters, replication groups and serverless caches.
func (s *Service) Resources() []core.Table {
	s.mu.Lock()
	defer s.mu.Unlock()
	cols := []string{"Id", "Engine", "Status", "Endpoint", "Region", "Account"}
	cls := core.Table{Name: "Cache clusters", Columns: append(slices.Clone(cols), "Replication group")}
	for _, k := range core.SortedKeys(s.st.Clusters) {
		c, cl := ctxOf(k), s.st.Clusters[k]
		srv, _ := s.server(c, cl)
		cls.Rows = append(cls.Rows, []string{cl.CacheClusterId, cl.Engine + " " + cl.EngineVersion, rds.StatusCell(srv.State, srv), addr(s.endpoint(srv)),
			c.Region, c.Account, cl.ReplicationGroupId})
	}
	rgs := core.Table{Name: "Replication groups", Columns: cols}
	for _, k := range core.SortedKeys(s.st.Groups) {
		c := ctxOf(k)
		v := s.groupView(c, s.st.Groups[k])
		rgs.Rows = append(rgs.Rows, []string{v.ReplicationGroupId, v.Engine, rds.StatusCell(v.Status, &s.st.Groups[k].Pogi), addr(s.endpoint(&s.st.Groups[k].Pogi)), c.Region, c.Account})
	}
	sls := core.Table{Name: "Serverless caches", Columns: cols}
	for _, k := range core.SortedKeys(s.st.Serverless) {
		c := ctxOf(k)
		v := s.serverlessView(s.st.Serverless[k])
		sls.Rows = append(sls.Rows, []string{v.ServerlessCacheName, v.Engine + " " + v.FullEngineVersion, rds.StatusCell(v.Status, &s.st.Serverless[k].Pogi), addr(v.Endpoint), c.Region, c.Account})
	}
	return []core.Table{cls, rgs, sls}
}

// Inspect returns a resource with pogi's side: container, state and pogiNote.
func (s *Service) Inspect(table, id string) any {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch table {
	case "Replication groups":
		for k, g := range s.st.Groups {
			if g.ReplicationGroupId == id {
				return s.groupView(ctxOf(k), g)
			}
		}
	case "Serverless caches":
		for _, sc := range s.st.Serverless {
			if sc.ServerlessCacheName == id {
				return s.serverlessView(sc)
			}
		}
	default:
		for k, cl := range s.st.Clusters {
			if cl.CacheClusterId == id {
				return s.view(ctxOf(k), cl, true)
			}
		}
	}
	return nil
}

// verLess compares dotted version numbers: 1.6.6 is older than 1.6.12.
func verLess(a, b string) bool {
	x, y := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(x) && i < len(y); i++ {
		m, _ := strconv.Atoi(x[i])
		n, _ := strconv.Atoi(y[i])
		if m != n {
			return m < n
		}
	}
	return len(x) < len(y)
}
