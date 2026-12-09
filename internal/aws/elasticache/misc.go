package elasticache

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/aws/rds"
	"github.com/nrndev/pogi/internal/core"
)

// miscInput is the input of the operations in this file.
type miscInput struct {
	ReplicationGroupId, CacheClusterId, NodeGroupId, ServerlessCacheName, Marker                                 string
	SourceType, SourceIdentifier, ServiceUpdateName, Engine                                                      string
	ReservedCacheNodesOfferingId, ReservedCacheNodeId, CacheNodeType, ProductDescription, Duration, OfferingType string
	NewReplicaCount, NodeGroupCount, MaxRecords, CacheNodeCount                                                  int
	ApplyImmediately, Force                                                                                      bool
	ServiceUpdateStatus, UpdateActionStatus, NodeGroupsToRemove, NodeGroupsToRetain                              []string
	Tags                                                                                                         []rds.Tag
}

// cacheSecurityGroupOp refuses the EC2-Classic operations, as AWS does for accounts that have no such groups.
func (s *Service) cacheSecurityGroupOp(*core.Ctx, *miscInput) (any, error) { return nil, errNoCacheSG }

// ---- events ----

var eventSources = []string{"cache-cluster", "cache-parameter-group", "cache-security-group", "cache-subnet-group", "replication-group", "user", "user-group", "serverless-cache", "serverless-cache-snapshot"}

// describeEvents checks its input and returns no events: pogi does not record any.
func (s *Service) describeEvents(_ *core.Ctx, in *miscInput) (any, error) {
	if in.SourceType != "" && !slices.Contains(eventSources, in.SourceType) {
		return nil, invalid("Invalid event source type. Valid types are %s", strings.Join(eventSources, ","))
	}
	if err := maxRecords(in.MaxRecords); err != nil {
		return nil, err
	}
	return map[string]any{"Events": core.Listed[struct{}](nil)}, nil
}

// ---- reserved nodes ----

// ReservedCacheNode is a purchased reservation.
type ReservedCacheNode struct {
	ReservedCacheNodeId, ReservedCacheNodesOfferingId, CacheNodeType, Duration, FixedPrice, UsagePrice, ProductDescription, OfferingType, State, ReservationARN string
	StartTime                                                                                                                                                   time.Time
	CacheNodeCount                                                                                                                                              int
	RecurringCharges                                                                                                                                            []RecurringCharge
}

func (s *Service) describeReservedCacheNodesOfferings(_ *core.Ctx, in *miscInput) (any, error) {
	if err := maxRecords(in.MaxRecords); err != nil {
		return nil, err
	}
	var list []ReservedCacheNodesOffering
	for _, o := range catalog().Offerings {
		if (in.ReservedCacheNodesOfferingId == "" || o.ReservedCacheNodesOfferingId == in.ReservedCacheNodesOfferingId) &&
			(in.CacheNodeType == "" || o.CacheNodeType == in.CacheNodeType) && (in.ProductDescription == "" || o.ProductDescription == in.ProductDescription) &&
			(in.OfferingType == "" || o.OfferingType == in.OfferingType) && (in.Duration == "" || o.Duration == in.Duration || o.Duration == durationSeconds(in.Duration)) {
			list = append(list, o)
		}
	}
	if len(list) == 0 && in.ReservedCacheNodesOfferingId != "" {
		return nil, offeringNotFound(in.ReservedCacheNodesOfferingId)
	}
	list, marker := rds.Page(list, func(o ReservedCacheNodesOffering) string { return o.ReservedCacheNodesOfferingId }, in.Marker, in.MaxRecords)
	return map[string]any{"ReservedCacheNodesOfferings": core.Listed[ReservedCacheNodesOffering](list), "Marker": marker}, nil
}

// durationSeconds turns the "1" and "3" (years) a caller may send into seconds.
func durationSeconds(d string) string {
	return map[string]string{"1": "31536000", "3": "94608000"}[d]
}

func offeringNotFound(id string) error {
	return notFound("ReservedCacheNodesOfferingNotFound", "ReservedCacheNodesOfferingId %s not found.", id)
}

func (s *Service) purchaseReservedCacheNodesOffering(c *core.Ctx, in *miscInput) (any, error) {
	if in.CacheNodeCount < 0 {
		return nil, invalid("The parameter CacheNodeCount must be greater than 0.")
	}
	var off *ReservedCacheNodesOffering
	for _, o := range catalog().Offerings {
		if o.ReservedCacheNodesOfferingId == in.ReservedCacheNodesOfferingId {
			off = &o
		}
	}
	if off == nil {
		return nil, offeringNotFound(in.ReservedCacheNodesOfferingId)
	}
	if err := checkTags(in.Tags); err != nil {
		return nil, err
	}
	id := cmp.Or(strings.ToLower(in.ReservedCacheNodeId), core.NewID())
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.st.Reserved[key(c, id)] != nil {
		return nil, core.Errorf(404, "ReservedCacheNodeAlreadyExists", "ReservedCacheNode %s already exists.", id)
	}
	r := &ReservedCacheNode{ReservedCacheNodeId: id, ReservedCacheNodesOfferingId: off.ReservedCacheNodesOfferingId, CacheNodeType: off.CacheNodeType,
		Duration: off.Duration, FixedPrice: off.FixedPrice, UsagePrice: off.UsagePrice, ProductDescription: off.ProductDescription, OfferingType: off.OfferingType,
		State: "active", ReservationARN: c.ARN("elasticache", "reserved-instance:"+id), StartTime: time.Now().UTC(), CacheNodeCount: cmp.Or(in.CacheNodeCount, 1),
		RecurringCharges: off.RecurringCharges}
	s.st.Reserved[key(c, id)] = r
	v := *r
	v.State = "payment-pending"
	return map[string]any{"ReservedCacheNode": v}, nil
}

func (s *Service) describeReservedCacheNodes(c *core.Ctx, in *miscInput) (any, error) {
	if err := maxRecords(in.MaxRecords); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var list []*ReservedCacheNode
	for k, r := range s.st.Reserved {
		if mine(c, k) && (in.ReservedCacheNodeId == "" || r.ReservedCacheNodeId == strings.ToLower(in.ReservedCacheNodeId)) &&
			(in.ReservedCacheNodesOfferingId == "" || r.ReservedCacheNodesOfferingId == in.ReservedCacheNodesOfferingId) &&
			(in.CacheNodeType == "" || r.CacheNodeType == in.CacheNodeType) && (in.ProductDescription == "" || r.ProductDescription == in.ProductDescription) {
			list = append(list, r)
		}
	}
	if len(list) == 0 && in.ReservedCacheNodeId != "" {
		return nil, notFound("ReservedCacheNodeNotFound", "ReservedCacheNode %s not found.", in.ReservedCacheNodeId)
	}
	list, marker := rds.Page(list, func(r *ReservedCacheNode) string { return r.ReservedCacheNodeId }, in.Marker, in.MaxRecords)
	return map[string]any{"ReservedCacheNodes": core.Listed[*ReservedCacheNode](list), "Marker": marker}, nil
}

// ---- service updates ----

var updateStatuses = []string{"available", "cancelled", "expired", "scheduled", "complete"}

func (s *Service) describeServiceUpdates(_ *core.Ctx, in *miscInput) (any, error) {
	for _, st := range in.ServiceUpdateStatus {
		if !slices.Contains(updateStatuses, st) {
			return nil, invalid("The input service update status %s is not valid.", st)
		}
	}
	if in.MaxRecords != 0 && (in.MaxRecords < 1 || in.MaxRecords > 100) {
		return nil, invalid("Invalid value for max records. Must be between 1 and 100")
	}
	var list []ServiceUpdate
	for _, u := range catalog().Updates {
		if (in.ServiceUpdateName == "" || u.ServiceUpdateName == in.ServiceUpdateName) && (in.Engine == "" || u.Engine == in.Engine) &&
			(len(in.ServiceUpdateStatus) == 0 || slices.Contains(in.ServiceUpdateStatus, u.ServiceUpdateStatus)) {
			list = append(list, u)
		}
	}
	if len(list) == 0 && in.ServiceUpdateName != "" {
		return nil, updateNotFound(in.ServiceUpdateName)
	}
	list, marker := rds.Page(list, func(u ServiceUpdate) string { return u.ServiceUpdateName }, in.Marker, in.MaxRecords)
	return map[string]any{"ServiceUpdates": core.Listed[ServiceUpdate](list), "Marker": marker}, nil
}

func updateNotFound(name string) error {
	return notFound("ServiceUpdateNotFoundFault", "ServiceUpdate %s not found.", name)
}

func (s *Service) knownUpdate(name string) error {
	for _, u := range catalog().Updates {
		if u.ServiceUpdateName == name {
			return nil
		}
	}
	return updateNotFound(name)
}

// describeUpdateActions has no actions to report: no resource of pogi is ever out of date.
func (s *Service) describeUpdateActions(_ *core.Ctx, in *miscInput) (any, error) {
	switch {
	case len(in.UpdateActionStatus) > 0 && in.ServiceUpdateName == "":
		return nil, combo("Update action status needs to be provided together with service update name.")
	}
	if in.MaxRecords != 0 && (in.MaxRecords < 1 || in.MaxRecords > 100) {
		return nil, invalid("Invalid value for max records. Must be between 1 and 100")
	}
	return map[string]any{"UpdateActions": core.Listed[struct{}](nil)}, nil
}

// batchUpdateAction answers for BatchApplyUpdateAction and BatchStopUpdateAction: nothing needs an update.
func (s *Service) batchUpdateAction(_ *core.Ctx, in *miscInput) (any, error) {
	if in.ServiceUpdateName == "" {
		return nil, invalid("The parameter ServiceUpdateName must be provided and must not be blank.")
	}
	if err := s.knownUpdate(in.ServiceUpdateName); err != nil {
		return nil, err
	}
	return map[string]any{"ProcessedUpdateActions": core.Listed[struct{}](nil), "UnprocessedUpdateActions": core.Listed[struct{}](nil)}, nil
}

// ---- node type changes ----

var nodeSizes = []string{"micro", "small", "medium", "large", "xlarge", "2xlarge", "4xlarge", "8xlarge", "12xlarge", "16xlarge", "24xlarge"}

// allowedNodeTypes lists the larger and smaller node types of the same family.
func allowedNodeTypes(nodeType string) (up, down []string) {
	m := nodeTypeRe.FindStringSubmatch(nodeType)
	if m == nil {
		return nil, nil
	}
	at := slices.Index(nodeSizes, m[2])
	for i, sz := range nodeSizes {
		switch {
		case i > at && i <= at+4:
			up = append(up, "cache."+m[1]+"."+sz)
		case i < at && i >= at-4:
			down = append(down, "cache."+m[1]+"."+sz)
		}
	}
	return up, down
}

func (s *Service) listAllowedNodeTypeModifications(c *core.Ctx, in *miscInput) (any, error) {
	if in.CacheClusterId != "" && in.ReplicationGroupId != "" {
		return nil, combo("Cannot specify both ReplicationGroupId and CacheClusterId")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var nodeType string
	if in.ReplicationGroupId != "" {
		g, err := s.group(c, in.ReplicationGroupId)
		if err != nil {
			return nil, err
		}
		nodeType = g.CacheNodeType
	} else {
		cl, err := s.cluster(c, in.CacheClusterId)
		if err != nil {
			return nil, err
		}
		nodeType = cl.CacheNodeType
	}
	up, down := allowedNodeTypes(nodeType)
	return map[string]any{"ScaleUpModifications": core.Listed[string](up), "ScaleDownModifications": core.Listed[string](down)}, nil
}

// ---- replicas, shards and failover ----

func rgState(g *ReplicationGroup) error {
	if g.Pogi.State != "available" {
		return core.Errorf(400, "InvalidReplicationGroupState", "Replication group must be in available state to modify.")
	}
	return nil
}

// reshape gives the group the wanted number of shards and replicas per shard, adding and dropping member clusters.
func (s *Service) reshape(c *core.Ctx, g *ReplicationGroup, shards, replicas int) {
	prefix := func(sh int) string {
		if !g.ClusterEnabled {
			return g.ReplicationGroupId + "-"
		}
		return fmt.Sprintf("%s-%04d-", g.ReplicationGroupId, sh)
	}
	tmpl := s.st.Clusters[key(c, g.MemberClusters[0])]
	have := map[string]bool{}
	for _, m := range g.MemberClusters {
		have[m] = true
	}
	var out []string
	for sh := 1; sh <= shards; sh++ {
		for r := 1; r <= replicas+1; r++ {
			id := fmt.Sprintf("%s%03d", prefix(sh), r)
			out = append(out, id)
			if !have[id] {
				cl := rds.Clone(tmpl)
				cl.CacheClusterId, cl.ARN, cl.CacheClusterCreateTime = id, c.ARN("elasticache", "cluster:"+id), time.Now().UTC()
				s.st.Clusters[key(c, id)] = cl
			}
			delete(have, id)
		}
	}
	for id := range have {
		delete(s.st.Clusters, key(c, id))
	}
	if !slices.Equal(out, g.MemberClusters) {
		g.MemberClusters = out
	}
	g.Shards = shards
}

// settleFor is how long a replication group stays "modifying" after a topology change when pogi runs no containers
// (with Docker the engine's own state is shown).
const settleFor = 3 * time.Second

// busy shows the group as "modifying" for a moment, as AWS does; lock held.
func (s *Service) busy(c *core.Ctx, g *ReplicationGroup) {
	if s.box.Available() || c.Internal || g.Pogi.State != "available" {
		return
	}
	g.Pogi.State = "modifying"
	time.AfterFunc(settleFor, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if g.Pogi.State == "modifying" {
			g.Pogi.State = "available"
			s.sync()
		}
	})
}

func (g *ReplicationGroup) replicas() int { return len(g.MemberClusters)/max(g.Shards, 1) - 1 }

func (s *Service) increaseReplicaCount(c *core.Ctx, in *miscInput) (any, error) {
	return s.replicaCount(c, in, true)
}
func (s *Service) decreaseReplicaCount(c *core.Ctx, in *miscInput) (any, error) {
	return s.replicaCount(c, in, false)
}

func (s *Service) replicaCount(c *core.Ctx, in *miscInput, up bool) (any, error) {
	if !up {
		if err := rgID(strings.ToLower(in.ReplicationGroupId), rgCreate); err != nil {
			return nil, err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	g, err := s.groupMsg(c, in.ReplicationGroupId, 400, "InvalidParameterValue", "Replication group %s does not exist.")
	if err != nil {
		return nil, err
	}
	lo, hi := 1, 5
	if !up {
		lo, hi = 0, 4
	}
	if in.NewReplicaCount < lo || in.NewReplicaCount > hi {
		return nil, invalid("New replica count must be between %d and %d replicas.", lo, hi)
	}
	if err := rgState(g); err != nil {
		return nil, err
	}
	switch cur := g.replicas(); {
	case in.NewReplicaCount == cur:
		return nil, core.Errorf(400, "NoOperationFault", "Requested new replica count already matches current number of replicas.")
	case up != (in.NewReplicaCount > cur):
		return nil, invalid("New replica count must be %s than the current replica count.", map[bool]string{true: "greater", false: "less"}[up])
	}
	s.reshape(c, g, g.Shards, in.NewReplicaCount)
	s.busy(c, g)
	s.sync()
	return map[string]any{"ReplicationGroup": s.groupView(c, g)}, nil
}

func (s *Service) modifyReplicationGroupShardConfiguration(c *core.Ctx, in *miscInput) (any, error) {
	if err := rgID(strings.ToLower(in.ReplicationGroupId), rgCreate); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	g, err := s.groupMsg(c, in.ReplicationGroupId, 404, "ReplicationGroupNotFoundFault", "Replication group '%s' not found")
	if err != nil {
		return nil, err
	}
	if !g.ClusterEnabled {
		return nil, invalid("Operation is only applicable for cluster mode enabled replication groups.")
	}
	if err := rgState(g); err != nil {
		return nil, err
	}
	if in.NodeGroupCount < 1 || in.NodeGroupCount > 500 {
		return nil, invalid("The number of node groups must be within 1 and 500.")
	}
	if in.NodeGroupCount < g.Shards && (len(in.NodeGroupsToRemove) > 0) == (len(in.NodeGroupsToRetain) > 0) {
		return nil, combo("Node groups to remove or node groups to retain must be specified for a scale-in call but not both.")
	}
	s.reshape(c, g, in.NodeGroupCount, g.replicas())
	s.busy(c, g)
	s.sync()
	return map[string]any{"ReplicationGroup": s.groupView(c, g)}, nil
}

func (s *Service) testFailover(c *core.Ctx, in *miscInput) (any, error) {
	if err := rgID(strings.ToLower(in.ReplicationGroupId), rgModify); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	g, err := s.groupMsg(c, in.ReplicationGroupId, 404, "ReplicationGroupNotFoundFault", "Replication group %s does not exist.")
	if err != nil {
		return nil, err
	}
	if v := s.groupView(c, g); !slices.ContainsFunc(v.NodeGroups, func(n NodeGroup) bool { return n.NodeGroupId == in.NodeGroupId }) {
		return nil, notFound("NodeGroupNotFoundFault", "Node group %s was not found for replication group %s", in.NodeGroupId, g.ReplicationGroupId)
	}
	if err := rgState(g); err != nil {
		return nil, err
	}
	if time.Now().Before(g.FailoverUntil) {
		return nil, core.Errorf(400, "TestFailoverNotAvailableFault", "Test failover already in progress")
	}
	g.FailoverUntil = time.Now().Add(3 * time.Second)
	if !g.ClusterEnabled && len(g.MemberClusters) > 1 { // the first replica takes over as primary
		g.MemberClusters[0], g.MemberClusters[1] = g.MemberClusters[1], g.MemberClusters[0]
	}
	return map[string]any{"ReplicationGroup": s.groupView(c, g)}, nil
}

// ---- online migration ----

const noAutoFailoverMigration = "Migration is not supported for auto failover disabled replication group."

func (s *Service) migrationGroup(c *core.Ctx, id, msg string) (*ReplicationGroup, error) {
	return s.groupMsg(c, id, 404, "ReplicationGroupNotFoundFault", msg)
}

func (s *Service) startMigration(c *core.Ctx, in *miscInput) (any, error) {
	return s.migrate(c, in)
}
func (s *Service) testMigration(c *core.Ctx, in *miscInput) (any, error) {
	return s.migrate(c, in)
}

func (s *Service) migrate(c *core.Ctx, in *miscInput) (any, error) {
	if len(in.ReplicationGroupId) > 50 {
		return nil, invalid("Cluster ID cannot be longer than 50 characters.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	g, err := s.migrationGroup(c, in.ReplicationGroupId, "Replication group '%s' not found.")
	if err != nil {
		return nil, err
	}
	if g.AutomaticFailover != "enabled" {
		return nil, invalid(noAutoFailoverMigration)
	}
	if g.Pogi.State != "available" {
		return nil, core.Errorf(400, "InvalidReplicationGroupState", "Replication group must be in available or migrating status to start migration.")
	}
	s.busy(c, g) // pogi has no source to copy from: the migration is abandoned once the group settles
	return map[string]any{"ReplicationGroup": s.groupView(c, g)}, nil
}

func (s *Service) completeMigration(c *core.Ctx, in *miscInput) (any, error) {
	if len(in.ReplicationGroupId) > 50 {
		return nil, invalid("Cluster ID cannot be longer than 50 characters.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.migrationGroup(c, in.ReplicationGroupId, "Replication group '%s' not found")
	if err != nil {
		return nil, err
	}
	return nil, invalid("The replication group must be in migrating state to complete the migration. Please retry later.")
}

// serverlessMigration answers PrepareMigration and StopMigration, which pogi accepts only to name a missing cache.
func (s *Service) serverlessMigration(c *core.Ctx, in *miscInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.serverless(c, in.ServerlessCacheName); err != nil {
		return nil, err
	}
	return nil, invalid("Migration is not supported for this serverless cache.")
}
