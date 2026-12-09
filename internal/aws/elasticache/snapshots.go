package elasticache

import (
	"cmp"
	"slices"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/aws/rds"
	"github.com/nrndev/pogi/internal/core"
)

// Snapshot is a backup of a cache cluster or replication group. Only the control-plane record: pogi does not copy data.
type Snapshot struct {
	SnapshotName, ReplicationGroupId, ReplicationGroupDescription, CacheClusterId, SnapshotStatus, SnapshotSource, CacheNodeType string
	Engine, EngineVersion                                                                                                        string
	NumCacheNodes                                                                                                                int
	PreferredAvailabilityZone                                                                                                    string
	CacheClusterCreateTime                                                                                                       time.Time
	PreferredMaintenanceWindow, TopicArn                                                                                         string
	Port                                                                                                                         int
	CacheParameterGroupName, CacheSubnetGroupName, VpcId                                                                         string
	AutoMinorVersionUpgrade                                                                                                      bool
	SnapshotRetentionLimit                                                                                                       int
	SnapshotWindow                                                                                                               string
	NumNodeGroups                                                                                                                int
	AutomaticFailover                                                                                                            string
	NodeSnapshots                                                                                                                []NodeSnapshot
	KmsKeyId, ARN, DataTiering                                                                                                   string
	Tags                                                                                                                         []rds.Tag `json:",omitempty" query:"-"`
}

// NodeSnapshot is the backup of one node.
type NodeSnapshot struct {
	CacheClusterId, CacheNodeId, CacheSize  string
	CacheNodeCreateTime, SnapshotCreateTime time.Time
}

// ServerlessCacheSnapshot is a backup of a serverless cache.
type ServerlessCacheSnapshot struct {
	ServerlessCacheSnapshotName, ARN, KmsKeyId, SnapshotType, Status string
	CreateTime, ExpiryTime                                           time.Time
	BytesUsedForCache                                                string
	ServerlessCacheConfiguration                                     struct{ ServerlessCacheName, Engine, MajorEngineVersion string }
	Tags                                                             []rds.Tag `json:",omitempty" query:"-"`
}

type snapshotInput struct {
	SnapshotName, SourceSnapshotName, TargetSnapshotName, TargetBucket, CacheClusterId, ReplicationGroupId, SnapshotSource, KmsKeyId, Marker string
	MaxRecords                                                                                                                               int
	Tags                                                                                                                                     []rds.Tag
	ServerlessCacheSnapshotName, ServerlessCacheName, SnapshotType, NextToken                                                                string
	MaxResults                                                                                                                               int
}

func snapNotFound(name string) error {
	return core.Errorf(404, "SnapshotNotFoundFault", "Snapshot with name %s not found", name)
}

// snapshotView is the API shape of a snapshot, in the state a Create call shows.
func snapshotView(sn *Snapshot, status string) *Snapshot {
	v := rds.Clone(sn)
	if status != "" {
		v.SnapshotStatus = status
	}
	return v
}

func (s *Service) createSnapshot(c *core.Ctx, in *snapshotInput) (any, error) {
	if in.SnapshotName == "" {
		return nil, invalid("The parameter SnapshotName must be provided and must not be blank.")
	}
	if err := checkTags(in.Tags); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	name := strings.ToLower(in.SnapshotName)
	sn := &Snapshot{SnapshotName: name, SnapshotStatus: "available", SnapshotSource: "manual", KmsKeyId: in.KmsKeyId, DataTiering: "disabled",
		ARN: c.ARN("elasticache", "snapshot:"+name), Tags: rds.AddTags(nil, in.Tags)}
	now := time.Now().UTC()
	switch {
	case in.CacheClusterId != "" && in.ReplicationGroupId != "":
		return nil, combo("Cannot specify both ReplicationGroupId and CacheClusterId")
	case in.CacheClusterId != "":
		cl, err := s.cluster(c, in.CacheClusterId)
		if err != nil {
			return nil, core.Errorf(404, "CacheClusterNotFound", "Cache cluster not found: %s", in.CacheClusterId)
		}
		if err := s.snapshottable(c, cl.Engine, cl.CacheNodeType, s.stateOf(c, cl)); err != nil {
			return nil, err
		}
		sn.CacheClusterId, sn.CacheNodeType, sn.Engine, sn.EngineVersion, sn.NumCacheNodes = cl.CacheClusterId, cl.CacheNodeType, cl.Engine, cl.EngineVersion, cl.NumCacheNodes
		sn.PreferredAvailabilityZone, sn.CacheClusterCreateTime, sn.PreferredMaintenanceWindow = cl.PreferredAvailabilityZone, cl.CacheClusterCreateTime, cl.PreferredMaintenanceWindow
		sn.Port, sn.CacheParameterGroupName, sn.CacheSubnetGroupName = engines[cl.Engine].port, cl.CacheParameterGroup.CacheParameterGroupName, cl.CacheSubnetGroupName
		sn.AutoMinorVersionUpgrade, sn.SnapshotRetentionLimit, sn.SnapshotWindow = cl.AutoMinorVersionUpgrade, cl.SnapshotRetentionLimit, cl.SnapshotWindow
		sn.VpcId = s.vpcOf(c, cl.CacheSubnetGroupName)
		sn.NodeSnapshots = []NodeSnapshot{{cl.CacheClusterId, "0001", "5 MB", cl.CacheClusterCreateTime, now}}
		sn.NumNodeGroups = 1
	case in.ReplicationGroupId != "":
		g, err := s.group(c, in.ReplicationGroupId)
		if err != nil {
			return nil, err
		}
		first := s.st.Clusters[key(c, g.MemberClusters[0])]
		if err := s.snapshottable(c, g.Engine, g.CacheNodeType, g.Pogi.State); err != nil {
			return nil, err
		}
		sn.ReplicationGroupId, sn.ReplicationGroupDescription, sn.CacheNodeType, sn.Engine, sn.NumNodeGroups = g.ReplicationGroupId, g.Description, g.CacheNodeType, g.Engine, g.Shards
		sn.EngineVersion, sn.AutomaticFailover, sn.NumCacheNodes = first.EngineVersion, g.AutomaticFailover, len(g.MemberClusters)
		sn.CacheClusterId, sn.CacheClusterCreateTime, sn.PreferredMaintenanceWindow = g.MemberClusters[0], g.ReplicationGroupCreateTime, first.PreferredMaintenanceWindow
		sn.PreferredAvailabilityZone, sn.Port, sn.CacheParameterGroupName = first.PreferredAvailabilityZone, engines[g.Engine].port, first.CacheParameterGroup.CacheParameterGroupName
		sn.CacheSubnetGroupName, sn.AutoMinorVersionUpgrade, sn.SnapshotRetentionLimit, sn.SnapshotWindow = first.CacheSubnetGroupName, g.AutoMinorVersionUpgrade, g.SnapshotRetentionLimit, g.SnapshotWindow
		sn.VpcId = s.vpcOf(c, first.CacheSubnetGroupName)
		for _, m := range g.MemberClusters {
			sn.NodeSnapshots = append(sn.NodeSnapshots, NodeSnapshot{m, "0001", "5 MB", g.ReplicationGroupCreateTime, now})
		}
	default:
		return nil, combo("Either CacheClusterId or ReplicationGroupId must be specified.")
	}
	if s.st.Snapshots[key(c, name)] != nil {
		return nil, core.Errorf(400, "SnapshotAlreadyExistsFault", "Snapshot with specified name already exists.")
	}
	s.st.Snapshots[key(c, name)] = sn
	return map[string]any{"Snapshot": snapshotView(sn, "creating")}, nil
}

// stateOf is the state of the server behind a cache cluster; lock held.
func (s *Service) stateOf(c *core.Ctx, cl *CacheCluster) string {
	srv, _ := s.server(c, cl)
	return srv.State
}

// vpcOf is the VPC of a subnet group, "" when none; lock held.
func (s *Service) vpcOf(c *core.Ctx, group string) string {
	if g := s.st.Subnets[key(c, group)]; g != nil {
		return g.VpcId
	}
	return ""
}

// snapshottable checks that a cache of this engine, node type and state can be backed up.
func (s *Service) snapshottable(c *core.Ctx, engine, nodeType, state string) error {
	switch {
	case engine == "memcached":
		return core.Errorf(400, "SnapshotFeatureNotSupportedFault", "The engine type of this cluster does not support snapshotting.")
	case nodeType == "cache.t1.micro" || strings.HasPrefix(nodeType, "cache.t2."):
		return core.Errorf(400, "SnapshotFeatureNotSupportedFault", "Snapshots are not supported on the node type %s.", nodeType)
	case state != "available":
		return core.Errorf(400, "InvalidCacheClusterState", "Cluster must be in available state in order to create a snapshot.")
	}
	return nil
}

func (s *Service) describeSnapshots(c *core.Ctx, in *snapshotInput) (any, error) {
	switch {
	case in.CacheClusterId != "" && in.ReplicationGroupId != "":
		return nil, combo("Cannot specify both ReplicationGroupId and CacheClusterId")
	case in.SnapshotSource != "" && in.SnapshotSource != "manual" && in.SnapshotSource != "automated":
		return nil, invalid("Invalid snapshot source specified. If specified, should be either 'automated' or 'manual'")
	}
	if err := maxRecords(in.MaxRecords); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var list []*Snapshot
	for k, sn := range s.st.Snapshots {
		if mine(c, k) && (in.SnapshotName == "" || sn.SnapshotName == strings.ToLower(in.SnapshotName)) &&
			(in.CacheClusterId == "" || sn.CacheClusterId == strings.ToLower(in.CacheClusterId)) &&
			(in.ReplicationGroupId == "" || sn.ReplicationGroupId == strings.ToLower(in.ReplicationGroupId)) &&
			(in.SnapshotSource == "" || sn.SnapshotSource == in.SnapshotSource) {
			list = append(list, sn)
		}
	}
	list, marker := rds.Page(list, func(sn *Snapshot) string { return sn.SnapshotName }, in.Marker, in.MaxRecords)
	out := make([]*Snapshot, len(list))
	for i, sn := range list {
		out[i] = snapshotView(sn, "")
	}
	return map[string]any{"Snapshots": core.Listed[*Snapshot](out), "Marker": marker}, nil
}

func (s *Service) deleteSnapshot(c *core.Ctx, in *snapshotInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sn := s.st.Snapshots[key(c, strings.ToLower(in.SnapshotName))]
	if sn == nil {
		return nil, snapNotFound(in.SnapshotName)
	}
	delete(s.st.Snapshots, key(c, sn.SnapshotName))
	return map[string]any{"Snapshot": snapshotView(sn, "deleting")}, nil
}

func (s *Service) copySnapshot(c *core.Ctx, in *snapshotInput) (any, error) {
	if err := checkTags(in.Tags); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	src := s.st.Snapshots[key(c, strings.ToLower(in.SourceSnapshotName))]
	if src == nil {
		return nil, snapNotFound(in.SourceSnapshotName)
	}
	name := strings.ToLower(in.TargetSnapshotName)
	if name == "" {
		return nil, invalid("The parameter TargetSnapshotName must be provided and must not be blank.")
	}
	if s.st.Snapshots[key(c, name)] != nil {
		return nil, core.Errorf(400, "SnapshotAlreadyExistsFault", "A destination snapshot with the specified name already exists")
	}
	cp := rds.Clone(src)
	cp.SnapshotName, cp.SnapshotSource, cp.ARN, cp.KmsKeyId = name, "manual", c.ARN("elasticache", "snapshot:"+name), cmp.Or(in.KmsKeyId, src.KmsKeyId)
	cp.Tags = rds.AddTags(slices.Clone(src.Tags), in.Tags)
	s.st.Snapshots[key(c, name)] = cp
	return map[string]any{"Snapshot": snapshotView(cp, "creating")}, nil
}

// ---- serverless cache snapshots ----

func ssNotFound() error {
	return core.Errorf(404, "ServerlessCacheSnapshotNotFoundFault", "Serverless cache snapshot with specified name does not exists.")
}

func (s *Service) createServerlessCacheSnapshot(c *core.Ctx, in *snapshotInput) (any, error) {
	if err := checkTags(in.Tags); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sc, err := s.serverless(c, in.ServerlessCacheName)
	if err != nil {
		return nil, err
	}
	name := strings.ToLower(in.ServerlessCacheSnapshotName)
	if s.st.ServerlessSnapshots[key(c, name)] != nil {
		return nil, core.Errorf(400, "ServerlessCacheSnapshotAlreadyExistsFault", "Serverless cache snapshot already exists.")
	}
	sn := newServerlessSnapshot(c, name, "manual", sc, in.KmsKeyId, in.Tags)
	s.st.ServerlessSnapshots[key(c, name)] = sn
	return map[string]any{"ServerlessCacheSnapshot": serverlessSnapshotView(sn, "creating")}, nil
}

func newServerlessSnapshot(c *core.Ctx, name, kind string, sc *ServerlessCache, kms string, tags []rds.Tag) *ServerlessCacheSnapshot {
	sn := &ServerlessCacheSnapshot{ServerlessCacheSnapshotName: name, ARN: c.ARN("elasticache", "serverlesscachesnapshot:"+name), KmsKeyId: cmp.Or(kms, sc.KmsKeyId),
		SnapshotType: kind, Status: "available", CreateTime: time.Now().UTC(), BytesUsedForCache: "0", Tags: rds.AddTags(nil, tags)}
	sn.ServerlessCacheConfiguration.ServerlessCacheName, sn.ServerlessCacheConfiguration.Engine = sc.ServerlessCacheName, sc.Engine
	sn.ServerlessCacheConfiguration.MajorEngineVersion = sc.MajorEngineVersion
	if kind == "automated" && sc.SnapshotRetentionLimit > 0 {
		sn.ExpiryTime = sn.CreateTime.AddDate(0, 0, sc.SnapshotRetentionLimit)
	}
	return sn
}

func serverlessSnapshotView(sn *ServerlessCacheSnapshot, status string) *ServerlessCacheSnapshot {
	v := rds.Clone(sn)
	if status != "" {
		v.Status = status
	}
	return v
}

func (s *Service) describeServerlessCacheSnapshots(c *core.Ctx, in *snapshotInput) (any, error) {
	if in.SnapshotType != "" && in.SnapshotType != "manual" && in.SnapshotType != "automated" {
		return nil, invalid("Invalid SnapshotType Specified. If specified, should be either 'automated' or 'manual'")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if in.ServerlessCacheName != "" {
		if _, err := s.serverless(c, in.ServerlessCacheName); err != nil {
			return nil, err
		}
	}
	name := strings.ToLower(in.ServerlessCacheSnapshotName)
	if name != "" && s.st.ServerlessSnapshots[key(c, name)] == nil {
		return nil, core.Errorf(404, "ServerlessCacheSnapshotNotFoundFault", "Serverless Cache Snapshot with name %s not found", in.ServerlessCacheSnapshotName)
	}
	var list []*ServerlessCacheSnapshot
	for k, sn := range s.st.ServerlessSnapshots {
		if mine(c, k) && (name == "" || sn.ServerlessCacheSnapshotName == name) && (in.SnapshotType == "" || sn.SnapshotType == in.SnapshotType) &&
			(in.ServerlessCacheName == "" || sn.ServerlessCacheConfiguration.ServerlessCacheName == strings.ToLower(in.ServerlessCacheName)) {
			list = append(list, sn)
		}
	}
	list, next := rds.Page(list, func(sn *ServerlessCacheSnapshot) string { return sn.ServerlessCacheSnapshotName }, in.NextToken, in.MaxResults)
	out := make([]*ServerlessCacheSnapshot, len(list))
	for i, sn := range list {
		out[i] = serverlessSnapshotView(sn, "")
	}
	return map[string]any{"ServerlessCacheSnapshots": core.Listed[*ServerlessCacheSnapshot](out), "NextToken": next}, nil
}

func (s *Service) deleteServerlessCacheSnapshot(c *core.Ctx, in *snapshotInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sn := s.st.ServerlessSnapshots[key(c, strings.ToLower(in.ServerlessCacheSnapshotName))]
	if sn == nil {
		return nil, ssNotFound()
	}
	delete(s.st.ServerlessSnapshots, key(c, sn.ServerlessCacheSnapshotName))
	return map[string]any{"ServerlessCacheSnapshot": serverlessSnapshotView(sn, "deleting")}, nil
}

func (s *Service) copyServerlessCacheSnapshot(c *core.Ctx, in *snapshotInput) (any, error) {
	if err := checkTags(in.Tags); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	src := s.st.ServerlessSnapshots[key(c, strings.ToLower(in.SourceSnapshotName))]
	if src == nil {
		return nil, core.Errorf(404, "ServerlessCacheSnapshotNotFoundFault", "Source serverless cache snapshot does not exist.")
	}
	name := strings.ToLower(in.TargetSnapshotName)
	if s.st.ServerlessSnapshots[key(c, name)] != nil {
		return nil, core.Errorf(400, "ServerlessCacheSnapshotAlreadyExistsFault", "Serverless cache snapshot already exists.")
	}
	cp := rds.Clone(src)
	cp.ServerlessCacheSnapshotName, cp.ARN, cp.SnapshotType, cp.KmsKeyId = name, c.ARN("elasticache", "serverlesscachesnapshot:"+name), "manual", cmp.Or(in.KmsKeyId, src.KmsKeyId)
	cp.Tags = rds.AddTags(slices.Clone(src.Tags), in.Tags)
	s.st.ServerlessSnapshots[key(c, name)] = cp
	return map[string]any{"ServerlessCacheSnapshot": serverlessSnapshotView(cp, "creating")}, nil
}

// exportServerlessCacheSnapshot checks the snapshot exists. ponytail: pogi writes no file to the bucket.
func (s *Service) exportServerlessCacheSnapshot(c *core.Ctx, in *snapshotInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sn := s.st.ServerlessSnapshots[key(c, strings.ToLower(in.ServerlessCacheSnapshotName))]
	if sn == nil {
		return nil, ssNotFound()
	}
	return map[string]any{"ServerlessCacheSnapshot": serverlessSnapshotView(sn, "exporting")}, nil
}
