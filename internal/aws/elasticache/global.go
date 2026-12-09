package elasticache

import (
	"fmt"
	"strings"

	"github.com/nrndev/pogi/internal/aws/rds"
	"github.com/nrndev/pogi/internal/core"
)

// GlobalGroup is a global datastore. pogi runs in one region, so it only ever has its primary.
type GlobalGroup struct {
	GlobalReplicationGroupId          string
	GlobalReplicationGroupDescription string
	Status                            string
	CacheNodeType, Engine             string
	EngineVersion                     string
	Members                           []GlobalMember `json:",omitempty"`
	ClusterEnabled                    bool
	GlobalNodeGroups                  []GlobalNodeGroup `json:",omitempty"`
	AuthTokenEnabled                  bool
	TransitEncryptionEnabled          bool
	AtRestEncryptionEnabled           bool
	ARN                               string
	Primary                           string `query:"-"` // id of the primary replication group
}

// GlobalMember is a replication group of a global datastore.
type GlobalMember struct {
	ReplicationGroupId, ReplicationGroupRegion, Role, AutomaticFailover, Status string
}

// GlobalNodeGroup is a shard of a global datastore.
type GlobalNodeGroup struct{ GlobalNodeGroupId, Slots string }

// globalInput is the input of the global datastore operations.
type globalInput struct {
	GlobalReplicationGroupId, GlobalReplicationGroupIdSuffix, GlobalReplicationGroupDescription, PrimaryReplicationGroupId, ReplicationGroupId string
	PrimaryRegion, ReplicationGroupRegion, CacheNodeType, EngineVersion, CacheParameterGroupName, Marker                                       string
	NodeGroupCount, MaxRecords                                                                                                                 int
	ShowMemberInfo, ApplyImmediately, RetainPrimaryReplicationGroup                                                                            bool
	AutomaticFailoverEnabled                                                                                                                   *bool
	GlobalNodeGroupsToRemove, GlobalNodeGroupsToRetain                                                                                         []string
	Tags                                                                                                                                       []rds.Tag
}

var errNoGlobal = core.Errorf(404, "GlobalReplicationGroupNotFoundFault", "Global Replication Group not found")

func (s *Service) global(c *core.Ctx, id string) (*GlobalGroup, error) {
	if g := s.st.Globals[key(c, strings.ToLower(id))]; g != nil {
		return g, nil
	}
	return nil, errNoGlobal
}

// globalView is the API shape; the members are shown only when asked for. Lock held.
func (s *Service) globalView(c *core.Ctx, g *GlobalGroup, members bool) *GlobalGroup {
	v := rds.Clone(g)
	v.Members = nil
	if p := s.st.Groups[key(c, g.Primary)]; p != nil {
		v.CacheNodeType, v.ClusterEnabled = p.CacheNodeType, p.ClusterEnabled
		v.GlobalNodeGroups = nil
		for sh := 1; sh <= max(p.Shards, 1); sh++ {
			v.GlobalNodeGroups = append(v.GlobalNodeGroups, GlobalNodeGroup{fmt.Sprintf("%s-%04d", g.GlobalReplicationGroupId, sh), fmt.Sprintf("%d-%d", (sh-1)*16384/max(p.Shards, 1), sh*16384/max(p.Shards, 1)-1)})
		}
		if members {
			v.Members = []GlobalMember{{p.ReplicationGroupId, c.Region, "PRIMARY", p.AutomaticFailover, "associated"}}
		}
	}
	return v
}

func (s *Service) createGlobalReplicationGroup(c *core.Ctx, in *globalInput) (any, error) {
	if in.GlobalReplicationGroupIdSuffix == "" {
		return nil, invalid("The parameter GlobalReplicationGroupIdSuffix must be provided and must not be blank.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p, err := s.groupMsg(c, in.PrimaryReplicationGroupId, 404, "ReplicationGroupNotFoundFault", "Replication group '%s' not found")
	if err != nil {
		return nil, err
	}
	id := "pogi-" + strings.ToLower(in.GlobalReplicationGroupIdSuffix)
	switch {
	case s.st.Globals[key(c, id)] != nil:
		return nil, core.Errorf(400, "GlobalReplicationGroupAlreadyExistsFault", "Global Replication Group %s already exists.", id)
	case p.GlobalReplicationGroupInfo.GlobalReplicationGroupId != "":
		return nil, invalid("Replication group %s is already a member of a global replication group.", p.ReplicationGroupId)
	case p.Pogi.State != "available":
		return nil, core.Errorf(400, "InvalidReplicationGroupState", "Replication group must be in available state to modify.")
	}
	engineVersion := ""
	if m := s.st.Clusters[key(c, p.MemberClusters[0])]; m != nil {
		engineVersion = m.EngineVersion
	}
	g := &GlobalGroup{GlobalReplicationGroupId: id, GlobalReplicationGroupDescription: in.GlobalReplicationGroupDescription, Status: "primary-only",
		Engine: p.Engine, EngineVersion: engineVersion, AuthTokenEnabled: p.AuthTokenEnabled, TransitEncryptionEnabled: p.TransitEncryptionEnabled,
		AtRestEncryptionEnabled: p.AtRestEncryptionEnabled, ARN: c.ARN("elasticache", "globalreplicationgroup:"+id), Primary: p.ReplicationGroupId}
	s.st.Globals[key(c, id)] = g
	p.GlobalReplicationGroupInfo = GlobalInfo{id, "primary"}
	v := s.globalView(c, g, true)
	v.Status = "creating"
	return map[string]any{"GlobalReplicationGroup": v}, nil
}

func (s *Service) describeGlobalReplicationGroups(c *core.Ctx, in *globalInput) (any, error) {
	if err := maxRecords(in.MaxRecords); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var list []*GlobalGroup
	for k, g := range s.st.Globals {
		if mine(c, k) && (in.GlobalReplicationGroupId == "" || g.GlobalReplicationGroupId == strings.ToLower(in.GlobalReplicationGroupId)) {
			list = append(list, g)
		}
	}
	if len(list) == 0 && in.GlobalReplicationGroupId != "" {
		return nil, errNoGlobal
	}
	list, marker := rds.Page(list, func(g *GlobalGroup) string { return g.GlobalReplicationGroupId }, in.Marker, in.MaxRecords)
	out := make([]*GlobalGroup, len(list))
	for i, g := range list {
		out[i] = s.globalView(c, g, in.ShowMemberInfo)
	}
	return map[string]any{"GlobalReplicationGroups": core.Listed[*GlobalGroup](out), "Marker": marker}, nil
}

func (s *Service) modifyGlobalReplicationGroup(c *core.Ctx, in *globalInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g, err := s.global(c, in.GlobalReplicationGroupId)
	if err != nil {
		return nil, err
	}
	if in.GlobalReplicationGroupDescription != "" {
		g.GlobalReplicationGroupDescription = in.GlobalReplicationGroupDescription
	}
	if p := s.st.Groups[key(c, g.Primary)]; p != nil {
		p.CacheNodeType = cmpOr(in.CacheNodeType, p.CacheNodeType)
		if in.AutomaticFailoverEnabled != nil {
			p.AutomaticFailover = onOff(in.AutomaticFailoverEnabled, false)
		}
	}
	g.EngineVersion = cmpOr(in.EngineVersion, g.EngineVersion)
	return map[string]any{"GlobalReplicationGroup": s.globalView(c, g, true)}, nil
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func (s *Service) deleteGlobalReplicationGroup(c *core.Ctx, in *globalInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g, err := s.global(c, in.GlobalReplicationGroupId)
	if err != nil {
		return nil, err
	}
	v := s.globalView(c, g, true)
	v.Status = "deleting"
	if p := s.st.Groups[key(c, g.Primary)]; p != nil {
		p.GlobalReplicationGroupInfo = GlobalInfo{}
	}
	delete(s.st.Globals, key(c, g.GlobalReplicationGroupId))
	return map[string]any{"GlobalReplicationGroup": v}, nil
}

func (s *Service) disassociateGlobalReplicationGroup(c *core.Ctx, in *globalInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g, err := s.global(c, in.GlobalReplicationGroupId)
	if err != nil {
		return nil, err
	}
	if strings.ToLower(in.ReplicationGroupId) == g.Primary {
		return nil, invalid("Cannot disassociate primary replication group. Primary Replication Group will be disassociated when you delete the Global Replication Group.")
	}
	return nil, notFound("ReplicationGroupNotFoundFault", "Replication group '%s' not found", in.ReplicationGroupId)
}

func (s *Service) failoverGlobalReplicationGroup(c *core.Ctx, in *globalInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.global(c, in.GlobalReplicationGroupId); err != nil {
		return nil, err
	}
	return nil, invalid("Replication group %s is not a secondary of the global replication group.", in.PrimaryReplicationGroupId)
}

func (s *Service) rebalanceGlobal(c *core.Ctx, in *globalInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g, err := s.global(c, in.GlobalReplicationGroupId)
	if err != nil {
		return nil, err
	}
	return map[string]any{"GlobalReplicationGroup": s.globalView(c, g, true)}, nil
}

// resizeGlobal gives the global datastore (that is, its primary) the wanted number of shards.
func (s *Service) resizeGlobal(c *core.Ctx, in *globalInput, grow bool) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g, err := s.global(c, in.GlobalReplicationGroupId)
	if err != nil {
		return nil, err
	}
	p := s.st.Groups[key(c, g.Primary)]
	if p == nil || !p.ClusterEnabled {
		return nil, invalid("Operation is only applicable for cluster mode enabled replication groups.")
	}
	switch {
	case in.NodeGroupCount < 1 || in.NodeGroupCount > 500:
		return nil, invalid("The number of node groups must be within 1 and 500.")
	case grow && in.NodeGroupCount <= p.Shards:
		return nil, invalid("Node group count must be greater than the current node group count %d.", p.Shards)
	case !grow && in.NodeGroupCount >= p.Shards:
		return nil, invalid("Node group count must be less than the current node group count %d.", p.Shards)
	case !grow && (len(in.GlobalNodeGroupsToRemove) > 0) == (len(in.GlobalNodeGroupsToRetain) > 0):
		return nil, combo("Node groups to remove or node groups to retain must be specified for a scale-in call but not both.")
	}
	s.reshape(c, p, in.NodeGroupCount, p.replicas())
	s.busy(c, p)
	s.sync()
	return map[string]any{"GlobalReplicationGroup": s.globalView(c, g, true)}, nil
}

func (s *Service) increaseGlobalNodeGroups(c *core.Ctx, in *globalInput) (any, error) {
	return s.resizeGlobal(c, in, true)
}
func (s *Service) decreaseGlobalNodeGroups(c *core.Ctx, in *globalInput) (any, error) {
	return s.resizeGlobal(c, in, false)
}
