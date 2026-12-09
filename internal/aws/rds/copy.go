package rds

// The Copy* calls that make a new parameter group or cluster snapshot from an existing one.

import (
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

type copyGroupInput struct {
	SourceDBParameterGroupIdentifier, TargetDBParameterGroupIdentifier, TargetDBParameterGroupDescription                      string
	SourceDBClusterParameterGroupIdentifier, TargetDBClusterParameterGroupIdentifier, TargetDBClusterParameterGroupDescription string
	Tags                                                                                                                       []Tag
}

// copyParamGroup is CopyDBParameterGroup and CopyDBClusterParameterGroup: the copy keeps the source's values.
func (s *Service) copyParamGroup(c *core.Ctx, in *copyGroupInput) (any, error) {
	cluster := strings.Contains(c.Op, "Cluster")
	src, dst, desc := in.SourceDBParameterGroupIdentifier, in.TargetDBParameterGroupIdentifier, in.TargetDBParameterGroupDescription
	if cluster {
		src, dst, desc = in.SourceDBClusterParameterGroupIdentifier, in.TargetDBClusterParameterGroupIdentifier, in.TargetDBClusterParameterGroupDescription
	}
	if _, _, _, res, ok := core.ParseARN(src); ok { // a source may be given by ARN
		_, src, _ = strings.Cut(res, ":")
	}
	dst = strings.ToLower(dst)
	if err := ValidID("TargetDBParameterGroupIdentifier", dst, 255); err != nil {
		return nil, err
	}
	if desc == "" {
		return nil, invalid("The parameter TargetDBParameterGroupDescription must be provided and must not be blank.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	from, err := s.paramGroup(c, src, cluster)
	if err != nil {
		return nil, core.Errorf(404, "DBParameterGroupNotFound", "Parameter group does not exist")
	}
	if s.st.Params[pgKey(c, dst, cluster)] != nil {
		return nil, core.Errorf(400, "DBParameterGroupAlreadyExists", "Parameter group %s already exists", dst)
	}
	g := &ParamGroup{Name: dst, Family: from.Family, Description: desc, ARN: pgARN(c, dst, cluster), Cluster: cluster, Tags: AddTags(nil, in.Tags)}
	if len(from.Params) > 0 {
		g.Params = make(map[string]string, len(from.Params))
		for k, v := range from.Params {
			g.Params[k] = v
		}
	}
	s.st.Params[pgKey(c, dst, cluster)] = g
	elem, out := g.out()
	return map[string]any{elem: out}, nil
}

// copyClusterSnapshot makes another cluster snapshot, in this region, from one here or in another region.
func (s *Service) copyClusterSnapshot(c *core.Ctx, in *struct {
	SourceDBClusterSnapshotIdentifier, TargetDBClusterSnapshotIdentifier, KmsKeyId, SourceRegion, PreSignedUrl string
	CopyTags                                                                                                   bool
	Tags                                                                                                       []Tag
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	from := &core.Ctx{Account: c.Account, Region: c.Region}
	if _, region, account, _, ok := core.ParseARN(in.SourceDBClusterSnapshotIdentifier); ok {
		from.Account, from.Region = account, region
	}
	if from.Region != c.Region && in.SourceRegion == "" && in.PreSignedUrl == "" {
		return nil, invalid("SourceRegion must be given, naming the region of the source snapshot (%s), to copy a snapshot from another region.", from.Region)
	}
	id := strings.ToLower(in.TargetDBClusterSnapshotIdentifier)
	if err := ValidID("TargetDBClusterSnapshotIdentifier", id, 255); err != nil {
		return nil, err
	}
	src, err := s.clusterSnapshot(from, lastPart(in.SourceDBClusterSnapshotIdentifier))
	if err != nil {
		return nil, core.Errorf(404, "DBClusterSnapshotNotFoundFault", "Requested snapshot %s not found in source region %s", in.SourceDBClusterSnapshotIdentifier, from.Region)
	}
	if src.Status != "available" {
		return nil, core.Errorf(400, "InvalidDBClusterSnapshotStateFault", "Cannot copy the snapshot %s because it is in state %s.", src.DBClusterSnapshotIdentifier, src.Status)
	}
	if s.st.ClusterSnapshots[key(c, id)] != nil {
		return nil, core.Errorf(400, "DBClusterSnapshotAlreadyExistsFault", "Cannot create the snapshot because a snapshot with the identifier %s already exists.", id)
	}
	sn := Clone(src)
	sn.DBClusterSnapshotIdentifier, sn.DBClusterSnapshotArn, sn.SnapshotType = id, c.ARN("rds", "cluster-snapshot:"+id), "manual"
	sn.SnapshotCreateTime = time.Now().UTC()
	if in.KmsKeyId != "" {
		sn.StorageEncrypted, sn.KmsKeyId = true, in.KmsKeyId
	}
	switch {
	case len(in.Tags) > 0:
		sn.TagList = AddTags(nil, in.Tags)
	case !in.CopyTags:
		sn.TagList = nil
	}
	s.st.ClusterSnapshots[key(c, id)] = sn
	return map[string]any{"DBClusterSnapshot": Clone(sn)}, nil
}

// lastPart is the name at the end of an ARN, or the name itself.
func lastPart(id string) string {
	if _, _, _, res, ok := core.ParseARN(id); ok {
		_, name, _ := strings.Cut(res, ":")
		return name
	}
	return id
}

type snapshotAttribute2 struct {
	AttributeName   string
	AttributeValues []string `query:",empty"`
}

func (s *Service) describeClusterSnapshotAttributes(c *core.Ctx, in *clusterSnapshotInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sn, err := s.clusterSnapshot(c, in.DBClusterSnapshotIdentifier)
	if err != nil {
		return nil, err
	}
	return map[string]any{"DBClusterSnapshotAttributesResult": struct {
		DBClusterSnapshotIdentifier string
		DBClusterSnapshotAttributes core.Listed[snapshotAttribute2]
	}{sn.DBClusterSnapshotIdentifier, core.Listed[snapshotAttribute2]{{"restore", nil}}}}, nil
}
