package redshift

import (
	"cmp"
	"slices"
	"strings"

	"github.com/nrndev/pogi/internal/aws/rds"
	"github.com/nrndev/pogi/internal/core"
)

// RestoreAccess is an account that may restore a snapshot.
type RestoreAccess struct{ AccountId, AccountAlias string }

// snapError is one failed entry of a batch snapshot call.
type snapError struct {
	SnapshotIdentifier string
	FailureCode        string
	FailureReason      string
}

// deleteError is a snapError that also carries the (blank) cluster identifier AWS sends for a delete.
type deleteError struct {
	SnapshotIdentifier         string
	SnapshotClusterIdentifier  string `query:",empty"`
	FailureCode, FailureReason string
}

func (s *Service) modifySnapshot(c *core.Ctx, in *struct {
	SnapshotIdentifier            string
	ManualSnapshotRetentionPeriod *int
	Force                         bool
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sn, err := s.snapshot(c, in.SnapshotIdentifier)
	if err != nil {
		return nil, err
	}
	if err := checkRetention(nil, in.ManualSnapshotRetentionPeriod); err != nil {
		return nil, err
	}
	set(&sn.ManualSnapshotRetentionPeriod, in.ManualSnapshotRetentionPeriod)
	return map[string]any{"Snapshot": rds.Clone(sn)}, nil
}

func (s *Service) copySnapshot(c *core.Ctx, in *struct {
	SourceSnapshotIdentifier, SourceSnapshotClusterIdentifier, TargetSnapshotIdentifier string
	ManualSnapshotRetentionPeriod                                                       *int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	src, err := s.snapshot(c, in.SourceSnapshotIdentifier)
	if err != nil {
		return nil, err
	}
	if src.SnapshotType != "automated" {
		return nil, invalid("Only automated snapshots can be copied.")
	}
	if err := checkRetention(nil, in.ManualSnapshotRetentionPeriod); err != nil {
		return nil, err
	}
	id := in.TargetSnapshotIdentifier
	if err := rds.ValidID("TargetSnapshotIdentifier", id, 255); err != nil {
		return nil, err
	}
	if s.st.Snapshots[key(c, id)] != nil {
		return nil, core.Errorf(400, "ClusterSnapshotAlreadyExists", "Cannot create the snapshot because a snapshot with the identifier %s already exists.", id)
	}
	cp := rds.Clone(src)
	cp.SnapshotIdentifier, cp.SnapshotType, cp.Status = id, "manual", "available"
	cp.SnapshotArn = c.ARN("redshift", "snapshot:"+cp.ClusterIdentifier+"/"+id)
	set(&cp.ManualSnapshotRetentionPeriod, in.ManualSnapshotRetentionPeriod)
	s.st.Snapshots[key(c, id)] = cp
	return map[string]any{"Snapshot": rds.Clone(cp)}, nil
}

func (s *Service) snapshotAccess(c *core.Ctx, in *struct{ SnapshotIdentifier, SnapshotClusterIdentifier, AccountWithRestoreAccess string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sn, err := s.snapshot(c, in.SnapshotIdentifier)
	if err != nil {
		return nil, err
	}
	acct := in.AccountWithRestoreAccess
	if !accountRe.MatchString(acct) {
		return nil, invalid("The account identifier %s isn't valid.", acct)
	}
	i := slices.IndexFunc(sn.AccountsWithRestoreAccess, func(a RestoreAccess) bool { return a.AccountId == acct })
	switch {
	case c.Op == "AuthorizeSnapshotAccess" && i >= 0:
		return nil, core.Errorf(400, "AuthorizationAlreadyExists", "The specified AWS account %s is already authorized to restore snapshot %s.", acct, sn.SnapshotIdentifier)
	case c.Op == "AuthorizeSnapshotAccess":
		sn.AccountsWithRestoreAccess = append(sn.AccountsWithRestoreAccess, RestoreAccess{AccountId: acct})
	case i < 0:
		return nil, core.Errorf(403, "AccessToSnapshotDenied", "The account %s is not authorized to access the snapshot %s", acct, sn.SnapshotIdentifier)
	default:
		sn.AccountsWithRestoreAccess = slices.Delete(sn.AccountsWithRestoreAccess, i, i+1)
	}
	return map[string]any{"Snapshot": rds.Clone(sn)}, nil
}

func (s *Service) batchDeleteSnapshots(c *core.Ctx, in *struct {
	Identifiers []struct{ SnapshotIdentifier, SnapshotClusterIdentifier string }
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(in.Identifiers) == 0 || len(in.Identifiers) > 100 {
		return nil, invalid("The number of snapshot identifiers must be between 1 and 100.")
	}
	var done []string
	var errs []deleteError
	for _, id := range in.Identifiers {
		sn := s.st.Snapshots[key(c, id.SnapshotIdentifier)]
		if sn == nil {
			errs = append(errs, deleteError{id.SnapshotIdentifier, "", "ClusterSnapshotNotFoundFault", "Snapshot does not exist for the customer."})
			continue
		}
		delete(s.st.Snapshots, key(c, id.SnapshotIdentifier))
		done = append(done, id.SnapshotIdentifier)
	}
	return map[string]any{"Resources": listed(done), "Errors": listed(errs)}, nil
}

func (s *Service) batchModifySnapshots(c *core.Ctx, in *struct {
	SnapshotIdentifierList        []string
	ManualSnapshotRetentionPeriod *int
	Force                         bool
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(in.SnapshotIdentifierList) == 0 {
		return nil, invalid("At least one snapshot identifier is required.")
	}
	if err := checkRetention(nil, in.ManualSnapshotRetentionPeriod); err != nil {
		return nil, err
	}
	var done []string
	var errs []snapError
	for _, id := range in.SnapshotIdentifierList {
		sn := s.st.Snapshots[key(c, id)]
		if sn == nil {
			// AWS lists the failures last to first.
			errs = slices.Insert(errs, 0, snapError{SnapshotIdentifier: id, FailureCode: "ClusterSnapshotNotFoundFault", FailureReason: "ClusterSnapshot not found: " + id})
			continue
		}
		set(&sn.ManualSnapshotRetentionPeriod, in.ManualSnapshotRetentionPeriod)
		done = append(done, id)
	}
	return map[string]any{"Resources": listed(done), "Errors": listed(errs)}, nil
}

// restoreCluster makes a new cluster from a snapshot's settings.
func (s *Service) restoreCluster(c *core.Ctx, in *struct {
	ClusterIdentifier, SnapshotIdentifier, SnapshotClusterIdentifier, AvailabilityZone, NodeType string
	ClusterSubnetGroupName, ClusterParameterGroupName, PreferredMaintenanceWindow, KmsKeyId      string
	Port, NumberOfNodes                                                                          int
	PubliclyAccessible, EnhancedVpcRouting                                                       *bool
	VpcSecurityGroupIds, IamRoles                                                                []string
	Tags                                                                                         []rds.Tag
}) (any, error) {
	s.mu.Lock()
	sn, err := s.snapshot(c, in.SnapshotIdentifier)
	if err != nil {
		s.mu.Unlock()
		return nil, err
	}
	snap := *sn
	s.mu.Unlock()
	// The password is not part of a snapshot; a restored cluster gets a fresh one, as with a managed password.
	req := &createClusterInput{ClusterIdentifier: in.ClusterIdentifier, NodeType: cmp.Or(in.NodeType, snap.NodeType), MasterUsername: snap.MasterUsername,
		MasterUserPassword: "Pogi1" + core.RandString(20, core.AlphaNum), DBName: snap.DBName, ClusterSubnetGroupName: in.ClusterSubnetGroupName,
		ClusterParameterGroupName: in.ClusterParameterGroupName, AvailabilityZone: cmp.Or(in.AvailabilityZone, snap.AvailabilityZone),
		PreferredMaintenanceWindow: in.PreferredMaintenanceWindow, KmsKeyId: in.KmsKeyId, Port: in.Port, NumberOfNodes: cmp.Or(in.NumberOfNodes, snap.NumberOfNodes),
		EnhancedVpcRouting: snap.EnhancedVpcRouting, VpcSecurityGroupIds: in.VpcSecurityGroupIds, IamRoles: in.IamRoles, Tags: in.Tags}
	if in.PubliclyAccessible != nil {
		req.PubliclyAccessible = *in.PubliclyAccessible
	}
	if in.EnhancedVpcRouting != nil {
		req.EnhancedVpcRouting = *in.EnhancedVpcRouting
	}
	enc := snap.Encrypted
	req.Encrypted = &enc
	return s.createCluster(c, req)
}

func (s *Service) restoreTable(c *core.Ctx, in *struct {
	ClusterIdentifier, SnapshotIdentifier, SourceDatabaseName, SourceTableName, NewTableName string
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.cluster(c, in.ClusterIdentifier); err != nil {
		return nil, err
	}
	if _, err := s.snapshot(c, in.SnapshotIdentifier); err != nil {
		return nil, err
	}
	return nil, fault("UnsupportedOperation", 400, "pogi does not restore single tables from a snapshot.")
}

// optionsFor checks the cluster or snapshot a configuration-options call names.
func (s *Service) optionsFor(c *core.Ctx, in *struct {
	ActionType, ClusterIdentifier, SnapshotIdentifier, Marker string
	MaxRecords                                                int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if in.SnapshotIdentifier != "" {
		if _, err := s.snapshot(c, in.SnapshotIdentifier); err != nil {
			return nil, err
		}
	}
	if in.ClusterIdentifier != "" {
		cl, err := s.cluster(c, in.ClusterIdentifier)
		if err != nil {
			return nil, err
		}
		if c.Op == "GetReservedNodeExchangeConfigurationOptions" && !strings.HasPrefix(cl.NodeType, "ds2.") {
			return nil, fault("UnsupportedOperation", 400, "You can only exchange DS2 reserved nodes.")
		}
	}
	if c.Op == "DescribeNodeConfigurationOptions" {
		return map[string]any{"NodeConfigurationOptionList": listed[struct{}](nil)}, nil
	}
	return map[string]any{"ReservedNodeConfigurationOptionList": listed[struct{}](nil)}, nil
}

func (s *Service) describeStorage(c *core.Ctx, in *struct{}) (any, error) {
	return map[string]any{"TotalBackupSizeInMegaBytes": "0.0", "TotalProvisionedStorageInMegaBytes": "0.0"}, nil
}
