package rds

// Cluster-level operations that are metadata in pogi: IAM roles, custom endpoints, global clusters, failover,
// start and stop, read replicas and promotion. A live database behind them needs Docker.

import (
	"cmp"
	"slices"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// ---- IAM roles of instances and clusters ----

// DBInstanceRole and DBClusterRole are an IAM role associated with an instance or a cluster.
type DBInstanceRole struct{ RoleArn, FeatureName, Status string }
type DBClusterRole struct{ RoleArn, Status, FeatureName string }

// featureNames are the features of an engine that an IAM role can be given for.
func featureNames(engine string) []string {
	switch engine {
	case "postgres", "aurora-postgresql":
		return []string{"s3Import", "s3Export"}
	case "aurora-mysql": // current Aurora MySQL versions take neither s3Import nor s3Export
		return []string{"Lambda"}
	case "mysql", "mariadb":
		return []string{"s3Import", "s3Export"}
	}
	return nil
}

// engineName is the engine as RDS words it in a message.
func engineName(engine string) string {
	switch engine {
	case "postgres":
		return "PostgreSQL"
	case "aurora-postgresql":
		return "Aurora (PostgreSQL)"
	case "aurora-mysql":
		return "Aurora MySQL"
	case "mysql":
		return "MySQL"
	}
	return engine
}

type roleInput struct{ DBInstanceIdentifier, DBClusterIdentifier, RoleArn, FeatureName string }

// checkRole asks pogi's IAM for the role and refuses one that rds.amazonaws.com cannot assume.
// Without IAM there is nothing to check against.
func (s *Service) checkRole(c *core.Ctx, arn string) error {
	_, _, _, res, ok := core.ParseARN(arn)
	if !ok || !strings.HasPrefix(res, "role/") {
		return invalid("Invalid Role ARN: %s", arn)
	}
	if s.hub == nil || s.hub.Service("iam") == nil {
		return nil
	}
	if trust, ok := s.roleTrust(c, arn); !ok || !strings.Contains(trust, `"rds.amazonaws.com"`) {
		return invalid("IAM role ARN value is invalid or does not include the required permissions for: AWS_ROLE_INTEGRATION")
	}
	return nil
}

func (s *Service) addRoleToInstance(c *core.Ctx, in *roleInput) (any, error) {
	remove := strings.HasPrefix(c.Op, "Remove")
	s.mu.Lock()
	defer s.mu.Unlock()
	i := s.st.Instances[key(c, ident(in.DBInstanceIdentifier))]
	if i == nil {
		return nil, core.Errorf(404, "DBInstanceNotFound", "DBInstance not found: %s", in.DBInstanceIdentifier)
	}
	at := slices.IndexFunc(i.AssociatedRoles, func(r DBInstanceRole) bool { return r.RoleArn == in.RoleArn && r.FeatureName == in.FeatureName })
	if remove {
		if at < 0 {
			return nil, core.Errorf(404, "DBInstanceRoleNotFound", "The %s IAM role doesn't match with the %s feature for the %s DB instance. Check and try again.",
				in.RoleArn, in.FeatureName, i.DBInstanceIdentifier)
		}
		i.AssociatedRoles = slices.Delete(i.AssociatedRoles, at, at+1)
		return nil, nil
	}
	if err := s.checkRole(c, in.RoleArn); err != nil {
		return nil, err
	}
	switch {
	case !slices.Contains(featureNames(i.Engine), in.FeatureName):
		return nil, invalid("The feature name %s is not valid for the engine %s.", in.FeatureName, engineName(i.Engine))
	case slices.ContainsFunc(i.AssociatedRoles, func(r DBInstanceRole) bool { return r.FeatureName == in.FeatureName }) && strings.Contains(i.Engine, "postgres"):
		return nil, invalid("The engine %s supports only one ARN associated with feature name %s.", engineName(i.Engine), in.FeatureName)
	case slices.ContainsFunc(i.AssociatedRoles, func(r DBInstanceRole) bool { return r.RoleArn == in.RoleArn }):
		return nil, core.Errorf(400, "DBInstanceRoleAlreadyExists", "The %s IAM role or %s feature is already associated with the %s DB instance. Check the name and try again.",
			in.RoleArn, in.FeatureName, i.DBInstanceIdentifier)
	case len(i.AssociatedRoles) >= 5:
		return nil, core.Errorf(400, "DBInstanceRoleQuotaExceeded", "You can associate a maximum of 5 IAM roles with a DB instance.")
	}
	i.AssociatedRoles = append(i.AssociatedRoles, DBInstanceRole{in.RoleArn, in.FeatureName, "ACTIVE"})
	return nil, nil
}

func (s *Service) addRoleToCluster(c *core.Ctx, in *roleInput) (any, error) {
	remove := strings.HasPrefix(c.Op, "Remove")
	s.mu.Lock()
	defer s.mu.Unlock()
	cl := s.st.Clusters[key(c, ident(in.DBClusterIdentifier))]
	if cl == nil {
		return nil, core.Errorf(404, "DBClusterNotFoundFault", "DBCluster not found: %s", in.DBClusterIdentifier)
	}
	at := slices.IndexFunc(cl.AssociatedRoles, func(r DBClusterRole) bool { return r.RoleArn == in.RoleArn })
	if remove {
		if at < 0 {
			return nil, core.Errorf(404, "DBClusterRoleNotFound", "Role ARN %s is not associated with DB Cluster: %s.", in.RoleArn, cl.DBClusterIdentifier)
		}
		cl.AssociatedRoles = slices.Delete(cl.AssociatedRoles, at, at+1)
		return nil, nil
	}
	if err := s.checkRole(c, in.RoleArn); err != nil {
		return nil, err
	}
	switch {
	case in.FeatureName != "" && !slices.Contains(featureNames(cl.Engine), in.FeatureName):
		return nil, invalid("The feature name %s is not valid for the engine %s.", in.FeatureName, engineName(cl.Engine))
	case at >= 0:
		return nil, core.Errorf(400, "DBClusterRoleAlreadyExists", "Role ARN %s is already associated with DB Cluster: %s. Verify your role ARN and try again.", in.RoleArn, cl.DBClusterIdentifier)
	case len(cl.AssociatedRoles) >= 5:
		return nil, core.Errorf(400, "DBClusterRoleQuotaExceeded", "You can associate a maximum of 5 IAM roles with a DB cluster.")
	}
	cl.AssociatedRoles = append(cl.AssociatedRoles, DBClusterRole{in.RoleArn, "ACTIVE", in.FeatureName})
	return nil, nil
}

// ---- custom cluster endpoints ----

// DBClusterEndpoint is a reader, writer or custom endpoint of a cluster.
type DBClusterEndpoint struct {
	DBClusterEndpointIdentifier, DBClusterIdentifier, DBClusterEndpointResourceIdentifier, Endpoint, Status, EndpointType, CustomEndpointType string
	StaticMembers                                                                                                                             []string `query:",empty"`
	ExcludedMembers                                                                                                                           []string `query:",empty"`
	DBClusterEndpointArn                                                                                                                      string
}

type endpointInput struct {
	DBClusterIdentifier, DBClusterEndpointIdentifier, EndpointType, Marker string
	StaticMembers, ExcludedMembers                                         []string
	Tags                                                                   []Tag
	Filters                                                                []Filter
	MaxRecords                                                             int
}

func clusterGone(id string) error {
	return core.Errorf(404, "DBClusterNotFoundFault", "The source cluster could not be found or cannot be accessed: %s", id)
}

func endpointGone(id string) error {
	return core.Errorf(400, "DBClusterEndpointNotFoundFault", "DBClusterEndpoint %s not found", id)
}

func (s *Service) createClusterEndpoint(c *core.Ctx, in *endpointInput) (any, error) {
	if !slices.Contains([]string{"READER", "WRITER", "ANY"}, strings.ToUpper(in.EndpointType)) {
		return nil, invalid("Invalid endpoint type: %s", in.EndpointType)
	}
	if err := ValidID("DBClusterEndpointIdentifier", in.DBClusterEndpointIdentifier, 63); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cl := s.st.Clusters[key(c, ident(in.DBClusterIdentifier))]
	if cl == nil {
		return nil, clusterGone(in.DBClusterIdentifier)
	}
	id := strings.ToLower(in.DBClusterEndpointIdentifier)
	if e := s.st.Endpoints[key(c, id)]; e != nil {
		return nil, core.Errorf(400, "DBClusterEndpointAlreadyExistsFault", "An endpoint with the identifier %s already exists: %s", id, e.Endpoint)
	}
	if len(in.StaticMembers) > 0 && len(in.ExcludedMembers) > 0 {
		return nil, invalid("You can't specify both static and excluded members")
	}
	e := &DBClusterEndpoint{DBClusterEndpointIdentifier: id, DBClusterIdentifier: cl.DBClusterIdentifier,
		DBClusterEndpointResourceIdentifier: "cluster-endpoint-" + core.RandString(26, core.UpperNum),
		Endpoint:                            id + ".cluster-custom-" + core.RandString(12, "abcdefghijklmnopqrstuvwxyz") + "." + c.Region + ".rds.localhost",
		Status:                              "available", EndpointType: "CUSTOM", CustomEndpointType: strings.ToUpper(in.EndpointType),
		StaticMembers: in.StaticMembers, ExcludedMembers: in.ExcludedMembers, DBClusterEndpointArn: c.ARN("rds", "cluster-endpoint:"+id)}
	s.st.Endpoints[key(c, id)] = e
	return e, nil
}

func (s *Service) modifyClusterEndpoint(c *core.Ctx, in *endpointInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.st.Endpoints[key(c, strings.ToLower(in.DBClusterEndpointIdentifier))]
	if e == nil {
		return nil, endpointGone(in.DBClusterEndpointIdentifier)
	}
	if len(in.StaticMembers) > 0 && len(in.ExcludedMembers) > 0 {
		return nil, invalid("You can't specify both static and excluded members")
	}
	if in.EndpointType != "" {
		e.CustomEndpointType = strings.ToUpper(in.EndpointType)
	}
	if in.StaticMembers != nil {
		e.StaticMembers, e.ExcludedMembers = in.StaticMembers, nil
	}
	if in.ExcludedMembers != nil {
		e.ExcludedMembers, e.StaticMembers = in.ExcludedMembers, nil
	}
	return Clone(e), nil
}

func (s *Service) deleteClusterEndpoint(c *core.Ctx, in *endpointInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := key(c, strings.ToLower(in.DBClusterEndpointIdentifier))
	e := s.st.Endpoints[k]
	if e == nil {
		return nil, endpointGone(in.DBClusterEndpointIdentifier)
	}
	delete(s.st.Endpoints, k)
	v := Clone(e)
	v.Status = "deleting"
	return v, nil
}

func (s *Service) describeClusterEndpoints(c *core.Ctx, in *endpointInput) (any, error) {
	if err := maxRecords(in.MaxRecords, 20, 100); err != nil {
		return nil, err
	}
	for _, f := range in.Filters {
		if f.Name != "db-cluster-endpoint-type" && f.Name != "db-cluster-endpoint-custom-type" && f.Name != "db-cluster-endpoint-id" && f.Name != "db-cluster-endpoint-status" {
			return nil, invalid("Unrecognized filter name: %s", f.Name)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if in.DBClusterIdentifier != "" && s.st.Clusters[key(c, ident(in.DBClusterIdentifier))] == nil {
		return nil, clusterGone(in.DBClusterIdentifier)
	}
	var list []*DBClusterEndpoint
	for k, cl := range s.st.Clusters { // every cluster has a writer and a reader endpoint
		if mine(c, k) && (in.DBClusterIdentifier == "" || cl.DBClusterIdentifier == ident(in.DBClusterIdentifier)) {
			for _, kind := range []string{"WRITER", "READER"} {
				host := cl.DBClusterIdentifier + ".cluster-" + strings.ToLower(cl.DbClusterResourceId[8:20]) + "." + c.Region + ".rds.localhost"
				if kind == "READER" {
					host = strings.Replace(host, ".cluster-", ".cluster-ro-", 1)
				}
				list = append(list, &DBClusterEndpoint{DBClusterEndpointIdentifier: cl.DBClusterIdentifier, DBClusterIdentifier: cl.DBClusterIdentifier,
					DBClusterEndpointResourceIdentifier: "cluster-endpoint-" + strings.ToUpper(cl.DbClusterResourceId[8:]) + kind[:1], Endpoint: host,
					Status: "available", EndpointType: kind, DBClusterEndpointArn: c.ARN("rds", "cluster-endpoint:"+cl.DBClusterIdentifier+"-"+strings.ToLower(kind))})
			}
		}
	}
	for k, e := range s.st.Endpoints {
		if mine(c, k) && (in.DBClusterIdentifier == "" || e.DBClusterIdentifier == ident(in.DBClusterIdentifier)) {
			list = append(list, e)
		}
	}
	list = slices.DeleteFunc(list, func(e *DBClusterEndpoint) bool {
		if in.DBClusterEndpointIdentifier != "" && e.EndpointType == "CUSTOM" && e.DBClusterEndpointIdentifier != strings.ToLower(in.DBClusterEndpointIdentifier) {
			return true
		}
		if in.DBClusterEndpointIdentifier != "" && e.EndpointType != "CUSTOM" {
			return e.DBClusterEndpointIdentifier != strings.ToLower(in.DBClusterEndpointIdentifier)
		}
		for _, f := range in.Filters {
			var got string
			switch f.Name {
			case "db-cluster-endpoint-type":
				got = e.EndpointType
			case "db-cluster-endpoint-custom-type":
				got = e.CustomEndpointType
			case "db-cluster-endpoint-id":
				got = e.DBClusterEndpointIdentifier
			case "db-cluster-endpoint-status":
				got = e.Status
			}
			if !slices.ContainsFunc(f.Values, func(v string) bool { return strings.EqualFold(v, got) }) {
				return true
			}
		}
		return false
	})
	list, marker := Page(list, func(e *DBClusterEndpoint) string { return e.DBClusterEndpointIdentifier + "/" + e.EndpointType }, in.Marker, in.MaxRecords)
	return map[string]any{"DBClusterEndpoints": L(list), "Marker": marker}, nil
}

// ---- global clusters ----

// GlobalCluster is an Aurora global database.
type GlobalCluster struct {
	GlobalClusterIdentifier, GlobalClusterResourceId, GlobalClusterArn, Status, Engine, EngineVersion string
	DatabaseName                                                                                      string
	StorageEncrypted, DeletionProtection                                                              bool
	GlobalClusterMembers                                                                              []GlobalClusterMember `query:",empty"`
}

// GlobalClusterMember is a cluster of a global cluster.
type GlobalClusterMember struct {
	DBClusterArn                string
	Readers                     []string `query:",empty"`
	IsWriter                    bool
	GlobalWriteForwardingStatus string
}

type globalInput struct {
	GlobalClusterIdentifier, NewGlobalClusterIdentifier, Engine, EngineVersion, DatabaseName, SourceDBClusterIdentifier string
	DbClusterIdentifier, TargetDbClusterIdentifier, Marker                                                              string
	StorageEncrypted, DeletionProtection                                                                                *bool
	AllowDataLoss                                                                                                       bool
	MaxRecords                                                                                                          int
	Filters                                                                                                             []Filter
}

func globalGone(id string) error {
	return core.Errorf(404, "GlobalClusterNotFoundFault", "Global cluster '%s' not found", id)
}

func (s *Service) createGlobalCluster(c *core.Ctx, in *globalInput) (any, error) {
	id := strings.ToLower(in.GlobalClusterIdentifier)
	if len(id) > 63 {
		return nil, invalid("Invalid global cluster identifier:  %s", in.GlobalClusterIdentifier)
	}
	if err := ValidID("GlobalClusterIdentifier", id, 63); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.st.Globals[key(c, id)] != nil {
		return nil, core.Errorf(400, "GlobalClusterAlreadyExistsFault", "Global cluster %s already exists", id)
	}
	g := &GlobalCluster{GlobalClusterIdentifier: id, GlobalClusterResourceId: "cluster-" + core.RandString(26, core.UpperNum), Status: "available",
		Engine: in.Engine, EngineVersion: in.EngineVersion, DatabaseName: in.DatabaseName,
		GlobalClusterArn: "arn:aws:rds::" + c.Account + ":global-cluster:" + id}
	if in.StorageEncrypted != nil {
		g.StorageEncrypted = *in.StorageEncrypted
	}
	if in.DeletionProtection != nil {
		g.DeletionProtection = *in.DeletionProtection
	}
	if in.SourceDBClusterIdentifier != "" {
		cl := s.st.Clusters[key(c, ident(in.SourceDBClusterIdentifier))]
		if cl == nil {
			return nil, clusterGone(in.SourceDBClusterIdentifier)
		}
		g.Engine, g.EngineVersion, g.StorageEncrypted = cl.Engine, cl.EngineVersion, cl.StorageEncrypted
		cl.GlobalClusterIdentifier = id
		g.GlobalClusterMembers = []GlobalClusterMember{{DBClusterArn: cl.DBClusterArn, IsWriter: true, GlobalWriteForwardingStatus: "disabled"}}
	}
	if g.Engine != "aurora-mysql" && g.Engine != "aurora-postgresql" || in.SourceDBClusterIdentifier == "" && g.EngineVersion != "" && !slices.Contains(engines[g.Engine].versions, g.EngineVersion) && version(g.Engine, g.EngineVersion) == g.EngineVersion {
		return nil, invalid("The requested engine version was not found or does not support global functionality")
	}
	g.EngineVersion = cmp.Or(version(g.Engine, g.EngineVersion), g.EngineVersion)
	s.st.Globals[key(c, id)] = g
	return map[string]any{"GlobalCluster": g}, nil
}

func (s *Service) describeGlobalClusters(c *core.Ctx, in *globalInput) (any, error) {
	if err := maxRecords(in.MaxRecords, 20, 100); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var list []*GlobalCluster
	if in.GlobalClusterIdentifier != "" {
		g := s.st.Globals[key(c, strings.ToLower(in.GlobalClusterIdentifier))]
		if g == nil {
			return nil, globalGone(in.GlobalClusterIdentifier)
		}
		list = append(list, g)
	} else {
		for k, g := range s.st.Globals {
			if mine(c, k) {
				list = append(list, g)
			}
		}
	}
	list, marker := Page(list, func(g *GlobalCluster) string { return g.GlobalClusterIdentifier }, in.Marker, in.MaxRecords)
	return map[string]any{"GlobalClusters": L(list), "Marker": marker}, nil
}

func (s *Service) modifyGlobalCluster(c *core.Ctx, in *globalInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g := s.st.Globals[key(c, strings.ToLower(in.GlobalClusterIdentifier))]
	if g == nil {
		return nil, globalGone(in.GlobalClusterIdentifier)
	}
	if in.DeletionProtection != nil {
		g.DeletionProtection = *in.DeletionProtection
	}
	if nid := strings.ToLower(in.NewGlobalClusterIdentifier); nid != "" && nid != g.GlobalClusterIdentifier {
		if err := ValidID("NewGlobalClusterIdentifier", nid, 63); err != nil {
			return nil, err
		}
		if s.st.Globals[key(c, nid)] != nil {
			return nil, core.Errorf(400, "GlobalClusterAlreadyExistsFault", "Global cluster %s already exists", nid)
		}
		delete(s.st.Globals, key(c, g.GlobalClusterIdentifier))
		for k, cl := range s.st.Clusters {
			if mine(c, k) && cl.GlobalClusterIdentifier == g.GlobalClusterIdentifier {
				cl.GlobalClusterIdentifier = nid
			}
		}
		g.GlobalClusterIdentifier, g.GlobalClusterArn = nid, "arn:aws:rds::"+c.Account+":global-cluster:"+nid
		s.st.Globals[key(c, nid)] = g
	}
	return map[string]any{"GlobalCluster": g}, nil
}

func (s *Service) deleteGlobalCluster(c *core.Ctx, in *globalInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := key(c, strings.ToLower(in.GlobalClusterIdentifier))
	g := s.st.Globals[k]
	switch {
	case g == nil:
		return nil, globalGone(in.GlobalClusterIdentifier)
	case g.DeletionProtection:
		return nil, combo("Cannot delete protected Global Cluster %s, please disable deletion protection and try again.", g.GlobalClusterIdentifier)
	case len(g.GlobalClusterMembers) > 0:
		return nil, core.Errorf(400, "InvalidGlobalClusterStateFault", "Global Cluster %s is not empty", g.GlobalClusterArn)
	}
	delete(s.st.Globals, k)
	v := *g
	v.Status = "deleting"
	return map[string]any{"GlobalCluster": &v}, nil
}

// joinGlobal adds a new cluster to its global cluster; lock held.
func (s *Service) joinGlobal(c *core.Ctx, cl *DBCluster, id string) error {
	g := s.st.Globals[key(c, strings.ToLower(id))]
	if g == nil {
		return globalGone(id)
	}
	if g.Engine != cl.Engine {
		return combo("The engine %s of the DB cluster does not match the engine %s of global cluster %s.", cl.Engine, g.Engine, g.GlobalClusterIdentifier)
	}
	cl.GlobalClusterIdentifier = g.GlobalClusterIdentifier
	g.GlobalClusterMembers = append(g.GlobalClusterMembers, GlobalClusterMember{DBClusterArn: cl.DBClusterArn, IsWriter: len(g.GlobalClusterMembers) == 0, GlobalWriteForwardingStatus: "disabled"})
	return nil
}

// leaveGlobal drops a deleted cluster from its global cluster; lock held.
func (s *Service) leaveGlobal(c *core.Ctx, cl *DBCluster) {
	if g := s.st.Globals[key(c, cl.GlobalClusterIdentifier)]; g != nil {
		g.GlobalClusterMembers = slices.DeleteFunc(g.GlobalClusterMembers, func(m GlobalClusterMember) bool { return m.DBClusterArn == cl.DBClusterArn })
	}
}

func (s *Service) removeFromGlobal(c *core.Ctx, in *globalInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g := s.st.Globals[key(c, strings.ToLower(in.GlobalClusterIdentifier))]
	if g == nil {
		return nil, globalGone(in.GlobalClusterIdentifier)
	}
	arn := in.DbClusterIdentifier
	if !strings.HasPrefix(arn, "arn:") {
		arn = c.ARN("rds", "cluster:"+ident(arn))
	}
	at := slices.IndexFunc(g.GlobalClusterMembers, func(m GlobalClusterMember) bool { return m.DBClusterArn == arn })
	if at < 0 {
		return nil, invalid("Cluster %s is not found in global cluster %s", in.DbClusterIdentifier, g.GlobalClusterIdentifier)
	}
	g.GlobalClusterMembers = slices.Delete(g.GlobalClusterMembers, at, at+1)
	if cl := s.st.Clusters[key(c, ident(arn))]; cl != nil {
		cl.GlobalClusterIdentifier = ""
	}
	return map[string]any{"GlobalCluster": g}, nil
}

// moveGlobalWriter is FailoverGlobalCluster and SwitchoverGlobalCluster: the target becomes the writer.
func (s *Service) moveGlobalWriter(c *core.Ctx, in *globalInput) (any, error) {
	failover := strings.HasPrefix(c.Op, "Failover")
	s.mu.Lock()
	defer s.mu.Unlock()
	g := s.st.Globals[key(c, strings.ToLower(in.GlobalClusterIdentifier))]
	if g == nil {
		return nil, globalGone(in.GlobalClusterIdentifier)
	}
	at := slices.IndexFunc(g.GlobalClusterMembers, func(m GlobalClusterMember) bool { return m.DBClusterArn == in.TargetDbClusterIdentifier })
	if at < 0 {
		return nil, core.Errorf(404, "DBClusterNotFoundFault", "A DB cluster with ARN %s doesn't exist. Choose another %s target and try again.",
			in.TargetDbClusterIdentifier, map[bool]string{true: "failover", false: "switchover"}[failover])
	}
	if g.GlobalClusterMembers[at].IsWriter && !failover {
		return nil, combo("The specified switchover target is already the primary DB cluster.")
	}
	for i := range g.GlobalClusterMembers {
		g.GlobalClusterMembers[i].IsWriter = i == at
	}
	return map[string]any{"GlobalCluster": g}, nil
}

// ---- cluster state: failover, reboot, start, stop, promote ----

type clusterIDInput struct{ DBClusterIdentifier, TargetDBInstanceIdentifier string }

func (s *Service) failoverCluster(c *core.Ctx, in *clusterIDInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cl := s.st.Clusters[key(c, ident(in.DBClusterIdentifier))]
	if cl == nil {
		return nil, clusterGone(in.DBClusterIdentifier)
	}
	members := s.clusterView(c, cl).DBClusterMembers
	if len(members) < 2 {
		return nil, core.Errorf(400, "InvalidDBClusterStateFault", "Database cluster:%s should have at least two database instances for failover.", cl.DBClusterIdentifier)
	}
	target := ident(in.TargetDBInstanceIdentifier)
	if target == "" { // the first reader
		for _, m := range members {
			if !m.IsClusterWriter {
				target = m.DBInstanceIdentifier
				break
			}
		}
	}
	if !slices.ContainsFunc(members, func(m DBClusterMember) bool { return m.DBInstanceIdentifier == target }) {
		return nil, core.Errorf(404, "DBInstanceNotFound", "DBInstance %s not found.", in.TargetDBInstanceIdentifier)
	}
	cl.Writer = target
	return map[string]any{"DBCluster": s.clusterView(c, cl)}, nil
}

func (s *Service) rebootCluster(c *core.Ctx, in *clusterIDInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cl := s.st.Clusters[key(c, ident(in.DBClusterIdentifier))]
	switch {
	case cl == nil:
		return nil, clusterGone(in.DBClusterIdentifier)
	case cl.Engine == "aurora-mysql" || cl.Engine == "aurora-postgresql" && false:
		return nil, invalid("Rebooting cluster isn't supported for DB engine %s.", cl.Engine)
	}
	return map[string]any{"DBCluster": s.clusterView(c, cl)}, nil
}

func (s *Service) stopStartCluster(c *core.Ctx, in *clusterIDInput) (any, error) {
	stop := c.Op == "StopDBCluster"
	s.mu.Lock()
	defer s.mu.Unlock()
	cl, err := s.cluster(c, in.DBClusterIdentifier)
	if err != nil {
		return nil, err
	}
	want, to := "stopped", "available"
	if stop {
		want, to = "available", "stopped"
	}
	if cl.Pogi.State != want {
		return nil, core.Errorf(400, "InvalidDBClusterStateFault", "DbCluster %s is in %s state but expected it to be one of %s.", cl.DBClusterIdentifier, cl.Pogi.State, want)
	}
	cl.Pogi.State = to
	if cl.Pogi.Container != "" {
		if stop {
			cl.Pogi.State = "stopping"
			s.box.Stop(&cl.Pogi)
		} else {
			cl.Pogi.State = "starting"
			s.box.Up(&cl.Pogi, cl.spec(), "start")
		}
	}
	return map[string]any{"DBCluster": s.clusterView(c, cl)}, nil
}

// promoteCluster is PromoteReadReplicaDBCluster: only a replica cluster can be promoted.
func (s *Service) promoteCluster(c *core.Ctx, in *clusterIDInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cl := s.st.Clusters[key(c, ident(in.DBClusterIdentifier))]
	switch {
	case cl == nil:
		return nil, clusterGone(in.DBClusterIdentifier)
	case cl.ReplicationSourceIdentifier == "":
		return nil, core.Errorf(400, "InvalidDBClusterStateFault", "You cannot promote a DB cluster that is not a read replica.")
	}
	cl.ReplicationSourceIdentifier = ""
	return map[string]any{"DBCluster": s.clusterView(c, cl)}, nil
}

// backtrackCluster: Aurora MySQL backtracking needs a cluster created with a backtrack window, which pogi has no log for.
func (s *Service) backtrackCluster(c *core.Ctx, in *struct{ DBClusterIdentifier, Marker string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cl := s.st.Clusters[key(c, ident(in.DBClusterIdentifier))]
	switch {
	case cl == nil:
		return nil, core.Errorf(404, "DBClusterNotFoundFault", "Could not find specified DB Cluster")
	case c.Op == "DescribeDBClusterBacktracks":
		return map[string]any{"DBClusterBacktracks": core.Listed[any]{}}, nil
	}
	return nil, invalid("Backtrack is not enabled for the DB cluster %s.", cl.DBClusterIdentifier)
}

func (s *Service) modifyCurrentCapacity(c *core.Ctx, in *struct {
	DBClusterIdentifier string
	Capacity            int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cl, err := s.cluster(c, in.DBClusterIdentifier)
	if err != nil {
		return nil, err
	}
	return nil, core.Errorf(400, "InvalidDBClusterStateFault", "DB cluster %s is not a Serverless v1 cluster.", cl.DBClusterIdentifier)
}

// ---- read replicas ----

type replicaInput struct {
	DBInstanceIdentifier, SourceDBInstanceIdentifier, DBInstanceClass, AvailabilityZone, StorageType string
	Tags                                                                                             []Tag
}

func (s *Service) createReadReplica(c *core.Ctx, in *replicaInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	src := s.st.Instances[key(c, ident(in.SourceDBInstanceIdentifier))]
	switch {
	case src == nil:
		return nil, core.Errorf(404, "DBInstanceNotFound", "The source instance could not be found: %s", in.SourceDBInstanceIdentifier)
	case src.DBClusterIdentifier != "":
		return nil, combo("DB instance %s belongs to a DB cluster; create the replica as a cluster instance.", src.DBInstanceIdentifier)
	case src.BackupRetentionPeriod == 0:
		return nil, core.Errorf(400, "InvalidDBInstanceState", "Automated backups are not enabled for this database instance. To enable automated backups, use ModifyDBInstance to set the backup retention period to a non-zero value.")
	}
	id := strings.ToLower(in.DBInstanceIdentifier)
	if err := ValidID("DBInstanceIdentifier", id, 63); err != nil {
		return nil, err
	}
	ci := &createInstanceInput{DBInstanceIdentifier: id, DBInstanceClass: cmp.Or(in.DBInstanceClass, src.DBInstanceClass), Engine: src.Engine, EngineVersion: src.EngineVersion,
		MasterUsername: src.MasterUsername, DBName: src.DBName, StorageType: cmp.Or(in.StorageType, src.StorageType), AvailabilityZone: in.AvailabilityZone,
		AllocatedStorage: src.AllocatedStorage, Tags: in.Tags}
	r, err := s.addInstance(c, id, ci, src.Pogi.Password, false)
	if err != nil {
		return nil, err
	}
	// ponytail: a replica is its own (empty) server, not a copy that follows the source.
	r.ReadReplicaSourceDBInstanceIdentifier = src.DBInstanceIdentifier
	r.BackupRetentionPeriod = 0
	src.ReadReplicaDBInstanceIdentifiers = append(src.ReadReplicaDBInstanceIdentifiers, id)
	return map[string]any{"DBInstance": s.view(c, r)}, nil
}

func (s *Service) promoteReplica(c *core.Ctx, in *struct {
	DBInstanceIdentifier  string
	BackupRetentionPeriod *int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	i := s.st.Instances[key(c, ident(in.DBInstanceIdentifier))]
	switch {
	case i == nil:
		return nil, core.Errorf(404, "DBInstanceNotFound", "DB Instance not found: %s", in.DBInstanceIdentifier)
	case i.ReadReplicaSourceDBInstanceIdentifier == "":
		return nil, core.Errorf(400, "InvalidDBInstanceState", "DB Instance is not a read replica.")
	}
	if src := s.st.Instances[key(c, i.ReadReplicaSourceDBInstanceIdentifier)]; src != nil {
		src.ReadReplicaDBInstanceIdentifiers = slices.DeleteFunc(src.ReadReplicaDBInstanceIdentifiers, func(x string) bool { return x == i.DBInstanceIdentifier })
	}
	i.ReadReplicaSourceDBInstanceIdentifier = ""
	i.BackupRetentionPeriod = 1
	set(&i.BackupRetentionPeriod, in.BackupRetentionPeriod)
	return map[string]any{"DBInstance": s.view(c, i)}, nil
}

func (s *Service) switchoverReplica(c *core.Ctx, in *struct{ DBInstanceIdentifier string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	i := s.st.Instances[key(c, ident(in.DBInstanceIdentifier))]
	switch {
	case i == nil:
		return nil, core.Errorf(404, "DBInstanceNotFound", "The DB instance wasn't found: %s.", in.DBInstanceIdentifier)
	case i.ReadReplicaSourceDBInstanceIdentifier == "":
		return nil, core.Errorf(400, "InvalidDBInstanceState", "DB Instance is not a read replica.")
	}
	return map[string]any{"DBInstance": s.view(c, i)}, nil
}

var _ = time.Now
