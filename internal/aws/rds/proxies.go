package rds

// RDS Proxy: proxies, their default target group and endpoints, and the targets registered with them. pogi keeps
// the control plane only; nothing forwards connections. A new proxy shows "creating" for a moment, as RDS does.

import (
	"slices"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// UserAuthConfig is one way a client signs in to a proxy.
type UserAuthConfig struct{ Description, UserName, AuthScheme, SecretArn, IAMAuth, ClientPasswordAuthType string }

// DBProxy is an RDS proxy.
type DBProxy struct {
	DBProxyName, DBProxyArn, Status, EngineFamily, VpcId string
	VpcSecurityGroupIds                                  []string         `query:",empty"`
	VpcSubnetIds                                         []string         `query:",empty"`
	Auth                                                 []UserAuthConfig `query:",empty"`
	RoleArn, Endpoint                                    string
	RequireTLS                                           bool
	IdleClientTimeout                                    int
	DebugLogging                                         bool
	CreatedDate, UpdatedDate                             time.Time
	EndpointNetworkType, TargetConnectionNetworkType     string
	Tags                                                 []Tag              `json:"tags,omitempty" query:"-"`
	Pool                                                 PoolConfig         `json:"pool" query:"-"`
	Targets                                              []ProxyTarget      `json:"targets,omitempty" query:"-"`
	Endpoints                                            []*DBProxyEndpoint `json:"endpoints,omitempty" query:"-"`
}

// PoolConfig is the connection pool of a target group.
type PoolConfig struct {
	MaxConnectionsPercent, MaxIdleConnectionsPercent, ConnectionBorrowTimeout int
	SessionPinningFilters                                                     []string `query:",empty"`
	InitQuery                                                                 string
}

// DBProxyTargetGroup is the default target group of a proxy.
type DBProxyTargetGroup struct {
	DBProxyName, TargetGroupName, TargetGroupArn string
	IsDefault                                    bool
	Status                                       string
	ConnectionPoolConfig                         PoolConfig
	CreatedDate, UpdatedDate                     time.Time
}

// ProxyTarget is a DB instance or cluster registered with a proxy.
type ProxyTarget struct {
	TargetArn, Endpoint, TrackedClusterId, RdsResourceId string
	Port                                                 int
	Type, Role                                           string
	TargetHealth                                         struct{ State string }
}

// DBProxyEndpoint is an extra endpoint of a proxy.
type DBProxyEndpoint struct {
	DBProxyEndpointName, DBProxyEndpointArn, DBProxyName, Status, VpcId string
	VpcSecurityGroupIds                                                 []string `query:",empty"`
	VpcSubnetIds                                                        []string `query:",empty"`
	Endpoint, TargetRole                                                string
	IsDefault                                                           bool
	CreatedDate                                                         time.Time
	EndpointNetworkType                                                 string
}

func proxyGone(name string) error {
	return core.Errorf(404, "DBProxyNotFoundFault", "DBProxy '%s' not found.", name)
}

// view gives the proxy its status for now: "creating" for the first second and a half.
func (p *DBProxy) view() *DBProxy {
	v := Clone(p)
	v.Status = "available"
	if time.Since(p.CreatedDate) < 1500*time.Millisecond {
		v.Status = "creating"
	}
	v.Endpoint = p.DBProxyName + ".proxy-" + strings.ToLower(p.DBProxyArn[len(p.DBProxyArn)-12:]) + ".rds.localhost"
	return v
}

type proxyInput struct {
	DBProxyName, NewDBProxyName, EngineFamily, RoleArn, DBProxyEndpointName, NewDBProxyEndpointName, TargetRole, TargetGroupName string
	EndpointNetworkType, TargetConnectionNetworkType, Marker                                                                     string
	Auth                                                                                                                         []UserAuthConfig
	VpcSubnetIds, VpcSecurityGroupIds, DBInstanceIdentifiers, DBClusterIdentifiers                                               []string
	RequireTLS, DebugLogging                                                                                                     *bool
	IdleClientTimeout, MaxRecords                                                                                                *int
	Tags                                                                                                                         []Tag
	ConnectionPoolConfig                                                                                                         *struct {
		MaxConnectionsPercent, MaxIdleConnectionsPercent, ConnectionBorrowTimeout *int
		SessionPinningFilters                                                     []string
		InitQuery                                                                 *string
	}
}

// dbProxy finds a proxy; lock held.
func (s *Service) dbProxy(c *core.Ctx, name string) (*DBProxy, error) {
	if p := s.st.Proxies[key(c, strings.ToLower(name))]; p != nil {
		return p, nil
	}
	return nil, proxyGone(name)
}

// readyProxy is dbProxy that also refuses one still being created, as RDS does for a change.
func (s *Service) readyProxy(c *core.Ctx, name string) (*DBProxy, error) {
	p, err := s.dbProxy(c, name)
	if err == nil && p.view().Status == "creating" {
		return nil, core.Errorf(400, "InvalidDBProxyStateFault", "DB Proxy %s is in an unsupported state - CREATING, needs to be in [ACTIVE]", p.DBProxyName)
	}
	return p, err
}

func (s *Service) createDBProxy(c *core.Ctx, in *proxyInput) (any, error) {
	name := strings.ToLower(in.DBProxyName)
	if err := ValidID("DBProxyName", name, 63); err != nil {
		return nil, err
	}
	if !slices.Contains([]string{"MYSQL", "POSTGRESQL", "SQLSERVER"}, in.EngineFamily) {
		return nil, invalid("Invalid engine family: %s", in.EngineFamily)
	}
	vpcs := map[string]bool{}
	var order []string
	for _, id := range in.VpcSubnetIds {
		if v, _, ok := s.subnetInfo(c, id); ok && !vpcs[v] {
			vpcs[v] = true
			order = append(order, v)
		}
	}
	if len(order) > 1 {
		return nil, combo("Subnets must belong to only one VPC but found multiple VPCs: [%s]", strings.Join(order, ", "))
	}
	if len(in.VpcSubnetIds) < 2 {
		return nil, invalid("At least two subnets in different Availability Zones are required.")
	}
	for _, a := range in.Auth {
		if a.AuthScheme != "" && a.AuthScheme != "SECRETS" {
			return nil, invalid("Invalid AuthScheme: %s", a.AuthScheme)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	k := key(c, name)
	if s.st.Proxies[k] != nil {
		return nil, core.Errorf(400, "DBProxyAlreadyExistsFault", "DBProxy '%s' already exists", in.DBProxyName)
	}
	now := time.Now().UTC()
	vpc := DefaultVPC
	if len(order) == 1 {
		vpc = order[0]
	}
	p := &DBProxy{DBProxyName: in.DBProxyName, DBProxyArn: c.ARN("rds", "db-proxy:prx-"+core.RandString(17, "abcdefghijklmnopqrstuvwxyz0123456789")),
		EngineFamily: in.EngineFamily, VpcId: vpc, VpcSecurityGroupIds: in.VpcSecurityGroupIds, VpcSubnetIds: in.VpcSubnetIds, Auth: in.Auth,
		RoleArn: in.RoleArn, IdleClientTimeout: 1800, CreatedDate: now, UpdatedDate: now, Tags: in.Tags,
		EndpointNetworkType: cmpOr(in.EndpointNetworkType, "IPV4"), TargetConnectionNetworkType: cmpOr(in.TargetConnectionNetworkType, "IPV4"),
		Pool: PoolConfig{MaxConnectionsPercent: 100, MaxIdleConnectionsPercent: 50, ConnectionBorrowTimeout: 120}}
	for i := range p.Auth {
		p.Auth[i].AuthScheme = cmpOr(p.Auth[i].AuthScheme, "SECRETS")
		p.Auth[i].IAMAuth = cmpOr(p.Auth[i].IAMAuth, "DISABLED")
	}
	set(&p.RequireTLS, in.RequireTLS)
	set(&p.DebugLogging, in.DebugLogging)
	set(&p.IdleClientTimeout, in.IdleClientTimeout)
	s.st.Proxies[k] = p
	return map[string]any{"DBProxy": p.view()}, nil
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func (s *Service) describeDBProxies(c *core.Ctx, in *proxyInput) (any, error) {
	if in.MaxRecords != nil {
		if err := maxRecords(*in.MaxRecords, 20, 100); err != nil {
			return nil, err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var list []*DBProxy
	if in.DBProxyName != "" {
		p, err := s.dbProxy(c, in.DBProxyName)
		if err != nil {
			return nil, err
		}
		list = append(list, p.view())
	} else {
		for k, p := range s.st.Proxies {
			if mine(c, k) {
				list = append(list, p.view())
			}
		}
	}
	n := 0
	if in.MaxRecords != nil {
		n = *in.MaxRecords
	}
	list, marker := Page(list, func(p *DBProxy) string { return p.DBProxyName }, in.Marker, n)
	return map[string]any{"DBProxies": L(list), "Marker": marker}, nil
}

func (s *Service) modifyDBProxy(c *core.Ctx, in *proxyInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, err := s.readyProxy(c, in.DBProxyName)
	if err != nil {
		return nil, err
	}
	if nn := strings.ToLower(in.NewDBProxyName); nn != "" && nn != strings.ToLower(p.DBProxyName) {
		if err := ValidID("NewDBProxyName", nn, 63); err != nil {
			return nil, err
		}
		if s.st.Proxies[key(c, nn)] != nil {
			return nil, core.Errorf(400, "DBProxyAlreadyExistsFault", "DBProxy '%s' already exists", in.NewDBProxyName)
		}
		delete(s.st.Proxies, key(c, strings.ToLower(p.DBProxyName)))
		p.DBProxyName = in.NewDBProxyName
		s.st.Proxies[key(c, nn)] = p
	}
	if in.Auth != nil {
		p.Auth = in.Auth
		for i := range p.Auth {
			p.Auth[i].AuthScheme = cmpOr(p.Auth[i].AuthScheme, "SECRETS")
			p.Auth[i].IAMAuth = cmpOr(p.Auth[i].IAMAuth, "DISABLED")
		}
	}
	set(&p.RequireTLS, in.RequireTLS)
	set(&p.DebugLogging, in.DebugLogging)
	set(&p.IdleClientTimeout, in.IdleClientTimeout)
	p.RoleArn = cmpOr(in.RoleArn, p.RoleArn)
	if in.VpcSecurityGroupIds != nil {
		p.VpcSecurityGroupIds = in.VpcSecurityGroupIds
	}
	p.UpdatedDate = time.Now().UTC()
	return map[string]any{"DBProxy": p.view()}, nil
}

func (s *Service) deleteDBProxy(c *core.Ctx, in *proxyInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, err := s.dbProxy(c, in.DBProxyName)
	if err != nil {
		return nil, err
	}
	delete(s.st.Proxies, key(c, strings.ToLower(p.DBProxyName)))
	v := p.view()
	v.Status = "deleting"
	return map[string]any{"DBProxy": v}, nil
}

// ---- target groups and targets ----

func (p *DBProxy) group() *DBProxyTargetGroup {
	return &DBProxyTargetGroup{DBProxyName: p.DBProxyName, TargetGroupName: "default", TargetGroupArn: strings.Replace(p.DBProxyArn, ":db-proxy:", ":target-group:", 1) + "-tg",
		IsDefault: true, Status: "available", ConnectionPoolConfig: p.Pool, CreatedDate: p.CreatedDate, UpdatedDate: p.UpdatedDate}
}

func groupGone(name string) error {
	return core.Errorf(404, "DBProxyTargetGroupNotFoundFault", "Requested resource not found - TargetGroup: %s", name)
}

func (s *Service) describeTargetGroups(c *core.Ctx, in *proxyInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, err := s.dbProxy(c, in.DBProxyName)
	if err != nil {
		return nil, err
	}
	if in.TargetGroupName != "" && in.TargetGroupName != "default" {
		return nil, groupGone(in.TargetGroupName)
	}
	return map[string]any{"TargetGroups": L([]*DBProxyTargetGroup{p.group()})}, nil
}

func (s *Service) modifyTargetGroup(c *core.Ctx, in *proxyInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, err := s.readyProxy(c, in.DBProxyName)
	if err != nil {
		return nil, err
	}
	if in.TargetGroupName != "default" {
		return nil, groupGone(in.TargetGroupName)
	}
	if cp := in.ConnectionPoolConfig; cp != nil {
		next := p.Pool
		set(&next.MaxConnectionsPercent, cp.MaxConnectionsPercent)
		set(&next.MaxIdleConnectionsPercent, cp.MaxIdleConnectionsPercent)
		set(&next.ConnectionBorrowTimeout, cp.ConnectionBorrowTimeout)
		set(&next.InitQuery, cp.InitQuery)
		if cp.SessionPinningFilters != nil {
			next.SessionPinningFilters = cp.SessionPinningFilters
		}
		if next.MaxConnectionsPercent < 1 || next.MaxConnectionsPercent > 100 {
			return nil, invalid("MaxConnectionsPercent must be between 1 and 100")
		}
		if next.MaxConnectionsPercent < next.MaxIdleConnectionsPercent {
			return nil, combo("MaxConnectionsPercent %d must be greater than MaxIdleConnectionsPercent %d", next.MaxConnectionsPercent, next.MaxIdleConnectionsPercent)
		}
		p.Pool = next
	}
	p.UpdatedDate = time.Now().UTC()
	return map[string]any{"DBProxyTargetGroup": p.group()}, nil
}

func (s *Service) describeTargets(c *core.Ctx, in *proxyInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, err := s.dbProxy(c, in.DBProxyName)
	if err != nil {
		return nil, err
	}
	if in.TargetGroupName != "" && in.TargetGroupName != "default" {
		return nil, groupGone(in.TargetGroupName)
	}
	return map[string]any{"Targets": L(slices.Clone(p.Targets))}, nil
}

func (s *Service) registerTargets(c *core.Ctx, in *proxyInput) (any, error) {
	remove := c.Op == "DeregisterDBProxyTargets"
	s.mu.Lock()
	defer s.mu.Unlock()
	p, err := s.readyProxy(c, in.DBProxyName)
	if err != nil {
		return nil, err
	}
	if in.TargetGroupName != "" && in.TargetGroupName != "default" {
		return nil, groupGone(in.TargetGroupName)
	}
	var out []ProxyTarget
	for _, id := range in.DBInstanceIdentifiers {
		i := s.st.Instances[key(c, ident(id))]
		if i == nil {
			return nil, core.Errorf(404, "DBInstanceNotFound", "DBInstance not found: %s", id)
		}
		t := ProxyTarget{TargetArn: i.DBInstanceArn, Endpoint: "localhost", RdsResourceId: i.DBInstanceIdentifier, Type: "RDS_INSTANCE", Role: "READ_WRITE"}
		if e := s.view(c, i).Endpoint; e != nil {
			t.Port = e.Port
		}
		out = append(out, t)
	}
	for _, id := range in.DBClusterIdentifiers {
		cl := s.st.Clusters[key(c, ident(id))]
		if cl == nil {
			return nil, core.Errorf(404, "DBClusterNotFoundFault", "DBCluster not found: %s", id)
		}
		out = append(out, ProxyTarget{TargetArn: cl.DBClusterArn, Endpoint: "localhost", TrackedClusterId: cl.DBClusterIdentifier, RdsResourceId: cl.DBClusterIdentifier, Port: cl.Port, Type: "TRACKED_CLUSTER", Role: "READ_WRITE"})
		for _, m := range s.clusterView(c, cl).DBClusterMembers { // RDS finds each member of the cluster as a target of its own
			role := "READ_ONLY"
			if m.IsClusterWriter {
				role = "READ_WRITE"
			}
			out = append(out, ProxyTarget{TargetArn: c.ARN("rds", "db:"+m.DBInstanceIdentifier), Endpoint: "localhost", TrackedClusterId: cl.DBClusterIdentifier,
				RdsResourceId: m.DBInstanceIdentifier, Port: cl.Port, Type: "RDS_INSTANCE", Role: role})
		}
	}
	for i := range out {
		out[i].TargetHealth.State = "AVAILABLE"
		at := slices.IndexFunc(p.Targets, func(t ProxyTarget) bool { return t.TargetArn == out[i].TargetArn })
		switch {
		case remove && at < 0:
			return nil, core.Errorf(404, "DBProxyTargetNotFoundFault", "Missing targets")
		case remove:
			p.Targets = slices.Delete(p.Targets, at, at+1)
		case at >= 0:
			return nil, core.Errorf(400, "DBProxyTargetAlreadyRegisteredFault", "Target %s is already registered with proxy %s.", out[i].RdsResourceId, p.DBProxyName)
		default:
			p.Targets = append(p.Targets, out[i])
		}
	}
	if remove {
		return nil, nil
	}
	return map[string]any{"DBProxyTargets": L(out)}, nil
}

// ---- proxy endpoints ----

func endpointMissing(name string) error {
	return core.Errorf(404, "DBProxyEndpointNotFoundFault", "DBProxyEndpoint '%s' not found.", name)
}

// defaultEndpoint is the endpoint every proxy has.
func (p *DBProxy) defaultEndpoint() *DBProxyEndpoint {
	v := p.view()
	return &DBProxyEndpoint{DBProxyEndpointName: p.DBProxyName, DBProxyEndpointArn: strings.Replace(p.DBProxyArn, ":db-proxy:", ":db-proxy-endpoint:", 1),
		DBProxyName: p.DBProxyName, Status: v.Status, VpcId: p.VpcId, VpcSecurityGroupIds: p.VpcSecurityGroupIds, VpcSubnetIds: p.VpcSubnetIds,
		Endpoint: v.Endpoint, TargetRole: "READ_WRITE", IsDefault: true, CreatedDate: p.CreatedDate, EndpointNetworkType: p.EndpointNetworkType}
}

func (s *Service) createProxyEndpoint(c *core.Ctx, in *proxyInput) (any, error) {
	if err := ValidID("DBProxyEndpointName", in.DBProxyEndpointName, 63); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p, err := s.dbProxy(c, in.DBProxyName)
	if err != nil {
		return nil, err
	}
	if _, err := s.readyProxy(c, in.DBProxyName); err != nil {
		return nil, err
	}
	if in.TargetRole != "" && in.TargetRole != "READ_WRITE" && in.TargetRole != "READ_ONLY" {
		return nil, invalid("Invalid TargetRole: %s", in.TargetRole)
	}
	if slices.ContainsFunc(p.Endpoints, func(e *DBProxyEndpoint) bool { return strings.EqualFold(e.DBProxyEndpointName, in.DBProxyEndpointName) }) ||
		strings.EqualFold(p.DBProxyName, in.DBProxyEndpointName) {
		return nil, core.Errorf(400, "DBProxyEndpointAlreadyExistsFault", "DBProxyEndpoint '%s' already exists", in.DBProxyEndpointName)
	}
	e := &DBProxyEndpoint{DBProxyEndpointName: in.DBProxyEndpointName, DBProxyName: p.DBProxyName, Status: "available", VpcId: p.VpcId,
		VpcSecurityGroupIds: cmpSlice(in.VpcSecurityGroupIds, p.VpcSecurityGroupIds), VpcSubnetIds: cmpSlice(in.VpcSubnetIds, p.VpcSubnetIds),
		TargetRole: cmpOr(in.TargetRole, "READ_WRITE"), CreatedDate: time.Now().UTC(), EndpointNetworkType: cmpOr(in.EndpointNetworkType, "IPV4"),
		DBProxyEndpointArn: c.ARN("rds", "db-proxy-endpoint:prx-endpoint-"+core.RandString(17, "abcdefghijklmnopqrstuvwxyz0123456789"))}
	e.Endpoint = e.DBProxyEndpointName + ".endpoint.proxy-" + strings.ToLower(p.DBProxyArn[len(p.DBProxyArn)-12:]) + ".rds.localhost"
	p.Endpoints = append(p.Endpoints, e)
	return map[string]any{"DBProxyEndpoint": Clone(e)}, nil
}

func cmpSlice(a, b []string) []string {
	if len(a) > 0 {
		return a
	}
	return b
}

func (s *Service) describeProxyEndpoints(c *core.Ctx, in *proxyInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var list []*DBProxyEndpoint
	if in.DBProxyName != "" {
		p, err := s.dbProxy(c, in.DBProxyName)
		if err != nil {
			return nil, err
		}
		list = append(append(list, p.defaultEndpoint()), p.Endpoints...)
	} else {
		for k, p := range s.st.Proxies {
			if mine(c, k) {
				list = append(append(list, p.defaultEndpoint()), p.Endpoints...)
			}
		}
	}
	if in.DBProxyEndpointName != "" {
		list = slices.DeleteFunc(list, func(e *DBProxyEndpoint) bool {
			return !strings.EqualFold(e.DBProxyEndpointName, in.DBProxyEndpointName)
		})
		if len(list) == 0 {
			return nil, endpointMissing(in.DBProxyEndpointName)
		}
	}
	list, marker := Page(list, func(e *DBProxyEndpoint) string { return e.DBProxyName + "/" + e.DBProxyEndpointName }, in.Marker, 0)
	return map[string]any{"DBProxyEndpoints": L(list), "Marker": marker}, nil
}

// endpointOf finds a custom endpoint by name over every proxy of the account; lock held.
func (s *Service) endpointOf(c *core.Ctx, name string) (*DBProxy, int) {
	for k, p := range s.st.Proxies {
		if !mine(c, k) {
			continue
		}
		if at := slices.IndexFunc(p.Endpoints, func(e *DBProxyEndpoint) bool { return strings.EqualFold(e.DBProxyEndpointName, name) }); at >= 0 {
			return p, at
		}
	}
	return nil, -1
}

func (s *Service) modifyProxyEndpoint(c *core.Ctx, in *proxyInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, at := s.endpointOf(c, in.DBProxyEndpointName)
	if at < 0 {
		return nil, endpointMissing(in.DBProxyEndpointName)
	}
	e := p.Endpoints[at]
	if nn := in.NewDBProxyEndpointName; nn != "" && !strings.EqualFold(nn, e.DBProxyEndpointName) {
		if err := ValidID("NewDBProxyEndpointName", nn, 63); err != nil {
			return nil, err
		}
		if o, _ := s.endpointOf(c, nn); o != nil {
			return nil, core.Errorf(400, "DBProxyEndpointAlreadyExistsFault", "DBProxyEndpoint '%s' already exists", nn)
		}
		e.DBProxyEndpointName = nn
		e.Endpoint = nn + ".endpoint.proxy-" + strings.ToLower(p.DBProxyArn[len(p.DBProxyArn)-12:]) + ".rds.localhost"
	}
	if in.VpcSecurityGroupIds != nil {
		e.VpcSecurityGroupIds = in.VpcSecurityGroupIds
	}
	return map[string]any{"DBProxyEndpoint": Clone(e)}, nil
}

func (s *Service) deleteProxyEndpoint(c *core.Ctx, in *proxyInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, at := s.endpointOf(c, in.DBProxyEndpointName)
	if at < 0 {
		return nil, endpointMissing(in.DBProxyEndpointName)
	}
	v := Clone(p.Endpoints[at])
	v.Status = "deleting"
	p.Endpoints = slices.Delete(p.Endpoints, at, at+1)
	return map[string]any{"DBProxyEndpoint": v}, nil
}
