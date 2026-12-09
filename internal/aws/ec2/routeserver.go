package ec2

// VPC Route Server: route servers, their VPC association, endpoints, BGP peers and
// route table propagation. No BGP session ever comes up, so the routing database
// is empty. A deleted object stays visible in state "deleted".

import (
	"fmt"
	"net"
	"slices"

	"github.com/nrndev/pogi/internal/core"
)

type RouteServer struct {
	RouteServerId           string `xml:"routeServerId"`
	AmazonSideAsn           int64  `xml:"amazonSideAsn"`
	State                   string `xml:"state"`
	TagSet                  []Tag  `xml:"tagSet>item" json:"-"`
	PersistRoutesState      string `xml:"persistRoutesState"`
	PersistRoutesDuration   *int64 `xml:"persistRoutesDuration"`
	SnsNotificationsEnabled bool   `xml:"snsNotificationsEnabled"`
	SnsTopicArn             string `xml:"snsTopicArn,omitempty"`

	VpcId string `xml:"-"` // the associated VPC
}

func (rs *RouteServer) view() (string, *[]Tag, map[string][]string) {
	return rs.RouteServerId, &rs.TagSet, map[string][]string{"route-server-id": {rs.RouteServerId}, "state": {rs.State}, "persist-routes-state": {rs.PersistRoutesState}}
}

type RouteServerEndpoint struct {
	RouteServerId         string `xml:"routeServerId"`
	RouteServerEndpointId string `xml:"routeServerEndpointId"`
	VpcId                 string `xml:"vpcId"`
	SubnetId              string `xml:"subnetId"`
	EniId                 string `xml:"eniId"`
	EniAddress            string `xml:"eniAddress"`
	State                 string `xml:"state"`
	FailureReason         string `xml:"failureReason,omitempty"`
	TagSet                []Tag  `xml:"tagSet>item" json:"-"`
}

func (e *RouteServerEndpoint) view() (string, *[]Tag, map[string][]string) {
	return e.RouteServerEndpointId, &e.TagSet, map[string][]string{"route-server-endpoint-id": {e.RouteServerEndpointId}, "route-server-id": {e.RouteServerId},
		"vpc-id": {e.VpcId}, "subnet-id": {e.SubnetId}, "state": {e.State}, "eni-id": {e.EniId}}
}

type bgpOptions struct {
	PeerAsn               int64  `xml:"peerAsn"`
	PeerLivenessDetection string `xml:"peerLivenessDetection,omitempty"`
}

type RouteServerPeer struct {
	RouteServerPeerId     string     `xml:"routeServerPeerId"`
	RouteServerEndpointId string     `xml:"routeServerEndpointId"`
	RouteServerId         string     `xml:"routeServerId"`
	VpcId                 string     `xml:"vpcId"`
	SubnetId              string     `xml:"subnetId"`
	State                 string     `xml:"state"`
	FailureReason         string     `xml:"failureReason,omitempty"`
	EndpointEniId         string     `xml:"endpointEniId"`
	EndpointEniAddress    string     `xml:"endpointEniAddress"`
	PeerAddress           string     `xml:"peerAddress"`
	BgpOptions            bgpOptions `xml:"bgpOptions"`
	BgpStatus             struct {
		Status string `xml:"status"`
	} `xml:"bgpStatus"`
	BfdStatus struct {
		Status string `xml:"status"`
	} `xml:"bfdStatus"`
	TagSet []Tag `xml:"tagSet>item" json:"-"`
}

func (p *RouteServerPeer) view() (string, *[]Tag, map[string][]string) {
	return p.RouteServerPeerId, &p.TagSet, map[string][]string{"route-server-peer-id": {p.RouteServerPeerId}, "route-server-endpoint-id": {p.RouteServerEndpointId},
		"route-server-id": {p.RouteServerId}, "vpc-id": {p.VpcId}, "subnet-id": {p.SubnetId}, "state": {p.State}}
}

type rsState struct {
	Servers   map[string]*RouteServer         `json:"servers"`
	Endpoints map[string]*RouteServerEndpoint `json:"endpoints"`
	Peers     map[string]*RouteServerPeer     `json:"peers"`
	Props     map[string][]string             `json:"props"` // route server id → route table ids
}

func (e *extras) rs() *rsState {
	if e.RouteServers == nil {
		e.RouteServers = &rsState{}
	}
	x := e.RouteServers
	fill(&x.Servers)
	fill(&x.Endpoints)
	fill(&x.Peers)
	if x.Props == nil {
		x.Props = map[string][]string{}
	}
	return x
}

func (x *rsState) server(id string) (*RouteServer, error) {
	if rs := x.Servers[id]; rs != nil {
		return rs, nil
	}
	return nil, notFoundID("InvalidRouteServerId.NotFound", "route-server", id)
}

// liveServer is a server that is not deleted.
func (x *rsState) liveServer(id string) (*RouteServer, error) {
	rs, err := x.server(id)
	if err != nil {
		return nil, err
	}
	if rs.State != "available" {
		return nil, core.Errorf(400, "IncorrectState", "Route Server %s is in an invalid state.", id)
	}
	return rs, nil
}

func checkAsn(name string, v int64) error {
	if v < 1 || v > 4294967295 {
		return invalid("Value (%s) for %d is invalid.", name, v)
	}
	return nil
}

func (s *Service) createRouteServer(c *core.Ctx, in *struct {
	AmazonSideAsn           int64
	PersistRoutes           string
	PersistRoutesDuration   *int64
	SnsNotificationsEnabled bool
	TagSpecifications       []tagSpec `query:"TagSpecification"`
}) (any, error) {
	if err := checkAsn("AmazonSideAsn", in.AmazonSideAsn); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	rs := &RouteServer{RouteServerId: newID("rs"), AmazonSideAsn: in.AmazonSideAsn, State: "available", PersistRoutesState: "disabled", SnsNotificationsEnabled: in.SnsNotificationsEnabled}
	if err := rs.persist(in.PersistRoutes, in.PersistRoutesDuration); err != nil {
		return nil, err
	}
	r.x().rs().Servers[rs.RouteServerId] = rs
	r.tag(rs.RouteServerId, typed(in.TagSpecifications, "route-server"))
	return &struct {
		Header
		RouteServer RouteServer `xml:"routeServer"`
	}{RouteServer: withTags(r, rs, (*RouteServer).view)}, nil
}

// persist applies the PersistRoutes setting and its duration (1 to 5 minutes, only with enable).
func (rs *RouteServer) persist(mode string, dur *int64) error {
	if mode != "" && !slices.Contains([]string{"enable", "disable", "reset"}, mode) {
		return invalid("Value (%s) for parameter persistRoutes is invalid. Value must be enable, disable or reset.", mode)
	}
	if dur != nil && (mode != "enable" || *dur < 1 || *dur > 5) {
		return invalid("Persist routes time is invalid for this operation.")
	}
	switch mode {
	case "enable":
		rs.PersistRoutesState = "enabled"
		d := int64(1)
		if dur != nil {
			d = *dur
		}
		rs.PersistRoutesDuration = &d
	case "disable":
		rs.PersistRoutesState, rs.PersistRoutesDuration = "disabled", nil
	}
	return nil
}

func (s *Service) describeRouteServers(c *core.Ctx, in *struct {
	Ids     []string `query:"RouteServerId"`
	Filters []filter `query:"Filter"`
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	x := r.x().rs()
	_, _, served := (&RouteServer{}).view()
	if err := checkFilters(in.Filters, served); err != nil {
		return nil, err
	}
	if id := firstMissing(in.Ids, x.Servers); id != "" {
		return nil, notFoundID("InvalidRouteServerId.NotFound", "route-server", id)
	}
	list, _ := describe(r, x.Servers, in.Ids, in.Filters, "", "", (*RouteServer).view)
	return &struct {
		Header
		List []RouteServer `xml:"routeServerSet>item"`
	}{List: list}, nil
}

func (s *Service) modifyRouteServer(c *core.Ctx, in *struct {
	RouteServerId, PersistRoutes string
	PersistRoutesDuration        *int64
	SnsNotificationsEnabled      *bool
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	rs, err := r.x().rs().liveServer(in.RouteServerId)
	if err != nil {
		return nil, err
	}
	n := *rs
	if err := n.persist(in.PersistRoutes, in.PersistRoutesDuration); err != nil {
		return nil, err
	}
	rs.PersistRoutesState, rs.PersistRoutesDuration = n.PersistRoutesState, n.PersistRoutesDuration
	if in.SnsNotificationsEnabled != nil {
		rs.SnsNotificationsEnabled = *in.SnsNotificationsEnabled
	}
	return &struct {
		Header
		RouteServer RouteServer `xml:"routeServer"`
	}{RouteServer: withTags(r, rs, (*RouteServer).view)}, nil
}

func (s *Service) deleteRouteServer(c *core.Ctx, in *struct{ RouteServerId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	x := r.x().rs()
	rs, err := x.liveServer(in.RouteServerId)
	if err != nil {
		return nil, err
	}
	if rs.VpcId != "" {
		return nil, core.Errorf(400, "IncorrectState", "Route Server has non-deleted association with VPC: %s.", rs.VpcId)
	}
	rs.State = "deleted"
	delete(x.Props, rs.RouteServerId)
	return &struct {
		Header
		RouteServer RouteServer `xml:"routeServer"`
	}{RouteServer: withTags(r, rs, (*RouteServer).view)}, nil
}

type rsAssoc struct {
	RouteServerId string `xml:"routeServerId"`
	VpcId         string `xml:"vpcId"`
	State         string `xml:"state"`
}

func (s *Service) associateRouteServer(c *core.Ctx, in *struct{ RouteServerId, VpcId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	rs, err := r.x().rs().liveServer(in.RouteServerId)
	if err != nil {
		return nil, err
	}
	if _, err := r.vpc(in.VpcId); err != nil {
		return nil, err
	}
	if rs.VpcId != "" && rs.VpcId != in.VpcId {
		return nil, core.Errorf(400, "InvalidRouteServerId.AlreadyAssociated", "Route Server %s is already associated with VPC %s.", rs.RouteServerId, rs.VpcId)
	}
	rs.VpcId = in.VpcId
	return &struct {
		Header
		A rsAssoc `xml:"routeServerAssociation"`
	}{A: rsAssoc{rs.RouteServerId, rs.VpcId, "associated"}}, nil
}

func (s *Service) disassociateRouteServer(c *core.Ctx, in *struct{ RouteServerId, VpcId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	x := r.x().rs()
	rs, err := x.liveServer(in.RouteServerId)
	if err != nil {
		return nil, err
	}
	if _, err := r.vpc(in.VpcId); err != nil {
		return nil, err
	}
	if rs.VpcId != in.VpcId {
		return nil, core.Errorf(400, "InvalidRouteServerId.NotAssociated", "Route Server %s is not associated with VPC %s.", rs.RouteServerId, in.VpcId)
	}
	rs.VpcId = ""
	delete(x.Props, rs.RouteServerId)
	return &struct {
		Header
		A rsAssoc `xml:"routeServerAssociation"`
	}{A: rsAssoc{rs.RouteServerId, in.VpcId, "disassociated"}}, nil
}

func (s *Service) getRouteServerAssociations(c *core.Ctx, in *struct{ RouteServerId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rs, err := s.reg(c).x().rs().server(in.RouteServerId)
	if err != nil {
		return nil, err
	}
	out := &struct {
		Header
		List []rsAssoc `xml:"routeServerAssociationSet>item"`
	}{}
	if rs.VpcId != "" {
		out.List = append(out.List, rsAssoc{rs.RouteServerId, rs.VpcId, "associated"})
	}
	return out, nil
}

// ---- propagation ----

type rsProp struct {
	RouteServerId string `xml:"routeServerId"`
	RouteTableId  string `xml:"routeTableId"`
	State         string `xml:"state"`
}

func (s *Service) routeServerPropagation(enable bool) func(*core.Ctx, *struct{ RouteServerId, RouteTableId string }) (any, error) {
	return func(c *core.Ctx, in *struct{ RouteServerId, RouteTableId string }) (any, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		r := s.reg(c)
		x := r.x().rs()
		rs, err := x.liveServer(in.RouteServerId)
		if err != nil {
			return nil, err
		}
		t := r.Tables[in.RouteTableId]
		if t == nil {
			return nil, core.Errorf(400, "InvalidRouteTableID.NotFound", "The routeTable ID '%s' does not exist", in.RouteTableId)
		}
		if rs.VpcId == "" || rs.VpcId != t.VpcId {
			msg := fmt.Sprintf("Route Server %s is not associated with a VPC.", rs.RouteServerId)
			if rs.VpcId != "" {
				msg = fmt.Sprintf("Route Server %s is not associated with VPC %s.", rs.RouteServerId, t.VpcId)
			}
			return nil, core.Errorf(400, "InvalidRouteServerId.NotAssociated", "%s", msg)
		}
		has := slices.Contains(x.Props[rs.RouteServerId], t.RouteTableId)
		state := "available"
		switch {
		case enable && !has:
			x.Props[rs.RouteServerId] = append(x.Props[rs.RouteServerId], t.RouteTableId)
		case !enable && !has:
			return nil, core.Errorf(400, "InvalidRouteServerId.NotPropagated", "Route Server %s is not propagating to route table %s.", rs.RouteServerId, t.RouteTableId)
		case !enable:
			x.Props[rs.RouteServerId] = slices.DeleteFunc(x.Props[rs.RouteServerId], func(id string) bool { return id == t.RouteTableId })
			state = "deleting"
		}
		return &struct {
			Header
			P rsProp `xml:"routeServerPropagation"`
		}{P: rsProp{rs.RouteServerId, t.RouteTableId, state}}, nil
	}
}

func (s *Service) getRouteServerPropagations(c *core.Ctx, in *struct{ RouteServerId, RouteTableId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	x := s.reg(c).x().rs()
	rs, err := x.server(in.RouteServerId)
	if err != nil {
		return nil, err
	}
	out := &struct {
		Header
		List []rsProp `xml:"routeServerPropagationSet>item"`
	}{}
	for _, id := range x.Props[rs.RouteServerId] {
		if in.RouteTableId == "" || in.RouteTableId == id {
			out.List = append(out.List, rsProp{rs.RouteServerId, id, "available"})
		}
	}
	return out, nil
}

func (s *Service) getRouteServerRoutingDatabase(c *core.Ctx, in *struct{ RouteServerId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.reg(c).x().rs().server(in.RouteServerId); err != nil {
		return nil, err
	}
	return &struct {
		Header
		Persisted bool       `xml:"areRoutesPersisted"`
		Routes    []struct{} `xml:"routeSet>item"`
	}{}, nil
}

// ---- endpoints and peers ----

func (s *Service) createRouteServerEndpoint(c *core.Ctx, in *struct {
	RouteServerId, SubnetId string
	TagSpecifications       []tagSpec `query:"TagSpecification"`
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	x := r.x().rs()
	rs, err := x.liveServer(in.RouteServerId)
	if err != nil {
		return nil, err
	}
	sn := r.Subnets[in.SubnetId]
	if sn == nil {
		return nil, core.Errorf(400, "InvalidSubnetID.NotFound", "The subnet ID '%s' does not exist", in.SubnetId)
	}
	if rs.VpcId == "" {
		return nil, core.Errorf(400, "InvalidRouteServerId.NotAssociated", "Route Server %s is not associated with a VPC.", rs.RouteServerId)
	}
	if sn.VpcId != rs.VpcId {
		return nil, invalid("Subnet %s is not in VPC %s, which route server %s is associated with.", sn.SubnetId, rs.VpcId, rs.RouteServerId)
	}
	n := 0
	for _, o := range x.Endpoints {
		if o.SubnetId == sn.SubnetId {
			n++
		}
	}
	ep := &RouteServerEndpoint{RouteServerId: rs.RouteServerId, RouteServerEndpointId: newID("rse"), VpcId: sn.VpcId, SubnetId: sn.SubnetId, EniId: newID("eni"),
		EniAddress: hostIn(sn.CidrBlock, 100+n), State: "available"}
	x.Endpoints[ep.RouteServerEndpointId] = ep
	r.tag(ep.RouteServerEndpointId, typed(in.TagSpecifications, "route-server-endpoint"))
	return &struct {
		Header
		E RouteServerEndpoint `xml:"routeServerEndpoint"`
	}{E: withTags(r, ep, (*RouteServerEndpoint).view)}, nil
}

// hostIn is the n-th address of a CIDR.
func hostIn(cidr string, n int) string {
	_, ipn, err := net.ParseCIDR(cidr)
	if err != nil {
		return ""
	}
	ip := slices.Clone(ipn.IP.To4())
	if ip == nil {
		return ""
	}
	ip[3] += byte(n)
	return ip.String()
}

func (s *Service) describeRouteServerEndpoints(c *core.Ctx, in *struct {
	Ids     []string `query:"RouteServerEndpointId"`
	Filters []filter `query:"Filter"`
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	x := r.x().rs()
	_, _, served := (&RouteServerEndpoint{}).view()
	if err := checkFilters(in.Filters, served); err != nil {
		return nil, err
	}
	if id := firstMissing(in.Ids, x.Endpoints); id != "" {
		return nil, notFoundID("InvalidRouteServerEndpointId.NotFound", "route-server-endpoint", id)
	}
	list, _ := describe(r, x.Endpoints, in.Ids, in.Filters, "", "", (*RouteServerEndpoint).view)
	return &struct {
		Header
		List []RouteServerEndpoint `xml:"routeServerEndpointSet>item"`
	}{List: list}, nil
}

func (s *Service) deleteRouteServerEndpoint(c *core.Ctx, in *struct{ RouteServerEndpointId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	x := r.x().rs()
	ep := x.Endpoints[in.RouteServerEndpointId]
	if ep == nil {
		return nil, notFoundID("InvalidRouteServerEndpointId.NotFound", "route-server-endpoint", in.RouteServerEndpointId)
	}
	if ep.State != "available" {
		return nil, core.Errorf(400, "IncorrectState", "Route Server Endpoint %s is in an invalid state.", ep.RouteServerEndpointId)
	}
	for _, id := range core.SortedKeys(x.Peers) {
		if p := x.Peers[id]; p.RouteServerEndpointId == ep.RouteServerEndpointId && p.State == "available" {
			return nil, core.Errorf(400, "IncorrectState", "Route Server Endpoint has non-deleted Route Server Peer: %s.", p.RouteServerPeerId)
		}
	}
	ep.State = "deleted"
	return &struct {
		Header
		E RouteServerEndpoint `xml:"routeServerEndpoint"`
	}{E: withTags(r, ep, (*RouteServerEndpoint).view)}, nil
}

func (s *Service) createRouteServerPeer(c *core.Ctx, in *struct {
	RouteServerEndpointId, PeerAddress string
	BgpOptions                         bgpOptions
	TagSpecifications                  []tagSpec `query:"TagSpecification"`
}) (any, error) {
	if err := checkAsn("PeerAsn", in.BgpOptions.PeerAsn); err != nil {
		return nil, err
	}
	if ip := net.ParseIP(in.PeerAddress); ip == nil || ip.To4() == nil {
		return nil, invalid("Value (%s) for parameter peerAddress is invalid. This is not a valid IPv4 address.", in.PeerAddress)
	}
	if d := in.BgpOptions.PeerLivenessDetection; d != "" && d != "bgp-keepalive" && d != "bfd" {
		return nil, invalid("Value (%s) for parameter peerLivenessDetection is invalid. Value must be bgp-keepalive or bfd.", d)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	x := r.x().rs()
	ep := x.Endpoints[in.RouteServerEndpointId]
	if ep == nil {
		return nil, notFoundID("InvalidRouteServerEndpointId.NotFound", "route-server-endpoint", in.RouteServerEndpointId)
	}
	if ep.State != "available" {
		return nil, core.Errorf(400, "IncorrectState", "Route Server Endpoint %s is in an invalid state.", ep.RouteServerEndpointId)
	}
	p := &RouteServerPeer{RouteServerPeerId: newID("rsp"), RouteServerEndpointId: ep.RouteServerEndpointId, RouteServerId: ep.RouteServerId, VpcId: ep.VpcId,
		SubnetId: ep.SubnetId, State: "available", EndpointEniId: ep.EniId, EndpointEniAddress: ep.EniAddress, PeerAddress: in.PeerAddress, BgpOptions: in.BgpOptions}
	if p.BgpOptions.PeerLivenessDetection == "" {
		p.BgpOptions.PeerLivenessDetection = "bgp-keepalive"
	}
	p.BgpStatus.Status = "down"
	p.BfdStatus.Status = "down"
	x.Peers[p.RouteServerPeerId] = p
	r.tag(p.RouteServerPeerId, typed(in.TagSpecifications, "route-server-peer"))
	return &struct {
		Header
		P RouteServerPeer `xml:"routeServerPeer"`
	}{P: withTags(r, p, (*RouteServerPeer).view)}, nil
}

func (s *Service) describeRouteServerPeers(c *core.Ctx, in *struct {
	Ids     []string `query:"RouteServerPeerId"`
	Filters []filter `query:"Filter"`
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	x := r.x().rs()
	_, _, served := (&RouteServerPeer{}).view()
	if err := checkFilters(in.Filters, served); err != nil {
		return nil, err
	}
	if id := firstMissing(in.Ids, x.Peers); id != "" {
		return nil, notFoundID("InvalidRouteServerPeerId.NotFound", "route-server-peer", id)
	}
	list, _ := describe(r, x.Peers, in.Ids, in.Filters, "", "", (*RouteServerPeer).view)
	return &struct {
		Header
		List []RouteServerPeer `xml:"routeServerPeerSet>item"`
	}{List: list}, nil
}

func (s *Service) deleteRouteServerPeer(c *core.Ctx, in *struct{ RouteServerPeerId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	p := r.x().rs().Peers[in.RouteServerPeerId]
	if p == nil {
		return nil, notFoundID("InvalidRouteServerPeerId.NotFound", "route-server-peer", in.RouteServerPeerId)
	}
	if p.State != "available" {
		return nil, core.Errorf(400, "IncorrectState", "Route Server Peer %s is in an invalid state.", p.RouteServerPeerId)
	}
	p.State = "deleted"
	return &struct {
		Header
		P RouteServerPeer `xml:"routeServerPeer"`
	}{P: withTags(r, p, (*RouteServerPeer).view)}, nil
}

func (s *Service) routeServerOps() map[string]core.Handler {
	return map[string]core.Handler{
		"CreateRouteServer": core.H(s.createRouteServer), "DescribeRouteServers": core.H(s.describeRouteServers), "ModifyRouteServer": core.H(s.modifyRouteServer),
		"DeleteRouteServer": core.H(s.deleteRouteServer), "AssociateRouteServer": core.H(s.associateRouteServer), "DisassociateRouteServer": core.H(s.disassociateRouteServer),
		"GetRouteServerAssociations": core.H(s.getRouteServerAssociations), "EnableRouteServerPropagation": core.H(s.routeServerPropagation(true)),
		"DisableRouteServerPropagation": core.H(s.routeServerPropagation(false)), "GetRouteServerPropagations": core.H(s.getRouteServerPropagations),
		"GetRouteServerRoutingDatabase": core.H(s.getRouteServerRoutingDatabase),
		"CreateRouteServerEndpoint":     core.H(s.createRouteServerEndpoint), "DescribeRouteServerEndpoints": core.H(s.describeRouteServerEndpoints),
		"DeleteRouteServerEndpoint": core.H(s.deleteRouteServerEndpoint), "CreateRouteServerPeer": core.H(s.createRouteServerPeer),
		"DescribeRouteServerPeers": core.H(s.describeRouteServerPeers), "DeleteRouteServerPeer": core.H(s.deleteRouteServerPeer),
	}
}
