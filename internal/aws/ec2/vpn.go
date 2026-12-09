package ec2

// Site-to-site VPN: customer gateways, virtual private gateways, VPN connections with
// two tunnels each, static routes, tunnel options, and VPN concentrators. No tunnel
// ever comes up, so each reports DOWN. Deleted objects stay visible in state "deleted"
// and answer NotFound to any change.

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

type CustomerGateway struct {
	CustomerGatewayId  string `xml:"customerGatewayId"`
	State              string `xml:"state"`
	Type               string `xml:"type"`
	IpAddress          string `xml:"ipAddress,omitempty"`
	BgpAsn             string `xml:"bgpAsn,omitempty"`
	CertificateArn     string `xml:"certificateArn,omitempty"`
	DeviceName         string `xml:"deviceName,omitempty"`
	CertificatePinning bool   `xml:"certificatePinning"`
	TagSet             []Tag  `xml:"tagSet>item" json:"-"`
}

func (g *CustomerGateway) view() (string, *[]Tag, map[string][]string) {
	return g.CustomerGatewayId, &g.TagSet, map[string][]string{"customer-gateway-id": {g.CustomerGatewayId}, "state": {g.State}, "type": {g.Type},
		"ip-address": {g.IpAddress}, "bgp-asn": {g.BgpAsn}, "certificate-arn": {g.CertificateArn}}
}

type vgwAttachment struct {
	VpcId string `xml:"vpcId"`
	State string `xml:"state"`
}

type VpnGateway struct {
	VpnGatewayId     string          `xml:"vpnGatewayId"`
	State            string          `xml:"state"`
	Type             string          `xml:"type"`
	AvailabilityZone string          `xml:"availabilityZone,omitempty"`
	VpcAttachments   []vgwAttachment `xml:"attachments>item"`
	AmazonSideAsn    int64           `xml:"amazonSideAsn"`
	TagSet           []Tag           `xml:"tagSet>item" json:"-"`
}

func (g *VpnGateway) view() (string, *[]Tag, map[string][]string) {
	var vpcs, sts []string
	for _, a := range g.VpcAttachments {
		vpcs, sts = append(vpcs, a.VpcId), append(sts, a.State)
	}
	return g.VpnGatewayId, &g.TagSet, map[string][]string{"vpn-gateway-id": {g.VpnGatewayId}, "state": {g.State}, "type": {g.Type},
		"availability-zone": {g.AvailabilityZone}, "attachment.vpc-id": vpcs, "attachment.state": sts, "amazon-side-asn": {strconv.FormatInt(g.AmazonSideAsn, 10)}}
}

type vpnTunnelOpt struct {
	OutsideIpAddress       string `xml:"outsideIpAddress"`
	TunnelInsideCidr       string `xml:"tunnelInsideCidr"`
	PreSharedKey           string `xml:"preSharedKey"`
	Phase1LifetimeSeconds  int    `xml:"phase1LifetimeSeconds"`
	Phase2LifetimeSeconds  int    `xml:"phase2LifetimeSeconds"`
	RekeyMarginTimeSeconds int    `xml:"rekeyMarginTimeSeconds"`
	RekeyFuzzPercentage    int    `xml:"rekeyFuzzPercentage"`
	ReplayWindowSize       int    `xml:"replayWindowSize"`
	DpdTimeoutSeconds      int    `xml:"dpdTimeoutSeconds"`
	DpdTimeoutAction       string `xml:"dpdTimeoutAction"`
	StartupAction          string `xml:"startupAction"`
}

type vpnOptions struct {
	EnableAcceleration    bool           `xml:"enableAcceleration"`
	StaticRoutesOnly      bool           `xml:"staticRoutesOnly"`
	LocalIpv4NetworkCidr  string         `xml:"localIpv4NetworkCidr"`
	RemoteIpv4NetworkCidr string         `xml:"remoteIpv4NetworkCidr"`
	LocalIpv6NetworkCidr  string         `xml:"localIpv6NetworkCidr,omitempty"`
	RemoteIpv6NetworkCidr string         `xml:"remoteIpv6NetworkCidr,omitempty"`
	TunnelInsideIpVersion string         `xml:"tunnelInsideIpVersion"`
	TunnelOptions         []vpnTunnelOpt `xml:"tunnelOptionSet>item"`
}

type vpnRoute struct {
	DestinationCidrBlock string `xml:"destinationCidrBlock"`
	Source               string `xml:"source"`
	State                string `xml:"state"`
}

type vpnTelemetry struct {
	OutsideIpAddress   string `xml:"outsideIpAddress"`
	Status             string `xml:"status"`
	LastStatusChange   string `xml:"lastStatusChange"`
	StatusMessage      string `xml:"statusMessage"`
	AcceptedRouteCount int    `xml:"acceptedRouteCount"`
}

type VpnConnection struct {
	VpnConnectionId              string         `xml:"vpnConnectionId"`
	State                        string         `xml:"state"`
	CustomerGatewayConfiguration string         `xml:"customerGatewayConfiguration"`
	Type                         string         `xml:"type"`
	CustomerGatewayId            string         `xml:"customerGatewayId"`
	VpnGatewayId                 string         `xml:"vpnGatewayId,omitempty"`
	TransitGatewayId             string         `xml:"transitGatewayId,omitempty"`
	Category                     string         `xml:"category"`
	VgwTelemetry                 []vpnTelemetry `xml:"vgwTelemetry>item"`
	Options                      vpnOptions     `xml:"options"`
	Routes                       []vpnRoute     `xml:"routes>item"`
	TagSet                       []Tag          `xml:"tagSet>item" json:"-"`
}

func (c *VpnConnection) view() (string, *[]Tag, map[string][]string) {
	var routes []string
	for _, r := range c.Routes {
		routes = append(routes, r.DestinationCidrBlock)
	}
	return c.VpnConnectionId, &c.TagSet, map[string][]string{"vpn-connection-id": {c.VpnConnectionId}, "state": {c.State}, "type": {c.Type},
		"customer-gateway-id": {c.CustomerGatewayId}, "vpn-gateway-id": {c.VpnGatewayId}, "transit-gateway-id": {c.TransitGatewayId},
		"option.static-routes-only": {boolStr(c.Options.StaticRoutesOnly)}, "route.destination-cidr-block": routes}
}

type VpnConcentrator struct {
	VpnConcentratorId string `xml:"vpnConcentratorId"`
	State             string `xml:"state"`
	TransitGatewayId  string `xml:"transitGatewayId"`
	Type              string `xml:"type"`
	TagSet            []Tag  `xml:"tagSet>item" json:"-"`
}

func (c *VpnConcentrator) view() (string, *[]Tag, map[string][]string) {
	return c.VpnConcentratorId, &c.TagSet, map[string][]string{"vpn-concentrator-id": {c.VpnConcentratorId}, "state": {c.State}, "type": {c.Type},
		"transit-gateway-id": {c.TransitGatewayId}}
}

type vpnState struct {
	Customers    map[string]*CustomerGateway `json:"customers"`
	Gateways     map[string]*VpnGateway      `json:"gateways"`
	Connections  map[string]*VpnConnection   `json:"connections"`
	Concentrator map[string]*VpnConcentrator `json:"concentrators"`
}

func (e *extras) vpn() *vpnState {
	if e.Vpn == nil {
		e.Vpn = &vpnState{}
	}
	fill(&e.Vpn.Customers)
	fill(&e.Vpn.Gateways)
	fill(&e.Vpn.Connections)
	fill(&e.Vpn.Concentrator)
	return e.Vpn
}

// liveOf finds an object that has not been deleted; a deleted one answers like an unknown one.
func liveOf[T any](m map[string]*T, id string, state func(*T) string, code, noun string) (*T, error) {
	if p := m[id]; p != nil && state(p) != "deleted" {
		return p, nil
	}
	return nil, core.Errorf(400, code, "The %s ID '%s' does not exist", noun, id)
}

func (m *vpnState) customer(id string) (*CustomerGateway, error) {
	return liveOf(m.Customers, id, func(g *CustomerGateway) string { return g.State }, "InvalidCustomerGatewayID.NotFound", "customerGateway")
}

func (m *vpnState) gateway(id string) (*VpnGateway, error) {
	return liveOf(m.Gateways, id, func(g *VpnGateway) string { return g.State }, "InvalidVpnGatewayID.NotFound", "vpnGateway")
}

func (m *vpnState) connection(id string) (*VpnConnection, error) {
	return liveOf(m.Connections, id, func(c *VpnConnection) string { return c.State }, "InvalidVpnConnectionID.NotFound", "vpnConnection")
}

// connectionOwned is the NotFound that the route, tunnel and sample-config calls give.
func (m *vpnState) connectionOwned(r *region, id string) (*VpnConnection, error) {
	if c := m.Connections[id]; c != nil && c.State != "deleted" {
		return c, nil
	}
	return nil, core.Errorf(400, "InvalidVpnConnectionId", "The specified VpnConnection (%s) for owner (%s) does not exist", id, r.Account)
}

// ---- customer gateways ----

func (s *Service) createCustomerGateway(c *core.Ctx, in *struct {
	Type, IpAddress, PublicIp, CertificateArn, DeviceName string
	BgpAsn                                                string
	TagSpecifications                                     []tagSpec `query:"TagSpecification"`
}) (any, error) {
	if in.Type != "ipsec.1" {
		return nil, invalid("Value (%s) for parameter type is invalid. Unsupported Type.", in.Type)
	}
	ip := cmpOr(in.IpAddress, in.PublicIp)
	if ip == "" && in.CertificateArn == "" {
		return nil, core.Errorf(400, "MissingParameter", "The request must contain the parameter IpAddress")
	}
	if in.BgpAsn != "" {
		if n, err := strconv.ParseInt(in.BgpAsn, 10, 64); err != nil || n < 0 || n > 4294967294 {
			return nil, invalid("Value (%s) for parameter bgpAsn is invalid. Invalid Format.", in.BgpAsn)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	g := &CustomerGateway{CustomerGatewayId: newID("cgw"), State: "available", Type: in.Type, IpAddress: ip, BgpAsn: in.BgpAsn, CertificateArn: in.CertificateArn, DeviceName: in.DeviceName}
	r.x().vpn().Customers[g.CustomerGatewayId] = g
	r.tag(g.CustomerGatewayId, typed(in.TagSpecifications, "customer-gateway"))
	return &struct {
		Header
		G CustomerGateway `xml:"customerGateway"`
	}{G: withTags(r, g, (*CustomerGateway).view)}, nil
}

func (s *Service) describeCustomerGateways(c *core.Ctx, in *struct {
	Ids     []string `query:"CustomerGatewayId"`
	Filters []filter `query:"Filter"`
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	_, _, served := (&CustomerGateway{}).view()
	if err := checkFilters(in.Filters, served); err != nil {
		return nil, err
	}
	list, err := describe(r, r.x().vpn().Customers, in.Ids, in.Filters, "InvalidCustomerGatewayID.NotFound", "customerGateway ID", (*CustomerGateway).view)
	if err != nil {
		return nil, err
	}
	return &struct {
		Header
		List []CustomerGateway `xml:"customerGatewaySet>item"`
	}{List: list}, nil
}

func (s *Service) deleteCustomerGateway(c *core.Ctx, in *struct{ CustomerGatewayId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.reg(c).x().vpn()
	if g := m.Customers[in.CustomerGatewayId]; g != nil && g.State == "deleted" {
		return ok(), nil // deleting it again is accepted
	}
	g, err := m.customer(in.CustomerGatewayId)
	if err != nil {
		return nil, err
	}
	for _, v := range m.Connections {
		if v.CustomerGatewayId == g.CustomerGatewayId && v.State != "deleted" {
			return nil, core.Errorf(400, "IncorrectState", "The customer gateway %s is in use by VPN connection %s.", g.CustomerGatewayId, v.VpnConnectionId)
		}
	}
	g.State = "deleted"
	return ok(), nil
}

// ---- virtual private gateways ----

func (s *Service) createVpnGateway(c *core.Ctx, in *struct {
	Type, AvailabilityZone string
	AmazonSideAsn          *int64
	TagSpecifications      []tagSpec `query:"TagSpecification"`
}) (any, error) {
	if in.Type != "ipsec.1" {
		return nil, invalid("Value (%s) for parameter type is invalid. Unsupported Type.", in.Type)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	if in.AvailabilityZone != "" && !slices.Contains(zones(r.Name), in.AvailabilityZone) {
		return nil, invalid("Value (%s) for parameter availabilityZone is invalid. VpnConnection gateways can currently only be created in the following availability zones: %s.",
			in.AvailabilityZone, strings.Join(zones(r.Name), ","))
	}
	asn := int64(64512)
	if in.AmazonSideAsn != nil {
		asn = *in.AmazonSideAsn
		if !(asn >= 64512 && asn <= 65534) && !(asn >= 4200000000 && asn <= 4294967294) {
			return nil, invalid("Value (%d) for parameter amazonSideAsn is invalid. Invalid Autonomous System Number.", asn)
		}
	}
	g := &VpnGateway{VpnGatewayId: newID("vgw"), State: "available", Type: in.Type, AvailabilityZone: in.AvailabilityZone, AmazonSideAsn: asn}
	r.x().vpn().Gateways[g.VpnGatewayId] = g
	r.tag(g.VpnGatewayId, typed(in.TagSpecifications, "vpn-gateway"))
	return &struct {
		Header
		G VpnGateway `xml:"vpnGateway"`
	}{G: withTags(r, g, (*VpnGateway).view)}, nil
}

func (s *Service) describeVpnGateways(c *core.Ctx, in *struct {
	Ids     []string `query:"VpnGatewayId"`
	Filters []filter `query:"Filter"`
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	_, _, served := (&VpnGateway{}).view()
	if err := checkFilters(in.Filters, served); err != nil {
		return nil, err
	}
	list, err := describe(r, r.x().vpn().Gateways, in.Ids, in.Filters, "InvalidVpnGatewayID.NotFound", "vpnGateway ID", (*VpnGateway).view)
	if err != nil {
		return nil, err
	}
	for i := range list {
		list[i].VpcAttachments = slices.Clone(list[i].VpcAttachments) // not shared with the stored copy
	}
	return &struct {
		Header
		List []VpnGateway `xml:"vpnGatewaySet>item"`
	}{List: list}, nil
}

func (s *Service) deleteVpnGateway(c *core.Ctx, in *struct{ VpnGatewayId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.reg(c).x().vpn()
	g, err := m.gateway(in.VpnGatewayId)
	if err != nil {
		return nil, err
	}
	for _, a := range g.VpcAttachments {
		if a.State == "attached" {
			return nil, core.Errorf(400, "IncorrectState", "The vpnGateway %s is attached to VPC %s.", g.VpnGatewayId, a.VpcId)
		}
	}
	for _, v := range m.Connections {
		if v.VpnGatewayId == g.VpnGatewayId && v.State != "deleted" {
			return nil, core.Errorf(400, "IncorrectState", "The vpnGateway %s is in use by VPN connection %s.", g.VpnGatewayId, v.VpnConnectionId)
		}
	}
	g.State = "deleted"
	return ok(), nil
}

func (s *Service) attachVpnGateway(c *core.Ctx, in *struct{ VpnGatewayId, VpcId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	g, err := r.x().vpn().gateway(in.VpnGatewayId)
	if err != nil {
		return nil, err
	}
	if _, err := r.vpc(in.VpcId); err != nil {
		return nil, err
	}
	for _, a := range g.VpcAttachments {
		if a.State == "attached" && a.VpcId != in.VpcId {
			return nil, core.Errorf(400, "VpnGatewayAttachmentLimitExceeded", "The vpnGateway %s is already attached to a VPC.", g.VpnGatewayId)
		}
	}
	g.VpcAttachments = slices.DeleteFunc(g.VpcAttachments, func(a vgwAttachment) bool { return a.VpcId == in.VpcId })
	g.VpcAttachments = append(g.VpcAttachments, vgwAttachment{in.VpcId, "attached"})
	return &struct {
		Header
		A vgwAttachment `xml:"attachment"`
	}{A: vgwAttachment{in.VpcId, "attached"}}, nil
}

func (s *Service) detachVpnGateway(c *core.Ctx, in *struct{ VpnGatewayId, VpcId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	g, err := r.x().vpn().gateway(in.VpnGatewayId)
	if err != nil {
		return nil, err
	}
	if _, err := r.vpc(in.VpcId); err != nil {
		return nil, err
	}
	at := slices.IndexFunc(g.VpcAttachments, func(a vgwAttachment) bool { return a.VpcId == in.VpcId })
	if at < 0 {
		return nil, core.Errorf(400, "InvalidVpnGatewayAttachment.NotFound", "The attachment of vpnGateway %s to VPC %s does not exist.", g.VpnGatewayId, in.VpcId)
	}
	g.VpcAttachments[at].State = "detached" // repeating it is accepted
	return ok(), nil
}

// ---- VPN connections ----

type tunnelIn struct {
	TunnelInsideCidr, PreSharedKey, DPDTimeoutAction, StartupAction string
	DPDTimeoutSeconds                                               *int
	Phase1LifetimeSeconds, Phase2LifetimeSeconds                    *int
}

type vpnOptsIn struct {
	StaticRoutesOnly                            bool
	EnableAcceleration                          bool
	LocalIpv4NetworkCidr, RemoteIpv4NetworkCidr string
	LocalIpv6NetworkCidr, RemoteIpv6NetworkCidr string
	TunnelInsideIpVersion                       string
	TunnelOptions                               []tunnelIn `query:"TunnelOptions"`
}

func (t *vpnTunnelOpt) apply(in tunnelIn) error {
	if in.DPDTimeoutSeconds != nil {
		if *in.DPDTimeoutSeconds < 30 {
			return invalid("Invalid value specified for DPDTimeoutSeconds.")
		}
		t.DpdTimeoutSeconds = *in.DPDTimeoutSeconds
	}
	if in.Phase1LifetimeSeconds != nil {
		t.Phase1LifetimeSeconds = *in.Phase1LifetimeSeconds
	}
	if in.Phase2LifetimeSeconds != nil {
		t.Phase2LifetimeSeconds = *in.Phase2LifetimeSeconds
	}
	if in.DPDTimeoutAction != "" {
		t.DpdTimeoutAction = in.DPDTimeoutAction
	}
	if in.StartupAction != "" {
		t.StartupAction = in.StartupAction
	}
	if in.TunnelInsideCidr != "" {
		t.TunnelInsideCidr = in.TunnelInsideCidr
	}
	if in.PreSharedKey != "" {
		t.PreSharedKey = in.PreSharedKey
	}
	return nil
}

func (s *Service) createVpnConnection(c *core.Ctx, in *struct {
	Type, CustomerGatewayId, VpnGatewayId, TransitGatewayId string
	Options                                                 vpnOptsIn
	TagSpecifications                                       []tagSpec `query:"TagSpecification"`
}) (any, error) {
	if in.Type != "ipsec.1" {
		return nil, invalid("Value (%s) for parameter type is invalid. Unsupported Type.", in.Type)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	m := r.x().vpn()
	if in.CustomerGatewayId == "" {
		return nil, core.Errorf(400, "MissingParameter", "The request must contain the parameter CustomerGatewayId")
	}
	if _, err := m.customer(in.CustomerGatewayId); err != nil {
		return nil, err
	}
	switch {
	case in.VpnGatewayId != "" && in.TransitGatewayId != "":
		return nil, core.Errorf(400, "InvalidParameterCombination", "VpnGatewayId and TransitGatewayId cannot both be specified.")
	case in.VpnGatewayId != "":
		if _, err := m.gateway(in.VpnGatewayId); err != nil {
			return nil, err
		}
	case in.TransitGatewayId != "":
		if _, err := r.x().tgw(in.TransitGatewayId); err != nil {
			return nil, err
		}
	}
	if len(in.Options.TunnelOptions) > 2 {
		return nil, core.Errorf(400, "InvalidParameterValue", "At most two tunnel options can be given.")
	}
	v := &VpnConnection{VpnConnectionId: newID("vpn"), State: "available", Type: in.Type, CustomerGatewayId: in.CustomerGatewayId, VpnGatewayId: in.VpnGatewayId,
		TransitGatewayId: in.TransitGatewayId, Category: "VPN"}
	v.Options = vpnOptions{StaticRoutesOnly: in.Options.StaticRoutesOnly, EnableAcceleration: in.Options.EnableAcceleration,
		LocalIpv4NetworkCidr: cmpOr(in.Options.LocalIpv4NetworkCidr, "0.0.0.0/0"), RemoteIpv4NetworkCidr: cmpOr(in.Options.RemoteIpv4NetworkCidr, "0.0.0.0/0"),
		TunnelInsideIpVersion: cmpOr(in.Options.TunnelInsideIpVersion, "ipv4")}
	for i := range 2 {
		t := vpnTunnelOpt{OutsideIpAddress: fmt.Sprintf("52.%d.%d.%d", 1+rand.IntN(200), rand.IntN(255), 1+rand.IntN(254)),
			TunnelInsideCidr: fmt.Sprintf("169.254.%d.0/30", 10+rand.IntN(200)), PreSharedKey: core.RandHex(16), Phase1LifetimeSeconds: 28800, Phase2LifetimeSeconds: 3600,
			RekeyMarginTimeSeconds: 540, RekeyFuzzPercentage: 100, ReplayWindowSize: 1024, DpdTimeoutSeconds: 30, DpdTimeoutAction: "clear", StartupAction: "add"}
		if i < len(in.Options.TunnelOptions) {
			if err := t.apply(in.Options.TunnelOptions[i]); err != nil {
				return nil, err
			}
		}
		v.Options.TunnelOptions = append(v.Options.TunnelOptions, t)
		v.VgwTelemetry = append(v.VgwTelemetry, vpnTelemetry{OutsideIpAddress: t.OutsideIpAddress, Status: "DOWN", LastStatusChange: time.Now().UTC().Format(core.ISO), StatusMessage: "IPSEC IS DOWN"})
	}
	v.CustomerGatewayConfiguration = "<vpn_connection id=\"" + v.VpnConnectionId + "\"><customer_gateway_id>" + in.CustomerGatewayId + "</customer_gateway_id></vpn_connection>"
	m.Connections[v.VpnConnectionId] = v
	r.tag(v.VpnConnectionId, typed(in.TagSpecifications, "vpn-connection"))
	return &struct {
		Header
		V VpnConnection `xml:"vpnConnection"`
	}{V: withTags(r, v, (*VpnConnection).view)}, nil
}

func (s *Service) describeVpnConnections(c *core.Ctx, in *struct {
	Ids     []string `query:"VpnConnectionId"`
	Filters []filter `query:"Filter"`
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	_, _, served := (&VpnConnection{}).view()
	if err := checkFilters(in.Filters, served); err != nil {
		return nil, err
	}
	list, err := describe(r, r.x().vpn().Connections, in.Ids, in.Filters, "InvalidVpnConnectionID.NotFound", "vpnConnection ID", (*VpnConnection).view)
	if err != nil {
		return nil, err
	}
	return &struct {
		Header
		List []VpnConnection `xml:"vpnConnectionSet>item"`
	}{List: list}, nil
}

func (s *Service) deleteVpnConnection(c *core.Ctx, in *struct{ VpnConnectionId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, err := s.reg(c).x().vpn().connection(in.VpnConnectionId)
	if err != nil {
		return nil, err
	}
	v.State = "deleted"
	return ok(), nil
}

func (s *Service) modifyVpnConnection(c *core.Ctx, in *struct{ VpnConnectionId, VpnGatewayId, TransitGatewayId, CustomerGatewayId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	m := r.x().vpn()
	v, err := m.connectionOwned(r, in.VpnConnectionId)
	if err != nil {
		return nil, err
	}
	if in.VpnGatewayId != "" {
		if _, err := m.gateway(in.VpnGatewayId); err != nil {
			return nil, err
		}
		v.VpnGatewayId, v.TransitGatewayId = in.VpnGatewayId, ""
	}
	if in.TransitGatewayId != "" {
		if _, err := r.x().tgw(in.TransitGatewayId); err != nil {
			return nil, err
		}
		v.TransitGatewayId, v.VpnGatewayId = in.TransitGatewayId, ""
	}
	if in.CustomerGatewayId != "" {
		if _, err := m.customer(in.CustomerGatewayId); err != nil {
			return nil, err
		}
		v.CustomerGatewayId = in.CustomerGatewayId
	}
	return vpnOut(r, v), nil
}

func vpnOut(r *region, v *VpnConnection) any {
	return &struct {
		Header
		V VpnConnection `xml:"vpnConnection"`
	}{V: withTags(r, v, (*VpnConnection).view)}
}

func (s *Service) modifyVpnConnectionOptions(c *core.Ctx, in *struct {
	VpnConnectionId                             string
	LocalIpv4NetworkCidr, RemoteIpv4NetworkCidr string
	LocalIpv6NetworkCidr, RemoteIpv6NetworkCidr string
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	v, err := r.x().vpn().connection(in.VpnConnectionId)
	if err != nil {
		return nil, err
	}
	for _, f := range []struct {
		to *string
		v  string
	}{{&v.Options.LocalIpv4NetworkCidr, in.LocalIpv4NetworkCidr}, {&v.Options.RemoteIpv4NetworkCidr, in.RemoteIpv4NetworkCidr},
		{&v.Options.LocalIpv6NetworkCidr, in.LocalIpv6NetworkCidr}, {&v.Options.RemoteIpv6NetworkCidr, in.RemoteIpv6NetworkCidr}} {
		if f.v != "" {
			*f.to = f.v
		}
	}
	return vpnOut(r, v), nil
}

// tunnel finds a tunnel by its outside address.
func (v *VpnConnection) tunnel(ip string) *vpnTunnelOpt {
	for i := range v.Options.TunnelOptions {
		if v.Options.TunnelOptions[i].OutsideIpAddress == ip {
			return &v.Options.TunnelOptions[i]
		}
	}
	return nil
}

func tunnelGone(ip string) error {
	return core.Errorf(400, "InvalidVpnTunnelOutsideIp.NotFound", "Outside IP Address %s not found", ip)
}

func (s *Service) modifyVpnTunnelOptions(c *core.Ctx, in *struct {
	VpnConnectionId, VpnTunnelOutsideIpAddress string
	TunnelOptions                              tunnelIn
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	v, err := r.x().vpn().connection(in.VpnConnectionId)
	if err != nil {
		return nil, err
	}
	t := v.tunnel(in.VpnTunnelOutsideIpAddress)
	if t == nil {
		return nil, tunnelGone(in.VpnTunnelOutsideIpAddress)
	}
	if err := t.apply(in.TunnelOptions); err != nil {
		return nil, err
	}
	return vpnOut(r, v), nil
}

func (s *Service) modifyVpnTunnelCertificate(c *core.Ctx, in *struct{ VpnConnectionId, VpnTunnelOutsideIpAddress string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, err := s.reg(c).x().vpn().connection(in.VpnConnectionId)
	if err != nil {
		return nil, err
	}
	if v.tunnel(in.VpnTunnelOutsideIpAddress) == nil {
		return nil, tunnelGone(in.VpnTunnelOutsideIpAddress)
	}
	return nil, core.Errorf(400, "UnsupportedOperation", "The VPN Connection %s is not a Certificate Based VPN.", v.VpnConnectionId) // every connection here uses a pre-shared key
}

func (s *Service) replaceVpnTunnel(c *core.Ctx, in *struct{ VpnConnectionId, VpnTunnelOutsideIpAddress string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, err := s.reg(c).x().vpn().connection(in.VpnConnectionId)
	if err != nil {
		return nil, err
	}
	if v.tunnel(in.VpnTunnelOutsideIpAddress) == nil {
		return nil, tunnelGone(in.VpnTunnelOutsideIpAddress)
	}
	return ok(), nil
}

func (s *Service) vpnRouteOp(add bool) func(*core.Ctx, *struct{ VpnConnectionId, DestinationCidrBlock string }) (any, error) {
	return func(c *core.Ctx, in *struct{ VpnConnectionId, DestinationCidrBlock string }) (any, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		r := s.reg(c)
		v, err := r.x().vpn().connectionOwned(r, in.VpnConnectionId)
		if err != nil {
			return nil, err
		}
		b, err := parseBlock(in.DestinationCidrBlock)
		if err != nil || b.bits != 32 {
			return nil, invalid("Value (%s) for parameter destinationCidrBlock is invalid. This is not a valid CIDR block.", in.DestinationCidrBlock)
		}
		at := slices.IndexFunc(v.Routes, func(x vpnRoute) bool { return x.DestinationCidrBlock == b.cidr })
		switch {
		case add && at < 0:
			v.Routes = append(v.Routes, vpnRoute{b.cidr, "static", "available"})
		case !add && at < 0:
			return nil, core.Errorf(400, "InvalidRoute.NotFound", "The specified route  does not exist")
		case !add:
			v.Routes = slices.Delete(v.Routes, at, at+1)
		}
		return ok(), nil
	}
}

func (s *Service) getActiveVpnTunnelStatus(c *core.Ctx, in *struct{ VpnConnectionId, VpnTunnelOutsideIpAddress string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v := s.reg(c).x().vpn().Connections[in.VpnConnectionId]
	if v == nil || v.State == "deleted" {
		return nil, core.Errorf(400, "InvalidVpnConnectionID.NotFound", "The vpn-connection ID '%s' does not exist", in.VpnConnectionId)
	}
	if v.tunnel(in.VpnTunnelOutsideIpAddress) == nil {
		return nil, tunnelGone(in.VpnTunnelOutsideIpAddress)
	}
	return &struct {
		Header
		S struct {
			Status string `xml:"provisioningStatus"`
		} `xml:"activeVpnTunnelStatus"`
	}{S: struct {
		Status string `xml:"provisioningStatus"`
	}{"available"}}, nil
}

func (s *Service) getVpnTunnelReplacementStatus(c *core.Ctx, in *struct{ VpnConnectionId, VpnTunnelOutsideIpAddress string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	v, err := r.x().vpn().connectionOwned(r, in.VpnConnectionId)
	if err != nil {
		return nil, err
	}
	if v.tunnel(in.VpnTunnelOutsideIpAddress) == nil {
		return nil, tunnelGone(in.VpnTunnelOutsideIpAddress)
	}
	return &struct {
		Header
		Id          string `xml:"vpnConnectionId"`
		Customer    string `xml:"customerGatewayId"`
		Gateway     string `xml:"vpnGatewayId,omitempty"`
		Transit     string `xml:"transitGatewayId,omitempty"`
		Outside     string `xml:"vpnTunnelOutsideIpAddress"`
		Maintenance struct {
			Pending bool `xml:"pendingMaintenance"`
		} `xml:"maintenanceDetails"`
	}{Id: v.VpnConnectionId, Customer: v.CustomerGatewayId, Gateway: v.VpnGatewayId, Transit: v.TransitGatewayId, Outside: in.VpnTunnelOutsideIpAddress}, nil
}

var vpnDevices = []struct{ ID, Vendor, Platform, Software string }{
	{"7125681a", "Cisco Systems, Inc.", "ISR Series Routers", "IOS 12.4+"},
	{"9005b6c1", "Juniper Networks, Inc.", "SRX Series Firewalls", "JunOS 11.0+"},
	{"5fb390ba", "Palo Alto Networks", "PA Series", "PANOS 4.1.2+"},
	{"c4de7a31", "Generic", "Generic", "Vendor Agnostic"},
}

func (s *Service) getVpnConnectionDeviceTypes(c *core.Ctx, in *struct{ MaxResults *int }) (any, error) {
	if in.MaxResults != nil && *in.MaxResults < 200 {
		return nil, core.Errorf(400, "InvalidMaxResults", "MaxResults must be greater than 200.")
	}
	type dev struct {
		ID       string `xml:"vpnConnectionDeviceTypeId"`
		Vendor   string `xml:"vendor"`
		Platform string `xml:"platform"`
		Software string `xml:"software"`
	}
	out := &struct {
		Header
		List []dev `xml:"vpnConnectionDeviceTypeSet>item"`
	}{}
	for _, d := range vpnDevices {
		out.List = append(out.List, dev(d))
	}
	return out, nil
}

func (s *Service) getVpnConnectionDeviceSampleConfiguration(c *core.Ctx, in *struct{ VpnConnectionId, VpnConnectionDeviceTypeId, InternetKeyExchangeVersion string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	v, err := r.x().vpn().connectionOwned(r, in.VpnConnectionId)
	if err != nil {
		return nil, err
	}
	if !slices.ContainsFunc(vpnDevices, func(d struct{ ID, Vendor, Platform, Software string }) bool {
		return d.ID == in.VpnConnectionDeviceTypeId
	}) {
		return nil, core.Errorf(400, "InvalidVpnConnectionDeviceTypeId.NotFound", "The VPN connection device type %s does not exist.", in.VpnConnectionDeviceTypeId)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "! Sample configuration for %s (customer gateway %s)\n! Internet Key Exchange version: %s\n", v.VpnConnectionId, v.CustomerGatewayId, cmpOr(in.InternetKeyExchangeVersion, "ikev1"))
	for i, t := range v.Options.TunnelOptions {
		fmt.Fprintf(&b, "! IPSec Tunnel #%d\n!   Outside IP address (AWS side): %s\n!   Inside tunnel CIDR: %s\n!   Pre-shared key: %s\n", i+1, t.OutsideIpAddress, t.TunnelInsideCidr, t.PreSharedKey)
	}
	return &struct {
		Header
		Config string `xml:"vpnConnectionDeviceSampleConfiguration"`
	}{Config: b.String()}, nil
}

// ---- VPN concentrators ----

func (s *Service) createVpnConcentrator(c *core.Ctx, in *struct {
	Type, TransitGatewayId string
	TagSpecifications      []tagSpec `query:"TagSpecification"`
}) (any, error) {
	if in.Type != "ipsec.1" {
		return nil, invalid("Value (%s) for parameter type is invalid. Unsupported Type.", in.Type)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	if _, err := r.x().tgw(in.TransitGatewayId); err != nil {
		return nil, err
	}
	v := &VpnConcentrator{VpnConcentratorId: newID("vcn"), State: "available", TransitGatewayId: in.TransitGatewayId, Type: in.Type}
	r.x().vpn().Concentrator[v.VpnConcentratorId] = v
	r.tag(v.VpnConcentratorId, typed(in.TagSpecifications, "vpn-concentrator"))
	return &struct {
		Header
		V VpnConcentrator `xml:"vpnConcentrator"`
	}{V: withTags(r, v, (*VpnConcentrator).view)}, nil
}

func (s *Service) describeVpnConcentrators(c *core.Ctx, in *struct {
	Ids     []string `query:"VpnConcentratorId"`
	Filters []filter `query:"Filter"`
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	m := r.x().vpn()
	_, _, served := (&VpnConcentrator{}).view()
	if err := checkFilters(in.Filters, served); err != nil {
		return nil, err
	}
	for _, id := range in.Ids {
		if m.Concentrator[id] == nil {
			return nil, core.Errorf(400, "InvalidVpnConcentratorId.NotFound", "The VPN concentrator '%s' does not exist", id)
		}
	}
	list, _ := describe(r, m.Concentrator, in.Ids, in.Filters, "", "", (*VpnConcentrator).view)
	return &struct {
		Header
		List []VpnConcentrator `xml:"vpnConcentratorSet>item"`
	}{List: list}, nil
}

func (s *Service) deleteVpnConcentrator(c *core.Ctx, in *struct{ VpnConcentratorId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, err := liveOf(s.reg(c).x().vpn().Concentrator, in.VpnConcentratorId, func(v *VpnConcentrator) string { return v.State }, "InvalidVpnConcentratorID.NotFound", "vpn-concentrator")
	if err != nil {
		return nil, err
	}
	v.State = "deleted"
	return &struct {
		Header
		V VpnConcentrator `xml:"vpnConcentrator"`
	}{V: *v}, nil
}

func vpnOps(s *Service) map[string]core.Handler {
	return map[string]core.Handler{
		"CreateCustomerGateway": core.H(s.createCustomerGateway), "DescribeCustomerGateways": core.H(s.describeCustomerGateways), "DeleteCustomerGateway": core.H(s.deleteCustomerGateway),
		"CreateVpnGateway": core.H(s.createVpnGateway), "DescribeVpnGateways": core.H(s.describeVpnGateways), "DeleteVpnGateway": core.H(s.deleteVpnGateway),
		"AttachVpnGateway": core.H(s.attachVpnGateway), "DetachVpnGateway": core.H(s.detachVpnGateway),
		"CreateVpnConnection": core.H(s.createVpnConnection), "DescribeVpnConnections": core.H(s.describeVpnConnections), "DeleteVpnConnection": core.H(s.deleteVpnConnection),
		"ModifyVpnConnection": core.H(s.modifyVpnConnection), "ModifyVpnConnectionOptions": core.H(s.modifyVpnConnectionOptions), "ModifyVpnTunnelOptions": core.H(s.modifyVpnTunnelOptions),
		"ReplaceVpnTunnel": core.H(s.replaceVpnTunnel), "ModifyVpnTunnelCertificate": core.H(s.modifyVpnTunnelCertificate), "CreateVpnConnectionRoute": core.H(s.vpnRouteOp(true)), "DeleteVpnConnectionRoute": core.H(s.vpnRouteOp(false)),
		"GetActiveVpnTunnelStatus": core.H(s.getActiveVpnTunnelStatus), "GetVpnTunnelReplacementStatus": core.H(s.getVpnTunnelReplacementStatus),
		"GetVpnConnectionDeviceTypes": core.H(s.getVpnConnectionDeviceTypes), "GetVpnConnectionDeviceSampleConfiguration": core.H(s.getVpnConnectionDeviceSampleConfiguration),
		"CreateVpnConcentrator": core.H(s.createVpnConcentrator), "DescribeVpnConcentrators": core.H(s.describeVpnConcentrators), "DeleteVpnConcentrator": core.H(s.deleteVpnConcentrator),
	}
}
