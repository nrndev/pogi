package ec2

// VPC peering connections between VPCs of this account, in one region or two. A request starts
// pending-acceptance; the accepter accepts or rejects, either side deletes. VPCs with overlapping CIDRs
// fail at once, as EC2 fails them. The connection is kept in the requester's region and the
// accepter's region shows it too. pogi stores the peering and its routes; it does not carry traffic.

import (
	"net"
	"slices"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

type Peering struct {
	VpcPeeringConnectionId string     `xml:"vpcPeeringConnectionId"`
	AccepterVpcInfo        peerVpc    `xml:"accepterVpcInfo"`
	RequesterVpcInfo       peerVpc    `xml:"requesterVpcInfo"`
	Status                 peerStatus `xml:"status"`
	ExpirationTime         string     `xml:"expirationTime,omitempty"`
	TagSet                 []Tag      `xml:"tagSet>item" json:"-"`
}

type peerVpc struct {
	OwnerId      string `xml:"ownerId"`
	VpcId        string `xml:"vpcId"`
	CidrBlock    string `xml:"cidrBlock"`
	CidrBlockSet []struct {
		CidrBlock string `xml:"cidrBlock"`
	} `xml:"cidrBlockSet>item"`
	PeeringOptions *peerOptions `xml:"peeringOptions"`
	Region         string       `xml:"region"`
}

type peerOptions struct {
	AllowDnsResolutionFromRemoteVpc bool `xml:"allowDnsResolutionFromRemoteVpc"`
}

type peerStatus struct {
	Code    string `xml:"code"`
	Message string `xml:"message"`
}

var peerMessages = map[string]string{"pending-acceptance": "Pending Acceptance by %s", "initiating-request": "Initiating Request to %s", "active": "Active", "rejected": "Client.VpcPeeringConnectionRejected: VPC Peering Connection rejected",
	"deleted": "Deleted by %s", "failed": "Failed due to incorrect VPC-ID, Account ID, overlapping CIDR range, or VPC Encryption Control posture", "expired": "Expired"}

func (p *Peering) view() (string, *[]Tag, map[string][]string) {
	return p.VpcPeeringConnectionId, &p.TagSet, map[string][]string{"vpc-peering-connection-id": {p.VpcPeeringConnectionId}, "status-code": {p.Status.Code},
		"status-message": {p.Status.Message}, "requester-vpc-info.vpc-id": {p.RequesterVpcInfo.VpcId}, "accepter-vpc-info.vpc-id": {p.AccepterVpcInfo.VpcId},
		"requester-vpc-info.owner-id": {p.RequesterVpcInfo.OwnerId}, "accepter-vpc-info.owner-id": {p.AccepterVpcInfo.OwnerId},
		"requester-vpc-info.cidr-block": {p.RequesterVpcInfo.CidrBlock}, "accepter-vpc-info.cidr-block": {p.AccepterVpcInfo.CidrBlock}}
}

func (s *Service) peeringOps() map[string]core.Handler {
	return map[string]core.Handler{
		"CreateVpcPeeringConnection":        core.H(s.createPeering),
		"AcceptVpcPeeringConnection":        core.H(s.acceptPeering),
		"RejectVpcPeeringConnection":        core.H(s.rejectPeering),
		"DeleteVpcPeeringConnection":        core.H(s.deletePeering),
		"DescribeVpcPeeringConnections":     core.H(s.describePeerings),
		"ModifyVpcPeeringConnectionOptions": core.H(s.modifyPeeringOptions),
	}
}

func (r *region) peeringStore() map[string]*Peering {
	fill(&r.x().Peerings2)
	return r.x().Peerings2
}

// peerings returns every connection this region shows: the ones it keeps and the ones kept in another
// region of the account whose accepter is here; lock held.
func (s *Service) peerings(account, region string) map[string]*Peering {
	out := map[string]*Peering{}
	for _, r := range s.st.Regions {
		if r.Account != account {
			continue
		}
		for id, p := range r.peeringStore() {
			if r.Name == region || p.AccepterVpcInfo.Region == region {
				out[id] = p
			}
		}
	}
	return out
}

func notFoundPeering(id string) error {
	return core.Errorf(400, "InvalidVpcPeeringConnectionID.NotFound", "The vpcPeeringConnection ID '%s' does not exist", id)
}

func (s *Service) createPeering(c *core.Ctx, in *struct {
	VpcId, PeerVpcId, PeerOwnerId, PeerRegion string
	TagSpecifications                         []tagSpec `query:"TagSpecification"`
}) (any, error) {
	if in.VpcId == "" || in.PeerVpcId == "" {
		return nil, core.Errorf(400, "MissingParameter", "The request must contain the parameter %s", map[bool]string{true: "vpcId", false: "peerVpcId"}[in.VpcId == ""])
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	v, err := r.vpc(in.VpcId)
	if err != nil {
		return nil, err
	}
	peerRegion := in.PeerRegion
	if peerRegion == "" {
		peerRegion = c.Region
	}
	if !slices.Contains(regions, peerRegion) {
		return nil, invalid("Invalid region %s", peerRegion)
	}
	owner := in.PeerOwnerId
	if owner == "" {
		owner = c.Account
	}
	// ponytail: peering across accounts is not built (the accepter's account would have to see the request), so
	// it is refused as AWS refuses a VPC it cannot find.
	if owner != c.Account {
		return nil, core.Errorf(400, "InvalidVpcID.NotFound", "The vpc ID '%s' does not exist", in.PeerVpcId)
	}
	pr := s.st.Regions[owner+"/"+peerRegion]
	if pr == nil || pr.Vpcs[in.PeerVpcId] == nil {
		return nil, core.Errorf(400, "InvalidVpcID.NotFound", "The vpc ID '%s' does not exist", in.PeerVpcId)
	}
	pv := pr.Vpcs[in.PeerVpcId]
	for _, p := range s.peerings(c.Account, c.Region) {
		live := p.Status.Code == "pending-acceptance" || p.Status.Code == "active"
		if live && (p.RequesterVpcInfo.VpcId == v.VpcId && p.AccepterVpcInfo.VpcId == pv.VpcId || p.RequesterVpcInfo.VpcId == pv.VpcId && p.AccepterVpcInfo.VpcId == v.VpcId) {
			return nil, core.Errorf(400, "VpcPeeringConnectionAlreadyExists", "A VpcPeeringConnection already exists between these VPCs")
		}
	}
	info := func(x *Vpc, region string) peerVpc {
		pi := peerVpc{OwnerId: x.OwnerId, VpcId: x.VpcId, CidrBlock: x.CidrBlock, Region: region}
		for _, a := range x.CidrAssoc {
			pi.CidrBlockSet = append(pi.CidrBlockSet, struct {
				CidrBlock string `xml:"cidrBlock"`
			}{a.CidrBlock})
		}
		return pi
	}
	p := &Peering{VpcPeeringConnectionId: newID("pcx"), RequesterVpcInfo: info(v, c.Region), AccepterVpcInfo: info(pv, peerRegion)}
	p.RequesterVpcInfo.PeeringOptions, p.AccepterVpcInfo.PeeringOptions = &peerOptions{}, &peerOptions{}
	p.setStatus("pending-acceptance", "the accepter")
	if overlaps(v, pv) {
		p.setStatus("failed", "")
	}
	p.ExpirationTime = time.Now().Add(7 * 24 * time.Hour).UTC().Format(core.ISO)
	r.peeringStore()[p.VpcPeeringConnectionId] = p
	r.tag(p.VpcPeeringConnectionId, typed(in.TagSpecifications, "vpc-peering-connection"))
	out := withTags(r, p, (*Peering).view)
	if out.Status.Code == "pending-acceptance" {
		out.Status = peerStatus{"initiating-request", "Initiating Request to " + owner}
	}
	return &struct {
		Header
		Peering Peering `xml:"vpcPeeringConnection"`
	}{Peering: out}, nil
}

func (p *Peering) setStatus(code, who string) {
	msg := peerMessages[code]
	if who != "" && len(msg) > 1 && msg[len(msg)-2:] == "%s" {
		msg = msg[:len(msg)-2] + who
	}
	p.Status = peerStatus{code, msg}
	if code != "pending-acceptance" {
		p.ExpirationTime = ""
	}
}

func overlaps(a, b *Vpc) bool {
	for _, x := range a.CidrAssoc {
		for _, y := range b.CidrAssoc {
			_, n1, _ := net.ParseCIDR(x.CidrBlock)
			_, n2, _ := net.ParseCIDR(y.CidrBlock)
			if n1 != nil && n2 != nil && (n1.Contains(n2.IP) || n2.Contains(n1.IP)) {
				return true
			}
		}
	}
	return false
}

// transition moves a connection to a state its current one allows; lock held.
func (s *Service) transition(c *core.Ctx, id string, from []string, to, who string) (*Peering, error) {
	p := s.peerings(c.Account, c.Region)[id]
	if p == nil {
		return nil, notFoundPeering(id)
	}
	if !slices.Contains(from, p.Status.Code) {
		target := map[string]string{"active": "active", "rejected": "rejected", "deleted": "deleting"}[to]
		return nil, core.Errorf(400, "InvalidStateTransition", "Invalid state transition for %s, attempted to transition from %s to %s", id, p.Status.Code, target)
	}
	p.setStatus(to, who)
	return p, nil
}

func (s *Service) acceptPeering(c *core.Ctx, in *struct{ VpcPeeringConnectionId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, err := s.transition(c, in.VpcPeeringConnectionId, []string{"pending-acceptance"}, "active", "")
	if err != nil {
		return nil, err
	}
	return &struct {
		Header
		Peering Peering `xml:"vpcPeeringConnection"`
	}{Peering: *p}, nil
}

func (s *Service) rejectPeering(c *core.Ctx, in *struct{ VpcPeeringConnectionId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.transition(c, in.VpcPeeringConnectionId, []string{"pending-acceptance"}, "rejected", ""); err != nil {
		return nil, err
	}
	return ok(), nil
}

func (s *Service) deletePeering(c *core.Ctx, in *struct{ VpcPeeringConnectionId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.peerings(c.Account, c.Region)[in.VpcPeeringConnectionId]
	if p != nil && p.Status.Code == "deleted" {
		return ok(), nil
	}
	who := "requester"
	if p != nil && p.AccepterVpcInfo.Region == c.Region && p.RequesterVpcInfo.Region != c.Region {
		who = "accepter"
	}
	if _, err := s.transition(c, in.VpcPeeringConnectionId, []string{"pending-acceptance", "active"}, "deleted", who); err != nil {
		return nil, err
	}
	return ok(), nil
}

func (s *Service) describePeerings(c *core.Ctx, in *struct {
	Ids        []string `query:"VpcPeeringConnectionId"`
	Filters    []filter `query:"Filter"`
	MaxResults *int
}) (any, error) {
	if len(in.Ids) > 0 && in.MaxResults != nil {
		return nil, core.Errorf(400, "InvalidParameterCombination", "The parameter VpcPeeringConnectionIds cannot be used with the parameter maxResults")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	all := s.peerings(c.Account, c.Region)
	for _, id := range in.Ids {
		if all[id] == nil {
			return nil, notFoundPeering(id)
		}
	}
	list, err := describe(r, all, in.Ids, in.Filters, "InvalidVpcPeeringConnectionID.NotFound", "vpcPeeringConnection ID", (*Peering).view)
	if err != nil {
		return nil, err
	}
	for i := range list { // the tags live in the requester's region
		for _, o := range s.st.Regions {
			if o.Account == c.Account && o.peeringStore()[list[i].VpcPeeringConnectionId] != nil {
				list[i].TagSet = o.tagSet(list[i].VpcPeeringConnectionId)
			}
		}
	}
	return &struct {
		Header
		Peerings []Peering `xml:"vpcPeeringConnectionSet>item"`
	}{Peerings: list}, nil
}

func (s *Service) modifyPeeringOptions(c *core.Ctx, in *struct {
	VpcPeeringConnectionId                                              string
	AccepterPeeringConnectionOptions, RequesterPeeringConnectionOptions *struct{ AllowDnsResolutionFromRemoteVpc bool }
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.peerings(c.Account, c.Region)[in.VpcPeeringConnectionId]
	if p == nil {
		return nil, notFoundPeering(in.VpcPeeringConnectionId)
	}
	if p.Status.Code != "active" {
		return nil, core.Errorf(400, "InvalidStateTransition", "Peering connection %s is not active", p.VpcPeeringConnectionId)
	}
	out := &struct {
		Header
		Accepter  *peerOptions `xml:"accepterPeeringConnectionOptions"`
		Requester *peerOptions `xml:"requesterPeeringConnectionOptions"`
	}{}
	if o := in.AccepterPeeringConnectionOptions; o != nil {
		p.AccepterVpcInfo.PeeringOptions.AllowDnsResolutionFromRemoteVpc = o.AllowDnsResolutionFromRemoteVpc
		out.Accepter = p.AccepterVpcInfo.PeeringOptions
	}
	if o := in.RequesterPeeringConnectionOptions; o != nil {
		p.RequesterVpcInfo.PeeringOptions.AllowDnsResolutionFromRemoteVpc = o.AllowDnsResolutionFromRemoteVpc
		out.Requester = p.RequesterVpcInfo.PeeringOptions
	}
	return out, nil
}
