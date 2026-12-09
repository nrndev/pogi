package ec2

// IPAM, second part: resource discoveries and their associations, the CIDRs IPAM
// finds (VPCs), allocation policies, internet registry associations,
// external resource verification tokens, prefix list resolvers and BYOASN.

import (
	"slices"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

type ipamMisc struct {
	Discos    map[string]*IpamDiscovery   `json:"discos"`
	Assocs    map[string]*IpamDiscoAssoc  `json:"assocs"`
	Policies  map[string]*IpamPolicy      `json:"policies"`
	Registry  map[string]*IpamRegistry    `json:"registry"`
	Tokens    map[string]*IpamToken       `json:"tokens"`
	Resolvers map[string]*IpamResolver    `json:"resolvers"`
	Targets   map[string]*IpamResolverTgt `json:"targets"`
	Ignored   map[string]bool             `json:"ignored"` // VPC ids whose CIDR is not monitored
	Enabled   string                      `json:"enabled"` // the enabled policy
}

func (m *ipamState) misc() *ipamMisc {
	if m.Misc == nil {
		m.Misc = &ipamMisc{}
	}
	x := m.Misc
	fill(&x.Discos)
	fill(&x.Assocs)
	fill(&x.Policies)
	fill(&x.Registry)
	fill(&x.Tokens)
	fill(&x.Resolvers)
	fill(&x.Targets)
	if x.Ignored == nil {
		x.Ignored = map[string]bool{}
	}
	return x
}

// building shows a new object as create-in-progress, as AWS does in the Create reply.
// The stored object is already create-complete.
func building[T any](v T, state func(*T) *string) T {
	*state(&v) = "create-in-progress"
	return v
}

func now() string { return time.Now().UTC().Format(core.ISO) }

// ---- resource discoveries ----

type IpamDiscovery struct {
	OwnerId                      string       `xml:"ownerId"`
	IpamResourceDiscoveryId      string       `xml:"ipamResourceDiscoveryId"`
	IpamResourceDiscoveryArn     string       `xml:"ipamResourceDiscoveryArn"`
	IpamResourceDiscoveryRegion  string       `xml:"ipamResourceDiscoveryRegion"`
	Description                  string       `xml:"description,omitempty"`
	OperatingRegions             []ipamRegion `xml:"operatingRegionSet>item"`
	IsDefault                    bool         `xml:"isDefault"`
	State                        string       `xml:"state"`
	TagSet                       []Tag        `xml:"tagSet>item" json:"-"`
	OrganizationalUnitExclusions []struct {
		OrganizationsEntityPath string `xml:"organizationsEntityPath"`
	} `xml:"organizationalUnitExclusionSet>item"`
}

func (d *IpamDiscovery) view() (string, *[]Tag, map[string][]string) {
	return d.IpamResourceDiscoveryId, &d.TagSet, map[string][]string{"ipam-resource-discovery-id": {d.IpamResourceDiscoveryId}, "owner-id": {d.OwnerId},
		"ipam-resource-discovery-region": {d.IpamResourceDiscoveryRegion}, "is-default": {boolStr(d.IsDefault)}, "state": {d.State}}
}

type IpamDiscoAssoc struct {
	OwnerId                             string `xml:"ownerId"`
	IpamResourceDiscoveryAssociationId  string `xml:"ipamResourceDiscoveryAssociationId"`
	IpamResourceDiscoveryAssociationArn string `xml:"ipamResourceDiscoveryAssociationArn"`
	IpamResourceDiscoveryId             string `xml:"ipamResourceDiscoveryId"`
	IpamId                              string `xml:"ipamId"`
	IpamArn                             string `xml:"ipamArn"`
	IpamRegion                          string `xml:"ipamRegion"`
	IsDefault                           bool   `xml:"isDefault"`
	ResourceDiscoveryStatus             string `xml:"resourceDiscoveryStatus"`
	State                               string `xml:"state"`
	TagSet                              []Tag  `xml:"tagSet>item" json:"-"`
}

func (a *IpamDiscoAssoc) view() (string, *[]Tag, map[string][]string) {
	return a.IpamResourceDiscoveryAssociationId, &a.TagSet, map[string][]string{"ipam-id": {a.IpamId}, "ipam-resource-discovery-association-id": {a.IpamResourceDiscoveryAssociationId},
		"ipam-resource-discovery-id": {a.IpamResourceDiscoveryId}, "ipam-arn": {a.IpamArn}, "ipam-region": {a.IpamRegion}, "owner-id": {a.OwnerId},
		"resource-discovery-status": {a.ResourceDiscoveryStatus}, "state": {a.State}}
}

// newDefaultDiscovery makes the default resource discovery of a new IPAM and its association; lock held.
func (e *extras) newDefaultDiscovery(r *region, i *Ipam) {
	x := e.ipam().misc()
	d := &IpamDiscovery{OwnerId: r.Account, IpamResourceDiscoveryId: newID("ipam-res-disco"), IpamResourceDiscoveryRegion: i.IpamRegion,
		Description: "Default Resource Discovery", OperatingRegions: slices.Clone(i.OperatingRegions), IsDefault: true, State: "create-complete"}
	d.IpamResourceDiscoveryArn = core.ARN("ec2", i.IpamRegion, r.Account, "ipam-resource-discovery/"+d.IpamResourceDiscoveryId)
	a := &IpamDiscoAssoc{OwnerId: r.Account, IpamResourceDiscoveryAssociationId: newID("ipam-res-disco-assoc"), IpamResourceDiscoveryId: d.IpamResourceDiscoveryId,
		IpamId: i.IpamId, IpamArn: i.IpamArn, IpamRegion: i.IpamRegion, IsDefault: true, ResourceDiscoveryStatus: "active", State: "associate-complete"}
	a.IpamResourceDiscoveryAssociationArn = core.ARN("ec2", i.IpamRegion, r.Account, "ipam-resource-discovery-association/"+a.IpamResourceDiscoveryAssociationId)
	x.Discos[d.IpamResourceDiscoveryId], x.Assocs[a.IpamResourceDiscoveryAssociationId] = d, a
	i.DefaultResourceDiscoveryId, i.DefaultResourceDiscoveryAssociationId = d.IpamResourceDiscoveryId, a.IpamResourceDiscoveryAssociationId
}

// dropDiscovery removes what belongs to an IPAM that is deleted; lock held.
func (e *extras) dropDiscovery(i *Ipam) {
	x := e.ipam().misc()
	for id, a := range x.Assocs {
		if a.IpamId == i.IpamId {
			delete(x.Assocs, id)
		}
	}
	delete(x.Discos, i.DefaultResourceDiscoveryId)
	for id, p := range x.Policies {
		if p.IpamId == i.IpamId {
			delete(x.Policies, id)
		}
	}
	for id, t := range x.Tokens {
		if t.IpamId == i.IpamId {
			delete(x.Tokens, id)
		}
	}
	for id, g := range x.Registry {
		if g.IpamId == i.IpamId {
			delete(x.Registry, id)
		}
	}
	for id, rs := range x.Resolvers {
		if rs.IpamArn == i.IpamArn {
			delete(x.Resolvers, id)
		}
	}
}

func discoGone(id string) error {
	return notFoundID("InvalidIpamResourceDiscoveryId.NotFound", "ipam-resource-discovery", id)
}

func (s *Service) createIpamDiscovery(c *core.Ctx, in *struct {
	Description       string
	OperatingRegions  []ipamRegion `query:"OperatingRegion"`
	TagSpecifications []tagSpec    `query:"TagSpecification"`
}) (any, error) {
	for _, g := range in.OperatingRegions {
		if !slices.Contains(regions, g.RegionName) {
			return nil, invalid("Value (%s) for parameter regionName is invalid. Unknown region.", g.RegionName)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	x := r.x().ipam().misc()
	regs := in.OperatingRegions
	if !slices.Contains(regs, ipamRegion{c.Region}) {
		regs = append(slices.Clone(regs), ipamRegion{c.Region})
	}
	d := &IpamDiscovery{OwnerId: r.Account, IpamResourceDiscoveryId: newID("ipam-res-disco"), IpamResourceDiscoveryRegion: c.Region,
		Description: in.Description, OperatingRegions: regs, State: "create-complete"}
	d.IpamResourceDiscoveryArn = core.ARN("ec2", c.Region, r.Account, "ipam-resource-discovery/"+d.IpamResourceDiscoveryId)
	x.Discos[d.IpamResourceDiscoveryId] = d
	r.tag(d.IpamResourceDiscoveryId, typed(in.TagSpecifications, "ipam-resource-discovery"))
	return &struct {
		Header
		D IpamDiscovery `xml:"ipamResourceDiscovery"`
	}{D: withTags(r, d, (*IpamDiscovery).view)}, nil
}

func (s *Service) describeIpamDiscoveries(c *core.Ctx, in *struct {
	Ids     []string `query:"IpamResourceDiscoveryId"`
	Filters []filter `query:"Filter"`
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	x := r.x().ipam().misc()
	_, _, served := (&IpamDiscovery{}).view()
	if err := checkFilters(in.Filters, served); err != nil {
		return nil, err
	}
	if id := firstMissing(in.Ids, x.Discos); id != "" {
		return nil, core.Errorf(400, "InvalidIpamResourceDiscoveryId.NotFound", "The IPAM resource discovery (%s) does not exist.", id)
	}
	list, _ := describe(r, x.Discos, in.Ids, in.Filters, "", "", (*IpamDiscovery).view)
	return &struct {
		Header
		List []IpamDiscovery `xml:"ipamResourceDiscoverySet>item"`
	}{List: list}, nil
}

func (s *Service) modifyIpamDiscovery(c *core.Ctx, in *struct {
	IpamResourceDiscoveryId, Description string
	AddOperatingRegions                  []ipamRegion `query:"AddOperatingRegion"`
	RemoveOperatingRegions               []ipamRegion `query:"RemoveOperatingRegion"`
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	d := r.x().ipam().misc().Discos[in.IpamResourceDiscoveryId]
	if d == nil {
		return nil, discoGone(in.IpamResourceDiscoveryId)
	}
	for _, g := range in.AddOperatingRegions {
		if !slices.Contains(regions, g.RegionName) {
			return nil, invalid("Value (%s) for parameter regionName is invalid. Unknown region.", g.RegionName)
		}
		if !slices.Contains(d.OperatingRegions, g) {
			d.OperatingRegions = append(d.OperatingRegions, g)
		}
	}
	for _, g := range in.RemoveOperatingRegions {
		d.OperatingRegions = slices.DeleteFunc(d.OperatingRegions, func(x ipamRegion) bool { return x == g })
	}
	if in.Description != "" {
		d.Description = in.Description
	}
	return &struct {
		Header
		D IpamDiscovery `xml:"ipamResourceDiscovery"`
	}{D: withTags(r, d, (*IpamDiscovery).view)}, nil
}

func (s *Service) deleteIpamDiscovery(c *core.Ctx, in *struct{ IpamResourceDiscoveryId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	x := r.x().ipam().misc()
	d := x.Discos[in.IpamResourceDiscoveryId]
	if d == nil {
		return nil, discoGone(in.IpamResourceDiscoveryId)
	}
	if d.IsDefault {
		return nil, core.Errorf(400, "IncorrectState", "The specified action is not valid. The resource discovery %s is a default resource discovery.", d.IpamResourceDiscoveryId)
	}
	for _, a := range x.Assocs {
		if a.IpamResourceDiscoveryId == d.IpamResourceDiscoveryId {
			return nil, core.Errorf(400, "IncorrectState", "The specified action is not valid. The resource discovery %s is associated with an IPAM.", d.IpamResourceDiscoveryId)
		}
	}
	out := withTags(r, d, (*IpamDiscovery).view)
	out.State = "delete-in-progress"
	delete(x.Discos, d.IpamResourceDiscoveryId)
	delete(r.Tags, d.IpamResourceDiscoveryId)
	return &struct {
		Header
		D IpamDiscovery `xml:"ipamResourceDiscovery"`
	}{D: out}, nil
}

func (s *Service) associateIpamDiscovery(c *core.Ctx, in *struct {
	IpamId, IpamResourceDiscoveryId string
	TagSpecifications               []tagSpec `query:"TagSpecification"`
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	m := r.x().ipam()
	i, err := m.ipam(in.IpamId)
	if err != nil {
		return nil, err
	}
	x := m.misc()
	d := x.Discos[in.IpamResourceDiscoveryId]
	if d == nil {
		return nil, discoGone(in.IpamResourceDiscoveryId)
	}
	for _, a := range x.Assocs {
		if a.IpamId == i.IpamId && a.IpamResourceDiscoveryId == d.IpamResourceDiscoveryId {
			return nil, core.Errorf(400, "IncorrectState", "The specified action is not valid. The resource discovery %s is already associated with the IPAM %s.", d.IpamResourceDiscoveryId, i.IpamId)
		}
	}
	a := &IpamDiscoAssoc{OwnerId: r.Account, IpamResourceDiscoveryAssociationId: newID("ipam-res-disco-assoc"), IpamResourceDiscoveryId: d.IpamResourceDiscoveryId,
		IpamId: i.IpamId, IpamArn: i.IpamArn, IpamRegion: i.IpamRegion, ResourceDiscoveryStatus: "active", State: "associate-complete"}
	a.IpamResourceDiscoveryAssociationArn = core.ARN("ec2", i.IpamRegion, r.Account, "ipam-resource-discovery-association/"+a.IpamResourceDiscoveryAssociationId)
	x.Assocs[a.IpamResourceDiscoveryAssociationId] = a
	i.ResourceDiscoveryAssociationCount++
	r.tag(a.IpamResourceDiscoveryAssociationId, typed(in.TagSpecifications, "ipam-resource-discovery-association"))
	return &struct {
		Header
		A IpamDiscoAssoc `xml:"ipamResourceDiscoveryAssociation"`
	}{A: withTags(r, a, (*IpamDiscoAssoc).view)}, nil
}

func (s *Service) disassociateIpamDiscovery(c *core.Ctx, in *struct{ IpamResourceDiscoveryAssociationId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	m := r.x().ipam()
	a := m.misc().Assocs[in.IpamResourceDiscoveryAssociationId]
	if a == nil {
		return nil, notFoundID("InvalidIpamResourceDiscoveryAssociationId.NotFound", "ipam-resource-discovery-association", in.IpamResourceDiscoveryAssociationId)
	}
	if a.IsDefault {
		return nil, core.Errorf(400, "IncorrectState", "The specified action is not valid. The association %s is the default association.", a.IpamResourceDiscoveryAssociationId)
	}
	out := withTags(r, a, (*IpamDiscoAssoc).view)
	out.State = "disassociate-in-progress"
	delete(m.misc().Assocs, a.IpamResourceDiscoveryAssociationId)
	delete(r.Tags, a.IpamResourceDiscoveryAssociationId)
	if i := m.Ipams[a.IpamId]; i != nil {
		i.ResourceDiscoveryAssociationCount--
	}
	return &struct {
		Header
		A IpamDiscoAssoc `xml:"ipamResourceDiscoveryAssociation"`
	}{A: out}, nil
}

func (s *Service) describeIpamDiscoAssocs(c *core.Ctx, in *struct {
	Ids     []string `query:"IpamResourceDiscoveryAssociationId"`
	Filters []filter `query:"Filter"`
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	x := r.x().ipam().misc()
	_, _, served := (&IpamDiscoAssoc{}).view()
	if err := checkFilters(in.Filters, served); err != nil {
		return nil, err
	}
	if id := firstMissing(in.Ids, x.Assocs); id != "" {
		return nil, notFoundID("InvalidIpamResourceDiscoveryAssociationId.NotFound", "ipam-resource-discovery-association", id)
	}
	list, _ := describe(r, x.Assocs, in.Ids, in.Filters, "", "", (*IpamDiscoAssoc).view)
	return &struct {
		Header
		List []IpamDiscoAssoc `xml:"ipamResourceDiscoveryAssociationSet>item"`
	}{List: list}, nil
}

// ---- resource CIDRs: the VPCs in the region, as the IPAM scans them ----

type ipamResourceCidr struct {
	IpamId             string    `xml:"ipamId"`
	IpamScopeId        string    `xml:"ipamScopeId"`
	IpamPoolId         string    `xml:"ipamPoolId,omitempty"`
	ResourceRegion     string    `xml:"resourceRegion"`
	ResourceOwnerId    string    `xml:"resourceOwnerId"`
	ResourceId         string    `xml:"resourceId"`
	ResourceName       string    `xml:"resourceName,omitempty"`
	ResourceCidr       string    `xml:"resourceCidr"`
	ResourceType       string    `xml:"resourceType"`
	ResourceTags       []ipamTag `xml:"resourceTagSet>item"`
	IpUsage            string    `xml:"ipUsage"`
	ComplianceStatus   string    `xml:"complianceStatus"`
	ManagementState    string    `xml:"managementState"`
	OverlapStatus      string    `xml:"overlapStatus"`
	VpcId              string    `xml:"vpcId"`
	AvailabilityZoneId string    `xml:"availabilityZoneId,omitempty"`
}

// resourceCidrs lists the VPC CIDRs of the region seen in a scope; lock held.
func (r *region) resourceCidrs(m *ipamState, sc *IpamScope) []ipamResourceCidr {
	var out []ipamResourceCidr
	if sc.IpamScopeType != "private" {
		return nil
	}
	x := m.misc()
	for _, id := range core.SortedKeys(r.Vpcs) {
		v := r.Vpcs[id]
		for _, cidr := range v.cidrs() {
			rc := ipamResourceCidr{IpamId: sc.IpamId, IpamScopeId: sc.IpamScopeId, ResourceRegion: r.Name, ResourceOwnerId: r.Account, ResourceId: v.VpcId,
				ResourceCidr: cidr, ResourceType: "vpc", IpUsage: "0", ComplianceStatus: "unmanaged", ManagementState: "unmanaged", OverlapStatus: "nonoverlapping", VpcId: v.VpcId}
			for _, t := range r.tagSet(v.VpcId) {
				rc.ResourceTags = append(rc.ResourceTags, ipamTag(t))
				if t.Key == "Name" {
					rc.ResourceName = t.Value
				}
			}
			if x.Ignored[v.VpcId] {
				rc.ManagementState = "ignored"
			}
			for _, p := range m.Pools {
				if p.ScopeId != sc.IpamScopeId {
					continue
				}
				for _, a := range p.Allocs {
					if a.ResourceId == v.VpcId && a.Cidr == cidr {
						rc.IpamPoolId, rc.ManagementState, rc.ComplianceStatus = p.IpamPoolId, "managed", "compliant"
					}
				}
			}
			out = append(out, rc)
		}
	}
	return out
}

func (s *Service) getIpamResourceCidrs(c *core.Ctx, in *struct {
	IpamScopeId, IpamPoolId, ResourceId, ResourceType, ResourceOwner string
	Filters                                                          []filter `query:"Filter"`
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	m := r.x().ipam()
	sc, err := m.scope(in.IpamScopeId)
	if err != nil {
		return nil, err
	}
	out := &struct {
		Header
		List []ipamResourceCidr `xml:"ipamResourceCidrSet>item"`
	}{}
	for _, rc := range r.resourceCidrs(m, sc) {
		if (in.IpamPoolId == "" || rc.IpamPoolId == in.IpamPoolId) && (in.ResourceId == "" || rc.ResourceId == in.ResourceId) &&
			(in.ResourceType == "" || rc.ResourceType == in.ResourceType) && (in.ResourceOwner == "" || rc.ResourceOwnerId == in.ResourceOwner) &&
			match(in.Filters, map[string][]string{"management-state": {rc.ManagementState}, "compliance-status": {rc.ComplianceStatus}, "overlap-status": {rc.OverlapStatus},
				"ip-usage": {rc.IpUsage}, "vpc-id": {rc.VpcId}, "resource-cidr": {rc.ResourceCidr}}, nil) {
			out.List = append(out.List, rc)
		}
	}
	return out, nil
}

func (s *Service) modifyIpamResourceCidr(c *core.Ctx, in *struct {
	ResourceId, ResourceCidr, ResourceRegion, CurrentIpamScopeId, DestinationIpamScopeId string
	Monitored                                                                            bool
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	m := r.x().ipam()
	sc, err := m.scope(in.CurrentIpamScopeId)
	if err != nil {
		return nil, err
	}
	if sc.IpamScopeType != "private" {
		return nil, invalid("The scope %s is not private.", sc.IpamScopeId)
	}
	var found *ipamResourceCidr
	for _, rc := range r.resourceCidrs(m, sc) {
		if rc.ResourceId == in.ResourceId && rc.ResourceCidr == in.ResourceCidr {
			found = &rc
		}
	}
	if found == nil {
		return nil, core.Errorf(400, "InvalidResourceCidr.NotFound", "The specified resource ID %s and CIDR %s does not exist.", in.ResourceId, in.ResourceCidr)
	}
	if found.ManagementState != "managed" {
		if in.Monitored {
			delete(m.misc().Ignored, in.ResourceId)
			found.ManagementState = "unmanaged"
		} else {
			m.misc().Ignored[in.ResourceId] = true
			found.ManagementState = "ignored"
		}
	}
	return &struct {
		Header
		R ipamResourceCidr `xml:"ipamResourceCidr"`
	}{R: *found}, nil
}

// ---- what IPAM discovers ----

func (s *Service) discoveryCheck(c *core.Ctx, id, region string, regionParam string) (*region, *IpamDiscovery, error) {
	r := s.reg(c)
	d := r.x().ipam().misc().Discos[id]
	if d == nil {
		return nil, nil, discoGone(id)
	}
	if !slices.Contains(regions, region) {
		return nil, nil, invalid("Value (%s) for parameter %s is invalid. Unknown region.", region, regionParam)
	}
	return r, d, nil
}

func (s *Service) getIpamDiscoveredAccounts(c *core.Ctx, in *struct {
	IpamResourceDiscoveryId, DiscoveryRegion string
	MaxResults                               *int
}) (any, error) {
	if err := discoveredMax(in.MaxResults); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r, d, err := s.discoveryCheck(c, in.IpamResourceDiscoveryId, in.DiscoveryRegion, "discoveryRegion")
	if err != nil {
		return nil, err
	}
	type acct struct {
		AccountId                   string `xml:"accountId"`
		DiscoveryRegion             string `xml:"discoveryRegion"`
		LastAttemptedDiscoveryTime  string `xml:"lastAttemptedDiscoveryTime"`
		LastSuccessfulDiscoveryTime string `xml:"lastSuccessfulDiscoveryTime"`
	}
	out := &struct {
		Header
		List []acct `xml:"ipamDiscoveredAccountSet>item"`
	}{}
	if slices.Contains(d.OperatingRegions, ipamRegion{in.DiscoveryRegion}) {
		out.List = append(out.List, acct{r.Account, in.DiscoveryRegion, now(), now()})
	}
	return out, nil
}

func (s *Service) getIpamDiscoveredResourceCidrs(c *core.Ctx, in *struct {
	IpamResourceDiscoveryId, ResourceRegion string
	MaxResults                              *int
	Filters                                 []filter `query:"Filter"`
}) (any, error) {
	if err := discoveredMax(in.MaxResults); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r, d, err := s.discoveryCheck(c, in.IpamResourceDiscoveryId, in.ResourceRegion, "resourceRegion")
	if err != nil {
		return nil, err
	}
	type res struct {
		IpamResourceDiscoveryId string    `xml:"ipamResourceDiscoveryId"`
		ResourceRegion          string    `xml:"resourceRegion"`
		ResourceId              string    `xml:"resourceId"`
		ResourceOwnerId         string    `xml:"resourceOwnerId"`
		ResourceCidr            string    `xml:"resourceCidr"`
		ResourceType            string    `xml:"resourceType"`
		ResourceTags            []ipamTag `xml:"resourceTagSet>item"`
		IpUsage                 string    `xml:"ipUsage"`
		VpcId                   string    `xml:"vpcId"`
		SampleTime              string    `xml:"sampleTime"`
	}
	out := &struct {
		Header
		List []res `xml:"ipamDiscoveredResourceCidrSet>item"`
	}{}
	if !slices.Contains(d.OperatingRegions, ipamRegion{in.ResourceRegion}) || in.ResourceRegion != r.Name {
		return out, nil
	}
	for _, id := range core.SortedKeys(r.Vpcs) {
		for _, cidr := range r.Vpcs[id].cidrs() {
			x := res{d.IpamResourceDiscoveryId, r.Name, id, r.Account, cidr, "vpc", nil, "0", id, now()}
			if !match(in.Filters, map[string][]string{"resource-id": {id}, "resource-cidr": {cidr}, "resource-type": {"vpc"}, "vpc-id": {id}, "resource-owner-id": {r.Account},
				"resource-region": {r.Name}, "ipam-resource-discovery-id": {d.IpamResourceDiscoveryId}}, r.Tags[id]) {
				continue
			}
			for _, t := range r.tagSet(id) {
				x.ResourceTags = append(x.ResourceTags, ipamTag(t))
			}
			out.List = append(out.List, x)
		}
	}
	return out, nil
}

func (s *Service) getIpamDiscoveredPublicAddresses(c *core.Ctx, in *struct {
	IpamResourceDiscoveryId, AddressRegion string
	MaxResults                             *int
	Filters                                []filter `query:"Filter"`
}) (any, error) {
	if err := discoveredMax(in.MaxResults); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r, d, err := s.discoveryCheck(c, in.IpamResourceDiscoveryId, in.AddressRegion, "addressRegion")
	if err != nil {
		return nil, err
	}
	type addr struct {
		IpamResourceDiscoveryId string `xml:"ipamResourceDiscoveryId"`
		AddressRegion           string `xml:"addressRegion"`
		Address                 string `xml:"address"`
		AddressOwnerId          string `xml:"addressOwnerId"`
		AddressAllocationId     string `xml:"addressAllocationId"`
		AssociationStatus       string `xml:"associationStatus"`
		AddressType             string `xml:"addressType"`
		SampleTime              string `xml:"sampleTime"`
	}
	out := &struct {
		Header
		List   []addr `xml:"ipamDiscoveredPublicAddressSet>item"`
		Oldest string `xml:"oldestSampleTime"`
	}{Oldest: now()}
	if !slices.Contains(d.OperatingRegions, ipamRegion{in.AddressRegion}) || in.AddressRegion != r.Name {
		return out, nil
	}
	for _, ad := range r.elasticIPs() {
		if !match(in.Filters, map[string][]string{"address": {ad[0]}, "address-allocation-id": {ad[1]}, "association-status": {ad[2]}, "address-owner-id": {r.Account}}, nil) {
			continue
		}
		out.List = append(out.List, addr{d.IpamResourceDiscoveryId, r.Name, ad[0], r.Account, ad[1], ad[2], "service-managed-ip", now()})
	}
	return out, nil
}

func (s *Service) getIpamDiscoveredRoutes(c *core.Ctx, in *struct {
	IpamResourceDiscoveryId string
	MaxResults              *int
}) (any, error) {
	if err := discoveredMax(in.MaxResults); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.reg(c).x().ipam().misc().Discos[in.IpamResourceDiscoveryId] == nil {
		return nil, discoGone(in.IpamResourceDiscoveryId)
	}
	return &struct {
		Header
		List []struct{} `xml:"ipamDiscoveredRouteSet>item"`
	}{}, nil
}

// ---- policies ----

type IpamPolicy struct {
	OwnerId          string `xml:"ownerId"`
	IpamPolicyId     string `xml:"ipamPolicyId"`
	IpamPolicyArn    string `xml:"ipamPolicyArn"`
	IpamPolicyRegion string `xml:"ipamPolicyRegion"`
	State            string `xml:"state"`
	StateMessage     string `xml:"stateMessage,omitempty"`
	TagSet           []Tag  `xml:"tagSet>item" json:"-"`
	IpamId           string `xml:"ipamId"`

	Rules map[string][]string `xml:"-"` // locale|resource type → source pool ids
}

func (p *IpamPolicy) view() (string, *[]Tag, map[string][]string) {
	return p.IpamPolicyId, &p.TagSet, map[string][]string{"ipam-policy-id": {p.IpamPolicyId}, "ipam-id": {p.IpamId}, "state": {p.State}, "owner-id": {p.OwnerId}}
}

func (s *Service) createIpamPolicy(c *core.Ctx, in *struct {
	IpamId            string
	TagSpecifications []tagSpec `query:"TagSpecification"`
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	m := r.x().ipam()
	i, err := m.ipam(in.IpamId)
	if err != nil {
		return nil, err
	}
	p := &IpamPolicy{OwnerId: r.Account, IpamPolicyId: newID("ipam-policy"), IpamPolicyRegion: c.Region, State: "create-complete", IpamId: i.IpamId, Rules: map[string][]string{}}
	p.IpamPolicyArn = core.ARN("ec2", c.Region, r.Account, "ipam-policy/"+p.IpamPolicyId)
	m.misc().Policies[p.IpamPolicyId] = p
	r.tag(p.IpamPolicyId, typed(in.TagSpecifications, "ipam-policy"))
	return &struct {
		Header
		P IpamPolicy `xml:"ipamPolicy"`
	}{P: building(withTags(r, p, (*IpamPolicy).view), func(x *IpamPolicy) *string { return &x.State })}, nil
}

func (s *Service) describeIpamPolicies(c *core.Ctx, in *struct {
	Ids     []string `query:"IpamPolicyId"`
	Filters []filter `query:"Filter"`
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	x := r.x().ipam().misc()
	_, _, served := (&IpamPolicy{}).view()
	if err := checkFilters(in.Filters, served); err != nil {
		return nil, err
	}
	for _, id := range in.Ids {
		if x.Policies[id] == nil {
			return nil, core.Errorf(400, "InvalidIpamPolicyId.NotFound", "The IPAM policy ID (%s) does not exist.", id)
		}
	}
	list, _ := describe(r, x.Policies, in.Ids, in.Filters, "", "", (*IpamPolicy).view)
	return &struct {
		Header
		List []IpamPolicy `xml:"ipamPolicySet>item"`
	}{List: list}, nil
}

func policyGone(id string) error {
	return notFoundID("InvalidIpamPolicyId.NotFound", "ipam-policy", id)
}

func (s *Service) deleteIpamPolicy(c *core.Ctx, in *struct{ IpamPolicyId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	x := r.x().ipam().misc()
	p := x.Policies[in.IpamPolicyId]
	if p == nil {
		return nil, policyGone(in.IpamPolicyId)
	}
	out := withTags(r, p, (*IpamPolicy).view)
	out.State = "delete-in-progress"
	delete(x.Policies, p.IpamPolicyId)
	delete(r.Tags, p.IpamPolicyId)
	if x.Enabled == p.IpamPolicyId {
		x.Enabled = ""
	}
	return &struct {
		Header
		P IpamPolicy `xml:"ipamPolicy"`
	}{P: out}, nil
}

func (s *Service) enableIpamPolicy(c *core.Ctx, in *struct{ IpamPolicyId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	x := s.reg(c).x().ipam().misc()
	if x.Policies[in.IpamPolicyId] == nil {
		return nil, policyGone(in.IpamPolicyId)
	}
	x.Enabled = in.IpamPolicyId
	return &struct {
		Header
		Id string `xml:"ipamPolicyId"`
	}{Id: in.IpamPolicyId}, nil
}

func (s *Service) disableIpamPolicy(c *core.Ctx, in *struct{ IpamPolicyId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	x := s.reg(c).x().ipam().misc()
	if x.Policies[in.IpamPolicyId] == nil {
		return nil, policyGone(in.IpamPolicyId)
	}
	if x.Enabled == in.IpamPolicyId {
		x.Enabled = ""
	}
	return &struct {
		Header
		Return bool `xml:"return"`
	}{Return: true}, nil
}

func (s *Service) getEnabledIpamPolicy(c *core.Ctx, in *struct{}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	x := s.reg(c).x().ipam().misc()
	return &struct {
		Header
		Enabled   bool   `xml:"ipamPolicyEnabled"`
		PolicyId  string `xml:"ipamPolicyId,omitempty"`
		ManagedBy string `xml:"managedBy,omitempty"`
	}{Enabled: x.Enabled != "", PolicyId: x.Enabled}, nil
}

type policyDoc struct {
	IpamPolicyId string `xml:"ipamPolicyId"`
	Locale       string `xml:"locale"`
	ResourceType string `xml:"resourceType"`
	Rules        []struct {
		SourceIpamPoolId string `xml:"sourceIpamPoolId"`
	} `xml:"allocationRuleSet>item"`
}

func mkDoc(id, key string, pools []string) policyDoc {
	loc, typ, _ := strings.Cut(key, "|")
	d := policyDoc{IpamPolicyId: id, Locale: loc, ResourceType: typ}
	for _, p := range pools {
		d.Rules = append(d.Rules, struct {
			SourceIpamPoolId string `xml:"sourceIpamPoolId"`
		}{p})
	}
	return d
}

func (s *Service) modifyIpamPolicyRules(c *core.Ctx, in *struct {
	IpamPolicyId, Locale, ResourceType string
	AllocationRules                    []struct{ SourceIpamPoolId string } `query:"AllocationRule"`
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.reg(c).x().ipam()
	p := m.misc().Policies[in.IpamPolicyId]
	if p == nil {
		return nil, policyGone(in.IpamPolicyId)
	}
	if !slices.Contains([]string{"alb", "eip", "rds", "rnat"}, in.ResourceType) {
		return nil, invalid("The resource type %s is not valid.", in.ResourceType)
	}
	var pools []string
	for _, a := range in.AllocationRules {
		if _, err := m.pool(a.SourceIpamPoolId); err != nil {
			return nil, err
		}
		pools = append(pools, a.SourceIpamPoolId)
	}
	key := in.Locale + "|" + in.ResourceType
	if len(pools) == 0 {
		delete(p.Rules, key)
	} else {
		p.Rules[key] = pools
	}
	return &struct {
		Header
		D policyDoc `xml:"ipamPolicyDocument"`
	}{D: mkDoc(p.IpamPolicyId, key, pools)}, nil
}

func (s *Service) getIpamPolicyRules(c *core.Ctx, in *struct{ IpamPolicyId, Locale, ResourceType string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.reg(c).x().ipam().misc().Policies[in.IpamPolicyId]
	if p == nil {
		return nil, policyGone(in.IpamPolicyId)
	}
	out := &struct {
		Header
		List []policyDoc `xml:"ipamPolicyDocumentSet>item"`
	}{}
	for _, k := range core.SortedKeys(p.Rules) {
		loc, typ, _ := strings.Cut(k, "|")
		if (in.Locale == "" || in.Locale == loc) && (in.ResourceType == "" || in.ResourceType == typ) {
			out.List = append(out.List, mkDoc(p.IpamPolicyId, k, p.Rules[k]))
		}
	}
	return out, nil
}

func (s *Service) getIpamPolicyOrgTargets(c *core.Ctx, in *struct{ IpamPolicyId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.reg(c).x().ipam().misc().Policies[in.IpamPolicyId] == nil {
		return nil, policyGone(in.IpamPolicyId)
	}
	return &struct {
		Header
		List []struct{} `xml:"organizationTargetSet>item"`
	}{}, nil
}

// ---- internet registry associations ----

type IpamRegistry struct {
	OwnerId                            string `xml:"ownerId"`
	IpamInternetRegistryAssociationId  string `xml:"ipamInternetRegistryAssociationId"`
	IpamInternetRegistryAssociationArn string `xml:"ipamInternetRegistryAssociationArn"`
	IpamId                             string `xml:"ipamId"`
	IpamRegion                         string `xml:"ipamRegion"`
	Rir                                string `xml:"rir"`
	OrganizationHandle                 string `xml:"organizationHandle"`
	Description                        string `xml:"description,omitempty"`
	State                              string `xml:"state"`
	StateMessage                       string `xml:"stateMessage,omitempty"`
	TagSet                             []Tag  `xml:"tagSet>item" json:"-"`
}

func (g *IpamRegistry) view() (string, *[]Tag, map[string][]string) {
	return g.IpamInternetRegistryAssociationId, &g.TagSet, map[string][]string{"ipam-internet-registry-association-id": {g.IpamInternetRegistryAssociationId},
		"ipam-id": {g.IpamId}, "rir": {g.Rir}, "state": {g.State}, "organization-handle": {g.OrganizationHandle}}
}

func registryGone(id string, describe bool) error {
	if describe {
		return core.Errorf(400, "InvalidIpamInternetRegistryAssociationId.NotFound", "The IPAM Internet Registry association (%s) does not exist.", id)
	}
	return notFoundID("InvalidIpamInternetRegistryAssociationId.NotFound", "ipam-internet-registry-association", id)
}

func (m *ipamMisc) registry(id string) (*IpamRegistry, error) {
	if g := m.Registry[id]; g != nil {
		return g, nil
	}
	if !strings.HasPrefix(id, "ipam-internet-registry-assoc-") && !(wellFormed(id, "ipam-ira") && !placeholderID(id)) {
		return nil, core.Errorf(400, "InvalidIpamInternetRegistryAssociationId.Malformed", "The ipam-internet-registry-association ID '%s' is malformed", id)
	}
	return nil, registryGone(id, false)
}

func (s *Service) createIpamRegistry(c *core.Ctx, in *struct {
	IpamId, Rir, OrganizationHandle, Description string
	TagSpecifications                            []tagSpec `query:"TagSpecification"`
}) (any, error) {
	if !slices.Contains([]string{"ARIN", "RIPE", "APNIC", "LACNIC", "AFRINIC"}, strings.ToUpper(in.Rir)) {
		return nil, invalid("Value (%s) for parameter rir is invalid. Value must be one of ARIN, RIPE, APNIC, LACNIC, AFRINIC.", in.Rir)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	m := r.x().ipam()
	i, err := m.ipam(in.IpamId)
	if err != nil {
		return nil, err
	}
	g := &IpamRegistry{OwnerId: r.Account, IpamInternetRegistryAssociationId: newID("ipam-ira"), IpamId: i.IpamId, IpamRegion: i.IpamRegion, Rir: strings.ToUpper(in.Rir),
		OrganizationHandle: in.OrganizationHandle, Description: in.Description, State: "enable-complete"}
	g.IpamInternetRegistryAssociationArn = core.ARN("ec2", i.IpamRegion, r.Account, "ipam-internet-registry-association/"+g.IpamInternetRegistryAssociationId)
	m.misc().Registry[g.IpamInternetRegistryAssociationId] = g
	r.tag(g.IpamInternetRegistryAssociationId, typed(in.TagSpecifications, "ipam-internet-registry-association"))
	return &struct {
		Header
		G IpamRegistry `xml:"ipamInternetRegistryAssociation"`
	}{G: withTags(r, g, (*IpamRegistry).view)}, nil
}

func (s *Service) describeIpamRegistry(c *core.Ctx, in *struct {
	Ids     []string `query:"IpamInternetRegistryAssociationId"`
	Filters []filter `query:"Filter"`
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	x := r.x().ipam().misc()
	_, _, served := (&IpamRegistry{}).view()
	if err := checkFilters(in.Filters, served); err != nil {
		return nil, err
	}
	for _, id := range in.Ids {
		if x.Registry[id] == nil {
			return nil, registryGone(id, true)
		}
	}
	list, _ := describe(r, x.Registry, in.Ids, in.Filters, "", "", (*IpamRegistry).view)
	return &struct {
		Header
		List []IpamRegistry `xml:"ipamInternetRegistryAssociationSet>item"`
	}{List: list}, nil
}

func (s *Service) deleteIpamRegistry(c *core.Ctx, in *struct{ IpamInternetRegistryAssociationId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	x := r.x().ipam().misc()
	g, err := x.registry(in.IpamInternetRegistryAssociationId)
	if err != nil {
		return nil, err
	}
	out := withTags(r, g, (*IpamRegistry).view)
	out.State = "delete-in-progress"
	delete(x.Registry, g.IpamInternetRegistryAssociationId)
	delete(r.Tags, g.IpamInternetRegistryAssociationId)
	return &struct {
		Header
		G IpamRegistry `xml:"ipamInternetRegistryAssociation"`
	}{G: out}, nil
}

// registryList serves the calls that read one registry association: ASNs, CIDRs, routing policy registrations.
func (s *Service) registryList(listName string) func(*core.Ctx, *struct{ IpamInternetRegistryAssociationId string }) (any, error) {
	return func(c *core.Ctx, in *struct{ IpamInternetRegistryAssociationId string }) (any, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		if _, err := s.reg(c).x().ipam().misc().registry(in.IpamInternetRegistryAssociationId); err != nil {
			return nil, err
		}
		if listName == "asns" {
			return &struct {
				Header
				List []struct{} `xml:"ipamInternetRegistryAssociationAsnSet>item"`
			}{}, nil
		}
		return &struct {
			Header
			List []struct{} `xml:"ipamInternetRegistryAssociationCidrSet>item"`
		}{}, nil
	}
}

// registryOnly answers the calls that need an association in a state a new one is not in.
func (s *Service) registryOnly(c *core.Ctx, in *struct{ IpamInternetRegistryAssociationId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g, err := s.reg(c).x().ipam().misc().registry(in.IpamInternetRegistryAssociationId)
	if err != nil {
		return nil, err
	}
	return nil, core.Errorf(400, "IncorrectState", "The specified action is not valid. The Internet Registry association %s is in an invalid state %s.", g.IpamInternetRegistryAssociationId, g.State)
}

// ---- external resource verification tokens ----

type IpamToken struct {
	IpamExternalResourceVerificationTokenId  string `xml:"ipamExternalResourceVerificationTokenId"`
	IpamExternalResourceVerificationTokenArn string `xml:"ipamExternalResourceVerificationTokenArn"`
	IpamId                                   string `xml:"ipamId"`
	IpamArn                                  string `xml:"ipamArn"`
	IpamRegion                               string `xml:"ipamRegion"`
	TokenValue                               string `xml:"tokenValue"`
	TokenName                                string `xml:"tokenName"`
	NotAfter                                 string `xml:"notAfter"`
	Status                                   string `xml:"status"`
	TagSet                                   []Tag  `xml:"tagSet>item" json:"-"`
	State                                    string `xml:"state"`
}

func (t *IpamToken) view() (string, *[]Tag, map[string][]string) {
	return t.IpamExternalResourceVerificationTokenId, &t.TagSet, map[string][]string{"ipam-external-resource-verification-token-id": {t.IpamExternalResourceVerificationTokenId},
		"ipam-id": {t.IpamId}, "state": {t.State}, "status": {t.Status}, "token-name": {t.TokenName}, "token-value": {t.TokenValue}}
}

func (s *Service) createIpamToken(c *core.Ctx, in *struct {
	IpamId            string
	TagSpecifications []tagSpec `query:"TagSpecification"`
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	m := r.x().ipam()
	i, err := m.ipam(in.IpamId)
	if err != nil {
		return nil, err
	}
	t := &IpamToken{IpamExternalResourceVerificationTokenId: newID("ipam-ext-res-ver-token"), IpamId: i.IpamId, IpamArn: i.IpamArn, IpamRegion: i.IpamRegion,
		TokenValue: core.RandHex(16), TokenName: "token-" + core.RandHex(4), NotAfter: time.Now().Add(7 * 24 * time.Hour).UTC().Format(core.ISO), Status: "valid", State: "create-complete"}
	t.IpamExternalResourceVerificationTokenArn = core.ARN("ec2", i.IpamRegion, r.Account, "ipam-external-resource-verification-token/"+t.IpamExternalResourceVerificationTokenId)
	m.misc().Tokens[t.IpamExternalResourceVerificationTokenId] = t
	r.tag(t.IpamExternalResourceVerificationTokenId, typed(in.TagSpecifications, "ipam-external-resource-verification-token"))
	return &struct {
		Header
		T IpamToken `xml:"ipamExternalResourceVerificationToken"`
	}{T: building(withTags(r, t, (*IpamToken).view), func(x *IpamToken) *string { return &x.State })}, nil
}

func tokenGone(id string) error {
	return notFoundID("InvalidIpamExternalResourceVerificationTokenId.NotFound", "ipam-external-resource-verification-token", id)
}

func (s *Service) describeIpamTokens(c *core.Ctx, in *struct {
	Ids     []string `query:"IpamExternalResourceVerificationTokenId"`
	Filters []filter `query:"Filter"`
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	x := r.x().ipam().misc()
	_, _, served := (&IpamToken{}).view()
	if err := checkFilters(in.Filters, served); err != nil {
		return nil, err
	}
	if id := firstMissing(in.Ids, x.Tokens); id != "" {
		return nil, tokenGone(id)
	}
	list, _ := describe(r, x.Tokens, in.Ids, in.Filters, "", "", (*IpamToken).view)
	return &struct {
		Header
		List []IpamToken `xml:"ipamExternalResourceVerificationTokenSet>item"`
	}{List: list}, nil
}

func (s *Service) deleteIpamToken(c *core.Ctx, in *struct{ IpamExternalResourceVerificationTokenId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	x := r.x().ipam().misc()
	t := x.Tokens[in.IpamExternalResourceVerificationTokenId]
	if t == nil {
		return nil, tokenGone(in.IpamExternalResourceVerificationTokenId)
	}
	out := withTags(r, t, (*IpamToken).view)
	out.State = "delete-in-progress"
	delete(x.Tokens, t.IpamExternalResourceVerificationTokenId)
	delete(r.Tags, t.IpamExternalResourceVerificationTokenId)
	return &struct {
		Header
		T IpamToken `xml:"ipamExternalResourceVerificationToken"`
	}{T: out}, nil
}

// ---- prefix list resolvers and their targets ----

type IpamResolver struct {
	OwnerId                          string `xml:"ownerId"`
	IpamPrefixListResolverId         string `xml:"ipamPrefixListResolverId"`
	IpamPrefixListResolverArn        string `xml:"ipamPrefixListResolverArn"`
	IpamArn                          string `xml:"ipamArn"`
	IpamRegion                       string `xml:"ipamRegion"`
	Description                      string `xml:"description,omitempty"`
	AddressFamily                    string `xml:"addressFamily"`
	State                            string `xml:"state"`
	TagSet                           []Tag  `xml:"tagSet>item" json:"-"`
	LastVersionCreationStatus        string `xml:"lastVersionCreationStatus"`
	LastVersionCreationStatusMessage string `xml:"lastVersionCreationStatusMessage,omitempty"`
}

func (p *IpamResolver) view() (string, *[]Tag, map[string][]string) {
	return p.IpamPrefixListResolverId, &p.TagSet, map[string][]string{"ipam-prefix-list-resolver-id": {p.IpamPrefixListResolverId}, "address-family": {p.AddressFamily},
		"owner-id": {p.OwnerId}, "state": {p.State}, "ipam-arn": {p.IpamArn}, "description": {p.Description}}
}

type IpamResolverTgt struct {
	IpamPrefixListResolverTargetId  string `xml:"ipamPrefixListResolverTargetId"`
	IpamPrefixListResolverTargetArn string `xml:"ipamPrefixListResolverTargetArn"`
	IpamPrefixListResolverId        string `xml:"ipamPrefixListResolverId"`
	OwnerId                         string `xml:"ownerId"`
	PrefixListId                    string `xml:"prefixListId"`
	PrefixListRegion                string `xml:"prefixListRegion"`
	DesiredVersion                  *int64 `xml:"desiredVersion"`
	LastSyncedVersion               int64  `xml:"lastSyncedVersion"`
	TrackLatestVersion              bool   `xml:"trackLatestVersion"`
	StateMessage                    string `xml:"stateMessage,omitempty"`
	State                           string `xml:"state"`
	TagSet                          []Tag  `xml:"tagSet>item" json:"-"`
}

func (t *IpamResolverTgt) view() (string, *[]Tag, map[string][]string) {
	return t.IpamPrefixListResolverTargetId, &t.TagSet, map[string][]string{"ipam-prefix-list-resolver-target-id": {t.IpamPrefixListResolverTargetId},
		"ipam-prefix-list-resolver-id": {t.IpamPrefixListResolverId}, "owner-id": {t.OwnerId}, "prefix-list-id": {t.PrefixListId}, "prefix-list-region": {t.PrefixListRegion}, "state": {t.State}}
}

func resolverGone(id string) error {
	if strings.HasPrefix(id, "ipam-prefix-list-resolver-") { // AWS treats an unknown id of this shape as malformed
		return core.Errorf(400, "InvalidIpamPrefixListResolverId.Malformed", "The ipam-prefix-list-resolver ID '%s' is malformed", id)
	}
	return notFoundID("InvalidIpamPrefixListResolverId.NotFound", "ipam-prefix-list-resolver", id)
}

func targetGone(id string) error {
	return notFoundID("InvalidIpamPrefixListResolverTargetId.NotFound", "ipam-prefix-list-resolver-target", id)
}

func (s *Service) createIpamResolver(c *core.Ctx, in *struct {
	IpamId, Description, AddressFamily string
	TagSpecifications                  []tagSpec `query:"TagSpecification"`
}) (any, error) {
	if in.AddressFamily != "ipv4" && in.AddressFamily != "ipv6" {
		return nil, invalid("Value (%s) for parameter addressFamily is invalid. Value must be ipv4 or ipv6.", in.AddressFamily)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	m := r.x().ipam()
	i, err := m.ipam(in.IpamId)
	if err != nil {
		return nil, err
	}
	p := &IpamResolver{OwnerId: r.Account, IpamPrefixListResolverId: newID("ipam-plr"), IpamArn: i.IpamArn, IpamRegion: i.IpamRegion, Description: in.Description,
		AddressFamily: in.AddressFamily, State: "create-complete", LastVersionCreationStatus: "complete"}
	p.IpamPrefixListResolverArn = core.ARN("ec2", i.IpamRegion, r.Account, "ipam-prefix-list-resolver/"+p.IpamPrefixListResolverId)
	m.misc().Resolvers[p.IpamPrefixListResolverId] = p
	r.tag(p.IpamPrefixListResolverId, typed(in.TagSpecifications, "ipam-prefix-list-resolver"))
	return &struct {
		Header
		P IpamResolver `xml:"ipamPrefixListResolver"`
	}{P: building(withTags(r, p, (*IpamResolver).view), func(x *IpamResolver) *string { return &x.State })}, nil
}

func (s *Service) describeIpamResolvers(c *core.Ctx, in *struct {
	Ids     []string `query:"IpamPrefixListResolverId"`
	Filters []filter `query:"Filter"`
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	x := r.x().ipam().misc()
	_, _, served := (&IpamResolver{}).view()
	if err := checkFilters(in.Filters, served); err != nil {
		return nil, err
	}
	if firstMissing(in.Ids, x.Resolvers) != "" {
		return nil, core.Errorf(400, "InvalidIpamPrefixListResolverId.NotFound", "The specified IPAM Prefix List Resolver does not exist.")
	}
	list, _ := describe(r, x.Resolvers, in.Ids, in.Filters, "", "", (*IpamResolver).view)
	return &struct {
		Header
		List []IpamResolver `xml:"ipamPrefixListResolverSet>item"`
	}{List: list}, nil
}

func (s *Service) modifyIpamResolver(c *core.Ctx, in *struct{ IpamPrefixListResolverId, Description string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	p := r.x().ipam().misc().Resolvers[in.IpamPrefixListResolverId]
	if p == nil {
		return nil, resolverGone(in.IpamPrefixListResolverId)
	}
	if in.Description != "" {
		p.Description = in.Description
	}
	return &struct {
		Header
		P IpamResolver `xml:"ipamPrefixListResolver"`
	}{P: withTags(r, p, (*IpamResolver).view)}, nil
}

func (s *Service) deleteIpamResolver(c *core.Ctx, in *struct{ IpamPrefixListResolverId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	x := r.x().ipam().misc()
	p := x.Resolvers[in.IpamPrefixListResolverId]
	if p == nil {
		return nil, resolverGone(in.IpamPrefixListResolverId)
	}
	for _, t := range x.Targets {
		if t.IpamPrefixListResolverId == p.IpamPrefixListResolverId {
			return nil, core.Errorf(400, "DependencyViolation", "The resolver %s has targets and cannot be deleted.", p.IpamPrefixListResolverId)
		}
	}
	out := withTags(r, p, (*IpamResolver).view)
	out.State = "delete-in-progress"
	delete(x.Resolvers, p.IpamPrefixListResolverId)
	delete(r.Tags, p.IpamPrefixListResolverId)
	return &struct {
		Header
		P IpamResolver `xml:"ipamPrefixListResolver"`
	}{P: out}, nil
}

func (s *Service) createIpamTarget(c *core.Ctx, in *struct {
	IpamPrefixListResolverId, PrefixListId, PrefixListRegion string
	DesiredVersion                                           *int64
	TrackLatestVersion                                       bool
	TagSpecifications                                        []tagSpec `query:"TagSpecification"`
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	x := r.x().ipam().misc()
	p := x.Resolvers[in.IpamPrefixListResolverId]
	if p == nil {
		return nil, resolverGone(in.IpamPrefixListResolverId)
	}
	t := &IpamResolverTgt{IpamPrefixListResolverTargetId: newID("ipam-plrt"), IpamPrefixListResolverId: p.IpamPrefixListResolverId, OwnerId: r.Account,
		PrefixListId: in.PrefixListId, PrefixListRegion: in.PrefixListRegion, DesiredVersion: in.DesiredVersion, LastSyncedVersion: 1,
		TrackLatestVersion: in.TrackLatestVersion, State: "create-complete"}
	t.IpamPrefixListResolverTargetArn = core.ARN("ec2", in.PrefixListRegion, r.Account, "ipam-prefix-list-resolver-target/"+t.IpamPrefixListResolverTargetId)
	x.Targets[t.IpamPrefixListResolverTargetId] = t
	r.tag(t.IpamPrefixListResolverTargetId, typed(in.TagSpecifications, "ipam-prefix-list-resolver-target"))
	return &struct {
		Header
		T IpamResolverTgt `xml:"ipamPrefixListResolverTarget"`
	}{T: withTags(r, t, (*IpamResolverTgt).view)}, nil
}

func (s *Service) describeIpamTargets(c *core.Ctx, in *struct {
	Ids        []string `query:"IpamPrefixListResolverTargetId"`
	ResolverId string   `query:"IpamPrefixListResolverId"`
	Filters    []filter `query:"Filter"`
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	x := r.x().ipam().misc()
	_, _, served := (&IpamResolverTgt{}).view()
	if err := checkFilters(in.Filters, served); err != nil {
		return nil, err
	}
	if in.ResolverId != "" && x.Resolvers[in.ResolverId] == nil {
		return nil, core.Errorf(400, "InvalidIpamPrefixListResolverId.NotFound", "The specified IPAM Prefix List Resolver does not exist.")
	}
	if firstMissing(in.Ids, x.Targets) != "" {
		return nil, core.Errorf(400, "InvalidIpamPrefixListResolverTargetId.NotFound", "The specified IPAM Prefix List Resolver Target does not exist.")
	}
	list, _ := describe(r, x.Targets, in.Ids, in.Filters, "", "", (*IpamResolverTgt).view)
	if in.ResolverId != "" {
		list = slices.DeleteFunc(list, func(t IpamResolverTgt) bool { return t.IpamPrefixListResolverId != in.ResolverId })
	}
	return &struct {
		Header
		List []IpamResolverTgt `xml:"ipamPrefixListResolverTargetSet>item"`
	}{List: list}, nil
}

func (s *Service) modifyIpamTarget(c *core.Ctx, in *struct {
	IpamPrefixListResolverTargetId string
	DesiredVersion                 *int64
	TrackLatestVersion             *bool
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	t := r.x().ipam().misc().Targets[in.IpamPrefixListResolverTargetId]
	if t == nil {
		return nil, targetGone(in.IpamPrefixListResolverTargetId)
	}
	if in.DesiredVersion != nil {
		t.DesiredVersion = in.DesiredVersion
	}
	if in.TrackLatestVersion != nil {
		t.TrackLatestVersion = *in.TrackLatestVersion
	}
	if in.DesiredVersion != nil || in.TrackLatestVersion != nil {
		t.State = "sync-complete" // a changed version setting makes the resolver sync again
	}
	return &struct {
		Header
		T IpamResolverTgt `xml:"ipamPrefixListResolverTarget"`
	}{T: withTags(r, t, (*IpamResolverTgt).view)}, nil
}

func (s *Service) deleteIpamTarget(c *core.Ctx, in *struct{ IpamPrefixListResolverTargetId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	x := r.x().ipam().misc()
	t := x.Targets[in.IpamPrefixListResolverTargetId]
	if t == nil {
		return nil, targetGone(in.IpamPrefixListResolverTargetId)
	}
	out := withTags(r, t, (*IpamResolverTgt).view)
	out.State = "delete-in-progress"
	delete(x.Targets, t.IpamPrefixListResolverTargetId)
	delete(r.Tags, t.IpamPrefixListResolverTargetId)
	return &struct {
		Header
		T IpamResolverTgt `xml:"ipamPrefixListResolverTarget"`
	}{T: out}, nil
}

// resolverRead serves the reads of one resolver (rules, versions, version entries): a resolver here has none.
func (s *Service) resolverRead(list string) func(*core.Ctx, *struct{ IpamPrefixListResolverId string }) (any, error) {
	return func(c *core.Ctx, in *struct{ IpamPrefixListResolverId string }) (any, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.reg(c).x().ipam().misc().Resolvers[in.IpamPrefixListResolverId] == nil {
			return nil, resolverGone(in.IpamPrefixListResolverId)
		}
		return &struct {
			Header
			List []struct{} `xml:"list>item"`
		}{}, nil
	}
}

// ---- BYOASN and BYOIP: nothing is ever provisioned here, so these answer with AWS's errors ----

func (s *Service) byoasnOp(op string) func(*core.Ctx, *struct{ IpamId, Asn, Cidr string }) (any, error) {
	return func(c *core.Ctx, in *struct{ IpamId, Asn, Cidr string }) (any, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		if op == "Provision" || op == "Deprovision" {
			if s.reg(c).x().ipam().Ipams[in.IpamId] == nil {
				return nil, core.Errorf(400, "InvalidIpamId.NotFound", "The ipam ID '%s' does not exist", in.IpamId)
			}
		}
		switch op {
		case "Provision":
			return nil, invalid("Asn format is invalid")
		case "Deprovision":
			return nil, core.Errorf(400, "InvalidAsn.NotFound", "The requested ASN could not be found.")
		}
		return nil, core.Errorf(400, "InvalidCidr.NotFound", "The requested CIDR could not be found in IPAM.")
	}
}

func (s *Service) describeIpamByoasn(c *core.Ctx, in *struct{}) (any, error) {
	return &struct {
		Header
		List []struct{} `xml:"byoasnSet>item"`
	}{}, nil
}

func (s *Service) moveByoipCidrToIpam(c *core.Ctx, in *struct{ IpamPoolId, Cidr string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.reg(c).x().ipam().pool(in.IpamPoolId); err != nil {
		return nil, err
	}
	return nil, core.Errorf(400, "InvalidCidr.NotFound", "The CIDR (%s) does not exist.", in.Cidr)
}

func (s *Service) ipamAdmin(on bool) func(*core.Ctx, *struct{ DelegatedAdminAccountId string }) (any, error) {
	return func(c *core.Ctx, in *struct{ DelegatedAdminAccountId string }) (any, error) {
		return &struct {
			Header
			Success bool `xml:"success"`
		}{Success: true}, nil
	}
}

// elasticIPs lists the region's Elastic IPs as address, allocation id and association status.
func (r *region) elasticIPs() [][3]string {
	var out [][3]string
	for _, id := range core.SortedKeys(r.Net.Addresses) {
		a := r.Net.Addresses[id]
		st := "disassociated"
		if a.AssociationId != "" {
			st = "associated"
		}
		out = append(out, [3]string{a.PublicIp, a.AllocationId, st})
	}
	return out
}

func (s *Service) ipamOps2() map[string]core.Handler {
	return map[string]core.Handler{
		"CreateIpamResourceDiscovery": core.H(s.createIpamDiscovery), "DescribeIpamResourceDiscoveries": core.H(s.describeIpamDiscoveries),
		"ModifyIpamResourceDiscovery": core.H(s.modifyIpamDiscovery), "DeleteIpamResourceDiscovery": core.H(s.deleteIpamDiscovery),
		"AssociateIpamResourceDiscovery": core.H(s.associateIpamDiscovery), "DisassociateIpamResourceDiscovery": core.H(s.disassociateIpamDiscovery),
		"DescribeIpamResourceDiscoveryAssociations": core.H(s.describeIpamDiscoAssocs),
		"GetIpamResourceCidrs":                      core.H(s.getIpamResourceCidrs), "ModifyIpamResourceCidr": core.H(s.modifyIpamResourceCidr),
		"GetIpamDiscoveredAccounts": core.H(s.getIpamDiscoveredAccounts), "GetIpamDiscoveredResourceCidrs": core.H(s.getIpamDiscoveredResourceCidrs),
		"GetIpamDiscoveredPublicAddresses": core.H(s.getIpamDiscoveredPublicAddresses), "GetIpamDiscoveredRoutes": core.H(s.getIpamDiscoveredRoutes),
		"CreateIpamPolicy": core.H(s.createIpamPolicy), "DescribeIpamPolicies": core.H(s.describeIpamPolicies), "DeleteIpamPolicy": core.H(s.deleteIpamPolicy),
		"EnableIpamPolicy": core.H(s.enableIpamPolicy), "DisableIpamPolicy": core.H(s.disableIpamPolicy), "GetEnabledIpamPolicy": core.H(s.getEnabledIpamPolicy),
		"ModifyIpamPolicyAllocationRules": core.H(s.modifyIpamPolicyRules), "GetIpamPolicyAllocationRules": core.H(s.getIpamPolicyRules),
		"GetIpamPolicyOrganizationTargets":      core.H(s.getIpamPolicyOrgTargets),
		"CreateIpamInternetRegistryAssociation": core.H(s.createIpamRegistry), "DescribeIpamInternetRegistryAssociations": core.H(s.describeIpamRegistry),
		"DeleteIpamInternetRegistryAssociation":  core.H(s.deleteIpamRegistry),
		"GetIpamInternetRegistryAssociationAsns": core.H(s.registryList("asns")), "GetIpamInternetRegistryAssociationCidrs": core.H(s.registryList("cidrs")),
		"GetIpamRoutingPolicyRegistrations": core.H(s.registryList("registrations")), "GetIpamRoutingPolicyRegistrationDeltas": core.H(s.registryList("deltas")),
		"GetIpamRouteOriginAuthorizations":      core.H(s.registryList("roas")),
		"EnableIpamInternetRegistryAssociation": core.H(s.registryOnly), "CreateIpamRoutingPolicyRegistration": core.H(s.registryOnly),
		"ModifyIpamRoutingPolicyRegistration": core.H(s.registryOnly), "DeleteIpamRoutingPolicyRegistration": core.H(s.registryOnly),
		"BatchModifyIpamRoutingPolicyRegistrations":   core.H(s.registryOnly),
		"CreateIpamExternalResourceVerificationToken": core.H(s.createIpamToken), "DescribeIpamExternalResourceVerificationTokens": core.H(s.describeIpamTokens),
		"DeleteIpamExternalResourceVerificationToken": core.H(s.deleteIpamToken),
		"CreateIpamPrefixListResolver":                core.H(s.createIpamResolver), "DescribeIpamPrefixListResolvers": core.H(s.describeIpamResolvers),
		"ModifyIpamPrefixListResolver": core.H(s.modifyIpamResolver), "DeleteIpamPrefixListResolver": core.H(s.deleteIpamResolver),
		"CreateIpamPrefixListResolverTarget": core.H(s.createIpamTarget), "DescribeIpamPrefixListResolverTargets": core.H(s.describeIpamTargets),
		"ModifyIpamPrefixListResolverTarget": core.H(s.modifyIpamTarget), "DeleteIpamPrefixListResolverTarget": core.H(s.deleteIpamTarget),
		"GetIpamPrefixListResolverRules": core.H(s.resolverRead("rules")), "GetIpamPrefixListResolverVersions": core.H(s.resolverRead("versions")),
		"GetIpamPrefixListResolverVersionEntries": core.H(s.resolverRead("entries")),
		"ProvisionIpamByoasn":                     core.H(s.byoasnOp("Provision")), "DeprovisionIpamByoasn": core.H(s.byoasnOp("Deprovision")),
		"AssociateIpamByoasn": core.H(s.byoasnOp("Associate")), "DisassociateIpamByoasn": core.H(s.byoasnOp("Disassociate")),
		"DescribeIpamByoasn": core.H(s.describeIpamByoasn), "MoveByoipCidrToIpam": core.H(s.moveByoipCidrToIpam),
		"GetIpamRouteProtectionFindings":     core.H(s.routeProtectionFindings),
		"EnableIpamOrganizationAdminAccount": core.H(s.ipamAdmin(true)), "DisableIpamOrganizationAdminAccount": core.H(s.ipamAdmin(false)),
	}
}

func (s *Service) routeProtectionFindings(c *core.Ctx, in *struct{ IpamId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.reg(c).x().ipam().ipam(in.IpamId); err != nil {
		return nil, err
	}
	return &struct {
		Header
		IpamId string     `xml:"ipamId"`
		List   []struct{} `xml:"routeProtectionFindingSet>item"`
	}{IpamId: in.IpamId}, nil
}

// ipamExists reports whether an IPAM resource of the given type exists; lock held.
func (e *extras) ipamExists(typ, id string) bool {
	m := e.ipam()
	x := m.misc()
	switch typ {
	case "ipam":
		return m.Ipams[id] != nil
	case "ipam-scope":
		return m.Scopes[id] != nil
	case "ipam-pool":
		return m.Pools[id] != nil
	case "ipam-pool-allocation":
		for _, p := range m.Pools {
			if slices.ContainsFunc(p.Allocs, func(a PoolAlloc) bool { return a.IpamPoolAllocationId == id }) {
				return true
			}
		}
	case "ipam-resource-discovery":
		return x.Discos[id] != nil
	case "ipam-resource-discovery-association":
		return x.Assocs[id] != nil
	case "ipam-policy":
		return x.Policies[id] != nil
	case "ipam-internet-registry-association":
		return x.Registry[id] != nil
	case "ipam-external-resource-verification-token":
		return x.Tokens[id] != nil
	case "ipam-prefix-list-resolver":
		return x.Resolvers[id] != nil
	case "ipam-prefix-list-resolver-target":
		return x.Targets[id] != nil
	}
	return false
}

// placeholderID spots an ipam-ira id made of one or two repeated digits (such as all zeros): never a real id.
func placeholderID(id string) bool {
	hex, ok := strings.CutPrefix(id, "ipam-ira-")
	if !ok {
		return false
	}
	seen := map[rune]bool{}
	for _, c := range hex {
		seen[c] = true
	}
	return len(seen) <= 2
}

// discoveredMax checks MaxResults of the GetIpamDiscovered* calls (AWS wants 100 to 1000).
func discoveredMax(n *int) error {
	if n != nil && (*n < 100 || *n > 1000) {
		return core.Errorf(400, "InvalidMaxResults", "The number of requested max results must be between 100 and 1000.")
	}
	return nil
}
