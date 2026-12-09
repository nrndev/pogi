package ec2

// IPAM: the IPAM itself, its scopes and pools, the CIDRs provisioned to a pool and
// the allocations carved from it (including VPC CIDRs). Work settles at once; a
// request that AWS accepts and fails later (a CIDR the parent cannot supply) answers
// with the pending state and reads back as failed.

import (
	"encoding/xml"
	"maps"
	"math/big"
	"net"
	"slices"

	"github.com/nrndev/pogi/internal/core"
)

// Ipam is an IPAM.
type Ipam struct {
	OwnerId                               string       `xml:"ownerId"`
	IpamId                                string       `xml:"ipamId"`
	IpamArn                               string       `xml:"ipamArn"`
	IpamRegion                            string       `xml:"ipamRegion"`
	PublicDefaultScopeId                  string       `xml:"publicDefaultScopeId"`
	PrivateDefaultScopeId                 string       `xml:"privateDefaultScopeId"`
	ScopeCount                            int          `xml:"scopeCount"`
	Description                           string       `xml:"description,omitempty"`
	OperatingRegions                      []ipamRegion `xml:"operatingRegionSet>item"`
	State                                 string       `xml:"state"`
	TagSet                                []Tag        `xml:"tagSet>item" json:"-"`
	DefaultResourceDiscoveryId            string       `xml:"defaultResourceDiscoveryId"`
	DefaultResourceDiscoveryAssociationId string       `xml:"defaultResourceDiscoveryAssociationId"`
	ResourceDiscoveryAssociationCount     int          `xml:"resourceDiscoveryAssociationCount"`
	StateMessage                          string       `xml:"stateMessage,omitempty"`
	Tier                                  string       `xml:"tier"`
	EnablePrivateGua                      bool         `xml:"enablePrivateGua"`
	MeteredAccount                        string       `xml:"meteredAccount,omitempty"`
}

type ipamRegion struct {
	RegionName string `xml:"regionName"`
}

func (i *Ipam) view() (string, *[]Tag, map[string][]string) {
	return i.IpamId, &i.TagSet, map[string][]string{"owner-id": {i.OwnerId}, "ipam-region": {i.IpamRegion}, "tier": {i.Tier}, "state": {i.State}, "ipam-id": {i.IpamId}}
}

type extAuthority struct {
	Type                       string `xml:"type"`
	ExternalResourceIdentifier string `xml:"externalResourceIdentifier"`
}

// IpamScope is a scope of an IPAM.
type IpamScope struct {
	OwnerId                        string        `xml:"ownerId"`
	IpamScopeId                    string        `xml:"ipamScopeId"`
	IpamScopeArn                   string        `xml:"ipamScopeArn"`
	IpamArn                        string        `xml:"ipamArn"`
	IpamRegion                     string        `xml:"ipamRegion"`
	IpamScopeType                  string        `xml:"ipamScopeType"`
	IsDefault                      bool          `xml:"isDefault"`
	Description                    string        `xml:"description,omitempty"`
	PoolCount                      int           `xml:"poolCount"`
	State                          string        `xml:"state"`
	TagSet                         []Tag         `xml:"tagSet>item" json:"-"`
	ExternalAuthorityConfiguration *extAuthority `xml:"externalAuthorityConfiguration"`
	IpamId                         string        `xml:"-"`
}

func (sc *IpamScope) view() (string, *[]Tag, map[string][]string) {
	return sc.IpamScopeId, &sc.TagSet, map[string][]string{"ipam-arn": {sc.IpamArn}, "ipam-region": {sc.IpamRegion}, "ipam-scope-arn": {sc.IpamScopeArn},
		"ipam-scope-id": {sc.IpamScopeId}, "is-default": {boolStr(sc.IsDefault)}, "ipam-id": {sc.IpamId}, "owner-id": {sc.OwnerId}, "state": {sc.State}, "ipam-scope-type": {sc.IpamScopeType}}
}

// ipamTagSet is a tag list that is left out of the XML when empty (Go would write an empty parent element).
type ipamTagSet []ipamTag

func (t ipamTagSet) MarshalXML(e *xml.Encoder, start xml.StartElement) error {
	return e.EncodeElement(struct {
		Item []ipamTag `xml:"item"`
	}{t}, start)
}

type ipamTag struct {
	Key   string `xml:"key"`
	Value string `xml:"value"`
}

type sourceResource struct {
	ResourceId     string `xml:"resourceId"`
	ResourceType   string `xml:"resourceType"`
	ResourceRegion string `xml:"resourceRegion"`
	ResourceOwner  string `xml:"resourceOwner"`
}

// PoolCidr is a CIDR provisioned to a pool.
type PoolCidr struct {
	Cidr          string `xml:"cidr"`
	State         string `xml:"state"`
	FailureReason *struct {
		Code    string `xml:"code"`
		Message string `xml:"message"`
	} `xml:"failureReason"`
	IpamPoolCidrId string `xml:"ipamPoolCidrId"`
	NetmaskLength  int    `xml:"netmaskLength"`
}

// PoolAlloc is an allocation from a pool.
type PoolAlloc struct {
	Cidr                 string `xml:"cidr"`
	IpamPoolAllocationId string `xml:"ipamPoolAllocationId"`
	Description          string `xml:"description,omitempty"`
	ResourceId           string `xml:"resourceId,omitempty"`
	ResourceType         string `xml:"resourceType,omitempty"`
	ResourceRegion       string `xml:"resourceRegion,omitempty"`
	ResourceOwner        string `xml:"resourceOwner,omitempty"`
	TagSet               []Tag  `xml:"tagSet>item" json:"-"`
}

func (a *PoolAlloc) view() (string, *[]Tag, map[string][]string) {
	return a.IpamPoolAllocationId, &a.TagSet, map[string][]string{"ipam-pool-allocation-id": {a.IpamPoolAllocationId}, "cidr": {a.Cidr},
		"resource-id": {a.ResourceId}, "resource-type": {a.ResourceType}, "resource-owner": {a.ResourceOwner}, "resource-region": {a.ResourceRegion}}
}

// IpamPool is a pool of an IPAM scope.
type IpamPool struct {
	OwnerId                        string          `xml:"ownerId"`
	IpamPoolId                     string          `xml:"ipamPoolId"`
	SourceIpamPoolId               string          `xml:"sourceIpamPoolId,omitempty"`
	IpamPoolArn                    string          `xml:"ipamPoolArn"`
	IpamScopeArn                   string          `xml:"ipamScopeArn"`
	IpamScopeType                  string          `xml:"ipamScopeType"`
	IpamArn                        string          `xml:"ipamArn"`
	IpamRegion                     string          `xml:"ipamRegion"`
	Locale                         string          `xml:"locale"`
	PoolDepth                      int             `xml:"poolDepth"`
	State                          string          `xml:"state"`
	StateMessage                   string          `xml:"stateMessage,omitempty"`
	Description                    string          `xml:"description,omitempty"`
	AutoImport                     bool            `xml:"autoImport"`
	PubliclyAdvertisable           *bool           `xml:"publiclyAdvertisable"`
	AddressFamily                  string          `xml:"addressFamily"`
	AllocationMinNetmaskLength     *int            `xml:"allocationMinNetmaskLength"`
	AllocationMaxNetmaskLength     *int            `xml:"allocationMaxNetmaskLength"`
	AllocationDefaultNetmaskLength *int            `xml:"allocationDefaultNetmaskLength"`
	AllocationResourceTags         ipamTagSet      `xml:"allocationResourceTagSet,omitempty"`
	TagSet                         []Tag           `xml:"tagSet>item" json:"-"`
	AwsService                     string          `xml:"awsService,omitempty"`
	PublicIpSource                 string          `xml:"publicIpSource,omitempty"`
	SourceResource                 *sourceResource `xml:"sourceResource"`

	ScopeId string      `xml:"-"`
	Cidrs   []PoolCidr  `xml:"-"`
	Allocs  []PoolAlloc `xml:"-"`
}

func (p *IpamPool) view() (string, *[]Tag, map[string][]string) {
	return p.IpamPoolId, &p.TagSet, map[string][]string{"address-family": {p.AddressFamily}, "ipam-arn": {p.IpamArn}, "ipam-scope-arn": {p.IpamScopeArn},
		"ipam-scope-type": {p.IpamScopeType}, "ipam-pool-id": {p.IpamPoolId}, "ipam-scope-id": {p.ScopeId}, "locale": {p.Locale}, "owner-id": {p.OwnerId},
		"state": {p.State}, "source-ipam-pool-id": {p.SourceIpamPoolId}, "description": {p.Description}}
}

func boolStr(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

// ipamState holds the IPAM resources of a region.
type ipamState struct {
	Ipams  map[string]*Ipam      `json:"ipams"`
	Scopes map[string]*IpamScope `json:"scopes"`
	Pools  map[string]*IpamPool  `json:"pools"`
	Misc   *ipamMisc             `json:"misc"` // see ipam2.go
}

func (e *extras) ipam() *ipamState {
	if e.Ipam == nil {
		e.Ipam = &ipamState{}
	}
	fill(&e.Ipam.Ipams)
	fill(&e.Ipam.Scopes)
	fill(&e.Ipam.Pools)
	return e.Ipam
}

func ipamGone(id string) error {
	return core.Errorf(400, "InvalidIpamId.NotFound", "The IPAM (%s) does not exist.", id)
}

func notFoundID(code, noun, id string) error {
	return core.Errorf(400, code, "The %s ID '%s' does not exist", noun, id)
}

func (m *ipamState) ipam(id string) (*Ipam, error) {
	if i := m.Ipams[id]; i != nil {
		return i, nil
	}
	return nil, ipamGone(id)
}

func (m *ipamState) scope(id string) (*IpamScope, error) {
	if s := m.Scopes[id]; s != nil {
		return s, nil
	}
	return nil, core.Errorf(400, "InvalidIpamScopeId.NotFound", "The IPAM scope (%s) does not exist.", id)
}

func (m *ipamState) pool(id string) (*IpamPool, error) {
	if p := m.Pools[id]; p != nil {
		return p, nil
	}
	return nil, notFoundID("InvalidIpamPoolId.NotFound", "ipam-pool", id)
}

// ---- address arithmetic ----

// block is a CIDR as an inclusive range of addresses.
type block struct {
	lo, hi *big.Int
	ones   int
	bits   int
	cidr   string
}

func parseBlock(c string) (block, error) {
	_, n, err := net.ParseCIDR(c)
	if err != nil {
		return block{}, err
	}
	ones, bits := n.Mask.Size()
	lo := new(big.Int).SetBytes(n.IP)
	size := new(big.Int).Lsh(big.NewInt(1), uint(bits-ones))
	return block{lo, new(big.Int).Sub(new(big.Int).Add(lo, size), big.NewInt(1)), ones, bits, n.String()}, nil
}

func (b block) overlaps(o block) bool { return b.lo.Cmp(o.hi) <= 0 && o.lo.Cmp(b.hi) <= 0 }
func (b block) within(o block) bool   { return b.lo.Cmp(o.lo) >= 0 && b.hi.Cmp(o.hi) <= 0 }

// cidrAt is the CIDR of the given length that starts at lo.
func cidrAt(lo *big.Int, ones, bits int) string {
	buf := lo.FillBytes(make([]byte, bits/8))
	return (&net.IPNet{IP: net.IP(buf), Mask: net.CIDRMask(ones, bits)}).String()
}

// carve finds the first free block of the given length inside the CIDRs, clear of the taken blocks.
func carve(inside, taken []block, ones int) (string, bool) {
	for _, in := range inside {
		if ones < in.ones || ones > in.bits {
			continue
		}
		step := new(big.Int).Lsh(big.NewInt(1), uint(in.bits-ones))
		for lo := new(big.Int).Set(in.lo); lo.Cmp(in.hi) <= 0; lo.Add(lo, step) {
			cand := block{lo: lo, hi: new(big.Int).Sub(new(big.Int).Add(lo, step), big.NewInt(1))}
			clash := slices.IndexFunc(taken, func(t block) bool { return t.overlaps(cand) })
			if clash < 0 {
				return cidrAt(lo, ones, in.bits), true
			}
			// jump past the block that is in the way
			if next := new(big.Int).Add(taken[clash].hi, big.NewInt(1)); next.Cmp(lo) > 0 {
				lo.Set(new(big.Int).Sub(next, step))
				// round up to the next multiple of step from in.lo
				off := new(big.Int).Sub(next, in.lo)
				rem := new(big.Int).Mod(off, step)
				if rem.Sign() != 0 {
					next.Add(next, new(big.Int).Sub(step, rem))
				}
				lo.Set(new(big.Int).Sub(next, step))
			}
		}
	}
	return "", false
}

// provisioned lists the provisioned CIDRs of a pool as blocks.
func (p *IpamPool) provisioned() []block {
	var out []block
	for _, c := range p.Cidrs {
		if c.State == "provisioned" {
			if b, err := parseBlock(c.Cidr); err == nil {
				out = append(out, b)
			}
		}
	}
	return out
}

func (p *IpamPool) taken() []block {
	var out []block
	for _, a := range p.Allocs {
		if b, err := parseBlock(a.Cidr); err == nil {
			out = append(out, b)
		}
	}
	return out
}

func (p *IpamPool) bitsOf() int {
	if p.AddressFamily == "ipv6" {
		return 128
	}
	return 32
}

// ---- ipam ----

func (s *Service) createIpam(c *core.Ctx, in *struct {
	Description       string
	OperatingRegions  []ipamRegion `query:"OperatingRegion"`
	TagSpecifications []tagSpec    `query:"TagSpecification"`
	Tier              string
	EnablePrivateGua  bool
	MeteredAccount    string
}) (any, error) {
	if in.Tier != "" && in.Tier != "free" && in.Tier != "advanced" {
		return nil, invalid("Value (%s) for parameter tier is invalid. Value must be free or advanced.", in.Tier)
	}
	if in.MeteredAccount != "" && in.MeteredAccount != "ipam-owner" && in.MeteredAccount != "resource-owner" {
		return nil, invalid("Value (%s) for parameter meteredAccount is invalid.", in.MeteredAccount)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	m := r.x().ipam()
	regs := in.OperatingRegions
	if len(regs) == 0 {
		regs = []ipamRegion{{c.Region}}
	}
	seen := map[string]bool{}
	for _, g := range regs {
		if !slices.Contains(regions, g.RegionName) {
			return nil, invalid("Value (%s) for parameter regionName is invalid. Unknown region.", g.RegionName)
		}
		if seen[g.RegionName] {
			return nil, invalid("Duplicate operating region %s.", g.RegionName)
		}
		seen[g.RegionName] = true
	}
	if !seen[c.Region] { // the IPAM's own Region is always an operating Region
		regs = append(regs, ipamRegion{c.Region})
	}
	i := &Ipam{OwnerId: r.Account, IpamId: newID("ipam"), IpamRegion: c.Region, Description: in.Description, OperatingRegions: regs, State: "create-complete",
		Tier: cmpOr(in.Tier, "advanced"), EnablePrivateGua: in.EnablePrivateGua, MeteredAccount: cmpOr(in.MeteredAccount, "ipam-owner"), ResourceDiscoveryAssociationCount: 1}
	i.IpamArn = core.ARN("ec2", "", r.Account, "ipam/"+i.IpamId)
	for _, typ := range []string{"public", "private"} {
		sc := &IpamScope{OwnerId: r.Account, IpamScopeId: newID("ipam-scope"), IpamArn: i.IpamArn, IpamRegion: c.Region, IpamScopeType: typ, IsDefault: true,
			State: "create-complete", IpamId: i.IpamId, Description: "Default " + typ + " scope."}
		sc.IpamScopeArn = core.ARN("ec2", "", r.Account, "ipam-scope/"+sc.IpamScopeId)
		m.Scopes[sc.IpamScopeId] = sc
		if typ == "public" {
			i.PublicDefaultScopeId = sc.IpamScopeId
		} else {
			i.PrivateDefaultScopeId = sc.IpamScopeId
		}
	}
	i.ScopeCount = 2
	r.x().newDefaultDiscovery(r, i)
	m.Ipams[i.IpamId] = i
	r.tag(i.IpamId, typed(in.TagSpecifications, "ipam"))
	return &struct {
		Header
		Ipam Ipam `xml:"ipam"`
	}{Ipam: withTags(r, i, (*Ipam).view)}, nil
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func (s *Service) describeIpams(c *core.Ctx, in *struct {
	Ids     []string `query:"IpamId"`
	Filters []filter `query:"Filter"`
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	m := r.x().ipam()
	_, _, served := (&Ipam{}).view()
	if err := checkFilters(in.Filters, served); err != nil {
		return nil, err
	}
	for _, id := range in.Ids {
		if m.Ipams[id] == nil {
			return nil, core.Errorf(400, "InvalidIpamId.NotFound", "The IPAM (%s) does not exist.", id)
		}
	}
	list, _ := describe(r, m.Ipams, in.Ids, in.Filters, "", "", (*Ipam).view)
	return &struct {
		Header
		Ipams []Ipam `xml:"ipamSet>item"`
	}{Ipams: list}, nil
}

func (s *Service) modifyIpam(c *core.Ctx, in *struct {
	IpamId, Description, Tier, MeteredAccount string
	AddOperatingRegions                       []ipamRegion `query:"AddOperatingRegion"`
	RemoveOperatingRegions                    []ipamRegion `query:"RemoveOperatingRegion"`
	EnablePrivateGua                          *bool
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	i, err := r.x().ipam().ipam(in.IpamId)
	if err != nil {
		return nil, err
	}
	if in.Tier != "" && in.Tier != "free" && in.Tier != "advanced" {
		return nil, invalid("Value (%s) for parameter tier is invalid. Value must be free or advanced.", in.Tier)
	}
	if in.MeteredAccount != "" && in.MeteredAccount != "ipam-owner" && in.MeteredAccount != "resource-owner" {
		return nil, invalid("Value (%s) for parameter meteredAccount is invalid.", in.MeteredAccount)
	}
	for _, g := range in.AddOperatingRegions {
		if !slices.Contains(regions, g.RegionName) {
			return nil, invalid("Value (%s) for parameter regionName is invalid. Unknown region.", g.RegionName)
		}
		if !slices.Contains(i.OperatingRegions, g) {
			i.OperatingRegions = append(i.OperatingRegions, g)
		}
	}
	for _, g := range in.RemoveOperatingRegions {
		i.OperatingRegions = slices.DeleteFunc(i.OperatingRegions, func(x ipamRegion) bool { return x == g })
	}
	if in.Description != "" {
		i.Description = in.Description
	}
	i.Tier = cmpOr(in.Tier, i.Tier)
	i.MeteredAccount = cmpOr(in.MeteredAccount, i.MeteredAccount)
	if in.EnablePrivateGua != nil {
		i.EnablePrivateGua = *in.EnablePrivateGua
	}
	return &struct {
		Header
		Ipam Ipam `xml:"ipam"`
	}{Ipam: withTags(r, i, (*Ipam).view)}, nil
}

func (s *Service) deleteIpam(c *core.Ctx, in *struct {
	IpamId  string
	Cascade bool
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	m := r.x().ipam()
	i, err := m.ipam(in.IpamId)
	if err != nil {
		return nil, err
	}
	for _, p := range m.Pools {
		if m.Scopes[p.ScopeId].IpamId == i.IpamId && !in.Cascade {
			return nil, core.Errorf(400, "DependencyViolation", "The ipam %s has pools and cannot be deleted. Delete the pools first or use cascade.", i.IpamId)
		}
	}
	for id, sc := range m.Scopes {
		if sc.IpamId != i.IpamId {
			continue
		}
		if !sc.IsDefault && !in.Cascade {
			return nil, core.Errorf(400, "DependencyViolation", "The ipam %s has scopes and cannot be deleted. Delete the scopes first or use cascade.", i.IpamId)
		}
		for pid, p := range m.Pools {
			if p.ScopeId == id {
				r.dropPool(m, pid)
			}
		}
		delete(m.Scopes, id)
		delete(r.Tags, id)
	}
	r.x().dropDiscovery(i)
	delete(m.Ipams, i.IpamId)
	out := withTags(r, i, (*Ipam).view)
	delete(r.Tags, i.IpamId)
	out.State = "delete-in-progress"
	return &struct {
		Header
		Ipam Ipam `xml:"ipam"`
	}{Ipam: out}, nil
}

// dropPool removes a pool and its record in its source pool; lock held.
func (r *region) dropPool(m *ipamState, id string) {
	p := m.Pools[id]
	if p == nil {
		return
	}
	if src := m.Pools[p.SourceIpamPoolId]; src != nil {
		src.Allocs = slices.DeleteFunc(src.Allocs, func(a PoolAlloc) bool { return a.ResourceId == id })
	}
	delete(m.Pools, id)
	delete(r.Tags, id)
}

// ---- scopes ----

func (s *Service) createIpamScope(c *core.Ctx, in *struct {
	IpamId, Description            string
	TagSpecifications              []tagSpec `query:"TagSpecification"`
	ExternalAuthorityConfiguration *extAuthority
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	m := r.x().ipam()
	i, err := m.ipam(in.IpamId)
	if err != nil {
		return nil, err
	}
	sc := &IpamScope{OwnerId: r.Account, IpamScopeId: newID("ipam-scope"), IpamArn: i.IpamArn, IpamRegion: i.IpamRegion, IpamScopeType: "private",
		Description: in.Description, State: "create-complete", IpamId: i.IpamId, ExternalAuthorityConfiguration: in.ExternalAuthorityConfiguration}
	sc.IpamScopeArn = core.ARN("ec2", "", r.Account, "ipam-scope/"+sc.IpamScopeId)
	m.Scopes[sc.IpamScopeId] = sc
	i.ScopeCount++
	r.tag(sc.IpamScopeId, typed(in.TagSpecifications, "ipam-scope"))
	return &struct {
		Header
		Scope IpamScope `xml:"ipamScope"`
	}{Scope: building(withTags(r, sc, (*IpamScope).view), func(x *IpamScope) *string { return &x.State })}, nil
}

func (m *ipamState) countPools(sc *IpamScope) {
	sc.PoolCount = 0
	for _, p := range m.Pools {
		if p.ScopeId == sc.IpamScopeId {
			sc.PoolCount++
		}
	}
}

func (s *Service) describeIpamScopes(c *core.Ctx, in *struct {
	Ids     []string `query:"IpamScopeId"`
	Filters []filter `query:"Filter"`
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	m := r.x().ipam()
	_, _, served := (&IpamScope{}).view()
	if err := checkFilters(in.Filters, served); err != nil {
		return nil, err
	}
	for _, id := range in.Ids {
		if m.Scopes[id] == nil {
			return nil, core.Errorf(400, "InvalidIpamScopeId.NotFound", "The IPAM scope (%s) does not exist.", id)
		}
	}
	for _, sc := range m.Scopes {
		m.countPools(sc)
	}
	list, _ := describe(r, m.Scopes, in.Ids, in.Filters, "", "", (*IpamScope).view)
	return &struct {
		Header
		Scopes []IpamScope `xml:"ipamScopeSet>item"`
	}{Scopes: list}, nil
}

func (s *Service) modifyIpamScope(c *core.Ctx, in *struct{ IpamScopeId, Description string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	m := r.x().ipam()
	sc, err := m.scope(in.IpamScopeId)
	if err != nil {
		return nil, err
	}
	if in.Description != "" {
		sc.Description = in.Description
	}
	m.countPools(sc)
	return &struct {
		Header
		Scope IpamScope `xml:"ipamScope"`
	}{Scope: withTags(r, sc, (*IpamScope).view)}, nil
}

func (s *Service) deleteIpamScope(c *core.Ctx, in *struct{ IpamScopeId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	m := r.x().ipam()
	sc, err := m.scope(in.IpamScopeId)
	if err != nil {
		return nil, err
	}
	if sc.IsDefault {
		return nil, core.Errorf(400, "IncorrectState", "The specified action is not valid. The scope %s is a default scope.", sc.IpamScopeId)
	}
	m.countPools(sc)
	if sc.PoolCount > 0 {
		return nil, core.Errorf(400, "DependencyViolation", "The scope %s has pools and cannot be deleted.", sc.IpamScopeId)
	}
	out := withTags(r, sc, (*IpamScope).view)
	out.State = "delete-in-progress"
	delete(m.Scopes, sc.IpamScopeId)
	delete(r.Tags, sc.IpamScopeId)
	if i := m.Ipams[sc.IpamId]; i != nil {
		i.ScopeCount--
	}
	return &struct {
		Header
		Scope IpamScope `xml:"ipamScope"`
	}{Scope: out}, nil
}

// ---- pools ----

type ipamResourceTag struct {
	Key   string
	Value string
}

func (s *Service) createIpamPool(c *core.Ctx, in *struct {
	IpamScopeId, Locale, SourceIpamPoolId, Description, AddressFamily string
	AutoImport                                                        bool
	PubliclyAdvertisable                                              *bool
	AllocationMinNetmaskLength                                        *int
	AllocationMaxNetmaskLength                                        *int
	AllocationDefaultNetmaskLength                                    *int
	AllocationResourceTags                                            []ipamResourceTag `query:"AllocationResourceTag"`
	TagSpecifications                                                 []tagSpec         `query:"TagSpecification"`
	AwsService, PublicIpSource                                        string
	SourceResource                                                    *sourceResource
}) (any, error) {
	if in.AddressFamily != "ipv4" && in.AddressFamily != "ipv6" {
		return nil, invalid("Value (%s) for parameter addressFamily is invalid. Value must be ipv4 or ipv6.", in.AddressFamily)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	m := r.x().ipam()
	sc, err := m.scope(in.IpamScopeId)
	if err != nil {
		return nil, core.Errorf(400, "InvalidIpamScopeId.NotFound", "The IPAM scope (%s) does not exist.", in.IpamScopeId)
	}
	i := m.Ipams[sc.IpamId]
	p := &IpamPool{OwnerId: r.Account, IpamPoolId: newID("ipam-pool"), IpamScopeArn: sc.IpamScopeArn, IpamScopeType: sc.IpamScopeType, IpamArn: sc.IpamArn,
		IpamRegion: sc.IpamRegion, Locale: "None", PoolDepth: 1, State: "create-complete", Description: in.Description, AutoImport: in.AutoImport,
		PubliclyAdvertisable: in.PubliclyAdvertisable, AddressFamily: in.AddressFamily, AllocationMinNetmaskLength: in.AllocationMinNetmaskLength,
		AllocationMaxNetmaskLength: in.AllocationMaxNetmaskLength, AllocationDefaultNetmaskLength: in.AllocationDefaultNetmaskLength,
		AwsService: in.AwsService, PublicIpSource: in.PublicIpSource, SourceResource: in.SourceResource, ScopeId: sc.IpamScopeId}
	for _, t := range in.AllocationResourceTags {
		p.AllocationResourceTags = append(p.AllocationResourceTags, ipamTag(t))
	}
	if in.Locale != "" && in.Locale != "None" {
		if !slices.Contains(i.OperatingRegions, ipamRegion{in.Locale}) {
			return nil, core.Errorf(400, "DependencyViolation", "The specified action is not valid. Ipam %s does not contain the operating Region %s.", i.IpamId, in.Locale)
		}
		p.Locale = in.Locale
	}
	if in.SourceIpamPoolId != "" {
		src, err := m.pool(in.SourceIpamPoolId)
		if err != nil {
			return nil, err
		}
		if src.ScopeId != sc.IpamScopeId {
			return nil, core.Errorf(400, "InvalidParameterCombination", "The sourcePoolId %s has a scope %s different from input scope %s.", src.IpamPoolId, src.ScopeId, sc.IpamScopeId)
		}
		if src.AddressFamily != in.AddressFamily {
			return nil, invalid("The address family of the pool (%s) differs from its source pool %s (%s).", in.AddressFamily, src.IpamPoolId, src.AddressFamily)
		}
		p.SourceIpamPoolId, p.PoolDepth = src.IpamPoolId, src.PoolDepth+1
		if src.Locale != "None" && in.Locale != "" && in.Locale != src.Locale {
			return nil, invalid("The locale %s differs from the locale %s of the source pool %s.", in.Locale, src.Locale, src.IpamPoolId)
		}
	}
	if err := p.checkNetmasks(); err != nil {
		return nil, err
	}
	p.IpamPoolArn = core.ARN("ec2", "", r.Account, "ipam-pool/"+p.IpamPoolId)
	m.Pools[p.IpamPoolId] = p
	r.tag(p.IpamPoolId, typed(in.TagSpecifications, "ipam-pool"))
	return &struct {
		Header
		Pool IpamPool `xml:"ipamPool"`
	}{Pool: building(withTags(r, p, (*IpamPool).view), func(x *IpamPool) *string { return &x.State })}, nil
}

// checkNetmasks checks the allocation netmask lengths against each other.
func (p *IpamPool) checkNetmasks() error {
	lo, hi, def := p.AllocationMinNetmaskLength, p.AllocationMaxNetmaskLength, p.AllocationDefaultNetmaskLength
	if def != nil && lo != nil && *def < *lo {
		return invalid("The default netmask length cannot be smaller than the min.")
	}
	if def != nil && hi != nil && *def > *hi {
		return invalid("The default netmask length cannot be larger than the max.")
	}
	if lo != nil && hi != nil && *lo > *hi {
		return invalid("The minimum netmask length cannot be larger than the max.")
	}
	return nil
}

func (s *Service) describeIpamPools(c *core.Ctx, in *struct {
	Ids     []string `query:"IpamPoolId"`
	Filters []filter `query:"Filter"`
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	m := r.x().ipam()
	_, _, served := (&IpamPool{}).view()
	if err := checkFilters(in.Filters, served); err != nil {
		return nil, err
	}
	list, err := describe(r, m.Pools, in.Ids, in.Filters, "InvalidIpamPoolId.NotFound", "ipam-pool", (*IpamPool).view)
	if err != nil {
		return nil, notFoundID("InvalidIpamPoolId.NotFound", "ipam-pool", firstMissing(in.Ids, m.Pools))
	}
	return &struct {
		Header
		Pools []IpamPool `xml:"ipamPoolSet>item"`
	}{Pools: list}, nil
}

func firstMissing[T any](ids []string, m map[string]*T) string {
	for _, id := range ids {
		if m[id] == nil {
			return id
		}
	}
	return ""
}

func (s *Service) modifyIpamPool(c *core.Ctx, in *struct {
	IpamPoolId, Description             string
	AutoImport                          *bool
	AllocationMinNetmaskLength          *int
	AllocationMaxNetmaskLength          *int
	AllocationDefaultNetmaskLength      *int
	ClearAllocationDefaultNetmaskLength bool
	AddAllocationResourceTags           []ipamResourceTag `query:"AddAllocationResourceTag"`
	RemoveAllocationResourceTags        []ipamResourceTag `query:"RemoveAllocationResourceTag"`
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	m := r.x().ipam()
	p, err := m.pool(in.IpamPoolId)
	if err != nil {
		return nil, err
	}
	n := *p
	if in.AllocationMinNetmaskLength != nil {
		n.AllocationMinNetmaskLength = in.AllocationMinNetmaskLength
	}
	if in.AllocationMaxNetmaskLength != nil {
		n.AllocationMaxNetmaskLength = in.AllocationMaxNetmaskLength
	}
	if in.AllocationDefaultNetmaskLength != nil {
		n.AllocationDefaultNetmaskLength = in.AllocationDefaultNetmaskLength
	}
	if in.ClearAllocationDefaultNetmaskLength {
		n.AllocationDefaultNetmaskLength = nil
	}
	if err := n.checkNetmasks(); err != nil {
		return nil, err
	}
	p.AllocationMinNetmaskLength, p.AllocationMaxNetmaskLength, p.AllocationDefaultNetmaskLength = n.AllocationMinNetmaskLength, n.AllocationMaxNetmaskLength, n.AllocationDefaultNetmaskLength
	if in.Description != "" {
		p.Description = in.Description
	}
	if in.AutoImport != nil {
		p.AutoImport = *in.AutoImport
	}
	for _, t := range in.RemoveAllocationResourceTags {
		p.AllocationResourceTags = slices.DeleteFunc(p.AllocationResourceTags, func(x ipamTag) bool { return x.Key == t.Key && (t.Value == "" || x.Value == t.Value) })
	}
	for _, t := range in.AddAllocationResourceTags {
		p.AllocationResourceTags = slices.DeleteFunc(p.AllocationResourceTags, func(x ipamTag) bool { return x.Key == t.Key })
		p.AllocationResourceTags = append(p.AllocationResourceTags, ipamTag(t))
	}
	return &struct {
		Header
		Pool IpamPool `xml:"ipamPool"`
	}{Pool: withTags(r, p, (*IpamPool).view)}, nil
}

func (s *Service) deleteIpamPool(c *core.Ctx, in *struct {
	IpamPoolId string
	Cascade    bool
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	m := r.x().ipam()
	p, err := m.pool(in.IpamPoolId)
	if err != nil {
		return nil, err
	}
	if !in.Cascade {
		for _, o := range m.Pools {
			if o.SourceIpamPoolId == p.IpamPoolId {
				return nil, core.Errorf(400, "DependencyViolation", "The pool %s has child pools and cannot be deleted.", p.IpamPoolId)
			}
		}
		if len(p.provisioned()) > 0 || len(p.Allocs) > 0 {
			return nil, core.Errorf(400, "DependencyViolation", "The specified action is not valid for %s. There are one or more pool cidrs provisioned in the pool.", p.IpamPoolId)
		}
	} else {
		for id, o := range m.Pools {
			if o.SourceIpamPoolId == p.IpamPoolId {
				r.dropPool(m, id)
			}
		}
	}
	out := withTags(r, p, (*IpamPool).view)
	out.State = "delete-in-progress"
	r.dropPool(m, p.IpamPoolId)
	return &struct {
		Header
		Pool IpamPool `xml:"ipamPool"`
	}{Pool: out}, nil
}

// ---- pool CIDRs and allocations ----

func (s *Service) provisionIpamPoolCidr(c *core.Ctx, in *struct {
	IpamPoolId, Cidr string
	NetmaskLength    *int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	m := r.x().ipam()
	p, err := m.pool(in.IpamPoolId)
	if err != nil {
		return nil, err
	}
	rec := PoolCidr{IpamPoolCidrId: newID("ipam-pool-cidr"), State: "provisioned"}
	fail := func(code, msg string) {
		rec.State = "failed-provision"
		rec.FailureReason = &struct {
			Code    string `xml:"code"`
			Message string `xml:"message"`
		}{code, msg}
	}
	src := m.Pools[p.SourceIpamPoolId]
	switch {
	case in.Cidr == "" && in.NetmaskLength == nil && src == nil:
		return nil, core.Errorf(400, "MissingParameter", "The request must contain the parameter Cidr")
	case in.Cidr == "" && in.NetmaskLength == nil:
		return nil, core.Errorf(400, "InvalidParameterCombination", "The request must contain either a CIDR or Netmask Length.")
	case in.Cidr != "" && in.NetmaskLength != nil:
		return nil, core.Errorf(400, "InvalidParameterCombination", "Cidr and NetmaskLength cannot both be provided.")
	case in.Cidr == "" && src == nil:
		return nil, core.Errorf(400, "InvalidParameterCombination", "NetmaskLength can only be provided for a pool with a source pool.")
	}
	var want block
	if in.Cidr != "" {
		if want, err = parseBlock(in.Cidr); err != nil || (want.bits == 128) != (p.AddressFamily == "ipv6") {
			return nil, invalid("Value (%s) for parameter cidr is invalid. This is not a valid CIDR block.", in.Cidr)
		}
		rec.Cidr, rec.NetmaskLength = want.cidr, want.ones
		for _, o := range p.Cidrs {
			if b, _ := parseBlock(o.Cidr); o.State == "provisioned" && b.overlaps(want) {
				return nil, core.Errorf(400, "InvalidParameterValue", "The CIDR %s overlaps with a CIDR already provisioned to the pool.", want.cidr)
			}
		}
	} else {
		rec.NetmaskLength = *in.NetmaskLength
		if *in.NetmaskLength < 0 || *in.NetmaskLength > p.bitsOf() {
			return nil, invalid("Value (%d) for parameter netmaskLength is invalid.", *in.NetmaskLength)
		}
	}
	shown := rec.State
	if src != nil {
		var lo, hi = src.provisioned(), src.taken()
		if in.Cidr != "" {
			okIn := slices.ContainsFunc(lo, func(b block) bool { return want.within(b) })
			if !okIn || slices.ContainsFunc(hi, func(b block) bool { return b.overlaps(want) }) {
				fail("limit-exceeded", "The requested CIDR is not available in the source pool.")
			}
		} else if cidr, found := carve(lo, hi, *in.NetmaskLength); !found {
			fail("limit-exceeded", "The source pool does not have enough free space for the requested netmask length.")
		} else {
			rec.Cidr = cidr
		}
		if rec.State == "provisioned" {
			src.Allocs = append(src.Allocs, PoolAlloc{Cidr: rec.Cidr, IpamPoolAllocationId: newID("ipam-pool-alloc"), ResourceId: p.IpamPoolId, ResourceType: "ipam-pool",
				ResourceRegion: p.Locale, ResourceOwner: r.Account})
		}
		shown = "pending-provision"
	}
	if rec.Cidr == "" {
		rec.Cidr = in.Cidr
	}
	if b, err := parseBlock(rec.Cidr); err == nil {
		rec.NetmaskLength = b.ones
	}
	p.Cidrs = append(p.Cidrs, rec)
	out := rec
	out.State = shown
	return &struct {
		Header
		Cidr PoolCidr `xml:"ipamPoolCidr"`
	}{Cidr: out}, nil
}

func (s *Service) deprovisionIpamPoolCidr(c *core.Ctx, in *struct{ IpamPoolId, Cidr string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	m := r.x().ipam()
	p, err := m.pool(in.IpamPoolId)
	if err != nil {
		return nil, err
	}
	at := slices.IndexFunc(p.Cidrs, func(x PoolCidr) bool { return x.Cidr == in.Cidr && x.State == "provisioned" })
	if at < 0 {
		return nil, core.Errorf(400, "IncorrectState", "The specified action is not valid.The pool CIDR %s does not exist.", in.Cidr)
	}
	b, _ := parseBlock(in.Cidr)
	rec := p.Cidrs[at]
	rec.State = "pending-deprovision"
	// a CIDR that something draws from cannot go: AWS accepts the call and fails it later
	for _, a := range p.Allocs {
		if ab, _ := parseBlock(a.Cidr); ab.within(b) {
			p.Cidrs[at].State = "failed-deprovision"
			p.Cidrs[at].FailureReason = &struct {
				Code    string `xml:"code"`
				Message string `xml:"message"`
			}{"in-use", "The CIDR has allocations and cannot be deprovisioned."}
			rec.FailureReason = p.Cidrs[at].FailureReason
			return &struct {
				Header
				Cidr PoolCidr `xml:"ipamPoolCidr"`
			}{Cidr: rec}, nil
		}
	}
	for _, o := range m.Pools {
		if o.SourceIpamPoolId == p.IpamPoolId {
			if ob := o.provisioned(); slices.ContainsFunc(ob, func(x block) bool { return x.within(b) }) {
				p.Cidrs[at].State = "failed-deprovision"
				p.Cidrs[at].FailureReason = &struct {
					Code    string `xml:"code"`
					Message string `xml:"message"`
				}{"in-use", "The CIDR has allocations and cannot be deprovisioned."}
				rec.FailureReason = p.Cidrs[at].FailureReason
				return &struct {
					Header
					Cidr PoolCidr `xml:"ipamPoolCidr"`
				}{Cidr: rec}, nil
			}
		}
	}
	if src := m.Pools[p.SourceIpamPoolId]; src != nil {
		src.Allocs = slices.DeleteFunc(src.Allocs, func(a PoolAlloc) bool { return a.ResourceId == p.IpamPoolId && a.Cidr == in.Cidr })
	}
	p.Cidrs[at].State = "deprovisioned"
	return &struct {
		Header
		Cidr PoolCidr `xml:"ipamPoolCidr"`
	}{Cidr: rec}, nil
}

func (s *Service) getIpamPoolCidrs(c *core.Ctx, in *struct {
	IpamPoolId string
	Filters    []filter `query:"Filter"`
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.reg(c).x().ipam()
	p, err := m.pool(in.IpamPoolId)
	if err != nil {
		return nil, err
	}
	if err := checkFilters(in.Filters, map[string][]string{"cidr": nil, "state": nil}); err != nil {
		return nil, err
	}
	out := &struct {
		Header
		Cidrs []PoolCidr `xml:"ipamPoolCidrSet>item"`
	}{}
	for _, x := range p.Cidrs {
		if match(in.Filters, map[string][]string{"cidr": {x.Cidr}, "state": {x.State}}, nil) {
			out.Cidrs = append(out.Cidrs, x)
		}
	}
	return out, nil
}

func (s *Service) allocateIpamPoolCidr(c *core.Ctx, in *struct {
	IpamPoolId, Cidr, Description string
	NetmaskLength                 *int
	PreviewNextCidr               bool
	DisallowedCidrs               []string  `query:"DisallowedCidr"`
	AllowedCidrs                  []string  `query:"AllowedCidr"`
	TagSpecifications             []tagSpec `query:"TagSpecification"`
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	m := r.x().ipam()
	p, err := m.pool(in.IpamPoolId)
	if err != nil {
		return nil, err
	}
	a, err := r.allocate(p, in.Cidr, in.NetmaskLength, in.Description, in.DisallowedCidrs, in.AllowedCidrs, "custom", "", p.Locale, r.Account)
	if err != nil {
		return nil, err
	}
	if in.PreviewNextCidr {
		p.Allocs = p.Allocs[:len(p.Allocs)-1]
	} else {
		r.tag(a.IpamPoolAllocationId, typed(in.TagSpecifications, "ipam-pool-allocation"))
	}
	return &struct {
		Header
		Alloc PoolAlloc `xml:"ipamPoolAllocation"`
	}{Alloc: withTags(r, &a, (*PoolAlloc).view)}, nil
}

// allocate carves an allocation of the given CIDR or length from a pool; lock held.
func (r *region) allocate(p *IpamPool, cidr string, ones *int, desc string, disallowed, allowed []string, typ, resID, resRegion, owner string) (PoolAlloc, error) {
	if (cidr == "") == (ones == nil) {
		return PoolAlloc{}, core.Errorf(400, "InvalidParameterCombination", "Specify either a Cidr or a NetmaskLength.")
	}
	inside, taken := p.provisioned(), p.taken()
	for _, d := range disallowed {
		if b, err := parseBlock(d); err == nil {
			taken = append(taken, b)
		}
	}
	if len(allowed) > 0 {
		inside = nil
		for _, d := range allowed {
			if b, err := parseBlock(d); err == nil && slices.ContainsFunc(p.provisioned(), func(x block) bool { return b.within(x) }) {
				inside = append(inside, b)
			}
		}
	}
	if cidr == "" {
		if *ones < 0 || *ones > p.bitsOf() {
			return PoolAlloc{}, invalid("Value (%d) for parameter netmaskLength is invalid.", *ones)
		}
		found := false
		if cidr, found = carve(inside, taken, *ones); !found {
			return PoolAlloc{}, core.Errorf(400, "InvalidParameterValue", "The pool %s does not have enough free space for a /%d.", p.IpamPoolId, *ones)
		}
	} else {
		b, err := parseBlock(cidr)
		if err != nil {
			return PoolAlloc{}, invalid("Value (%s) for parameter cidr is invalid. This is not a valid CIDR block.", cidr)
		}
		if !slices.ContainsFunc(inside, func(x block) bool { return b.within(x) }) || slices.ContainsFunc(taken, func(t block) bool { return t.overlaps(b) }) {
			return PoolAlloc{}, invalid("The provided cidr either overlaps with an existing allocation or is not a subnet of any pool cidrs in the pool.")
		}
		cidr = b.cidr
	}
	a := PoolAlloc{Cidr: cidr, IpamPoolAllocationId: newID("ipam-pool-alloc"), Description: desc, ResourceType: typ, ResourceId: resID, ResourceRegion: resRegion, ResourceOwner: owner}
	p.Allocs = append(p.Allocs, a)
	return a, nil
}

func (s *Service) getIpamPoolAllocations(c *core.Ctx, in *struct {
	IpamPoolId, IpamPoolAllocationId string
	Filters                          []filter `query:"Filter"`
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	p, err := r.x().ipam().pool(in.IpamPoolId)
	if err != nil {
		return nil, err
	}
	_, _, served := (&PoolAlloc{}).view()
	if err := checkFilters(in.Filters, served); err != nil {
		return nil, err
	}
	out := &struct {
		Header
		Allocs []PoolAlloc `xml:"ipamPoolAllocationSet>item"`
	}{}
	for _, a := range p.Allocs {
		if in.IpamPoolAllocationId != "" && a.IpamPoolAllocationId != in.IpamPoolAllocationId {
			continue
		}
		if match(in.Filters, map[string][]string{"ipam-pool-allocation-id": {a.IpamPoolAllocationId}, "cidr": {a.Cidr}, "resource-id": {a.ResourceId},
			"resource-type": {a.ResourceType}, "resource-owner": {a.ResourceOwner}, "resource-region": {a.ResourceRegion}}, r.Tags[a.IpamPoolAllocationId]) {
			out.Allocs = append(out.Allocs, withTags(r, &a, (*PoolAlloc).view))
		}
	}
	return out, nil
}

func (s *Service) releaseIpamPoolAllocation(c *core.Ctx, in *struct{ IpamPoolId, Cidr, IpamPoolAllocationId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	p, err := r.x().ipam().pool(in.IpamPoolId)
	if err != nil {
		return nil, err
	}
	at := slices.IndexFunc(p.Allocs, func(a PoolAlloc) bool { return a.IpamPoolAllocationId == in.IpamPoolAllocationId })
	if at < 0 || p.Allocs[at].Cidr != in.Cidr {
		return nil, core.Errorf(400, "InvalidParameterCombination", "No allocation found with ID %s and CIDR %s.", in.IpamPoolAllocationId, in.Cidr)
	}
	if p.Allocs[at].ResourceType == "ipam-pool" {
		return nil, core.Errorf(400, "InvalidParameterCombination", "The allocation %s belongs to a pool and cannot be released.", in.IpamPoolAllocationId)
	}
	p.Allocs = slices.Delete(p.Allocs, at, at+1)
	delete(r.Tags, in.IpamPoolAllocationId)
	return &struct {
		Header
		Success bool `xml:"success"`
	}{Success: true}, nil
}

// findAlloc looks an allocation up across all pools (the call carries no pool id).
func (m *ipamState) findAlloc(id string) (*IpamPool, int) {
	for _, p := range m.Pools {
		if at := slices.IndexFunc(p.Allocs, func(a PoolAlloc) bool { return a.IpamPoolAllocationId == id }); at >= 0 {
			return p, at
		}
	}
	return nil, -1
}

func (s *Service) modifyIpamPoolAllocation(c *core.Ctx, in *struct {
	IpamPoolAllocationId, Description string
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	p, at := r.x().ipam().findAlloc(in.IpamPoolAllocationId)
	if p == nil {
		return nil, notFoundID("InvalidIpamPoolAllocationId.NotFound", "ipam-pool-allocation", in.IpamPoolAllocationId)
	}
	if in.Description != "" {
		p.Allocs[at].Description = in.Description
	}
	return &struct {
		Header
		Alloc PoolAlloc `xml:"ipamPoolAllocation"`
	}{Alloc: withTags(r, &p.Allocs[at], (*PoolAlloc).view)}, nil
}

func (s *Service) describeIpamPoolAllocations(c *core.Ctx, in *struct {
	Ids     []string `query:"IpamPoolAllocationId"`
	Filters []filter `query:"Filter"`
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	m := r.x().ipam()
	_, _, served := (&PoolAlloc{}).view()
	if err := checkFilters(in.Filters, served); err != nil {
		return nil, err
	}
	for _, id := range in.Ids {
		if p, _ := m.findAlloc(id); p == nil {
			return nil, notFoundID("InvalidIpamPoolAllocationId.NotFound", "ipam-pool-allocation", id)
		}
	}
	out := &struct {
		Header
		Allocs []PoolAlloc `xml:"ipamPoolAllocationSet>item"`
	}{}
	for _, id := range slices.Sorted(maps.Keys(m.Pools)) {
		for _, a := range m.Pools[id].Allocs {
			if len(in.Ids) > 0 && !slices.Contains(in.Ids, a.IpamPoolAllocationId) {
				continue
			}
			if match(in.Filters, map[string][]string{"ipam-pool-allocation-id": {a.IpamPoolAllocationId}, "cidr": {a.Cidr}, "resource-id": {a.ResourceId},
				"resource-type": {a.ResourceType}, "resource-owner": {a.ResourceOwner}, "resource-region": {a.ResourceRegion}}, r.Tags[a.IpamPoolAllocationId]) {
				out.Allocs = append(out.Allocs, withTags(r, &a, (*PoolAlloc).view))
			}
		}
	}
	return out, nil
}

// vpcFromPool picks the CIDR of a VPC created from an IPAM pool and records the allocation; lock held.
func (r *region) vpcFromPool(poolID, cidr string, ones *int, tags []tagSpec) (string, *IpamPool, string, error) {
	m := r.x().ipam()
	p, err := m.pool(poolID)
	if err != nil {
		return "", nil, "", err
	}
	if p.Locale == "None" {
		return "", nil, "", invalid("The resource type vpc is not valid for pool %s with None locale.", p.IpamPoolId)
	}
	if len(p.AllocationResourceTags) > 0 {
		given := map[string]string{}
		for _, sp := range typed(tags, "vpc") {
			for _, t := range sp.Tags {
				given[t.Key] = t.Value
			}
		}
		for _, t := range p.AllocationResourceTags {
			if v, ok := given[t.Key]; !ok || v != t.Value {
				return "", nil, "", invalid("The resource is missing one or more of the resource tags required by the IPAM pool.")
			}
		}
	}
	if cidr == "" && ones == nil {
		if p.AllocationDefaultNetmaskLength == nil {
			return "", nil, "", core.Errorf(400, "InvalidParameterCombination", "The request cannot contain empty CIDR and Netmask Length for a pool with no default allocation netmask length set. Exactly one of them should be provided.")
		}
		ones = p.AllocationDefaultNetmaskLength
	}
	if ones != nil {
		if lo := p.AllocationMinNetmaskLength; lo != nil && *ones < *lo {
			return "", nil, "", invalid("The requested netmask length /%d is larger than allowed by pool %s. Largest netmask length allowed is /%d", *ones, p.IpamPoolId, *lo)
		}
		if hi := p.AllocationMaxNetmaskLength; hi != nil && *ones > *hi {
			return "", nil, "", invalid("The requested netmask length /%d is smaller than allowed by pool %s. Smallest netmask length allowed is /%d", *ones, p.IpamPoolId, *hi)
		}
	}
	a, err := r.allocate(p, cidr, ones, "", nil, nil, "vpc", "", r.Name, r.Account)
	if err != nil {
		return "", nil, "", err
	}
	return a.Cidr, p, a.IpamPoolAllocationId, nil
}

func (s *Service) ipamOps() map[string]core.Handler {
	return map[string]core.Handler{
		"CreateIpam": core.H(s.createIpam), "DescribeIpams": core.H(s.describeIpams), "ModifyIpam": core.H(s.modifyIpam), "DeleteIpam": core.H(s.deleteIpam),
		"CreateIpamScope": core.H(s.createIpamScope), "DescribeIpamScopes": core.H(s.describeIpamScopes), "ModifyIpamScope": core.H(s.modifyIpamScope),
		"DeleteIpamScope": core.H(s.deleteIpamScope),
		"CreateIpamPool":  core.H(s.createIpamPool), "DescribeIpamPools": core.H(s.describeIpamPools), "ModifyIpamPool": core.H(s.modifyIpamPool),
		"DeleteIpamPool":        core.H(s.deleteIpamPool),
		"ProvisionIpamPoolCidr": core.H(s.provisionIpamPoolCidr), "DeprovisionIpamPoolCidr": core.H(s.deprovisionIpamPoolCidr), "GetIpamPoolCidrs": core.H(s.getIpamPoolCidrs),
		"AllocateIpamPoolCidr": core.H(s.allocateIpamPoolCidr), "GetIpamPoolAllocations": core.H(s.getIpamPoolAllocations),
		"DescribeIpamPoolAllocations": core.H(s.describeIpamPoolAllocations), "ReleaseIpamPoolAllocation": core.H(s.releaseIpamPoolAllocation),
		"ModifyIpamPoolAllocation": core.H(s.modifyIpamPoolAllocation),
	}
}
