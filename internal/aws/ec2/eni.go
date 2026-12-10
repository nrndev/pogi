package ec2

// Network interfaces made by the user: create, delete, attach to an instance,
// detach, change attributes and assign extra private addresses. Interfaces of
// NAT gateways and endpoints live in the same map (see nat.go); an instance's
// primary interface is derived from the instance.

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

func (s *Service) eniOps() map[string]core.Handler {
	return map[string]core.Handler{
		"CreateNetworkInterface":              core.H(s.createEni),
		"DeleteNetworkInterface":              core.H(s.deleteEni),
		"AttachNetworkInterface":              core.H(s.attachEni),
		"DetachNetworkInterface":              core.H(s.detachEni),
		"ModifyNetworkInterfaceAttribute":     core.H(s.modifyEni),
		"ResetNetworkInterfaceAttribute":      core.H(s.resetEni),
		"DescribeNetworkInterfaceAttribute":   core.H(s.describeEniAttr),
		"AssignPrivateIpAddresses":            core.H(s.assignIPs),
		"UnassignPrivateIpAddresses":          core.H(s.unassignIPs),
		"CreateNetworkInterfacePermission":    core.H(s.createEniPermission),
		"DescribeNetworkInterfacePermissions": core.H(s.describeEniPermissions),
		"DeleteNetworkInterfacePermission":    core.H(s.deleteEniPermission),
	}
}

type privateIP struct {
	PrivateIpAddress string
	Primary          bool
}

// eni finds an interface (stored or an instance's primary one); lock held.
func (r *region) eni(id string) (*NetworkInterface, error) {
	if n := r.allEnis()[id]; n != nil {
		return n, nil
	}
	return nil, core.Errorf(400, "InvalidNetworkInterfaceID.NotFound", "The networkInterface ID '%s' does not exist", id)
}

// userEni finds a stored interface, or says why an instance's primary one cannot be changed; lock held.
func (r *region) userEni(id string) (*NetworkInterface, error) {
	if n := r.Net.Enis[id]; n != nil {
		return n, nil
	}
	if _, err := r.eni(id); err != nil {
		return nil, err
	}
	return nil, core.Errorf(400, "OperationNotPermitted", "The network interface '%s' is the primary interface of an instance and cannot be changed this way.", id)
}

func (s *Service) createEni(c *core.Ctx, in *struct {
	SubnetId, Description, PrivateIpAddress, InterfaceType string
	Groups                                                 []string    `query:"SecurityGroupId"`
	PrivateIpAddresses                                     []privateIP `query:"PrivateIpAddresses"`
	SecondaryPrivateIpAddressCount                         int
	Ipv4Prefixes                                           []struct{ Ipv4Prefix string } `query:"Ipv4Prefix"`
	Ipv4PrefixCount                                        int
	TagSpecifications                                      []tagSpec `query:"TagSpecification"`
}) (any, error) {
	if in.SubnetId == "" {
		return nil, core.Errorf(400, "MissingParameter", "The request must contain the parameter subnetId")
	}
	kind := cmp.Or(in.InterfaceType, "interface")
	if !slices.Contains([]string{"interface", "efa", "efa-only", "trunk"}, kind) {
		return nil, core.Errorf(400, "InvalidParameterValue", "Value (%s) for parameter interfaceType is invalid.", in.InterfaceType)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	sn := r.Subnets[in.SubnetId]
	if sn == nil {
		return nil, core.Errorf(400, "InvalidSubnetID.NotFound", "The subnet ID '%s' does not exist", in.SubnetId)
	}
	var groups []GroupIdentifier
	for _, id := range in.Groups {
		g := r.Groups[id]
		if g == nil {
			return nil, core.Errorf(400, "InvalidSecurityGroupID.NotFound", "The securityGroup ID '%s' does not exist", id)
		}
		if g.VpcId != sn.VpcId {
			return nil, core.Errorf(400, "InvalidGroup.NotFound", "You have specified two resources that belong to different networks.")
		}
		groups = append(groups, GroupIdentifier{GroupId: g.GroupId, GroupName: g.GroupName})
	}
	if groups == nil && len(in.Groups) == 0 {
		for _, k := range core.SortedKeys(r.Groups) {
			if g := r.Groups[k]; g.VpcId == sn.VpcId && g.GroupName == "default" {
				groups = []GroupIdentifier{{GroupId: g.GroupId, GroupName: g.GroupName}}
			}
		}
	}
	primary, extra := in.PrivateIpAddress, []string{}
	for _, p := range in.PrivateIpAddresses {
		if p.Primary || (primary == "" && p.PrivateIpAddress != "" && !slices.ContainsFunc(in.PrivateIpAddresses, func(q privateIP) bool { return q.Primary })) {
			primary = p.PrivateIpAddress
		} else if p.PrivateIpAddress != "" {
			extra = append(extra, p.PrivateIpAddress)
		}
	}
	free := func(ip string) error {
		pf, _ := netip.ParsePrefix(sn.CidrBlock)
		a, err := netip.ParseAddr(ip)
		if err != nil || !pf.Contains(a) {
			return core.Errorf(400, "InvalidParameterValue", "Address does not fall within the subnet's address range")
		}
		if r.ipHolder(sn, ip) != "" {
			return core.Errorf(400, "InvalidIPAddress.InUse", "Address %s is in use.", ip)
		}
		return nil
	}
	if kind == "efa-only" && (primary != "" || len(extra) > 0 || in.SecondaryPrivateIpAddressCount > 0) {
		return nil, core.Errorf(400, "InvalidParameterCombination", "Private IP addresses cannot be specified for an efa-only interface.")
	}
	need := in.SecondaryPrivateIpAddressCount
	if need > 0 && len(extra) > 0 {
		return nil, core.Errorf(400, "InvalidParameterCombination", "Only one of SecondaryPrivateIpAddressCount or PrivateIpAddresses may be specified.")
	}
	if kind != "efa-only" {
		if primary != "" {
			if err := free(primary); err != nil {
				return nil, err
			}
		}
		for _, ip := range extra {
			if err := free(ip); err != nil {
				return nil, err
			}
		}
	}
	if kind != "efa-only" && r.freeCount(sn) < 1+len(extra)+need+in.Ipv4PrefixCount*0 {
		return nil, core.Errorf(400, "InsufficientFreeAddressesInSubnet", "The specified subnet does not have enough free addresses to satisfy the request.")
	}
	n := &NetworkInterface{AvailabilityZone: sn.AvailabilityZone, Description: in.Description, Groups: groups, InterfaceType: kind,
		MacAddress: newMAC(), NetworkInterfaceId: newID("eni"), OwnerId: r.Account, SourceDestCheck: true, Status: "available",
		SubnetId: sn.SubnetId, VpcId: sn.VpcId}
	if kind != "efa-only" {
		if primary == "" {
			primary = r.freeIP(sn)
		}
		r.Net.Enis[n.NetworkInterfaceId] = n // so the next free address skips this one
		n.PrivateIpAddress, n.PrivateDnsName = primary, hostname(primary, r.Name)
		n.PrivateIpAddresses = []eniIP{{n.PrivateDnsName, primary, true}}
		for _, ip := range extra {
			n.PrivateIpAddresses = append(n.PrivateIpAddresses, eniIP{hostname(ip, r.Name), ip, false})
		}
		for range need {
			ip := r.freeIPFor(sn, n)
			n.PrivateIpAddresses = append(n.PrivateIpAddresses, eniIP{hostname(ip, r.Name), ip, false})
		}
		sn.AvailableIpAddressCount -= len(n.PrivateIpAddresses)
	} else {
		r.Net.Enis[n.NetworkInterfaceId] = n
	}
	for _, p := range in.Ipv4Prefixes {
		n.Ipv4Prefixes = append(n.Ipv4Prefixes, eniPrefix{p.Ipv4Prefix})
	}
	r.tag(n.NetworkInterfaceId, typed(in.TagSpecifications, "network-interface"))
	return &struct {
		Header
		NetworkInterface NetworkInterface `xml:"networkInterface"`
	}{NetworkInterface: withTags(r, n, (*NetworkInterface).view)}, nil
}

type eniPrefix struct {
	Ipv4Prefix string `xml:"ipv4Prefix"`
}

func newMAC() string {
	m := core.RandHex(10)
	return fmt.Sprintf("02:%s:%s:%s:%s:%s", m[0:2], m[2:4], m[4:6], m[6:8], m[8:10])
}

// ipHolder says what holds a private address in a subnet ("" when free); lock held.
func (r *region) ipHolder(sn *Subnet, ip string) string {
	for id, n := range r.allEnis() {
		if n.SubnetId == sn.SubnetId && slices.ContainsFunc(n.PrivateIpAddresses, func(p eniIP) bool { return p.PrivateIpAddress == ip }) {
			return id
		}
	}
	return ""
}

// freeCount is how many addresses a subnet can still hand out; lock held.
func (r *region) freeCount(sn *Subnet) int { return sn.AvailableIpAddressCount }

// freeIPFor picks the next free address in a subnet, also skipping the ones n holds; lock held.
func (r *region) freeIPFor(sn *Subnet, n *NetworkInterface) string {
	p, _ := netip.ParsePrefix(sn.CidrBlock)
	for a := p.Masked().Addr().Next().Next().Next().Next(); p.Contains(a.Next()); a = a.Next() {
		if r.ipHolder(sn, a.String()) == "" && !slices.ContainsFunc(n.PrivateIpAddresses, func(e eniIP) bool { return e.PrivateIpAddress == a.String() }) {
			return a.String()
		}
	}
	return ""
}

func (s *Service) deleteEni(c *core.Ctx, in *struct{ NetworkInterfaceId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	n, err := r.userEni(in.NetworkInterfaceId)
	if err != nil {
		return nil, err
	}
	if n.Owner != "" || n.RequesterManaged {
		return nil, core.Errorf(400, "OperationNotPermitted", "You are not allowed to manage 'ela-attach' attachments.")
	}
	if n.Attachment != nil {
		return nil, core.Errorf(400, "InvalidParameterValue", "Network interface '%s' is currently in use.", n.NetworkInterfaceId)
	}
	r.dropEni(n.NetworkInterfaceId)
	if sn := r.Subnets[n.SubnetId]; sn != nil {
		sn.AvailableIpAddressCount += len(n.PrivateIpAddresses) - 1 // dropEni gave one back
	}
	return ok(), nil
}

func (s *Service) attachEni(c *core.Ctx, in *struct {
	NetworkInterfaceId, InstanceId string
	DeviceIndex                    *int
}) (any, error) {
	for _, m := range []struct {
		missing bool
		name    string
	}{{in.NetworkInterfaceId == "", "networkInterfaceId"}, {in.InstanceId == "", "instanceId"}, {in.DeviceIndex == nil, "deviceIndex"}} {
		if m.missing {
			return nil, core.Errorf(400, "MissingParameter", "The request must contain the parameter %s", m.name)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	n, err := r.userEni(in.NetworkInterfaceId)
	if err != nil {
		return nil, err
	}
	i := r.Instances[in.InstanceId]
	if i == nil || i.State.Name == "terminated" {
		return nil, core.Errorf(400, "InvalidInstanceID.Malformed", "Invalid id: \"%s\"", in.InstanceId)
	}
	switch {
	case n.Attachment != nil:
		return nil, core.Errorf(400, "InvalidParameterValue", "Network interface '%s' is currently in use.", n.NetworkInterfaceId)
	case n.AvailabilityZone != i.Placement.AvailabilityZone:
		return nil, core.Errorf(400, "InvalidParameterCombination", "You may not attach a network interface to an instance if they are not in the same availability zone")
	case n.InterfaceType == "efa-only" || n.Owner != "":
		return nil, core.Errorf(400, "InvalidParameterValue", "Network interface '%s' cannot be attached.", n.NetworkInterfaceId)
	}
	used, limit := 1, describeType(i.InstanceType).NetworkInfo.MaximumNetworkInterfaces
	for _, o := range r.Net.Enis {
		if o.Attachment != nil && o.Attachment.InstanceId == i.InstanceId {
			used++
			if o.Attachment.DeviceIndex == *in.DeviceIndex {
				return nil, core.Errorf(400, "InvalidParameterValue", "Instance '%s' already has an interface attached at device index '%d'.", i.InstanceId, *in.DeviceIndex)
			}
		}
	}
	if *in.DeviceIndex == 0 {
		return nil, core.Errorf(400, "InvalidParameterValue", "Instance '%s' already has an interface attached at device index '0'.", i.InstanceId)
	}
	if used >= limit {
		return nil, core.Errorf(400, "AttachmentLimitExceeded", "Interface count %d exceeds the limit for %s.", used+1, i.InstanceType)
	}
	n.Attachment = &eniAttachment{AttachmentId: "eni-attach-" + core.RandHex(9)[:17], AttachTime: time.Now().UTC().Format(time.RFC3339), DeviceIndex: *in.DeviceIndex,
		InstanceId: i.InstanceId, InstanceOwnerId: r.Account, Status: "attached"}
	n.Status = "in-use"
	return &struct {
		Header
		AttachmentId string `xml:"attachmentId"`
	}{AttachmentId: n.Attachment.AttachmentId}, nil
}

func (s *Service) detachEni(c *core.Ctx, in *struct {
	AttachmentId string
	Force        bool
}) (any, error) {
	if in.AttachmentId == "" {
		return nil, core.Errorf(400, "MissingParameter", "The request must contain the parameter attachmentId")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	for _, n := range r.Net.Enis {
		if n.Attachment != nil && n.Attachment.AttachmentId == in.AttachmentId {
			n.Attachment, n.Status = nil, "available"
			return ok(), nil
		}
	}
	for _, i := range r.Instances {
		if i.State.Name != "terminated" && i.nics()[0].Attachment.AttachmentId == in.AttachmentId {
			return nil, core.Errorf(400, "OperationNotPermitted", "The network interface at device index 0 and networkCard index 0 cannot be detached.")
		}
	}
	return nil, core.Errorf(400, "InvalidAttachmentID.NotFound", "The interface attachment '%s' does not exist.", in.AttachmentId)
}

// releaseEnis frees the secondary interfaces of an instance that ended: those that delete on
// termination go, the rest turn available; lock held.
func (r *region) releaseEnis(instance string) {
	for id, n := range r.Net.Enis {
		if a := n.Attachment; a != nil && a.InstanceId == instance {
			if a.DeleteOnTermination {
				r.dropEni(id)
				if sn := r.Subnets[n.SubnetId]; sn != nil {
					sn.AvailableIpAddressCount += len(n.PrivateIpAddresses) - 1
				}
			} else {
				n.Attachment, n.Status = nil, "available"
			}
		}
	}
}

func (s *Service) modifyEni(c *core.Ctx, in *struct {
	NetworkInterfaceId string
	Description        *struct{ Value string }
	SourceDestCheck    *struct{ Value *bool }
	Groups             []string `query:"SecurityGroupId"`
	Attachment         *struct {
		AttachmentId        string
		DeleteOnTermination bool
	}
}) (any, error) {
	if in.NetworkInterfaceId == "" {
		return nil, core.Errorf(400, "MissingParameter", "The request must contain the parameter networkInterfaceId")
	}
	var named []string
	if in.Description != nil {
		named = append(named, "description")
	}
	if in.SourceDestCheck != nil {
		named = append(named, "sourceDestCheck")
	}
	if len(in.Groups) > 0 {
		named = append(named, "groupSet")
	}
	if in.Attachment != nil {
		named = append(named, "attachment")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	n, err := r.eni(in.NetworkInterfaceId)
	if err != nil {
		return nil, err
	}
	if len(named) > 1 {
		return nil, core.Errorf(400, "InvalidParameterCombination", "Fields for multiple attribute types specified: %s", strings.Join(named, ", "))
	}
	st := r.Net.Enis[n.NetworkInterfaceId]
	if st == nil {
		// an instance's own interface only takes the source/destination check, which lives on the instance
		if in.SourceDestCheck != nil && len(named) == 1 {
			for _, i := range r.Instances {
				if i.nics()[0].NetworkInterfaceId == n.NetworkInterfaceId {
					i.SourceDestCheck = in.SourceDestCheck.Value == nil || *in.SourceDestCheck.Value
					return ok(), nil
				}
			}
		}
		return nil, core.Errorf(400, "OperationNotPermitted", "The network interface '%s' is the primary interface of an instance and cannot be changed this way.", n.NetworkInterfaceId)
	}
	switch {
	case in.Description != nil:
		st.Description = in.Description.Value
	case in.SourceDestCheck != nil:
		if st.InterfaceType == "efa-only" {
			return nil, core.Errorf(400, "InvalidParameterValue", "Interface type: efa-only cannot modify source destination check")
		}
		st.SourceDestCheck = in.SourceDestCheck.Value == nil || *in.SourceDestCheck.Value
	case len(in.Groups) > 0:
		var gs []GroupIdentifier
		for _, id := range in.Groups {
			g := r.Groups[id]
			if g == nil {
				return nil, core.Errorf(400, "InvalidSecurityGroupID.NotFound", "The securityGroup ID '%s' does not exist", id)
			}
			if g.VpcId != st.VpcId {
				return nil, core.Errorf(400, "InvalidGroup.NotFound", "You have specified two resources that belong to different networks.")
			}
			gs = append(gs, GroupIdentifier{GroupId: g.GroupId, GroupName: g.GroupName})
		}
		st.Groups = gs
	case in.Attachment != nil:
		if st.Attachment == nil || st.Attachment.AttachmentId != in.Attachment.AttachmentId {
			return nil, core.Errorf(400, "InvalidAttachmentID.NotFound", "The interface attachment '%s' does not exist.", in.Attachment.AttachmentId)
		}
		st.Attachment.DeleteOnTermination = in.Attachment.DeleteOnTermination
	}
	return ok(), nil
}

func (s *Service) resetEni(c *core.Ctx, in *struct {
	NetworkInterfaceId string
	SourceDestCheck    *string
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	n, err := r.eni(in.NetworkInterfaceId)
	if err != nil {
		return nil, err
	}
	if in.SourceDestCheck == nil || *in.SourceDestCheck != "" {
		return nil, core.Errorf(400, "InvalidRequest", "Invalid request.")
	}
	if st := r.Net.Enis[n.NetworkInterfaceId]; st != nil {
		st.SourceDestCheck = true
	}
	return ok(), nil
}

func (s *Service) describeEniAttr(c *core.Ctx, in *struct{ NetworkInterfaceId, Attribute string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	n, err := r.eni(in.NetworkInterfaceId)
	if err != nil {
		return nil, err
	}
	out := &struct {
		Header
		NetworkInterfaceId string `xml:"networkInterfaceId"`
		Description        *struct {
			Value string `xml:"value"`
		} `xml:"description"`
		SourceDestCheck *struct {
			Value bool `xml:"value"`
		} `xml:"sourceDestCheck"`
		Groups     []GroupIdentifier `xml:"groupSet>item"`
		Attachment *eniAttachment    `xml:"attachment"`
	}{NetworkInterfaceId: n.NetworkInterfaceId}
	switch in.Attribute {
	case "description":
		out.Description = &struct {
			Value string `xml:"value"`
		}{n.Description}
	case "groupSet":
		out.Groups = n.Groups
	case "sourceDestCheck":
		out.SourceDestCheck = &struct {
			Value bool `xml:"value"`
		}{n.SourceDestCheck}
	case "attachment":
		out.Attachment = n.Attachment
	default:
		return nil, core.Errorf(400, "InvalidParameterValue", "Value (%s) for parameter attribute is invalid. Unknown attribute.", in.Attribute)
	}
	return out, nil
}

func (s *Service) assignIPs(c *core.Ctx, in *struct {
	NetworkInterfaceId             string
	PrivateIpAddresses             []string `query:"PrivateIpAddress"`
	SecondaryPrivateIpAddressCount int
	AllowReassignment              bool
}) (any, error) {
	if len(in.PrivateIpAddresses) > 0 && in.SecondaryPrivateIpAddressCount > 0 {
		return nil, core.Errorf(400, "InvalidParameterCombination", "Only one of SecondaryPrivateIpAddressCount or PrivateIpAddresses may be specified.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	n, err := r.userEni(in.NetworkInterfaceId)
	if err != nil {
		return nil, err
	}
	sn := r.Subnets[n.SubnetId]
	pf, _ := netip.ParsePrefix(sn.CidrBlock)
	want := slices.Clone(in.PrivateIpAddresses)
	have := func(ip string) bool {
		return slices.ContainsFunc(n.PrivateIpAddresses, func(e eniIP) bool { return e.PrivateIpAddress == ip })
	}
	var add []string
	for _, ip := range want {
		a, err := netip.ParseAddr(ip)
		if err != nil || !pf.Contains(a) {
			return nil, core.Errorf(400, "InvalidParameterValue", "Address does not fall within the subnet's address range")
		}
		if have(ip) {
			continue
		}
		if h := r.ipHolder(sn, ip); h != "" && !in.AllowReassignment {
			return nil, core.Errorf(400, "InvalidParameterValue", "[%s] assigned, but move is not allowed.", ip)
		}
		add = append(add, ip)
	}
	if len(want) == 0 {
		if sn.AvailableIpAddressCount < in.SecondaryPrivateIpAddressCount {
			return nil, core.Errorf(400, "PrivateIpAddressLimitExceeded", "Number of private addresses will exceed limit.")
		}
		for range in.SecondaryPrivateIpAddressCount {
			add = append(add, r.freeIPFor(sn, n))
		}
	}
	if n.Attachment != nil {
		if i := r.Instances[n.Attachment.InstanceId]; i != nil && len(n.PrivateIpAddresses)+len(add) > describeType(i.InstanceType).NetworkInfo.Ipv4AddressesPerInterface {
			return nil, core.Errorf(400, "PrivateIpAddressLimitExceeded", "Number of private addresses will exceed limit.")
		}
	}
	for _, ip := range add {
		if h := r.ipHolder(sn, ip); h != "" && r.Net.Enis[h] != nil {
			o := r.Net.Enis[h]
			o.PrivateIpAddresses = slices.DeleteFunc(o.PrivateIpAddresses, func(e eniIP) bool { return e.PrivateIpAddress == ip })
			sn.AvailableIpAddressCount++
		}
		n.PrivateIpAddresses = append(n.PrivateIpAddresses, eniIP{hostname(ip, r.Name), ip, false})
		sn.AvailableIpAddressCount--
	}
	return &struct {
		Header
		NetworkInterfaceId string `xml:"networkInterfaceId"`
		Assigned           []struct {
			PrivateIpAddress string `xml:"privateIpAddress"`
		} `xml:"assignedPrivateIpAddressesSet>item"`
	}{NetworkInterfaceId: n.NetworkInterfaceId, Assigned: func() (o []struct {
		PrivateIpAddress string `xml:"privateIpAddress"`
	}) {
		for _, ip := range add {
			o = append(o, struct {
				PrivateIpAddress string `xml:"privateIpAddress"`
			}{ip})
		}
		return
	}()}, nil
}

func (s *Service) unassignIPs(c *core.Ctx, in *struct {
	NetworkInterfaceId string
	PrivateIpAddresses []string `query:"PrivateIpAddress"`
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	n, err := r.userEni(in.NetworkInterfaceId)
	if err != nil {
		return nil, err
	}
	for _, ip := range in.PrivateIpAddresses {
		if k := slices.IndexFunc(n.PrivateIpAddresses, func(e eniIP) bool { return e.PrivateIpAddress == ip }); k < 0 {
			return nil, core.Errorf(400, "InvalidParameterValue", "Some of the specified addresses are not assigned to interface %s", n.NetworkInterfaceId)
		} else if n.PrivateIpAddresses[k].Primary {
			return nil, core.Errorf(400, "InvalidParameterValue", "The primary IP address %s cannot be unassigned.", ip)
		}
	}
	sn := r.Subnets[n.SubnetId]
	for _, ip := range in.PrivateIpAddresses {
		n.PrivateIpAddresses = slices.DeleteFunc(n.PrivateIpAddresses, func(e eniIP) bool { return e.PrivateIpAddress == ip })
		sn.AvailableIpAddressCount++
	}
	return ok(), nil
}

// Permissions to share an interface with another account are never granted: an account may not receive them.
func (s *Service) createEniPermission(c *core.Ctx, in *struct{ NetworkInterfaceId, AwsAccountId, AwsService, Permission string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.reg(c).eni(in.NetworkInterfaceId); err != nil {
		return nil, core.Errorf(400, "InvalidNetworkInterfaceID.NotFound", "The interface ID '%s' does not exist", in.NetworkInterfaceId)
	}
	return nil, core.Errorf(400, "OperationNotPermitted", "The account %s is not permitted to receive cross account permissions.", in.AwsAccountId)
}

func (s *Service) describeEniPermissions(c *core.Ctx, in *struct {
	Ids        []string `query:"NetworkInterfacePermissionId"`
	MaxResults *int
}) (any, error) {
	if in.MaxResults != nil && (*in.MaxResults < 5 || *in.MaxResults > 255) {
		return nil, core.Errorf(400, "InvalidMaxResults", "Value ( %d ) for parameter maxResults is invalid. Expecting a value greater than or equal to 5.", *in.MaxResults)
	}
	if len(in.Ids) > 0 {
		return nil, core.Errorf(400, "InvalidPermissionID.NotFound", "The ENI permission ID '%s' does not exist", in.Ids[0])
	}
	return &struct {
		Header
		Permissions []struct{} `xml:"networkInterfacePermissions>item"`
	}{}, nil
}

func (s *Service) deleteEniPermission(c *core.Ctx, in *struct{ NetworkInterfacePermissionId string }) (any, error) {
	return nil, core.Errorf(400, "InvalidPermissionID.NotFound", "The ENI permission ID '%s' does not exist", in.NetworkInterfacePermissionId)
}

// attachedNics are the secondary interfaces plugged into an instance, in the shape DescribeInstances shows; lock held.
func (r *region) attachedNics(instance string) []InstanceNic {
	var out []InstanceNic
	for _, id := range core.SortedKeys(r.Net.Enis) {
		n := r.Net.Enis[id]
		a := n.Attachment
		if a == nil || a.InstanceId != instance {
			continue
		}
		nic := InstanceNic{NetworkInterfaceId: id, SubnetId: n.SubnetId, VpcId: n.VpcId, Description: n.Description, Status: n.Status, MacAddress: n.MacAddress,
			PrivateIpAddress: n.PrivateIpAddress, PrivateDnsName: n.PrivateDnsName, SourceDestCheck: n.SourceDestCheck, Groups: n.Groups, InterfaceType: n.InterfaceType}
		nic.Attachment.AttachmentId, nic.Attachment.DeviceIndex, nic.Attachment.Status = a.AttachmentId, a.DeviceIndex, a.Status
		nic.Attachment.AttachTime, nic.Attachment.DeleteOnTermination = a.AttachTime, a.DeleteOnTermination
		for _, p := range n.PrivateIpAddresses {
			nic.PrivateIpAddresses = append(nic.PrivateIpAddresses, struct {
				PrivateIpAddress string `xml:"privateIpAddress"`
				PrivateDnsName   string `xml:"privateDnsName"`
				Primary          bool   `xml:"primary"`
			}{p.PrivateIpAddress, p.PrivateDnsName, p.Primary})
		}
		out = append(out, nic)
	}
	return out
}
