package ec2

// Security group rules as EC2's rule API shows them: each one-source rule has an id (sgr-…) that
// Authorize returns and Describe, Modify, Update…Descriptions and Revoke take. The rules stay in
// Group.IpPermissions and IpPermissionsEgress (see ec2.go); an id is made when a rule is first
// listed or created.

import (
	"cmp"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/nrndev/pogi/internal/core"
)

func (s *Service) sgRuleOps() map[string]core.Handler {
	return map[string]core.Handler{
		"AuthorizeSecurityGroupIngress":              s.rules(false, true),
		"AuthorizeSecurityGroupEgress":               s.rules(true, true),
		"RevokeSecurityGroupIngress":                 s.rules(false, false),
		"RevokeSecurityGroupEgress":                  s.rules(true, false),
		"DescribeSecurityGroupRules":                 core.H(s.describeRules),
		"ModifySecurityGroupRules":                   core.H(s.modifyRules),
		"UpdateSecurityGroupRuleDescriptionsIngress": s.updateDescriptions(false),
		"UpdateSecurityGroupRuleDescriptionsEgress":  s.updateDescriptions(true),
	}
}

type ruleRef struct {
	GroupId string `xml:"groupId"`
	UserId  string `xml:"userId"`
}

type tagList struct {
	Items []Tag `xml:"item"`
}

// sgRule is a security group rule in the shape of DescribeSecurityGroupRules.
type sgRule struct {
	GroupOwnerId string   `xml:"groupOwnerId,omitempty"`
	GroupId      string   `xml:"groupId"`
	RuleId       string   `xml:"securityGroupRuleId"`
	IsEgress     bool     `xml:"isEgress"`
	IpProtocol   string   `xml:"ipProtocol"`
	FromPort     int      `xml:"fromPort"`
	ToPort       int      `xml:"toPort"`
	CidrIpv4     string   `xml:"cidrIpv4,omitempty"`
	CidrIpv6     string   `xml:"cidrIpv6,omitempty"`
	PrefixListId string   `xml:"prefixListId,omitempty"`
	Referenced   *ruleRef `xml:"referencedGroupInfo"`
	Description  string   `xml:"description,omitempty"`
	TagSet       *tagList `xml:"tagSet"`
	Arn          string   `xml:"securityGroupRuleArn,omitempty"`
}

// ensureIDs gives every rule of a group an id; lock held.
func (g *Group) ensureIDs() {
	for _, l := range []*[]perm{&g.IpPermissions, &g.IpPermissionsEgress} {
		for i := range *l {
			if (*l)[i].RuleId == "" {
				(*l)[i].RuleId = newID("sgr")
			}
		}
	}
}

// ruleByID finds a rule in any group of the region; lock held.
func (r *region) ruleByID(id string) (g *Group, egress bool, idx int) {
	for _, k := range core.SortedKeys(r.Groups) {
		g := r.Groups[k]
		g.ensureIDs()
		if i := slices.IndexFunc(g.IpPermissions, func(p perm) bool { return p.RuleId == id }); i >= 0 {
			return g, false, i
		}
		if i := slices.IndexFunc(g.IpPermissionsEgress, func(p perm) bool { return p.RuleId == id }); i >= 0 {
			return g, true, i
		}
	}
	return nil, false, -1
}

// wire turns a one-source rule into its output shape. full adds the owner, the ARN and the tags.
func (r *region) wire(g *Group, egress bool, p perm, full bool) sgRule {
	out := sgRule{GroupId: g.GroupId, RuleId: p.RuleId, IsEgress: egress, IpProtocol: p.IpProtocol, FromPort: -1, ToPort: -1}
	if p.FromPort != nil {
		out.FromPort = *p.FromPort
	}
	if p.ToPort != nil {
		out.ToPort = *p.ToPort
	}
	switch {
	case len(p.IpRanges) > 0:
		out.CidrIpv4, out.Description = p.IpRanges[0].CidrIp, p.IpRanges[0].Description
	case len(p.Ipv6Ranges) > 0:
		out.CidrIpv6, out.Description = p.Ipv6Ranges[0].CidrIpv6, p.Ipv6Ranges[0].Description
	case len(p.PrefixListIds) > 0:
		out.PrefixListId, out.Description = p.PrefixListIds[0].PrefixListId, p.PrefixListIds[0].Description
	case len(p.Groups) > 0:
		out.Referenced, out.Description = &ruleRef{GroupId: p.Groups[0].GroupId, UserId: cmp.Or(p.Groups[0].UserId, r.Account)}, p.Groups[0].Description
	}
	if full {
		out.GroupOwnerId = g.OwnerId
		out.Arn = "arn:aws:ec2:" + r.Name + ":" + r.Account + ":security-group-rule/" + p.RuleId
		out.TagSet = &tagList{Items: r.tagSet(p.RuleId)}
	}
	return out
}

// setDescription writes the description of a one-source rule.
func setDescription(p *perm, d string) {
	switch {
	case len(p.IpRanges) > 0:
		p.IpRanges[0].Description = d
	case len(p.Ipv6Ranges) > 0:
		p.Ipv6Ranges[0].Description = d
	case len(p.PrefixListIds) > 0:
		p.PrefixListIds[0].Description = d
	case len(p.Groups) > 0:
		p.Groups[0].Description = d
	}
}

// peer and describe a rule the way EC2's duplicate error does: "peer: 10.0.0.0/8, TCP, from port: 80, to port: 80, ALLOW".
func ruleText(p perm) string {
	peer := ""
	switch {
	case len(p.IpRanges) > 0:
		peer = p.IpRanges[0].CidrIp
	case len(p.Ipv6Ranges) > 0:
		peer = p.Ipv6Ranges[0].CidrIpv6
	case len(p.PrefixListIds) > 0:
		peer = p.PrefixListIds[0].PrefixListId
	case len(p.Groups) > 0:
		peer = p.Groups[0].GroupId
	}
	if p.IpProtocol == "-1" {
		return "peer: " + peer + ", ALL, ALLOW"
	}
	from, to := "-1", "-1"
	if p.FromPort != nil {
		from = strconv.Itoa(*p.FromPort)
	}
	if p.ToPort != nil {
		to = strconv.Itoa(*p.ToPort)
	}
	return "peer: " + peer + ", " + strings.ToUpper(p.IpProtocol) + ", from port: " + from + ", to port: " + to + ", ALLOW"
}

// checkProtocol refuses a protocol EC2 does not know and an ICMPv6 port range it does not take.
func checkProtocol(p perm) error {
	name := protocol(p.IpProtocol)
	if n, err := strconv.Atoi(name); (err != nil || n < 0 || n > 255) && !slices.Contains([]string{"tcp", "udp", "icmp", "icmpv6", "-1"}, name) {
		return core.Errorf(400, "InvalidParameterValue", "Invalid value '%s' for IP protocol. Unknown protocol.", p.IpProtocol)
	}
	if name == "icmpv6" && (len(p.IpRanges) > 0 || len(p.Ipv6Ranges) > 0) && (p.FromPort != nil && *p.FromPort != -1 || p.ToPort != nil && *p.ToPort != -1) {
		return core.Errorf(400, "InvalidParameterValue", "When protocol is 58 and remote-ip-range is specified, port range must either not be specified or must be specified as from=-1 and to=-1.")
	}
	return nil
}

type ruleOut struct {
	Header
	Return  bool     `xml:"return"`
	Rules   []sgRule `xml:"securityGroupRuleSet>item"`
	Revoked []sgRule `xml:"revokedSecurityGroupRuleSet>item"`
}

// rules serves Authorize/Revoke SecurityGroup Ingress/Egress, all or nothing.
func (s *Service) rules(egress, add bool) core.Handler {
	return core.H(func(c *core.Ctx, in *struct {
		GroupId, GroupName string
		IpPermissions      []perm
		IpProtocol, CidrIp string // the legacy single-rule form
		FromPort, ToPort   *int
		RuleIds            []string  `query:"SecurityGroupRuleId"`
		TagSpecs           []tagSpec `query:"TagSpecification"`
	}) (any, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		r := s.reg(c)
		g, err := r.group(in.GroupId, in.GroupName)
		if err != nil {
			return nil, err
		}
		g.ensureIDs()
		dst := &g.IpPermissions
		if egress {
			dst = &g.IpPermissionsEgress
		}
		next := slices.Clone(*dst)
		out := &ruleOut{Return: true}
		if len(in.RuleIds) > 0 {
			if add {
				return nil, core.Errorf(400, "InvalidParameterValue", "SecurityGroupRuleIds cannot be specified when authorizing rules.")
			}
			for _, id := range in.RuleIds {
				og, oe, _ := r.ruleByID(id)
				switch {
				case og != g:
					return nil, core.Errorf(400, "InvalidSecurityGroupRuleId.NotFound", "The security group rule ID '%s' does not exist", id)
				case oe != egress:
					dir := map[bool]string{true: "egress", false: "ingress"}[oe]
					return nil, core.Errorf(400, "InvalidParameterValue", "The security group rule ID '%s' is an %s rule and may not be specified in a revoke-security-group-%s request.", id, dir, map[bool]string{true: "egress", false: "ingress"}[egress])
				}
				i := slices.IndexFunc(next, func(x perm) bool { return x.RuleId == id })
				out.Revoked = append(out.Revoked, r.wire(g, egress, next[i], false))
				next = slices.Delete(next, i, i+1)
				delete(r.Tags, id)
			}
			*dst = next
			return out, nil
		}
		ps := in.IpPermissions
		if in.CidrIp != "" {
			ps = append(ps, perm{IpProtocol: in.IpProtocol, FromPort: in.FromPort, ToPort: in.ToPort, IpRanges: []ipRange{{CidrIp: in.CidrIp}}})
		}
		ps = slices.Clone(ps)
		for i := range ps {
			if err := r.checkPerm(&ps[i]); err != nil {
				return nil, err
			}
		}
		for _, p := range flatten(ps) {
			if n, err := strconv.Atoi(p.IpProtocol); err == nil && n != 1 && n != 6 && n != 17 { // other numbers have no ports
				p.FromPort, p.ToPort = nil, nil
			}
			for i := range p.Groups {
				p.Groups[i].UserId = cmp.Or(p.Groups[i].UserId, r.Account)
			}
			i := slices.IndexFunc(next, func(x perm) bool { return ruleKey(x) == ruleKey(p) })
			switch {
			case add && i >= 0:
				return nil, core.Errorf(400, "InvalidPermission.Duplicate", "the specified rule \"%s\" already exists", ruleText(p))
			case add:
				p.RuleId = newID("sgr")
				r.tag(p.RuleId, typed(in.TagSpecs, "security-group-rule"))
				next = append(next, p)
				out.Rules = append(out.Rules, r.wire(g, egress, p, true))
			case i >= 0:
				out.Revoked = append(out.Revoked, r.wire(g, egress, next[i], false))
				delete(r.Tags, next[i].RuleId)
				next = slices.Delete(next, i, i+1)
			default:
				return nil, core.Errorf(400, "InvalidPermission.NotFound", "The specified rule does not exist in this security group.")
			}
		}
		*dst = next
		return out, nil
	})
}

func (s *Service) describeRules(c *core.Ctx, in *struct {
	Ids        []string `query:"SecurityGroupRuleId"`
	Filters    []filter `query:"Filter"`
	MaxResults *int
}) (any, error) {
	if err := checkFilters(in.Filters, map[string][]string{"group-id": nil, "security-group-rule-id": nil}); err != nil {
		return nil, core.Errorf(400, "InvalidParameterValue", "%s", err.(*core.Error).Msg)
	}
	if in.MaxResults != nil && (*in.MaxResults < 5 || *in.MaxResults > 1000) {
		return nil, core.Errorf(400, "InvalidParameterValue", "Value ( %d ) for parameter maxResults is invalid. Expecting a value greater than or equal to 5.", *in.MaxResults)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	for _, id := range in.Ids {
		if g, _, _ := r.ruleByID(id); g == nil {
			return nil, core.Errorf(400, "InvalidSecurityGroupRuleId.NotFound", "The security group rule ID '%s' does not exist", id)
		}
	}
	out := []sgRule{}
	for _, k := range core.SortedKeys(r.Groups) {
		g := r.Groups[k]
		g.ensureIDs()
		for _, egress := range []bool{false, true} {
			l := g.IpPermissions
			if egress {
				l = g.IpPermissionsEgress
			}
			for _, p := range l {
				if len(in.Ids) > 0 && !slices.Contains(in.Ids, p.RuleId) {
					continue
				}
				attrs := map[string][]string{"group-id": {g.GroupId}, "security-group-rule-id": {p.RuleId}}
				if match(in.Filters, attrs, r.Tags[p.RuleId]) {
					out = append(out, r.wire(g, egress, p, true))
				}
			}
		}
	}
	return &struct {
		Header
		Rules []sgRule `xml:"securityGroupRuleSet>item"`
	}{Rules: out}, nil
}

func (s *Service) modifyRules(c *core.Ctx, in *struct {
	GroupId string
	Rules   []struct {
		SecurityGroupRuleId string
		SecurityGroupRule   struct {
			IpProtocol                       string
			FromPort, ToPort                 *int
			CidrIpv4, CidrIpv6, PrefixListId string
			ReferencedGroupId, Description   string
		}
	} `query:"SecurityGroupRule"`
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	g, err := r.group(in.GroupId, "")
	if err != nil {
		return nil, err
	}
	g.ensureIDs()
	// build every change first so a bad one changes nothing
	type change struct {
		egress bool
		idx    int
		p      perm
	}
	var changes []change
	for _, m := range in.Rules {
		og, egress, idx := r.ruleByID(m.SecurityGroupRuleId)
		if og != g {
			return nil, core.Errorf(400, "InvalidSecurityGroupRuleId.NotFound", "The security group rule ID '%s' does not exist", m.SecurityGroupRuleId)
		}
		x := m.SecurityGroupRule
		p := perm{IpProtocol: protocol(x.IpProtocol), FromPort: x.FromPort, ToPort: x.ToPort, RuleId: m.SecurityGroupRuleId}
		switch {
		case x.CidrIpv4 != "":
			p.IpRanges = []ipRange{{CidrIp: x.CidrIpv4, Description: x.Description}}
		case x.CidrIpv6 != "":
			p.Ipv6Ranges = []ipv6Range{{CidrIpv6: x.CidrIpv6, Description: x.Description}}
		case x.PrefixListId != "":
			p.PrefixListIds = []prefixID{{PrefixListId: x.PrefixListId, Description: x.Description}}
		case x.ReferencedGroupId != "":
			p.Groups = []pair{{UserId: r.Account, GroupId: x.ReferencedGroupId, Description: x.Description}}
		default:
			return nil, core.Errorf(400, "MissingParameter", "The request must contain the parameter securityGroupRule source")
		}
		if err := checkProtocol(p); err != nil {
			return nil, err
		}
		if p.IpProtocol == "-1" {
			p.FromPort, p.ToPort = nil, nil
		}
		changes = append(changes, change{egress, idx, p})
	}
	for _, ch := range changes {
		if ch.egress {
			g.IpPermissionsEgress[ch.idx] = ch.p
		} else {
			g.IpPermissions[ch.idx] = ch.p
		}
	}
	return ok(), nil
}

func (s *Service) updateDescriptions(egress bool) core.Handler {
	return core.H(func(c *core.Ctx, in *struct {
		GroupId, GroupName string
		IpPermissions      []perm
		Descriptions       []struct{ SecurityGroupRuleId, Description string } `query:"SecurityGroupRuleDescription"`
	}) (any, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		r := s.reg(c)
		g, err := r.group(in.GroupId, in.GroupName)
		if err != nil {
			return nil, err
		}
		g.ensureIDs()
		l := g.IpPermissions
		if egress {
			l = g.IpPermissionsEgress
		}
		for _, d := range in.Descriptions {
			if i := slices.IndexFunc(l, func(p perm) bool { return p.RuleId == d.SecurityGroupRuleId }); i < 0 {
				return nil, core.Errorf(400, "InvalidSecurityGroupRuleId.NotFound", "The security group rule ID '%s' does not exist", d.SecurityGroupRuleId)
			}
		}
		for _, d := range in.Descriptions {
			i := slices.IndexFunc(l, func(p perm) bool { return p.RuleId == d.SecurityGroupRuleId })
			setDescription(&l[i], d.Description)
		}
		for _, p := range flatten(in.IpPermissions) {
			i := slices.IndexFunc(l, func(x perm) bool { return ruleKey(x) == ruleKey(p) })
			if i < 0 {
				return nil, core.Errorf(400, "InvalidPermission.NotFound", "The specified rule does not exist in this security group.")
			}
			d := ""
			switch {
			case len(p.IpRanges) > 0:
				d = p.IpRanges[0].Description
			case len(p.Ipv6Ranges) > 0:
				d = p.Ipv6Ranges[0].Description
			case len(p.PrefixListIds) > 0:
				d = p.PrefixListIds[0].Description
			case len(p.Groups) > 0:
				d = p.Groups[0].Description
			}
			setDescription(&l[i], d)
		}
		return &struct {
			Header
			Return bool `xml:"return"`
		}{Return: true}, nil
	})
}

// checkPerm refuses what EC2 refuses in a rule's protocol, ports and sources, and stores each CIDR as its
// network address (10.1.2.3/8 becomes 10.0.0.0/8). The caller passes a copy it may change.
func (r *region) checkPerm(p *perm) error {
	if err := checkProtocol(*p); err != nil {
		return err
	}
	if n := protocol(p.IpProtocol); (n == "tcp" || n == "udp") && p.FromPort != nil && p.ToPort != nil && (*p.FromPort > *p.ToPort || *p.FromPort < 0 || *p.ToPort > 65535) {
		return core.Errorf(400, "InvalidParameterValue", "Invalid TCP/UDP port range(%d:%d)", *p.FromPort, *p.ToPort)
	}
	norm := func(c string, bits int) (string, error) {
		pf, err := netip.ParsePrefix(c)
		if err != nil || (bits == 32) != pf.Addr().Is4() {
			return "", core.Errorf(400, "InvalidParameterValue", "CIDR block %s is malformed", c)
		}
		return pf.Masked().String(), nil
	}
	p.IpRanges = slices.Clone(p.IpRanges)
	for i, x := range p.IpRanges {
		c, err := norm(x.CidrIp, 32)
		if err != nil {
			return err
		}
		p.IpRanges[i].CidrIp = c
	}
	p.Ipv6Ranges = slices.Clone(p.Ipv6Ranges)
	for i, x := range p.Ipv6Ranges {
		c, err := norm(x.CidrIpv6, 128)
		if err != nil {
			return err
		}
		p.Ipv6Ranges[i].CidrIpv6 = c
	}
	for _, x := range p.PrefixListIds {
		if r.prefixLists()[x.PrefixListId] == nil {
			return core.Errorf(400, "InvalidPrefixListID.NotFound", "The prefix list ID '%s' does not exist", x.PrefixListId)
		}
	}
	for _, x := range p.Groups {
		if x.GroupId != "" && r.Groups[x.GroupId] == nil {
			return core.Errorf(400, "InvalidGroup.NotFound", "The security group '%s' does not exist", x.GroupId)
		}
	}
	return nil
}

// ruleAttrs are the values the ip-permission.* filters of DescribeSecurityGroups see: one list per
// filter, over every rule of the group, so a group matches when each filter is met by some rule.
func ruleAttrs(attrs map[string][]string, prefix string, rules []perm) {
	for _, n := range []string{"cidr", "ipv6-cidr", "from-port", "to-port", "protocol", "group-id", "group-name", "prefix-list-id", "user-id"} {
		attrs[prefix+n] = []string{}
	}
	add := func(n, v string) { attrs[prefix+n] = append(attrs[prefix+n], v) }
	for _, p := range rules {
		from, to := "-1", "-1"
		if p.FromPort != nil {
			from = strconv.Itoa(*p.FromPort)
		}
		if p.ToPort != nil {
			to = strconv.Itoa(*p.ToPort)
		}
		add("from-port", from)
		add("to-port", to)
		add("protocol", p.IpProtocol)
		for _, x := range p.IpRanges {
			add("cidr", x.CidrIp)
		}
		for _, x := range p.Ipv6Ranges {
			add("ipv6-cidr", x.CidrIpv6)
		}
		for _, x := range p.PrefixListIds {
			add("prefix-list-id", x.PrefixListId)
		}
		for _, x := range p.Groups {
			add("group-id", x.GroupId)
			add("group-name", x.GroupName)
			add("user-id", x.UserId)
		}
	}
}
