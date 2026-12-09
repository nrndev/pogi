package ec2

// Transit gateway route tables: the default table of each gateway and custom ones,
// their associations, propagations and static routes, and route table
// announcements. Everything settles at once, so a table is available when created.

import (
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// TgwRouteTable is a transit gateway route table.
type TgwRouteTable struct {
	TransitGatewayRouteTableId   string `xml:"transitGatewayRouteTableId"`
	TransitGatewayId             string `xml:"transitGatewayId"`
	State                        string `xml:"state"`
	DefaultAssociationRouteTable bool   `xml:"defaultAssociationRouteTable"`
	DefaultPropagationRouteTable bool   `xml:"defaultPropagationRouteTable"`
	CreationTime                 string `xml:"creationTime"`
	TagSet                       []Tag  `xml:"tagSet>item" json:"-"`

	Assoc  map[string]string `xml:"-"` // attachment id → "associated"
	Prop   map[string]string `xml:"-"` // attachment id → "enabled"
	Routes []TgwRoute        `xml:"-"` // static routes
}

// TgwRoute is a static route of a transit gateway route table.
type TgwRoute struct {
	Cidr         string
	PrefixListId string
	Attachment   string // empty for a blackhole
	Blackhole    bool
}

func (t *TgwRouteTable) view() (string, *[]Tag, map[string][]string) {
	def := func(b bool) string { return strconv.FormatBool(b) }
	return t.TransitGatewayRouteTableId, &t.TagSet, map[string][]string{"transit-gateway-route-table-id": {t.TransitGatewayRouteTableId},
		"transit-gateway-id": {t.TransitGatewayId}, "state": {t.State},
		"default-association-route-table": {def(t.DefaultAssociationRouteTable)}, "default-propagation-route-table": {def(t.DefaultPropagationRouteTable)}}
}

// TgwAnnouncement announces a route table to a peering attachment.
type TgwAnnouncement struct {
	TransitGatewayRouteTableAnnouncementId string `xml:"transitGatewayRouteTableAnnouncementId"`
	TransitGatewayId                       string `xml:"transitGatewayId"`
	CoreNetworkId                          string `xml:"coreNetworkId"`
	PeerTransitGatewayId                   string `xml:"peerTransitGatewayId"`
	PeerCoreNetworkId                      string `xml:"peerCoreNetworkId"`
	PeeringAttachmentId                    string `xml:"peeringAttachmentId"`
	AnnouncementDirection                  string `xml:"announcementDirection"`
	TransitGatewayRouteTableId             string `xml:"transitGatewayRouteTableId"`
	State                                  string `xml:"state"`
	CreationTime                           string `xml:"creationTime"`
	TagSet                                 []Tag  `xml:"tagSet>item" json:"-"`
}

func (a *TgwAnnouncement) view() (string, *[]Tag, map[string][]string) {
	return a.TransitGatewayRouteTableAnnouncementId, &a.TagSet, map[string][]string{
		"transit-gateway-route-table-announcement-id": {a.TransitGatewayRouteTableAnnouncementId}, "transit-gateway-id": {a.TransitGatewayId},
		"transit-gateway-attachment-id": {a.PeeringAttachmentId}, "transit-gateway-route-table-id": {a.TransitGatewayRouteTableId}, "state": {a.State}}
}

var idForm = map[string]*regexp.Regexp{}

// wellFormed reports whether id is a prefix-hexdigits id, as AWS ids are.
func wellFormed(id, prefix string) bool {
	re := idForm[prefix]
	if re == nil {
		re = regexp.MustCompile("^" + regexp.QuoteMeta(prefix) + "-[0-9a-f]{8}([0-9a-f]{9})?$")
		idForm[prefix] = re
	}
	return re.MatchString(id)
}

func tgwGone(id string) error {
	return core.Errorf(400, "InvalidTransitGatewayID.NotFound", "Transit Gateway %s was deleted or does not exist.", id)
}

func tgwAttachGone(id string) error {
	return core.Errorf(400, "InvalidTransitGatewayAttachmentID.NotFound", "Transit Gateway Attachment %s was deleted or does not exist.", id)
}

// syncTables makes the default route tables of the live gateways exist; lock held.
func (e *extras) syncTables() {
	if e.TgwTables == nil {
		e.TgwTables = map[string]*TgwRouteTable{}
	}
	for _, t := range e.Gateways {
		if t.State != "available" || e.TgwTables[t.RouteTableId] != nil {
			continue
		}
		if t.Options.AssociationDefaultRouteTableId == t.RouteTableId || t.Options.PropagationDefaultRouteTableId == t.RouteTableId {
			e.TgwTables[t.RouteTableId] = &TgwRouteTable{TransitGatewayRouteTableId: t.RouteTableId, TransitGatewayId: t.TransitGatewayId,
				State: "available", CreationTime: t.CreationTime}
		}
	}
	// a table of a gateway that was deleted goes with it
	for id, rt := range e.TgwTables {
		if g := e.Gateways[rt.TransitGatewayId]; g == nil || g.State != "available" {
			delete(e.TgwTables, id)
		}
	}
}

// table finds a route table; lock held.
func (e *extras) table(id string) (*TgwRouteTable, error) {
	e.syncTables()
	if rt := e.TgwTables[id]; rt != nil && rt.State == "available" {
		rt.fix(e)
		return rt, nil
	}
	return nil, tgwTableGone(id)
}

func tgwTableGone(id string) error {
	return core.Errorf(400, "InvalidRouteTableID.NotFound", "Transit Gateway Route Table %s was deleted or does not exist.", id)
}

// fix sets what depends on the gateway.
func (rt *TgwRouteTable) fix(e *extras) {
	g := e.Gateways[rt.TransitGatewayId]
	rt.DefaultAssociationRouteTable = g != nil && g.Options.AssociationDefaultRouteTableId == rt.TransitGatewayRouteTableId
	rt.DefaultPropagationRouteTable = g != nil && g.Options.PropagationDefaultRouteTableId == rt.TransitGatewayRouteTableId
	if rt.Assoc == nil {
		rt.Assoc = map[string]string{}
	}
	if rt.Prop == nil {
		rt.Prop = map[string]string{}
	}
}

// attachment is what route tables need to know of an attachment.
type tgwAttach struct{ tgw, resType, resId, state string }

// attach finds a VPC or peering attachment the caller sees; lock held.
func (s *Service) attach(c *core.Ctx, r *region, id string) (tgwAttach, bool) {
	if a := r.x().VpcAttach[id]; a != nil && live(a.State) {
		return tgwAttach{a.TransitGatewayId, "vpc", a.VpcId, a.State}, true
	}
	if p := s.allPeerings()[id]; p != nil && live(p.State) && p.sees(c) {
		return tgwAttach{p.RequesterTgwInfo.TransitGatewayId, "peering", p.AccepterTgwInfo.TransitGatewayId, p.State}, true
	}
	return tgwAttach{}, false
}

// vpcCidrs lists the CIDRs a VPC attachment propagates.
func (r *region) vpcCidrs(vpcId string) []string {
	if v := r.Vpcs[vpcId]; v != nil {
		return v.cidrs()
	}
	return nil
}

func (s *Service) createTgwRouteTable(c *core.Ctx, in *struct {
	TransitGatewayId  string
	TagSpecifications []tagSpec `query:"TagSpecification"`
}) (any, error) {
	if in.TransitGatewayId == "" {
		return nil, core.Errorf(400, "MissingParameter", "The request must contain the parameter TransitGatewayId")
	}
	if !wellFormed(in.TransitGatewayId, "tgw") {
		return nil, core.Errorf(400, "InvalidTransitGatewayID.Malformed", "Invalid id: %q", in.TransitGatewayId)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	e := r.x()
	e.syncTables()
	t := e.Gateways[in.TransitGatewayId]
	if t == nil || t.State != "available" {
		return nil, tgwGone(in.TransitGatewayId)
	}
	rt := &TgwRouteTable{TransitGatewayRouteTableId: newID("tgw-rtb"), TransitGatewayId: t.TransitGatewayId, State: "available",
		CreationTime: time.Now().UTC().Format(core.ISO)}
	e.TgwTables[rt.TransitGatewayRouteTableId] = rt
	r.tag(rt.TransitGatewayRouteTableId, typed(in.TagSpecifications, "transit-gateway-route-table"))
	rt.fix(e)
	return &struct {
		Header
		Table TgwRouteTable `xml:"transitGatewayRouteTable"`
	}{Table: withTags(r, rt, (*TgwRouteTable).view)}, nil
}

func (s *Service) describeTgwRouteTables(c *core.Ctx, in *struct {
	Ids     []string `query:"TransitGatewayRouteTableIds"`
	Filters []filter `query:"Filter"`
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	e := r.x()
	e.syncTables()
	_, _, served := (&TgwRouteTable{}).view()
	if err := checkFilters(in.Filters, served); err != nil {
		return nil, err
	}
	for _, rt := range e.TgwTables {
		rt.fix(e)
	}
	for _, id := range in.Ids {
		if e.TgwTables[id] == nil {
			return nil, tgwTableGone(id)
		}
	}
	list, err := describe(r, e.TgwTables, in.Ids, in.Filters, "InvalidRouteTableID.NotFound", "transit gateway route table", (*TgwRouteTable).view)
	return &struct {
		Header
		Tables []TgwRouteTable `xml:"transitGatewayRouteTables>item"`
	}{Tables: list}, err
}

func (s *Service) deleteTgwRouteTable(c *core.Ctx, in *struct{ TransitGatewayRouteTableId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	e := r.x()
	rt, err := e.table(in.TransitGatewayRouteTableId)
	if err != nil {
		return nil, err
	}
	if len(rt.Assoc) > 0 {
		return nil, core.Errorf(400, "IncorrectState", "%s has associated attachments", rt.TransitGatewayRouteTableId)
	}
	if rt.DefaultAssociationRouteTable || rt.DefaultPropagationRouteTable {
		return nil, core.Errorf(400, "IncorrectState", "%s is a default route table and cannot be deleted", rt.TransitGatewayRouteTableId)
	}
	out := withTags(r, rt, (*TgwRouteTable).view)
	out.State = "deleting"
	delete(e.TgwTables, rt.TransitGatewayRouteTableId)
	return &struct {
		Header
		Table TgwRouteTable `xml:"transitGatewayRouteTable"`
	}{Table: out}, nil
}

type tgwAssoc struct {
	TransitGatewayRouteTableId string `xml:"transitGatewayRouteTableId"`
	TransitGatewayAttachmentId string `xml:"transitGatewayAttachmentId"`
	ResourceId                 string `xml:"resourceId"`
	ResourceType               string `xml:"resourceType"`
	State                      string `xml:"state"`
}

// tgwLink associates an attachment with a table, or disassociates it.
func (s *Service) tgwAssociate(add bool) func(*core.Ctx, *struct{ TransitGatewayRouteTableId, TransitGatewayAttachmentId string }) (any, error) {
	return func(c *core.Ctx, in *struct{ TransitGatewayRouteTableId, TransitGatewayAttachmentId string }) (any, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		r := s.reg(c)
		e := r.x()
		rt, err := e.table(in.TransitGatewayRouteTableId)
		if err != nil {
			return nil, err
		}
		a, ok := s.attach(c, r, in.TransitGatewayAttachmentId)
		if !ok {
			return nil, tgwAttachGone(in.TransitGatewayAttachmentId)
		}
		if a.tgw != rt.TransitGatewayId {
			return nil, core.Errorf(400, "InvalidParameterValue", "Attachment %s and route table %s belong to different transit gateways.", in.TransitGatewayAttachmentId, rt.TransitGatewayRouteTableId)
		}
		state := "associated"
		if add {
			for _, o := range e.TgwTables {
				if _, has := o.Assoc[in.TransitGatewayAttachmentId]; has {
					return nil, core.Errorf(400, "Resource.AlreadyAssociated", "Transit Gateway Attachment %s is already associated to a route table.", in.TransitGatewayAttachmentId)
				}
			}
			if a.state != "available" {
				return nil, core.Errorf(400, "IncorrectState", "%s is in invalid state", in.TransitGatewayAttachmentId)
			}
			rt.Assoc[in.TransitGatewayAttachmentId] = state
		} else {
			if _, has := rt.Assoc[in.TransitGatewayAttachmentId]; !has {
				return nil, core.Errorf(400, "InvalidAssociation.NotFound", "Transit Gateway Attachment %s is not associated with route table %s.", in.TransitGatewayAttachmentId, rt.TransitGatewayRouteTableId)
			}
			delete(rt.Assoc, in.TransitGatewayAttachmentId)
			state = "disassociated"
		}
		return &struct {
			Header
			Association tgwAssoc `xml:"association"`
		}{Association: tgwAssoc{rt.TransitGatewayRouteTableId, in.TransitGatewayAttachmentId, a.resId, a.resType, state}}, nil
	}
}

// tgwPropagate enables or disables propagation of an attachment into a table.
func (s *Service) tgwPropagate(on bool) func(*core.Ctx, *struct{ TransitGatewayRouteTableId, TransitGatewayAttachmentId string }) (any, error) {
	return func(c *core.Ctx, in *struct{ TransitGatewayRouteTableId, TransitGatewayAttachmentId string }) (any, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		r := s.reg(c)
		e := r.x()
		rt, err := e.table(in.TransitGatewayRouteTableId)
		if err != nil {
			return nil, err
		}
		a, ok := s.attach(c, r, in.TransitGatewayAttachmentId)
		if !ok {
			return nil, tgwAttachGone(in.TransitGatewayAttachmentId)
		}
		if a.tgw != rt.TransitGatewayId {
			return nil, core.Errorf(400, "InvalidParameterValue", "Attachment %s and route table %s belong to different transit gateways.", in.TransitGatewayAttachmentId, rt.TransitGatewayRouteTableId)
		}
		state := "enabled"
		_, has := rt.Prop[in.TransitGatewayAttachmentId]
		switch {
		case on && has:
			return nil, core.Errorf(400, "TransitGatewayRouteTablePropagation.Duplicate", "Transit Gateway Attachment %s is already propagating to route table %s.", in.TransitGatewayAttachmentId, rt.TransitGatewayRouteTableId)
		case on:
			rt.Prop[in.TransitGatewayAttachmentId] = state
		case !has:
			return nil, core.Errorf(400, "TransitGatewayRouteTablePropagation.NotFound", "Transit Gateway Attachment %s is not propagating to route table %s.", in.TransitGatewayAttachmentId, rt.TransitGatewayRouteTableId)
		default:
			delete(rt.Prop, in.TransitGatewayAttachmentId)
			state = "disabled"
		}
		return &struct {
			Header
			Propagation struct {
				TransitGatewayAttachmentId string `xml:"transitGatewayAttachmentId"`
				ResourceId                 string `xml:"resourceId"`
				ResourceType               string `xml:"resourceType"`
				TransitGatewayRouteTableId string `xml:"transitGatewayRouteTableId"`
				State                      string `xml:"state"`
			} `xml:"propagation"`
		}{Propagation: struct {
			TransitGatewayAttachmentId string `xml:"transitGatewayAttachmentId"`
			ResourceId                 string `xml:"resourceId"`
			ResourceType               string `xml:"resourceType"`
			TransitGatewayRouteTableId string `xml:"transitGatewayRouteTableId"`
			State                      string `xml:"state"`
		}{in.TransitGatewayAttachmentId, a.resId, a.resType, rt.TransitGatewayRouteTableId, state}}, nil
	}
}

// tgwRouteTableLinks serves the associations or propagations of a route table.
func (s *Service) tgwRouteTableLinks(propagations bool) func(*core.Ctx, *struct {
	TransitGatewayRouteTableId string
	Filters                    []filter `query:"Filter"`
}) (any, error) {
	type link struct {
		TransitGatewayAttachmentId string `xml:"transitGatewayAttachmentId"`
		ResourceId                 string `xml:"resourceId"`
		ResourceType               string `xml:"resourceType"`
		State                      string `xml:"state"`
	}
	return func(c *core.Ctx, in *struct {
		TransitGatewayRouteTableId string
		Filters                    []filter `query:"Filter"`
	}) (any, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		r := s.reg(c)
		rt, err := r.x().table(in.TransitGatewayRouteTableId)
		if err != nil {
			return nil, err
		}
		if err := checkFilters(in.Filters, map[string][]string{"transit-gateway-attachment-id": nil, "resource-id": nil, "resource-type": nil, "state": nil}); err != nil {
			return nil, err
		}
		m := rt.Assoc
		if propagations {
			m = rt.Prop
		}
		var links []link
		for _, id := range core.SortedKeys(m) {
			a, _ := s.attach(c, r, id)
			if match(in.Filters, map[string][]string{"transit-gateway-attachment-id": {id}, "resource-id": {a.resId}, "resource-type": {a.resType}, "state": {m[id]}}, nil) {
				links = append(links, link{id, a.resId, a.resType, m[id]})
			}
		}
		if propagations {
			return &struct {
				Header
				Links []link `xml:"transitGatewayRouteTablePropagations>item"`
			}{Links: links}, nil
		}
		return &struct {
			Header
			Links []link `xml:"associations>item"`
		}{Links: links}, nil
	}
}

// ---- routes ----

type tgwRouteAttachment struct {
	ResourceId                 string `xml:"resourceId"`
	ResourceType               string `xml:"resourceType"`
	TransitGatewayAttachmentId string `xml:"transitGatewayAttachmentId"`
}

type tgwRouteOut struct {
	DestinationCidrBlock string               `xml:"destinationCidrBlock"`
	PrefixListId         string               `xml:"prefixListId,omitempty"`
	Attachments          []tgwRouteAttachment `xml:"transitGatewayAttachments>item"`
	Type                 string               `xml:"type"`
	State                string               `xml:"state"`
}

// routes lists the static and propagated routes of a table; lock held.
func (s *Service) routes(c *core.Ctx, r *region, rt *TgwRouteTable) []tgwRouteOut {
	var out []tgwRouteOut
	for _, x := range rt.Routes {
		o := tgwRouteOut{DestinationCidrBlock: x.Cidr, PrefixListId: x.PrefixListId, Type: "static", State: "active"}
		if x.Blackhole {
			o.State = "blackhole"
		} else {
			a, _ := s.attach(c, r, x.Attachment)
			o.Attachments = []tgwRouteAttachment{{a.resId, a.resType, x.Attachment}}
		}
		out = append(out, o)
	}
	for _, id := range core.SortedKeys(rt.Prop) {
		a, ok := s.attach(c, r, id)
		if !ok || a.resType != "vpc" {
			continue
		}
		for _, cidr := range r.vpcCidrs(a.resId) {
			if !slices.ContainsFunc(out, func(o tgwRouteOut) bool { return o.DestinationCidrBlock == cidr }) {
				out = append(out, tgwRouteOut{DestinationCidrBlock: cidr, Type: "propagated", State: "active",
					Attachments: []tgwRouteAttachment{{a.resId, a.resType, id}}})
			}
		}
	}
	return out
}

// routeOf is the output of one static route.
func (s *Service) routeOf(c *core.Ctx, r *region, rt *TgwRouteTable, cidr string) tgwRouteOut {
	for _, o := range s.routes(c, r, rt) {
		if o.DestinationCidrBlock == cidr && o.Type == "static" {
			return o
		}
	}
	return tgwRouteOut{}
}

type tgwRouteIn struct {
	TransitGatewayRouteTableId, DestinationCidrBlock, TransitGatewayAttachmentId string
	Blackhole                                                                    bool
}

// tgwRouteOp serves CreateTransitGatewayRoute, ReplaceTransitGatewayRoute and DeleteTransitGatewayRoute.
func (s *Service) tgwRouteOp(op string) func(*core.Ctx, *tgwRouteIn) (any, error) {
	return func(c *core.Ctx, in *tgwRouteIn) (any, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		r := s.reg(c)
		rt, err := r.x().table(in.TransitGatewayRouteTableId)
		if err != nil {
			return nil, err
		}
		if _, _, err := net.ParseCIDR(in.DestinationCidrBlock); err != nil {
			return nil, core.Errorf(400, "InvalidParameterValue", "Value (%s) for parameter destinationCidrBlock is invalid. This is not a valid CIDR block.", in.DestinationCidrBlock)
		}
		at := slices.IndexFunc(rt.Routes, func(x TgwRoute) bool { return x.Cidr == in.DestinationCidrBlock })
		if op == "Delete" {
			if at < 0 {
				return nil, core.Errorf(400, "InvalidRoute.NotFound", "Route %s does not exists in Transit Gateway Route Table %s.", in.DestinationCidrBlock, rt.TransitGatewayRouteTableId)
			}
			out := s.routeOf(c, r, rt, in.DestinationCidrBlock)
			out.State = "deleted"
			rt.Routes = slices.Delete(rt.Routes, at, at+1)
			return &struct {
				Header
				Route tgwRouteOut `xml:"route"`
			}{Route: out}, nil
		}
		if in.Blackhole == (in.TransitGatewayAttachmentId != "") {
			return nil, core.Errorf(400, "InvalidParameterCombination", "Specify either TransitGatewayAttachmentId or Blackhole, not both or neither.")
		}
		if in.TransitGatewayAttachmentId != "" {
			a, ok := s.attach(c, r, in.TransitGatewayAttachmentId)
			if !ok {
				return nil, tgwAttachGone(in.TransitGatewayAttachmentId)
			}
			if a.tgw != rt.TransitGatewayId {
				return nil, core.Errorf(400, "InvalidParameterValue", "Attachment %s and route table %s belong to different transit gateways.", in.TransitGatewayAttachmentId, rt.TransitGatewayRouteTableId)
			}
		}
		route := TgwRoute{Cidr: in.DestinationCidrBlock, Attachment: in.TransitGatewayAttachmentId, Blackhole: in.Blackhole}
		switch {
		case op == "Create" && at >= 0:
			return nil, core.Errorf(400, "RouteAlreadyExists", "Route %s already exists in Transit Gateway Route Table %s.", in.DestinationCidrBlock, rt.TransitGatewayRouteTableId)
		case op == "Replace" && at < 0:
			rt.Routes = append(rt.Routes, route)
		case op == "Replace":
			rt.Routes[at] = route
		default:
			rt.Routes = append(rt.Routes, route)
		}
		return &struct {
			Header
			Route tgwRouteOut `xml:"route"`
		}{Route: s.routeOf(c, r, rt, in.DestinationCidrBlock)}, nil
	}
}

func (s *Service) searchTgwRoutes(c *core.Ctx, in *struct {
	TransitGatewayRouteTableId string
	Filters                    []filter `query:"Filter"`
	MaxResults                 int
}) (any, error) {
	if in.MaxResults == 0 && in.TransitGatewayRouteTableId != "" {
		// MaxResults is required by AWS, and the SDKs always send it
		in.MaxResults = 1000
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	rt, err := r.x().table(in.TransitGatewayRouteTableId)
	if err != nil {
		return nil, err
	}
	out := &struct {
		Header
		Routes []tgwRouteOut `xml:"routeSet>item"`
		More   bool          `xml:"additionalRoutesAvailable"`
	}{}
	for _, f := range in.Filters {
		switch f.Name {
		case "route-search.exact-match", "route-search.longest-prefix-match", "route-search.subnet-of-match", "route-search.supernet-of-match",
			"state", "type", "attachment.transit-gateway-attachment-id", "attachment.resource-id", "attachment.resource-type", "prefix-list-id":
		default:
			return nil, invalid("The filter '%s' is invalid", f.Name)
		}
	}
	for _, o := range s.routes(c, r, rt) {
		if tgwRouteMatch(in.Filters, o) {
			out.Routes = append(out.Routes, o)
		}
	}
	if in.MaxResults > 0 && len(out.Routes) > in.MaxResults {
		out.Routes, out.More = out.Routes[:in.MaxResults], true
	}
	return out, nil
}

// tgwRouteMatch applies the route filters; each filter needs one of its values to match.
func tgwRouteMatch(fs []filter, o tgwRouteOut) bool {
	_, dest, _ := net.ParseCIDR(o.DestinationCidrBlock)
	var att tgwRouteAttachment
	if len(o.Attachments) > 0 {
		att = o.Attachments[0]
	}
	for _, f := range fs {
		ok := false
		for _, v := range f.Values {
			_, want, err := net.ParseCIDR(v)
			switch f.Name {
			case "route-search.exact-match":
				ok = ok || o.DestinationCidrBlock == v
			case "route-search.longest-prefix-match", "route-search.supernet-of-match":
				ok = ok || err == nil && dest != nil && cidrIn(want, dest)
			case "route-search.subnet-of-match":
				ok = ok || err == nil && dest != nil && cidrIn(dest, want)
			case "state":
				ok = ok || o.State == v
			case "type":
				ok = ok || o.Type == v
			case "prefix-list-id":
				ok = ok || o.PrefixListId == v
			case "attachment.transit-gateway-attachment-id":
				ok = ok || att.TransitGatewayAttachmentId == v
			case "attachment.resource-id":
				ok = ok || att.ResourceId == v
			case "attachment.resource-type":
				ok = ok || att.ResourceType == v
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

// cidrIn reports whether a lies within b.
func cidrIn(a, b *net.IPNet) bool {
	ao, _ := a.Mask.Size()
	bo, _ := b.Mask.Size()
	return ao >= bo && b.Contains(a.IP)
}

// ---- announcements ----

func (s *Service) createTgwAnnouncement(c *core.Ctx, in *struct {
	TransitGatewayRouteTableId, PeeringAttachmentId string
	TagSpecifications                               []tagSpec `query:"TagSpecification"`
}) (any, error) {
	for name, v := range map[string]string{"TransitGatewayRouteTableId": in.TransitGatewayRouteTableId, "PeeringAttachmentId": in.PeeringAttachmentId} {
		if v == "" {
			return nil, core.Errorf(400, "MissingParameter", "The request must contain the parameter %s", name)
		}
	}
	if !wellFormed(in.TransitGatewayRouteTableId, "tgw-rtb") {
		return nil, core.Errorf(400, "InvalidRouteTableId.Malformed", "Invalid id: %q", in.TransitGatewayRouteTableId)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	e := r.x()
	rt, err := e.table(in.TransitGatewayRouteTableId)
	if err != nil {
		return nil, err
	}
	p := s.allPeerings()[in.PeeringAttachmentId]
	if p == nil || !live(p.State) || !p.sees(c) {
		return nil, tgwAttachGone(in.PeeringAttachmentId)
	}
	if p.State != "available" {
		return nil, core.Errorf(400, "IncorrectState", "%s is in invalid state", in.PeeringAttachmentId)
	}
	a := &TgwAnnouncement{TransitGatewayRouteTableAnnouncementId: newID("tgw-rtb-announce"), TransitGatewayId: rt.TransitGatewayId,
		PeerTransitGatewayId: p.AccepterTgwInfo.TransitGatewayId, PeeringAttachmentId: p.TransitGatewayAttachmentId, AnnouncementDirection: "outgoing",
		TransitGatewayRouteTableId: rt.TransitGatewayRouteTableId, State: "available", CreationTime: time.Now().UTC().Format(core.ISO)}
	if e.TgwAnn == nil {
		e.TgwAnn = map[string]*TgwAnnouncement{}
	}
	e.TgwAnn[a.TransitGatewayRouteTableAnnouncementId] = a
	r.tag(a.TransitGatewayRouteTableAnnouncementId, typed(in.TagSpecifications, "transit-gateway-route-table-announcement"))
	return &struct {
		Header
		A TgwAnnouncement `xml:"transitGatewayRouteTableAnnouncement"`
	}{A: withTags(r, a, (*TgwAnnouncement).view)}, nil
}

func annGone(id string) error {
	if !strings.HasPrefix(id, "tgw-rtb-announce-") || !wellFormed(strings.Replace(id, "tgw-rtb-announce", "tgw", 1), "tgw") {
		return core.Errorf(400, "InvalidTransitGatewayRouteTableAnnouncementId.Malformed", "Invalid id: %q", id)
	}
	return core.Errorf(400, "InvalidTransitGatewayRouteTableAnnouncementId.NotFound", "Transit Gateway Route Table Announcement %s was deleted or does not exist.", id)
}

func (s *Service) deleteTgwAnnouncement(c *core.Ctx, in *struct{ TransitGatewayRouteTableAnnouncementId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	e := r.x()
	a := e.TgwAnn[in.TransitGatewayRouteTableAnnouncementId]
	if a == nil {
		return nil, annGone(in.TransitGatewayRouteTableAnnouncementId)
	}
	out := withTags(r, a, (*TgwAnnouncement).view)
	out.State = "deleting"
	delete(e.TgwAnn, a.TransitGatewayRouteTableAnnouncementId)
	return &struct {
		Header
		A TgwAnnouncement `xml:"transitGatewayRouteTableAnnouncement"`
	}{A: out}, nil
}

func (s *Service) describeTgwAnnouncements(c *core.Ctx, in *struct {
	Ids     []string `query:"TransitGatewayRouteTableAnnouncementIds"`
	Filters []filter `query:"Filter"`
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	e := r.x()
	_, _, served := (&TgwAnnouncement{}).view()
	if err := checkFilters(in.Filters, served); err != nil {
		return nil, err
	}
	for _, id := range in.Ids {
		if e.TgwAnn[id] == nil {
			return nil, annGone(id)
		}
	}
	if e.TgwAnn == nil {
		e.TgwAnn = map[string]*TgwAnnouncement{}
	}
	list, err := describe(r, e.TgwAnn, in.Ids, in.Filters, "", "", (*TgwAnnouncement).view)
	return &struct {
		Header
		List []TgwAnnouncement `xml:"transitGatewayRouteTableAnnouncements>item"`
	}{List: list}, err
}

func (s *Service) tgwRouteOps() map[string]core.Handler {
	return map[string]core.Handler{
		"CreateTransitGatewayRouteTable":                core.H(s.createTgwRouteTable),
		"DescribeTransitGatewayRouteTables":             core.H(s.describeTgwRouteTables),
		"DeleteTransitGatewayRouteTable":                core.H(s.deleteTgwRouteTable),
		"AssociateTransitGatewayRouteTable":             core.H(s.tgwAssociate(true)),
		"DisassociateTransitGatewayRouteTable":          core.H(s.tgwAssociate(false)),
		"EnableTransitGatewayRouteTablePropagation":     core.H(s.tgwPropagate(true)),
		"DisableTransitGatewayRouteTablePropagation":    core.H(s.tgwPropagate(false)),
		"GetTransitGatewayRouteTableAssociations":       core.H(s.tgwRouteTableLinks(false)),
		"GetTransitGatewayRouteTablePropagations":       core.H(s.tgwRouteTableLinks(true)),
		"CreateTransitGatewayRoute":                     core.H(s.tgwRouteOp("Create")),
		"ReplaceTransitGatewayRoute":                    core.H(s.tgwRouteOp("Replace")),
		"DeleteTransitGatewayRoute":                     core.H(s.tgwRouteOp("Delete")),
		"SearchTransitGatewayRoutes":                    core.H(s.searchTgwRoutes),
		"CreateTransitGatewayRouteTableAnnouncement":    core.H(s.createTgwAnnouncement),
		"DeleteTransitGatewayRouteTableAnnouncement":    core.H(s.deleteTgwAnnouncement),
		"DescribeTransitGatewayRouteTableAnnouncements": core.H(s.describeTgwAnnouncements),
	}
}
