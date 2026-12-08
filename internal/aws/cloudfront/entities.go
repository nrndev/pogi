package cloudfront

import (
	"cmp"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// Ent is a resource of the newer CloudFront kinds (connection groups, distribution
// tenants, key value stores, connection functions). It keeps the members of the
// request that made it: plain ones in F, nested ones as XML in X.
type Ent struct {
	Id       string            `json:"id"`
	Kind     string            `json:"kind"`
	Account  string            `json:"account"`
	Name     string            `json:"name"`
	ETag     string            `json:"etag"`
	Created  time.Time         `json:"created"`
	Modified time.Time         `json:"modified"`
	F        map[string]string `json:"f,omitempty"`
	X        map[string]string `json:"x,omitempty"`
	Code     string            `json:"code,omitempty"`
	Live     bool              `json:"live,omitempty"` // a connection function that was published
	Invs     []*Invalidation   `json:"invs,omitempty"` // invalidations of a tenant
}

const alnum = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

// decodeOptional reads a body that may be empty.
func decodeOptional(r *http.Request, v any) error {
	if b := core.Body(r); len(b) > 0 {
		return xml.Unmarshal(b, v)
	}
	return nil
}

type kid struct {
	name, outer, text string
	nested            bool
}

// children lists the direct children of an inner XML document.
func children(inner string) (out []kid) {
	s := "<c>" + inner + "</c>"
	d := xml.NewDecoder(strings.NewReader(s))
	var cur kid
	var start int64
	for depth := 0; ; {
		before := d.InputOffset()
		t, err := d.Token()
		if err != nil {
			return out
		}
		switch t := t.(type) {
		case xml.StartElement:
			depth++
			if depth == 2 {
				cur, start = kid{name: t.Name.Local}, before
			} else if depth > 2 {
				cur.nested = true
			}
		case xml.CharData:
			if depth == 2 {
				cur.text += string(t)
			}
		case xml.EndElement:
			if depth == 2 {
				cur.outer = s[start:d.InputOffset()]
				out = append(out, cur)
			}
			depth--
		}
	}
}

// fields splits a request body into plain and nested members; skip names are left out.
func fields(inner string, skip ...string) (f, x map[string]string) {
	f, x = map[string]string{}, map[string]string{}
	for _, k := range children(inner) {
		switch {
		case slices.Contains(skip, k.name):
		case k.nested || k.text == "" && strings.Contains(k.outer, "/>"):
			x[k.name] = k.outer
		default:
			f[k.name] = k.text
		}
	}
	return
}

// entKind says how one kind of Ent looks on the wire.
type entKind struct {
	Kind, Elem, Noun string
	Prefix           string
	Miss, MissMsg    string
	Dup, DupMsg      string
	NotDisabled      string // delete needs Enabled false: the message
	StaleMsg         string // the 412 message; "" is the usual one
	Arn              string // ARN resource type
}

var (
	connGroups = &entKind{Kind: "cg", Elem: "ConnectionGroup", Noun: "connection group", Prefix: "cg_", Miss: "EntityNotFound",
		MissMsg: "The specified connection group does not exist.", Dup: "EntityAlreadyExists",
		DupMsg:      "A connection group with the same name already exists in this AWS account.",
		NotDisabled: "You must disable the specified connection group before you can delete it.",
		StaleMsg:    "Your request is missing requirements for this operation. Update your request and try again.", Arn: "connection-group"}
	tenants = &entKind{Kind: "dt", Elem: "DistributionTenant", Noun: "distribution tenant", Prefix: "dt_", Miss: "EntityNotFound",
		MissMsg: "The specified distribution tenant doesn't exist.", Dup: "EntityAlreadyExists",
		DupMsg:      "A distribution tenant with the same name already exists in this AWS account.",
		NotDisabled: "You must disable the distribution tenant before you can delete it.", Arn: "distribution-tenant",
		StaleMsg: "Your request is missing requirements for this operation. Update your request and try again."}
	kvStores = &entKind{Kind: "kvs", Elem: "KeyValueStore", Noun: "KeyValueStore", Miss: "EntityNotFound",
		MissMsg: "The specified KeyValueStore does not exist.", Dup: "EntityAlreadyExists", Arn: "key-value-store"}
	connFuncs = &entKind{Kind: "cf", Elem: "ConnectionFunction", Noun: "connection function", Prefix: "cf_", Miss: "EntityNotFound",
		MissMsg: "The specified connection function does not exist.", Dup: "EntityAlreadyExists",
		DupMsg: "A connection function with the same name already exists in this AWS account.", Arn: "connection-function"}
)

func (k *entKind) missing() error { return core.Errorf(404, k.Miss, "%s", k.MissMsg) }

func (s *Service) ent(c *core.Ctx, k *entKind, id string) *Ent {
	if e := s.st.Ents[id]; e != nil && e.Kind == k.Kind && e.Account == c.Account {
		return e
	}
	return nil
}

func (s *Service) entsOf(c *core.Ctx, k *entKind) (out []*Ent) {
	for _, id := range core.SortedKeys(s.st.Ents) {
		if e := s.st.Ents[id]; e.Kind == k.Kind && e.Account == c.Account {
			out = append(out, e)
		}
	}
	slices.SortStableFunc(out, func(a, b *Ent) int { return a.Created.Compare(b.Created) })
	return
}

// entMatch is ifMatch with the kind's own wording for a stale value.
func entMatch(r *http.Request, e *Ent, k *entKind) error {
	err := ifMatch(r, e.ETag)
	if x, ok := err.(*core.Error); ok && x.Status == 412 && k.StaleMsg != "" {
		x.Msg = k.StaleMsg
	}
	return err
}

func (s *Service) tagsXML(arn string) string {
	if len(s.st.Tags[arn]) == 0 {
		return ""
	}
	var b strings.Builder
	for _, k := range core.SortedKeys(s.st.Tags[arn]) {
		b.WriteString("<Tag>")
		el(&b, "Key", k)
		el(&b, "Value", s.st.Tags[arn][k])
		b.WriteString("</Tag>")
	}
	return "<Tags><Items>" + b.String() + "</Items></Tags>"
}

func (e *Ent) arn(c *core.Ctx, k *entKind) string {
	if k == rtLogs { // a real-time log config is named in its ARN
		return c.GlobalARN("cloudfront", k.Arn+"/"+e.Name)
	}
	return c.GlobalARN("cloudfront", k.Arn+"/"+e.Id)
}

func orDefault(f map[string]string, name, def string) string { return cmp.Or(f[name], def) }

// status says what a read shows: writes answer InProgress, later reads Deployed.
func status(wrote bool) string { return map[bool]string{true: "InProgress", false: "Deployed"}[wrote] }

func (s *Service) newEnt(c *core.Ctx, k *entKind, name string, in string, skip ...string) *Ent {
	f, x := fields(in, skip...)
	now := time.Now()
	id := newID("E")
	if k.Prefix != "" {
		id = k.Prefix + core.RandString(27, alnum)
	} else if k == kvStores {
		id = core.UUID()
	}
	e := &Ent{Id: id, Kind: k.Kind, Account: c.Account, Name: name, ETag: newID("E"), Created: now, Modified: now, F: f, X: x}
	s.st.Ents[id] = e
	return e
}

// ---- connection groups ----

func (s *Service) routingEndpoint(e *Ent) string {
	return "d" + strings.ToLower(core.RandString(12, core.UpperNum)) + "." + edgeBase
}

func (s *Service) cgXML(c *core.Ctx, e *Ent, wrote bool) string {
	var b strings.Builder
	el(&b, "Id", e.Id)
	el(&b, "Name", e.Name)
	el(&b, "Arn", e.arn(c, connGroups))
	el(&b, "CreatedTime", stamp(e.Created))
	el(&b, "LastModifiedTime", stamp(e.Modified))
	b.WriteString(s.tagsXML(e.arn(c, connGroups)))
	el(&b, "Ipv6Enabled", orDefault(e.F, "Ipv6Enabled", "true"))
	el(&b, "RoutingEndpoint", e.F["RoutingEndpoint"])
	if v := e.F["AnycastIpListId"]; v != "" {
		el(&b, "AnycastIpListId", v)
	}
	el(&b, "Status", status(wrote))
	el(&b, "Enabled", orDefault(e.F, "Enabled", "true"))
	el(&b, "IsDefault", orDefault(e.F, "IsDefault", "false"))
	return b.String()
}

func (s *Service) createConnectionGroup(c *core.Ctx, w http.ResponseWriter, r *http.Request) (any, error) {
	var in struct {
		XML  string `xml:",innerxml"`
		Name string
		Tags []tag `xml:"Tags>Items>Tag"`
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	if in.Name == "" {
		return nil, nullMember("name")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.nameTaken(c, connGroups, in.Name) {
		return nil, core.Errorf(409, connGroups.Dup, "%s", connGroups.DupMsg)
	}
	e := s.newEnt(c, connGroups, in.Name, in.XML, "Name", "Tags")
	e.F["RoutingEndpoint"] = s.routingEndpoint(e)
	s.setTags(e.arn(c, connGroups), in.Tags)
	w.Header().Set("ETag", e.ETag)
	return doc{"ConnectionGroup", s.cgXML(c, e, true)}, nil
}

func nullMember(member string) error {
	return core.Errorf(400, "MalformedXML", "1 validation error detected: Value null at '%s' failed to satisfy constraint: Member must not be null", member)
}

func (s *Service) nameTaken(c *core.Ctx, k *entKind, name string) bool {
	return slices.ContainsFunc(s.entsOf(c, k), func(e *Ent) bool { return e.Name == name })
}

func (s *Service) getConnectionGroup(c *core.Ctx, w http.ResponseWriter, r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.ent(c, connGroups, r.PathValue("Identifier"))
	if r.URL.Path == api+"connection-group" { // by routing endpoint
		e = nil
		for _, x := range s.entsOf(c, connGroups) {
			if x.F["RoutingEndpoint"] == r.URL.Query().Get("RoutingEndpoint") {
				e = x
			}
		}
	}
	if e == nil {
		return nil, connGroups.missing()
	}
	w.Header().Set("ETag", e.ETag)
	return doc{"ConnectionGroup", s.cgXML(c, e, false)}, nil
}

func (s *Service) updateConnectionGroup(c *core.Ctx, w http.ResponseWriter, r *http.Request) (any, error) {
	var in struct {
		XML string `xml:",innerxml"`
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.ent(c, connGroups, r.PathValue("Id"))
	if e == nil {
		return nil, connGroups.missing()
	}
	if err := entMatch(r, e, connGroups); err != nil {
		return nil, err
	}
	f, _ := fields(in.XML)
	for k, v := range f {
		e.F[k] = v
	}
	e.ETag, e.Modified = newID("E"), time.Now()
	w.Header().Set("ETag", e.ETag)
	return doc{"ConnectionGroup", s.cgXML(c, e, true)}, nil
}

func (s *Service) deleteConnectionGroup(c *core.Ctx, w http.ResponseWriter, r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.ent(c, connGroups, r.PathValue("Id"))
	if e == nil {
		return nil, connGroups.missing()
	}
	if err := entMatch(r, e, connGroups); err != nil {
		return nil, err
	}
	if e.F["Enabled"] != "false" {
		return nil, core.Errorf(409, "ResourceNotDisabled", "%s", connGroups.NotDisabled)
	}
	for _, t := range s.entsOf(c, tenants) {
		if t.F["ConnectionGroupId"] == e.Id {
			return nil, core.Errorf(409, "CannotDeleteEntityWhileInUse", "The specified connection group is in use by a distribution tenant.")
		}
	}
	delete(s.st.Ents, e.Id)
	return nil, nil
}

// pageOf pages the summaries of a list that returns NextMarker; the marker is an id.
func pageOf(r *http.Request, ids []string, items []string) (from, to int, next string, err error) {
	var body struct {
		Marker   string
		MaxItems *int
	}
	_ = decodeOptional(r, &body)
	q := r.URL.Query()
	n, m := 100, cmp.Or(body.Marker, q.Get("Marker"))
	if body.MaxItems != nil {
		n = *body.MaxItems
	}
	if v := q.Get("MaxItems"); v != "" {
		var e error
		if n, e = strconv.Atoi(v); e != nil {
			return 0, 0, "", invalid("MaxItems must be a non-zero positive integer.")
		}
	}
	if n <= 0 {
		return 0, 0, "", invalid("MaxItems must be a non-zero positive integer.")
	}
	if m != "" {
		i := slices.Index(ids, m)
		if i < 0 {
			return 0, 0, "", invalid("The marker is not valid.")
		}
		from = i + 1
	}
	to = min(from+n, len(items))
	if to < len(items) {
		next = ids[to-1]
	}
	return
}

func (s *Service) listConnectionGroups(c *core.Ctx, w http.ResponseWriter, r *http.Request) (any, error) {
	var in struct {
		Anycast string `xml:"AssociationFilter>AnycastIpListId"`
	}
	_ = decodeOptional(r, &in)
	s.mu.Lock()
	defer s.mu.Unlock()
	var ids, items []string
	for _, e := range s.entsOf(c, connGroups) {
		if in.Anycast != "" && e.F["AnycastIpListId"] != in.Anycast {
			continue
		}
		ids = append(ids, e.Id)
		var b strings.Builder
		el(&b, "Id", e.Id)
		el(&b, "Name", e.Name)
		el(&b, "Arn", e.arn(c, connGroups))
		el(&b, "RoutingEndpoint", e.F["RoutingEndpoint"])
		el(&b, "CreatedTime", stamp(e.Created))
		el(&b, "LastModifiedTime", stamp(e.Modified))
		el(&b, "ETag", e.ETag)
		if v := e.F["AnycastIpListId"]; v != "" {
			el(&b, "AnycastIpListId", v)
		}
		el(&b, "Enabled", orDefault(e.F, "Enabled", "true"))
		el(&b, "Status", "Deployed")
		el(&b, "IsDefault", orDefault(e.F, "IsDefault", "false"))
		items = append(items, "<ConnectionGroupSummary>"+b.String()+"</ConnectionGroupSummary>")
	}
	from, to, next, err := pageOf(r, ids, items)
	if err != nil {
		return nil, err
	}
	var b strings.Builder
	if next != "" {
		el(&b, "NextMarker", next)
	}
	b.WriteString("<ConnectionGroups>" + strings.Join(items[from:to], "") + "</ConnectionGroups>")
	return doc{"ListConnectionGroupsResult", b.String()}, nil
}

// ---- distribution tenants ----

var tenantMembers = []string{"Customizations", "Parameters"}

func (s *Service) tenantXML(c *core.Ctx, e *Ent, wrote, summary bool) string {
	var b strings.Builder
	el(&b, "Id", e.Id)
	el(&b, "DistributionId", e.F["DistributionId"])
	el(&b, "Name", e.Name)
	el(&b, "Arn", e.arn(c, tenants))
	b.WriteString(e.X["Domains"])
	if !summary {
		b.WriteString(s.tagsXML(e.arn(c, tenants)))
	}
	b.WriteString(e.X["Customizations"])
	if !summary {
		b.WriteString(e.X["Parameters"])
	}
	el(&b, "ConnectionGroupId", e.F["ConnectionGroupId"])
	el(&b, "CreatedTime", stamp(e.Created))
	el(&b, "LastModifiedTime", stamp(e.Modified))
	if summary {
		el(&b, "ETag", e.ETag)
	}
	el(&b, "Enabled", orDefault(e.F, "Enabled", "true"))
	el(&b, "Status", status(wrote))
	return b.String()
}

// domainsOf lists the domains of a tenant's Domains element, and gives them each a status.
func domainsOf(x string, state string) (domains []string, out string) {
	for _, k := range children(strings.TrimSuffix(strings.TrimPrefix(x, "<Domains>"), "</Domains>")) {
		for _, d := range children(strings.TrimSuffix(strings.TrimPrefix(k.outer, "<member>"), "</member>")) {
			if d.name == "Domain" {
				domains = append(domains, d.text)
				out += "<member><Domain>" + d.text + "</Domain><Status>" + state + "</Status></member>"
			}
		}
	}
	return domains, "<Domains>" + out + "</Domains>"
}

var tenantID = regexp.MustCompile(`^dt_[A-Za-z0-9]+$`)

// defaultGroup is the connection group tenants join when they name none.
func (s *Service) defaultGroup(c *core.Ctx) *Ent {
	for _, e := range s.entsOf(c, connGroups) {
		if e.F["IsDefault"] == "true" {
			return e
		}
	}
	e := s.newEnt(c, connGroups, "default", "")
	e.F["IsDefault"], e.F["Enabled"], e.F["RoutingEndpoint"] = "true", "true", s.routingEndpoint(e)
	return e
}

func (s *Service) multiTenant(d *Distribution) bool {
	var cfg struct {
		Mode string `xml:"ConnectionMode"`
	}
	return parse(d.Config, &cfg) == nil && cfg.Mode == "tenant-only"
}

func (s *Service) enabled(d *Distribution) bool {
	var cfg struct {
		On string `xml:"Enabled"`
	}
	return parse(d.Config, &cfg) != nil || cfg.On != "false"
}

func (s *Service) createTenant(c *core.Ctx, w http.ResponseWriter, r *http.Request) (any, error) {
	var in struct {
		XML            string `xml:",innerxml"`
		DistributionId string
		Name           string
		Group          string                  `xml:"ConnectionGroupId"`
		Domains        []string                `xml:"Domains>member>Domain"`
		Tags           []tag                   `xml:"Tags>Items>Tag"`
		Params         []struct{ Name string } `xml:"Parameters>member"`
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	switch {
	case in.DistributionId == "":
		return nil, nullMember("distributionId")
	case in.Name == "":
		return nil, nullMember("name")
	case len(in.Domains) == 0:
		return nil, nullMember("domains")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.st.Distributions[in.DistributionId]
	switch {
	case d == nil || d.Account != c.Account:
		return nil, core.Errorf(404, "EntityNotFound", "The specified distribution does not exist.")
	case !s.multiTenant(d):
		return nil, core.Errorf(409, "InvalidAssociation", "The specified distribution is not a multi-tenant distribution.")
	case !s.enabled(d):
		return nil, core.Errorf(409, "InvalidAssociation", "The specified multi-tenant distribution is disabled.")
	case s.nameTaken(c, tenants, in.Name):
		return nil, core.Errorf(409, tenants.Dup, "%s", tenants.DupMsg)
	}
	for _, def := range readTenantDoc(d.Config).Params {
		if def.Required == "true" && def.Default == "" && !slices.ContainsFunc(in.Params, func(g struct{ Name string }) bool { return g.Name == def.Name }) {
			return nil, invalid("A parameter referenced in the multi-tenant distribution configuration is missing. Specify the parameter and try again.")
		}
	}
	if acl := aclOf(in.XML); acl != "" && !s.webACLExists(c, acl) {
		return nil, errBadACL()
	}
	if in.Group != "" && s.ent(c, connGroups, in.Group) == nil {
		return nil, core.Errorf(404, "EntityNotFound", "The specified connection group does not exist.")
	}
	for _, o := range s.entsOf(c, tenants) {
		doms, _ := domainsOf(o.X["Domains"], "")
		for _, dm := range in.Domains {
			if slices.Contains(doms, dm) {
				return nil, core.Errorf(409, "CNAMEAlreadyExists", "One or more of the CNAMEs you provided are already associated with a different resource.")
			}
		}
	}
	e := s.newEnt(c, tenants, in.Name, in.XML, "Name", "Tags", "Domains", "ManagedCertificateRequest")
	_, e.X["Domains"] = domainsOf("<Domains>"+childXML(in.XML, "Domains")+"</Domains>", "inactive")
	e.F["ConnectionGroupId"] = cmp.Or(in.Group, s.defaultGroup(c).Id)
	s.setTags(e.arn(c, tenants), in.Tags)
	w.Header().Set("ETag", e.ETag)
	return doc{"DistributionTenant", s.tenantXML(c, e, true, false)}, nil
}

// childXML is the inner XML of a direct child of an inner XML document.
func childXML(inner, name string) string {
	for _, k := range children(inner) {
		if k.name == name {
			return strings.TrimSuffix(k.outer[strings.Index(k.outer, ">")+1:], "</"+name+">")
		}
	}
	return ""
}

func (s *Service) tenantByRef(c *core.Ctx, r *http.Request, name string) (*Ent, error) {
	id := r.PathValue(name)
	if !tenantID.MatchString(id) {
		return nil, core.Errorf(400, "InvalidArgument", "Id format is invalid")
	}
	e := s.ent(c, tenants, id)
	if e == nil {
		return nil, tenants.missing()
	}
	return e, nil
}

func (s *Service) getTenant(c *core.Ctx, w http.ResponseWriter, r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var e *Ent
	if d := r.URL.Query().Get("domain"); r.URL.Path == api+"distribution-tenant" {
		for _, t := range s.entsOf(c, tenants) {
			if doms, _ := domainsOf(t.X["Domains"], ""); slices.Contains(doms, d) {
				e = t
			}
		}
		if e == nil {
			return nil, tenants.missing()
		}
	} else if e = s.ent(c, tenants, r.PathValue("Identifier")); e == nil {
		return nil, tenants.missing()
	}
	w.Header().Set("ETag", e.ETag)
	return doc{"DistributionTenant", s.tenantXML(c, e, false, false)}, nil
}

func (s *Service) updateTenant(c *core.Ctx, w http.ResponseWriter, r *http.Request) (any, error) {
	var in struct {
		XML string `xml:",innerxml"`
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	e, err := s.tenantByRef(c, r, "Id")
	if err != nil {
		return nil, err
	}
	if err := entMatch(r, e, tenants); err != nil {
		return nil, err
	}
	if acl := aclOf(in.XML); acl != "" && !s.webACLExists(c, acl) {
		return nil, errBadACL()
	}
	f, x := fields(in.XML, "Domains", "ManagedCertificateRequest")
	for k, v := range f {
		e.F[k] = v
	}
	for k, v := range x {
		e.X[k] = v
	}
	if dom := childXML(in.XML, "Domains"); dom != "" {
		state := "inactive"
		doms, _ := domainsOf(e.X["Domains"], "")
		if len(doms) > 0 {
			state = "inactive"
		}
		_, e.X["Domains"] = domainsOf("<Domains>"+dom+"</Domains>", state)
	}
	e.ETag, e.Modified = newID("E"), time.Now()
	w.Header().Set("ETag", e.ETag)
	return doc{"DistributionTenant", s.tenantXML(c, e, true, false)}, nil
}

func (s *Service) deleteTenant(c *core.Ctx, w http.ResponseWriter, r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, err := s.tenantByRef(c, r, "Id")
	if err != nil {
		return nil, err
	}
	if err := entMatch(r, e, tenants); err != nil {
		return nil, err
	}
	if e.F["Enabled"] != "false" {
		return nil, core.Errorf(409, "ResourceNotDisabled", "%s", tenants.NotDisabled)
	}
	delete(s.st.Ents, e.Id)
	return nil, nil
}

func (s *Service) listTenants(c *core.Ctx, w http.ResponseWriter, r *http.Request) (any, error) {
	var in struct {
		Dist  string `xml:"AssociationFilter>DistributionId"`
		Group string `xml:"AssociationFilter>ConnectionGroupId"`
		ACL   string `xml:"WebACLArn"`
		Cert  string `xml:"CertificateArn"`
	}
	_ = decodeOptional(r, &in)
	byCustomization := strings.HasSuffix(r.URL.Path, "by-customization")
	switch {
	case byCustomization && (in.ACL == "") == (in.Cert == ""):
		return nil, invalid("Exactly one customization filter must be set.")
	case !byCustomization && in.Dist != "" && in.Group != "":
		return nil, invalid("Exactly one association filter must be set.")
	case !byCustomization && in.Dist == "" && in.Group == "" && len(core.Body(r)) > 0 && strings.Contains(string(core.Body(r)), "AssociationFilter"):
		return nil, invalid("Exactly one association filter must be set.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var ids, items []string
	for _, e := range s.entsOf(c, tenants) {
		switch {
		case in.Dist != "" && e.F["DistributionId"] != in.Dist,
			in.Group != "" && e.F["ConnectionGroupId"] != in.Group,
			in.ACL != "" && !strings.Contains(e.X["Customizations"], in.ACL),
			in.Cert != "" && !strings.Contains(e.X["Customizations"], in.Cert):
			continue
		}
		ids = append(ids, e.Id)
		items = append(items, "<DistributionTenantSummary>"+s.tenantXML(c, e, false, true)+"</DistributionTenantSummary>")
	}
	from, to, next, err := pageOf(r, ids, items)
	if err != nil {
		return nil, err
	}
	var b strings.Builder
	if next != "" {
		el(&b, "NextMarker", next)
	}
	b.WriteString("<DistributionTenantList>" + strings.Join(items[from:to], "") + "</DistributionTenantList>")
	return doc{"ListDistributionTenantsResult", b.String()}, nil
}

// tenantACL sets or clears the web ACL of a tenant (a WebAcl customization).
func (s *Service) tenantACL(c *core.Ctx, w http.ResponseWriter, r *http.Request) (any, error) {
	var in struct {
		ACL string `xml:"WebACLArn"`
	}
	assoc := c.Op == "AssociateDistributionTenantWebACL"
	if assoc {
		if err := decode(r, &in); err != nil {
			return nil, err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	e, err := s.tenantByRef(c, r, "Id")
	if err != nil {
		return nil, err
	}
	if h := r.Header.Get("If-Match"); h != "" || !assoc {
		if err := entMatch(r, e, tenants); err != nil {
			return nil, err
		}
	}
	var b strings.Builder
	el(&b, "Id", e.Id)
	if assoc {
		if !s.webACLExists(c, in.ACL) {
			return nil, errBadACL()
		}
		e.X["Customizations"] = withACL(e.X["Customizations"], "<WebAcl><Action>override</Action><Arn>"+in.ACL+"</Arn></WebAcl>")
		el(&b, "WebACLArn", in.ACL)
	} else {
		e.X["Customizations"] = withACL(e.X["Customizations"], "")
	}
	e.ETag, e.Modified = newID("E"), time.Now()
	w.Header().Set("ETag", e.ETag)
	return doc{map[bool]string{true: "AssociateDistributionTenantWebACLResult", false: "DisassociateDistributionTenantWebACLResult"}[assoc], b.String()}, nil
}

// aclOf is the web ACL a Customizations element names.
func aclOf(inner string) string {
	var c struct {
		Arn string `xml:"Customizations>WebAcl>Arn"`
	}
	_ = parse(inner, &c)
	return c.Arn
}

var aclRE = regexp.MustCompile(`(?s)<WebAcl>.*?</WebAcl>`)

// withACL replaces the WebAcl member of a Customizations element ("" removes it).
func withACL(cust, acl string) string {
	if cust == "" {
		cust = "<Customizations></Customizations>"
	}
	if aclRE.MatchString(cust) {
		cust = aclRE.ReplaceAllLiteralString(cust, acl)
	} else {
		cust = strings.Replace(cust, "</Customizations>", acl+"</Customizations>", 1)
	}
	if cust == "<Customizations></Customizations>" || cust == "<Customizations/>" {
		return ""
	}
	return cust
}

// ---- invalidations of a tenant ----

func (s *Service) createTenantInvalidation(c *core.Ctx, w http.ResponseWriter, r *http.Request) (any, error) {
	var in invBatch
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	e, err := s.tenantByRef(c, r, "Id")
	if err != nil {
		return nil, err
	}
	if err := in.check(); err != nil {
		if x, ok := err.(*core.Error); ok && x.Code == "TooManyInvalidationsInProgress" {
			err = core.Errorf(413, "BatchTooLarge", "Your request contains too many invalidation paths.")
		}
		return nil, err
	}
	in.dedupe()
	if i := slices.IndexFunc(e.Invs, func(x *Invalidation) bool { return x.CallerRef == in.CallerRef && x.Batch != in.Raw }); i >= 0 {
		return nil, invalid("Your request contains a caller reference that was used for a previous invalidation batch for the same distribution.")
	}
	i := slices.IndexFunc(e.Invs, func(x *Invalidation) bool { return x.CallerRef == in.CallerRef })
	if i < 0 {
		e.Invs = append(e.Invs, &Invalidation{Id: "I" + core.RandString(25, core.UpperNum), Created: time.Now(), CallerRef: in.CallerRef, Batch: in.Raw})
		i = len(e.Invs) - 1
	}
	w.Header().Set("Location", s.where(r)+api+"distribution-tenant/"+e.Id+"/invalidation/"+e.Invs[i].Id)
	return doc{"Invalidation", e.Invs[i].xml("InProgress")}, nil
}

func (s *Service) getTenantInvalidation(c *core.Ctx, w http.ResponseWriter, r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := r.PathValue("DistributionTenantId")
	if !tenantID.MatchString(id) {
		return nil, core.Errorf(404, "EntityNotFound", "DistributionTenantId format is invalid")
	}
	e := s.ent(c, tenants, id)
	if e == nil {
		return nil, tenants.missing()
	}
	for _, inv := range e.Invs {
		if inv.Id == r.PathValue("Id") {
			return doc{"Invalidation", inv.xml("Completed")}, nil
		}
	}
	return nil, core.Errorf(404, "EntityNotFound", "The specified invalidation does not exist.")
}

func (s *Service) listTenantInvalidations(c *core.Ctx, w http.ResponseWriter, r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, err := s.tenantByRef(c, r, "Id")
	if err != nil {
		return nil, err
	}
	var items, ids []string
	for _, inv := range slices.Backward(e.Invs) {
		ids = append(ids, inv.Id)
		var b strings.Builder
		el(&b, "Id", inv.Id)
		el(&b, "CreateTime", stamp(inv.Created))
		el(&b, "Status", "Completed")
		items = append(items, "<InvalidationSummary>"+b.String()+"</InvalidationSummary>")
	}
	out, err := list(r, items, page{ids: ids, noun: "Invalidation"})
	return doc{"InvalidationList", out}, err
}

// ---- key value stores ----

func (s *Service) kvsXML(c *core.Ctx, e *Ent, status string) string {
	var b strings.Builder
	el(&b, "Name", e.Name)
	el(&b, "Id", e.Id)
	el(&b, "Comment", e.F["Comment"])
	el(&b, "ARN", e.arn(c, kvStores))
	el(&b, "Status", status)
	el(&b, "LastModifiedTime", stamp(e.Modified))
	return b.String()
}

func (s *Service) kvs(c *core.Ctx, w http.ResponseWriter, r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	byName := func(name string) *Ent {
		for _, e := range s.entsOf(c, kvStores) {
			if e.Name == name {
				return e
			}
		}
		return nil
	}
	switch c.Op {
	case "CreateKeyValueStore":
		var in struct {
			XML  string `xml:",innerxml"`
			Name string
			Tags []tag `xml:"Tags>Items>Tag"`
		}
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		if in.Name == "" {
			return nil, nullMember("name")
		}
		if byName(in.Name) != nil {
			return nil, core.Errorf(409, kvStores.Dup, "")
		}
		e := s.newEnt(c, kvStores, in.Name, in.XML, "Name", "Tags", "ImportSource")
		s.setTags(e.arn(c, kvStores), in.Tags)
		w.Header().Set("ETag", e.ETag)
		w.Header().Set("Location", s.where(r)+api+"key-value-store/"+e.ARNOf(c))
		return doc{"KeyValueStore", s.kvsXML(c, e, "PROVISIONING")}, nil
	case "ListKeyValueStores":
		var ids, items []string
		for _, e := range s.entsOf(c, kvStores) {
			ids = append(ids, e.Id)
			items = append(items, "<KeyValueStore>"+s.kvsXML(c, e, "READY")+"</KeyValueStore>")
		}
		from, to, next, err := pageOf(r, ids, items)
		if err != nil {
			return nil, err
		}
		var b strings.Builder
		if next != "" {
			el(&b, "NextMarker", next)
		}
		el(&b, "MaxItems", 100)
		el(&b, "Quantity", to-from)
		b.WriteString("<Items>" + strings.Join(items[from:to], "") + "</Items>")
		return doc{"KeyValueStoreList", b.String()}, nil
	}
	e := byName(r.PathValue("Name"))
	if e == nil {
		return nil, kvStores.missing()
	}
	switch c.Op {
	case "UpdateKeyValueStore":
		var in struct{ Comment *string }
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		if err := entMatch(r, e, kvStores); err != nil {
			return nil, err
		}
		if in.Comment == nil {
			return nil, nullMember("comment")
		}
		e.F["Comment"], e.ETag, e.Modified = *in.Comment, newID("E"), time.Now()
	case "DeleteKeyValueStore":
		if err := entMatch(r, e, kvStores); err != nil {
			return nil, err
		}
		for _, f := range s.st.Functions {
			if f.Account == c.Account && strings.Contains(f.Dev.Config, e.ARNOf(c)) {
				return nil, core.Errorf(409, "CannotDeleteEntityWhileInUse", "The key value store is in use by a function.")
			}
		}
		delete(s.st.Ents, e.Id)
		return nil, nil
	}
	w.Header().Set("ETag", e.ETag)
	return doc{"KeyValueStore", s.kvsXML(c, e, "READY")}, nil
}

func (e *Ent) ARNOf(c *core.Ctx) string { return e.arn(c, kvStores) }

// ---- connection functions ----

func (s *Service) cfXML(c *core.Ctx, e *Ent, stage string) string {
	var b strings.Builder
	el(&b, "Name", e.Name)
	el(&b, "Id", e.Id)
	b.WriteString(e.X["ConnectionFunctionConfig"])
	el(&b, "ConnectionFunctionArn", e.arn(c, connFuncs))
	el(&b, "Status", map[string]string{"LIVE": "UNASSOCIATED", "DEVELOPMENT": "UNPUBLISHED"}[stage])
	el(&b, "Stage", stage)
	el(&b, "CreatedTime", stamp(e.Created))
	el(&b, "LastModifiedTime", stamp(e.Modified))
	return b.String()
}

func (s *Service) connFunctions(c *core.Ctx, w http.ResponseWriter, r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	stageOf := func(e *Ent) string { return map[bool]string{true: "LIVE", false: "DEVELOPMENT"}[e.Live] }
	// ref finds a function by id or name
	ref := func(id string) *Ent {
		for _, e := range s.entsOf(c, connFuncs) {
			if e.Id == id || e.Name == id {
				return e
			}
		}
		return nil
	}
	if st := r.URL.Query().Get("Stage"); st != "" && st != "LIVE" && st != "DEVELOPMENT" {
		return nil, core.Errorf(400, "MalformedXML", "1 validation error detected: Value '%s' at 'stage' failed to satisfy constraint: Member must satisfy enum value set: [DEVELOPMENT, LIVE]", st)
	}
	switch c.Op {
	case "CreateConnectionFunction":
		var in struct {
			XML  string `xml:",innerxml"`
			Name string
			Code string `xml:"ConnectionFunctionCode"`
			Tags []tag  `xml:"Tags>Items>Tag"`
		}
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		switch {
		case in.Name == "":
			return nil, nullMember("name")
		case !strings.Contains(in.XML, "<ConnectionFunctionConfig"):
			return nil, nullMember("connectionFunctionConfig")
		case in.Code == "":
			return nil, nullMember("connectionFunctionCode")
		}
		if ref(in.Name) != nil {
			return nil, core.Errorf(409, connFuncs.Dup, "%s", connFuncs.DupMsg)
		}
		e := s.newEnt(c, connFuncs, in.Name, in.XML, "Name", "Tags", "ConnectionFunctionCode")
		e.Code = in.Code
		if raw, err := base64.StdEncoding.DecodeString(in.Code); err == nil {
			e.Code = string(raw)
		}
		s.setTags(e.arn(c, connFuncs), in.Tags)
		w.Header().Set("ETag", e.ETag)
		w.Header().Set("Location", s.where(r)+api+"connection-function/"+e.arn(c, connFuncs))
		return doc{"ConnectionFunctionSummary", s.cfXML(c, e, "DEVELOPMENT")}, nil
	case "ListConnectionFunctions":
		var in struct{ Stage string }
		_ = decodeOptional(r, &in)
		if in.Stage != "" && in.Stage != "LIVE" && in.Stage != "DEVELOPMENT" {
			return nil, core.Errorf(400, "MalformedXML", "1 validation error detected: Value '%s' at 'stage' failed to satisfy constraint: Member must satisfy enum value set: [DEVELOPMENT, LIVE]", in.Stage)
		}
		var ids, items []string
		for _, e := range s.entsOf(c, connFuncs) {
			if in.Stage != "" && stageOf(e) != in.Stage && !(in.Stage == "DEVELOPMENT") {
				continue
			}
			ids = append(ids, e.Id)
			items = append(items, "<ConnectionFunctionSummary>"+s.cfXML(c, e, stageOf(e))+"</ConnectionFunctionSummary>")
		}
		from, to, next, err := pageOf(r, ids, items)
		if err != nil {
			return nil, err
		}
		var b strings.Builder
		if next != "" {
			el(&b, "NextMarker", next)
		}
		b.WriteString("<ConnectionFunctions>" + strings.Join(items[from:to], "") + "</ConnectionFunctions>")
		return doc{"ListConnectionFunctionsResult", b.String()}, nil
	}
	e := ref(cmp.Or(r.PathValue("Identifier"), r.PathValue("Id")))
	if e == nil {
		return nil, connFuncs.missing()
	}
	switch c.Op {
	case "GetConnectionFunction":
		w.Header().Set("ETag", e.ETag)
		w.Header().Set("Content-Type", "application/octet-stream")
		return []byte(e.Code), nil
	case "DescribeConnectionFunction":
		w.Header().Set("ETag", e.ETag)
		return doc{"ConnectionFunctionSummary", s.cfXML(c, e, stageOf(e))}, nil
	case "UpdateConnectionFunction":
		var in struct {
			XML  string `xml:",innerxml"`
			Code string `xml:"ConnectionFunctionCode"`
		}
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		if err := entMatch(r, e, connFuncs); err != nil {
			return nil, err
		}
		_, x := fields(in.XML, "ConnectionFunctionCode")
		if v := x["ConnectionFunctionConfig"]; v != "" {
			e.X["ConnectionFunctionConfig"] = v
		}
		if in.Code != "" {
			e.Code = in.Code
			if raw, err := base64.StdEncoding.DecodeString(in.Code); err == nil {
				e.Code = string(raw)
			}
		}
		e.Live, e.ETag, e.Modified = false, newID("E"), time.Now()
		w.Header().Set("ETag", e.ETag)
		return doc{"ConnectionFunctionSummary", s.cfXML(c, e, "DEVELOPMENT")}, nil
	case "PublishConnectionFunction":
		if err := entMatch(r, e, connFuncs); err != nil {
			return nil, err
		}
		e.Live, e.ETag, e.Modified = true, newID("E"), time.Now()
		return doc{"ConnectionFunctionSummary", s.cfXML(c, e, "LIVE")}, nil
	}
	// DeleteConnectionFunction
	if err := entMatch(r, e, connFuncs); err != nil {
		return nil, err
	}
	delete(s.st.Ents, e.Id)
	return nil, nil
}

// ---- anycast IP lists ----
// Real accounts have no quota for these, so a create is refused after its input is checked.

func (s *Service) anycast(c *core.Ctx, w http.ResponseWriter, r *http.Request) (any, error) {
	switch c.Op {
	case "CreateAnycastIpList":
		var in struct {
			Name    string
			IpCount *int
		}
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		switch {
		case in.Name == "":
			return nil, nullMember("name")
		case in.IpCount == nil:
			return nil, nullMember("ipCount")
		case *in.IpCount != 3 && *in.IpCount != 21:
			return nil, invalid("The parameter Quantity Invalid quantity provided. The quantity of IPs in an AnycastIpList should be either 3 or 21.")
		}
		return nil, core.Errorf(400, "EntityLimitExceeded", "To request a limit increase for your Anycast static IP list, contact AWS Support: https://us-east-1.console.aws.amazon.com/servicequotas/home/services/cloudfront/quotas/L-6A19EDFD")
	case "ListAnycastIpLists":
		if m := r.URL.Query().Get("Marker"); m != "" {
			return nil, invalid("The marker is not valid.")
		}
		return doc{"AnycastIpListCollection", "<Marker></Marker><MaxItems>100</MaxItems><IsTruncated>false</IsTruncated><Quantity>0</Quantity><Items></Items>"}, nil
	}
	return nil, invalid("Id format is invalid")
}

// webACL reports whether the account has a CLOUDFRONT-scope web ACL with this ARN, asking the WAF service.
func (s *Service) webACLExists(c *core.Ctx, arn string) bool {
	_, _, account, res, ok := core.ParseARN(arn)
	parts := strings.Split(res, "/")
	if !ok || account != c.Account || len(parts) != 4 || parts[0] != "global" || parts[1] != "webacl" {
		return false
	}
	body, _ := json.Marshal(map[string]string{"Name": parts[2], "Id": parts[3], "Scope": "CLOUDFRONT"})
	h := http.Header{"X-Amz-Target": {"AWSWAF_20190729.GetWebACL"}, "Content-Type": {"application/x-amz-json-1.1"}}
	status, _, _ := s.hub.Do(c.Account, c.Region, "wafv2", http.MethodPost, "/", h, body)
	return status == http.StatusOK
}

var errBadACL = func() error {
	return invalid("The specified web ACL isn't valid. Specify a web ACL that was previously validated and try again.")
}
