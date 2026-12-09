package cloudfront

import (
	"cmp"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// The smaller operations: aliases, copies, web ACL association, VPC origins, resource
// policies, and the legacy streaming distributions (which this emulator does not keep).

var notFoundDist = func() error {
	return core.Errorf(404, "NoSuchDistribution", "The specified distribution does not exist.")
}

func (s *Service) associateAlias(c *core.Ctx, w http.ResponseWriter, r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := r.PathValue("TargetDistributionId")
	if d := s.st.Distributions[id]; d == nil || d.Account != c.Account {
		return nil, notFoundDist()
	}
	// An alias is moved only from a distribution the caller owns that has a verified domain; none is.
	return nil, invalid("The parameter Alias contains one or more parameters that are not valid.")
}

func (s *Service) listConflictingAliases(c *core.Ctx, w http.ResponseWriter, r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if d := s.st.Distributions[r.URL.Query().Get("DistributionId")]; d == nil || d.Account != c.Account {
		return nil, notFoundDist()
	}
	return doc{"ConflictingAliasesList", "<MaxItems>100</MaxItems><Quantity>0</Quantity>"}, nil
}

var callerRefRE = regexp.MustCompile(`<CallerReference>[^<]*</CallerReference>`)

func (s *Service) copyDistribution(c *core.Ctx, w http.ResponseWriter, r *http.Request) (any, error) {
	var in struct {
		CallerRef string `xml:"CallerReference"`
		Enabled   *bool
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	src := s.st.Distributions[r.PathValue("PrimaryDistributionId")]
	if src == nil || src.Account != c.Account {
		return nil, notFoundDist()
	}
	if err := ifMatch(r, src.ETag); err != nil {
		return nil, err
	}
	if in.CallerRef == "" {
		return nil, nullMember("callerReference")
	}
	cfg := callerRefRE.ReplaceAllLiteralString(src.Config, "<CallerReference>"+in.CallerRef+"</CallerReference>")
	cfg = aliasesRE.ReplaceAllLiteralString(cfg, "<Aliases><Quantity>0</Quantity></Aliases>")
	if in.Enabled != nil {
		cfg = setTop(cfg, "Enabled", strconv.FormatBool(*in.Enabled))
	}
	if r.Header.Get("Staging") == "true" {
		cfg = strings.Replace(cfg, "<Staging>false</Staging>", "<Staging>true</Staging>", 1)
	}
	if _, err := s.check(c, cfg, ""); err != nil {
		return nil, err
	}
	d := &Distribution{Id: newID("E"), Account: c.Account, ETag: newID("E"), Config: cfg, Modified: time.Now()}
	d.ARN = c.GlobalARN("cloudfront", "distribution/"+d.Id)
	s.st.Distributions[d.Id] = d
	w.Header().Set("Location", s.where(r)+api+"distribution/"+d.Id)
	w.Header().Set("ETag", d.ETag)
	return doc{"Distribution", d.xml("InProgress", s.edgeHost(d))}, nil
}

var (
	aliasesRE = regexp.MustCompile(`(?s)<Aliases>.*?</Aliases>`)
)

// associateACL: a web ACL is valid only if WAF has it, and the emulator's WAF is not
// consulted, so every ARN is refused as AWS refuses an unknown one. Disassociating clears it.
func (s *Service) distACL(c *core.Ctx, w http.ResponseWriter, r *http.Request) (any, error) {
	assoc := c.Op == "AssociateDistributionWebACL"
	var in struct {
		ACL string `xml:"WebACLArn"`
	}
	if assoc {
		if err := decode(r, &in); err != nil {
			return nil, err
		}
	}
	acl := in.ACL
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.st.Distributions[r.PathValue("Id")]
	if d == nil || d.Account != c.Account {
		if h := r.Header.Get("If-Match"); !assoc && !etagFormat.MatchString(h) {
			return nil, ifMatch(r, "-")
		}
		return nil, core.Errorf(404, "EntityNotFound", "The specified distribution does not exist.")
	}
	if !assoc || r.Header.Get("If-Match") != "" {
		err := ifMatch(r, d.ETag)
		if x, ok := err.(*core.Error); ok && x.Status == 412 {
			x.Msg = "Your request is missing requirements for this operation. Update your request and try again."
		}
		if err != nil {
			return nil, err
		}
	}
	var out strings.Builder
	el(&out, "Id", d.Id)
	if assoc {
		if !s.webACLExists(c, acl) {
			return nil, errBadACL()
		}
		d.Config = webACLRE.ReplaceAllLiteralString(d.Config, "<WebACLId>"+acl+"</WebACLId>")
		d.ETag, d.Modified = newID("E"), time.Now()
		w.Header().Set("ETag", d.ETag)
		el(&out, "WebACLArn", acl)
		return doc{"AssociateDistributionWebACLResult", out.String()}, nil
	}
	d.Config = webACLRE.ReplaceAllLiteralString(d.Config, "<WebACLId></WebACLId>")
	d.ETag, d.Modified = newID("E"), time.Now()
	w.Header().Set("ETag", d.ETag)
	return doc{"DisassociateDistributionWebACLResult", out.String()}, nil
}

var webACLRE = regexp.MustCompile(`<WebACLId>[^<]*</WebACLId>`)

// ---- VPC origins ----

var elbARN = regexp.MustCompile(`^arn:aws[a-z-]*:(elasticloadbalancing|ec2):([a-z0-9-]+):([0-9]{12}):.+`)

func (s *Service) vpcXML(c *core.Ctx, e *Ent, status string) string {
	var b strings.Builder
	el(&b, "Id", e.Id)
	el(&b, "Arn", c.GlobalARN("cloudfront", "vpcorigin/"+e.Id))
	el(&b, "AccountId", e.Account)
	el(&b, "Status", status)
	el(&b, "CreatedTime", stamp(e.Created))
	el(&b, "LastModifiedTime", stamp(e.Modified))
	b.WriteString("<VpcOriginEndpointConfig>" + e.X["VpcOriginEndpointConfig"] + "</VpcOriginEndpointConfig>")
	return b.String()
}

func (s *Service) vpcOrigins(c *core.Ctx, w http.ResponseWriter, r *http.Request) (any, error) {
	badID := func() error { return invalid("Id format is invalid") }
	s.mu.Lock()
	defer s.mu.Unlock()
	find := func() *Ent {
		if e := s.st.Ents[r.PathValue("Id")]; e != nil && e.Kind == "vo" && e.Account == c.Account {
			return e
		}
		return nil
	}
	switch c.Op {
	case "ListVpcOrigins":
		var b strings.Builder
		var items strings.Builder
		n := 0
		for _, e := range s.vpcsOf(c) {
			var f strings.Builder
			el(&f, "Id", e.Id)
			el(&f, "Name", e.Name)
			el(&f, "Status", "Deployed")
			el(&f, "CreatedTime", stamp(e.Created))
			el(&f, "LastModifiedTime", stamp(e.Modified))
			el(&f, "Arn", c.GlobalARN("cloudfront", "vpcorigin/"+e.Id))
			el(&f, "AccountId", e.Account)
			el(&f, "OriginEndpointArn", e.F["Arn"])
			items.WriteString("<VpcOriginSummary>" + f.String() + "</VpcOriginSummary>")
			n++
		}
		el(&b, "Marker", r.URL.Query().Get("Marker"))
		el(&b, "MaxItems", 100)
		el(&b, "IsTruncated", false)
		el(&b, "Quantity", n)
		if n > 0 {
			b.WriteString("<Items>" + items.String() + "</Items>")
		}
		return doc{"VpcOriginList", b.String()}, nil
	case "CreateVpcOrigin", "UpdateVpcOrigin":
		var in struct {
			Raw struct {
				XML string `xml:",innerxml"`
			} `xml:"VpcOriginEndpointConfig"`
			Tags []tag `xml:"Tags>Items>Tag"`
		}
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		f, _ := fields(in.Raw.XML)
		if in.Raw.XML == "" {
			return nil, nullMember("vpcOriginEndpointConfig")
		}
		if f["Name"] == "" {
			return nil, nullMember("vpcOriginEndpointConfig.name")
		}
		for _, p := range []string{"HTTPPort", "HTTPSPort"} {
			if n, err := strconv.Atoi(f[p]); err != nil || n < 1 || n > 65535 {
				return nil, invalid("The parameter origin port is not within allowed range.")
			}
		}
		m := elbARN.FindStringSubmatch(f["Arn"])
		if m == nil {
			return nil, invalid("The parameter VpcOriginEndpointConfig Arn Invalid Format.")
		}
		if m[3] != c.Account || m[2] != c.Region {
			return nil, invalid("The parameter VpcOriginEndpointConfig Arn ValidationError.")
		}
		if c.Op == "CreateVpcOrigin" {
			for _, e := range s.vpcsOf(c) {
				if e.Name == f["Name"] {
					return nil, core.Errorf(409, "EntityAlreadyExists", "Another vpc origin with the same name already exists within the aws account.")
				}
			}
			e := s.newEnt(c, &entKind{Kind: "vo", Prefix: "vo_"}, f["Name"], "")
			e.F, e.X["VpcOriginEndpointConfig"] = f, in.Raw.XML
			s.setTags(c.GlobalARN("cloudfront", "vpcorigin/"+e.Id), in.Tags)
			w.Header().Set("ETag", e.ETag)
			w.Header().Set("Location", s.where(r)+api+"vpc-origin/"+e.Id)
			w.WriteHeader(http.StatusAccepted)
			return doc{"VpcOrigin", s.vpcXML(c, e, "InProgress")}, nil
		}
		e := find()
		if e == nil {
			return nil, badID()
		}
		if err := ifMatch(r, e.ETag); err != nil {
			return nil, err
		}
		e.Name, e.F, e.X["VpcOriginEndpointConfig"] = f["Name"], f, in.Raw.XML
		e.ETag, e.Modified = newID("E"), time.Now()
		w.Header().Set("ETag", e.ETag)
		return doc{"VpcOrigin", s.vpcXML(c, e, "InProgress")}, nil
	}
	e := find()
	if e == nil {
		return nil, badID()
	}
	if c.Op == "GetVpcOrigin" {
		w.Header().Set("ETag", e.ETag)
		return doc{"VpcOrigin", s.vpcXML(c, e, "Deployed")}, nil
	}
	if err := ifMatch(r, e.ETag); err != nil { // DeleteVpcOrigin
		return nil, err
	}
	for _, d := range s.st.Distributions {
		if d.Account == c.Account && strings.Contains(d.Config, "<VpcOriginId>"+e.Id+"<") {
			return nil, core.Errorf(409, "CannotDeleteEntityWhileInUse", "The VPC origin is in use by a distribution.")
		}
	}
	delete(s.st.Ents, e.Id)
	w.Header().Set("ETag", e.ETag)
	w.WriteHeader(http.StatusAccepted)
	return doc{"VpcOrigin", s.vpcXML(c, e, "Deploying")}, nil
}

func (s *Service) vpcsOf(c *core.Ctx) (out []*Ent) {
	return s.entsOf(c, &entKind{Kind: "vo"})
}

// ---- resource policies (VPC origins only) ----

func (s *Service) resourcePolicy(c *core.Ctx, w http.ResponseWriter, r *http.Request) (any, error) {
	var in struct {
		Arn    string `xml:"ResourceArn"`
		Policy string `xml:"PolicyDocument"`
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	if !strings.HasPrefix(in.Arn, "arn:") {
		return nil, invalid("ARNs must start with 'arn:'")
	}
	_, _, account, res, _ := core.ParseARN(in.Arn)
	typ, id, _ := strings.Cut(res, "/")
	if typ != "vpcorigin" {
		if c.Op == "GetResourcePolicy" {
			return nil, invalid("The ResourceArn parameter is required. Specify a valid ARN and try again.")
		}
		return nil, invalid("The specified resource type isn't valid. Specify a VPC origin and try again.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.st.Ents[id]
	if e == nil || e.Kind != "vo" || account != c.Account {
		return nil, core.Errorf(404, "EntityNotFound", "The specified resource doesn't exist. Update your request and try again.")
	}
	switch c.Op {
	case "PutResourcePolicy":
		if in.Policy == "" {
			return nil, nullMember("policyDocument")
		}
		e.F["Policy"] = in.Policy
		var b strings.Builder
		el(&b, "ResourceArn", in.Arn)
		return doc{"PutResourcePolicyResult", b.String()}, nil
	case "GetResourcePolicy":
		var b strings.Builder
		el(&b, "ResourceArn", in.Arn)
		el(&b, "PolicyDocument", cmp.Or(e.F["Policy"], "{}"))
		return doc{"GetResourcePolicyResult", b.String()}, nil
	}
	delete(e.F, "Policy")
	return nil, nil
}

func (s *Service) byOwnedResource(c *core.Ctx, w http.ResponseWriter, r *http.Request) (any, error) {
	arn, _ := url.PathUnescape(r.PathValue("ResourceArn"))
	if !strings.HasPrefix(arn, "arn:") {
		return nil, invalid("Resource has invalid syntax: ARNs must start with 'arn:': %s", arn)
	}
	_, _, _, res, _ := core.ParseARN(arn)
	_, id, _ := strings.Cut(res, "/")
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.st.Ents[id]
	if e == nil || e.Account != c.Account {
		return nil, core.Errorf(404, "EntityNotFound", "The specified resource doesn't exist. Update your request and try again.")
	}
	var items strings.Builder
	n := 0
	for _, d := range s.st.Distributions {
		if d.Account == c.Account && strings.Contains(d.Config, "<VpcOriginId>"+id+"<") {
			items.WriteString("<DistributionIdOwner><DistributionId>" + d.Id + "</DistributionId><OwnerAccountId>" + d.Account + "</OwnerAccountId></DistributionIdOwner>")
			n++
		}
	}
	var b strings.Builder
	el(&b, "Marker", "")
	el(&b, "MaxItems", 100)
	el(&b, "IsTruncated", false)
	el(&b, "Quantity", n)
	if n > 0 {
		b.WriteString("<Items>" + items.String() + "</Items>")
	}
	return doc{"DistributionIdList", b.String()}, nil
}

// ---- streaming distributions (retired by AWS; none can exist) ----

func (s *Service) streaming(c *core.Ctx, w http.ResponseWriter, r *http.Request) (any, error) {
	if c.Op == "ListStreamingDistributions" {
		return doc{"StreamingDistributionList", "<Marker></Marker><MaxItems>100</MaxItems><IsTruncated>false</IsTruncated><Quantity>0</Quantity>"}, nil
	}
	return nil, core.Errorf(404, "NoSuchStreamingDistribution", "The specified streaming distribution does not exist.")
}

// setTop sets a plain direct child of a config document, adding it if missing.
func setTop(cfg, name, value string) string {
	for _, k := range children(cfg) {
		if k.name == name {
			return strings.Replace(cfg, k.outer, "<"+name+">"+value+"</"+name+">", 1)
		}
	}
	return cfg + "<" + name + ">" + value + "</" + name + ">"
}

// checkDeployPolicy holds a continuous deployment policy to AWS's rules: its staging
// distribution is named by its default CloudFront domain.
func checkDeployPolicy(s *Service, account, cfg string, _ *Item) error {
	var c struct {
		Quantity *int     `xml:"StagingDistributionDnsNames>Quantity"`
		Names    []string `xml:"StagingDistributionDnsNames>Items>DnsName"`
	}
	if err := parse(cfg, &c); err != nil {
		return invalid("The ContinuousDeploymentPolicyConfig is malformed: %v", err)
	}
	if len(c.Names) == 0 {
		return invalid("The parameter StagingDistributionDnsNames is null or empty.")
	}
	if c.Quantity == nil || *c.Quantity != len(c.Names) {
		return core.Errorf(400, "InconsistentQuantities", "The value of Quantity must equal the number of items in StagingDistributionDnsNames.")
	}
	for _, n := range c.Names {
		ok := false
		for _, d := range s.st.Distributions {
			ok = ok || d.Account == account && d.domain() == strings.ToLower(strings.SplitN(n, ":", 2)[0]) && strings.Contains(d.Config, "<Staging>true</Staging>")
		}
		if !ok {
			return invalid("The parameter StagingDistributionDnsNames is not a default CloudFront domain name.")
		}
	}
	return nil
}
