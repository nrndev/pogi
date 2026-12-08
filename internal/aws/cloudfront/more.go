package cloudfront

import (
	"cmp"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// ---- real-time log configs ----

var rtLogs = &entKind{Kind: "rt", Elem: "RealtimeLogConfig", Noun: "real-time log configuration", Arn: "realtime-log-config"}

func (s *Service) rtXML(c *core.Ctx, e *Ent) string {
	var b strings.Builder
	el(&b, "ARN", e.arn(c, rtLogs))
	el(&b, "Name", e.Name)
	el(&b, "SamplingRate", e.F["SamplingRate"])
	b.WriteString(e.X["EndPoints"])
	b.WriteString(e.X["Fields"])
	return b.String()
}

func (s *Service) rtFind(c *core.Ctx, name, arn string) (*Ent, error) {
	if name == "" && arn == "" {
		return nil, invalid("The parameter Name/ARN must be provided.")
	}
	for _, e := range s.entsOf(c, rtLogs) {
		if name != "" && e.Name == name || arn != "" && e.arn(c, rtLogs) == arn {
			return e, nil
		}
	}
	return nil, core.Errorf(404, "NoSuchRealtimeLogConfig", "The specified real-time log configuration does not exist.")
}

func (s *Service) realtimeLog(c *core.Ctx, w http.ResponseWriter, r *http.Request) (any, error) {
	if c.Op == "ListRealtimeLogConfigs" {
		s.mu.Lock()
		defer s.mu.Unlock()
		var ids, items []string
		for _, e := range s.entsOf(c, rtLogs) {
			ids = append(ids, e.Id)
			items = append(items, "<member>"+s.rtXML(c, e)+"</member>")
		}
		from, to, next, err := pageOf(r, ids, items)
		if err != nil {
			return nil, err
		}
		var b strings.Builder
		el(&b, "MaxItems", 150)
		b.WriteString("<Items>" + strings.Join(items[from:to], "") + "</Items>")
		el(&b, "IsTruncated", next != "")
		el(&b, "Marker", r.URL.Query().Get("Marker"))
		if next != "" {
			el(&b, "NextMarker", next)
		}
		return doc{"RealtimeLogConfigs", b.String()}, nil
	}
	var in struct {
		XML     string   `xml:",innerxml"`
		Name    string   `xml:"Name"`
		ARN     string   `xml:"ARN"`
		Rate    *int64   `xml:"SamplingRate"`
		Fields  []string `xml:"Fields>Field"`
		Streams []string `xml:"EndPoints>member>KinesisStreamConfig>StreamARN"`
	}
	if err := decodeOptional(r, &in); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	switch c.Op {
	case "GetRealtimeLogConfig":
		e, err := s.rtFind(c, in.Name, in.ARN)
		if err != nil {
			return nil, err
		}
		return doc{"GetRealtimeLogConfigResult", "<RealtimeLogConfig>" + s.rtXML(c, e) + "</RealtimeLogConfig>"}, nil
	case "DeleteRealtimeLogConfig":
		e, err := s.rtFind(c, in.Name, in.ARN)
		if err != nil {
			return nil, err
		}
		for _, d := range s.st.Distributions {
			if d.Account == c.Account && strings.Contains(d.Config, ">"+e.arn(c, rtLogs)+"<") {
				return nil, core.Errorf(400, "RealtimeLogConfigInUse", "The CloudFront real-time log configuration is still being used.")
			}
		}
		delete(s.st.Ents, e.Id)
		return nil, nil
	}
	f, x := fields(in.XML, "ARN")
	switch {
	case c.Op == "CreateRealtimeLogConfig" && in.Name == "":
		return nil, nullMember("name")
	case c.Op == "CreateRealtimeLogConfig" && in.Rate == nil:
		return nil, nullMember("samplingRate")
	case in.Rate != nil && (*in.Rate < 1 || *in.Rate > 100):
		return nil, invalid("The parameter SamplingRate must be an integer greater than 0 and less than or equal to 100.")
	case strings.Contains(in.XML, "<Fields") && len(in.Fields) == 0, c.Op == "CreateRealtimeLogConfig" && len(in.Fields) == 0:
		return nil, invalid("The parameter Fields must contain at least one field.")
	case c.Op == "CreateRealtimeLogConfig" && len(in.Streams) == 0:
		return nil, invalid("The parameter EndPoints must contain at least one endpoint.")
	}
	if c.Op == "CreateRealtimeLogConfig" {
		for _, e := range s.entsOf(c, rtLogs) {
			if e.Name == in.Name {
				return nil, core.Errorf(409, "RealtimeLogConfigAlreadyExists", "A real-time log configuration with this name already exists.")
			}
		}
		e := s.newEnt(c, rtLogs, in.Name, "")
		delete(f, "Name")
		e.F, e.X = f, x
		w.WriteHeader(http.StatusCreated)
		return doc{"CreateRealtimeLogConfigResult", "<RealtimeLogConfig>" + s.rtXML(c, e) + "</RealtimeLogConfig>"}, nil
	}
	e, err := s.rtFind(c, in.Name, in.ARN)
	if err != nil {
		return nil, err
	}
	for k, v := range f {
		if k != "Name" {
			e.F[k] = v
		}
	}
	for k, v := range x {
		e.X[k] = v
	}
	e.Modified = time.Now()
	return doc{"UpdateRealtimeLogConfigResult", "<RealtimeLogConfig>" + s.rtXML(c, e) + "</RealtimeLogConfig>"}, nil
}

// ---- trust stores ----

var trustStores = &entKind{Kind: "ts", Elem: "TrustStore", Noun: "trust store", Prefix: "ts_", Arn: "truststore",
	Miss: "EntityNotFound", MissMsg: "The specified trust store does not exist."}

func (s *Service) tsXML(c *core.Ctx, e *Ent) string {
	var b strings.Builder
	el(&b, "Id", e.Id)
	el(&b, "Arn", e.arn(c, trustStores))
	el(&b, "Name", e.Name)
	el(&b, "Status", "active")
	el(&b, "NumberOfCaCertificates", e.F["Certs"])
	el(&b, "LastModifiedTime", stamp(e.Modified))
	return b.String()
}

func (s *Service) trustStore(c *core.Ctx, w http.ResponseWriter, r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch c.Op {
	case "CreateTrustStore":
		var in struct {
			XML    string `xml:",innerxml"`
			Name   string
			Bucket string `xml:"CaCertificatesBundleSource>CaCertificatesBundleS3Location>Bucket"`
			Key    string `xml:"CaCertificatesBundleSource>CaCertificatesBundleS3Location>Key"`
			Tags   []tag  `xml:"Tags>Items>Tag"`
		}
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		if in.Name == "" {
			return nil, nullMember("name")
		}
		if in.Bucket == "" || in.Key == "" {
			return nil, nullMember("caCertificatesBundleSource")
		}
		for _, e := range s.entsOf(c, trustStores) {
			if e.Name == in.Name {
				return nil, core.Errorf(409, "EntityAlreadyExists", "A trust store with the same name already exists in this AWS account.")
			}
		}
		status, _, data := s.hub.Do(c.Account, core.DefaultRegion, "s3", http.MethodGet, "/"+in.Bucket+"/"+in.Key, nil, nil)
		if status != http.StatusOK {
			return nil, core.Errorf(404, "EntityNotFound", "The specified CA Certificates Bundle does not exist.")
		}
		n := strings.Count(string(data), "-----BEGIN CERTIFICATE-----")
		if n == 0 {
			return nil, invalid("The CA certificates bundle is not valid: it holds no PEM certificate.")
		}
		e := s.newEnt(c, trustStores, in.Name, in.XML, "Name", "Tags", "CaCertificatesBundleSource")
		e.F["Certs"] = strconv.Itoa(n)
		s.setTags(e.arn(c, trustStores), in.Tags)
		w.Header().Set("ETag", e.ETag)
		return doc{"TrustStore", s.tsXML(c, e)}, nil
	case "ListTrustStores":
		var ids, items []string
		for _, e := range s.entsOf(c, trustStores) {
			ids = append(ids, e.Id)
			items = append(items, "<TrustStoreSummary>"+s.tsXML(c, e)+"<ETag>"+e.ETag+"</ETag></TrustStoreSummary>")
		}
		from, to, next, err := pageOf(r, ids, items)
		if err != nil {
			return nil, err
		}
		var b strings.Builder
		if next != "" {
			el(&b, "NextMarker", next)
		}
		b.WriteString("<TrustStoreList>" + strings.Join(items[from:to], "") + "</TrustStoreList>")
		return doc{"ListTrustStoresResult", b.String()}, nil
	case "ListDistributionsByTrustStore":
		id := r.URL.Query().Get("TrustStoreIdentifier")
		if s.ent(c, trustStores, id) == nil {
			return nil, trustStores.missing()
		}
		return s.distributionsWhere(c, r, false, func(cfg string) bool { return strings.Contains(cfg, ">"+id+"<") })
	}
	id := cmp.Or(r.PathValue("Identifier"), r.PathValue("Id"))
	e := s.ent(c, trustStores, id)
	if c.Op == "DeleteTrustStore" && e == nil {
		if h := r.Header.Get("If-Match"); !etagFormat.MatchString(h) {
			return nil, ifMatch(r, "-")
		}
	}
	if e == nil {
		return nil, trustStores.missing()
	}
	if c.Op == "GetTrustStore" {
		w.Header().Set("ETag", e.ETag)
		return doc{"TrustStore", s.tsXML(c, e)}, nil
	}
	if err := ifMatch(r, e.ETag); err != nil {
		return nil, err
	}
	for _, d := range s.st.Distributions {
		if d.Account == c.Account && strings.Contains(d.Config, ">"+e.Id+"<") {
			return nil, core.Errorf(409, "CannotDeleteEntityWhileInUse", "The trust store is in use by a distribution.")
		}
	}
	delete(s.st.Ents, e.Id)
	return nil, nil
}

// ---- more ListDistributionsBy... ----

func (s *Service) listByAnycast(c *core.Ctx, w http.ResponseWriter, r *http.Request) (any, error) {
	return nil, invalid("AnycastIpListId format is invalid")
}

func (s *Service) listByRealtimeLog(c *core.Ctx, w http.ResponseWriter, r *http.Request) (any, error) {
	var body struct {
		Name string `xml:"RealtimeLogConfigName"`
		Arn  string `xml:"RealtimeLogConfigArn"`
	}
	_ = decodeOptional(r, &body)
	s.mu.Lock()
	defer s.mu.Unlock()
	if body.Name == "" && body.Arn == "" {
		return nil, invalid("Name or ARN must be provided.")
	}
	e, err := s.rtFind(c, body.Name, body.Arn)
	if err != nil {
		return nil, err
	}
	arn := e.arn(c, rtLogs)
	return s.distributionsWhere(c, r, false, func(cfg string) bool { return strings.Contains(cfg, ">"+arn+"<") })
}

func (s *Service) listByVpcOrigin(c *core.Ctx, w http.ResponseWriter, r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := r.PathValue("VpcOriginId")
	if e := s.st.Ents[id]; e == nil || e.Kind != "vo" || e.Account != c.Account {
		return nil, invalid("Id format is invalid")
	}
	return s.distributionsWhere(c, r, true, func(cfg string) bool { return strings.Contains(cfg, "<VpcOriginId>"+id+"<") })
}

func (s *Service) listByConnectionFunction(c *core.Ctx, w http.ResponseWriter, r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := r.URL.Query().Get("ConnectionFunctionIdentifier")
	var f *Ent
	for _, e := range s.entsOf(c, connFuncs) {
		if e.Id == id || e.Name == id {
			f = e
		}
	}
	if f == nil {
		return nil, connFuncs.missing()
	}
	return s.distributionsWhere(c, r, false, func(cfg string) bool {
		return strings.Contains(cfg, ">"+f.Id+"<") || strings.Contains(cfg, ">"+f.arn(c, connFuncs)+"<")
	})
}
