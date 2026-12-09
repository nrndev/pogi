package iot

import (
	"cmp"
	"maps"
	"net/http"
	"slices"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

func (s *Service) docRoutes5() map[string]op {
	return map[string]op{
		"POST /domainConfigurations/{name}":   {"CreateDomainConfiguration", s.createDomain},
		"GET /domainConfigurations/{name}":    {"DescribeDomainConfiguration", s.describeDomain},
		"PUT /domainConfigurations/{name}":    {"UpdateDomainConfiguration", s.updateDomain},
		"DELETE /domainConfigurations/{name}": {"DeleteDomainConfiguration", s.deleteDomain},
		"GET /domainConfigurations":           {"ListDomainConfigurations", s.listDomains},
	}
}

// ---- domain configurations ----
// Two exist from the start, like AWS's: iot:Data-ATS and iot:CredentialProvider. Others are kept as Docs.
// ponytail: the server and validation certificates are not looked up in ACM.

var builtinDomains = map[string]string{"iot:Data-ATS": "DATA", "iot:CredentialProvider": "CREDENTIAL_PROVIDER"}

func (s *Service) domainView(c *core.Ctx, name string) (obj, bool) {
	arn := c.ARN("iot", "domainconfiguration/"+name)
	if st, ok := builtinDomains[name]; ok {
		return obj{"domainConfigurationName": name, "domainConfigurationArn": arn, "serviceType": st, "domainName": cmp.Or(s.hub.Cfg.Hostname, "localhost"),
			"domainType": "ENDPOINT", "domainConfigurationStatus": "ENABLED", "authenticationType": "DEFAULT", "applicationProtocol": "DEFAULT",
			"serverCertificates": []any{}, "lastStatusChangeDate": core.Time(time.Unix(0, 0)), "tlsConfig": obj{"securityPolicy": "IoTSecurityPolicy_TLS13_1_2_2022_10"}}, true
	}
	d := s.doc(c, "domcfg", name)
	if d == nil {
		return nil, false
	}
	out := maps.Clone(d.F)
	out["domainConfigurationName"], out["domainConfigurationArn"], out["lastStatusChangeDate"] = name, d.Arn, d.Modified
	return out, true
}

func domainMissing(c *core.Ctx, name string) error {
	return notFound("Could not find domain configuration for given account ID and domain configuration name, AccountId: %s, DomainConfigurationName: %s", c.Account, name)
}

func (s *Service) createDomain(c *core.Ctx, r *http.Request) (any, error) {
	in, err := fields(r)
	if err != nil {
		return nil, err
	}
	name := r.PathValue("name")
	if _, builtin := builtinDomains[name]; builtin {
		return nil, invalid("Domain configuration names starting with 'iot:' are reserved.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.doc(c, "domcfg", name) != nil {
		return nil, exists("Domain configuration %s already exists", name)
	}
	if a, _ := in["authorizerConfig"].(obj); str(a, "defaultAuthorizerName") != "" && s.doc(c, "authorizer", str(a, "defaultAuthorizerName")) == nil {
		return nil, invalid("Custom authorizer does not exist, AuthorizerName: %s", str(a, "defaultAuthorizerName"))
	}
	f := sub(in, "authorizerConfig", "serverCertificateArns", "validationCertificateArn", "serviceType", "authenticationType", "applicationProtocol",
		"clientCertificateConfig", "serverCertificateConfig", "tlsConfig", "ipAddressType")
	f["domainConfigurationStatus"] = "ENABLED"
	f["serviceType"] = cmp.Or(str(in, "serviceType"), "DATA")
	f["authenticationType"] = cmp.Or(str(in, "authenticationType"), "DEFAULT")
	f["applicationProtocol"] = cmp.Or(str(in, "applicationProtocol"), "DEFAULT")
	if dn := str(in, "domainName"); dn != "" {
		f["domainName"], f["domainType"] = dn, "CUSTOMER_MANAGED"
	} else {
		f["domainName"], f["domainType"] = name+"."+c.Region+".iot.localhost", "AWS_MANAGED"
	}
	f["serverCertificates"] = []any{}
	d := s.newDoc(c, "domcfg", "domainconfiguration", name, f)
	s.tag(d.Arn, tagsOf(in))
	return obj{"domainConfigurationName": name, "domainConfigurationArn": d.Arn}, nil
}

func (s *Service) describeDomain(c *core.Ctx, r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out, ok := s.domainView(c, r.PathValue("name"))
	if !ok {
		return nil, domainMissing(c, r.PathValue("name"))
	}
	return out, nil
}

func (s *Service) updateDomain(c *core.Ctx, r *http.Request) (any, error) {
	in, err := fields(r)
	if err != nil {
		return nil, err
	}
	name := r.PathValue("name")
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.doc(c, "domcfg", name)
	if d == nil {
		if _, builtin := builtinDomains[name]; builtin {
			return nil, invalid("The domain configuration %s cannot be updated.", name)
		}
		return nil, domainMissing(c, name)
	}
	if st := str(in, "domainConfigurationStatus"); st != "" {
		if !slices.Contains([]string{"ENABLED", "DISABLED"}, st) {
			return nil, validation("Value '%s' at 'domainConfigurationStatus' failed to satisfy constraint: Member must satisfy enum value set: [ENABLED, DISABLED]", st)
		}
		d.F["domainConfigurationStatus"] = st
	}
	maps.Copy(d.F, sub(in, "authorizerConfig", "authenticationType", "applicationProtocol", "clientCertificateConfig", "serverCertificateConfig", "tlsConfig"))
	d.Modified = core.Time(time.Now())
	return obj{"domainConfigurationName": name, "domainConfigurationArn": d.Arn}, nil
}

func (s *Service) deleteDomain(c *core.Ctx, r *http.Request) (any, error) {
	name := r.PathValue("name")
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, builtin := builtinDomains[name]; builtin {
		return nil, invalid("The domain configuration %s cannot be deleted.", name)
	}
	if d := s.doc(c, "domcfg", name); d != nil && d.F["domainConfigurationStatus"] == "ENABLED" && d.F["domainType"] == "AWS_MANAGED" {
		return nil, invalid("Domain configuration %s must be DISABLED before it is deleted.", name)
	}
	s.drop(c, "domcfg", name)
	return nil, nil
}

func (s *Service) listDomains(c *core.Ctx, r *http.Request) (any, error) {
	q := r.URL.Query()
	s.mu.Lock()
	all := []obj{}
	names := core.SortedKeys(builtinDomains)
	for _, d := range s.docs(c, "domcfg") {
		names = append(names, d.Name)
	}
	for _, n := range names {
		v, _ := s.domainView(c, n)
		if st := q.Get("serviceType"); st == "" || st == v["serviceType"] {
			all = append(all, sub(v, "domainConfigurationName", "domainConfigurationArn", "serviceType"))
		}
	}
	s.mu.Unlock()
	items, next, err := pageAt(all, q.Get("marker"), q.Get("pageSize"))
	if err != nil {
		return nil, err
	}
	return obj{"domainConfigurations": items, "nextMarker": next}, nil
}
