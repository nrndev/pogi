// Package elbv2 emulates Elastic Load Balancing v2 over the Query protocol:
// application, network and gateway load balancers, listeners and rules,
// target groups with health checks, and a data plane. ALBs answer on pogi's
// port for Host <name>-<id>.<region>.elb.localhost and on each listener's own
// port on 127.0.0.1; NLBs proxy TCP from a 127.0.0.1 port; Lambda targets get
// the ALB event (proxy.go).
package elbv2

import (
	"cmp"
	_ "embed"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"maps"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

const xmlns = "http://elasticloadbalancing.amazonaws.com/doc/2015-12-01/"

// Service is the ELB v2 emulator.
type Service struct {
	hub  *core.Hub
	rpc  *core.RPC
	mu   sync.Mutex
	st   state
	open map[string]io.Closer // listener ARN → what serves its port on 127.0.0.1
	rr   map[string]int       // round-robin position per target group
	gone map[string]bool      // listeners deleted by DeleteListener (not saved)
	stop func()
}

type state struct {
	LBs         map[string]*loadBalancer     `json:"lbs"`
	Listeners   map[string]*listener         `json:"listeners"`
	Rules       map[string]*rule             `json:"rules"` // default rules too
	Groups      map[string]*targetGroup      `json:"groups"`
	Tags        map[string]map[string]string `json:"tags"` // resource ARN → tags
	TrustStores map[string]*trustStore       `json:"trustStores"`
}

func newState() state {
	return state{LBs: map[string]*loadBalancer{}, Listeners: map[string]*listener{}, Rules: map[string]*rule{},
		Groups: map[string]*targetGroup{}, Tags: map[string]map[string]string{}, TrustStores: map[string]*trustStore{}}
}

// ---- API shapes (stored as is; lowercase json and query:"-" fields are pogi's) ----

type loadBalancer struct {
	LoadBalancerArn, LoadBalancerName, DNSName, CanonicalHostedZoneId string
	CreatedTime                                                       core.Time
	Scheme, Type, IpAddressType, VpcId                                string
	State                                                             struct{ Code string }
	AvailabilityZones                                                 []zone
	SecurityGroups                                                    []string
	CustomerOwnedIpv4Pool                                             string
	EnforceSecurityGroupInboundRulesOnPrivateLinkTraffic              string
	EnablePrefixForIpv6SourceNat                                      string
	Attrs                                                             map[string]string `json:"attrs,omitempty" query:"-"`
	Pogi                                                              struct {
		Ports map[int]int `json:"ports,omitempty"` // listener port → the port serving it on 127.0.0.1
	} `json:"pogi" query:"-"`
}

type zone struct {
	ZoneName, SubnetId    string
	LoadBalancerAddresses []mapping `query:",empty"`
}

// mapping is a SubnetMapping in requests and a LoadBalancerAddress in responses.
type mapping struct{ SubnetId, AllocationId, PrivateIPv4Address, IPv6Address string }

type listener struct {
	ListenerArn, LoadBalancerArn string
	Port                         *int
	Protocol, SslPolicy          string
	Certificates                 []cert
	DefaultActions               []action // the default rule's, filled in by view
	AlpnPolicy                   []string
	MutualAuthentication         *mtls
	More                         []string          `json:"more,omitempty" query:"-"` // AddListenerCertificates
	Rule                         string            `json:"rule" query:"-"`           // the default rule's ARN
	Attrs                        map[string]string `json:"attrs,omitempty" query:"-"`
}

type mtls struct {
	Mode, TrustStoreArn, AdvertiseTrustStoreCaNames string
	IgnoreClientCertificateExpiry                   *bool
}

type cert struct {
	CertificateArn string
	IsDefault      *bool
}

type rule struct {
	RuleArn, Priority string
	Conditions        []condition `query:",empty"`
	Actions           []action
	IsDefault         bool
	Transforms        []struct{} `query:",empty"` // pogi has none; ELB always writes the empty list
	Listener          string     `json:"listener" query:"-"`
}

type action struct {
	Type                string
	Order               *int
	TargetGroupArn      string
	ForwardConfig       *forward
	RedirectConfig      *struct{ Protocol, Port, Host, Path, Query, StatusCode string }
	FixedResponseConfig *struct{ StatusCode, ContentType, MessageBody string }
	// ponytail: authenticate-* and jwt-validation are stored and echoed; the
	// data plane lets requests through unauthenticated.
	AuthenticateOidcConfig *struct {
		AuthorizationEndpoint, ClientId, ClientSecret, Issuer, TokenEndpoint, UserInfoEndpoint string
		OnUnauthenticatedRequest, Scope, SessionCookieName                                     string
		SessionTimeout                                                                         *int64
		UseExistingClientSecret                                                                *bool
		AuthenticationRequestExtraParams                                                       map[string]string
	}
	AuthenticateCognitoConfig *struct {
		UserPoolArn, UserPoolClientId, UserPoolDomain      string
		OnUnauthenticatedRequest, Scope, SessionCookieName string
		SessionTimeout                                     *int64
		AuthenticationRequestExtraParams                   map[string]string
	}
	JwtValidationConfig *struct {
		JwksEndpoint, Issuer string
		AdditionalClaims     []struct {
			Format, Name string
			Values       []string
		}
	}
}

type forward struct {
	TargetGroups                []weighted
	TargetGroupStickinessConfig *stickiness
}

type weighted struct {
	TargetGroupArn string
	Weight         *int
}

type stickiness struct {
	Enabled         bool
	DurationSeconds *int
}

type condition struct {
	Field             string
	Values            []string
	RegexValues       []string
	HostHeaderConfig  *values
	PathPatternConfig *values
	HttpHeaderConfig  *struct {
		HttpHeaderName      string
		Values, RegexValues []string
	}
	HttpRequestMethodConfig *values
	QueryStringConfig       *struct{ Values []kv }
	SourceIpConfig          *values
}

type values struct{ Values, RegexValues []string }

// kv is a tag, an attribute or a query-string condition pair.
type kv struct {
	Key   string
	Value string `query:",empty"` // AWS writes an empty value as <Value></Value>
}

type targetGroup struct {
	TargetGroupArn, TargetGroupName, Protocol, ProtocolVersion string
	Port                                                       *int
	VpcId, TargetType, IpAddressType                           string
	HealthCheckEnabled                                         bool
	HealthCheckProtocol, HealthCheckPort, HealthCheckPath      string
	HealthCheckIntervalSeconds, HealthCheckTimeoutSeconds      int
	HealthyThresholdCount, UnhealthyThresholdCount             int
	Matcher                                                    *struct{ HttpCode, GrpcCode string }
	LoadBalancerArns                                           []string          `query:",empty"` // filled in by view
	Targets                                                    []*target         `json:"targets,omitempty" query:"-"`
	Attrs                                                      map[string]string `json:"attrs,omitempty" query:"-"`
}

// target is a registered target and its health.
type target struct {
	Id          string    `json:"id"`
	Port        int       `json:"port,omitempty"`
	Zone        string    `json:"zone,omitempty"`
	State       string    `json:"state"`
	Reason      string    `json:"reason,omitempty"`
	Description string    `json:"description,omitempty"`
	Until       time.Time `json:"until,omitzero"` // the end of draining
	ok, bad     int       // consecutive passed and failed checks
	next        time.Time // the next health check
}

// New creates the ELB v2 service.
func New(hub *core.Hub) *Service {
	s := &Service{hub: hub, st: newState(), open: map[string]io.Closer{}, rr: map[string]int{}, gone: map[string]bool{}}
	s.rpc = &core.RPC{XMLNS: xmlns, Ops: map[string]core.Handler{
		"CreateLoadBalancer":                core.H(s.createLoadBalancer),
		"DescribeLoadBalancers":             core.H(s.describeLoadBalancers),
		"CreateTrustStore":                  core.H(s.createTrustStore),
		"ModifyTrustStore":                  core.H(s.modifyTrustStore),
		"DeleteTrustStore":                  core.H(s.deleteTrustStore),
		"DescribeTrustStores":               core.H(s.describeTrustStores),
		"DescribeTrustStoreAssociations":    core.H(s.describeTrustStoreAssociations),
		"DeleteSharedTrustStoreAssociation": core.H(s.deleteSharedTrustStoreAssociation),
		"GetTrustStoreCaCertificatesBundle": core.H(s.getTrustStoreCaCertificatesBundle),
		"AddTrustStoreRevocations":          core.H(s.addTrustStoreRevocations),
		"RemoveTrustStoreRevocations":       core.H(s.removeTrustStoreRevocations),
		"DescribeTrustStoreRevocations":     core.H(s.describeTrustStoreRevocations),
		"GetTrustStoreRevocationContent":    core.H(s.getTrustStoreRevocationContent),
		"GetResourcePolicy":                 core.H(s.getResourcePolicy),
		"ModifyIpPools":                     core.H(s.modifyIpPools),
		"DeleteLoadBalancer":                core.H(s.deleteLoadBalancer),
		"SetSubnets":                        core.H(s.setSubnets),
		"SetSecurityGroups":                 core.H(s.setSecurityGroups),
		"SetIpAddressType":                  core.H(s.setIpAddressType),
		"DescribeLoadBalancerAttributes":    core.H(s.lbAttributes),
		"ModifyLoadBalancerAttributes":      core.H(s.lbAttributes),
		"DescribeCapacityReservation":       core.H(s.capacity),
		"ModifyCapacityReservation":         core.H(s.capacity),
		"CreateListener":                    core.H(s.createListener),
		"DescribeListeners":                 core.H(s.describeListeners),
		"ModifyListener":                    core.H(s.modifyListener),
		"DeleteListener":                    core.H(s.deleteListener),
		"DescribeListenerAttributes":        core.H(s.listenerAttributes),
		"ModifyListenerAttributes":          core.H(s.listenerAttributes),
		"AddListenerCertificates":           core.H(s.addListenerCertificates),
		"RemoveListenerCertificates":        core.H(s.removeListenerCertificates),
		"DescribeListenerCertificates":      core.H(s.describeListenerCertificates),
		"DescribeSSLPolicies":               core.H(s.describeSSLPolicies),
		"CreateRule":                        core.H(s.createRule),
		"DescribeRules":                     core.H(s.describeRules),
		"ModifyRule":                        core.H(s.modifyRule),
		"DeleteRule":                        core.H(s.deleteRule),
		"SetRulePriorities":                 core.H(s.setRulePriorities),
		"CreateTargetGroup":                 core.H(s.createTargetGroup),
		"DescribeTargetGroups":              core.H(s.describeTargetGroups),
		"ModifyTargetGroup":                 core.H(s.modifyTargetGroup),
		"DeleteTargetGroup":                 core.H(s.deleteTargetGroup),
		"DescribeTargetGroupAttributes":     core.H(s.tgAttributes),
		"ModifyTargetGroupAttributes":       core.H(s.tgAttributes),
		"RegisterTargets":                   core.H(s.registerTargets),
		"DeregisterTargets":                 core.H(s.deregisterTargets),
		"DescribeTargetHealth":              core.H(s.describeTargetHealth),
		"AddTags":                           core.H(s.addTags),
		"RemoveTags":                        core.H(s.removeTags),
		"DescribeTags":                      core.H(s.describeTags),
		"DescribeAccountLimits":             core.H(s.describeAccountLimits),
	}}
	s.stop = core.Every(time.Second, s.Tick)
	hub.Mount(tsPath, http.HandlerFunc(s.serveTrustStore))
	return s
}

func (s *Service) Info() core.Info {
	// The smithy service name is a JSON target for pogi's own in-process calls (ECS registering tasks).
	return core.Info{Name: "elbv2", Cloud: core.AWS, Title: "ELB v2", Signing: []string{"elasticloadbalancing"},
		Targets: []string{"ElasticLoadBalancing_v10"}, Match: isLB, Protocol: "query"}
}

func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if isLB(r) {
		s.serveLB(w, r)
		return
	}
	s.rpc.ServeHTTP(w, r)
}

func (s *Service) Reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closeAll()
	s.st = newState()
}

func (s *Service) Save() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return json.Marshal(s.st)
}

// Load restores the state and opens the listeners' ports again.
func (s *Service) Load(b []byte) error {
	st := newState()
	if err := json.Unmarshal(b, &st); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.st = st
	s.closeAll() // the old ports, and the saved ones, which are stale
	for _, arn := range core.SortedKeys(s.st.Listeners) {
		s.bind(s.st.Listeners[arn])
	}
	return nil
}

// Close stops the health checks and closes the listeners' ports.
func (s *Service) Close() error {
	s.stop()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closeAll()
	return nil
}

func errf(code, format string, a ...any) error { return core.Errorf(400, code, format, a...) }

func invalid(format string, a ...any) error { return errf("ValidationError", format, a...) }

// mine reports whether arn belongs to the caller's account and region.
func mine(c *core.Ctx, arn string) bool {
	return strings.HasPrefix(arn, c.ARN("elasticloadbalancing", ""))
}

// arnShape is the number of "/" parts of each kind of ELB resource ARN.
var arnShape = map[string]struct {
	parts, name int
	noun, field string
}{
	"loadbalancer":  {4, 2, "load balancer", "loadBalancerArn"},
	"listener":      {5, 2, "listener", "listenerArn"},
	"listener-rule": {6, 2, "rule", "ruleArn"},
	"targetgroup":   {3, 1, "target group", "targetGroupArn"},
}

// arnOK reports whether arn is an ELB ARN of this kind, from the caller's region.
func arnOK(c *core.Ctx, arn, kind string) bool {
	svc, region, _, res, ok := core.ParseARN(arn)
	parts := strings.Split(res, "/")
	sh := arnShape[kind]
	return ok && svc == "elasticloadbalancing" && region == c.Region && parts[0] == kind &&
		len(parts) == sh.parts && len(parts[sh.name]) <= 32
}

// checkARN refuses an empty or malformed ARN the way ELB does; attr is the wording of the attribute calls.
func checkARN(c *core.Ctx, arn, kind string, attr bool) error {
	sh := arnShape[kind]
	switch {
	case arn == "":
		return invalid("1 validation error detected: Value null at '%s' failed to satisfy constraint: Member must not be null", sh.field)
	case arnOK(c, arn, kind):
		return nil
	case attr:
		return invalid("'%s' must be in ARN format", arn)
	}
	return invalid("'%s' is not a valid %s ARN", arn, sh.noun)
}

// lookups; lock held. An empty or malformed ARN is a ValidationError; a missing resource is "X 'arn' not found".

func (s *Service) lb(c *core.Ctx, arn string) (*loadBalancer, error) {
	if err := checkARN(c, arn, "loadbalancer", false); err != nil {
		return nil, err
	}
	if lb := s.st.LBs[arn]; lb != nil && mine(c, arn) {
		return lb, nil
	}
	return nil, errf("LoadBalancerNotFound", "Load balancer '%s' not found", arn)
}

func (s *Service) listener(c *core.Ctx, arn string) (*listener, error) {
	if err := checkARN(c, arn, "listener", false); err != nil {
		return nil, err
	}
	if l := s.st.Listeners[arn]; l != nil && mine(c, arn) {
		return l, nil
	}
	return nil, errf("ListenerNotFound", "Listener '%s' not found", arn)
}

// listeners is listener for the calls that name listeners in a list: ELB words their not-found error in the plural.
func (s *Service) listeners(c *core.Ctx, arn string) (*listener, error) {
	l, err := s.listener(c, arn)
	if err != nil && core.AsError(err).Code == "ListenerNotFound" {
		return nil, errf("ListenerNotFound", "One or more listeners not found")
	}
	return l, err
}

func (s *Service) rule(c *core.Ctx, arn string) (*rule, error) {
	if err := checkARN(c, arn, "listener-rule", false); err != nil {
		return nil, err
	}
	if ru := s.st.Rules[arn]; ru != nil && mine(c, arn) {
		return ru, nil
	}
	return nil, errf("RuleNotFound", "Rule '%s' not found", arn)
}

// rules is rule for the calls that name rules in a list: the not-found error is in the plural.
func (s *Service) rules(c *core.Ctx, arn string) (*rule, error) {
	ru, err := s.rule(c, arn)
	if err != nil && core.AsError(err).Code == "RuleNotFound" {
		err = errf("RuleNotFound", "One or more rules not found")
	}
	return ru, err
}

func (s *Service) group(c *core.Ctx, arn string) (*targetGroup, error) {
	if err := checkARN(c, arn, "targetgroup", false); err != nil {
		return nil, err
	}
	if g := s.st.Groups[arn]; g != nil && mine(c, arn) {
		return g, nil
	}
	return nil, errf("TargetGroupNotFound", "Target groups '%s' not found", arn)
}

// views are copies for responses: they leave pogi's fields out, and stored
// slices and maps are only ever replaced, never changed in place.

func (lb *loadBalancer) view() loadBalancer {
	v := *lb
	v.Attrs, v.Pogi.Ports = nil, nil
	return v
}

func (s *Service) listenerView(l *listener) listener {
	v := *l
	v.More, v.Attrs = nil, nil
	if ru := s.st.Rules[l.Rule]; ru != nil {
		v.DefaultActions = ru.Actions
	}
	return v
}

func (s *Service) groupView(g *targetGroup, used map[string][]string) targetGroup {
	v := *g
	v.Targets, v.Attrs, v.LoadBalancerArns = nil, nil, used[g.TargetGroupArn]
	return v
}

// page cuts a listing at marker (an offset) into pages of PageSize (1 to 400, 400 when unset).
func page[T any](items []T, marker string, size *int) ([]T, string, error) {
	n := 400
	if size != nil {
		switch {
		case *size < 1:
			return nil, "", invalid("1 validation error detected: Value '%d' at 'pageSize' failed to satisfy constraint: Member must have value greater than or equal to 1", *size)
		case *size > 400:
			return nil, "", invalid("1 validation error detected: Value '%d' at 'pageSize' failed to satisfy constraint: Member must have value less than or equal to 400", *size)
		}
		n = *size
	}
	from := 0
	if marker != "" {
		var err error
		if from, err = strconv.Atoi(marker); err != nil || from < 0 {
			return nil, "", invalid("Invalid Marker Id: %s", marker)
		}
	}
	from = min(from, len(items))
	to, next := min(from+n, len(items)), ""
	if to < len(items) {
		next = fmt.Sprintf("%016d", to) // AWS markers are long opaque strings
	}
	return items[from:to], next, nil
}

func or[T any](p *T, def T) T {
	if p != nil {
		return *p
	}
	return def
}

func portOf(l *listener) int { return or(l.Port, 0) }

// ---- load balancers ----

var (
	nameRE    = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,30}[a-zA-Z0-9])?$`)
	fixedCode = regexp.MustCompile(`^[245][0-9][0-9]$`)
	lbKinds   = map[string]string{"application": "app", "network": "net", "gateway": "gwy"}
	ipTypes   = []string{"ipv4", "dualstack", "dualstack-without-public-ipv4"}
)

// hostedZones are ELB's Route 53 zones per region: application, then network.
// ponytail: common regions only; the others get us-east-1's.
var hostedZones = map[string][2]string{
	"us-east-1": {"Z35SXDOTRQ7X7K", "Z26RNL4JYFTOTI"}, "us-east-2": {"Z3AADJGX6KTTL2", "ZLMOA37VPKANP"},
	"us-west-1": {"Z368ELLRRE2KJ0", "Z24FKFUX50B4VW"}, "us-west-2": {"Z1H1FL5HABSF5", "Z18D5FSROUN65G"},
	"ca-central-1": {"ZQSVJUPU6J1EY", "Z2EPGBW3API2WT"}, "eu-west-1": {"Z32O12XQLNTSW2", "Z2IFOLAFXWLO4F"},
	"eu-west-2": {"ZHURV8PSTC4K8", "ZD4D7Y8KGAS4G"}, "eu-central-1": {"Z215JYRZR1TBD5", "Z3F0SRJ5LGBH90"},
	"ap-south-1": {"ZP97RAFLXTNZK", "ZVDDRBQ08TROA"}, "ap-northeast-1": {"Z14GRHDCWA56QT", "Z31USIVHYNEOWT"},
	"ap-southeast-1": {"Z1LMS91P8CMLE5", "ZKVM4W9LS7TM"}, "ap-southeast-2": {"Z1GM3OXH4ZPM65", "ZCT6FZBF4DROD"},
	"sa-east-1": {"Z2P70J7HTTTPLU", "ZTK26PT1VY4CU"},
}

func zoneID(region, typ string) string {
	z, ok := hostedZones[region]
	if !ok {
		z = hostedZones["us-east-1"]
	}
	if typ == "application" {
		return z[0]
	}
	return z[1]
}

// ec2 sends a Query call to pogi's EC2 and reads the answer into out; false when EC2 is not running or refuses.
func (s *Service) ec2(c *core.Ctx, form url.Values, out any) bool {
	form.Set("Version", "2016-11-15")
	status, _, body := s.hub.Do(c.Account, c.Region, "ec2", http.MethodPost, "/",
		http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}, []byte(form.Encode()))
	return status == http.StatusOK && xml.Unmarshal(body, out) == nil
}

// requestID is the id AWS puts in the text of errors it passes on from EC2.
func requestID() string {
	h := core.RandHex(16) // 32 hex digits
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

var sgRE = regexp.MustCompile(`^sg-[0-9a-f]{8}([0-9a-f]{9})?$`)

// checkGroups refuses security groups that are malformed, or that EC2 does not have.
func (s *Service) checkGroups(c *core.Ctx, ids []string) error {
	form := url.Values{"Action": {"DescribeSecurityGroups"}, "Filter.1.Name": {"group-id"}}
	for i, id := range ids {
		if !sgRE.MatchString(id) {
			return errf("InvalidSecurityGroup", "Invalid id: \"%s\" (Service: AmazonEC2; Status Code: 400; Error Code: InvalidGroupId.Malformed; Request ID: %s; Proxy: null)", id, requestID())
		}
		form.Set("Filter.1.Value."+strconv.Itoa(i+1), id)
	}
	var known struct {
		Groups []struct {
			ID string `xml:"groupId"`
		} `xml:"securityGroupInfo>item"`
	}
	if len(ids) > 0 && s.ec2(c, form, &known) && len(known.Groups) < len(slices.Compact(slices.Sorted(slices.Values(ids)))) {
		return errf("InvalidConfigurationRequest", "One or more security groups are invalid")
	}
	return nil
}

// zones describes the subnets of a load balancer and finds its VPC in pogi's
// EC2. A subnet EC2 does not know is refused (when EC2 runs). It also refuses subnets of
// two VPCs, two subnets in one zone, an ALB in fewer than two zones, an Elastic IP
// EC2 does not have and a private address outside its subnet.
func (s *Service) zones(c *core.Ctx, typ, scheme string, ms []mapping) (vpc string, out []zone, err error) {
	var known struct {
		Subnets []struct {
			ID   string `xml:"subnetId"`
			VPC  string `xml:"vpcId"`
			Zone string `xml:"availabilityZone"`
			CIDR string `xml:"cidrBlock"`
		} `xml:"subnetSet>item"`
	}
	ec2 := false
	if len(ms) > 0 {
		form := url.Values{"Action": {"DescribeSubnets"}, "Filter.1.Name": {"subnet-id"}}
		for i, m := range ms {
			form.Set("Filter.1.Value."+strconv.Itoa(i+1), m.SubnetId)
		}
		ec2 = s.ec2(c, form, &known)
	}
	for i, m := range ms {
		z := zone{ZoneName: c.Region + string(rune('a'+i%3)), SubnetId: m.SubnetId}
		found := false
		for _, sn := range known.Subnets {
			if sn.ID == m.SubnetId {
				found = true
				if vpc != "" && vpc != sn.VPC {
					return "", nil, errf("InvalidConfigurationRequest", "All subnets must belong to the same VPC: '%s'", vpc)
				}
				z.ZoneName, vpc = sn.Zone, sn.VPC
				if _, cidr, e := net.ParseCIDR(sn.CIDR); m.PrivateIPv4Address != "" && e == nil && !cidr.Contains(net.ParseIP(m.PrivateIPv4Address)) {
					return "", nil, invalid("IPv4 address %s does not belong to the cidr block associated with the subnet", m.PrivateIPv4Address)
				}
			}
		}
		if ec2 && !found {
			return "", nil, errf("SubnetNotFound", "InvalidSubnetID.NotFound")
		}
		if found && slices.ContainsFunc(out, func(o zone) bool { return o.ZoneName == z.ZoneName }) { // zones of unknown subnets are made up
			return "", nil, errf("InvalidConfigurationRequest", "A load balancer cannot be attached to multiple subnets in the same Availability Zone")
		}
		if m.AllocationId != "" {
			if scheme == "internal" {
				return "", nil, errf("InvalidConfigurationRequest", "Elastic IPs are not supported for load balancers with scheme 'internal'")
			}
			var addrs struct {
				Items []struct{} `xml:"addressesSet>item"`
			}
			if s.ec2(c, url.Values{"Action": {"DescribeAddresses"}, "Filter.1.Name": {"allocation-id"}, "Filter.1.Value.1": {m.AllocationId}}, &addrs) && len(addrs.Items) == 0 {
				return "", nil, errf("AllocationIdNotFound", "The allocation ID '%s' does not exist (Service: AmazonEC2; Status Code: 400; Error Code: InvalidAllocationID.NotFound; Request ID: %s; Proxy: null)", m.AllocationId, requestID())
			}
		}
		if m.AllocationId+m.PrivateIPv4Address+m.IPv6Address != "" {
			z.LoadBalancerAddresses = []mapping{{AllocationId: m.AllocationId, PrivateIPv4Address: m.PrivateIPv4Address, IPv6Address: m.IPv6Address}}
		}
		out = append(out, z)
	}
	if typ == "application" && len(out) < 2 {
		return "", nil, invalid("At least two subnets in two different Availability Zones must be specified")
	}
	return vpc, out, nil
}

func (s *Service) createLoadBalancer(c *core.Ctx, in *struct {
	Name, Type, Scheme, IpAddressType, CustomerOwnedIpv4Pool string
	Subnets, SecurityGroups                                  []string
	SubnetMappings                                           []mapping
	Tags                                                     []kv
}) (any, error) {
	typ, scheme, ip := cmp.Or(in.Type, "application"), cmp.Or(in.Scheme, "internet-facing"), cmp.Or(in.IpAddressType, "ipv4")
	switch {
	case lbKinds[typ] == "":
		return nil, constraint(typ, "type", "Member must satisfy enum value set: [application, network, gateway]")
	case in.Scheme != "" && scheme != "internet-facing" && scheme != "internal":
		return nil, constraint(scheme, "scheme", "Member must satisfy enum value set: [internet-facing, internal]")
	case !slices.Contains(ipTypes, ip):
		return nil, constraint(ip, "ipAddressType", "Member must satisfy enum value set: [ipv4, dualstack, dualstack-without-public-ipv4]")
	case !nameRE.MatchString(in.Name) || strings.HasPrefix(in.Name, "internal-"):
		return nil, invalid("Load balancer name '%s' must have at most 32 alphanumeric characters or hyphens, must not begin or end with a hyphen, and must not begin with 'internal-'", in.Name)
	case typ == "gateway" && in.Scheme != "":
		return nil, invalid("Scheme is not supported for Gateway Load Balancers.")
	}
	tags, err := tagMap(in.Tags)
	if err != nil {
		return nil, err
	}
	for _, id := range in.Subnets {
		in.SubnetMappings = append(in.SubnetMappings, mapping{SubnetId: id})
	}
	if err := s.checkGroups(c, in.SecurityGroups); err != nil {
		return nil, err
	}
	vpc, zones, err := s.zones(c, typ, scheme, in.SubnetMappings)
	if err != nil {
		return nil, err
	}
	sgs := in.SecurityGroups
	if len(sgs) == 0 && typ == "application" && vpc != "" { // an ALB gets its VPC's default security group
		var r struct {
			Groups []struct {
				ID string `xml:"groupId"`
			} `xml:"securityGroupInfo>item"`
		}
		if s.ec2(c, url.Values{"Action": {"DescribeSecurityGroups"}, "Filter.1.Name": {"vpc-id"}, "Filter.1.Value.1": {vpc},
			"Filter.2.Name": {"group-name"}, "Filter.2.Value.1": {"default"}}, &r) && len(r.Groups) > 0 {
			sgs = []string{r.Groups[0].ID}
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, lb := range s.st.LBs {
		if mine(c, lb.LoadBalancerArn) && lb.LoadBalancerName == in.Name { // idempotent for the same settings
			if lb.Type != typ || lb.Scheme != scheme || !slices.Equal(subnetIDs(lb.AvailabilityZones), subnetIDs(zones)) ||
				len(in.SecurityGroups) > 0 && !slices.Equal(slices.Sorted(slices.Values(lb.SecurityGroups)), slices.Sorted(slices.Values(in.SecurityGroups))) ||
				!maps.Equal(tags, s.st.Tags[lb.LoadBalancerArn]) {
				return nil, errf("DuplicateLoadBalancerName", "A load balancer with the same name '%s' exists, but with different settings", in.Name)
			}
			return map[string]any{"LoadBalancers": []loadBalancer{lb.view()}}, nil
		}
	}
	id := core.RandHex(8)
	dns := in.Name + "-" + id + "." + c.Region + ".elb.localhost"
	if scheme == "internal" {
		dns = "internal-" + dns
	}
	lb := &loadBalancer{LoadBalancerArn: c.ARN("elasticloadbalancing", "loadbalancer/"+lbKinds[typ]+"/"+in.Name+"/"+id),
		LoadBalancerName: in.Name, DNSName: dns, CanonicalHostedZoneId: zoneID(c.Region, typ), CreatedTime: core.Time(time.Now().UTC()),
		Scheme: scheme, Type: typ, IpAddressType: ip, VpcId: vpc, AvailabilityZones: zones, SecurityGroups: sgs,
		CustomerOwnedIpv4Pool: in.CustomerOwnedIpv4Pool, Attrs: map[string]string{}}
	if typ != "gateway" {
		lb.EnablePrefixForIpv6SourceNat = "off"
	}
	if typ == "gateway" {
		lb.Scheme = "" // gateway load balancers have none
	}
	lb.State.Code = "active"
	s.st.LBs[lb.LoadBalancerArn] = lb
	s.st.Tags[lb.LoadBalancerArn] = tags
	v := lb.view()
	v.State.Code = "provisioning" // CreateLoadBalancer's answer; it is active by the next describe
	return map[string]any{"LoadBalancers": []loadBalancer{v}}, nil
}

func subnetIDs(zs []zone) []string {
	var out []string
	for _, z := range zs {
		out = append(out, z.SubnetId)
	}
	slices.Sort(out)
	return out
}

func (s *Service) describeLoadBalancers(c *core.Ctx, in *struct {
	LoadBalancerArns, Names []string
	Marker                  string
	PageSize                *int
}) (any, error) {
	switch {
	case len(in.Names) > 0 && len(in.LoadBalancerArns) > 0:
		return nil, invalid("Load balancer names and load balancer ARNs cannot be specified at the same time")
	case max(len(in.Names), len(in.LoadBalancerArns)) > 20:
		return nil, invalid("Up to 20 load balancers can be described at a time, but %d were specified", max(len(in.Names), len(in.LoadBalancerArns)))
	case len(in.Names)+len(in.LoadBalancerArns) > 0 && (in.Marker != "" || in.PageSize != nil):
		return nil, invalid("Pagination is not supported when specifying load balancers")
	}
	for _, n := range in.Names {
		if len(n) > 32 {
			return nil, invalid("The load balancer name '%s' cannot be longer than '32' characters", n)
		}
	}
	for _, arn := range in.LoadBalancerArns {
		if err := checkARN(c, arn, "loadbalancer", false); err != nil {
			return nil, err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []loadBalancer
	found := map[string]bool{}
	for _, lb := range s.st.LBs {
		if mine(c, lb.LoadBalancerArn) && (len(in.LoadBalancerArns)+len(in.Names) == 0 ||
			slices.Contains(in.LoadBalancerArns, lb.LoadBalancerArn) || slices.Contains(in.Names, lb.LoadBalancerName)) {
			out = append(out, lb.view())
			found[lb.LoadBalancerName] = true
		}
	}
	if missing := slices.DeleteFunc(slices.Clone(in.Names), func(n string) bool { return found[n] }); len(missing) > 0 {
		return nil, errf("LoadBalancerNotFound", "Load balancers '[%s]' not found", strings.Join(missing, ", "))
	}
	if len(out) < len(in.LoadBalancerArns) {
		return nil, errf("LoadBalancerNotFound", "One or more load balancers not found")
	}
	slices.SortFunc(out, func(a, b loadBalancer) int { return cmp.Compare(a.LoadBalancerName, b.LoadBalancerName) })
	out, next, err := page(out, in.Marker, in.PageSize)
	if err != nil {
		return nil, err
	}
	return map[string]any{"LoadBalancers": core.Listed[loadBalancer](out), "NextMarker": next}, nil
}

// deleteLoadBalancer takes its listeners and rules along; deleting a load
// balancer that is gone succeeds, as in ELB.
func (s *Service) deleteLoadBalancer(c *core.Ctx, in *struct{ LoadBalancerArn string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	lb, err := s.lb(c, in.LoadBalancerArn)
	if err != nil {
		if core.AsError(err).Code == "LoadBalancerNotFound" {
			return nil, nil
		}
		return nil, err
	}
	if lb.Attrs["deletion_protection.enabled"] == "true" {
		return nil, errf("OperationNotPermitted", "Load balancer '%s' cannot be deleted because deletion protection is enabled", lb.LoadBalancerArn)
	}
	for _, l := range s.st.Listeners {
		if l.LoadBalancerArn == lb.LoadBalancerArn {
			s.dropListener(l)
		}
	}
	delete(s.st.LBs, lb.LoadBalancerArn)
	delete(s.st.Tags, lb.LoadBalancerArn)
	return nil, nil
}

func (s *Service) setSubnets(c *core.Ctx, in *struct {
	LoadBalancerArn, IpAddressType string
	Subnets                        []string
	SubnetMappings                 []mapping
}) (any, error) {
	for _, id := range in.Subnets {
		in.SubnetMappings = append(in.SubnetMappings, mapping{SubnetId: id})
	}
	s.mu.Lock()
	lb, err := s.lb(c, in.LoadBalancerArn)
	var typ, scheme string
	if lb != nil {
		typ, scheme = lb.Type, lb.Scheme
	}
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	vpc, zones, err := s.zones(c, typ, scheme, in.SubnetMappings)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if lb, err = s.lb(c, in.LoadBalancerArn); err != nil {
		return nil, err
	}
	lb.AvailabilityZones, lb.VpcId, lb.IpAddressType = zones, cmp.Or(vpc, lb.VpcId), cmp.Or(in.IpAddressType, lb.IpAddressType)
	return map[string]any{"AvailabilityZones": zones, "IpAddressType": lb.IpAddressType}, nil
}

func (s *Service) setSecurityGroups(c *core.Ctx, in *struct {
	LoadBalancerArn, EnforceSecurityGroupInboundRulesOnPrivateLinkTraffic string
	SecurityGroups                                                        []string
}) (any, error) {
	s.mu.Lock()
	lb, err := s.lb(c, in.LoadBalancerArn)
	var typ string
	if lb != nil {
		typ = lb.Type
	}
	s.mu.Unlock()
	switch {
	case in.EnforceSecurityGroupInboundRulesOnPrivateLinkTraffic != "" && typ != "network": // AWS says this before it looks the load balancer up
		return nil, errf("InvalidConfigurationRequest", "This security group setting for PrivateLink traffic is only available for Network Load Balancers with security groups")
	case err != nil:
		return nil, err
	case typ == "gateway":
		return nil, errf("InvalidConfigurationRequest", "Security groups are not supported for load balancers with type 'gateway'")
	case typ == "application" && len(in.SecurityGroups) == 0:
		return nil, invalid("A security group must be specified")
	}
	if err := s.checkGroups(c, in.SecurityGroups); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if lb, err = s.lb(c, in.LoadBalancerArn); err != nil {
		return nil, err
	}
	lb.SecurityGroups = in.SecurityGroups
	lb.EnforceSecurityGroupInboundRulesOnPrivateLinkTraffic = cmp.Or(in.EnforceSecurityGroupInboundRulesOnPrivateLinkTraffic, lb.EnforceSecurityGroupInboundRulesOnPrivateLinkTraffic)
	return map[string]any{"SecurityGroupIds": lb.SecurityGroups, "EnforceSecurityGroupInboundRulesOnPrivateLinkTraffic": lb.EnforceSecurityGroupInboundRulesOnPrivateLinkTraffic}, nil
}

func (s *Service) setIpAddressType(c *core.Ctx, in *struct{ LoadBalancerArn, IpAddressType string }) (any, error) {
	if !slices.Contains(ipTypes, in.IpAddressType) {
		return nil, invalid("IP address type '%s' must be one of 'ipv4, dualstack, dualstack-without-public-ipv4'", in.IpAddressType)
	}
	s.mu.Lock()
	lb, err := s.lb(c, in.LoadBalancerArn)
	var typ string
	var subnets []string
	if lb != nil {
		typ = lb.Type
		for _, z := range lb.AvailabilityZones {
			subnets = append(subnets, z.SubnetId)
		}
	}
	s.mu.Unlock()
	switch {
	case err != nil:
		return nil, err
	case typ != "application" && in.IpAddressType == "dualstack-without-public-ipv4":
		return nil, errf("InvalidConfigurationRequest", "The specified IP address type is not supported on load balancers with type '%s'.", typ)
	case in.IpAddressType != "ipv4" && len(subnets) > 0:
		// Dual stack needs a subnet with an IPv6 block. pogi's EC2 has none, so when it knows the subnets, none qualifies.
		form := url.Values{"Action": {"DescribeSubnets"}, "Filter.1.Name": {"subnet-id"}}
		for i, id := range subnets {
			form.Set("Filter.1.Value."+strconv.Itoa(i+1), id)
		}
		var known struct {
			Subnets []struct {
				IPv6 []struct{} `xml:"ipv6CidrBlockAssociationSet>item"`
			} `xml:"subnetSet>item"`
		}
		if s.ec2(c, form, &known) && len(known.Subnets) > 0 && !slices.ContainsFunc(known.Subnets, func(sn struct {
			IPv6 []struct{} `xml:"ipv6CidrBlockAssociationSet>item"`
		}) bool {
			return len(sn.IPv6) > 0
		}) {
			return nil, invalid("You must specify subnets with an associated IPv6 CIDR block.")
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if lb, err = s.lb(c, in.LoadBalancerArn); err != nil {
		return nil, err
	}
	lb.IpAddressType = in.IpAddressType
	return map[string]any{"IpAddressType": lb.IpAddressType}, nil
}

// capacity serves DescribeCapacityReservation and ModifyCapacityReservation. Like an AWS
// account without the minimum-capacity entitlement (the default), it refuses to set a
// minimum and has none to show; a reset of nothing succeeds.
func (s *Service) capacity(c *core.Ctx, in *struct {
	LoadBalancerArn             string
	MinimumLoadBalancerCapacity *struct{ CapacityUnits int }
	ResetCapacityReservation    bool
}) (any, error) {
	if in.MinimumLoadBalancerCapacity != nil {
		return nil, errf("OperationNotPermitted", "This AWS account does not support configuring minimum load balancer capacity reservation. For more information, please contact AWS Support.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.lb(c, in.LoadBalancerArn); err != nil {
		return nil, err
	}
	return map[string]any{"DecreaseRequestsRemaining": 2, "CapacityReservationState": core.Listed[struct{}](nil)}, nil
}

// ---- attributes: ELB's defaults per kind, overlaid with what was set ----

// table parses "key=value key=value…".
func table(s string) map[string]string {
	m := map[string]string{}
	for _, f := range strings.Fields(s) {
		k, v, _ := strings.Cut(f, "=")
		m[k] = v
	}
	return m
}

const tgHealth = ` target_group_health.dns_failover.minimum_healthy_targets.count=1
	target_group_health.dns_failover.minimum_healthy_targets.percentage=off
	target_group_health.unhealthy_state_routing.minimum_healthy_targets.count=1
	target_group_health.unhealthy_state_routing.minimum_healthy_targets.percentage=off`

const httpResponse = `routing.http.response.server.enabled=true
	routing.http.response.strict_transport_security.header_value= routing.http.response.access_control_allow_origin.header_value=
	routing.http.response.access_control_allow_methods.header_value= routing.http.response.access_control_allow_headers.header_value=
	routing.http.response.access_control_allow_credentials.header_value= routing.http.response.access_control_expose_headers.header_value=
	routing.http.response.access_control_max_age.header_value= routing.http.response.content_security_policy.header_value=
	routing.http.response.x_content_type_options.header_value= routing.http.response.x_frame_options.header_value=`

var (
	lbAttrs = map[string]map[string]string{
		"application": table(`access_logs.s3.enabled=false access_logs.s3.bucket= access_logs.s3.prefix= client_keep_alive.seconds=3600
			connection_logs.s3.enabled=false connection_logs.s3.bucket= connection_logs.s3.prefix= deletion_protection.enabled=false
			health_check_logs.s3.enabled=false health_check_logs.s3.bucket= health_check_logs.s3.prefix= idle_timeout.timeout_seconds=60
			load_balancing.cross_zone.enabled=true routing.http.desync_mitigation_mode=defensive
			routing.http.drop_invalid_header_fields.enabled=false routing.http.preserve_host_header.enabled=false
			routing.http.x_amzn_tls_version_and_cipher_suite.enabled=false routing.http.xff_client_port.enabled=false
			routing.http.xff_header_processing.mode=append routing.http2.enabled=true waf.fail_open.enabled=false
			zonal_shift.config.enabled=false`),
		"network": table(`access_logs.s3.enabled=false access_logs.s3.bucket= access_logs.s3.prefix= deletion_protection.enabled=false
			dns_record.client_routing_policy=any_availability_zone load_balancing.cross_zone.enabled=false
			secondary_ips.auto_assigned.per_subnet=0 zonal_shift.config.enabled=false`),
		"gateway": table(`deletion_protection.enabled=false load_balancing.cross_zone.enabled=false`),
	}
	tgAttrs = map[string]map[string]string{
		"application": table(`deregistration_delay.timeout_seconds=300 load_balancing.algorithm.anomaly_mitigation=off
			load_balancing.algorithm.type=round_robin load_balancing.cross_zone.enabled=use_load_balancer_configuration
			slow_start.duration_seconds=0 stickiness.app_cookie.cookie_name= stickiness.app_cookie.duration_seconds=86400
			stickiness.enabled=false stickiness.lb_cookie.duration_seconds=86400 stickiness.type=lb_cookie` + tgHealth),
		"network": table(`deregistration_delay.connection_termination.enabled=false deregistration_delay.timeout_seconds=300
			load_balancing.cross_zone.enabled=use_load_balancer_configuration preserve_client_ip.enabled=true
			proxy_protocol_v2.enabled=false stickiness.enabled=false stickiness.type=source_ip
			target_health_state.unhealthy.connection_termination.enabled=true
			target_health_state.unhealthy.draining_interval_seconds=0` + tgHealth),
		"gateway": table(`deregistration_delay.timeout_seconds=300 stickiness.enabled=false stickiness.type=source_ip_dest_ip_proto
			target_failover.on_deregistration=no_rebalance target_failover.on_unhealthy=no_rebalance` + tgHealth),
		"lambda": table(`lambda.multi_value_headers.enabled=false`),
	}
	listenerAttrs = map[string]map[string]string{
		"HTTP": table(httpResponse),
		"HTTPS": table(httpResponse + ` routing.http.request.x_amzn_mtls_clientcert_serial_number.header_name=X-Amzn-Mtls-Clientcert-Serial-Number
			routing.http.request.x_amzn_mtls_clientcert_issuer.header_name=X-Amzn-Mtls-Clientcert-Issuer
			routing.http.request.x_amzn_mtls_clientcert_subject.header_name=X-Amzn-Mtls-Clientcert-Subject
			routing.http.request.x_amzn_mtls_clientcert_validity.header_name=X-Amzn-Mtls-Clientcert-Validity
			routing.http.request.x_amzn_mtls_clientcert_leaf.header_name=X-Amzn-Mtls-Clientcert-Leaf
			routing.http.request.x_amzn_mtls_clientcert.header_name=X-Amzn-Mtls-Clientcert
			routing.http.request.x_amzn_tls_version.header_name=X-Amzn-Tls-Version
			routing.http.request.x_amzn_tls_cipher_suite.header_name=X-Amzn-Tls-Cipher-Suite`),
		"TCP": table(`tcp.idle_timeout.seconds=350`),
	}
)

// attributes lists defaults overlaid with what was set, by key.
func attributes(defaults, set map[string]string) []kv {
	all := maps.Clone(set)
	if all == nil {
		all = map[string]string{}
	}
	for k, v := range defaults {
		if _, ok := all[k]; !ok {
			all[k] = v
		}
	}
	out := make([]kv, 0, len(all))
	for _, k := range slices.Sorted(maps.Keys(all)) {
		out = append(out, kv{k, all[k]})
	}
	return out
}

// attrRanges are the integer attributes and their inclusive bounds.
var attrRanges = map[string][2]int{
	"idle_timeout.timeout_seconds": {1, 4000}, "client_keep_alive.seconds": {60, 604800}, "tcp.idle_timeout.seconds": {60, 6000},
	"deregistration_delay.timeout_seconds": {0, 3600}, "slow_start.duration_seconds": {30, 900},
	"stickiness.lb_cookie.duration_seconds": {1, 604800}, "stickiness.app_cookie.duration_seconds": {1, 604800},
}

// setAttributes checks a batch of attributes and then stores it (nothing is stored if one is refused).
// own holds the attributes this resource has; kinds all those of its kind of resource.
func setAttributes(set *map[string]string, own map[string]string, kinds map[string]map[string]string, what, typ string, in []kv) error {
	for _, a := range in {
		known := false
		for _, d := range kinds {
			_, ok := d[a.Key]
			known = known || ok
		}
		_, mine := own[a.Key]
		switch {
		case !known:
			return invalid("%s attribute key '%s' is not recognized", what, a.Key)
		case !mine && what == "Load balancer" && typ == "application":
			return errf("InvalidConfigurationRequest", "Load balancer attribute key '%s' is not supported on load balancers with type '%s'", a.Key, typ)
		case !mine && what == "Load balancer":
			return invalid("Load balancer attribute key '%s' is not recognized", a.Key)
		case !mine && what == "Target group":
			return errf("InvalidConfigurationRequest", "A target group with %s protocol does not support the attribute %s", typ, strings.Replace(a.Key, "lambda.multi_value_headers", "lambda.headers.multiple_values", 1)) // AWS names it differently here
		case !mine:
			return errf("InvalidConfigurationRequest", "The provided %s attribute is not supported", strings.ToLower(what))
		}
		if d := own[a.Key]; (d == "true" || d == "false") && a.Value != "true" && a.Value != "false" {
			return invalid("The value of '%s' must be 'true' or 'false', but was '%s'", a.Key, a.Value)
		}
		if r, ok := attrRanges[a.Key]; ok {
			n, err := strconv.Atoi(a.Value)
			switch {
			case err != nil:
				return invalid("The value of '%s' must be a valid integer", a.Key)
			case n < r[0] && a.Key == "idle_timeout.timeout_seconds":
				return invalid("The value of '%s' cannot be less than %d characters", a.Key, r[0])
			case n < r[0] && !(a.Key == "slow_start.duration_seconds" && n == 0) || n > r[1]:
				return invalid("'%s' value '%s' must be between '%d-%d' inclusive", a.Key, a.Value, r[0], r[1])
			}
		}
		if what == "Load balancer" && typ == "application" && a.Key == "load_balancing.cross_zone.enabled" && a.Value != "true" {
			return invalid("The value for 'load_balancing.cross_zone.enabled' must always be 'true' for an Application Load Balancer")
		}
	}
	if *set == nil {
		*set = map[string]string{}
	}
	for _, a := range in {
		(*set)[a.Key] = a.Value
	}
	return nil
}

type attrsIn struct {
	LoadBalancerArn, TargetGroupArn, ListenerArn string
	Attributes                                   []kv
}

// checkLogBucket: turning on access logs needs a bucket whose policy lets the log delivery
// write to it, as in AWS. Only the attributes of this call are looked at.
func (s *Service) checkLogBucket(c *core.Ctx, attrs []kv) error {
	var on bool
	var bucket string
	for _, a := range attrs {
		switch a.Key {
		case "access_logs.s3.enabled":
			on = a.Value == "true"
		case "access_logs.s3.bucket":
			bucket = a.Value
		}
	}
	if !on || bucket == "" {
		return nil
	}
	status, _, body := s.hub.Do(c.Account, c.Region, "s3", http.MethodGet, "/"+bucket+"?policy", nil, nil)
	if status == http.StatusOK && strings.Contains(string(body), "s3:PutObject") &&
		(strings.Contains(string(body), "elasticloadbalancing") || strings.Contains(string(body), "iam::")) {
		return nil
	}
	return errf("InvalidConfigurationRequest", "Access Denied for bucket: %s. Please check S3bucket permission", bucket)
}

// lbAttributes serves DescribeLoadBalancerAttributes and ModifyLoadBalancerAttributes.
func (s *Service) lbAttributes(c *core.Ctx, in *attrsIn) (any, error) {
	if err := s.checkLogBucket(c, in.Attributes); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := checkARN(c, in.LoadBalancerArn, "loadbalancer", true); err != nil {
		return nil, err
	}
	lb, err := s.lb(c, in.LoadBalancerArn)
	if err != nil {
		return nil, err
	}
	if err := setAttributes(&lb.Attrs, lbAttrs[lb.Type], lbAttrs, "Load balancer", lb.Type, in.Attributes); err != nil {
		return nil, err
	}
	return map[string]any{"Attributes": attributes(lbAttrs[lb.Type], lb.Attrs)}, nil
}

// tgAttributes serves DescribeTargetGroupAttributes and ModifyTargetGroupAttributes.
func (s *Service) tgAttributes(c *core.Ctx, in *attrsIn) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := checkARN(c, in.TargetGroupArn, "targetgroup", true); err != nil {
		return nil, err
	}
	g, err := s.group(c, in.TargetGroupArn)
	if err != nil {
		return nil, err
	}
	if err := g.checkAttrs(in.Attributes); err != nil {
		return nil, err
	}
	if err := setAttributes(&g.Attrs, g.defaults(), tgAttrs, "Target group", cmp.Or(g.Protocol, "Lambda"), in.Attributes); err != nil {
		return nil, err
	}
	return map[string]any{"Attributes": attributes(g.defaults(), g.Attrs)}, nil
}

// listenerAttributes serves DescribeListenerAttributes and ModifyListenerAttributes.
func (s *Service) listenerAttributes(c *core.Ctx, in *attrsIn) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	l, err := s.listener(c, in.ListenerArn)
	if err != nil {
		return nil, err
	}
	if err := setAttributes(&l.Attrs, listenerAttrs[l.Protocol], listenerAttrs, "Listener", l.Protocol, in.Attributes); err != nil {
		return nil, err
	}
	return map[string]any{"Attributes": attributes(listenerAttrs[l.Protocol], l.Attrs)}, nil
}

// defaults are the attributes a target group has unless set.
func (g *targetGroup) defaults() map[string]string {
	switch {
	case g.TargetType == "lambda":
		return tgAttrs["lambda"]
	case g.Protocol == "GENEVE":
		return tgAttrs["gateway"]
	case g.Protocol == "HTTP" || g.Protocol == "HTTPS":
		return tgAttrs["application"]
	}
	d := maps.Clone(tgAttrs["network"]) // client IPs are kept, except for IP targets over TCP and TLS
	d["preserve_client_ip.enabled"] = strconv.FormatBool(g.TargetType != "ip" || g.Protocol != "TCP" && g.Protocol != "TLS")
	return d
}

// checkAttrs refuses a batch that would leave anomaly mitigation on without the weighted random algorithm.
func (g *targetGroup) checkAttrs(in []kv) error {
	algo, anomaly, slow, sticky := g.attr("load_balancing.algorithm.type"), g.attr("load_balancing.algorithm.anomaly_mitigation"), g.attr("slow_start.duration_seconds"), g.attr("stickiness.enabled")
	for _, a := range in {
		switch a.Key {
		case "stickiness.type":
			layer7 := g.Protocol == "HTTP" || g.Protocol == "HTTPS"
			switch {
			case !slices.Contains([]string{"app_cookie", "lb_cookie", "source_ip"}, a.Value):
				return invalid("'Stickiness type' must be one of [app_cookie, lb_cookie, source_ip]")
			case layer7 == (a.Value == "source_ip"):
				return errf("InvalidConfigurationRequest", "Stickiness type '%s' is not supported for target groups with the %s protocol", a.Value, g.Protocol)
			}
		case "stickiness.enabled":
			sticky = a.Value
		case "slow_start.duration_seconds":
			slow = a.Value
		case "load_balancing.algorithm.type":
			if !slices.Contains([]string{"round_robin", "weighted_random", "least_outstanding_requests"}, a.Value) {
				return invalid("'Load balancer algorithm' must be one of [round_robin, weighted_random, least_outstanding_requests]")
			}
			algo = a.Value
		case "load_balancing.algorithm.anomaly_mitigation":
			anomaly = a.Value
		}
	}
	if n, _ := strconv.Atoi(slow); n > 0 && algo == "least_outstanding_requests" {
		return errf("InvalidConfigurationRequest", "You cannot enable both slow start and least outstanding requests algorithm on a target group")
	}
	if sticky == "true" && algo == "weighted_random" {
		return errf("InvalidConfigurationRequest", "You cannot have both stickiness and weighted random algorithm enabled on the same target group.")
	}
	if anomaly == "on" && algo != "weighted_random" {
		return errf("InvalidConfigurationRequest", "You cannot enable both anomaly mitigation and least outstanding requests algorithm on a target group")
	}
	return nil
}

func (g *targetGroup) attr(key string) string { return cmp.Or(g.Attrs[key], g.defaults()[key]) }

// ---- listeners ----

// checkListener validates a listener's protocol, port and certificate and
// fills in ELB's defaults.
func checkListener(lb *loadBalancer, l *listener) error {
	switch lb.Type {
	case "gateway":
		switch {
		case l.Port != nil:
			return invalid("A port cannot be specified for gateway listeners")
		case l.Protocol != "":
			return invalid("A protocol cannot be specified for gateway listeners")
		}
		l.SslPolicy, l.Certificates = "", nil
		return nil
	case "application":
		if l.Protocol != "HTTP" && l.Protocol != "HTTPS" {
			return invalid("Listener protocol '%s' must be one of 'HTTPS, HTTP'", l.Protocol)
		}
	default:
		if !slices.Contains([]string{"TCP", "TLS", "UDP", "TCP_UDP", "QUIC", "TCP_QUIC"}, l.Protocol) {
			return invalid("Listener protocol '%s' must be one of 'TCP_UDP, TLS, UDP, TCP, QUIC, TCP_QUIC'", l.Protocol)
		}
	}
	if p := portOf(l); p < 1 || p > 65535 {
		return invalid("A listener port between 1 and 65535 must be specified")
	}
	if l.Protocol != "HTTPS" && l.Protocol != "TLS" { // changing to HTTP drops the policy and certificate
		l.SslPolicy, l.Certificates = "", nil
		return nil
	}
	if len(l.Certificates) > 1 {
		return errf("TooManyCertificates", "Up to '1' certificate ARNs can be specified, but '%d' were specified", len(l.Certificates))
	}
	if l.Protocol == "HTTPS" && l.MutualAuthentication == nil {
		l.MutualAuthentication = &mtls{Mode: "off"}
	}
	if len(l.Certificates) == 0 || l.Certificates[0].CertificateArn == "" {
		return invalid("A certificate must be specified for %s listeners", l.Protocol)
	}
	l.SslPolicy = cmp.Or(l.SslPolicy, "ELBSecurityPolicy-2016-08")
	if !slices.ContainsFunc(sslPolicies, func(p sslPolicy) bool { return p.Name == l.SslPolicy }) {
		return errf("SSLPolicyNotFound", "SSL policy '%s' not found", l.SslPolicy)
	}
	l.Certificates = []cert{{CertificateArn: l.Certificates[0].CertificateArn}}
	return nil
}

type listenerIn struct {
	LoadBalancerArn, ListenerArn, Protocol, SslPolicy string
	Port                                              *int
	Certificates                                      []cert
	DefaultActions                                    []action
	AlpnPolicy                                        []string
	MutualAuthentication                              *mtls
	Tags                                              []kv
}

// clash finds another listener of l's load balancer on l's port; lock held.
func (s *Service) clash(l *listener) *listener {
	for _, x := range s.st.Listeners { // a gateway listener has no port, and a gateway load balancer has one listener
		if x.ListenerArn != l.ListenerArn && x.LoadBalancerArn == l.LoadBalancerArn && (l.Port == nil || portOf(x) == *l.Port) {
			return x
		}
	}
	return nil
}

// CertInUse tells IAM whether a listener uses a server certificate.
func (s *Service) CertInUse(arn string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, l := range s.st.Listeners {
		if slices.ContainsFunc(l.Certificates, func(ct cert) bool { return ct.CertificateArn == arn }) || slices.Contains(l.More, arn) {
			return true
		}
	}
	return false
}

// checkCerts refuses an IAM server certificate that IAM does not have. IAM
// checks for listeners (CertInUse) after it removes a certificate, so a
// listener made while a certificate is deleted ends up consistent either way.
// ACM certificates are not checked. Lock held (order: elbv2, then iam).
func (s *Service) checkCerts(arns ...string) error {
	iam, ok := s.hub.Service("iam").(interface{ ServerCertExists(arn string) bool })
	for _, arn := range arns {
		if ok && strings.Contains(arn, ":iam::") && strings.Contains(arn, ":server-certificate/") && !iam.ServerCertExists(arn) {
			return errf("CertificateNotFound", "Certificate '%s' not found", arn)
		}
	}
	return nil
}

// checkACM refuses a certificate ARN that ACM does not have, or that is no certificate ARN at all
// (IAM ones are checked by checkCerts). It calls ACM, so the caller must not hold the lock.
func (s *Service) checkACM(c *core.Ctx, certs []cert) error {
	for _, ct := range certs {
		svc, _, _, _, ok := core.ParseARN(ct.CertificateArn)
		switch {
		case ct.CertificateArn == "" || ok && svc == "iam":
		case !ok || svc != "acm":
			return errf("CertificateNotFound", "Certificate '%s' not found", ct.CertificateArn)
		case s.hub.Service("acm") != nil:
			if s.hub.Call(c.Account, c.Region, "CertificateManager", "DescribeCertificate", map[string]string{"CertificateArn": ct.CertificateArn}, nil) != nil {
				return errf("CertificateNotFound", "Certificate '%s' not found", ct.CertificateArn)
			}
		}
	}
	return nil
}

func (s *Service) createListener(c *core.Ctx, in *listenerIn) (any, error) {
	tags, err := tagMap(in.Tags)
	if err != nil {
		return nil, err
	}
	if len(in.Certificates) > 1 {
		return nil, errf("TooManyCertificates", "Up to '1' certificate ARNs can be specified, but '%d' were specified", len(in.Certificates))
	}
	if err := s.checkACM(c, in.Certificates); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	lb, err := s.lb(c, in.LoadBalancerArn)
	if err != nil {
		return nil, err
	}
	l := &listener{LoadBalancerArn: lb.LoadBalancerArn, Port: in.Port, Protocol: in.Protocol, SslPolicy: in.SslPolicy,
		Certificates: in.Certificates, AlpnPolicy: in.AlpnPolicy, MutualAuthentication: in.MutualAuthentication}
	if err := checkListener(lb, l); err != nil {
		return nil, err
	}
	if err := s.checkMTLS(c, l.MutualAuthentication); err != nil {
		return nil, err
	}
	for _, ct := range l.Certificates {
		if err := s.checkCerts(ct.CertificateArn); err != nil {
			return nil, err
		}
	}
	acts, err := s.actions(in.DefaultActions, l.Protocol)
	if err != nil {
		return nil, err
	}
	if x := s.clash(l); x != nil { // idempotent for the same settings
		if x.Protocol != l.Protocol || !reflect.DeepEqual(s.st.Rules[x.Rule].Actions, acts) {
			return nil, errf("DuplicateListener", "A listener already exists on this port for this load balancer '%s'", lb.LoadBalancerArn)
		}
		return map[string]any{"Listeners": []listener{s.listenerView(x)}}, nil
	}
	if len(s.listenersOf(lb.LoadBalancerArn)) >= 50 { // the limit listeners-per-*-load-balancer
		return nil, errf("TooManyListeners", "The maximum number of listeners on load balancer '%s' has been reached", lb.LoadBalancerArn)
	}
	l.ListenerArn = strings.Replace(lb.LoadBalancerArn, ":loadbalancer/", ":listener/", 1) + "/" + core.RandHex(8)
	l.Rule = strings.Replace(l.ListenerArn, ":listener/", ":listener-rule/", 1) + "/" + core.RandHex(8)
	s.st.Rules[l.Rule] = &rule{RuleArn: l.Rule, Priority: "default", IsDefault: true, Actions: acts, Listener: l.ListenerArn}
	s.st.Listeners[l.ListenerArn] = l
	s.st.Tags[l.ListenerArn] = tags
	s.bind(l)
	return map[string]any{"Listeners": []listener{s.listenerView(l)}}, nil
}

func (s *Service) modifyListener(c *core.Ctx, in *listenerIn) (any, error) {
	if len(in.Certificates) > 1 {
		return nil, errf("TooManyCertificates", "Up to '1' certificate ARNs can be specified, but '%d' were specified", len(in.Certificates))
	}
	if err := s.checkACM(c, in.Certificates); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	l, err := s.listener(c, in.ListenerArn)
	if err != nil {
		return nil, err
	}
	n := *l
	n.Port = cmp.Or(in.Port, n.Port)
	n.Protocol, n.SslPolicy = cmp.Or(in.Protocol, n.Protocol), cmp.Or(in.SslPolicy, n.SslPolicy)
	if in.Certificates != nil {
		n.Certificates = in.Certificates
	}
	if in.AlpnPolicy != nil {
		n.AlpnPolicy = in.AlpnPolicy
	}
	n.MutualAuthentication = cmp.Or(in.MutualAuthentication, n.MutualAuthentication)
	if err := checkListener(s.st.LBs[l.LoadBalancerArn], &n); err != nil {
		return nil, err
	}
	if err := s.checkMTLS(c, n.MutualAuthentication); err != nil {
		return nil, err
	}
	for _, ct := range n.Certificates {
		if err := s.checkCerts(ct.CertificateArn); err != nil {
			return nil, err
		}
	}
	if s.clash(&n) != nil {
		return nil, errf("DuplicateListener", "A listener already exists on this port for this load balancer '%s'", l.LoadBalancerArn)
	}
	if in.DefaultActions != nil {
		acts, err := s.actions(in.DefaultActions, n.Protocol)
		if err != nil {
			return nil, err
		}
		s.st.Rules[l.Rule].Actions = acts
	}
	moved := portOf(&n) != portOf(l) || n.Protocol != l.Protocol
	if moved {
		s.unbind(l)
	}
	*l = n
	if moved {
		s.bind(l)
	}
	return map[string]any{"Listeners": []listener{s.listenerView(l)}}, nil
}

// dropListener deletes a listener with its rules and closes its port; lock held.
func (s *Service) dropListener(l *listener) {
	s.unbind(l)
	for arn, ru := range s.st.Rules {
		if ru.Listener == l.ListenerArn {
			delete(s.st.Rules, arn)
			delete(s.st.Tags, arn)
		}
	}
	delete(s.st.Listeners, l.ListenerArn)
	delete(s.st.Tags, l.ListenerArn)
}

func (s *Service) deleteListener(c *core.Ctx, in *struct{ ListenerArn string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	l, err := s.listener(c, in.ListenerArn)
	if err != nil {
		if s.gone[in.ListenerArn] && core.AsError(err).Code == "ListenerNotFound" {
			return nil, nil // deleting a listener that was just deleted succeeds
		}
		return nil, err
	}
	s.dropListener(l)
	s.gone[l.ListenerArn] = true
	return nil, nil
}

// listenersOf lists a load balancer's listeners by port; lock held.
func (s *Service) listenersOf(lbArn string) []*listener {
	var out []*listener
	for _, l := range s.st.Listeners {
		if l.LoadBalancerArn == lbArn {
			out = append(out, l)
		}
	}
	slices.SortFunc(out, func(a, b *listener) int {
		return cmp.Or(cmp.Compare(portOf(a), portOf(b)), cmp.Compare(a.ListenerArn, b.ListenerArn))
	})
	return out
}

func (s *Service) describeListeners(c *core.Ctx, in *struct {
	LoadBalancerArn string
	ListenerArns    []string
	Marker          string
	PageSize        *int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var ls []*listener
	switch {
	case in.LoadBalancerArn != "":
		if _, err := s.lb(c, in.LoadBalancerArn); err != nil {
			return nil, err
		}
		ls = s.listenersOf(in.LoadBalancerArn)
	case len(in.ListenerArns) > 0:
		for _, arn := range in.ListenerArns {
			l, err := s.listeners(c, arn)
			if err != nil {
				return nil, err
			}
			ls = append(ls, l)
		}
	default:
		return nil, invalid("You must specify either listener ARNs or a load balancer ARN")
	}
	var out []listener
	for _, l := range ls {
		out = append(out, s.listenerView(l))
	}
	out, next, err := page(out, in.Marker, in.PageSize)
	if err != nil {
		return nil, err
	}
	return map[string]any{"Listeners": core.Listed[listener](out), "NextMarker": next}, nil
}

type certsIn struct {
	ListenerArn, Marker string
	Certificates        []cert
	PageSize            *int
}

func (s *Service) addListenerCertificates(c *core.Ctx, in *certsIn) (any, error) {
	if len(in.Certificates) > 1 {
		return nil, invalid("Up to '1' certificate ARNs can be specified, but '%d' were specified", len(in.Certificates))
	}
	s.mu.Lock()
	_, err := s.listener(c, in.ListenerArn)
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if err := s.checkACM(c, in.Certificates); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	l, err := s.listener(c, in.ListenerArn)
	if err != nil {
		return nil, err
	}
	for _, ct := range in.Certificates {
		if err := s.checkCerts(ct.CertificateArn); err != nil {
			return nil, err
		}
	}
	var more []string
	for _, ct := range in.Certificates {
		if !slices.Contains(l.More, ct.CertificateArn) {
			more = append(more, ct.CertificateArn)
		}
	}
	if len(l.More)+len(more) > 25 {
		return nil, errf("TooManyCertificates", "The maximum number of certificates has been reached")
	}
	l.More = append(l.More, more...)
	return map[string]any{"Certificates": certList(l.More, false)}, nil
}

func (s *Service) removeListenerCertificates(c *core.Ctx, in *certsIn) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	l, err := s.listener(c, in.ListenerArn)
	if err != nil {
		return nil, err
	}
	for _, ct := range in.Certificates {
		if slices.ContainsFunc(l.Certificates, func(d cert) bool { return d.CertificateArn == ct.CertificateArn }) {
			return nil, errf("OperationNotPermitted", "Default certificate cannot be removed")
		}
	}
	var keep []string
	for _, arn := range l.More {
		if !slices.ContainsFunc(in.Certificates, func(ct cert) bool { return ct.CertificateArn == arn }) {
			keep = append(keep, arn)
		}
	}
	l.More = keep
	return nil, nil
}

func (s *Service) describeListenerCertificates(c *core.Ctx, in *certsIn) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	l, err := s.listeners(c, in.ListenerArn)
	if err != nil {
		return nil, err
	}
	var all []string
	for _, ct := range l.Certificates {
		all = append(all, ct.CertificateArn)
	}
	out, next, err := page(append(certList(all, true), certList(l.More, false)...), in.Marker, in.PageSize)
	if err != nil {
		return nil, err
	}
	return map[string]any{"Certificates": out, "NextMarker": next}, nil
}

func certList(arns []string, isDefault bool) []cert {
	var out []cert
	for _, arn := range arns {
		out = append(out, cert{CertificateArn: arn, IsDefault: &isDefault})
	}
	return out
}

type sslPolicy struct {
	Name                       string
	SslProtocols               []string
	Ciphers                    []cipher
	SupportedLoadBalancerTypes []string
}

type cipher struct {
	Name     string
	Priority int
}

// sslPolicies are ELB's security policies, one per line of sslpolicies.txt (name|protocols|ciphers|load balancer types).
//
//go:embed sslpolicies.txt
var sslPolicyText string

var sslPolicies = func() []sslPolicy {
	var out []sslPolicy
	for _, line := range strings.Split(strings.TrimSpace(sslPolicyText), "\n") {
		f := strings.Split(line, "|")
		sp := sslPolicy{Name: f[0], SslProtocols: strings.Fields(f[1]), SupportedLoadBalancerTypes: strings.Fields(f[3])}
		for i, c := range strings.Fields(f[2]) {
			sp.Ciphers = append(sp.Ciphers, cipher{c, i + 1})
		}
		out = append(out, sp)
	}
	return out
}()

func (s *Service) describeSSLPolicies(c *core.Ctx, in *struct {
	Names                    []string
	LoadBalancerType, Marker string
	PageSize                 *int
}) (any, error) {
	var out []sslPolicy
	for _, p := range sslPolicies {
		if len(in.Names) == 0 || slices.Contains(in.Names, p.Name) {
			out = append(out, p)
		}
	}
	if len(out) < len(in.Names) {
		return nil, errf("SSLPolicyNotFound", "One or more SSL policies not found")
	}
	out, next, err := page(out, in.Marker, in.PageSize)
	if err != nil {
		return nil, err
	}
	return map[string]any{"SslPolicies": out, "NextMarker": next}, nil
}

// ---- actions and rules ----

var (
	contentTypes  = []string{"text/html", "application/json", "application/javascript", "text/css", "text/plain"}
	routingTypes  = []string{"forward", "redirect", "fixed-response"}
	redirectProto = regexp.MustCompile(`^(HTTPS?|#\{protocol\})$`)
	pathChars     = regexp.MustCompile(`^[A-Za-z0-9_\-.$/~"'@:+&()!*?%=;,]+$`)
	hostChars     = regexp.MustCompile(`^[A-Za-z0-9*?.-]+$`)
	methodChars   = regexp.MustCompile(`^[A-Z_-]+$`)
	headerChars   = regexp.MustCompile(`^[A-Za-z0-9_\-.$/~"'@:+&()!*?%=;,#]+$`)
)

// constraint is the ValidationError ELB gives for a request member that breaks its model.
func constraint(value, member, what string) error {
	return invalid("1 validation error detected: Value '%s' at '%s' failed to satisfy constraint: %s", value, member, what)
}

// compatible tells whether a listener of this protocol can forward to a target group of that one.
func compatible(listener, group string) bool {
	if group == "" { // a Lambda target group
		return listener == "HTTP" || listener == "HTTPS"
	}
	ok := map[string]string{"HTTP": "HTTP HTTPS", "HTTPS": "HTTP HTTPS", "TCP": "TCP TCP_UDP", "UDP": "UDP TCP_UDP",
		"TCP_UDP": "TCP_UDP", "TLS": "TCP TLS", "QUIC": "QUIC TCP_QUIC", "TCP_QUIC": "TCP_QUIC", "": "GENEVE"}
	return slices.Contains(strings.Fields(ok[listener]), group)
}

// actions validates actions and fills them in the way ELB echoes them: a
// forward's target group both ways, a redirect's defaults; lproto is the
// protocol of the listener the actions belong to; lock held.
func (s *Service) actions(in []action, lproto string) ([]action, error) {
	if len(in) == 0 {
		return nil, invalid("At least one action must be specified")
	}
	out := slices.Clone(in)
	for i := range out {
		a := &out[i]
		member := "actions." + strconv.Itoa(i+1) + ".member."
		switch a.Type {
		case "forward":
			if a.ForwardConfig == nil {
				if a.TargetGroupArn == "" {
					return nil, invalid("A target group ARN must be specified for forward actions")
				}
				a.ForwardConfig = &forward{TargetGroups: []weighted{{TargetGroupArn: a.TargetGroupArn}}}
			}
			f := *a.ForwardConfig
			f.TargetGroups = slices.Clone(f.TargetGroups)
			if len(f.TargetGroups) > 5 {
				return nil, invalid("You cannot specify more than 5 target groups per action")
			}
			var bad []string
			for j := range f.TargetGroups {
				t := &f.TargetGroups[j]
				g := s.st.Groups[t.TargetGroupArn]
				if g == nil {
					return nil, errf("TargetGroupNotFound", "Target group '%s' not found", t.TargetGroupArn)
				}
				if t.Weight != nil && (*t.Weight < 0 || *t.Weight > 999) {
					return nil, invalid("The weight for the target group must be between 1 and 999, inclusive")
				}
				if lproto != "" && !compatible(lproto, g.Protocol) {
					bad = append(bad, g.TargetGroupArn)
				}
				t.Weight = cmp.Or(t.Weight, new(1))
			}
			if len(bad) > 0 {
				return nil, errf("IncompatibleProtocols", "The listener and the following target groups have incompatible protocols: %s", strings.Join(bad, ", "))
			}
			if len(f.TargetGroups) == 1 {
				a.TargetGroupArn = f.TargetGroups[0].TargetGroupArn
			}
			if st := f.TargetGroupStickinessConfig; st != nil && st.Enabled && st.DurationSeconds == nil {
				return nil, invalid("You must provide a duration when enabling target group stickiness")
			}
			f.TargetGroupStickinessConfig = cmp.Or(f.TargetGroupStickinessConfig, &stickiness{})
			a.ForwardConfig = &f
		case "redirect":
			if a.RedirectConfig == nil {
				return nil, invalid("A redirect action needs a RedirectConfig with status code 'HTTP_301' or 'HTTP_302'")
			}
			r := *a.RedirectConfig
			if r.StatusCode != "HTTP_301" && r.StatusCode != "HTTP_302" {
				return nil, constraint(r.StatusCode, member+"redirectConfig.statusCode", "Member must satisfy enum value set: [HTTP_301, HTTP_302]")
			}
			if r.Protocol != "" && !redirectProto.MatchString(r.Protocol) {
				return nil, constraint(r.Protocol, member+"redirectConfig.protocol", `Member must satisfy regular expression pattern: ^(HTTPS?|#\{protocol\})$`)
			}
			if n, err := strconv.Atoi(r.Port); r.Port != "" && r.Port != "#{port}" && (err != nil || n < 1 || n > 65535) {
				return nil, errf("InvalidLoadBalancerAction", "The Port parameter must be either an integer between 1 and 65535 or '#{port}'.")
			}
			if r.Path != "" && (!strings.HasPrefix(r.Path, "/") || strings.Count(r.Path, "#{path}") > 1 || strings.Count(r.Path, "#{host}") > 1 || strings.Count(r.Path, "#{port}") > 1) {
				return nil, errf("InvalidLoadBalancerAction", "The Path parameter must be a valid path, should start with a '/', and may contain up to one of each of these placeholders: '#{path}', '#{host}', '#{port}'.")
			}
			r.Protocol, r.Port, r.Host = cmp.Or(r.Protocol, "#{protocol}"), cmp.Or(r.Port, "#{port}"), cmp.Or(r.Host, "#{host}")
			r.Path, r.Query = cmp.Or(r.Path, "/#{path}"), cmp.Or(r.Query, "#{query}")
			switch {
			case r.Protocol == "#{protocol}" && r.Port == "#{port}" && r.Host == "#{host}" && r.Path == "/#{path}" && r.Query == "#{query}":
				return nil, errf("InvalidLoadBalancerAction", "The redirect configuration is not valid because it creates a loop.")
			case lproto == "HTTPS" && r.Protocol == "HTTP":
				return nil, errf("InvalidLoadBalancerAction", "You cannot redirect HTTPS to HTTP.")
			}
			a.RedirectConfig = &r
		case "fixed-response":
			f := a.FixedResponseConfig
			if f == nil {
				return nil, invalid("A fixed-response action needs a FixedResponseConfig with a 2XX, 4XX or 5XX status code")
			}
			if !fixedCode.MatchString(f.StatusCode) {
				return nil, constraint(f.StatusCode, member+"fixedResponseConfig.statusCode", `Member must satisfy regular expression pattern: ^(2|4|5)\d\d$`)
			}
			if f.ContentType != "" && !slices.Contains(contentTypes, f.ContentType) {
				return nil, errf("InvalidLoadBalancerAction", "The ContentType must be one of:'text/html', 'application/json', 'application/javascript', 'text/css', 'text/plain'.")
			}
			fc := *f
			fc.ContentType = cmp.Or(fc.ContentType, "text/plain")
			a.FixedResponseConfig = &fc
		case "authenticate-oidc", "authenticate-cognito", "jwt-validation":
		default:
			return nil, invalid("Action type '%s' must be one of 'redirect, fixed-response, forward, authenticate-cognito, authenticate-oidc, jwt-validation'", a.Type)
		}
	}
	slices.SortStableFunc(out, func(a, b action) int { return cmp.Compare(or(a.Order, 0), or(b.Order, 0)) })
	var routes []string
	for _, a := range out {
		if slices.Contains(routingTypes, a.Type) {
			routes = append(routes, a.Type)
		}
	}
	for _, t := range routingTypes {
		if i := slices.Index(routes, t); i >= 0 && slices.Contains(routes[i+1:], t) {
			return nil, errf("InvalidLoadBalancerAction", "You cannot specify multiple of the following action type: '%s'", t)
		}
	}
	if len(routes) > 1 {
		// AWS lists them with forward last
		slices.SortFunc(routes, func(a, b string) int {
			return slices.Index([]string{"redirect", "fixed-response", "forward"}, a) - slices.Index([]string{"redirect", "fixed-response", "forward"}, b)
		})
		return nil, errf("InvalidLoadBalancerAction", "Action types '%s' cannot be specified together", strings.Join(routes, ","))
	}
	return out, nil
}

// conditions validates rule conditions; path and host patterns are echoed
// both in Values and in their config, as ELB does.
func conditions(in []condition) ([]condition, error) {
	switch {
	case in == nil:
		return nil, invalid("1 validation error detected: Value null at 'conditions' failed to satisfy constraint: Member must not be null")
	case len(in) == 0:
		return nil, invalid("A rule must have at least one condition")
	case len(in) > 5:
		return nil, invalid("You can specify up to 5 conditions")
	}
	out := slices.Clone(in)
	seen := map[string]bool{}
	nvalues, wildcards := 0, 0
	for i := range out {
		c := &out[i]
		var set bool
		var vals []string
		if len(c.Values) > 0 && c.Field != "path-pattern" && c.Field != "host-header" {
			return nil, invalid("'Values' is not supported for a condition of type '%s'", c.Field)
		}
		if seen[c.Field] && c.Field != "http-header" && c.Field != "query-string" {
			return nil, invalid("A rule can only have one '%s' condition", c.Field)
		}
		seen[c.Field] = true
		switch c.Field {
		case "path-pattern", "host-header":
			cfg := &c.PathPatternConfig
			if c.Field == "host-header" {
				cfg = &c.HostHeaderConfig
			}
			if *cfg == nil {
				*cfg = &values{Values: c.Values}
			}
			if c.Values == nil {
				c.Values = (*cfg).Values
			}
			if c.RegexValues == nil {
				c.RegexValues = (*cfg).RegexValues
			}
			set = len((*cfg).Values)+len((*cfg).RegexValues) > 0
			vals = (*cfg).Values
			for _, v := range (*cfg).RegexValues {
				if _, err := regexp.Compile(v); err != nil {
					return nil, invalid("One or more provided condition regex values are not valid")
				}
			}
			nvalues += len((*cfg).RegexValues)
		case "http-header":
			h := c.HttpHeaderConfig
			set = h != nil && h.HttpHeaderName != "" && len(h.Values)+len(h.RegexValues) > 0
			if h != nil {
				switch {
				case len(h.HttpHeaderName) > 40:
					return nil, invalid("Condition value for 'http-header' cannot contain more than 40 characters")
				case strings.EqualFold(h.HttpHeaderName, "host"):
					return nil, invalid("You cannot specify 'host' as an HTTP header name")
				case h.HttpHeaderName != "" && !headerChars.MatchString(h.HttpHeaderName):
					return nil, invalid("Condition value '%s' contains a character that is not valid", h.HttpHeaderName)
				}
				vals = h.Values
				for _, v := range h.RegexValues {
					if _, err := regexp.Compile(v); err != nil {
						return nil, invalid("One or more provided condition regex values are not valid")
					}
				}
				nvalues += len(h.RegexValues)
			}
		case "http-request-method":
			set = c.HttpRequestMethodConfig != nil && len(c.HttpRequestMethodConfig.Values) > 0
			if c.HttpRequestMethodConfig != nil {
				vals = c.HttpRequestMethodConfig.Values
			}
		case "query-string":
			set = c.QueryStringConfig != nil && len(c.QueryStringConfig.Values) > 0
			if c.QueryStringConfig != nil {
				nvalues += len(c.QueryStringConfig.Values)
			}
		case "source-ip":
			set = c.SourceIpConfig != nil && len(c.SourceIpConfig.Values) > 0
			if c.SourceIpConfig != nil {
				for _, v := range c.SourceIpConfig.Values {
					if _, _, err := net.ParseCIDR(v); err != nil {
						return nil, invalid("The specified value '%s' is not a valid CIDR block", v)
					}
				}
				nvalues += len(c.SourceIpConfig.Values)
			}
		default:
			return nil, invalid("Condition field '%s' must be one of '[http-header, http-request-method, host-header, path-pattern, query-string, source-ip]'", c.Field)
		}
		if !set {
			return nil, invalid("A '%s' condition must have values", c.Field)
		}
		for _, v := range vals {
			bad := false
			switch c.Field {
			case "path-pattern":
				bad = !pathChars.MatchString(v)
			case "host-header":
				bad = !hostChars.MatchString(v) || !strings.ContainsAny(v, ".*")
			case "http-request-method":
				bad = !methodChars.MatchString(v)
			}
			switch {
			case len(v) > 128:
				return nil, invalid("Condition value for '%s' cannot contain more than 128 characters", c.Field)
			case bad:
				return nil, invalid("Condition value '%s' contains a character that is not valid", v)
			}
			wildcards += strings.Count(v, "*") + strings.Count(v, "?")
		}
		nvalues += len(vals)
	}
	if nvalues > 5 {
		return nil, invalid("A rule can only have '5' condition values and regex values")
	}
	if wildcards > 6 {
		return nil, invalid("A rule can only have '6' condition wildcards")
	}
	return out, nil
}

func priority(ru *rule) int {
	if ru.IsDefault {
		return math.MaxInt
	}
	n, _ := strconv.Atoi(ru.Priority)
	return n
}

// rulesOf lists a listener's rules by priority, the default last; lock held.
func (s *Service) rulesOf(listenerArn string) []*rule {
	var out []*rule
	for _, ru := range s.st.Rules {
		if ru.Listener == listenerArn {
			out = append(out, ru)
		}
	}
	slices.SortFunc(out, func(a, b *rule) int { return cmp.Compare(priority(a), priority(b)) })
	return out
}

type ruleIn struct {
	ListenerArn, RuleArn string
	Priority             int
	Conditions           []condition
	Actions              []action
	Tags                 []kv
}

// checkPriority refuses a rule priority outside 1 to 50000.
func checkPriority(p int, member string) error {
	switch {
	case p < 1:
		return constraint(strconv.Itoa(p), member, "Member must have value greater than or equal to 1")
	case p > 50000:
		return constraint(strconv.Itoa(p), member, "Member must have value less than or equal to 50000")
	}
	return nil
}

func (s *Service) createRule(c *core.Ctx, in *ruleIn) (any, error) {
	if err := checkPriority(in.Priority, "priority"); err != nil {
		return nil, err
	}
	tags, err := tagMap(in.Tags)
	if err != nil {
		return nil, err
	}
	conds, err := conditions(in.Conditions)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	l, err := s.listener(c, in.ListenerArn)
	if err != nil {
		return nil, err
	}
	acts, err := s.actions(in.Actions, l.Protocol)
	if err != nil {
		return nil, err
	}
	p := strconv.Itoa(in.Priority)
	for _, ru := range s.st.Rules {
		if ru.Listener == l.ListenerArn && ru.Priority == p {
			return nil, errf("PriorityInUse", "Priority '%s' is currently in use", p)
		}
	}
	ru := &rule{RuleArn: strings.Replace(l.ListenerArn, ":listener/", ":listener-rule/", 1) + "/" + core.RandHex(8),
		Priority: p, Conditions: conds, Actions: acts, Listener: l.ListenerArn}
	s.st.Rules[ru.RuleArn] = ru
	s.st.Tags[ru.RuleArn] = tags
	return map[string]any{"Rules": []rule{*ru}}, nil
}

func (s *Service) describeRules(c *core.Ctx, in *struct {
	ListenerArn string
	RuleArns    []string
	Marker      string
	PageSize    *int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var rules []*rule
	switch {
	case in.ListenerArn != "":
		if _, err := s.listeners(c, in.ListenerArn); err != nil {
			return nil, err
		}
		rules = s.rulesOf(in.ListenerArn)
	case len(in.RuleArns) > 0:
		for _, arn := range in.RuleArns {
			ru, err := s.rules(c, arn)
			if err != nil {
				return nil, err
			}
			rules = append(rules, ru)
		}
	default:
		return nil, invalid("You must specify either listener rule ARNs or a listener ARN")
	}
	var out []rule
	for _, ru := range rules {
		out = append(out, *ru)
	}
	if in.ListenerArn == "" { // rules asked for by ARN are not paged
		return map[string]any{"Rules": out}, nil
	}
	out, next, err := page(out, in.Marker, in.PageSize)
	if err != nil {
		return nil, err
	}
	return map[string]any{"Rules": out, "NextMarker": next}, nil
}

// modifyRule changes conditions and actions; the default rule's actions are
// its listener's default actions.
func (s *Service) modifyRule(c *core.Ctx, in *ruleIn) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ru, err := s.rule(c, in.RuleArn)
	if err != nil {
		return nil, err
	}
	if ru.IsDefault {
		return nil, errf("OperationNotPermitted", "Default rule '%s' cannot be modified", ru.RuleArn)
	}
	n := *ru
	if in.Conditions != nil {
		if n.Conditions, err = conditions(in.Conditions); err != nil {
			return nil, err
		}
	}
	if in.Actions != nil {
		if n.Actions, err = s.actions(in.Actions, s.st.Listeners[ru.Listener].Protocol); err != nil {
			return nil, err
		}
	}
	*ru = n
	return map[string]any{"Rules": []rule{n}}, nil
}

func (s *Service) deleteRule(c *core.Ctx, in *ruleIn) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ru, err := s.rule(c, in.RuleArn)
	if err != nil {
		if core.AsError(err).Code == "RuleNotFound" {
			return nil, nil // DeleteRule is idempotent
		}
		return nil, err
	}
	if ru.IsDefault {
		return nil, errf("OperationNotPermitted", "Default rule '%s' cannot be deleted", ru.RuleArn)
	}
	delete(s.st.Rules, ru.RuleArn)
	delete(s.st.Tags, ru.RuleArn)
	return nil, nil
}

func (s *Service) setRulePriorities(c *core.Ctx, in *struct {
	RulePriorities []struct {
		RuleArn  string
		Priority int
	}
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := map[*rule]string{}
	for i, p := range in.RulePriorities {
		ru, err := s.rules(c, p.RuleArn)
		switch {
		case err != nil:
			return nil, err
		case ru.IsDefault:
			return nil, errf("OperationNotPermitted", "The priority of a default rule cannot be changed")
		}
		if err := checkPriority(p.Priority, "rulePriorities."+strconv.Itoa(i+1)+".member.priority"); err != nil {
			return nil, err
		}
		if slices.ContainsFunc(in.RulePriorities[:i], func(o struct {
			RuleArn  string
			Priority int
		}) bool {
			return o.Priority == p.Priority
		}) {
			return nil, invalid("Priority '%d' was provided multiple times", p.Priority)
		}
		next[ru] = strconv.Itoa(p.Priority)
	}
	for ru, p := range next { // a priority is in use when a rule keeps it, or moves to it too
		for _, o := range s.st.Rules {
			if o != ru && o.Listener == ru.Listener && !o.IsDefault && cmp.Or(next[o], o.Priority) == p {
				return nil, errf("PriorityInUse", "One or more priorities not found")
			}
		}
	}
	type setRule struct { // SetRulePriorities answers without Transforms
		RuleArn, Priority string
		Conditions        []condition `query:",empty"`
		Actions           []action
		IsDefault         bool
	}
	var out []*rule // in the order of the request
	for _, p := range in.RulePriorities {
		ru := s.st.Rules[p.RuleArn]
		ru.Priority = next[ru]
		out = append(out, ru)
	}
	var res []setRule
	for _, ru := range out {
		res = append(res, setRule{ru.RuleArn, ru.Priority, ru.Conditions, ru.Actions, ru.IsDefault})
	}
	return map[string]any{"Rules": res}, nil
}

// ---- target groups ----

var protocols = []string{"HTTP", "HTTPS", "TCP", "TLS", "UDP", "TCP_UDP", "GENEVE", "QUIC", "TCP_QUIC"}

type groupIn struct {
	Name, TargetGroupArn, Protocol, ProtocolVersion, VpcId, TargetType, IpAddressType string
	HealthCheckProtocol, HealthCheckPort, HealthCheckPath                             string
	Port, HealthCheckIntervalSeconds, HealthCheckTimeoutSeconds                       *int
	HealthyThresholdCount, UnhealthyThresholdCount                                    *int
	HealthCheckEnabled                                                                *bool
	Matcher                                                                           *struct{ HttpCode, GrpcCode string }
	Tags                                                                              []kv
}

// health applies the health check settings in; on create, unset ones get
// ELB's defaults for the protocol and target type.
func (g *targetGroup) health(in *groupIn, create bool) {
	if create {
		alb := g.Protocol == "HTTP" || g.Protocol == "HTTPS"
		hc, port, interval, timeout, path, code := "TCP", "traffic-port", 30, 10, "", ""
		switch hp := cmp.Or(in.HealthCheckProtocol, map[bool]string{true: g.Protocol}[alb]); {
		case g.TargetType == "lambda":
			hc, port, interval, timeout, path, code = "", "", 35, 30, "/", "200"
		case alb:
			hc, timeout, path, code = hp, 5, "/", "200"
			if g.ProtocolVersion = cmp.Or(g.ProtocolVersion, "HTTP1"); g.ProtocolVersion == "GRPC" {
				path, code = "/AWS.ALB/healthcheck", ""
				g.Matcher = &struct{ HttpCode, GrpcCode string }{GrpcCode: "12"}
			}
		case hp == "HTTP" || hp == "HTTPS":
			hc, timeout, path, code = hp, map[string]int{"HTTP": 6, "HTTPS": 10}[hp], "/", "200-399"
		}
		if g.Protocol == "GENEVE" {
			port, interval, timeout = "80", 10, 5
		}
		g.HealthCheckEnabled = g.TargetType != "lambda"
		g.HealthCheckProtocol, g.HealthCheckPort, g.HealthCheckPath = hc, port, path
		g.HealthCheckIntervalSeconds, g.HealthCheckTimeoutSeconds = interval, timeout
		g.HealthyThresholdCount, g.UnhealthyThresholdCount = 5, 2
		if code != "" {
			g.Matcher = &struct{ HttpCode, GrpcCode string }{HttpCode: code}
		}
	}
	g.HealthCheckEnabled = or(in.HealthCheckEnabled, g.HealthCheckEnabled)
	g.HealthCheckProtocol = cmp.Or(in.HealthCheckProtocol, g.HealthCheckProtocol)
	g.HealthCheckPort = cmp.Or(in.HealthCheckPort, g.HealthCheckPort)
	g.HealthCheckPath = cmp.Or(in.HealthCheckPath, g.HealthCheckPath)
	g.HealthCheckIntervalSeconds = or(in.HealthCheckIntervalSeconds, g.HealthCheckIntervalSeconds)
	g.HealthCheckTimeoutSeconds = or(in.HealthCheckTimeoutSeconds, g.HealthCheckTimeoutSeconds)
	g.HealthyThresholdCount = or(in.HealthyThresholdCount, g.HealthyThresholdCount)
	g.UnhealthyThresholdCount = or(in.UnhealthyThresholdCount, g.UnhealthyThresholdCount)
	g.Matcher = cmp.Or(in.Matcher, g.Matcher)
}

// checkHealthPort refuses a HealthCheckPort that is not "traffic-port" or a port from 1 to 65535.
func checkHealthPort(p string) error {
	if n, err := strconv.Atoi(p); p != "" && p != "traffic-port" && (err != nil || n < 1 || n > 65535) {
		return invalid("Health check port '%s' must be within '1-65535' or 'traffic-port'", p)
	}
	return nil
}

var pathRE = regexp.MustCompile(`^/[\x21-\x7e]*$`)

func layer7(p string) bool { return p == "HTTP" || p == "HTTPS" }

// checkHealth refuses health check settings that ELB refuses; g has the settings applied.
// old is the group before a modify, nil on create.
func checkHealth(g targetGroup, in *groupIn, old *targetGroup) error {
	hc := g.HealthCheckProtocol
	switch {
	case g.TargetType == "lambda" || !g.HealthCheckEnabled:
		return nil
	case layer7(g.Protocol) && !layer7(hc):
		return invalid("Health check protocol '%s' must be one of 'HTTP, HTTPS'", hc)
	case !layer7(hc) && in.HealthCheckPath != "":
		return errf("InvalidConfigurationRequest", "Health check paths are not supported for %s health checks", hc)
	case layer7(hc) && !pathRE.MatchString(g.HealthCheckPath):
		return invalid("Health check path '%s' must begin with a '/' character and can only contain printable ASCII characters, without spaces", g.HealthCheckPath)
	case old != nil && layer7(hc) && !layer7(old.HealthCheckProtocol) && in.Matcher == nil:
		return invalid("Path and return code are required for layer 7 health checks.")
	case g.HealthCheckIntervalSeconds < g.HealthCheckTimeoutSeconds: // an equal pair is accepted, whatever the message says
		return invalid("Health check interval must be greater than the timeout.")
	}
	return nil
}

func (s *Service) createTargetGroup(c *core.Ctx, in *groupIn) (any, error) {
	typ := cmp.Or(in.TargetType, "instance")
	switch {
	case len(in.Name) > 32:
		return nil, invalid("Target group name '%s' cannot be longer than '32' characters", in.Name)
	case !nameRE.MatchString(in.Name):
		return nil, invalid("Target group name '%s' must have at most 32 alphanumeric characters or hyphens, and must not begin or end with a hyphen", in.Name)
	case !slices.Contains([]string{"instance", "ip", "lambda", "alb"}, typ):
		return nil, constraint(typ, "targetType", "Member must satisfy enum value set: [lambda, ip, instance, alb]")
	case typ == "lambda" && in.Protocol != "":
		return nil, invalid("Protocol cannot be specified for target groups with target type 'lambda'")
	case typ == "lambda" && in.Port != nil:
		return nil, invalid("Port cannot be specified for target groups with target type 'lambda'")
	case typ == "lambda" && in.VpcId != "":
		return nil, invalid("VPC ID cannot be specified for target groups with target type 'lambda'")
	case typ != "lambda" && in.Protocol == "":
		return nil, invalid("A protocol must be specified")
	case typ != "lambda" && in.VpcId == "":
		return nil, invalid("A VPC ID must be specified")
	case typ != "lambda" && in.Port == nil:
		return nil, invalid("A port must be specified")
	case typ == "alb" && (in.Protocol == "HTTP" || in.Protocol == "HTTPS"):
		return nil, errf("InvalidConfigurationRequest", "Target type 'alb' is not supported for target groups with %s protocol", in.Protocol)
	case in.Protocol != "" && !slices.Contains(protocols, in.Protocol):
		return nil, invalid("Protocol '%s' must be one of '%s'", in.Protocol, strings.Join(protocols, ", "))
	case in.ProtocolVersion != "" && in.Protocol != "HTTP" && in.Protocol != "HTTPS":
		return nil, errf("InvalidConfigurationRequest", "You cannot specify the protocol version for a target group with the '%s' protocol", in.Protocol)
	}
	if err := checkHealthPort(in.HealthCheckPort); err != nil {
		return nil, err
	}
	tags, err := tagMap(in.Tags)
	if err != nil {
		return nil, err
	}
	g := &targetGroup{TargetGroupName: in.Name, Protocol: in.Protocol, ProtocolVersion: in.ProtocolVersion, Port: in.Port,
		VpcId: in.VpcId, TargetType: typ, IpAddressType: in.IpAddressType}
	g.IpAddressType = cmp.Or(g.IpAddressType, "ipv4")
	g.health(in, true)
	if err := checkHealth(*g, in, nil); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, x := range s.st.Groups {
		if mine(c, x.TargetGroupArn) && x.TargetGroupName == in.Name { // idempotent for the same settings
			if x.Protocol != g.Protocol || or(x.Port, 0) != or(g.Port, 0) || x.VpcId != g.VpcId || x.TargetType != g.TargetType ||
				x.HealthCheckEnabled != g.HealthCheckEnabled || x.HealthCheckProtocol != g.HealthCheckProtocol || x.HealthCheckPort != g.HealthCheckPort ||
				x.HealthCheckPath != g.HealthCheckPath || x.HealthCheckIntervalSeconds != g.HealthCheckIntervalSeconds ||
				x.HealthCheckTimeoutSeconds != g.HealthCheckTimeoutSeconds || x.HealthyThresholdCount != g.HealthyThresholdCount ||
				x.UnhealthyThresholdCount != g.UnhealthyThresholdCount || !reflect.DeepEqual(x.Matcher, g.Matcher) {
				return nil, errf("DuplicateTargetGroupName", "A target group with the same name '%s' exists, but with different settings", in.Name)
			}
			return map[string]any{"TargetGroups": []targetGroup{s.groupView(x, s.usage())}}, nil
		}
	}
	g.TargetGroupArn = c.ARN("elasticloadbalancing", "targetgroup/"+in.Name+"/"+core.RandHex(8))
	s.st.Groups[g.TargetGroupArn] = g
	s.st.Tags[g.TargetGroupArn] = tags
	return map[string]any{"TargetGroups": []targetGroup{s.groupView(g, nil)}}, nil
}

// usage maps each target group to the load balancers whose listeners or
// rules forward to it; lock held.
func (s *Service) usage() map[string][]string {
	out := map[string][]string{}
	for _, ru := range s.st.Rules {
		l := s.st.Listeners[ru.Listener]
		for _, a := range ru.Actions {
			if l == nil || a.ForwardConfig == nil {
				continue
			}
			for _, t := range a.ForwardConfig.TargetGroups {
				if !slices.Contains(out[t.TargetGroupArn], l.LoadBalancerArn) {
					out[t.TargetGroupArn] = append(out[t.TargetGroupArn], l.LoadBalancerArn)
				}
			}
		}
	}
	return out
}

func (s *Service) describeTargetGroups(c *core.Ctx, in *struct {
	LoadBalancerArn, Marker string
	TargetGroupArns, Names  []string
	PageSize                *int
}) (any, error) {
	given := 0
	for _, set := range []bool{in.LoadBalancerArn != "", len(in.TargetGroupArns) > 0, len(in.Names) > 0} {
		if set {
			given++
		}
	}
	switch {
	case given > 1:
		return nil, invalid("Target group names, target group ARNs, and a load balancer ARN cannot be specified at the same time")
	case max(len(in.TargetGroupArns), len(in.Names)) > 20:
		return nil, invalid("You cannot describe more than '20' target groups at a time")
	}
	if in.LoadBalancerArn != "" {
		if err := checkARN(c, in.LoadBalancerArn, "loadbalancer", false); err != nil {
			return nil, err
		}
	}
	for _, arn := range in.TargetGroupArns {
		if err := checkARN(c, arn, "targetgroup", false); err != nil {
			return nil, err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if in.LoadBalancerArn != "" {
		if _, err := s.lb(c, in.LoadBalancerArn); err != nil {
			return nil, err
		}
	}
	used := s.usage()
	var out []targetGroup
	for _, g := range s.st.Groups {
		if mine(c, g.TargetGroupArn) && (len(in.TargetGroupArns)+len(in.Names) == 0 ||
			slices.Contains(in.TargetGroupArns, g.TargetGroupArn) || slices.Contains(in.Names, g.TargetGroupName)) &&
			(in.LoadBalancerArn == "" || slices.Contains(used[g.TargetGroupArn], in.LoadBalancerArn)) {
			out = append(out, s.groupView(g, used))
		}
	}
	if len(out) < len(in.TargetGroupArns)+len(in.Names) {
		return nil, errf("TargetGroupNotFound", "One or more target groups not found")
	}
	slices.SortFunc(out, func(a, b targetGroup) int { return cmp.Compare(a.TargetGroupName, b.TargetGroupName) })
	out, next, err := page(out, in.Marker, in.PageSize)
	if err != nil {
		return nil, err
	}
	return map[string]any{"TargetGroups": core.Listed[targetGroup](out), "NextMarker": next}, nil
}

func (s *Service) modifyTargetGroup(c *core.Ctx, in *groupIn) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g, err := s.group(c, in.TargetGroupArn)
	if err != nil {
		return nil, err
	}
	if err := checkHealthPort(in.HealthCheckPort); err != nil {
		return nil, err
	}
	n := *g
	n.health(in, false)
	if err := checkHealth(n, in, g); err != nil {
		return nil, err
	}
	*g = n
	return map[string]any{"TargetGroups": []targetGroup{s.groupView(g, s.usage())}}, nil
}

// deleteTargetGroup refuses a group in use; deleting one that is gone succeeds.
func (s *Service) deleteTargetGroup(c *core.Ctx, in *groupIn) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g, err := s.group(c, in.TargetGroupArn)
	if err != nil {
		if core.AsError(err).Code == "TargetGroupNotFound" {
			return nil, nil
		}
		return nil, err
	}
	if len(s.usage()[g.TargetGroupArn]) > 0 {
		return nil, errf("ResourceInUse", "Target group '%s' is currently in use by a listener or a rule", g.TargetGroupArn)
	}
	delete(s.st.Groups, g.TargetGroupArn)
	delete(s.st.Tags, g.TargetGroupArn)
	delete(s.rr, g.TargetGroupArn)
	return nil, nil
}

type targetRef struct {
	Id, AvailabilityZone string
	Port                 *int
}

type targetsIn struct {
	TargetGroupArn string
	Include        []string
	Targets        []targetRef
}

// noLambdaPort refuses a port on a target of a Lambda target group.
func noLambdaPort(g *targetGroup, ts []targetRef) error {
	if g.TargetType == "lambda" && slices.ContainsFunc(ts, func(t targetRef) bool { return t.Port != nil }) {
		return invalid("Port cannot be specified for Lambda function targets")
	}
	return nil
}

var (
	instanceRE = regexp.MustCompile(`^i-[0-9a-f]{8}([0-9a-f]{9})?$`) // the id EC2 gives an instance: 8 or 17 hex digits
	rfc6598    = netip.MustParsePrefix("100.64.0.0/10")
)

// checkTargets refuses targets that do not fit the group's target type and returns each one's
// zone ("all" when it has none). It asks EC2 (no lock held) about instances and subnets.
func (s *Service) checkTargets(c *core.Ctx, g targetGroup, in *targetsIn) ([]string, error) {
	if err := noLambdaPort(&g, in.Targets); err != nil {
		return nil, err
	}
	var zones []string
	var subnets struct {
		Subnets []struct {
			CIDR string `xml:"cidrBlock"`
			Zone string `xml:"availabilityZone"`
		} `xml:"subnetSet>item"`
	}
	if g.TargetType == "ip" && g.VpcId != "" {
		s.ec2(c, url.Values{"Action": {"DescribeSubnets"}, "Filter.1.Name": {"vpc-id"}, "Filter.1.Value.1": {g.VpcId}}, &subnets)
	}
	for i, t := range in.Targets {
		if t.Port != nil && (*t.Port < 1 || *t.Port > 65535) {
			cons := "Member must have value greater than or equal to 1"
			if *t.Port > 65535 {
				cons = "Member must have value less than or equal to 65535"
			}
			return nil, constraint(strconv.Itoa(*t.Port), "targets."+strconv.Itoa(i+1)+".member.port", cons)
		}
		zone := t.AvailabilityZone
		_, _, _, res, isARN := core.ParseARN(t.Id)
		switch g.TargetType {
		case "ip":
			addr, err := netip.ParseAddr(t.Id)
			if err != nil || !addr.Is4() {
				return nil, invalid("The IP address '%s' is not a valid IPv4 address", t.Id)
			}
			inVPC := false
			for _, sn := range subnets.Subnets {
				if p, err := netip.ParsePrefix(sn.CIDR); err == nil && p.Contains(addr) {
					inVPC, zone = true, cmp.Or(zone, sn.Zone)
				}
			}
			// ponytail: loopback is allowed, unlike AWS, because targets of pogi run on 127.0.0.1
			if !inVPC && !addr.IsPrivate() && !addr.IsLoopback() && !rfc6598.Contains(addr) {
				return nil, invalid("The IP address '%s' is not allowed, as it must be an address from a VPC subnet, RFC1918, or RFC6598", t.Id)
			}
		case "instance":
			if !instanceRE.MatchString(t.Id) {
				return nil, invalid("Instance ID '%s' is not valid", t.Id)
			}
			var r struct {
				Zones []string `xml:"reservationSet>item>instancesSet>item>placement>availabilityZone"`
			}
			if s.ec2(c, url.Values{"Action": {"DescribeInstances"}, "Filter.1.Name": {"instance-id"}, "Filter.1.Value.1": {t.Id}}, &r) {
				if len(r.Zones) == 0 {
					return nil, invalid("The following targets are not valid instances: '%s'", t.Id)
				}
				zone = cmp.Or(zone, r.Zones[0])
			}
		case "lambda":
			if !strings.HasPrefix(res, "function:") {
				return nil, invalid("Invalid Lambda function ARN")
			}
			zone = "all"
		case "alb":
			if !isARN {
				return nil, invalid("Target '%s' is not a valid load balancer ARN", t.Id)
			}
			zone = "all"
		}
		zones = append(zones, cmp.Or(zone, "all"))
	}
	return zones, nil
}

// find returns the registered target id:port; lock held.
func (g *targetGroup) find(id string, port int) *target {
	if port == 0 {
		port = or(g.Port, 0)
	}
	for _, t := range g.Targets {
		if t.Id == id && t.Port == port {
			return t
		}
	}
	return nil
}

func (t *target) set(state, reason, desc string) {
	t.State, t.Reason, t.Description = state, reason, desc
}

func (s *Service) registerTargets(c *core.Ctx, in *targetsIn) (any, error) {
	s.mu.Lock()
	g, err := s.group(c, in.TargetGroupArn)
	var snap targetGroup
	if err == nil {
		snap = *g
	}
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if len(in.Targets) == 0 {
		return nil, invalid("1 validation error detected: Value null at 'targets' failed to satisfy constraint: Member must not be null")
	}
	zones, err := s.checkTargets(c, snap, in)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if g, err = s.group(c, in.TargetGroupArn); err != nil {
		return nil, err
	}
	var add []*target
	for i, x := range in.Targets {
		port := or(x.Port, or(g.Port, 0))
		if g.TargetType == "lambda" {
			port = 0
		}
		if t := g.find(x.Id, port); t != nil && t.State != "draining" {
			continue
		}
		add = append(add, &target{Id: x.Id, Port: port, Zone: zones[i]})
	}
	limit := 1000
	if g.TargetType == "lambda" {
		limit = 1
	}
	if n := len(g.Targets) + len(add); n > limit {
		return nil, errf("TooManyTargets", "The maximum number of targets on target group '%s' has been reached", g.TargetGroupArn)
	}
	for _, n := range add {
		t := g.find(n.Id, n.Port)
		if t == nil {
			t = n
			g.Targets = append(g.Targets, t)
		}
		t.set("initial", "Elb.RegistrationInProgress", "Target registration is in progress")
		t.ok, t.bad, t.next = 0, 0, time.Time{}
	}
	return nil, nil
}

// deregisterTargets drains targets for the group's deregistration delay;
// targets of a group no load balancer uses go at once.
func (s *Service) deregisterTargets(c *core.Ctx, in *targetsIn) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g, err := s.group(c, in.TargetGroupArn)
	if err != nil {
		return nil, err
	}
	if err := noLambdaPort(g, in.Targets); err != nil {
		return nil, err
	}
	for _, x := range in.Targets {
		if _, _, _, res, _ := core.ParseARN(x.Id); g.TargetType == "lambda" && !strings.HasPrefix(res, "function:") {
			return nil, invalid("Invalid Lambda function ARN")
		}
	}
	delay, _ := strconv.Atoi(g.attr("deregistration_delay.timeout_seconds"))
	used := len(s.usage()[g.TargetGroupArn]) > 0
	for _, x := range in.Targets {
		t := g.find(x.Id, or(x.Port, 0))
		if t == nil {
			continue
		}
		if delay == 0 || !used {
			g.Targets = slices.DeleteFunc(slices.Clone(g.Targets), func(x *target) bool { return x == t })
			continue
		}
		t.set("draining", "Target.DeregistrationInProgress", "Target deregistration is in progress")
		t.Until = time.Now().Add(time.Duration(delay) * time.Second)
	}
	return nil, nil
}

type healthDesc struct {
	Target struct {
		Id               string
		Port             *int
		AvailabilityZone string
	}
	HealthCheckPort        string
	TargetHealth           struct{ State, Reason, Description string }
	AnomalyDetection       *struct{ Result, MitigationInEffect string }
	AdministrativeOverride *struct{ State, Reason, Description string }
}

func (s *Service) describeTargetHealth(c *core.Ctx, in *targetsIn) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g, err := s.group(c, in.TargetGroupArn)
	if err != nil {
		return nil, err
	}
	if err := noLambdaPort(g, in.Targets); err != nil {
		return nil, err
	}
	used := len(s.usage()[g.TargetGroupArn]) > 0
	describe := func(id string, port int, t *target) healthDesc {
		var d healthDesc
		d.Target.Id, d.Target.Port = id, &port
		if port == 0 {
			d.Target.Port = nil
		}
		if g.HealthCheckPort != "" {
			d.HealthCheckPort = g.HealthCheckPort
			if d.HealthCheckPort == "traffic-port" {
				d.HealthCheckPort = strconv.Itoa(port)
			}
		}
		h := &d.TargetHealth
		switch {
		case t == nil:
			h.State, h.Reason, h.Description = "unused", "Target.NotRegistered", "Target is not registered to the target group"
		case !used && t.State != "draining":
			d.Target.AvailabilityZone = t.Zone
			h.State, h.Reason, h.Description = "unused", "Target.NotInUse", "Target group is not configured to receive traffic from the load balancer"
		default:
			d.Target.AvailabilityZone = t.Zone
			h.State, h.Reason, h.Description = t.State, t.Reason, t.Description
		}
		if t != nil && g.TargetType == "lambda" {
			d.AdministrativeOverride = &struct{ State, Reason, Description string }{"no_override", "AdministrativeOverride.NoOverride", "No override is currently active on target"}
		}
		if slices.Contains(in.Include, "AnomalyDetection") {
			d.AnomalyDetection = &struct{ Result, MitigationInEffect string }{"normal", "no"}
		}
		return d
	}
	var out []healthDesc
	if len(in.Targets) == 0 {
		for _, t := range g.Targets {
			out = append(out, describe(t.Id, t.Port, t))
		}
	}
	for _, q := range in.Targets {
		port := or(q.Port, or(g.Port, 0))
		if g.TargetType == "lambda" {
			port = 0
		}
		out = append(out, describe(q.Id, port, g.find(q.Id, port)))
	}
	return map[string]any{"TargetHealthDescriptions": core.Listed[healthDesc](out)}, nil
}

// ---- tags ----

var tagRE = regexp.MustCompile(`^([\p{L}\p{Z}\p{N}_.:/=+\-@]*)$`)

func tagMap(tags []kv) (map[string]string, error) {
	m := map[string]string{}
	for i, t := range tags {
		for _, f := range [][2]string{{"key", t.Key}, {"value", t.Value}} {
			if !tagRE.MatchString(f[1]) {
				return nil, invalid("1 validation error detected: Value '%s' at 'tags.%d.member.%s' failed to satisfy constraint: Member must satisfy regular expression pattern: ^([\\p{L}\\p{Z}\\p{N}_.:/=+\\-@]*)$", f[1], i+1, f[0])
			}
		}
		if _, dup := m[t.Key]; dup {
			return nil, errf("DuplicateTagKeys", "Tag key '%s' has two values, but tag keys must have exactly one value", t.Key)
		}
		if strings.HasPrefix(strings.ToLower(t.Key), "aws:") {
			return nil, invalid("Tag key '%s' cannot start with 'aws:'", t.Key)
		}
		m[t.Key] = t.Value
	}
	if len(m) > 50 {
		return nil, errf("TooManyTags", "The specified resource contains too many tags")
	}
	return m, nil
}

// taggable checks that a resource exists, with the error ELB gives; lock held.
func (s *Service) taggable(c *core.Ctx, arn string) error {
	_, _, _, res, _ := core.ParseARN(arn)
	kind, _, _ := strings.Cut(res, "/")
	var err error
	switch kind {
	case "loadbalancer":
		if _, err = s.lb(c, arn); err != nil && core.AsError(err).Code == "LoadBalancerNotFound" {
			err = errf("LoadBalancerNotFound", "One or more load balancers not found")
		}
	case "listener":
		_, err = s.listeners(c, arn)
	case "listener-rule":
		_, err = s.rules(c, arn)
	case "targetgroup":
		_, err = s.group(c, arn)
	case "truststore":
		if _, err = s.trustStore(c, arn); err != nil && core.AsError(err).Code == "TrustStoreNotFound" {
			err = errf("TrustStoreNotFound", "One or more trust stores not found")
		}
	default:
		err = invalid("'%s' is not a valid load balancer, listener, rule or target group ARN", arn)
	}
	return err
}

type tagsIn struct {
	ResourceArns, TagKeys []string
	Tags                  []kv
}

func (s *Service) addTags(c *core.Ctx, in *tagsIn) (any, error) {
	tags, err := tagMap(in.Tags)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	next := map[string]map[string]string{}
	for _, arn := range in.ResourceArns {
		if err := s.taggable(c, arn); err != nil {
			return nil, err
		}
		m := maps.Clone(s.st.Tags[arn])
		if m == nil {
			m = map[string]string{}
		}
		if maps.Copy(m, tags); len(m) > 50 {
			return nil, errf("TooManyTags", "The specified resource contains too many tags")
		}
		next[arn] = m
	}
	maps.Copy(s.st.Tags, next)
	return nil, nil
}

func (s *Service) removeTags(c *core.Ctx, in *tagsIn) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, arn := range in.ResourceArns {
		if err := s.taggable(c, arn); err != nil {
			return nil, err
		}
	}
	for _, arn := range in.ResourceArns {
		for _, k := range in.TagKeys {
			delete(s.st.Tags[arn], k)
		}
	}
	return nil, nil
}

func kvs(m map[string]string) []kv {
	var out []kv
	for _, k := range core.SortedKeys(m) {
		out = append(out, kv{k, m[k]})
	}
	return out
}

func (s *Service) describeTags(c *core.Ctx, in *tagsIn) (any, error) {
	if len(in.ResourceArns) > 20 {
		return nil, invalid("Cannot have more than 20 resources described")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	type tagDesc struct {
		ResourceArn string
		Tags        []kv `query:",empty"`
	}
	var out []tagDesc
	for _, arn := range in.ResourceArns {
		if err := s.taggable(c, arn); err != nil {
			return nil, err
		}
		out = append(out, tagDesc{arn, kvs(s.st.Tags[arn])})
	}
	return map[string]any{"TagDescriptions": core.Listed[tagDesc](out)}, nil
}

var limits = table(`target-groups=3000 targets-per-application-load-balancer=1000 listeners-per-application-load-balancer=50
	rules-per-application-load-balancer=100 rules-per-network-load-balancer=100 network-load-balancers=50 targets-per-network-load-balancer=3000
	targets-per-availability-zone-per-network-load-balancer=500 listeners-per-network-load-balancer=50 condition-values-per-alb-rule=5
	condition-wildcards-per-alb-rule=6 target-groups-per-application-load-balancer=100 target-groups-per-network-load-balancer=100
	target-groups-per-action-on-application-load-balancer=5 target-groups-per-action-on-network-load-balancer=5
	certificates-per-application-load-balancer=25 certificates-per-network-load-balancer=25 targets-per-target-group=1000
	target-id-registrations-per-application-load-balancer=1000 network-load-balancer-enis-per-vpc=1200 ca-certificates-per-trust-store=25
	revocations-per-trust-store=30 revoked-entries-per-trust-store=500000 trust-stores=20 ca-certificates-subject-size-per-trust-store=10000
	network-load-balancer-capacity-units=0 application-load-balancer-capacity-units=0 gateway-load-balancer-capacity-units=0
	application-load-balancers=50 gateway-load-balancers=100 gateway-load-balancers-per-vpc=100 geneve-target-groups=100
	targets-per-availability-zone-per-gateway-load-balancer=300`)

// describeAccountLimits reports ELB's default quotas. ponytail: not enforced.
func (s *Service) describeAccountLimits(c *core.Ctx, in *struct {
	Marker   string
	PageSize *int
}) (any, error) {
	var out []struct{ Name, Max string }
	for _, k := range core.SortedKeys(limits) {
		out = append(out, struct{ Name, Max string }{k, limits[k]})
	}
	out, next, err := page(out, in.Marker, in.PageSize)
	if err != nil {
		return nil, err
	}
	return map[string]any{"Limits": out, "NextMarker": next}, nil
}

// ---- console ----

// Resources lists load balancers (with the ports serving their listeners)
// and target groups for the console.
func (s *Service) Resources() []core.Table {
	s.mu.Lock()
	defer s.mu.Unlock()
	lbs := core.Table{Name: "Load balancers", Columns: []string{"Name", "Type", "State", "DNS name", "Listeners", "Account"}}
	for _, arn := range core.SortedKeys(s.st.LBs) {
		lb := s.st.LBs[arn]
		var ls []string
		for _, l := range s.listenersOf(arn) {
			x := l.Protocol + ":" + strconv.Itoa(portOf(l))
			if p := lb.Pogi.Ports[portOf(l)]; p != 0 {
				x += " → 127.0.0.1:" + strconv.Itoa(p)
			}
			ls = append(ls, x)
		}
		_, _, account, _, _ := core.ParseARN(arn)
		lbs.Rows = append(lbs.Rows, []string{lb.LoadBalancerName, lb.Type, lb.State.Code, lb.DNSName, strings.Join(ls, ", "), account})
	}
	tgs := core.Table{Name: "Target groups", Columns: []string{"Name", "Target type", "Protocol", "Port", "Healthy", "Account"}}
	for _, arn := range core.SortedKeys(s.st.Groups) {
		g := s.st.Groups[arn]
		healthy := 0
		for _, t := range g.Targets {
			if t.State == "healthy" {
				healthy++
			}
		}
		_, _, account, _, _ := core.ParseARN(arn)
		tgs.Rows = append(tgs.Rows, []string{g.TargetGroupName, g.TargetType, g.Protocol, strconv.Itoa(or(g.Port, 0)),
			strconv.Itoa(healthy) + "/" + strconv.Itoa(len(g.Targets)), account})
	}
	return []core.Table{lbs, tgs}
}

// Inspect returns a load balancer (by name or ARN) with its attributes,
// listeners, rules and ports, or a target group with its targets.
func (s *Service) Inspect(table, id string) any {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch table {
	case "Load balancers":
		for _, lb := range s.st.LBs {
			if lb.LoadBalancerName != id && lb.LoadBalancerArn != id {
				continue
			}
			var ls []any
			for _, l := range s.listenersOf(lb.LoadBalancerArn) {
				var rules []rule
				for _, ru := range s.rulesOf(l.ListenerArn) {
					rules = append(rules, *ru)
				}
				ls = append(ls, map[string]any{"listener": s.listenerView(l), "rules": rules, "attributes": attributes(listenerAttrs[l.Protocol], l.Attrs)})
			}
			return map[string]any{"loadBalancer": lb.view(), "attributes": attributes(lbAttrs[lb.Type], lb.Attrs), "listeners": ls,
				"ports": maps.Clone(lb.Pogi.Ports), "tags": maps.Clone(s.st.Tags[lb.LoadBalancerArn])}
		}
	case "Target groups":
		for _, g := range s.st.Groups {
			if g.TargetGroupName != id && g.TargetGroupArn != id {
				continue
			}
			var ts []target
			for _, t := range g.Targets {
				ts = append(ts, *t)
			}
			return map[string]any{"targetGroup": s.groupView(g, s.usage()), "attributes": attributes(g.defaults(), g.Attrs),
				"targets": ts, "tags": maps.Clone(s.st.Tags[g.TargetGroupArn])}
		}
	}
	return nil
}

// HasLoadBalancer reports whether a load balancer has this ARN; API Gateway checks the targets of a VPC link with it.
func (s *Service) HasLoadBalancer(arn string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.ContainsFunc(slices.Collect(maps.Values(s.st.LBs)), func(lb *loadBalancer) bool { return lb.LoadBalancerArn == arn })
}
