// Package eks emulates Amazon EKS (REST-JSON). With a container engine every
// cluster is a real Kubernetes API server, a k3s container that checks bearer
// tokens the way EKS does, so `aws eks update-kubeconfig` and kubectl work
// unchanged. Node groups, Fargate profiles, add-ons, access entries, identity
// provider configs and pod identity associations are metadata.
package eks

import (
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nrndev/pogi/internal/core"
	"github.com/nrndev/pogi/internal/docker"
)

// noDocker is the note of a cluster created while Docker was not available.
const noDocker = "Docker is not available: the API works, but no Kubernetes API server runs behind this endpoint"

// k3sTags maps the Kubernetes versions on offer to k3s images.
var k3sTags = map[string]string{"1.30": "v1.30.14-k3s2", "1.31": "v1.31.14-k3s1", "1.32": "v1.32.13-k3s1",
	"1.33": "v1.33.13-k3s2", "1.34": "v1.34.12-k3s1", "1.35": "v1.35.5-k3s1", "1.36": "v1.36.5-k3s1"}

const defaultVersion = "1.35"

// doc is an API shape as JSON decodes it; resources are kept in this form,
// member names and all, and returned as they are.
type doc = map[string]any

// Service is the EKS emulator.
type Service struct {
	hub  *core.Hub
	mux  *http.ServeMux
	ctx  context.Context // k3s work; ends at Close
	stop context.CancelFunc
	mu   sync.Mutex
	st   state
}

type state struct {
	Clusters map[string]*cluster `json:"clusters"`       // account/region/name
	Subs     map[string]doc      `json:"subs,omitempty"` // EKS Anywhere subscriptions: account/region/id
}

// cluster is a cluster as DescribeCluster shows it, its parts and pogi's side.
type cluster struct {
	Doc       doc                       `json:"doc"`
	Parts     map[string]map[string]doc `json:"parts,omitempty"`    // path segment (node-groups…) → id → API shape
	Policies  map[string][]doc          `json:"policies,omitempty"` // principal ARN → associated access policies
	Updates   map[string]*update        `json:"updates,omitempty"`
	Pend      map[string]pend           `json:"pend,omitempty"`      // add-on id → its CREATING or DELETING state ending
	Creator   string                    `json:"creator"`             // ARN of the caller that created it
	Container string                    `json:"container,omitempty"` // k3s; empty: metadata only
	Token     string                    `json:"token,omitempty"`     // k3s server token, never shown
	Insights  *refresh                  `json:"insights,omitempty"`  // the last insights refresh
	Connected bool                      `json:"connected,omitempty"` // registered with RegisterCluster; no EKS-managed parts
	Note      string                    `json:"pogiNote,omitempty"`
	cancel    context.CancelFunc        // stops its k3s start
}

// update is a change made by an Update* call. It succeeds at once; the
// caller sees it InProgress.
type update struct {
	Doc    doc    `json:"doc"`
	Of     string `json:"of,omitempty"`     // nodegroup:<name> or addon:<name>; empty: the cluster
	Settle int64  `json:"settle,omitempty"` // unix nanoseconds at which it ends; 0: it has
	Apply  doc    `json:"apply,omitempty"`  // what it sets on the cluster when it ends
}

// pend is an add-on that is CREATING (it turns ACTIVE) or DELETING (it goes away) until At.
type pend struct {
	At     int64 `json:"at"` // unix nanoseconds
	Delete bool  `json:"delete,omitempty"`
}

// kind is a part of a cluster served at /clusters/{name}/<path segment>.
type kind struct {
	op, ops string // Create<op>…, List<ops>
	id      string // the member naming one
	one     string // the response member of one; its ARN is <one>Arn
	list    string // the response member of List
	arn     string // ARN resource type
	status  bool   // goes CREATING → ACTIVE
}

var kinds = map[string]kind{
	"node-groups":               {"Nodegroup", "Nodegroups", "nodegroupName", "nodegroup", "nodegroups", "nodegroup", true},
	"fargate-profiles":          {"FargateProfile", "FargateProfiles", "fargateProfileName", "fargateProfile", "fargateProfileNames", "fargateprofile", true},
	"addons":                    {"Addon", "Addons", "addonName", "addon", "addons", "addon", true},
	"access-entries":            {"AccessEntry", "AccessEntries", "principalArn", "accessEntry", "accessEntries", "access-entry", false},
	"pod-identity-associations": {"PodIdentityAssociation", "PodIdentityAssociations", "associationId", "association", "associations", "podidentityassociation", false},
}

// idps is the part holding identity provider configs (by name), served at
// /clusters/{name}/identity-provider-configs/<verb>.
const idps = "identity-provider-configs"

// New creates the EKS service.
func New(hub *core.Hub) *Service {
	s := &Service{hub: hub, mux: http.NewServeMux(), st: state{Clusters: map[string]*cluster{}, Subs: map[string]doc{}}}
	s.ctx, s.stop = context.WithCancel(context.Background())
	s.routes()
	hub.Mount("/_aws/eks/authn/", http.HandlerFunc(s.authn))
	return s
}

func (s *Service) Info() core.Info {
	return core.Info{Name: "eks", Cloud: core.AWS, Title: "EKS", Signing: []string{"eks"}, Protocol: "rest-json"}
}

func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) { s.mux.ServeHTTP(w, r) }

// handler serves one operation with the lock held: cl is the cluster the
// path names (nil when it names none) and in the JSON body.
type handler func(c *core.Ctx, r *http.Request, cl *cluster, in doc) (any, error)

func (s *Service) route(pattern, op string, h handler) {
	s.mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		c := core.C(r)
		c.Op = op
		out, err := s.serve(c, r, h)
		if err != nil {
			writeError(w, c, err)
			return
		}
		if op == "TagResource" || op == "UntagResource" {
			core.RESTJSON(w, c, http.StatusNoContent, nil)
			return
		}
		core.RESTJSON(w, c, http.StatusOK, json.RawMessage(out))
	})
}

func (s *Service) serve(c *core.Ctx, r *http.Request, h handler) ([]byte, error) {
	if err := c.Intercept(); err != nil {
		return nil, err
	}
	in := doc{}
	if b := core.Body(r); len(b) > 0 && json.Unmarshal(b, &in) != nil {
		return nil, core.Errorf(400, "BadRequestException", "The request body is not valid JSON")
	}
	delete(in, "clientRequestToken")
	s.mu.Lock()
	defer s.mu.Unlock()
	if id := r.PathValue("id"); strings.Contains(r.URL.Path, "/pod-identity-associations/") && len(id) != 19 {
		return nil, inCluster(400, "InvalidParameterException", r.PathValue("name"), "The parameter associationId should be 19 characters long.")
	}
	var cl *cluster
	if name := r.PathValue("name"); name != "" {
		param := "clusterName"
		if clusterOps[c.Op] {
			param = "name"
		}
		if err := checkName(param, name); err != nil {
			return nil, err
		}
		// A role in another account is refused before the cluster is looked up.
		if k := roleParam[c.Op]; k != "" {
			if a, ok := in[k].(string); ok && a != "" {
				if err := passRole(c, a); err != nil {
					return nil, err
				}
			}
		}
		if v := r.URL.Query().Get("maxResults"); v != "" && strings.HasPrefix(c.Op, "List") {
			if n, err := strconv.Atoi(v); err != nil || n < 1 || n > 100 {
				return nil, invalid("maxResults needs to be between 1 and 100")
			}
		}
		if c.Op == "CreateCapability" {
			if !slices.Contains([]string{"ACK", "KRO", "ARGOCD"}, str(in["type"])) {
				return nil, invalid("Invalid capability type")
			}
			if p := in["deletePropagationPolicy"]; p != nil && p != "RETAIN" {
				return nil, invalid("Invalid delete propagation policy")
			}
		}
		if c.Op == "CreateAddon" {
			if str(in["addonName"]) == "" {
				return nil, invalid("The addon name parameter is required.")
			}
			for _, a := range list(in["podIdentityAssociations"]) {
				if r := str(object(a)["roleArn"]); !strings.HasPrefix(r, "arn:") {
					return nil, invalid("The provided addonServiceAccountRoleArn is invalid.")
				}
			}
		}

		if cl = s.st.Clusters[c.Account+"/"+c.Region+"/"+name]; cl == nil {
			if quietGone[c.Op] {
				return nil, errGone
			}
			return nil, inCluster(404, "ResourceNotFoundException", name, "No cluster found for name: %s.", name)
		}
	}
	if cl != nil {
		if c.Op == "CreateFargateProfile" && len(list(in["selectors"])) == 0 { // the payload is checked before the connected-cluster gate
			return nil, invalid("Fargate profile requires at least one selector")
		}
		cl.settle()
		if err := cl.gate(c.Op); err != nil {
			return nil, err
		}
	}
	out, err := h(c, r, cl, in)
	if err != nil {
		return nil, err
	}
	return json.Marshal(out) // under the lock: out shares the state's maps
}

// roleParam names the role member each create operation checks first.
var roleParam = map[string]string{"CreateAddon": "serviceAccountRoleArn", "CreateNodegroup": "nodeRole",
	"CreateFargateProfile": "podExecutionRoleArn", "CreatePodIdentityAssociation": "roleArn"}

// clusterOps are the operations whose cluster parameter is called name.
var clusterOps = map[string]bool{"DescribeCluster": true, "DeleteCluster": true, "UpdateClusterConfig": true, "UpdateClusterVersion": true,
	"ListUpdates": true, "DescribeUpdate": true}

// quietGone are the operations on a part of a cluster that answer "The requested
// resource does not exist." when the cluster is missing too.
var quietGone = map[string]bool{"DescribeNodegroup": true, "DescribeFargateProfile": true, "DescribeAddon": true, "DescribeAccessEntry": true,
	"DescribeIdentityProviderConfig": true, "DescribeCapability": true, "DeleteNodegroup": true, "DeleteFargateProfile": true,
	"DeleteAddon": true, "DeleteAccessEntry": true, "DeleteCapability": true, "UpdateNodegroupConfig": true, "UpdateNodegroupVersion": true,
	"UpdateAddon": true, "UpdateAccessEntry": true, "UpdateCapability": true, "ListAssociatedAccessPolicies": true,
	"AssociateAccessPolicy": true, "DisassociateAccessPolicy": true, "DisassociateIdentityProviderConfig": true}

func (s *Service) routes() {
	s.route("POST /clusters", "CreateCluster", s.createCluster)
	s.route("GET /clusters", "ListClusters", s.listClusters)
	s.route("GET /clusters/{name}", "DescribeCluster", describeCluster)
	s.route("DELETE /clusters/{name}", "DeleteCluster", s.deleteCluster)
	s.route("POST /clusters/{name}/update-config", "UpdateClusterConfig", updateClusterConfig)
	s.route("POST /clusters/{name}/updates", "UpdateClusterVersion", updateClusterVersion)
	s.route("POST /clusters/{name}/updates/{id}/cancel-update", "CancelUpdate", cancelUpdate)
	s.route("GET /clusters/{name}/updates", "ListUpdates", listUpdates)
	s.route("GET /clusters/{name}/updates/{id}", "DescribeUpdate", describeUpdate)
	for seg, k := range kinds {
		p := "/clusters/{name}/" + seg
		s.route("POST "+p, "Create"+k.op, s.createPart(seg))
		s.route("GET "+p, "List"+k.ops, listParts(seg))
		s.route("GET "+p+"/{id}", "Describe"+k.op, describePart(seg))
		s.route("DELETE "+p+"/{id}", "Delete"+k.op, deletePart(seg))
	}
	s.route("POST /clusters/{name}/node-groups/{id}/update-config", "UpdateNodegroupConfig", updatePart("node-groups", "ConfigUpdate"))
	s.route("POST /clusters/{name}/node-groups/{id}/update-version", "UpdateNodegroupVersion", updatePart("node-groups", "VersionUpdate"))
	s.route("POST /clusters/{name}/addons/{id}/update", "UpdateAddon", updatePart("addons", "AddonUpdate"))
	s.route("POST /clusters/{name}/access-entries/{id}", "UpdateAccessEntry", updatePart("access-entries", ""))
	s.route("POST /clusters/{name}/pod-identity-associations/{id}", "UpdatePodIdentityAssociation", updatePart("pod-identity-associations", ""))
	s.route("POST /clusters/{name}/access-entries/{id}/access-policies", "AssociateAccessPolicy", associatePolicy)
	s.route("GET /clusters/{name}/access-entries/{id}/access-policies", "ListAssociatedAccessPolicies", listPolicies)
	s.route("DELETE /clusters/{name}/access-entries/{id}/access-policies/{policy}", "DisassociateAccessPolicy", disassociatePolicy)
	s.route("POST /clusters/{name}/"+idps+"/associate", "AssociateIdentityProviderConfig", associateIdp)
	s.route("POST /clusters/{name}/"+idps+"/describe", "DescribeIdentityProviderConfig", idp(false))
	s.route("POST /clusters/{name}/"+idps+"/disassociate", "DisassociateIdentityProviderConfig", idp(true))
	s.route("GET /clusters/{name}/"+idps, "ListIdentityProviderConfigs", listIdps)
	s.route("GET /addons/supported-versions", "DescribeAddonVersions", addonVersions)
	s.route("GET /addons/configuration-schemas", "DescribeAddonConfiguration", describeAddonConfiguration)
	s.route("GET /access-policies", "ListAccessPolicies", accessPolicies)
	s.route("POST /cluster-registrations", "RegisterCluster", s.registerCluster)
	s.route("DELETE /cluster-registrations/{name}", "DeregisterCluster", s.deregisterCluster)
	p := "/clusters/{name}/" + caSeg
	s.route("POST "+p, "CreateCertificateAuthority", createCA)
	s.route("GET "+p, "ListCertificateAuthorities", listCAs)
	s.route("GET "+p+"/{id}", "DescribeCertificateAuthority", describeCA)
	s.route("DELETE "+p+"/{id}", "DeleteCertificateAuthority", deleteCA)
	s.route("POST "+p+"/{id}/activate", "ActivateCertificateAuthority", activateCA)
	s.route("POST /clusters/{name}/insights-refresh", "StartInsightsRefresh", startInsightsRefresh)
	s.route("GET /clusters/{name}/insights-refresh", "DescribeInsightsRefresh", describeInsightsRefresh)
	s.route("POST /clusters/{name}/insights", "ListInsights", listInsights)
	s.route("GET /clusters/{name}/insights/{id}", "DescribeInsight", describeInsight)
	s.route("POST /clusters/{name}/encryption-config/associate", "AssociateEncryptionConfig", associateEncryptionConfig)
	s.capabilityRoutes()
	s.anywhereRoutes()
	s.route("GET /cluster-versions", "DescribeClusterVersions", describeClusterVersions)
	s.route("POST /tags/{arn...}", "TagResource", s.tagResource)
	s.route("GET /tags/{arn...}", "ListTagsForResource", s.listTags)
	s.route("DELETE /tags/{arn...}", "UntagResource", s.untagResource)
	s.route("/", "Unknown", func(_ *core.Ctx, r *http.Request, _ *cluster, _ doc) (any, error) {
		return nil, core.Errorf(501, "NotImplemented", "pogi does not implement EKS %s %s", r.Method, r.URL.Path)
	})
}

// ---- clusters ----

var nameRe = regexp.MustCompile(`^[0-9A-Za-z][A-Za-z0-9_-]{0,99}$`)

func (s *Service) createCluster(c *core.Ctx, _ *http.Request, _ *cluster, d doc) (any, error) {
	name := str(d["name"])
	if err := checkName("name", name); err != nil {
		return nil, err
	}
	coerce(d)
	if str(d["roleArn"]) == "" {
		return nil, invalid("The roleArn parameter is required")
	}
	if err := passRole(c, str(d["roleArn"])); err != nil {
		return nil, err
	}
	// EKS refuses subnetIds written as one string with an authorization error, not a validation one.
	if _, bad := object(d["resourcesVpcConfig"])["subnetIds"].(string); bad {
		return nil, core.Errorf(403, "AccessDeniedException", "User: %s is not authorized to perform: eks:CreateCluster", c.Principal)
	}
	version := cmp.Or(str(d["version"]), defaultVersion)
	if k3sTags[version] == "" {
		return nil, inCluster(400, "InvalidParameterException", name, "unsupported Kubernetes version %s", version)
	}
	if v := findVersion(version); v != nil && v.status(time.Now()) != "STANDARD_SUPPORT" && object(d["upgradePolicy"])["supportType"] == "STANDARD" {
		return nil, inCluster(400, "InvalidParameterException", name, "The requested Kubernetes version %q is only supported under extended support. Please change the supportType to extended support to create the cluster.", version)
	}
	if err := checkLogging(d); err != nil {
		return nil, err
	}
	if m := str(object(d["accessConfig"])["authenticationMode"]); m != "" && m != "API" && m != "API_AND_CONFIG_MAP" && m != "CONFIG_MAP" {
		return nil, invalid("authenticationMode must be one of [API, API_AND_CONFIG_MAP, CONFIG_MAP]")
	}
	if err := checkNetwork(name, d); err != nil {
		return nil, err
	}
	key := c.Account + "/" + c.Region + "/" + name
	if s.st.Clusters[key] != nil {
		return nil, inCluster(409, "ResourceInUseException", name, "Cluster already exists with name: %s", name)
	}
	delete(d, "bootstrapSelfManagedAddons")
	d["name"], d["arn"], d["version"], d["platformVersion"] = name, c.ARN("eks", "cluster/"+name), version, cmp.Or(platformOf(version), "eks.1")
	d["createdAt"] = core.Unix(time.Now())
	vpc := child(d, "resourcesVpcConfig")
	id, vpcCidr, err := s.subnetsVpc(c, name, list(vpc["subnetIds"]))
	if err != nil {
		return nil, err
	}
	if id != "" {
		vpc["vpcId"] = id
	}
	def(vpc, "securityGroupIds", []any{})
	def(vpc, "controlPlaneEgressMode", "AWS_MANAGED")
	def(vpc, "endpointPublicAccess", true)
	def(vpc, "endpointPrivateAccess", false)
	def(vpc, "publicAccessCidrs", []any{"0.0.0.0/0"})
	def(vpc, "clusterSecurityGroupId", "sg-"+core.RandHex(9)[:17])
	def(vpc, "vpcId", "vpc-"+core.RandHex(9)[:17])
	knc := child(d, "kubernetesNetworkConfig")
	def(knc, "serviceIpv4Cidr", serviceCidr(vpcCidr))
	def(knc, "ipFamily", "ipv4")
	if lb := object(knc["elasticLoadBalancing"]); lb == nil {
		knc["elasticLoadBalancing"] = doc{"enabled": false}
	}
	access := child(d, "accessConfig")
	def(access, "authenticationMode", "CONFIG_MAP")
	def(access, "bootstrapClusterCreatorAdminPermissions", true)
	def(d, "upgradePolicy", doc{"supportType": "EXTENDED"})
	def(d, "tags", doc{})
	def(d, "deletionProtection", false)
	def(d, "controlPlaneScalingConfig", doc{"tier": "standard"})
	def(d, "vendedLogs", false)
	def(d, "kubeApiServerConfig", doc{"eventTtl": "60m", "serviceNodePortRange": doc{"minPort": 30000, "maxPort": 32767}})
	def(d, "kubeSchedulerConfig", doc{"nodeResourcesFit": doc{"scoringStrategy": doc{"type": "LeastAllocated",
		"resources": []any{doc{"name": "cpu", "weight": 1}, doc{"name": "memory", "weight": 1}}}}})
	def(d, "kubeControllerManagerConfig", doc{"podGcControllerConfig": doc{"terminatedPodGcThreshold": 12500},
		"horizontalPodAutoscalerControllerConfig": doc{"horizontalPodAutoscalerSyncPeriod": "15s"}})
	d["logging"] = normalizeLogging(nil, object(d["logging"]))
	d["identity"] = doc{"oidc": doc{"issuer": "https://oidc.eks." + c.Region + "." + core.URLSuffix(c.Region) + "/id/" + strings.ToUpper(core.RandHex(16))}}
	cl := &cluster{Doc: d, Creator: c.Principal}
	s.st.Clusters[key] = cl
	if s.hub.Docker().Available() {
		cl.Container, cl.Token = docker.Name("eks", name), core.RandHex(16)
		if c.Account != core.DefaultAccount || c.Region != s.hub.Cfg.Region {
			cl.Container += "-" + c.Account + "-" + c.Region
		}
		s.boot(key, cl, false)
	} else {
		d["status"], cl.Note = "ACTIVE", noDocker
		d["certificateAuthority"] = doc{"data": newCAPEM(name)}
		d["endpoint"] = "https://" + strings.ToUpper(core.RandHex(16)) + ".gr7." + c.Region + ".eks." + core.URLSuffix(c.Region)
		s.hub.Log.Warn(noDocker, "service", "eks", "cluster", name)
	}
	out := created(d)
	delete(out, "endpoint")
	out["identity"], out["certificateAuthority"] = nil, doc{"data": nil, "active": nil}
	child(out, "resourcesVpcConfig")["clusterSecurityGroupId"] = nil
	return doc{"cluster": out}, nil
}

// subnetsVpc asks pogi's EC2 for the VPC of the subnets of a cluster, and
// refuses subnets that do not exist, lie in different VPCs or in one zone. It
// returns "" when there is nothing to check against: no subnets, or EC2 is not enabled.
func (s *Service) subnetsVpc(c *core.Ctx, cluster string, ids []any) (vpc, cidr string, err error) {
	if len(ids) == 0 || s.hub.Service("ec2") == nil {
		return "", "", nil
	}
	form := url.Values{"Action": {"DescribeSubnets"}, "Version": {"2016-11-15"}}
	for i, id := range ids {
		form.Set("SubnetId."+strconv.Itoa(i+1), str(id))
	}
	code, _, body := s.hub.Do(c.Account, c.Region, "ec2", http.MethodPost, "/",
		http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}, []byte(form.Encode()))
	var known struct {
		Subnets []struct {
			ID   string `xml:"subnetId"`
			VPC  string `xml:"vpcId"`
			AZ   string `xml:"availabilityZone"`
			CIDR string `xml:"cidrBlock"`
		} `xml:"subnetSet>item"`
	}
	if code != http.StatusOK || xml.Unmarshal(body, &known) != nil || len(known.Subnets) != len(ids) {
		have, missing := map[string]bool{}, ""
		for _, sn := range known.Subnets {
			have[sn.ID] = true
		}
		for _, id := range ids {
			if !have[str(id)] {
				missing = str(id) // EC2 names the last one it misses
			}
		}
		if missing != "" {
			id := missing
			{
				return "", "", inCluster(400, "InvalidParameterException", cluster, "The subnet ID '%s' does not exist (Service: AmazonEC2; Status Code: 400; Error Code: InvalidSubnetID.NotFound; Request ID: %s; Proxy: null)", id, core.UUID())
			}
		}
		return "", "", invalid("One or more of the subnet IDs %v does not exist.", ids)
	}
	zones := map[string]bool{}
	for _, sn := range known.Subnets {
		if sn.VPC != known.Subnets[0].VPC {
			return "", "", invalid("The subnets %v must all be in the same VPC.", ids)
		}
		zones[sn.AZ] = true
	}
	if len(zones) < 2 {
		return "", "", inCluster(400, "InvalidParameterException", cluster, "Subnets specified must be in at least two different AZs")
	}
	return known.Subnets[0].VPC, known.Subnets[0].CIDR, nil
}

// boot runs the k3s container of a cluster in the background (restart: the
// one it has) and makes the cluster ACTIVE once its node is Ready. Lock held.
func (s *Service) boot(key string, cl *cluster, restart bool) {
	ctx, cancel := context.WithCancel(s.ctx)
	cl.cancel = cancel
	cl.Doc["status"] = "CREATING"
	d := s.hub.Docker()
	port := strconv.Itoa(s.hub.Cfg.Port) // before pogi listens (Load at startup) its URL is unset
	if u, err := url.Parse(s.hub.URL); err == nil && u.Port() != "" {
		port = u.Port()
	}
	k := &K3s{Name: cl.Container, Image: "rancher/k3s:" + k3sTags[str(cl.Doc["version"])], Service: "eks", Resource: str(cl.Doc["name"]),
		Token: cl.Token, Webhook: "/_aws/eks/authn/" + key, Port: port,
		Args: []string{"--service-cidr=" + str(object(cl.Doc["kubernetesNetworkConfig"])["serviceIpv4Cidr"])}}
	k.Watch, k.OnExit = s.ctx, func(note string) {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.st.Clusters[key] == cl && cl.Doc["status"] == "ACTIVE" {
			cl.Doc["status"], cl.Note = "FAILED", note
			s.hub.Log.Warn("eks cluster stopped", "cluster", key, "note", note)
		}
	}
	core.Go("eks.boot", func() {
		defer cancel()
		endpoint, ca, err := k.Run(ctx, d, restart)
		s.mu.Lock()
		defer s.mu.Unlock()
		switch {
		case s.st.Clusters[key] != cl: // deleted meanwhile
			s.drop(cl)
		case err != nil:
			if restart {
				err = fmt.Errorf("its k3s container did not start again: %w", err)
			}
			cl.Doc["status"], cl.Note = "FAILED", docker.Plain(err)
			s.hub.Log.Warn("eks cluster failed", "cluster", key, "err", err)
		default:
			cl.Doc["status"], cl.Doc["endpoint"], cl.Note = "ACTIVE", endpoint, ""
			cl.Doc["certificateAuthority"] = doc{"data": base64.StdEncoding.EncodeToString(ca)}
		}
	})
}

// drop stops the k3s work of a cluster that is gone and removes its
// container, unless a current cluster runs in it. Lock held.
func (s *Service) drop(cl *cluster) {
	if cl.cancel != nil {
		cl.cancel()
	}
	for _, x := range s.st.Clusters {
		if x.Container == cl.Container {
			return
		}
	}
	if cl.Container != "" {
		go s.hub.Docker().Remove(context.Background(), cl.Container)
	}
}

func describeCluster(_ *core.Ctx, _ *http.Request, cl *cluster, _ doc) (any, error) {
	return doc{"cluster": cl.view()}, nil
}

// ponytail: lists return everything in one page; add nextToken when someone has thousands.
func (s *Service) listClusters(c *core.Ctx, r *http.Request, _ *cluster, _ doc) (any, error) {
	include := r.URL.Query()["include"]
	for _, v := range include {
		if v != "all" {
			return nil, core.Errorf(400, "InvalidRequestException", "One or more values in the 'include' parameter is not valid")
		}
	}
	names := []string{}
	for _, k := range core.SortedKeys(s.st.Clusters) {
		if n, ok := strings.CutPrefix(k, c.Account+"/"+c.Region+"/"); ok && (!s.st.Clusters[k].Connected || len(include) > 0) {
			names = append(names, n)
		}
	}
	pg, next, err := page(r, names, "nextToken is not valid or expired.", 100)
	if err != nil {
		return nil, err
	}
	return doc{"clusters": pg, "nextToken": nilIf(next)}, nil
}

func (s *Service) deleteCluster(c *core.Ctx, r *http.Request, cl *cluster, _ doc) (any, error) {
	name := str(cl.Doc["name"])
	if cl.Doc["deletionProtection"] == true {
		return nil, core.Errorf(400, "InvalidRequestException", "Cluster %s cannot be deleted while DeletionProtection is enabled.", name)
	}
	if len(cl.Parts["node-groups"]) > 0 {
		return nil, core.Errorf(409, "ResourceInUseException", "Cluster has nodegroups attached")
	}
	if len(cl.Parts["fargate-profiles"]) > 0 {
		return nil, core.Errorf(409, "ResourceInUseException", "Cluster has Fargate Profiles in ACTIVE/CREATING state")
	}
	delete(s.st.Clusters, c.Account+"/"+c.Region+"/"+r.PathValue("name"))
	s.drop(cl)
	out := cl.view()
	out = maps.Clone(out)
	out["status"] = "DELETING"
	// EKS answers a delete with the cluster as it was while still being made.
	out["endpoint"], out["identity"], out["certificateAuthority"] = nil, nil, doc{"data": nil, "active": nil}
	for _, k := range []string{"kubeApiServerConfig", "kubeSchedulerConfig", "kubeControllerManagerConfig"} {
		out[k] = nil
	}
	for k, v := range map[string]string{"accessConfig": "bootstrapClusterCreatorAdminPermissions", "resourcesVpcConfig": "clusterSecurityGroupId"} {
		if m := object(out[k]); m != nil {
			m = maps.Clone(m)
			m[v] = nil
			out[k] = m
		}
	}
	return doc{"cluster": out}, nil
}

// of is what the nodegroupName or addonName parameter scopes an update to.
func of(r *http.Request) string {
	q := r.URL.Query()
	switch {
	case q.Get("nodegroupName") != "":
		return "nodegroup:" + q.Get("nodegroupName")
	case q.Get("addonName") != "":
		return "addon:" + q.Get("addonName")
	}
	return ""
}

func listUpdates(_ *core.Ctx, r *http.Request, cl *cluster, _ doc) (any, error) {
	ids := []string{}
	for _, id := range core.SortedKeys(cl.Updates) {
		if cl.Updates[id].Of == of(r) {
			ids = append(ids, id)
		}
	}
	return doc{"updateIds": ids}, nil
}

func describeUpdate(_ *core.Ctx, r *http.Request, cl *cluster, _ doc) (any, error) {
	id := r.PathValue("id")
	if u := cl.Updates[id]; u != nil && u.Of == of(r) {
		return doc{"update": u.Doc}, nil
	}
	return nil, core.Errorf(404, "ResourceNotFoundException", "No update found for ID: %s", id)
}

// ---- node groups, Fargate profiles, add-ons, access entries, pod identity associations ----

// part finds the part of cl the path names; lock held.
func part(r *http.Request, cl *cluster, seg string) (doc, error) {
	id := r.PathValue("id")
	if d := cl.Parts[seg][id]; d != nil {
		return d, nil
	}
	if seg == "pod-identity-associations" {
		return nil, core.Errorf(404, "ResourceNotFoundException", "No service account role association found for ID: %s", id)
	}
	return nil, errGone
}

// errGone is what EKS says of a node group, add-on, access entry… that does not exist.
var errGone = core.Errorf(404, "ResourceNotFoundException", "The requested resource does not exist.")

func (s *Service) createPart(seg string) handler {
	k := kinds[seg]
	return func(c *core.Ctx, _ *http.Request, cl *cluster, in doc) (any, error) {
		name, id := str(cl.Doc["name"]), str(in[k.id])
		res := k.arn + "/" + name + "/" + id + "/" + core.UUID()
		switch seg {
		case "node-groups":
			if err := s.createNodegroup(c, cl, in); err != nil {
				return nil, err
			}
			def(in, "version", cl.Doc["version"])
			def(in, "releaseVersion", str(in["version"])+".0-20260901")
			def(in, "capacityType", "ON_DEMAND")
			def(in, "amiType", "AL2023_x86_64_STANDARD")
			if in["launchTemplate"] == nil {
				def(in, "diskSize", 20)
				def(in, "instanceTypes", []any{"t3.medium"})
			}
			def(in, "updateConfig", doc{"maxUnavailable": 1})
			in["resources"] = doc{"autoScalingGroups": []any{doc{"name": "eks-" + id + "-" + core.UUID()}}}
		case "fargate-profiles":
			if err := passRole(c, str(in["podExecutionRoleArn"])); err != nil {
				return nil, err
			}
			if len(list(in["selectors"])) == 0 {
				return nil, invalid("Fargate profile requires at least one selector")
			}
		case "addons":
			if err := s.createAddon(c, cl, in); err != nil {
				return nil, err
			}
			res = k.arn + "/" + name + "/" + id + "/" + core.UUID()
		case "access-entries":
			if err := createAccessEntry(cl, id, in); err != nil {
				return nil, err
			}
			_, _, account, p, _ := core.ParseARN(id)
			typ, rest, _ := strings.Cut(p, "/")
			res = k.arn + "/" + name + "/" + typ + "/" + account + "/" + path.Base(rest) + "/" + core.UUID()
		case "pod-identity-associations":
			if err := passRole(c, str(in["roleArn"])); err != nil {
				return nil, err
			}
			for _, a := range cl.Parts[seg] {
				if a["namespace"] == in["namespace"] && a["serviceAccount"] == in["serviceAccount"] {
					if a["roleArn"] != in["roleArn"] {
						return nil, core.Errorf(409, "ResourceInUseException", "The service account is already associated with a different IAM role: %s", str(a["roleArn"]))
					}
					return nil, core.Errorf(409, "ResourceInUseException", "Association already exists: %s", str(a["associationId"]))
				}
			}
			if !s.trustsPods(c, str(in["roleArn"])) {
				return nil, invalid("Trust policy of the role provided is invalid. Follow the official documentation to resolve the issue.")
			}
			if in["policy"] != nil && in["disableSessionTags"] != true {
				return nil, invalid("When policy is specified, disableSessionTags must be set to true")
			}
			id = "a-" + core.RandString(17, "abcdefghijklmnopqrstuvwxyz0123456789")
			res = k.arn + "/" + name + "/" + id
		}
		if cl.Parts[seg][id] != nil {
			return nil, dupPart(seg, id, name)
		}
		now := core.Unix(time.Now())
		in[k.id], in["clusterName"], in[k.one+"Arn"], in["createdAt"], in["modifiedAt"] = id, name, c.ARN("eks", res), now, now
		if k.status {
			in["status"], in["health"] = "ACTIVE", doc{"issues": []any{}}
		}
		def(in, "tags", doc{})
		if seg == "addons" {
			s.startAddon(cl, id, in)
		}
		cl.add(seg, id, in)
		out := created(in)
		if in["status"] == "CREATE_FAILED" {
			out["status"] = "CREATE_FAILED"
		}
		if seg == "node-groups" {
			out["resources"] = nil // not known until the group is active
		}
		return doc{k.one: out}, nil
	}
}

// dupPart is the error of a part that already exists.
func dupPart(seg, id, cluster string) error {
	switch seg {
	case "node-groups":
		return core.Errorf(409, "ResourceInUseException", "NodeGroup already exists with name %s and cluster name %s", id, cluster)
	case "fargate-profiles":
		return core.Errorf(409, "ResourceInUseException", "A Fargate Profile already exists with this name in this cluster.")
	case "addons":
		return core.Errorf(409, "ResourceInUseException", "Addon already exists.")
	}
	return core.Errorf(409, "ResourceInUseException", "The specified access entry resource is already in use on this cluster.")
}

// add stores a part; lock held.
func (cl *cluster) add(seg, id string, d doc) {
	if cl.Parts == nil {
		cl.Parts = map[string]map[string]doc{}
	}
	if cl.Parts[seg] == nil {
		cl.Parts[seg] = map[string]doc{}
	}
	cl.Parts[seg][id] = d
}

func listParts(seg string) handler {
	return func(_ *core.Ctx, r *http.Request, cl *cluster, _ doc) (any, error) {
		if seg == "access-entries" {
			if err := needAPIAuth(cl); err != nil {
				return nil, err
			}
		}
		q, out := r.URL.Query(), []any{}
		ns, sa, policy := q.Get("namespace"), q.Get("serviceAccount"), q.Get("associatedPolicyArn")
		for _, id := range core.SortedKeys(cl.Parts[seg]) {
			d := cl.Parts[seg][id]
			switch {
			case seg == "pod-identity-associations": // summaries, not ids
				if (ns == "" || d["namespace"] == ns) && (sa == "" || d["serviceAccount"] == sa) {
					out = append(out, d)
				}
			case policy == "" || slices.ContainsFunc(cl.Policies[id], func(p doc) bool { return p["policyArn"] == policy }):
				out = append(out, id)
			}
		}
		return doc{kinds[seg].list: out}, nil
	}
}

func describePart(seg string) handler {
	return func(_ *core.Ctx, r *http.Request, cl *cluster, _ doc) (any, error) {
		d, err := part(r, cl, seg)
		if err != nil {
			return nil, err
		}
		return doc{kinds[seg].one: d}, nil
	}
}

func deletePart(seg string) handler {
	return func(_ *core.Ctx, r *http.Request, cl *cluster, _ doc) (any, error) {
		d, err := part(r, cl, seg)
		if err != nil {
			return nil, err
		}
		if seg == "addons" {
			if cl.Pend == nil {
				cl.Pend = map[string]pend{}
			}
			cl.Pend[r.PathValue("id")] = pend{At: time.Now().Add(updateWindow).UnixNano(), Delete: true}
			d["status"] = "DELETING"
			return doc{kinds[seg].one: d}, nil
		}
		delete(cl.Parts[seg], r.PathValue("id"))
		if seg == "access-entries" {
			delete(cl.Policies, r.PathValue("id"))
		}
		if d["status"] != nil {
			d["status"] = "DELETING"
		}
		return doc{kinds[seg].one: d}, nil
	}
}

// updatePart changes a part: node groups and add-ons through an update of
// type typ, access entries and pod identity associations in place.
func updatePart(seg, typ string) handler {
	k := kinds[seg]
	return func(c *core.Ctx, r *http.Request, cl *cluster, in doc) (any, error) {
		d, err := part(r, cl, seg)
		if err != nil {
			return nil, err
		}
		params := maps.Clone(in)
		switch seg {
		case "addons":
			if st := str(d["status"]); st != "ACTIVE" && st != "DEGRADED" {
				return nil, fail(409, "ResourceInUseException", map[string]string{"clusterName": str(cl.Doc["name"]), "addonName": r.PathValue("id")},
					"Addon %s cannot be updated as it is currently in %s state", r.PathValue("id"), st)
			}
		case "node-groups":
			if sc := object(in["scalingConfig"]); sc != nil {
				m := maps.Clone(object(d["scalingConfig"]))
				maps.Copy(m, sc)
				if err := checkScaling(m); err != nil {
					return nil, err
				}
			}
		case "pod-identity-associations":
			if t := str(in["targetRoleArn"]); in["targetRoleArn"] != nil && !strings.HasPrefix(t, "arn:") {
				return nil, invalid("The provided targetRoleArn %s is invalid.", t)
			}
			if in["roleArn"] != nil {
				if err := passRole(c, str(in["roleArn"])); err != nil {
					return nil, err
				}
			}
			if in["policy"] != nil && in["disableSessionTags"] == false {
				return nil, invalid("When policy is specified, disableSessionTags must be set to true")
			}
		}
		if l := object(in["labels"]); l != nil && seg == "node-groups" { // {addOrUpdateLabels, removeLabels}
			labels := child(d, "labels")
			maps.Copy(labels, object(l["addOrUpdateLabels"]))
			for _, key := range list(l["removeLabels"]) {
				delete(labels, str(key))
			}
			delete(in, "labels")
		}
		if t := object(in["taints"]); t != nil && seg == "node-groups" { // {addOrUpdateTaints, removeTaints}, by key and effect
			taints := list(d["taints"])
			for _, x := range append(list(t["removeTaints"]), list(t["addOrUpdateTaints"])...) {
				taints = slices.DeleteFunc(taints, func(y any) bool {
					return object(x)["key"] == object(y)["key"] && object(x)["effect"] == object(y)["effect"]
				})
			}
			d["taints"] = append(taints, list(t["addOrUpdateTaints"])...)
			delete(in, "taints")
		}
		if in["updateConfig"] != nil { // maxUnavailable or maxUnavailablePercentage: one replaces the other
			delete(d, "updateConfig")
		}
		if v := str(in["version"]); v != "" && in["releaseVersion"] == nil {
			in["releaseVersion"] = v + ".0-20260901"
		}
		for _, m := range []string{"force", "resolveConflicts", "podIdentityAssociations"} {
			delete(in, m)
		}
		merge(d, in)
		d["modifiedAt"] = core.Unix(time.Now())
		if typ == "" {
			return doc{k.one: d}, nil
		}
		if seg == "node-groups" {
			return doc{"update": cl.record(k.one+":"+r.PathValue("id"), typ, nodegroupParams(params), nil, 0)}, nil
		}
		return doc{"update": cl.change(k.one+":"+r.PathValue("id"), typ, params)}, nil
	}
}

func associatePolicy(c *core.Ctx, r *http.Request, cl *cluster, in doc) (any, error) {
	if _, err := part(r, cl, "access-entries"); err != nil {
		return nil, err
	}
	if !slices.ContainsFunc(accessPolicyNames, func(n string) bool { return accessPolicyArn(c, n) == str(in["policyArn"]) }) {
		return nil, errGone
	}
	if sc := object(in["accessScope"]); str(sc["type"]) == "namespace" && len(list(sc["namespaces"])) == 0 {
		return nil, errGone
	}
	id, now := r.PathValue("id"), core.Unix(time.Now())
	p := doc{"policyArn": in["policyArn"], "accessScope": in["accessScope"], "associatedAt": now, "modifiedAt": now}
	if cl.Policies == nil {
		cl.Policies = map[string][]doc{}
	}
	cl.Policies[id] = append(slices.DeleteFunc(cl.Policies[id], func(x doc) bool { return x["policyArn"] == p["policyArn"] }), p)
	return doc{"clusterName": cl.Doc["name"], "principalArn": id, "associatedAccessPolicy": p}, nil
}

func listPolicies(_ *core.Ctx, r *http.Request, cl *cluster, _ doc) (any, error) {
	if _, err := part(r, cl, "access-entries"); err != nil {
		return nil, err
	}
	id := r.PathValue("id")
	pg, next, err := page(r, append([]doc{}, cl.Policies[id]...), "The specified nextToken is invalid: unrecognized format.", 100)
	if err != nil {
		return nil, err
	}
	return doc{"clusterName": cl.Doc["name"], "principalArn": id, "associatedAccessPolicies": pg, "nextToken": nilIf(next)}, nil
}

func disassociatePolicy(_ *core.Ctx, r *http.Request, cl *cluster, _ doc) (any, error) {
	if _, err := part(r, cl, "access-entries"); err != nil {
		return nil, err
	}
	id, policy := r.PathValue("id"), r.PathValue("policy")
	n := len(cl.Policies[id])
	if cl.Policies[id] = slices.DeleteFunc(cl.Policies[id], func(x doc) bool { return x["policyArn"] == policy }); len(cl.Policies[id]) == n {
		return nil, errGone
	}
	return doc{}, nil
}

// ---- identity provider configs ----

func associateIdp(c *core.Ctx, _ *http.Request, cl *cluster, in doc) (any, error) {
	d, cluster := object(in["oidc"]), str(cl.Doc["name"])
	name := str(d["identityProviderConfigName"])
	if name == "" {
		return nil, invalid("oidc.identityProviderConfigName is required")
	}
	if cl.Parts[idps][name] != nil {
		return nil, core.Errorf(409, "ResourceInUseException", "Identity provider config %s is already associated with cluster %s.", name, cluster)
	}
	d["identityProviderConfigArn"] = c.ARN("eks", "identityproviderconfig/"+cluster+"/oidc/"+name+"/"+core.UUID())
	d["clusterName"], d["status"], d["tags"] = cluster, "ACTIVE", in["tags"]
	cl.add(idps, name, d)
	return doc{"update": cl.change("", "AssociateIdentityProviderConfig", doc{"identityProviderConfig": []any{doc{"type": "oidc", "name": name}}}),
		"tags": in["tags"]}, nil
}

// idp serves DescribeIdentityProviderConfig, or with disassociate
// DisassociateIdentityProviderConfig.
func idp(disassociate bool) handler {
	return func(_ *core.Ctx, _ *http.Request, cl *cluster, in doc) (any, error) {
		name := str(object(in["identityProviderConfig"])["name"])
		d := cl.Parts[idps][name]
		switch {
		case d == nil:
			return nil, errGone
		case !disassociate:
			return doc{"identityProviderConfig": doc{"oidc": d}}, nil
		}
		delete(cl.Parts[idps], name)
		return doc{"update": cl.change("", "DisassociateIdentityProviderConfig", doc{"identityProviderConfig": []any{doc{"type": "oidc", "name": name}}})}, nil
	}
}

func listIdps(_ *core.Ctx, _ *http.Request, cl *cluster, _ doc) (any, error) {
	out := []any{}
	for _, n := range core.SortedKeys(cl.Parts[idps]) {
		out = append(out, doc{"type": "oidc", "name": n})
	}
	return doc{"identityProviderConfigs": out}, nil
}

// ---- tags ----

// tags finds the tags of a cluster or one of its parts by ARN; lock held.
func (s *Service) tags(arn string) (doc, error) {
	_, region, account, res, ok := core.ParseARN(arn)
	p := strings.Split(res, "/")
	if !ok || len(p) < 2 {
		return nil, core.Errorf(400, "BadRequestException", "Invalid input resource arn: bad syntax")
	}
	if cl := s.st.Clusters[account+"/"+region+"/"+p[1]]; cl != nil {
		if cl.Doc["arn"] == arn {
			return child(cl.Doc, "tags"), nil
		}
		for seg, ids := range cl.Parts {
			field := kinds[seg].one + "Arn"
			if seg == idps {
				field = "identityProviderConfigArn"
			}
			for _, d := range ids {
				if d[field] == arn {
					return child(d, "tags"), nil
				}
			}
		}
	}
	return nil, core.Errorf(404, "NotFoundException", "Resource was not found")
}

func (s *Service) tagResource(_ *core.Ctx, r *http.Request, _ *cluster, in doc) (any, error) {
	t, err := s.tags(r.PathValue("arn"))
	if err != nil {
		return nil, err
	}
	maps.Copy(t, object(in["tags"]))
	return doc{}, nil
}

func (s *Service) untagResource(_ *core.Ctx, r *http.Request, _ *cluster, _ doc) (any, error) {
	t, err := s.tags(r.PathValue("arn"))
	if err != nil {
		return nil, err
	}
	for _, k := range r.URL.Query()["tagKeys"] {
		delete(t, k)
	}
	return doc{}, nil
}

func (s *Service) listTags(_ *core.Ctx, r *http.Request, _ *cluster, _ doc) (any, error) {
	t, err := s.tags(r.PathValue("arn"))
	if err != nil {
		return nil, err
	}
	return doc{"tags": t}, nil
}

// ---- persistence, console, shutdown ----

func (s *Service) Save() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return json.Marshal(s.st)
}

// Load restores state. Clusters that ran on k3s start their containers again
// (persisted state leaves them behind on shutdown), or turn FAILED when the
// engine or the container is gone.
func (s *Service) Load(b []byte) error {
	st := state{}
	if err := json.Unmarshal(b, &st); err != nil {
		return err
	}
	if st.Clusters == nil {
		st.Clusters = map[string]*cluster{}
	}
	if st.Subs == nil {
		st.Subs = map[string]doc{}
	}
	engine := false
	for _, cl := range st.Clusters {
		if cl.Container != "" {
			engine = s.hub.Docker().Available()
			break
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	old := s.st
	s.st = st
	for k, cl := range st.Clusters {
		switch {
		case cl.Container == "":
		case engine:
			s.boot(k, cl, true)
		default:
			cl.Doc["status"], cl.Note = "FAILED", "Docker is not available, so the k3s container of this cluster cannot start"
		}
	}
	for _, cl := range old.Clusters {
		s.drop(cl)
	}
	return nil
}

func (s *Service) Reset() { s.Load([]byte("{}")) }

// Close stops k3s work and removes the clusters' containers, unless state is
// persisted: the next run starts them again.
func (s *Service) Close() error {
	s.stop()
	if cfg := s.hub.Cfg; cfg.Persist || cfg.Storage != "" && cfg.Storage != "memory" {
		return nil
	}
	s.mu.Lock()
	var names []string
	for _, cl := range s.st.Clusters {
		if cl.Container != "" {
			names = append(names, cl.Container)
		}
	}
	s.mu.Unlock()
	for _, n := range names {
		s.hub.Docker().Remove(context.Background(), n)
	}
	return nil
}

// Resources lists the clusters for the console.
func (s *Service) Resources() []core.Table {
	s.mu.Lock()
	defer s.mu.Unlock()
	t := core.Table{Name: "Clusters", Columns: []string{"Name", "Status", "Version", "Endpoint", "Node groups", "Region", "Account"}}
	for _, k := range core.SortedKeys(s.st.Clusters) {
		cl, p := s.st.Clusters[k], strings.SplitN(k, "/", 3)
		t.Rows = append(t.Rows, []string{p[2], str(cl.Doc["status"]), str(cl.Doc["version"]), str(cl.Doc["endpoint"]),
			strconv.Itoa(len(cl.Parts["node-groups"])), p[1], p[0]})
	}
	return []core.Table{t}
}

// Versions are the Kubernetes versions pogi can run, newest last, and the one a cluster gets by default.
func Versions() (all []string, def string) { return core.SortedKeys(k3sTags), defaultVersion }

// Kubeconfig is a kubeconfig for the cluster of that name. kubectl gets its token by running
// `aws eks get-token`, with the test credentials of pogi's root user (the ones in `pogi env`).
// It answers 404 for an unknown cluster and 409 for one that is not ACTIVE with an API server yet.
func (s *Service) Kubeconfig(name string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range core.SortedKeys(s.st.Clusters) {
		cl := s.st.Clusters[k]
		if cl.Doc["name"] != name {
			continue
		}
		ca := str(object(cl.Doc["certificateAuthority"])["data"])
		if str(cl.Doc["status"]) != "ACTIVE" || ca == "" || cl.Container == "" {
			return "", core.Errorf(409, "ResourceNotReady", "Cluster %s has no API server yet. Try again when its status is ACTIVE.", name)
		}
		region := strings.SplitN(k, "/", 3)[1]
		return fmt.Sprintf("apiVersion: v1\nkind: Config\nclusters:\n- name: %[1]s\n  cluster:\n    server: %[2]s\n    certificate-authority-data: %[3]s\n"+
			"users:\n- name: %[1]s\n  user:\n    exec:\n      apiVersion: client.authentication.k8s.io/v1beta1\n      command: aws\n"+
			"      args: [eks, get-token, --cluster-name, %[4]s, --region, %[5]s]\n      env:\n      - {name: AWS_ACCESS_KEY_ID, value: test}\n"+
			"      - {name: AWS_SECRET_ACCESS_KEY, value: test}\n      interactiveMode: Never\n"+
			"contexts:\n- name: %[1]s\n  context:\n    cluster: %[1]s\n    user: %[1]s\ncurrent-context: %[1]s\n",
			str(cl.Doc["arn"]), str(cl.Doc["endpoint"]), ca, name, region), nil
	}
	return "", core.Errorf(404, "ResourceNotFoundException", "No cluster named %s.", name)
}

// Inspect returns a cluster with its parts and pogi's side: its container
// and pogiNote (never its k3s token).
func (s *Service) Inspect(_, id string) any {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range core.SortedKeys(s.st.Clusters) {
		if cl := s.st.Clusters[k]; cl.Doc["name"] == id {
			b, _ := json.Marshal(doc{"cluster": cl.Doc, "parts": cl.Parts, "accessPolicies": cl.Policies, "container": cl.Container, "pogiNote": cl.Note})
			return json.RawMessage(b)
		}
	}
	return nil
}

// ---- helpers ----

func invalid(format string, a ...any) error {
	return core.Errorf(400, "InvalidParameterException", format, a...)
}

func str(v any) string { s, _ := v.(string); return s }
func list(v any) []any { l, _ := v.([]any); return l }
func object(v any) doc { d, _ := v.(doc); return d }
func def(d doc, k string, v any) {
	if _, ok := d[k]; !ok {
		d[k] = v
	}
}

// child returns the object member k of d, adding an empty one when missing.
func child(d doc, k string) doc {
	if c, ok := d[k].(doc); ok {
		return c
	}
	c := doc{}
	d[k] = c
	return c
}

// merge sets the members of in on d; objects merge one level deep.
func merge(d, in doc) {
	for k, v := range in {
		if m, ok := v.(doc); ok {
			if old, ok := d[k].(doc); ok {
				maps.Copy(old, m)
				continue
			}
		}
		d[k] = v
	}
}

// created is a new resource as its caller sees it: still CREATING.
func created(d doc) doc {
	out := maps.Clone(d)
	if out["status"] != nil {
		out["status"] = "CREATING"
	}
	return out
}
