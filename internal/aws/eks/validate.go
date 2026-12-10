package eks

import (
	"encoding/base64"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"github.com/nrndev/pogi/internal/core"
)

// roleTrust is what IAM offers: a role's trust policy.
type roleTrust interface {
	RoleTrust(account, name string) (trust string, maxSession int, ok bool)
}

// passRole refuses a role ARN that is not a role in the caller's account, the
// way EKS does: as a cross-account pass role.
func passRole(c *core.Ctx, arn string) error {
	_, _, account, res, ok := core.ParseARN(arn)
	if !ok || account != c.Account || !strings.HasPrefix(res, "role/") {
		return core.Errorf(403, "AccessDeniedException", "Cross-account pass role is not allowed.")
	}
	return nil
}

// trustsPods says whether the role (when pogi's IAM knows it) trusts EKS Pod Identity.
func (s *Service) trustsPods(c *core.Ctx, arn string) bool {
	r, ok := s.hub.Service("iam").(roleTrust)
	if !ok {
		return true
	}
	trust, _, ok := r.RoleTrust(c.Account, arn[strings.LastIndex(arn, "/")+1:])
	return !ok || strings.Contains(trust, "pods.eks.amazonaws.com")
}

// page cuts items to the page the query asks for (maxResults, nextToken) and
// returns the token of the next. A bad token fails with badToken.
func page[T any](r *http.Request, items []T, badToken string, maxDefault int) ([]T, string, error) {
	q := r.URL.Query()
	n, start := maxDefault, 0
	if v := q.Get("maxResults"); v != "" {
		var err error
		if n, err = strconv.Atoi(v); err != nil || n < 1 || n > 100 {
			return nil, "", invalid("maxResults needs to be between 1 and 100")
		}
	}
	if t := q.Get("nextToken"); t != "" {
		b, err := base64.RawURLEncoding.DecodeString(t)
		if err != nil {
			return nil, "", invalid("%s", badToken)
		}
		if start, err = strconv.Atoi(string(b)); err != nil || start < 0 {
			return nil, "", invalid("%s", badToken)
		}
		start = min(start, len(items)) // past the end: the list shrank since pogi issued the token
	}
	end := min(start+n, len(items))
	next := ""
	if end < len(items) {
		next = base64.RawURLEncoding.EncodeToString([]byte(strconv.Itoa(end)))
	}
	return items[start:end], next, nil
}

var (
	subnetRe = regexp.MustCompile(`^subnet-[0-9a-f]+$`)
	sgRe     = regexp.MustCompile(`^sg-[0-9a-f]+$`)
)

const nameHelp = `It should conform to the regular expression "^[0-9A-Za-z][A-Za-z0-9-_]*"In other words, it should start with a number or letter, and can contain numbers, letters, dashes, and underscores.`

// checkName validates a cluster name the way EKS words it. param is the
// parameter's name in the message.
func checkName(param, name string) error {
	switch {
	case name == "":
		return invalid("The parameter %s is required.", param)
	case len(name) > 100:
		return inCluster(400, "InvalidParameterException", name, "The parameter %s should not be greater than 100 characters.", param)
	case !nameRe.MatchString(name):
		return inCluster(400, "InvalidParameterException", name, "The parameter %s contains invalid characters. %s", param, nameHelp)
	}
	return nil
}

// checkCidrs fails on a public access CIDR that is not an IPv4 network.
func checkCidrs(name string, cidrs []any) error {
	var bad []string
	for _, c := range cidrs {
		if p, err := netip.ParsePrefix(str(c)); err != nil || !p.Addr().Is4() {
			bad = append(bad, str(c))
		}
	}
	if len(bad) > 0 {
		return inCluster(400, "InvalidParameterException", name, "The following CIDRs are invalid in publicAccessCidrs: [%s]", strings.Join(bad, ", "))
	}
	return nil
}

var logTypes = map[string]bool{"api": true, "audit": true, "authenticator": true, "controllerManager": true, "scheduler": true}

func checkLogging(d doc) error {
	for _, e := range list(object(d["logging"])["clusterLogging"]) {
		for _, t := range list(object(e)["types"]) {
			if !logTypes[str(t)] {
				return invalid("%s is not a supported log type", str(t))
			}
		}
	}
	return nil
}

// cidrQuota is the most public access CIDRs a cluster may list.
const cidrQuota = 40

// checkNetwork validates the networking members of a CreateCluster request.
func checkNetwork(name string, d doc) error {
	vpc := object(d["resourcesVpcConfig"])
	subnets := list(vpc["subnetIds"])
	if len(subnets) == 0 {
		return invalid("Subnet Id is required")
	}
	for _, id := range subnets {
		if !subnetRe.MatchString(str(id)) {
			return invalid("The request contains an invalid subnet Id: %s", str(id))
		}
	}
	for _, id := range list(vpc["securityGroupIds"]) {
		if !sgRe.MatchString(str(id)) {
			return invalid("The request contains an invalid security group Id: %s", str(id))
		}
	}
	if vpc["endpointPublicAccess"] == false && vpc["endpointPrivateAccess"] != true {
		return inCluster(400, "InvalidParameterException", name, "Private and public endpoint access cannot be false")
	}
	if cidrs := list(vpc["publicAccessCidrs"]); len(cidrs) > cidrQuota {
		return invalid("The publicAccessCidrs list should not be larger than %d.", cidrQuota)
	} else if err := checkCidrs(name, cidrs); err != nil {
		return err
	}
	knc := object(d["kubernetesNetworkConfig"])
	if cidr := str(knc["serviceIpv4Cidr"]); cidr != "" {
		if strings.EqualFold(str(knc["ipFamily"]), "ipv6") {
			return invalid(`serviceIpv4Cidr cannot be specified when creating an "ipv6" cluster`)
		}
		p, err := netip.ParsePrefix(cidr)
		rfc1918 := []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"}
		inRange := false
		for _, r := range rfc1918 {
			inRange = inRange || err == nil && netip.MustParsePrefix(r).Contains(p.Addr())
		}
		switch {
		case err != nil || !inRange:
			return invalid("Invalid Cluster Service Ipv4 CIDR %s for the cluster %s, must be within RFC1918 range", cidr, name)
		case p.Bits() < 12 || p.Bits() > 24:
			return invalid("Invalid Cluster Service Ipv4 CIDR %s for the cluster %s, must have netmask size between /12 and /24 inclusive", cidr, name)
		}
	}
	return checkAutoMode(d)
}

// checkAutoMode refuses an Auto Mode setup that is only partly on.
func checkAutoMode(d doc) error {
	compute := object(d["computeConfig"])
	on := compute["enabled"] == true
	storage := object(object(d["storageConfig"])["blockStorage"])["enabled"] == true
	lb := object(object(d["kubernetesNetworkConfig"])["elasticLoadBalancing"])["enabled"] == true
	if on != storage || on != lb {
		return invalid("For EKS Auto Mode, please ensure that all required configs, including computeConfig, kubernetesNetworkConfig, and blockStorage are all either fully enabled or fully disabled.")
	}
	if on && str(compute["nodeRoleArn"]) == "" && len(list(compute["nodePools"])) > 0 {
		return invalid("When Compute Config nodeRoleArn is null or empty, nodePool list cannot be populated.")
	}
	return nil
}

// serviceCidr is the service CIDR EKS picks: 10.100.0.0/16, or 172.20.0.0/16
// when the VPC lies in 10.0.0.0/8.
func serviceCidr(vpcCidr string) string {
	if strings.HasPrefix(vpcCidr, "10.") {
		return "172.20.0.0/16"
	}
	return "10.100.0.0/16"
}

// coerce reads the scalars of a CreateCluster request the way EKS does: a
// number for the version, "true" for true, any case of the IP family.
func coerce(d doc) {
	if f, ok := d["version"].(float64); ok {
		d["version"] = strconv.FormatFloat(f, 'f', -1, 64)
	}
	vpc := object(d["resourcesVpcConfig"])
	for _, k := range []string{"endpointPublicAccess", "endpointPrivateAccess"} {
		if s, ok := vpc[k].(string); ok && (s == "true" || s == "false") {
			vpc[k] = s == "true"
		}
	}
	if knc := object(d["kubernetesNetworkConfig"]); knc != nil && knc["ipFamily"] != nil {
		knc["ipFamily"] = strings.ToLower(str(knc["ipFamily"]))
	}
}

var logOrder = []string{"api", "audit", "authenticator", "controllerManager", "scheduler"}

// normalizeLogging applies the log types of in on top of cur (a logging
// member, or nil) and writes the result as EKS does: the enabled types in one
// group, the others in another.
func normalizeLogging(cur, in doc) doc {
	on := map[string]bool{}
	for _, e := range list(object(cur)["clusterLogging"]) {
		if object(e)["enabled"] == true {
			for _, t := range list(object(e)["types"]) {
				on[str(t)] = true
			}
		}
	}
	for _, e := range list(in["clusterLogging"]) {
		for _, t := range list(object(e)["types"]) {
			on[str(t)] = object(e)["enabled"] == true
		}
	}
	var enabled, disabled []any
	for _, t := range logOrder {
		if on[t] {
			enabled = append(enabled, t)
		} else {
			disabled = append(disabled, t)
		}
	}
	groups := []any{}
	if len(enabled) > 0 {
		groups = append(groups, doc{"types": enabled, "enabled": true})
	}
	if len(disabled) > 0 {
		groups = append(groups, doc{"types": disabled, "enabled": false})
	}
	return doc{"clusterLogging": groups}
}
