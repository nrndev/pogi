package redshift

// Checks of what callers send, with AWS's own wording, and the lookups that
// word "not found" the way each operation does.

import (
	"encoding/json"
	"encoding/xml"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/nrndev/pogi/internal/aws/rds"
	"github.com/nrndev/pogi/internal/core"
)

// notFoundMsg is how an operation words a missing cluster; others use "Cluster %s not found.".
var notFoundMsg = map[string]string{
	"Cluster not found: %s": "ModifyCluster RebootCluster ResizeCluster RotateEncryptionKey FailoverPrimaryCompute EnableSnapshotCopy DisableSnapshotCopy " +
		"ModifySnapshotCopyRetentionPeriod ModifyClusterIamRoles CreateClusterSnapshot DescribePartners AddPartner UpdatePartnerStatus DeletePartner " +
		"CreateCustomDomainAssociation ModifyCustomDomainAssociation DeleteCustomDomainAssociation CreateUsageLimit RestoreTableFromClusterSnapshot",
	"Cluster %s can't be found.":                       "PauseCluster RegisterNamespace DeregisterNamespace",
	"The specified cluster identifier can't be found.": "ModifyLakehouseConfiguration AuthorizeEndpointAccess RevokeEndpointAccess DescribeEndpointAuthorization",
	"Cluster '%s' not found.":                          "ModifyClusterSnapshotSchedule",
	"The cluster %s was not found.":                    "GetReservedNodeExchangeConfigurationOptions",
}

func msgFor(table map[string]string, op, def string) string {
	for msg, ops := range table {
		if slices.Contains(strings.Fields(ops), op) {
			return msg
		}
	}
	return def
}

func sprintfIf(msg, arg string) string { return strings.Replace(msg, "%s", arg, 1) }

// checkClusterID refuses an identifier AWS would not look up.
func checkClusterID(op, id string) error {
	param := "ClusterIdentifier"
	if op == "DescribeClusters" {
		param = "DBInstanceIdentifier" // AWS's own wording
	}
	if len(id) > 63 {
		return invalid("The parameter %s is not a valid identifier because it is longer than 63 characters.", param)
	}
	return rds.ValidID(param, id, 63)
}

var snapshotMsg = map[string]string{
	"ClusterSnapshot not found: %s": "DeleteClusterSnapshot ModifyClusterSnapshot CopyClusterSnapshot",
	"Snapshot %s not found.":        "DescribeClusterSnapshots AuthorizeSnapshotAccess RevokeSnapshotAccess",
}

var paramGroupMsg = map[string]string{
	"ClusterParameterGroup %s not found.": "DescribeClusterParameterGroups",
	"ParameterGroup not found: %s":        "DeleteClusterParameterGroup",
	"Parameter group does not exist":      "ModifyClusterParameterGroup ResetClusterParameterGroup",
}

var (
	mUserRe    = regexp.MustCompile(`^[a-z][a-z0-9_+.@-]{0,127}$`)
	windowRe   = regexp.MustCompile(`^(mon|tue|wed|thu|fri|sat|sun):([01][0-9]|2[0-3]):([0-5][0-9])-(mon|tue|wed|thu|fri|sat|sun):([01][0-9]|2[0-3]):([0-5][0-9])$`)
	days       = []string{"mon", "tue", "wed", "thu", "fri", "sat", "sun"}
	rangeRe    = regexp.MustCompile(`^(-?\d+)-(-?\d+)$`)
	passwordOK = regexp.MustCompile(`^[\x21-\x7e]*$`)
)

func checkUser(u string) error {
	if u == "" || !mUserRe.MatchString(u) || u == "public" {
		return invalid("MasterUsername parameter must be lowercase, begin with a letter, contain only alphanumeric characters, underscore ('_'), " +
			"plus sign ('+'), dot ('.'), at ('@'), or hyphen ('-'), and be less than 128 characters.")
	}
	return nil
}

func checkPassword(pw string) error {
	has := func(f func(rune) bool) bool { return strings.IndexFunc(pw, f) >= 0 }
	switch {
	case len(pw) < 8:
		return invalid("Invalid master password. Password should be atleast 8 characters long.")
	case len(pw) > 64:
		return invalid("Invalid master password. Password should be at most 64 characters long.")
	case !passwordOK.MatchString(pw) || strings.ContainsAny(pw, `/@" \'`):
		return invalid("The parameter MasterUserPassword is not a valid password. Only printable ASCII characters except for '/', '@', '\"', ' ', '\\', ''' may be used.")
	case !has(unicode.IsDigit):
		return invalid("The parameter MasterUserPassword must contain at least 1 decimal digit.")
	case !has(unicode.IsUpper):
		return invalid("The parameter MasterUserPassword must contain at least 1 uppercase letter.")
	case !has(unicode.IsLower):
		return invalid("The parameter MasterUserPassword must contain at least 1 lowercase letter.")
	}
	return nil
}

var nodeTypes = []string{"ra3.large", "ra3.xlplus", "ra3.4xlarge", "ra3.16xlarge", "rg.large", "rg.xlarge", "rg.4xlarge", "rg.12xlarge",
	"dc2.large", "dc2.8xlarge", "ds2.xlarge", "ds2.8xlarge"}

// checkNodes checks the node type, cluster type and node count; 0 nodes means none were given.
func checkNodes(nodeType, clusterType string, nodes int) error {
	switch {
	case !slices.Contains(nodeTypes, nodeType):
		return invalid("Invalid node type: %s", nodeType)
	case clusterType != "" && clusterType != "single-node" && clusterType != "multi-node":
		return invalid("Invalid cluster type. Cluster type can be one of multi-node or single-node")
	case clusterType == "multi-node" && nodes == 0:
		return invalid("Number of nodes must be supplied for cluster type multi-node and must be greater than or equal to 2.")
	case clusterType == "multi-node" && nodes < 2:
		return invalid("Number of nodes for cluster type multi-node must be greater than or equal to 2.")
	case clusterType == "single-node" && nodes > 1:
		return invalid("Number of nodes must be 1 or not be supplied for cluster type single-node.")
	case nodes < 0 || nodes > 128:
		return invalid("Number of nodes must be between 1 and 128.")
	}
	return nil
}

// checkWindow checks ddd:hh:mm-ddd:hh:mm: at least 30 minutes long.
func checkWindow(w string) error {
	m := windowRe.FindStringSubmatch(strings.ToLower(w))
	if m == nil {
		return invalid("The maintenance window %q is not valid. Use the format ddd:hh24:mi-ddd:hh24:mi.", w)
	}
	at := func(d, h, mi string) int {
		hh, _ := strconv.Atoi(h)
		mm, _ := strconv.Atoi(mi)
		return slices.Index(days, d)*1440 + hh*60 + mm
	}
	if (at(m[4], m[5], m[6])-at(m[1], m[2], m[3])+7*1440)%(7*1440) < 30 {
		return invalid("Maintenance window must be at least 30minutes.")
	}
	return nil
}

func checkRetention(auto *int, manual *int) error {
	if auto != nil && (*auto < 0 || *auto > 35) {
		return invalid("Invalid automated snapshot retention period: %d. Retention period must be between 0 and 35.", *auto)
	}
	if manual != nil && (*manual < -1 || *manual > 3653) {
		return invalid("Invalid manual snapshot retention period: %d. Retention period must be -1 or between 1 and 3653.", *manual)
	}
	return nil
}

func checkPort(p int) error {
	if p != 0 && (p < 1150 || p > 65535) {
		return invalid("Invalid endpoint port: %d. Valid range is 1150-65535", p)
	}
	return nil
}

func checkTrack(name string) error {
	if name != "" && !validTrack(name) {
		return fault("InvalidClusterTrack", 400, "Invalid cluster track: %s.", name)
	}
	return nil
}

// ---- subnets ----

const secGroupsGone = "Amazon Redshift has discontinued cluster security groups. For security group configuration, associate VPC security groups when creating or modifying your cluster."

type ec2Subnet struct {
	ID  string `xml:"subnetId"`
	VPC string `xml:"vpcId"`
	AZ  string `xml:"availabilityZone"`
}

// describeSubnets asks EC2 (when it runs) about subnets: form holds the filters or ids. status is EC2's.
func (s *Service) describeSubnets(c *core.Ctx, form url.Values) (list []ec2Subnet, status int, body []byte) {
	form.Set("Action", "DescribeSubnets")
	form.Set("Version", "2016-11-15")
	status, _, body = s.hub.Do(c.Account, c.Region, "ec2", http.MethodPost, "/", http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}, []byte(form.Encode()))
	var r struct {
		Subnets []ec2Subnet `xml:"subnetSet>item"`
	}
	if status == http.StatusOK && xml.Unmarshal(body, &r) == nil {
		list = r.Subnets
	}
	return list, status, body
}

// subnetsOf looks the subnets up in EC2 when it runs, and refuses ids it does not know.
// A pogi without EC2 takes any id.
func (s *Service) subnetsOf(c *core.Ctx, ids []string) ([]rds.Subnet, string, error) {
	out, vpc := rds.Subnets(c.Region, ids), ""
	var missing []string
	for i, id := range ids {
		list, st, body := s.describeSubnets(c, url.Values{"SubnetId.1": {id}})
		switch {
		case len(list) > 0:
			out[i].SubnetAvailabilityZone.Name, vpc = list[0].AZ, list[0].VPC
		case st == http.StatusOK, st == http.StatusBadRequest && strings.Contains(string(body), "InvalidSubnetID"):
			missing = append(missing, id)
		}
	}
	if len(missing) > 0 {
		return nil, "", invalid("Some input subnets in :[%s] are invalid.", strings.Join(missing, ","))
	}
	return out, vpc, nil
}

// defaultSubnetGroup is the group "default": the default subnets of the default VPC.
func (s *Service) defaultSubnetGroup(c *core.Ctx) *SubnetGroup {
	g := &SubnetGroup{ClusterSubnetGroupName: "default", Description: "default", VpcId: rds.DefaultVPC, SubnetGroupStatus: "Complete",
		SupportedClusterIpAddressTypes: []string{"ipv4"}}
	list, _, _ := s.describeSubnets(c, url.Values{"Filter.1.Name": {"default-for-az"}, "Filter.1.Value.1": {"true"}})
	if len(list) == 0 {
		g.Subnets = rds.Subnets(c.Region, []string{"subnet-0a1b2c3d4e5f60001", "subnet-0a1b2c3d4e5f60002", "subnet-0a1b2c3d4e5f60003"})
		return g
	}
	slices.SortFunc(list, func(a, b ec2Subnet) int { return strings.Compare(a.AZ, b.AZ) })
	for _, sn := range list {
		g.VpcId = sn.VPC
		g.Subnets = append(g.Subnets, rds.Subnet{SubnetIdentifier: sn.ID, SubnetStatus: "Active", SubnetAvailabilityZone: struct{ Name string }{sn.AZ}})
	}
	return g
}

// ---- parameters ----

func defaultParameter(name string) *Parameter {
	for i := range defaultParameters {
		if defaultParameters[i].ParameterName == name {
			return &defaultParameters[i]
		}
	}
	return nil
}

// checkParameter checks one value against the parameter's type and allowed values, and returns
// the value to keep (a boolean as true or false).
func checkParameter(p Parameter) (string, error) {
	d := defaultParameter(p.ParameterName)
	if d == nil {
		return "", invalid("Could not find parameter with name: %s", p.ParameterName)
	}
	v := p.ParameterValue
	switch d.DataType {
	case "boolean":
		switch strings.ToLower(v) {
		case "true", "on", "1":
			return "true", nil
		case "false", "off", "0":
			return "false", nil
		}
		return "", invalid("parameter value is not a valid boolean:%s", v)
	case "integer":
		n, err := strconv.Atoi(v)
		if err != nil {
			if v == "default" {
				return v, nil
			}
			return "", invalid("invalid integer value:%s", v)
		}
		ok := false
		for _, part := range strings.Split(d.AllowedValues, ",") {
			if m := rangeRe.FindStringSubmatch(part); m != nil {
				lo, _ := strconv.Atoi(m[1])
				hi, _ := strconv.Atoi(m[2])
				ok = ok || n >= lo && n <= hi
			} else if x, err := strconv.Atoi(part); err == nil {
				ok = ok || n == x
			}
		}
		if !ok {
			return "", invalid("The %s of %d is outside of the acceptable range of %s", p.ParameterName, n, d.AllowedValues)
		}
	}
	if p.ParameterName == "wlm_json_configuration" && !json.Valid([]byte(v)) {
		return "", invalid("Invalid JSON for wlm_json_configuration")
	}
	return v, nil
}
