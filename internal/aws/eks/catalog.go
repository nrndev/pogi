package eks

import (
	"cmp"
	_ "embed"
	"encoding/json"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// versionInfo is a Kubernetes version of the catalog: its default platform
// version, patch version and support dates (epoch seconds, as EKS publishes them).
type versionInfo struct {
	version, platform, patch          string
	release, endStandard, endExtended float64
}

// clusterVersions are the versions pogi can run, newest first. The status of
// each follows from its dates and today's.
var clusterVersions = []versionInfo{
	{"1.36", "eks.14", "1.36.4", 1780358400, 1817164800, 1848787200},
	{"1.35", "eks.24", "1.35.8", 1769472000, 1806105600, 1837728000},
	{"1.34", "eks.34", "1.34.11", 1759363200, 1796169600, 1827705600},
	{"1.33", "eks.48", "1.33.13", 1748476800, 1785283200, 1816819200},
	{"1.32", "eks.55", "1.32.13", 1737590400, 1774224000, 1805760000},
	{"1.31", "eks.71", "1.31.14", 1727308800, 1764115200, 1795651200},
	{"1.30", "eks.80", "1.30.14", 1716422400, 1753228800, 1784764800},
}

func (v versionInfo) status(now time.Time) string {
	switch t := float64(now.Unix()); {
	case t < v.endStandard:
		return "STANDARD_SUPPORT"
	case t < v.endExtended:
		return "EXTENDED_SUPPORT"
	}
	return "UNSUPPORTED"
}

func findVersion(v string) *versionInfo {
	i := slices.IndexFunc(clusterVersions, func(x versionInfo) bool { return x.version == v })
	if i < 0 {
		return nil
	}
	return &clusterVersions[i]
}

func describeClusterVersions(_ *core.Ctx, r *http.Request, _ *cluster, _ doc) (any, error) {
	q, now := r.URL.Query(), time.Now()
	if t := q.Get("clusterType"); t != "" && t != "eks" {
		return nil, invalid("clusterType must be one of [eks]")
	}
	status := cmp.Or(q.Get("versionStatus"), q.Get("status"))
	if status != "" && !slices.Contains([]string{"UNSUPPORTED", "STANDARD_SUPPORT", "EXTENDED_SUPPORT"}, status) {
		return nil, invalid("Provided Cluster Status is invalid: %s", status)
	}
	want := q["clusterVersions"]
	for _, v := range want {
		if !versionRe.MatchString(v) {
			return nil, invalid("Provided Cluster Versions are invalid, it must be comma separated versions ie 1.27,1.28")
		}
	}
	out := []versionInfo{}
	for _, v := range clusterVersions {
		st := v.status(now)
		switch {
		case len(want) > 0 && !slices.Contains(want, v.version),
			status != "" && st != status,
			status == "" && st == "UNSUPPORTED" && q.Get("includeAll") != "true",
			q.Get("defaultOnly") == "true" && v.version != defaultVersion:
			continue
		}
		out = append(out, v)
	}
	pg, next, err := page(r, out, "nextToken is not valid or expired.", 100)
	if err != nil {
		return nil, err
	}
	res := []any{}
	for _, v := range pg {
		st := v.status(now)
		d := doc{"clusterVersion": v.version, "clusterType": "eks", "defaultPlatformVersion": v.platform,
			"defaultVersion": v.version == defaultVersion, "releaseDate": v.release, "endOfStandardSupportDate": v.endStandard,
			"endOfExtendedSupportDate": v.endExtended, "status": st, "versionStatus": st, "kubernetesPatchVersion": v.patch}
		maps.Copy(d, controlPlane()[v.version])
		res = append(res, d)
	}
	return doc{"clusterVersions": res, "nextToken": nilIf(next)}, nil
}

func nilIf(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// accessPolicyNames are the access policies AWS manages.
var accessPolicyNames = strings.Fields(`AIDevOpsAgentAccessPolicy AWSBatchClusterPolicy AWSBatchNamespacePolicy
AmazonAIOpsAssistantPolicy AmazonARCRegionSwitchScalingPolicy AmazonEKSACKPolicy AmazonEKSAdminPolicy AmazonEKSAdminViewPolicy
AmazonEKSArgoCDClusterPolicy AmazonEKSArgoCDPolicy AmazonEKSAutoNodePolicy AmazonEKSBlockStorageClusterPolicy
AmazonEKSBlockStoragePolicy AmazonEKSClusterAdminPolicy AmazonEKSComputeClusterPolicy AmazonEKSComputePolicy AmazonEKSEditPolicy
AmazonEKSEventPolicy AmazonEKSHybridPolicy AmazonEKSKROPolicy AmazonEKSLoadBalancingClusterPolicy AmazonEKSLoadBalancingPolicy
AmazonEKSNetworkingClusterPolicy AmazonEKSNetworkingPolicy AmazonEKSPodIdentityPolicy AmazonEKSSecretAdminPolicy
AmazonEKSSecretReaderPolicy AmazonEKSServiceAccountImpersonationPolicy AmazonEKSViewPolicy AmazonEMRClusterPolicy AmazonEMRJobPolicy
AmazonSagemakerHyperpodClusterPolicy AmazonSagemakerHyperpodControllerPolicy AmazonSagemakerHyperpodInferencePolicy
AmazonSagemakerHyperpodSpacePolicy AmazonSagemakerHyperpodSpaceTemplatePolicy AmazonSagemakerHyperpodSystemNamespacePolicy
AmazonSagemakerHyperpodTrainingPolicy AmazonSagemakerHyperpodUserClusterPolicy`)

func accessPolicyArn(c *core.Ctx, name string) string {
	return "arn:" + core.Partition(c.Region) + ":eks::aws:cluster-access-policy/" + name
}

func accessPolicies(c *core.Ctx, r *http.Request, _ *cluster, _ doc) (any, error) {
	all := []any{}
	for _, n := range accessPolicyNames {
		all = append(all, doc{"name": n, "arn": accessPolicyArn(c, n)})
	}
	pg, next, err := page(r, all, "The specified nextToken is invalid: unrecognized format.", 100)
	if err != nil {
		return nil, err
	}
	return doc{"accessPolicies": pg, "nextToken": nilIf(next)}, nil
}

func platformOf(version string) string {
	if v := findVersion(version); v != nil {
		return v.platform
	}
	return ""
}

var versionRe = regexp.MustCompile(`^[0-9]+\.[0-9]+$`)

// cpconfig.json holds, per version, the control plane settings and scaling tiers EKS lists (from its answers).
//
//go:embed cpconfig.json
var cpconfig []byte

var controlPlane = sync.OnceValue(func() (m map[string]doc) {
	json.Unmarshal(cpconfig, &m)
	return m
})
