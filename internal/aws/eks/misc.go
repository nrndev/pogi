package eks

import (
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// ---- registered (connected) clusters ----

var providers = []string{"EKS_ANYWHERE", "ANTHOS", "GKE", "AKS", "OPENSHIFT", "TANZU", "RANCHER", "EC2", "OTHER"}

func (s *Service) registerCluster(c *core.Ctx, _ *http.Request, _ *cluster, in doc) (any, error) {
	name := str(in["name"])
	if err := checkName("name", name); err != nil {
		return nil, err
	}
	cc := object(in["connectorConfig"])
	if cc == nil {
		return nil, invalid("Field connectorConfig is required")
	}
	if p := str(cc["provider"]); !slices.Contains(providers, p) {
		return nil, invalid("The value of connectorConfig.provider must be one of [%s]", strings.Join(providers, ", "))
	}
	role := str(cc["roleArn"])
	if _, _, _, res, ok := core.ParseARN(role); !ok || !strings.HasPrefix(res, "role/") {
		return nil, inCluster(400, "InvalidParameterException", name, "The provided roleArn is invalid.")
	}
	if r, ok := s.hub.Service("iam").(roleTrust); ok {
		trust, _, found := r.RoleTrust(c.Account, role[strings.LastIndex(role, "/")+1:])
		if !found || !strings.Contains(trust, "ssm.amazonaws.com") {
			return nil, core.Errorf(400, "InvalidRequestException", "Nonexistent role or missing ssm service principal in trust policy: %s (Service: EksExternalClusterManager, Status Code: 400, Request ID: %s) (SDK Attempt Count: 1)", role, core.UUID())
		}
	}
	key := c.Account + "/" + c.Region + "/" + name
	if s.st.Clusters[key] != nil {
		return nil, inCluster(409, "ResourceInUseException", name, "Cluster already exists with name: %s", name)
	}
	now := time.Now()
	d := doc{"name": name, "arn": c.ARN("eks", "cluster/"+name), "createdAt": core.Unix(now), "status": "PENDING",
		"tags": def2(in["tags"]), "connectorConfig": doc{"activationId": core.UUID(), "activationCode": core.RandString(8, "abcdefghijklmnopqrstuvwxyz0123456789"),
			"activationExpiry": core.Unix(now.Add(72 * time.Hour)), "provider": str(cc["provider"]), "roleArn": role}}
	s.st.Clusters[key] = &cluster{Doc: d, Creator: c.Principal, Connected: true}
	return doc{"cluster": d}, nil
}

func def2(v any) any {
	if v == nil {
		return doc{}
	}
	return v
}

func (s *Service) deregisterCluster(c *core.Ctx, r *http.Request, cl *cluster, _ doc) (any, error) {
	if !cl.Connected {
		return nil, invalid("The cluster %s is not a connected cluster", str(cl.Doc["name"]))
	}
	delete(s.st.Clusters, c.Account+"/"+c.Region+"/"+r.PathValue("name"))
	out := doc{}
	for k, v := range cl.Doc {
		out[k] = v
	}
	out["status"] = "DELETING"
	return doc{"cluster": out}, nil
}

// ---- insights ----

// refresh is an insights refresh.
type refresh struct {
	Started int64 `json:"started"` // unix nanoseconds
	Settle  int64 `json:"settle"`
}

var insightList = []struct{ name, category, desc, reason string }{
	{"Deprecated API usage", "UPGRADE_READINESS", "Checks for usage of deprecated APIs that are scheduled for removal in the next Kubernetes version.", "No deprecated API usage detected within the last 30 days."},
	{"Kubelet version skew", "UPGRADE_READINESS", "Checks for kubelets that are more than the supported number of minor versions behind the control plane.", "Kubelet versions match the control plane version."},
	{"Add-on version compatibility", "UPGRADE_READINESS", "Checks that installed add-ons are compatible with the next Kubernetes version.", "All installed add-ons are compatible with the next version."},
	{"Cluster health issues", "MISCONFIGURATION", "Checks for issues that affect the health of the cluster.", "No health issues detected."},
}

func insightID(cl *cluster, i int) string {
	h := sha1.Sum([]byte(fmt.Sprint(cl.Doc["arn"], i)))
	x := hex.EncodeToString(h[:16])
	return x[:8] + "-" + x[8:12] + "-" + x[12:16] + "-" + x[16:20] + "-" + x[20:32]
}

// refreshState says whether a refresh is running, and when the insights were last computed.
func (cl *cluster) refreshState() (running bool, at time.Time) {
	at = time.Unix(int64(cl.Doc["createdAt"].(float64)), 0)
	if cl.Insights != nil {
		running = time.Now().UnixNano() < cl.Insights.Settle
		if !running {
			at = time.Unix(0, cl.Insights.Settle)
		}
	}
	return
}

func insightDoc(cl *cluster, i int, full bool) doc {
	_, at := cl.refreshState()
	v := insightList[i]
	d := doc{"id": insightID(cl, i), "name": v.name, "category": v.category, "kubernetesVersion": cl.Doc["version"],
		"lastRefreshTime": core.Unix(at.Truncate(time.Second)), "lastTransitionTime": core.Unix(time.Unix(int64(cl.Doc["createdAt"].(float64)), 0)),
		"description": v.desc, "insightStatus": doc{"status": "PASSING", "reason": v.reason}}
	if full {
		d["recommendation"] = "No action required."
		d["additionalInfo"] = doc{}
		d["resources"] = []any{}
		d["categorySpecificSummary"] = doc{}
	}
	return d
}

func (cl *cluster) needInsights() error {
	if cl.Doc["status"] != "ACTIVE" {
		return core.Errorf(404, "ResourceNotFoundException", "The cluster isn't available yet for cluster insights. Wait up to 15 minutes and try again. (Service: EksClusterInsights, Status Code: 404, Request ID: %s) (SDK Attempt Count: 1)", core.UUID())
	}
	return nil
}

func startInsightsRefresh(_ *core.Ctx, _ *http.Request, cl *cluster, _ doc) (any, error) {
	if err := cl.needInsights(); err != nil {
		return nil, err
	}
	if running, _ := cl.refreshState(); running {
		return nil, core.Errorf(400, "InvalidRequestException", "Another refresh operation is already in progress for the cluster. (Service: EksClusterInsights, Status Code: 409, Request ID: %s) (SDK Attempt Count: 1)", core.UUID())
	}
	now := time.Now()
	cl.Insights = &refresh{Started: now.UnixNano(), Settle: now.Add(updateWindow).UnixNano()}
	return doc{"message": "Initiated cluster insights refresh.", "status": "IN_PROGRESS"}, nil
}

func describeInsightsRefresh(_ *core.Ctx, _ *http.Request, cl *cluster, _ doc) (any, error) {
	if cl.Insights == nil {
		return nil, core.Errorf(404, "ResourceNotFoundException", "No insights refresh has been started for the cluster %s.", str(cl.Doc["name"]))
	}
	if running, _ := cl.refreshState(); running {
		return doc{"message": "Cluster insights refresh is in progress.", "status": "IN_PROGRESS", "startedAt": core.Unix(time.Unix(0, cl.Insights.Started))}, nil
	}
	return doc{"message": "Cluster insights refresh has completed successfully.", "status": "COMPLETED",
		"startedAt": core.Unix(time.Unix(0, cl.Insights.Started)), "endedAt": core.Unix(time.Unix(0, cl.Insights.Settle))}, nil
}

func listInsights(_ *core.Ctx, r *http.Request, cl *cluster, in doc) (any, error) {
	var all []any
	f := object(in["filter"])
	for i, v := range insightList {
		if cats := list(f["categories"]); len(cats) > 0 && !slices.Contains(cats, any(v.category)) {
			continue
		}
		all = append(all, insightDoc(cl, i, false))
	}
	pg, next, err := page(r, all, "The specified nextToken is invalid: unrecognized format.", 100)
	if err != nil {
		return nil, err
	}
	return doc{"insights": append([]any{}, pg...), "nextToken": nilIf(next)}, nil
}

func describeInsight(_ *core.Ctx, r *http.Request, cl *cluster, _ doc) (any, error) {
	id := r.PathValue("id")
	for i := range insightList {
		if insightID(cl, i) == id {
			return doc{"insight": insightDoc(cl, i, true)}, nil
		}
	}
	return nil, core.Errorf(404, "ResourceNotFoundException", "Cannot find insight insightId=%s clusterId=%s (Service: EksClusterInsights, Status Code: 404, Request ID: %s) (SDK Attempt Count: 1)", id, str(cl.Doc["name"]), core.UUID())
}

// ---- encryption config ----

func associateEncryptionConfig(_ *core.Ctx, _ *http.Request, cl *cluster, in doc) (any, error) {
	if len(list(cl.Doc["encryptionConfig"])) > 0 {
		return nil, invalid("Encryption is already enabled on the cluster")
	}
	cfg := list(in["encryptionConfig"])
	for _, e := range cfg {
		if k := str(object(object(e)["provider"])["keyArn"]); !strings.HasPrefix(k, "arn:") {
			return nil, invalid("The keyArn for encryptionConfig is invalid.")
		}
	}
	if err := cl.busy("AssociateEncryptionConfig"); err != nil {
		return nil, err
	}
	return doc{"update": cl.changeWith("", "AssociateEncryptionConfig", doc{"encryptionConfig": cfg}, doc{"encryptionConfig": cfg}, 0)}, nil
}
