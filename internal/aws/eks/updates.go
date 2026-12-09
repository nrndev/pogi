package eks

import (
	"cmp"
	"encoding/json"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// updateWindow is how long an update stays InProgress. A real one takes
// minutes; this is long enough to be seen and short enough to wait for.
const updateWindow = 3 * time.Second

// updateTypes names the update a member of UpdateClusterConfig makes.
var updateTypes = map[string]string{"resourcesVpcConfig": "EndpointAccessUpdate", "logging": "LoggingUpdate",
	"accessConfig": "AccessConfigUpdate", "upgradePolicy": "UpgradePolicyUpdate", "zonalShiftConfig": "ZonalShiftConfigUpdate",
	"deletionProtection": "DeletionProtectionUpdate"}

// change records an update made with the members of in; lock held. It is
// InProgress for updateWindow, then Successful.
func (cl *cluster) change(of, typ string, in doc) doc {
	return cl.changeWith(of, typ, in, nil, 0)
}

// changeWith is change for an update that lasts window (0: it is over at once) and sets apply on the cluster at its end.
func (cl *cluster) changeWith(of, typ string, in, apply doc, window time.Duration) doc {
	return cl.record(of, typ, paramList(in), apply, window)
}

// paramList writes the members of in as update params, in key order.
func paramList(in doc) []any {
	params := []any{}
	for _, k := range slices.Sorted(maps.Keys(in)) {
		if k == "" {
			continue
		}
		v, ok := in[k].(string)
		if !ok {
			b, _ := json.Marshal(in[k])
			v = string(b)
		}
		params = append(params, doc{"type": strings.ToUpper(k[:1]) + k[1:], "value": v})
	}
	return params
}

// nodegroupParams are the params of UpdateNodegroupConfig the way EKS lists them: scaling sizes
// one by one, labels and taints split into what is added and what is removed.
func nodegroupParams(in doc) []any {
	rest := maps.Clone(in)
	params := []any{}
	add := func(typ string, v any) {
		s, ok := v.(string)
		if !ok {
			b, _ := json.Marshal(v)
			s = string(b)
		}
		params = append(params, doc{"type": typ, "value": s})
	}
	if sc := object(rest["scalingConfig"]); sc != nil {
		for _, k := range []string{"minSize", "maxSize", "desiredSize"} {
			if v, ok := sc[k]; ok {
				add(strings.ToUpper(k[:1])+k[1:], strconv.Itoa(num(v)))
			}
		}
		delete(rest, "scalingConfig")
	}
	if l := object(rest["labels"]); l != nil {
		if v := l["addOrUpdateLabels"]; v != nil {
			add("LabelsToAdd", v)
		}
		if v := l["removeLabels"]; v != nil {
			add("LabelsToRemove", v)
		}
		delete(rest, "labels")
	}
	if t := object(rest["taints"]); t != nil {
		for _, x := range [][2]string{{"addOrUpdateTaints", "TaintsToAdd"}, {"removeTaints", "TaintsToRemove"}} {
			if v := t[x[0]]; v != nil {
				add(x[1], taintsJSON(list(v)))
			}
		}
		delete(rest, "taints")
	}
	return append(params, paramList(rest)...)
}

// taintsJSON writes taints as EKS does, with the members in the order effect, value, key.
func taintsJSON(taints []any) string {
	type taint struct {
		Effect any `json:"effect"`
		Value  any `json:"value"`
		Key    any `json:"key"`
	}
	out := []taint{}
	for _, t := range taints {
		m := object(t)
		out = append(out, taint{m["effect"], m["value"], m["key"]})
	}
	b, _ := json.Marshal(out)
	return string(b)
}

// record stores an update with the params given; lock held.
func (cl *cluster) record(of, typ string, params []any, apply doc, window time.Duration) doc {
	id := core.UUID()
	u := doc{"id": id, "status": "Successful", "type": typ, "params": params, "createdAt": core.Unix(time.Now()), "errors": []any{}}
	up := &update{Doc: u, Of: of, Apply: apply}
	if of == "" || window > 0 {
		u["status"] = "InProgress"
		up.Settle = time.Now().Add(cmp.Or(window, updateWindow)).UnixNano()
	}
	if cl.Updates == nil {
		cl.Updates = map[string]*update{}
	}
	cl.Updates[id] = up
	out := maps.Clone(u)
	out["status"] = "InProgress"
	return out
}

// settle ends the updates whose time has come; lock held.
func (cl *cluster) settle() {
	now := time.Now().UnixNano()
	for _, ca := range cl.Parts[caSeg] {
		if n, _ := ca["_act"].(float64); n != 0 && n <= float64(now) {
			for _, o := range cl.Parts[caSeg] {
				if o["signingStatus"] == "IN_USE" {
					o["signingStatus"] = "NOT_USED"
				}
			}
			ca["signingStatus"], ca["activatedAt"], ca["activatedBy"] = "IN_USE", core.Unix(time.Now()), "CUSTOMER"
			delete(ca, "_act")
		}
		if n, _ := ca["_settle"].(float64); n != 0 && n <= float64(now) && ca["distributionStatus"] == "IN_PROGRESS" {
			ca["distributionStatus"] = "COMPLETE"
			delete(ca, "_settle")
		}
	}
	for id, p := range cl.Pend {
		if p.At > now {
			continue
		}
		delete(cl.Pend, id)
		if p.Delete {
			delete(cl.Parts["addons"], id)
		} else if d := cl.Parts["addons"][id]; d != nil {
			d["status"] = "ACTIVE"
		}
	}
	for _, u := range cl.Updates {
		if u.Settle == 0 || u.Settle > now {
			continue
		}
		u.Settle = 0
		if u.Doc["status"] == "InProgress" {
			u.Doc["status"] = "Successful"
			merge(cl.Doc, u.Apply)
		}
		u.Apply = nil
	}
}

// open is the cluster-level update in progress, if any; lock held.
func (cl *cluster) open() (string, string) {
	for id, u := range cl.Updates {
		if u.Of == "" && u.Settle != 0 {
			return id, str(u.Doc["type"])
		}
	}
	return "", ""
}

// busy fails when an update is in progress: EKS runs one at a time.
func (cl *cluster) busy(typ string) error {
	if id, _ := cl.open(); id != "" {
		return core.Errorf(409, "ResourceInUseException", "Cannot %s because cluster %s currently has update %s in progress", typ, str(cl.Doc["name"]), id)
	}
	return nil
}

// view is the cluster as DescribeCluster shows it: UPDATING while an update
// (other than a certificate authority one) is open.
func (cl *cluster) view() doc {
	if _, typ := cl.open(); typ != "" && typ != "CertificateAuthorityUpdate" && cl.Doc["status"] == "ACTIVE" {
		out := maps.Clone(cl.Doc)
		out["status"] = "UPDATING"
		return out
	}
	return cl.Doc
}

// needActive fails when the cluster is not ACTIVE.
func (cl *cluster) needActive() error {
	if cl.Doc["status"] != "ACTIVE" {
		return core.Errorf(400, "InvalidRequestException", "Cluster is currently not in Active State, so it cannot be updated")
	}
	return nil
}

func updateClusterConfig(_ *core.Ctx, _ *http.Request, cl *cluster, in doc) (any, error) {
	if err := cl.needActive(); err != nil {
		return nil, err
	}
	typ := "ConfigUpdate"
	for _, k := range slices.Sorted(maps.Keys(in)) {
		typ = cmp.Or(updateTypes[k], typ)
	}
	if err := checkLogging(in); err != nil {
		return nil, err
	}
	if vpc := object(in["resourcesVpcConfig"]); vpc != nil {
		cur := object(cl.Doc["resourcesVpcConfig"])
		pub, priv := cur["endpointPublicAccess"], cur["endpointPrivateAccess"]
		if v, ok := vpc["endpointPublicAccess"]; ok {
			pub = v
		}
		if v, ok := vpc["endpointPrivateAccess"]; ok {
			priv = v
		}
		if pub == false && priv == false {
			return nil, inCluster(400, "InvalidParameterException", str(cl.Doc["name"]), "Private and public endpoint access cannot be false")
		}
		if err := checkCidrs(str(cl.Doc["name"]), list(vpc["publicAccessCidrs"])); err != nil {
			return nil, err
		}
	}
	if err := cl.busy(typ); err != nil {
		return nil, err
	}
	params := maps.Clone(in)
	if l := object(in["logging"]); l != nil {
		in["logging"] = normalizeLogging(object(cl.Doc["logging"]), l)
		cl.Doc["logging"] = in["logging"]
		delete(in, "logging")
	}
	merge(cl.Doc, in)
	return doc{"update": cl.change("", typ, params)}, nil
}

func updateClusterVersion(_ *core.Ctx, _ *http.Request, cl *cluster, in doc) (any, error) {
	if err := cl.needActive(); err != nil {
		return nil, err
	}
	v, cur := str(in["version"]), str(cl.Doc["version"])
	if !strings.HasPrefix(v, "1.") {
		return nil, invalid("unsupported Kubernetes version")
	}
	to, err1 := strconv.Atoi(strings.TrimPrefix(v, "1."))
	from, _ := strconv.Atoi(strings.TrimPrefix(cur, "1."))
	if err1 != nil || (to != from+1 && to != from-1) || k3sTags[v] == "" {
		return nil, invalid("Unsupported Kubernetes minor version update from %s to %s", cur, v)
	}
	typ := "VersionUpdate"
	if to < from {
		typ = "VersionRollback"
	}
	if err := cl.busy(typ); err != nil {
		return nil, err
	}
	// ponytail: a running k3s keeps its version; create the cluster again to run another
	return doc{"update": cl.changeWith("", typ, doc{"version": v, "platformVersion": cmp.Or(platformOf(v), "eks.1")},
		doc{"version": v, "platformVersion": cmp.Or(platformOf(v), "eks.1")}, 0)}, nil
}

func cancelUpdate(_ *core.Ctx, r *http.Request, cl *cluster, _ doc) (any, error) {
	id := r.PathValue("id")
	u := cl.Updates[id]
	if u == nil {
		return nil, core.Errorf(404, "ResourceNotFoundException", "Update %s not found", id)
	}
	if u.Doc["type"] != "VersionRollback" || u.Settle == 0 {
		return nil, invalid("Update is not in a cancellable state. Supported update types: VersionRollback")
	}
	u.Settle, u.Apply = 0, nil
	u.Doc["status"] = "Cancelled"
	u.Doc["cancellation"] = doc{"status": "Successful"}
	return doc{"update": u.Doc}, nil
}

// gate refuses the operations a connected cluster does not have.
func (cl *cluster) gate(op string) error {
	if cl.Connected && op != "DescribeCluster" && op != "DeregisterCluster" {
		code := "ClientException"
		if strings.Contains(op, "PodIdentity") {
			code = "InvalidRequestException"
		}
		return core.Errorf(400, code, "This operation is not supported for connected clusters")
	}
	return nil
}
