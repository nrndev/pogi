package eks

import (
	"cmp"
	"net/http"
	"slices"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

const capSeg = "capabilities"

func (s *Service) capabilityRoutes() {
	p := "/clusters/{name}/" + capSeg
	s.route("POST "+p, "CreateCapability", s.createCapability)
	s.route("GET "+p, "ListCapabilities", listCapabilities)
	s.route("GET "+p+"/{id}", "DescribeCapability", describeCapability)
	s.route("POST "+p+"/{id}", "UpdateCapability", updateCapability)
	s.route("DELETE "+p+"/{id}", "DeleteCapability", deleteCapability)
}

func (s *Service) createCapability(c *core.Ctx, _ *http.Request, cl *cluster, in doc) (any, error) {
	id, name := str(in["capabilityName"]), str(cl.Doc["name"])
	if !nameRe.MatchString(id) {
		return nil, invalid("Capability name must start with a letter or number and contain only letters, numbers, hyphens, and underscores")
	}
	typ := str(in["type"])
	if !slices.Contains([]string{"ACK", "KRO", "ARGOCD"}, typ) {
		return nil, invalid("Invalid capability type")
	}
	if err := passRole(c, str(in["roleArn"])); err != nil {
		return nil, err
	}
	cfg := object(in["configuration"])
	if (cfg["argoCd"] != nil && typ != "ARGOCD") || (cfg["ack"] != nil && typ != "ACK") || (typ == "KRO" && len(cfg) > 0) {
		return nil, invalid("Mismatch between capability type and configuration")
	}
	if cl.Parts[capSeg][id] != nil {
		return nil, core.Errorf(409, "ResourceInUseException", "Capability %s already exists in cluster %s.", id, name)
	}
	now := core.Unix(time.Now())
	d := doc{"capabilityName": id, "arn": c.ARN("eks", "capability/"+name+"/"+typ+"/"+id+"/"+core.UUID()), "clusterName": name,
		"type": typ, "roleArn": in["roleArn"], "status": "ACTIVE", "version": "v1.0.0", "configuration": cfg,
		"tags": def2(in["tags"]), "health": doc{"issues": []any{}}, "createdAt": now, "modifiedAt": now,
		"deletePropagationPolicy": cmp.Or(str(in["deletePropagationPolicy"]), "RETAIN")}
	if len(cfg) == 0 {
		d["configuration"] = nil
	}
	cl.add(capSeg, id, d)
	out := created(d)
	return doc{"capability": out}, nil
}

func listCapabilities(_ *core.Ctx, r *http.Request, cl *cluster, _ doc) (any, error) {
	all := []any{}
	for _, id := range core.SortedKeys(cl.Parts[capSeg]) {
		d := cl.Parts[capSeg][id]
		all = append(all, doc{"capabilityName": id, "arn": d["arn"], "type": d["type"], "status": d["status"], "version": d["version"],
			"createdAt": d["createdAt"], "modifiedAt": d["modifiedAt"]})
	}
	pg, next, err := page(r, all, "The specified nextToken is invalid: unrecognized format.", 100)
	if err != nil {
		return nil, err
	}
	return doc{"capabilities": pg, "nextToken": nilIf(next)}, nil
}

func describeCapability(_ *core.Ctx, r *http.Request, cl *cluster, _ doc) (any, error) {
	if d := cl.Parts[capSeg][r.PathValue("id")]; d != nil {
		return doc{"capability": d}, nil
	}
	return nil, errGone
}

func updateCapability(c *core.Ctx, r *http.Request, cl *cluster, in doc) (any, error) {
	d := cl.Parts[capSeg][r.PathValue("id")]
	if d == nil {
		return nil, errGone
	}
	if in["roleArn"] != nil {
		if err := passRole(c, str(in["roleArn"])); err != nil {
			return nil, err
		}
		d["roleArn"] = in["roleArn"]
	}
	if cfg := object(in["configuration"]); cfg != nil && cfg["ack"] != nil {
		child(d, "configuration")["ack"] = cfg["ack"]
	}
	d["modifiedAt"] = core.Unix(time.Now())
	return doc{"update": cl.change("capability:"+r.PathValue("id"), "CapabilityUpdate", in)}, nil
}

func deleteCapability(_ *core.Ctx, r *http.Request, cl *cluster, _ doc) (any, error) {
	d := cl.Parts[capSeg][r.PathValue("id")]
	if d == nil {
		return nil, errGone
	}
	delete(cl.Parts[capSeg], r.PathValue("id"))
	d["status"] = "DELETING"
	return doc{"capability": d}, nil
}
