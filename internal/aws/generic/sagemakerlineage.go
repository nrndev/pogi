package generic

import (
	"strings"
	"time"
)

// SageMaker lineage: actions, artifacts, contexts and trial components are the entities, and an association
// is a directed edge between two of them.

var smEntityTypes = []string{"Action", "Artifact", "Context", "TrialComponent"}

func smEntity(c *Call, arn string) *Resource {
	for _, t := range smEntityTypes {
		for _, r := range c.List(t) {
			if r.ARN == arn {
				return r
			}
		}
	}
	return nil
}

func smAssociations(c *Call) []*Resource { return c.List("Association") }

// smEntityKind is the kind an entity's ARN says (context, artifact...), worded for a message.
func smEntityKind(arn string) string {
	_, rest, _ := strings.Cut(arn, ":")
	for i := 0; i < 4; i++ {
		_, rest, _ = strings.Cut(rest, ":")
	}
	kind, _, _ := strings.Cut(rest, "/")
	if kind == "" {
		return "Resource"
	}
	return strings.ToUpper(kind[:1]) + kind[1:]
}

func smEntityInfo(r *Resource) (typ, name string) {
	for _, k := range []string{"ArtifactType", "ActionType", "ContextType"} {
		if t := str(r.Data[k]); t != "" {
			typ = t
		}
	}
	if typ == "" {
		typ = r.Type
	}
	return typ, r.Name
}

func init() {
	const svc = "sagemaker"
	Override(svc, "AddAssociation", func(c *Call) (map[string]any, error) {
		src, dst := str(c.In["SourceArn"]), str(c.In["DestinationArn"])
		for _, arn := range []string{src, dst} {
			if smEntity(c, arn) == nil {
				return nil, c.Err("ResourceNotFound", "Resource '%s' does not exist.", arn)
			}
		}
		for _, a := range smAssociations(c) {
			if a.Data["SourceArn"] == src && a.Data["DestinationArn"] == dst {
				return nil, c.Err("ValidationException", "Association between %s and %s already exists.", src, dst)
			}
		}
		typ := str(c.In["AssociationType"])
		if typ == "" {
			typ = "AssociatedWith"
		}
		c.Put(&Resource{Type: "Association", Key: src + "|" + dst, Name: src + "|" + dst, Account: c.Account, Region: c.Svc.region(c.Region),
			Data: map[string]any{"SourceArn": src, "DestinationArn": dst, "AssociationType": typ}, Created: time.Now().UTC(), Updated: time.Now().UTC()})
		return map[string]any{"SourceArn": src, "DestinationArn": dst}, nil
	})
	Override(svc, "DeleteAssociation", func(c *Call) (map[string]any, error) {
		src, dst := str(c.In["SourceArn"]), str(c.In["DestinationArn"])
		if !c.Svc.Delete(c.Account, c.Region, "Association", src+"|"+dst) {
			return nil, c.Err("ResourceNotFound", "Association between %s and %s does not exist.", src, dst)
		}
		return map[string]any{"SourceArn": src, "DestinationArn": dst}, nil
	})
	Override(svc, "ListAssociations", func(c *Call) (map[string]any, error) {
		src, dst := str(c.In["SourceArn"]), str(c.In["DestinationArn"])
		if (src == "") == (dst == "") {
			return nil, c.Err("ValidationException", "One of Source Arn or Destination Arn is required either both are missing or were supplied")
		}
		out := []any{}
		for _, a := range smAssociations(c) {
			if src != "" && a.Data["SourceArn"] != src || dst != "" && a.Data["DestinationArn"] != dst {
				continue
			}
			if t := str(c.In["AssociationType"]); t != "" && a.Data["AssociationType"] != t {
				continue
			}
			s, d := smEntity(c, str(a.Data["SourceArn"])), smEntity(c, str(a.Data["DestinationArn"]))
			e := map[string]any{"SourceArn": a.Data["SourceArn"], "DestinationArn": a.Data["DestinationArn"], "AssociationType": a.Data["AssociationType"], "CreationTime": a.Created.Format(timeFmt), "CreatedBy": map[string]any{}}
			if s != nil {
				e["SourceType"], e["SourceName"] = smEntityInfo(s)
			}
			if d != nil {
				e["DestinationType"], e["DestinationName"] = smEntityInfo(d)
			}
			out = append(out, e)
		}
		return map[string]any{"AssociationSummaries": out}, nil
	})
	// an entity that still starts an association stays
	for _, op := range []string{"DeleteAction", "DeleteArtifact", "DeleteContext"} {
		Check(svc, op, func(c *Call) error {
			var r *Resource
			if arn := str(c.In["ArtifactArn"]); arn != "" {
				r = smEntity(c, arn)
			} else {
				for _, t := range []string{"Action", "Context"} {
					for _, e := range c.List(t) {
						if strings.HasSuffix(op, t) && (e.Name == str(c.In[t+"Name"])) {
							r = e
						}
					}
				}
			}
			if r == nil {
				return nil
			}
			for _, a := range smAssociations(c) {
				if a.Data["SourceArn"] == r.ARN {
					return c.Err("ValidationException", "Cannot delete entity with associations.")
				}
			}
			return nil
		})
	}
	Override(svc, "QueryLineage", func(c *Call) (map[string]any, error) {
		depth := 10
		if d := int(aiNum(c.In["MaxDepth"])); d > 0 {
			depth = d
		}
		dir := str(c.In["Direction"])
		seen := map[string]bool{}
		var frontier []string
		for _, e := range asList(c.In["StartArns"]) {
			arn := str(e)
			if smEntity(c, arn) == nil {
				return nil, c.Err("ResourceNotFound", "%s '%s' does not exist.", smEntityKind(arn), arn)
			}
			seen[arn] = true
			frontier = append(frontier, arn)
		}
		edges := []any{}
		for ; depth > 0 && len(frontier) > 0; depth-- {
			var next []string
			for _, a := range smAssociations(c) {
				s, d := str(a.Data["SourceArn"]), str(a.Data["DestinationArn"])
				for _, from := range frontier {
					other := ""
					switch {
					case from == s && dir != "Ascendants":
						other = d
					case from == d && dir != "Descendants":
						other = s
					}
					if other == "" {
						continue
					}
					if c.In["IncludeEdges"] != false {
						edges = append(edges, map[string]any{"SourceArn": s, "DestinationArn": d, "AssociationType": a.Data["AssociationType"]})
					}
					if !seen[other] {
						seen[other] = true
						next = append(next, other)
					}
				}
			}
			frontier = next
		}
		vertices := []any{}
		for _, t := range smEntityTypes {
			for _, r := range c.List(t) {
				if seen[r.ARN] {
					typ, _ := smEntityInfo(r)
					vertices = append(vertices, map[string]any{"Arn": r.ARN, "Type": typ, "LineageType": map[string]string{"Action": "Action", "Artifact": "Artifact", "Context": "Context", "TrialComponent": "TrialComponent"}[t]})
				}
			}
		}
		return map[string]any{"Vertices": vertices, "Edges": edges}, nil
	})
}
