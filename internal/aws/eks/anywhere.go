package eks

import (
	"net/http"
	"slices"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

func (s *Service) anywhereRoutes() {
	s.route("POST /eks-anywhere-subscriptions", "CreateEksAnywhereSubscription", s.createSub)
	s.route("GET /eks-anywhere-subscriptions", "ListEksAnywhereSubscriptions", s.listSubs)
	s.route("GET /eks-anywhere-subscriptions/{id}", "DescribeEksAnywhereSubscription", s.sub(func(d doc, _ string, _ doc) (any, error) { return doc{"subscription": d}, nil }))
	s.route("POST /eks-anywhere-subscriptions/{id}", "UpdateEksAnywhereSubscription", s.sub(func(d doc, _ string, in doc) (any, error) {
		if v, ok := in["autoRenew"]; ok {
			d["autoRenew"] = v
		}
		return doc{"subscription": d}, nil
	}))
	s.route("DELETE /eks-anywhere-subscriptions/{id}", "DeleteEksAnywhereSubscription", s.sub(func(d doc, key string, _ doc) (any, error) {
		delete(s.st.Subs, key)
		d["status"] = "DELETING"
		return doc{"subscription": d}, nil
	}))
}

func (s *Service) createSub(c *core.Ctx, _ *http.Request, _ *cluster, in doc) (any, error) {
	if str(in["name"]) == "" {
		return nil, invalid("The parameter name is required.")
	}
	term := object(in["term"])
	if d, _ := term["duration"].(float64); d != 12 && d != 36 {
		return nil, invalid("term duration not one of: 12,36")
	}
	if u := str(term["unit"]); u != "MONTHS" {
		return nil, invalid("term unit not one of: MONTHS")
	}
	if t := str(in["licenseType"]); t != "Cluster" {
		return nil, invalid("licenseType not one of: Cluster")
	}
	if q, _ := in["licenseQuantity"].(float64); q < 1 {
		return nil, invalid("licenseQuantity must be at least 1")
	}
	id, now := "extsub-"+core.RandString(17, "abcdefghijklmnopqrstuvwxyz0123456789"), time.Now()
	months := int(term["duration"].(float64))
	d := doc{"id": id, "arn": c.ARN("eks", "eks-anywhere-subscription/"+id), "createdAt": core.Unix(now), "effectiveDate": core.Unix(now),
		"expirationDate": core.Unix(now.AddDate(0, months, 0)), "licenseQuantity": in["licenseQuantity"], "licenseType": "Cluster",
		"term": term, "status": "ACTIVE", "autoRenew": in["autoRenew"] == true, "licenseArns": []any{}, "licenses": []any{}, "tags": def2(in["tags"])}
	for i := 0; i < int(in["licenseQuantity"].(float64)) && i < 100; i++ {
		lid := "lic-" + core.RandString(17, "abcdefghijklmnopqrstuvwxyz0123456789")
		d["licenseArns"] = append(d["licenseArns"].([]any), c.ARN("eks", "eks-anywhere-license/"+lid))
		d["licenses"] = append(d["licenses"].([]any), doc{"id": lid, "token": core.RandHex(24)})
	}
	s.st.Subs[c.Account+"/"+c.Region+"/"+id] = d
	return doc{"subscription": d}, nil
}

func (s *Service) listSubs(c *core.Ctx, r *http.Request, _ *cluster, _ doc) (any, error) {
	status := r.URL.Query()["includeStatus"]
	all := []any{}
	for _, k := range core.SortedKeys(s.st.Subs) {
		if d := s.st.Subs[k]; k[:len(c.Account+"/"+c.Region+"/")] == c.Account+"/"+c.Region+"/" && (len(status) == 0 || slices.Contains(status, str(d["status"]))) {
			all = append(all, d)
		}
	}
	pg, next, err := page(r, all, "The specified nextToken is invalid: unrecognized format.", 100)
	if err != nil {
		return nil, err
	}
	return doc{"subscriptions": append([]any{}, pg...), "nextToken": nilIf(next)}, nil
}

// sub serves an operation on the subscription the path names.
func (s *Service) sub(f func(d doc, key string, in doc) (any, error)) handler {
	return func(c *core.Ctx, r *http.Request, _ *cluster, in doc) (any, error) {
		key := c.Account + "/" + c.Region + "/" + r.PathValue("id")
		d := s.st.Subs[key]
		if d == nil {
			return nil, core.Errorf(404, "ResourceNotFoundException", "subscription not found.")
		}
		return f(d, key, in)
	}
}
