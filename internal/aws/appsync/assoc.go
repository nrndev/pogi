package appsync

import (
	"fmt"
	"net/http"
	"regexp"

	"github.com/nrndev/pogi/internal/core"
	"github.com/vektah/gqlparser/v2/ast"
)

// Source API associations tie a GraphQL API (the source) to a Merged API.
// ponytail: an association settles to MERGE_SUCCESS or MERGE_FAILED but the
// source's types are not copied into the merged API's schema.

// Assoc is a source API association.
type Assoc struct {
	ID          string  `json:"id"`
	Account     string  `json:"account"`
	Region      string  `json:"region"`
	MergedID    string  `json:"mergedId"`
	SourceID    string  `json:"sourceId"`
	Description string  `json:"description,omitempty"`
	MergeType   string  `json:"mergeType"`
	Scheduled   bool    `json:"scheduled,omitempty"` // a merge was asked for and has not run yet
	Status      string  `json:"status,omitempty"`
	Detail      string  `json:"detail,omitempty"`
	LastMerge   float64 `json:"lastMerge,omitempty"`
}

var uuidRE = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

func (s *Service) arnOf(id string, c *core.Ctx) string {
	return fmt.Sprintf("arn:aws:appsync:%s:%s:apis/%s", c.Region, c.Account, id)
}

func (as *Assoc) arn() string {
	return fmt.Sprintf("arn:aws:appsync:%s:%s:apis/%s/sourceApiAssociations/%s", as.Region, as.Account, as.MergedID, as.ID)
}

// settle runs the merge that was scheduled: it fails when the source has no types.
func (s *Service) settle(as *Assoc) {
	if as.Status != "" && as.Status != "MERGE_SCHEDULED" {
		return
	}
	if src := s.st.APIs[as.SourceID]; src == nil || len(src.defs()) == 0 {
		as.Status, as.Detail, as.LastMerge = "MERGE_FAILED", fmt.Sprintf("There's no types found in this API (AccountID: %s, ApiId: %s)", as.Account, as.SourceID), 0
		return
	}
	as.Status, as.Detail, as.LastMerge = "MERGE_SUCCESS", fmt.Sprintf("Successfully merged source GraphQL API (API Id: %s, Association Id: %s)", as.SourceID, as.ID), now()
}

// assocView shows an association; the answer to a create or a merge request still says MERGE_SCHEDULED.
func (s *Service) assocView(as *Assoc) map[string]any {
	if !as.Scheduled {
		s.settle(as)
	}
	out := map[string]any{"associationId": as.ID, "associationArn": as.arn(), "sourceApiId": as.SourceID,
		"sourceApiArn":                     fmt.Sprintf("arn:aws:appsync:%s:%s:apis/%s", as.Region, as.Account, as.SourceID),
		"mergedApiArn":                     fmt.Sprintf("arn:aws:appsync:%s:%s:apis/%s", as.Region, as.Account, as.MergedID),
		"mergedApiId":                      as.MergedID,
		"sourceApiAssociationConfig":       map[string]string{"mergeType": as.MergeType},
		"sourceApiAssociationStatus":       as.Status,
		"sourceApiAssociationStatusDetail": nilIfEmpty(as.Detail),
		"description":                      nil, "lastSuccessfulMergeDate": nil}
	if as.Description != "" {
		out["description"] = as.Description
	}
	if as.LastMerge != 0 {
		out["lastSuccessfulMergeDate"] = as.LastMerge
	}
	return out
}

// find returns the association an id names; a malformed id is a different error from an unknown one.
func (s *Service) find(c *core.Ctx, id string, sideAPI string, merged bool) (*Assoc, error) {
	if !uuidRE.MatchString(id) {
		return nil, badRequest("Invalid SourceApi Association ID %s", id)
	}
	as := s.st.Assocs[id]
	if as == nil || as.Account != c.Account || as.Region != c.Region || merged && as.MergedID != sideAPI || !merged && as.SourceID != sideAPI {
		return nil, notFound("No source API association was found")
	}
	return as, nil
}

func (s *Service) graphqlAPI(c *core.Ctx, id string) *API {
	if a := s.st.APIs[id]; a != nil && a.Account == c.Account && a.Region == c.Region {
		return a
	}
	return nil
}

var apiIDRE = regexp.MustCompile(`^[a-z0-9]{26}$`)

// missingID is the error for an API id in the body that names no API: a well-formed id is not
// found, a malformed one is invalid.
func missingID(id string) error {
	if apiIDRE.MatchString(id) {
		return notFound("API not found.")
	}
	return badRequest("Invalid API ID %s", id)
}

type assocIn struct {
	Description string `json:"description"`
	Config      *struct {
		MergeType *string `json:"mergeType"`
	} `json:"sourceApiAssociationConfig"`
	SourceID string `json:"sourceApiIdentifier"`
	MergedID string `json:"mergedApiIdentifier"`
}

func (in *assocIn) mergeType() (string, error) {
	if in.Config == nil || in.Config.MergeType == nil {
		return "MANUAL_MERGE", nil
	}
	if t := *in.Config.MergeType; t == "MANUAL_MERGE" || t == "AUTO_MERGE" {
		return t, nil
	}
	return "", badRequest("Invalid MergeType value")
}

// associate links a source to a merged API. byMerged says which of the two ids came in the path.
func (s *Service) associate(byMerged bool) handler {
	return func(r *http.Request, c *core.Ctx) (any, error) {
		var in assocIn
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		path := r.PathValue("apiId")
		var merged, source *API
		if byMerged {
			if merged = s.graphqlAPI(c, path); merged == nil {
				return nil, notFound("API not found.")
			}
			if source = s.graphqlAPI(c, in.SourceID); source == nil {
				return nil, missingID(in.SourceID)
			}
		} else {
			if source = s.graphqlAPI(c, path); source == nil {
				return nil, notFound("API not found.")
			}
			if merged = s.graphqlAPI(c, in.MergedID); merged == nil {
				return nil, missingID(in.MergedID)
			}
		}
		if merged.Config.ApiType != "MERGED" {
			return nil, badRequest("API %s is not a Merged API.", merged.ID)
		}
		if source.Config.ApiType == "MERGED" {
			return nil, badRequest("A Merged API can not be a source API.")
		}
		mt, err := in.mergeType()
		if err != nil {
			return nil, err
		}
		for _, as := range s.st.Assocs {
			switch {
			case as.SourceID == source.ID && as.MergedID == merged.ID:
				return nil, badRequest("SourceApiAssociation already exists.")
			case as.SourceID == source.ID:
				return nil, badRequest("Source Api can not be associated with multiple Merged APIs.")
			}
		}
		as := &Assoc{ID: core.UUID(), Account: c.Account, Region: c.Region, MergedID: merged.ID, SourceID: source.ID,
			Description: in.Description, MergeType: mt, Scheduled: true, Status: "MERGE_SCHEDULED"}
		s.st.Assocs[as.ID] = as
		return map[string]any{"sourceApiAssociation": s.assocView(as)}, nil
	}
}

// settled settles a scheduled merge when the association is read again.
func (s *Service) settled(as *Assoc) *Assoc {
	if as.Scheduled {
		as.Scheduled = false
		as.Status = ""
	}
	return as
}

// assocRoute builds a handler for the calls that name an association; sideMerged says
// whether the path's API is the merged one.
func (s *Service) assocRoute(sideMerged bool, f func(r *http.Request, c *core.Ctx, as *Assoc) (any, error)) handler {
	return func(r *http.Request, c *core.Ctx) (any, error) {
		if s.graphqlAPI(c, r.PathValue("apiId")) == nil {
			return nil, notFound("API not found.")
		}
		as, err := s.find(c, r.PathValue("assocId"), r.PathValue("apiId"), sideMerged)
		if err != nil {
			return nil, err
		}
		return f(r, c, s.settled(as))
	}
}

func (s *Service) getAssoc(sideMerged bool) handler {
	return s.assocRoute(sideMerged, func(r *http.Request, c *core.Ctx, as *Assoc) (any, error) {
		return map[string]any{"sourceApiAssociation": s.assocView(as)}, nil
	})
}

func (s *Service) updateAssoc(sideMerged bool) handler {
	return s.assocRoute(sideMerged, func(r *http.Request, c *core.Ctx, as *Assoc) (any, error) {
		var in assocIn
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		if in.Config != nil {
			mt, err := in.mergeType()
			if err != nil {
				return nil, err
			}
			as.MergeType = mt
		}
		if in.Description != "" {
			as.Description = in.Description
		}
		return map[string]any{"sourceApiAssociation": s.assocView(as)}, nil
	})
}

func (s *Service) disassociate(sideMerged bool) handler {
	return s.assocRoute(sideMerged, func(r *http.Request, c *core.Ctx, as *Assoc) (any, error) {
		delete(s.st.Assocs, as.ID)
		return map[string]any{"sourceApiAssociationStatus": "DELETION_SCHEDULED"}, nil
	})
}

func (s *Service) startMerge(r *http.Request, c *core.Ctx) (any, error) {
	return s.assocRoute(true, func(r *http.Request, c *core.Ctx, as *Assoc) (any, error) {
		as.Scheduled, as.Status = true, "MERGE_SCHEDULED"
		return map[string]any{"sourceApiAssociationStatus": "MERGE_SCHEDULED"}, nil
	})(r, c)
}

func (s *Service) listAssocs(r *http.Request, c *core.Ctx) (any, error) {
	id := r.PathValue("apiId")
	if s.graphqlAPI(c, id) == nil {
		return nil, notFound("API not found.")
	}
	byID := map[string]*Assoc{}
	for k, as := range s.st.Assocs {
		if as.MergedID == id || as.SourceID == id {
			byID[k] = as
		}
	}
	keys, next, err := listPage(r, "ListSourceApiAssociations", core.SortedKeys(byID))
	if err != nil {
		return nil, err
	}
	out := []any{}
	for _, k := range keys {
		v := s.assocView(s.settled(byID[k]))
		out = append(out, map[string]any{"associationId": v["associationId"], "associationArn": v["associationArn"], "sourceApiId": v["sourceApiId"],
			"sourceApiArn": v["sourceApiArn"], "mergedApiId": v["mergedApiId"], "mergedApiArn": v["mergedApiArn"], "description": v["description"]})
	}
	res := listOut("sourceApiAssociationSummaries", out, next)
	if next == "" {
		res["nextToken"] = nil
	}
	return res, nil
}

// listAssocTypes lists the types of an association's source API, named as the merged API's.
func (s *Service) listAssocTypes(r *http.Request, c *core.Ctx) (any, error) {
	return s.assocRoute(true, func(r *http.Request, c *core.Ctx, as *Assoc) (any, error) {
		format, err := typeFormat(r)
		if err != nil {
			return nil, err
		}
		out := []any{}
		next := ""
		if src := s.st.APIs[as.SourceID]; src != nil {
			byName := map[string]*ast.Definition{}
			for _, d := range src.defs() {
				byName[d.Name] = d
			}
			var names []string
			names, next, err = listPage(r, "ListTypesByAssociation", core.SortedKeys(byName))
			if err != nil {
				return nil, err
			}
			for _, n := range names {
				t := src.typeView(byName[n], format)
				t["arn"] = s.arnOf(as.MergedID, c) + "/types/" + n
				out = append(out, t)
			}
		}
		res := listOut("types", out, next)
		if next == "" {
			res["nextToken"] = nil
		}
		return res, nil
	})(r, c)
}
