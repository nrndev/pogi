package appsync

import (
	"encoding/json"
	"net/http"
	"strconv"

	"github.com/nrndev/pogi/internal/core"
)

// Data source introspection. ponytail: pogi cannot read a database's schema from the control plane
// (it would need the RDS Data API of a running cluster), so a started introspection always ends FAILED.

// Introspection is a started data source introspection.
type Introspection struct {
	ID      string `json:"id"`
	Account string `json:"account"`
	Region  string `json:"region"`
}

func (s *Service) startIntrospection(r *http.Request, c *core.Ctx) (any, error) {
	var in struct {
		Rds json.RawMessage `json:"rdsDataApiConfig"`
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	if len(in.Rds) == 0 || string(in.Rds) == "null" {
		return nil, badRequest("No data source config defined.")
	}
	i := &Introspection{ID: core.UUID(), Account: c.Account, Region: c.Region}
	s.st.Intros[i.ID] = i
	return map[string]any{"introspectionId": i.ID, "introspectionStatus": "PROCESSING", "introspectionStatusDetail": nil}, nil
}

func (s *Service) getIntrospection(r *http.Request, c *core.Ctx) (any, error) {
	i := s.st.Intros[r.PathValue("id")]
	if i == nil || i.Account != c.Account || i.Region != c.Region {
		return nil, notFound("No introspection was found that matches the supplied ID.")
	}
	if v := r.URL.Query().Get("maxResults"); v != "" {
		if _, err := strconv.Atoi(v); err != nil {
			return nil, badRequest("Request can't be parsed")
		}
	}
	return map[string]any{"introspectionId": i.ID, "introspectionStatus": "FAILED",
		"introspectionStatusDetail": "RDS cluster was not found for supplied resource arn.", "introspectionResult": nil}, nil
}
