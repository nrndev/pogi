package apigateway

import (
	"archive/zip"
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/nrndev/pogi/internal/core"
)

// sdktypes.json is what AWS answers for GetSdkTypes: the java and ruby generators with their properties.
//
//go:embed sdktypes.json
var sdkTypesJSON []byte

// sdkIDs are the generators GetSdk accepts. Only java and ruby list properties.
var sdkIDs = []string{"android", "java", "javascript", "objectivec", "ruby", "swift"}

type sdkType struct {
	ConfigurationProperties []struct {
		Name     string `json:"name"`
		Required bool   `json:"required"`
	} `json:"configurationProperties"`
	ID string `json:"id"`
}

func (s *Service) sdkRoutes() {
	var catalog struct {
		Item []json.RawMessage `json:"item"`
	}
	json.Unmarshal(sdkTypesJSON, &catalog)
	s.route("GET /sdktypes", "GetSdkTypes", func(r *http.Request, c *core.Ctx) (int, any, error) {
		return 200, json.RawMessage(sdkTypesJSON), nil
	})
	s.route("GET /sdktypes/{id}", "GetSdkType", func(r *http.Request, c *core.Ctx) (int, any, error) {
		for _, raw := range catalog.Item {
			var t sdkType
			json.Unmarshal(raw, &t)
			if t.ID == r.PathValue("id") {
				return 200, raw, nil
			}
		}
		return 0, nil, notFound("No SDK generator for '%s'", r.PathValue("id"))
	})
	// ponytail: the zip holds a README, not generated client code.
	s.route("GET /restapis/{api}/stages/{stage}/sdks/{type}", "GetSdk", s.v1Stage(func(a *restAPI, r *http.Request, c *core.Ctx) (int, any, error) {
		kind := r.PathValue("type")
		if !slices.Contains(sdkIDs, kind) {
			return 0, nil, badRequest("No SDK generator for type '%s'", kind)
		}
		if a.Stages[r.PathValue("stage")] == nil {
			return 0, nil, notFound("Invalid stage identifier specified")
		}
		var missing []string
		for _, raw := range catalog.Item {
			var t sdkType
			json.Unmarshal(raw, &t)
			if t.ID != kind {
				continue
			}
			for _, p := range t.ConfigurationProperties {
				if p.Required && r.URL.Query().Get(p.Name) == "" {
					missing = append(missing, p.Name)
				}
			}
		}
		if len(missing) > 0 {
			return 0, nil, badRequest("Required SDK properties are missing: [%s]", strings.Join(missing, ", "))
		}
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		f, err := zw.Create("README.txt")
		if err != nil {
			return 0, nil, err
		}
		fmt.Fprintf(f, "%s client for %s, stage %s\n", kind, a.Name, r.PathValue("stage"))
		if err := zw.Close(); err != nil {
			return 0, nil, err
		}
		return 200, &rawOut{header: map[string]string{"Content-Disposition": fmt.Sprintf("attachment; filename=%q", kind+"_sdk.zip")}, body: buf.Bytes()}, nil
	}))
}
