package logs

import (
	"bytes"
	"compress/gzip"
	_ "embed"
	"encoding/json"
	"io"
	"slices"
	"sync"

	"github.com/nrndev/pogi/internal/core"
)

// configtemplates.json.gz is the catalog AWS manages: how each AWS service delivers each log type to S3,
// CloudWatch Logs, Firehose or X-Ray. It never changes, so DescribeConfigurationTemplates reads it as is.
//
//go:embed configtemplates.json.gz
var configTemplatesGz []byte

var templates = sync.OnceValue(func() []map[string]any {
	zr, err := gzip.NewReader(bytes.NewReader(configTemplatesGz))
	if err != nil {
		panic(err)
	}
	b, err := io.ReadAll(zr)
	if err != nil {
		panic(err)
	}
	var all []map[string]any
	if err := json.Unmarshal(b, &all); err != nil {
		panic(err)
	}
	return all
})

// templateFor is the template for a source's service and log type delivering to a destination type, or nil.
func templateFor(service, logType, destType string) map[string]any {
	for _, t := range templates() {
		if t["service"] == service && t["logType"] == logType && t["deliveryDestinationType"] == destType {
			return t
		}
	}
	return nil
}

func (s *Service) describeConfigurationTemplates(c *core.Ctx, in *struct {
	Service, NextToken                                string
	LogTypes, ResourceTypes, DeliveryDestinationTypes []string
	Limit                                             int
}) (any, error) {
	if in.Service == "" && (len(in.LogTypes) > 0 || len(in.ResourceTypes) > 0) {
		return nil, validation("Service is required when logTypes is provided")
	}
	var all []map[string]any
	for _, t := range templates() {
		if (in.Service == "" || t["service"] == in.Service) &&
			(len(in.LogTypes) == 0 || slices.Contains(in.LogTypes, t["logType"].(string))) &&
			(len(in.ResourceTypes) == 0 || slices.Contains(in.ResourceTypes, str(t["resourceType"]))) &&
			(len(in.DeliveryDestinationTypes) == 0 || slices.Contains(in.DeliveryDestinationTypes, t["deliveryDestinationType"].(string))) {
			all = append(all, t)
		}
	}
	start, end, next, err := page(len(all), in.NextToken, in.Limit, 50)
	if err != nil {
		return nil, err
	}
	return &struct {
		ConfigurationTemplates []map[string]any `json:"configurationTemplates"`
		NextToken              string           `json:"nextToken,omitempty"`
	}{append([]map[string]any{}, all[start:end]...), next}, nil
}
