package appsync

import (
	"encoding/json"
)

// shaped is a value as JSON with the keys AWS always shows: a missing one is null, or 0 for the keys in zero.
func shaped(v any, zero []string, nulls ...string) map[string]any {
	b, _ := json.Marshal(v)
	m := map[string]any{}
	json.Unmarshal(b, &m)
	for _, k := range nulls {
		if _, ok := m[k]; !ok {
			m[k] = nil
		}
	}
	for _, k := range zero {
		if _, ok := m[k]; !ok {
			m[k] = 0
		}
	}
	return m
}

func resolverView(r *Resolver) map[string]any {
	return shaped(r, []string{"maxBatchSize"}, "dataSourceName", "requestMappingTemplate", "responseMappingTemplate", "pipelineConfig",
		"syncConfig", "cachingConfig", "runtime", "code", "metricsConfig")
}

func functionView(f *Function) map[string]any {
	return shaped(f, []string{"maxBatchSize"}, "description", "requestMappingTemplate", "responseMappingTemplate", "cachingConfig",
		"functionVersion", "syncConfig", "runtime", "code")
}

func sourceView(d *DataSource) map[string]any {
	m := shaped(d, nil, "description", "serviceRoleArn", "dynamodbConfig", "lambdaConfig", "elasticsearchConfig", "openSearchServiceConfig",
		"httpConfig", "relationalDatabaseConfig", "eventBridgeConfig", "metricsConfig", "connectionId")
	if c, ok := m["dynamodbConfig"].(map[string]any); ok {
		for _, k := range []string{"useCallerCredentials", "versioned"} {
			if _, ok := c[k]; !ok {
				c[k] = false
			}
		}
		if _, ok := c["deltaSyncConfig"]; !ok {
			c["deltaSyncConfig"] = nil
		}
	}
	if c, ok := m["relationalDatabaseConfig"].(map[string]any); ok {
		if h, ok := c["rdsHttpEndpointConfig"].(map[string]any); ok {
			for _, k := range []string{"schema", "engineType"} {
				if _, ok := h[k]; !ok {
					h[k] = nil
				}
			}
		}
	}
	return m
}

// sourceWord is how AWS names a data source type in "Multiple configs given" and "Missing ... config".
var sourceWord = map[string][2]string{
	"AMAZON_DYNAMODB":           {"dynamo", "DynamoDB"},
	"AWS_LAMBDA":                {"Lambda", "Lambda"},
	"HTTP":                      {"http", "HTTP"},
	"RELATIONAL_DATABASE":       {"relational database", "relational database"},
	"AMAZON_ELASTICSEARCH":      {"Elasticsearch", "Elasticsearch"},
	"AMAZON_OPENSEARCH_SERVICE": {"OpenSearch", "OpenSearch"},
	"AMAZON_EVENTBRIDGE":        {"EventBridge", "EventBridge"},
}

// checkSource refuses a data source the way AppSync does. Update words the missing-role error without the full stop.
func checkSource(d *DataSource, create bool) error {
	if d.Type != "NONE" && d.Type != "AMAZON_BEDROCK_RUNTIME" && sourceTypes[d.Type] == nil {
		return badRequest("Invalid data source type")
	}
	if d.MetricsConfig != "" && d.MetricsConfig != "ENABLED" && d.MetricsConfig != "DISABLED" {
		return badRequest("Invalid metricsConfig for data source given.")
	}
	own := sourceTypes[d.Type](d)
	others := 0
	for _, c := range []json.RawMessage{d.DynamodbConfig, d.LambdaConfig, d.ElasticsearchConfig, d.OpenSearchServiceConfig, d.HttpConfig,
		d.RelationalDatabaseConfig, d.EventBridgeConfig} {
		if len(c) > 0 && string(c) != "null" {
			others++
		}
	}
	w := sourceWord[d.Type]
	switch {
	case d.Type == "NONE" || d.Type == "AMAZON_BEDROCK_RUNTIME":
		if others > 0 {
			return badRequest("Multiple configs given for data source of type %s.", d.Type)
		}
		d.ServiceRoleArn = "" // a NONE source has no role
		return nil
	case others > 1 || others == 1 && len(own) == 0:
		return badRequest("Multiple configs given for data source of type %s.", w[0])
	case len(own) == 0:
		return badRequest("Missing %s data source config", w[1])
	}
	if d.Type == "RELATIONAL_DATABASE" {
		var rc struct {
			SourceType string          `json:"relationalDatabaseSourceType"`
			Http       json.RawMessage `json:"rdsHttpEndpointConfig"`
		}
		json.Unmarshal(own, &rc)
		switch {
		case rc.SourceType != "RDS_HTTP_ENDPOINT":
			return badRequest("Invalid relational database source type")
		case len(rc.Http) == 0:
			return badRequest("Missing RDS Http config")
		}
	}
	if d.Type == "HTTP" {
		var hc struct {
			Auth *struct {
				Type string `json:"authorizationType"`
			} `json:"authorizationConfig"`
		}
		json.Unmarshal(own, &hc)
		if hc.Auth != nil {
			if hc.Auth.Type != "AWS_IAM" {
				return badRequest("The AuthorizationType is invalid. Please refer to the documentation for more details.")
			}
			if d.ServiceRoleArn == "" {
				return badRequest("The validated string is empty")
			}
		}
		return nil
	}
	if d.ServiceRoleArn == "" {
		if create {
			return badRequest("Service role arn not specified.")
		}
		return badRequest("Service role arn not specified")
	}
	return nil
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}
