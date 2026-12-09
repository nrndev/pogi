package opensearch

import (
	"slices"
	"strings"
)

// catalog is every engine version AWS lists, newest first (ListVersions). Only the ones in
// versions can run here.
var catalog = []string{"OpenSearch_3.7", "OpenSearch_3.5", "OpenSearch_3.3", "OpenSearch_3.1", "OpenSearch_2.19", "OpenSearch_2.17",
	"OpenSearch_2.15", "OpenSearch_2.13", "OpenSearch_2.11", "OpenSearch_2.9", "OpenSearch_2.7", "OpenSearch_2.5", "OpenSearch_2.3",
	"OpenSearch_1.3", "OpenSearch_1.2", "OpenSearch_1.1", "OpenSearch_1.0", "Elasticsearch_7.10", "Elasticsearch_7.9", "Elasticsearch_7.8",
	"Elasticsearch_7.7", "Elasticsearch_7.4", "Elasticsearch_7.1", "Elasticsearch_6.8", "Elasticsearch_6.7", "Elasticsearch_6.5",
	"Elasticsearch_6.4", "Elasticsearch_6.3", "Elasticsearch_6.2", "Elasticsearch_6.0", "Elasticsearch_5.6", "Elasticsearch_5.5",
	"Elasticsearch_5.3", "Elasticsearch_5.1", "Elasticsearch_2.3", "Elasticsearch_1.5"}

// upgrades lists, oldest first, the versions v can be upgraded to: newer versions of its own major version,
// and, at the end of a major version, the next one (6.8 goes to 7.x, 7.x and 1.x to OpenSearch 1.x and 1.3 to 2.x, 2.19 to 3.x).
func upgrades(v string) []string {
	engine, ver, _ := strings.Cut(v, "_")
	major, _, _ := strings.Cut(ver, ".")
	var out []string
	for _, t := range slices.Backward(catalog) {
		te, tv, _ := strings.Cut(t, "_")
		tmajor, _, _ := strings.Cut(tv, ".")
		if t == v || !newer(t, v) {
			continue
		}
		switch {
		case te == engine && tmajor == major && (major == "7" || major == "2" || major == "1" || major == "3" || // 5.x goes only to 5.6, 6.x to 6.3 and later
			major == "5" && t == "Elasticsearch_5.6" || major == "6" && tv >= "6.3"):
		case engine == "Elasticsearch" && v == "Elasticsearch_6.8" && te == "Elasticsearch" && tmajor == "7":
		case engine == "Elasticsearch" && te == "OpenSearch" && tmajor == "1" && (major == "7" || v == "Elasticsearch_6.8"):
		case v == "OpenSearch_1.3" && te == "OpenSearch" && tmajor == "2":
		case v == "OpenSearch_2.19" && te == "OpenSearch" && tmajor == "3":
		case v == "Elasticsearch_5.6" && te == "Elasticsearch" && tmajor == "6" && tv >= "6.3":
		default:
			continue
		}
		out = append(out, t)
	}
	return out
}

// newer reports whether a comes after b: later in the engine's own line, or OpenSearch after Elasticsearch.
func newer(a, b string) bool {
	return slices.Index(catalog, a) < slices.Index(catalog, b)
}
