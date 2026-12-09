package generic

import (
	"strings"

	"github.com/nrndev/pogi/internal/core"
)

// Inference profiles and prompt routers that AWS provides in every account: the cross-Region
// (SYSTEM_DEFINED) profiles of the catalog's models and the two default prompt routers.

const routeStamp = "2024-11-01T00:00:00.000Z"

// systemProfiles is the profile of every catalog model that is called through one.
func systemProfiles(c *Call) []map[string]any {
	var out []map[string]any
	for _, l := range foundationModels {
		f := strings.Split(l, "|")
		if !strings.Contains(f[5], "INFERENCE_PROFILE") {
			continue
		}
		id := "us." + f[0]
		out = append(out, map[string]any{
			"inferenceProfileName": "US " + f[1], "inferenceProfileId": id, "status": "ACTIVE", "type": "SYSTEM_DEFINED",
			"inferenceProfileArn": core.ARN("bedrock", c.Region, c.Account, "inference-profile/"+id),
			"description":         "Routes requests to " + f[1] + " in the US Regions.",
			"models":              []any{map[string]any{"modelArn": core.ARN("bedrock", c.Region, "", "foundation-model/"+f[0])}},
			"createdAt":           routeStamp, "updatedAt": routeStamp})
	}
	return out
}

func defaultRouters(c *Call) []map[string]any {
	m := func(id string) any {
		return map[string]any{"modelArn": core.ARN("bedrock", c.Region, "", "foundation-model/"+id)}
	}
	mk := func(name, id string, models []string, fallback string) map[string]any {
		var ms []any
		for _, x := range models {
			ms = append(ms, m(x))
		}
		return map[string]any{"promptRouterName": name, "promptRouterArn": core.ARN("bedrock", c.Region, c.Account, "default-prompt-router/"+id+":1"),
			"description": "Routes requests among the " + name + " models.", "models": ms, "fallbackModel": m(fallback),
			"routingCriteria": map[string]any{"responseQualityDifference": 0.0}, "status": "AVAILABLE", "type": "default",
			"createdAt": routeStamp, "updatedAt": routeStamp}
	}
	return []map[string]any{
		mk("Anthropic Prompt Router", "anthropic.claude", []string{"anthropic.claude-3-haiku-20240307-v1:0", "anthropic.claude-3-5-sonnet-20240620-v1:0"}, "anthropic.claude-3-5-sonnet-20240620-v1:0"),
		mk("Meta Prompt Router", "meta.llama", []string{"meta.llama3-1-8b-instruct-v1:0", "meta.llama3-1-70b-instruct-v1:0"}, "meta.llama3-1-70b-instruct-v1:0"),
	}
}

func init() {
	// own profiles and routers answer through the engine; these add the AWS ones
	Override("bedrock", "ListInferenceProfiles", func(c *Call) (map[string]any, error) {
		out, err := c.Default()
		if err != nil {
			return nil, err
		}
		if t := str(c.In["typeEquals"]); t == "" || t == "SYSTEM_DEFINED" {
			var sums []any
			for _, s := range systemProfiles(c) {
				sums = append(sums, s)
			}
			out["inferenceProfileSummaries"] = append(sums, asList(out["inferenceProfileSummaries"])...)
		}
		return out, nil
	})
	Override("bedrock", "GetInferenceProfile", func(c *Call) (map[string]any, error) {
		id := str(c.In["inferenceProfileIdentifier"])
		for _, s := range systemProfiles(c) {
			if id == s["inferenceProfileId"] || id == s["inferenceProfileArn"] {
				return s, nil
			}
		}
		return c.Default()
	})
	Override("bedrock", "ListPromptRouters", func(c *Call) (map[string]any, error) {
		out, err := c.Default()
		if err != nil {
			return nil, err
		}
		if t := str(c.In["type"]); t == "" || t == "default" {
			var sums []any
			for _, s := range defaultRouters(c) {
				sums = append(sums, s)
			}
			out["promptRouterSummaries"] = append(sums, asList(out["promptRouterSummaries"])...)
		}
		return out, nil
	})
	Override("bedrock", "GetPromptRouter", func(c *Call) (map[string]any, error) {
		for _, s := range defaultRouters(c) {
			if str(c.In["promptRouterArn"]) == s["promptRouterArn"] {
				return s, nil
			}
		}
		return c.Default()
	})
	aiSeed("bedrock", "CreatePromptRouter", func(c *Call, r *Resource) {
		r.Data["type"], r.Data["status"], r.Data["promptRouterArn"] = "custom", "AVAILABLE", r.ARN
	})
}
