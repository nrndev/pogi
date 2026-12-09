package generic

import (
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// Configuration bundles keep every version: each create and update makes one, named by a UUID, with the
// version it came from.

func acBundle(c *Call) (*Resource, error) {
	r := aiFind(c, "ConfigurationBundle", "bundleId")
	if r == nil {
		return nil, c.Err("ResourceNotFoundException", "Configuration bundle not found")
	}
	return r, nil
}

// acVersion records a new version of the bundle from its stored data and the request.
func acVersion(c *Call, r *Resource) map[string]any {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	branch := firstOf(str(c.In["branchName"]), str(r.Data["branchName"]), "mainline")
	msg := str(c.In["commitMessage"])
	parents := aiStrList(c.In["parentVersionIds"])
	if c.Op == "CreateConfigurationBundle" {
		msg = firstOf(msg, "Initial bundle creation")
	}
	v := map[string]any{"versionId": core.UUID(), "versionCreatedAt": now, "components": r.Data["components"], "description": r.Data["description"], "bundleName": r.Data["bundleName"],
		"lineageMetadata": map[string]any{"branchName": branch, "commitMessage": msg, "parentVersionIds": append([]any{}, asAny(parents)...)}}
	vs, _ := r.Data["_v"].([]any)
	r.Data["_v"] = append(vs, v)
	r.Data["versionId"], r.Data["lineageMetadata"] = v["versionId"], v["lineageMetadata"]
	return v
}

func asAny(ss []string) []any {
	out := make([]any, len(ss))
	for i, s := range ss {
		out[i] = s
	}
	return out
}

func init() {
	for _, op := range []string{"CreateConfigurationBundle", "UpdateConfigurationBundle"} {
		acPost(op, func(c *Call, out map[string]any) {
			r := c.Res
			if r == nil {
				return
			}
			out["versionId"] = acVersion(c, r)["versionId"]
			c.Put(r)
		})
	}
	Override(acSvc, "GetConfigurationBundleVersion", func(c *Call) (map[string]any, error) {
		r, err := acBundle(c)
		if err != nil {
			return nil, err
		}
		vs, _ := r.Data["_v"].([]any)
		for _, x := range vs {
			if v, _ := x.(map[string]any); v != nil && v["versionId"] == c.In["versionId"] {
				out := map[string]any{"bundleArn": r.ARN, "bundleId": r.IDs["bundleId"], "createdAt": r.Created.Format(time.RFC3339Nano)}
				for k, val := range v {
					out[k] = val
				}
				return out, nil
			}
		}
		return nil, c.Err("ResourceNotFoundException", "Configuration bundle version not found")
	})
	Override(acSvc, "ListConfigurationBundleVersions", func(c *Call) (map[string]any, error) {
		r, err := acBundle(c)
		if err != nil {
			return nil, err
		}
		vs, _ := r.Data["_v"].([]any)
		items := []any{}
		for _, x := range vs {
			v, _ := x.(map[string]any)
			items = append(items, map[string]any{"bundleArn": r.ARN, "bundleId": r.IDs["bundleId"], "lineageMetadata": v["lineageMetadata"], "versionCreatedAt": v["versionCreatedAt"], "versionId": v["versionId"]})
		}
		return map[string]any{"versions": items}, nil
	})
}
