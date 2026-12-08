package generic

import (
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// What a describe says about a SageMaker resource beyond what the create call stored: the members AWS
// always sets (who made it, the default lineage group, settings left at their defaults). A member the
// create call stored is kept.

func smDefaults(typ string, f func(r *Resource) map[string]any) {
	Derive("sagemaker", typ, func(r *Resource) map[string]any {
		out := map[string]any{}
		for k, v := range f(r) {
			if _, has := r.Data[k]; !has {
				out[k] = v
			}
		}
		return out
	})
}

func init() {
	const svc = "sagemaker"
	lineage := func(r *Resource) string {
		return core.ARN("sagemaker", r.Region, r.Account, "lineage-group/sagemaker-default-lineage-group")
	}
	for _, t := range []string{"Action", "Artifact", "Context"} {
		smDefaults(t, func(r *Resource) map[string]any {
			return map[string]any{"CreatedBy": map[string]any{}, "LastModifiedBy": map[string]any{}, "LineageGroupArn": lineage(r), "Properties": map[string]any{}}
		})
	}
	for _, t := range []string{"Experiment", "Trial"} {
		smDefaults(t, func(r *Resource) map[string]any {
			return map[string]any{"CreatedBy": map[string]any{}, "LastModifiedBy": map[string]any{}}
		})
	}
	smDefaults("TrialComponent", func(r *Resource) map[string]any {
		return map[string]any{"CreatedBy": map[string]any{}, "LastModifiedBy": map[string]any{}, "DisplayName": r.Name, "LineageGroupArn": lineage(r),
			"InputArtifacts": map[string]any{}, "OutputArtifacts": map[string]any{}, "Metrics": []any{}, "Sources": []any{}}
	})
	smDefaults("ModelCard", func(r *Resource) map[string]any {
		return map[string]any{"CreatedBy": map[string]any{}, "LastModifiedBy": map[string]any{}, "ModelCardVersion": 1.0}
	})
	for _, t := range []string{"Hub", "ModelPackageGroup"} {
		smDefaults(t, func(r *Resource) map[string]any {
			return map[string]any{"CreatedBy": smIdentity(r.Account), "LastModifiedBy": smIdentity(r.Account)}
		})
	}
	smDefaults("Pipeline", func(r *Resource) map[string]any {
		return map[string]any{"CreatedBy": smIdentity(r.Account), "LastModifiedBy": smIdentity(r.Account), "PipelineDisplayName": r.Name}
	})
	smDefaults("ModelPackage", func(r *Resource) map[string]any {
		return map[string]any{"CreatedBy": smIdentity(r.Account), "CertifyForMarketplace": false, "ModelPackageRegistrationType": "Registered",
			"ModelPackageStatusDetails": map[string]any{"ValidationStatuses": []any{}, "ImageScanStatuses": []any{}}}
	})
	smDefaults("AIWorkloadConfig", func(r *Resource) map[string]any { return map[string]any{"Tags": []any{}} })
	smDefaults("EndpointConfig", func(r *Resource) map[string]any {
		return map[string]any{"EnableNetworkIsolation": false, "MetricsConfig": map[string]any{"EnableDetailedObservability": true}}
	})
	smDefaults("Endpoint", func(r *Resource) map[string]any {
		return map[string]any{"MetricsConfig": map[string]any{"EnableDetailedObservability": true}}
	})
	// the ARNs of experiment parts say so
	arnTemplates[svc+"/Trial"] = "experiment-trial/{TrialName}"
	arnTemplates[svc+"/TrialComponent"] = "experiment-trial-component/{TrialComponentName}"

	// the settings of a model and a training job that are left at their defaults
	aiSeed(svc, "CreateModel", func(c *Call, r *Resource) {
		if r.Data["EnableNetworkIsolation"] == nil {
			r.Data["EnableNetworkIsolation"] = false
		}
		withMode := func(v any) any {
			m := map[string]any{}
			for k, x := range aiAmap(v) {
				m[k] = x
			}
			if m["Mode"] == nil {
				m["Mode"] = "SingleModel"
			}
			return m
		}
		if r.Data["PrimaryContainer"] != nil {
			r.Data["PrimaryContainer"] = withMode(r.Data["PrimaryContainer"])
		}
		if cs := asList(r.Data["Containers"]); len(cs) > 0 {
			out := make([]any, len(cs))
			for i, e := range cs {
				out[i] = withMode(e)
			}
			r.Data["Containers"] = out
		}
	})
}

// The SageMaker Service Catalog portfolio is on or off for an account and region.
func init() {
	const svc = "sagemaker"
	set := func(op, status string) {
		Override(svc, op, func(c *Call) (map[string]any, error) {
			now := time.Now().UTC()
			c.Put(&Resource{Type: "ServicecatalogPortfolio", Key: "portfolio", Name: "portfolio", Account: c.Account, Region: c.Svc.region(c.Region), Data: map[string]any{"Status": status}, Created: now, Updated: now})
			return map[string]any{}, nil
		})
	}
	set("EnableSagemakerServicecatalogPortfolio", "Enabled")
	set("DisableSagemakerServicecatalogPortfolio", "Disabled")
	Override(svc, "GetSagemakerServicecatalogPortfolioStatus", func(c *Call) (map[string]any, error) {
		if r := c.Get("ServicecatalogPortfolio", "portfolio"); r != nil {
			return map[string]any{"Status": r.Data["Status"]}, nil
		}
		return map[string]any{"Status": "Disabled"}, nil
	})
}

// An app is Pending, then InService; deleted, it is Deleting, then stays as a Deleted record.
func init() {
	const svc = "sagemaker"
	aiSeed(svc, "CreateApp", func(c *Call, r *Resource) { r.Data["Status"] = "Pending" }, func(c *Call) error {
		if old := c.resolve(c.m.types["app"]); old != nil {
			if old.Data["Status"] != "Deleted" {
				return c.Err("ResourceInUse", "App [%s] already exists.", old.Name)
			}
			c.Svc.Delete(c.Account, c.Region, "App", old.Key) // a deleted app's name is free again
		}
		return nil
	})
	aiSettle(svc, "App", "Status", map[string]string{"Pending": "InService", "Deleting": "Deleted"}, settleAfter, "DescribeApp", "ListApps")
	aiSeed(svc, "CreateUserProfile", func(c *Call, r *Resource) { r.Data["Status"] = "Pending" })
	aiSettle(svc, "UserProfile", "Status", map[string]string{"Pending": "InService"}, settleAfter, "DescribeUserProfile", "ListUserProfiles")
	Override(svc, "DeleteApp", func(c *Call) (map[string]any, error) {
		r := c.resolve(c.m.types["app"])
		if r == nil {
			return nil, smMiss["DeleteApp"].err(c)
		}
		r = r.clone()
		switch r.Data["Status"] {
		case "Deleting":
			return nil, c.Err("ValidationException", "App [%s] is already being deleted. Wait until the app is deleted.", r.Name)
		case "Deleted":
			return nil, c.Err("ValidationException", "App [%s] has already been deleted. For tracking purposes, apps are available in the ListApps API results for only 24 hours after deletion.", r.Name)
		}
		r.Data["Status"], r.Updated = "Deleting", time.Now().UTC()
		c.Put(r)
		return map[string]any{}, nil
	})
}
