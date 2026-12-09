package generic

import (
	"strings"
)

// Rules SageMaker enforces on the calls that make resources, which the engine does not know: a role
// SageMaker may assume, a resource the call refers to, and a few inputs AWS refuses.

type smIAM interface {
	RoleExists(account, name string) bool
	RoleTrust(account, name string) (trust string, maxSession int, ok bool)
}

// smRoleOK says whether SageMaker can assume the role: it exists and trusts sagemaker.amazonaws.com.
func smRoleOK(c *Call, arn string) bool {
	_, name, ok := strings.Cut(arn, ":role/")
	if !ok {
		return false
	}
	if i := strings.LastIndex(name, "/"); i >= 0 {
		name = name[i+1:]
	}
	iam, ok := c.Hub().Service("iam").(smIAM)
	if !ok {
		return true // no IAM in this hub: nothing to check against
	}
	trust, _, found := iam.RoleTrust(c.Account, name)
	return found && strings.Contains(trust, "sagemaker.amazonaws.com")
}

// smPath reads the strings at a path of the input: members split by dots, a list stepped through with [].
func smPath(v any, path string) []string {
	if path == "" {
		if s, ok := v.(string); ok && s != "" {
			return []string{s}
		}
		return nil
	}
	head, rest, _ := strings.Cut(path, ".")
	var out []string
	if h, isList := strings.CutSuffix(head, "[]"); isList {
		for _, e := range asList(aiAmap(v)[h]) {
			out = append(out, smPath(e, rest)...)
		}
		return out
	}
	return smPath(aiAmap(v)[head], rest)
}

const (
	smAssume    = "Could not assume role {role}. Please ensure that the role exists and allows principal 'sagemaker.amazonaws.com' to assume the role."
	smAssumeAlt = "SageMaker is unable to perform: sts:AssumeRole on the role. Check if you have a trust relationship for 'sagemaker.amazonaws.com' to assume the role."
)

// smRoles lists the calls that take a role, where the role is in the input, and the words of the error.
var smRoles = []struct{ op, path, msg string }{
	{"CreateTrainingJob", "RoleArn", smAssume},
	{"CreateProcessingJob", "RoleArn", smAssume},
	{"CreateAutoMLJob", "RoleArn", smAssume},
	{"CreateAutoMLJobV2", "RoleArn", smAssume},
	{"CreateHyperParameterTuningJob", "TrainingJobDefinition.RoleArn", smAssumeAlt},
	{"CreateMlflowApp", "RoleArn", smAssumeAlt},
	{"CreateCluster", "InstanceGroups[].ExecutionRole", "SageMaker HyperPod cannot assume the execution role {role}. Please ensure that the execution role allows the action sts:AssumeRole for the service principal sagemaker.amazonaws.com."},
	{"CreateModel", "ExecutionRoleArn", `The execution role ARN "{role}" is invalid. Please ensure that the role exists and that its trust relationship policy allows the action "sts:AssumeRole" for the service principal "sagemaker.amazonaws.com".`},
}

func init() {
	const svc = "sagemaker"
	for _, r := range smRoles {
		Check(svc, r.op, func(c *Call) error {
			for _, arn := range smPath(c.In, r.path) {
				if !smRoleOK(c, arn) {
					return c.Err("ValidationException", "%s", strings.ReplaceAll(r.msg, "{role}", arn))
				}
			}
			return nil
		})
	}
}

// smNoDomain is the error of a call that names a domain that is not there.
func smNoDomain(c *Call) error {
	if id := str(c.In["DomainId"]); !aiHasResource(c, "Domain", id) {
		return c.Err("ValidationException", "Domain [%s] does not exist", id)
	}
	return nil
}

func init() {
	const svc = "sagemaker"
	Check(svc, "CreateUserProfile", smNoDomain)
	Check(svc, "CreateSpace", smNoDomain)
	Check(svc, "CreateApp", func(c *Call) error {
		if err := smNoDomain(c); err != nil {
			return err
		}
		if p := str(c.In["UserProfileName"]); p != "" && c.Get("UserProfile", str(c.In["DomainId"]), p) == nil {
			return c.Err("ValidationException", "UserProfile [%s] does not exist.", p)
		}
		return nil
	})
	Check(svc, "CreateInferenceComponent", func(c *Call) error {
		if n := str(c.In["EndpointName"]); !aiHasResource(c, "Endpoint", n) {
			return c.Err("ValidationException", `Could not find endpoint "%s".`, n)
		}
		return nil
	})
	Check(svc, "CreateTransformJob", func(c *Call) error {
		if n := str(c.In["ModelName"]); !aiHasResource(c, "Model", n) {
			return c.Err("ValidationException", `Could not find model "%s".`, n)
		}
		return nil
	})
	Check(svc, "CreateImageVersion", func(c *Call) error {
		if n := str(c.In["ImageName"]); !aiHasResource(c, "Image", n) {
			return c.Err("ResourceNotFound", "Image with ARN %s does not exist", smFmt(c, "{ImageName@image}"))
		}
		return nil
	})
	Check(svc, "CreateAIBenchmarkJob", func(c *Call) error {
		if n := str(c.In["AIWorkloadConfigIdentifier"]); !aiHasResource(c, "AIWorkloadConfig", n) {
			return c.Err("ResourceNotFound", "AIWorkloadConfig '%s' not found for this account.", n)
		}
		if arn := str(c.In["RoleArn"]); !smRoleOK(c, arn) {
			return c.Err("ValidationException", "Unable to assume the provided RoleArn. Ensure the role exists and its trust policy allows this service to assume it.")
		}
		return nil
	})
	for _, op := range []string{"CreateClusterSchedulerConfig", "CreateComputeQuota"} {
		Check(svc, op, func(c *Call) error {
			if !aiHasResource(c, "Cluster", str(c.In["ClusterArn"])) {
				return c.Err("ValidationException", "Specified cluster not found")
			}
			return nil
		})
	}
	// pogi has no catalog of public hub content to copy from.
	Check(svc, "CreateHubContentReference", func(c *Call) error {
		return c.Err("ValidationException", "Requested source ARN does not exist.")
	})
	// No training plan offerings exist to buy.
	Check(svc, "CreateTrainingPlan", func(c *Call) error {
		return c.Err("AccessDeniedException", "Access to training plan offering ID is denied")
	})
	Check(svc, "CreateDomain", func(c *Call) error {
		if str(c.In["VpcId"]) == "" || len(asList(c.In["SubnetIds"])) == 0 {
			return c.Err("ValidationException", "VpcId and SubnetIds are required for SageMaker AI Domain not created by SageMaker Unified Studio.")
		}
		return nil
	})
	Check(svc, "CreateNotebookInstance", func(c *Call) error {
		if str(c.In["SubnetId"]) != "" && len(asList(c.In["SecurityGroupIds"])) == 0 {
			return c.Err("ValidationException", "Check if the security groups are specified")
		}
		return nil
	})
	Check(svc, "CreateInferenceRecommendationsJob", func(c *Call) error {
		if str(c.In["JobType"]) == "Default" && aiAmap(c.In["InputConfig"])["ResourceLimit"] != nil {
			return c.Err("ValidationException", "Default JobType will not accept ResourceLimit")
		}
		return nil
	})
	Check(svc, "CreateProject", func(c *Call) error {
		id := str(aiAmap(c.In["ServiceCatalogProvisioningDetails"])["ProductId"])
		if sc, ok := c.Hub().Service("servicecatalog").(*Service); ok && id != "" {
			found := false
			for _, p := range sc.List(c.Account, c.Region, "Product") {
				found = found || p.ID == id || p.Name == id
			}
			if !found {
				return c.Err("ValidationException", "Product %s does not exist or access was denied", id)
			}
		}
		return nil
	})
}

// The presigned URL calls answer a URL on pogi's own host (a customer reaches nothing else), for a resource
// that is there.
func init() {
	const svc = "sagemaker"
	url := func(c *Call, path string) string {
		return "https://" + smHost(c) + path + "?authToken=" + randHex(32)
	}
	presign := func(op, typ, key, member, path, notFound string, code string) {
		Override(svc, op, func(c *Call) (map[string]any, error) {
			name := str(c.In[key])
			if name == "" || !aiHasResource(c, typ, name) {
				return nil, c.Err(code, "%s", smFmt(c, notFound))
			}
			return map[string]any{member: url(c, path+"/"+name)}, nil
		})
	}
	presign("CreatePresignedNotebookInstanceUrl", "NotebookInstance", "NotebookInstanceName", "AuthorizedUrl", "/notebook", "Notebook Instance {NotebookInstanceName@notebook-instance} does not exist", "ValidationException")
	presign("CreatePresignedMlflowTrackingServerUrl", "MlflowTrackingServer", "TrackingServerName", "AuthorizedUrl", "/mlflow", "Tracking Server with the following ARN does not exist: {TrackingServerName@mlflow-tracking-server}", "ResourceNotFound")
	presign("CreatePresignedDomainUrl", "Domain", "DomainId", "AuthorizedUrl", "/studio", "Domain [{DomainId}] does not exist", "ValidationException")
	Override(svc, "CreatePresignedMlflowAppUrl", func(c *Call) (map[string]any, error) {
		if !aiHasResource(c, "MlflowApp", str(c.In["Arn"])) {
			return nil, c.Err("ValidationException", "Resource does not exist")
		}
		return map[string]any{"AuthorizedUrl": url(c, "/mlflow-app")}, nil
	})
	Override(svc, "CreatePartnerAppPresignedUrl", func(c *Call) (map[string]any, error) {
		if !aiHasResource(c, "PartnerApp", str(c.In["Arn"])) {
			return nil, c.Err("ResourceNotFound", "App entity does not exist.")
		}
		return map[string]any{"Url": url(c, "/partner-app")}, nil
	})
	Check(svc, "CreateHubContentPresignedUrls", func(c *Call) error {
		hub, typ, name := str(c.In["HubName"]), str(c.In["HubContentType"]), str(c.In["HubContentName"])
		switch {
		case hub == "SageMakerPublicHub" && typ == "Model": // pogi has no public hub content
			return c.Err("ValidationException", "Hub content with name arn:aws:sagemaker:%s:aws:hub-content/SageMakerPublicHub/Model/%s does not exist.", c.Svc.region(c.Region), name)
		case hub != "SageMakerPublicHub" && typ == "ModelReference":
			return nil
		}
		return c.Err("ValidationException", "Invalid combination of HubName and HubContentType arguments, either use SageMakerPublicHub with Model type, or a private hub with ModelReference type.")
	})
}

// smHost is the host the call came to: published URLs point at it.
func smHost(c *Call) string {
	if c.Core == nil || c.Core.Host == "" {
		return "localhost"
	}
	return c.Core.Host
}
