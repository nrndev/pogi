package generic

import (
	"fmt"
	"regexp"
	"strings"
)

// SageMaker's own words for the errors of missing and duplicate resources. Which error code it uses
// differs by resource: most say ResourceNotFound, but models, endpoints, jobs and a few more say
// ValidationException. The wording is from AWS's recorded errors.
//
// A line is: operation | resource type | code | message. Codes: R ResourceNotFound, V ValidationException,
// I ResourceInUse, C ConflictException. In a message {Member} is the input's value, {Member@path} is that
// value as an ARN (it is left alone when it already is one), {region} and {account} are the call's.
const smMissing = `
BatchAddClusterNodes|Cluster|R|Cluster with name {ClusterName} not found
DeleteAIBenchmarkJob|AIBenchmarkJob|R|AIBenchmarkJob '{AIBenchmarkJobName}' not found.{lumen}
DescribeAIBenchmarkJob|AIBenchmarkJob|R|AIBenchmarkJob '{AIBenchmarkJobName}' not found.
StopAIBenchmarkJob|AIBenchmarkJob|R|AIBenchmarkJob '{AIBenchmarkJobName}' not found.
DeleteAIRecommendationJob|AIRecommendationJob|R|Job '{AIRecommendationJobName}' not found.{lumen}
DescribeAIRecommendationJob|AIRecommendationJob|R|Job '{AIRecommendationJobName}' not found.
StopAIRecommendationJob|AIRecommendationJob|R|Job '{AIRecommendationJobName}' not found.
DeleteAIWorkloadConfig|AIWorkloadConfig|R|AIWorkloadConfig '{AIWorkloadConfigName}' not found.{lumen}
DescribeAIWorkloadConfig|AIWorkloadConfig|R|AIWorkloadConfig '{AIWorkloadConfigName}' not found.
DescribeAction|Action|R|Action '{ActionName@action}' does not exist.
DeleteAlgorithm|Algorithm|V|Algorithm {AlgorithmName@algorithm} does not exist.
DescribeAlgorithm|Algorithm|V|Algorithm {AlgorithmName@algorithm} does not exist.
DeleteApp|App|R|App [arn:aws:sagemaker:{region}:{account}:app/{DomainId}/{UserProfileName}/{AppType}/{AppName}] does not exist.
DescribeAppImageConfig|AppImageConfig|R|AppImageConfig [{AppImageConfigName@app-image-config}] does not exist
DescribeArtifact|Artifact|R|Artifact '{ArtifactArn}' does not exist.
DescribeAutoMLJob|AutoMLJob|R|Amazon SageMaker can't find an AutoML job called {AutoMLJobName}.
DescribeAutoMLJobV2|AutoMLJobV2|R|Amazon SageMaker can't find an AutoML job called {AutoMLJobName}.
StopAutoMLJob|AutoMLJob|R|Amazon SageMaker can't find an AutoML job called {AutoMLJobName}.
DeleteCluster|Cluster|R|Cluster with name {ClusterName} not found
DescribeCluster|Cluster|R|Cluster with name {ClusterName} not found
DescribeClusterEvent|Cluster|R|Cluster with name {ClusterName} not found
DeleteClusterSchedulerConfig|ClusterSchedulerConfig|R|Cluster scheduler config with arn {ClusterSchedulerConfigId@cluster-scheduler-config} could not be found
DescribeClusterSchedulerConfig|ClusterSchedulerConfig|R|Cluster scheduler config with arn {ClusterSchedulerConfigId@cluster-scheduler-config} could not be found
DescribeCodeRepository|CodeRepository|V|Cannot find CodeRepository: {CodeRepositoryName@code-repository}
DeleteCompilationJob|CompilationJob|V|Failed to delete Compilation Job with name {CompilationJobName}. Job does not exist or its status not STOPPED, FAILED or COMPLETED.
DescribeCompilationJob|CompilationJob|V|No Compilation Job with name {CompilationJobName} found
StopCompilationJob|CompilationJob|V|Failed to stop Compilation Job with name {CompilationJobName}. Job does not exist or its status not INPROGRESS or STARTING.
DeleteComputeQuota|ComputeQuota|R|Compute Quota with arn {ComputeQuotaId@compute-quota} could not be found
DescribeComputeQuota|ComputeQuota|R|Compute Quota with arn {ComputeQuotaId@compute-quota} could not be found
DescribeContext|Context|R|Context '{ContextName@context}' does not exist.
DescribeDomain|Domain|R|Domain [arn:aws:sagemaker:{region}:{account}:domain/{DomainId}] does not exist.
DeleteEndpoint|Endpoint|V|Could not find endpoint "{EndpointName}".
DescribeEndpoint|Endpoint|V|Could not find endpoint "{EndpointName}".
DeleteEndpointConfig|EndpointConfig|V|Could not find endpoint configuration "{EndpointConfigName}".
DescribeEndpointConfig|EndpointConfig|V|Could not find endpoint configuration "{EndpointConfigName}".
DescribeExperiment|Experiment|R|Experiment '{ExperimentName@experiment}' does not exist.
DeleteFeatureGroup|FeatureGroup|R|Resource Not Found: Amazon SageMaker can't find a FeatureGroup with name {FeatureGroupName}
DescribeFeatureGroup|FeatureGroup|R|Resource Not Found: Amazon SageMaker can't find a FeatureGroup with name {FeatureGroupName}
DeleteHub|Hub|R|Hub with name {HubName} does not exist.
DescribeHub|Hub|R|Hub with name {HubName} does not exist.
DeleteHubContent|HubContent|R|Hub content with name {HubContentName} does not exist.
DeleteHubContentReference|HubContentReference|R|Hub content with name {HubContentName} does not exist.
DescribeHyperParameterTuningJob|HyperParameterTuningJob|R|Amazon SageMaker can't find a tuning job called {HyperParameterTuningJobName}. Type another name.
StopHyperParameterTuningJob|HyperParameterTuningJob|R|Amazon SageMaker can't find a tuning job called {HyperParameterTuningJobName}. Type another name.
DeleteImage|Image|R|Image with ARN {ImageName@image} does not exist
DescribeImage|Image|R|Image with ARN {ImageName@image} does not exist
DeleteInferenceComponent|InferenceComponent|V|Could not find inference component "{InferenceComponentName@inference-component}".
DescribeInferenceComponent|InferenceComponent|V|Could not find inference component "{InferenceComponentName@inference-component}".
DeleteInferenceExperiment|InferenceExperiment|R|InferenceExperiment {Name} not found for account {account}
DescribeInferenceExperiment|InferenceExperiment|R|InferenceExperiment {Name} not found for account {account}
StartInferenceExperiment|InferenceExperiment|R|InferenceExperiment {Name} not found for account {account}
StopInferenceExperiment|InferenceExperiment|R|InferenceExperiment {Name} not found for account {account}
StopInferenceRecommendationsJob|InferenceRecommendationsJob|R|Inference recommendations job {JobName} not found.
GetScalingConfigurationRecommendation|InferenceRecommendationsJob|R|Inference recommendations job {InferenceRecommendationsJobName} was not found.
DeleteJob|Job|R|RFT job not found for key: arn:aws:sagemaker:{region}:{account}:job/{JobCategory}/{JobName}{duplo}
StopJob|Job|R|RFT job not found for key: arn:aws:sagemaker:{region}:{account}:job/{JobCategory}/{JobName}
DeleteMlflowApp|MlflowApp|R|MLflow app entity does not exist.
DescribeMlflowApp|MlflowApp|R|MLflow app entity does not exist.
DeleteModel|Model|V|Could not find model "{ModelName}".
DescribeModel|Model|V|Could not find model "{ModelName}".
DescribeModelCard|ModelCard|R|Modelcard {ModelCardName@model-card} does not exist
DeleteModelCard|ModelCard|R|Modelcard {ModelCardName@model-card} does not exist
DeleteModelPackage|ModelPackage|V|ModelPackage {ModelPackageName@model-package} does not exist.
DescribeModelPackage|ModelPackage|V|ModelPackage {ModelPackageName@model-package} does not exist.
DeleteModelPackageGroup|ModelPackageGroup|V|ModelPackageGroup {ModelPackageGroupName@model-package-group} does not exist.
DescribeInferenceRecommendationsJob|InferenceRecommendationsJob|R|Inference recommendations job {JobName} for {account} not found.
DescribeModelCardExportJob|ModelCardExportJob|R|{ModelCardExportJobArn} does not exist
DescribeModelPackageGroup|ModelPackageGroup|V|ModelPackageGroup {ModelPackageGroupName@model-package-group} does not exist.
GetModelPackageGroupPolicy|ModelPackageGroupPolicy|V|Cannot find resource policy for: {ModelPackageGroupName@model-package-group}
DeleteOptimizationJob|OptimizationJob|V|No Optimization Job with name {OptimizationJobName} found
DescribeOptimizationJob|OptimizationJob|V|No Optimization Job with name {OptimizationJobName} found
StopOptimizationJob|OptimizationJob|V|Failed to stop Optimization Job with name {OptimizationJobName}. Job does not exist or its status not INPROGRESS or STARTING.
DeletePartnerApp|PartnerApp|R|App entity does not exist.
DescribePartnerApp|PartnerApp|R|App entity does not exist.
DeletePipeline|Pipeline|R|Pipeline '{PipelineName@pipeline}' does not exist.
DescribePipeline|Pipeline|R|Pipeline '{PipelineName@pipeline}' does not exist.
StartPipelineExecution|Pipeline|R|Pipeline '{PipelineName@pipeline}' does not exist.
DescribePipelineExecution|PipelineExecution|R|Pipeline execution '{PipelineExecutionArn}' does not exist.
ListPipelineParametersForExecution|PipelineExecution|R|Pipeline execution '{PipelineExecutionArn}' does not exist.
RetryPipelineExecution|PipelineExecution|R|Pipeline execution '{PipelineExecutionArn}' does not exist.
StopPipelineExecution|PipelineExecution|R|Pipeline execution '{PipelineExecutionArn}' does not exist.
DescribeProcessingJob|ProcessingJob|V|Could not find requested job with name: {ProcessingJobName}
StopProcessingJob|ProcessingJob|V|Could not find job to update with name: {ProcessingJobName}
DeleteProject|Project|V|Project {ProjectName@project} does not exist.
DescribeProject|Project|V|Project {ProjectName@project} does not exist.
StartSession|Space|R|Space [{ResourceIdentifier}] does not exist.
DescribeStudioLifecycleConfig|StudioLifecycleConfig|R|LifecycleConfig [{StudioLifecycleConfigName@studio-lifecycle-config}] does not exist.
DescribeTrainingJob|TrainingJob|V|Requested resource not found.
StopTrainingJob|TrainingJob|V|Requested resource not found.
StopTrainingSession|TrainingSession|R|Training session not found: {TrainingSessionName}
DescribeTransformJob|TransformJob|V|Could not find requested job with name: {TransformJobName}
StopTransformJob|TransformJob|V|Could not find job to update with name: {TransformJobName}
DescribeTrial|Trial|R|Trial '{TrialName@trial}' does not exist.
DescribeTrialComponent|TrialComponent|R|Trial component '{TrialComponentName@trial-component}' does not exist.
`

const smDuplicate = `
CreateAIWorkloadConfig|AIWorkloadConfig|I|AIWorkloadConfig with name '{AIWorkloadConfigName}' already exists for this account.
CreateAlgorithm|Algorithm|V|Algorithm already exists: {AlgorithmName@algorithm}
CreateEndpointConfig|EndpointConfig|V|Cannot create already existing endpoint configuration "{EndpointConfigName@endpoint-config}".
CreateExperiment|Experiment|V|Experiment names must be unique within an AWS account and region. Experiment with name ({ExperimentName}) already exists.
CreateFeatureGroup|FeatureGroup|I|Resource Already Exists: FeatureGroup with name {FeatureGroupName} already exists. Choose a different name.
CreateHub|Hub|I|A hub with name {HubName} already exists. Please use a different name and try again.
CreateImage|Image|I|The Image with ImageName {ImageName} already exists. Please use a different ImageName.
CreateModelCard|ModelCard|C|Modelcard {ModelCardName@model-card} with version 1 already exists
`

type smText struct{ typ, code, msg string }

var (
	smMiss = smLoad(smMissing)
	smDup  = smLoad(smDuplicate)
)

func smLoad(table string) map[string]smText {
	out := map[string]smText{}
	for _, line := range strings.Split(strings.TrimSpace(table), "\n") {
		f := strings.SplitN(line, "|", 4)
		out[f[0]] = smText{f[1], map[string]string{"R": "ResourceNotFound", "V": "ValidationException", "I": "ResourceInUse", "C": "ConflictException"}[f[2]], f[3]}
	}
	return out
}

var smSub = regexp.MustCompile(`\{(\w+)(?:@([\w-]+))?\}`)

// smFmt fills the placeholders of a message from the call.
func smFmt(c *Call, tmpl string) string {
	return smSub.ReplaceAllStringFunc(tmpl, func(m string) string {
		g := smSub.FindStringSubmatch(m)
		switch g[1] {
		case "lumen": // what the Java service adds to the messages of some deletes
			return fmt.Sprintf(" (Service: SageMakerLumen, Status Code: 400, Request ID: %s) (SDK Attempt Count: 1)", smReqID(c))
		case "duplo":
			return fmt.Sprintf(" (Service: SageMakerDuplo, Status Code: 404, Request ID: %s) (SDK Attempt Count: 1)", smReqID(c))
		case "region":
			return c.Svc.region(c.Region)
		case "account":
			return c.Account
		}
		v := str(c.In[g[1]])
		if g[2] != "" && !strings.HasPrefix(v, "arn:") {
			v = "arn:aws:sagemaker:" + c.Svc.region(c.Region) + ":" + c.Account + ":" + g[2] + "/" + v
		}
		return v
	})
}

func smReqID(c *Call) string {
	if c.Core == nil {
		return "00000000-0000-0000-0000-000000000000"
	}
	return c.Core.RequestID
}

func (t smText) err(c *Call) error { return c.Err(t.code, "%s", smFmt(c, t.msg)) }

// smErr is SageMaker's error for a missing (or, with dup, an already existing) resource, or nil when the
// operation has no wording of its own.
func smErr(c *Call, dup bool) error {
	tab := smMiss
	if dup {
		tab = smDup
	}
	if t, ok := tab[c.Op]; ok {
		return t.err(c)
	}
	return nil
}

// smExists says whether the resource a call names exists. A type the engine does not model (a pipeline
// execution) is looked for by any string of the input.
func smExists(c *Call, typ string) bool {
	if t := c.m.types[norm(typ)]; t != nil {
		return c.resolve(t) != nil
	}
	for _, v := range c.In {
		if s, ok := v.(string); ok && s != "" && aiHasResource(c, typ, s) {
			return true
		}
	}
	return false
}

func init() {
	errText["sagemaker"] = smErr
	// The operations that only stop or start a resource would answer for one that is not there.
	for op, t := range smMiss {
		if override("sagemaker", op) != nil {
			continue
		}
		Override("sagemaker", op, func(c *Call) (map[string]any, error) {
			if c.op.kind == kOther && !smExists(c, t.typ) {
				return nil, t.err(c)
			}
			return c.Default()
		})
	}
}
