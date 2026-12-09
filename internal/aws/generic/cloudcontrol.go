package generic

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/nrndev/pogi/internal/core"
)

// Cloud Control API. A resource type that CloudFormation deploys for real
// (AWS::S3::Bucket, AWS::SQS::Queue ...) runs through those same handlers; a
// type that maps onto an embedded model (AWS::EFS::FileSystem) runs through
// that service's engine. Requests run at once and keep a progress event that
// reads IN_PROGRESS, then SUCCESS, so that the waiters see a lifecycle.

// ccHandlers is the CloudFormation service, found through the hub.
type ccHandlers interface {
	HasHandler(typ string) bool
	CreateResource(account, region, typ string, props map[string]any) (string, map[string]any, error)
	UpdateResource(account, region, typ, physical string, old, props map[string]any) (map[string]any, bool, error)
	DeleteResource(account, region, typ, physical string, props map[string]any) error
	ListResources(account, region, typ string) (res map[string]map[string]any, ok bool)
	ReadResource(account, region, typ, id string) (props map[string]any, handled bool)
}

func init() {
	Override("cloudcontrol", "CreateResource", ccCreate)
	Override("cloudcontrol", "GetResource", ccGet)
	Override("cloudcontrol", "ListResources", ccList)
	Override("cloudcontrol", "UpdateResource", ccUpdate)
	Override("cloudcontrol", "DeleteResource", ccDelete)
	Override("cloudcontrol", "GetResourceRequestStatus", func(c *Call) (map[string]any, error) {
		r, err := ccRequest(c, str(c.In["RequestToken"]))
		if err != nil {
			return nil, err
		}
		return map[string]any{"ProgressEvent": ccEvent(r)}, nil
	})
	Override("cloudcontrol", "CancelResourceRequest", func(c *Call) (map[string]any, error) {
		r, err := ccRequest(c, str(c.In["RequestToken"]))
		if err != nil {
			return nil, err
		}
		switch st := ccStatus(r); st {
		case "CANCEL_IN_PROGRESS", "CANCEL_COMPLETE": // asking again is answered with where the cancel is
		case "IN_PROGRESS":
			r.Data["canceled"] = true
			Begin(r, "cancel")
			r.Updated = c.now()
			c.Put(r)
			ccUndo(c, r)
		default:
			return nil, c.Invalid("Request %s is already in status %s", r.Key, st)
		}
		return map[string]any{"ProgressEvent": ccEvent(r)}, nil
	})
	Override("cloudcontrol", "ListResourceRequests", ccListRequests)
}

// ---- backends

// ccTarget is where a type's resources live: CloudFormation's handlers, or the engine of another service.
type ccTarget struct {
	typeName string
	cfn      ccHandlers
	svc      *Service
	rt       *rtype
}

// SupportsType says whether Cloud Control manages a type through the engine of an embedded service
// (not through CloudFormation's own handlers). CloudFormation deploys such types the same way.
func (s *Service) SupportsType(typeName string) bool {
	parts := strings.Split(typeName, "::")
	if len(parts) != 3 || parts[0] != "AWS" || s.h == nil {
		return false
	}
	for _, o := range s.h.Services() {
		if g, ok := o.(*Service); ok && g != s && norm(g.meta.Name) == norm(parts[1]) {
			m, err := g.model()
			if err != nil {
				return false
			}
			rt := m.types[norm(parts[2])]
			return rt != nil && len(rt.ops[kCreate]) > 0 && len(rt.ops[kDelete]) > 0
		}
	}
	return false
}

func ccFind(c *Call, typeName string) (*ccTarget, error) {
	parts := strings.Split(typeName, "::")
	if !ccTypeNamePattern.MatchString(typeName) {
		return nil, c.Err("ValidationException", "1 validation error detected: Value '%s' at 'typeName' failed to satisfy constraint: Member must satisfy regular expression pattern: [A-Za-z0-9]{2,64}::[A-Za-z0-9]{2,64}::[A-Za-z0-9]{2,64}", typeName)
	}
	if parts[0] != "AWS" {
		return nil, c.Err("TypeNotFoundException", "The type '%s' cannot be found.", typeName)
	}
	t := &ccTarget{typeName: typeName}
	if cf, ok := c.Hub().Service("cloudformation").(ccHandlers); ok && cf.HasHandler(typeName) {
		t.cfn = cf
		return t, nil
	}
	for _, o := range c.Hub().Services() {
		if g, ok := o.(*Service); ok && g != c.Svc && norm(g.meta.Name) == norm(parts[1]) {
			m, err := g.model()
			if err != nil {
				return nil, err
			}
			if t.rt = m.types[norm(parts[2])]; t.rt != nil {
				t.svc = g
				return t, nil
			}
		}
	}
	for _, o := range c.Hub().Services() { // a service pogi has, but not this type of it
		if g, ok := o.(*Service); ok && norm(g.meta.Name) == norm(parts[1]) {
			return nil, core.Errorf(400, "UnsupportedActionException", "Resource type %s is not supported by pogi's Cloud Control API", typeName)
		}
	}
	if ccAWSServices[norm(parts[1])] { // a real AWS service whose types pogi does not have
		return nil, core.Errorf(400, "UnsupportedActionException", "Resource type %s is not supported by pogi's Cloud Control API", typeName)
	}
	return nil, c.Err("TypeNotFoundException", "The type '%s' cannot be found.", typeName)
}

// ccAWSServices are the namespaces of AWS's own resource types that pogi has no service for: a type of one of
// them is real, so Cloud Control says "not supported" and not "cannot be found".
var ccAWSServices = func() map[string]bool {
	m := map[string]bool{}
	for _, n := range strings.Fields(`AccessAnalyzer AmazonMQ Amplify AmplifyUIBuilder ApiGateway ApiGatewayV2 AppConfig AppFlow AppIntegrations
 AppMesh AppRunner AppStream AppSync ApplicationAutoScaling ApplicationInsights Athena AuditManager AutoScaling
 AutoScalingPlans B2BI Backup BackupGateway Batch Bedrock BillingConductor Budgets CE Cassandra CertificateManager Chatbot Cloud9
 CloudFormation CloudFront CloudTrail CloudWatch CodeArtifact CodeBuild CodeCommit CodeDeploy CodeGuruProfiler CodeGuruReviewer
 CodePipeline CodeStar CodeStarConnections CodeStarNotifications Cognito Comprehend Config Connect ConnectCampaigns ControlTower
 CustomerProfiles DAX DMS DataBrew DataPipeline DataSync Detective DevOpsGuru DirectoryService DocDB DynamoDB EC2 ECR ECS EFS EKS
 EMR EMRContainers EMRServerless ElastiCache ElasticBeanstalk ElasticLoadBalancing ElasticLoadBalancingV2 Elasticsearch EventSchemas
 Events Evidently FIS FMS FSx FinSpace Forecast FraudDetector GameLift GlobalAccelerator Glue Greengrass GreengrassV2 GroundStation
 GuardDuty HealthLake IAM IVS IVSChat IdentityStore ImageBuilder Inspector InspectorV2 InternetMonitor IoT IoT1Click IoTAnalytics
 IoTCoreDeviceAdvisor IoTEvents IoTFleetHub IoTFleetWise IoTSiteWise IoTThingsGraph IoTTwinMaker IoTWireless KMS KafkaConnect Kendra
 KendraRanking Kinesis KinesisAnalytics KinesisAnalyticsV2 KinesisFirehose KinesisVideo LakeFormation Lambda Lex LicenseManager Lightsail
 Location Logs LookoutEquipment LookoutMetrics LookoutVision M2 MSK MWAA Macie ManagedBlockchain MediaConnect MediaConvert MediaLive
 MediaPackage MediaPackageV2 MediaStore MediaTailor MemoryDB Neptune NetworkFirewall NetworkManager NimbleStudio OSIS Omics OpenSearchService
 OpenSearchServerless OpsWorks OpsWorksCM Organizations Panorama Personalize Pinpoint PinpointEmail Pipes Proton QLDB QuickSight RAM RDS
 RUM Redshift RedshiftServerless Rekognition ResilienceHub ResourceExplorer2 ResourceGroups RoboMaker Route53 Route53Recovery
 Route53Resolver S3 S3ObjectLambda S3Outposts S3Express S3Tables SDB SES SNS SQS SSM SSMContacts SSMIncidents SSO SageMaker Scheduler
 SecretsManager SecurityHub ServiceCatalog ServiceCatalogAppRegistry ServiceDiscovery Shield Signer SimSpaceWeaver StepFunctions Synthetics
 Timestream Transfer VerifiedPermissions VoiceID VpcLattice WAF WAFRegional WAFv2 Wisdom WorkSpaces WorkSpacesWeb XRay`) {
		m[norm(n)] = true
	}
	return m
}()

// ccOut words a URL that a service made in-process (it names localhost) with the host the caller used.
func ccOut(c *Call, s string) string {
	if c.Core == nil || c.Core.Internal || c.Core.Host == "" {
		return s
	}
	for _, scheme := range []string{"http://", "https://"} {
		if rest, ok := strings.CutPrefix(s, scheme+"localhost:"); ok {
			if _, path, ok := strings.Cut(rest, "/"); ok {
				return scheme + c.Core.Host + "/" + path
			}
		}
	}
	return s
}

func ccOutMap(c *Call, m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		if s, ok := v.(string); ok {
			v = ccOut(c, s)
		}
		out[k] = v
	}
	return out
}

// ccNotFoundDetail is what the type's handler says of a resource that is not there.
func ccNotFoundDetail(typeName, id string) string {
	switch typeName {
	case "AWS::Logs::LogGroup":
		id = `{"/properties/LogGroupName":"` + id + `"}`
	case "AWS::S3::Bucket":
		return "Bucket not found"
	case "AWS::DynamoDB::Table":
		return "Table: " + id + " does not exist."
	case "AWS::CloudWatch::Alarm":
		return "Alarm does not exist"
	case "AWS::SNS::Topic":
		return "Topic does not exist (Service: Sns, Status Code: 404, Request ID: " + core.UUID() + ") (SDK Attempt Count: 1)"
	}
	return fmt.Sprintf("Resource of type '%s' with identifier '%s' was not found.", typeName, id)
}

// ccExists words a create that found the resource already there as the type's handler does.
func ccExists(typeName string, props map[string]any, err error) error {
	e := core.AsError(err)
	if !strings.Contains(e.Code, "Exists") {
		return err
	}
	if typeName == "AWS::SQS::Queue" {
		return core.Errorf(409, "AlreadyExists", "Queue creation failed because the queue already exists")
	}
	if id := ccPropID(typeName, props); id != "" {
		return core.Errorf(409, "AlreadyExists", "Resource of type '%s' with identifier '%s' already exists.", typeName, id)
	}
	return err
}

// ccPropID is the identifier a create asked for by name (nothing when the service picks it).
func ccPropID(typeName string, props map[string]any) string {
	if typeName == "AWS::SQS::Queue" { // its identifier is the URL SQS makes
		return ""
	}
	for _, k := range []string{typeName[strings.LastIndex(typeName, ":")+1:] + "Name", "Name"} {
		if id := str(props[k]); id != "" {
			return id
		}
	}
	return ""
}

// ccNotFound is the error of a call about a resource that is not there: the handler's words, as a request
// that fails at once would show them.
func ccNotFound(c *Call, typeName, id string) error {
	return c.Err("ResourceNotFoundException", "%s Handler returned status FAILED: %s (HandlerErrorCode: NotFound, RequestToken: %s)",
		typeName, ccNotFoundDetail(typeName, id), core.UUID())
}

// ccExisting is the properties of a resource as the owning service has it now (nil: it is not there).
func ccExisting(c *Call, t *ccTarget, id string) map[string]any {
	if t.cfn == nil {
		if r := ccFetch(c, t, id); r != nil {
			return ccPropsOf(t.typeName, r)
		}
		return nil
	}
	rec := ccRecord(c, t.typeName, id)
	live, handled := t.cfn.ReadResource(c.Account, c.Region, t.typeName, id)
	switch {
	case handled && live == nil:
		return nil
	case handled:
		props := map[string]any{}
		if rec != nil {
			props = ccShown(rec)
		}
		for k, v := range live {
			props[k] = v
		}
		return props
	case rec != nil:
		return ccShown(rec)
	}
	return nil
}

// call runs an operation of the target service in-process and returns the call, for its resource.
func (t *ccTarget) call(c *Call, k kind, in map[string]any) (*Call, map[string]any, error) {
	ops := t.rt.ops[k]
	if len(ops) == 0 {
		return nil, nil, core.Errorf(400, "UnsupportedActionException", "Resource type %s does not support this action", t.typeName)
	}
	op := shortestOp(ops)
	m, _ := t.svc.model()
	if k == kCreate && op.in != nil { // a resource handler makes up the required members (an idempotency token) a template leaves out
		for _, n := range op.in.Required {
			if sh := op.in.Members[n].sh; in[n] == nil && sh.Type == "string" {
				in[n] = mintID(sh, t.rt.name)
			}
		}
	}
	tc := &Call{Svc: t.svc, Op: op.Name, In: in, Account: c.Account, Region: c.Region, op: op, m: m}
	out, err := t.svc.run(tc)
	return tc, out, err
}

// shortestOp is the plain operation (DeleteX before DeleteXBatch). It leaves the shared model's
// slice alone, since concurrent requests read it.
func shortestOp(ops []*operation) *operation {
	return slices.MinFunc(ops, func(a, b *operation) int { return len(a.Name) - len(b.Name) })
}

// identifier is what Cloud Control calls a resource: its identifiers joined with "|".
func ccIdentifier(r *Resource) string { return strings.ReplaceAll(r.Key, "/", "|") }

// properties is a stored engine resource as Cloud Control shows it.
func ccProperties(r *Resource) map[string]any {
	out := map[string]any{}
	for k, v := range r.Data {
		if !strings.HasPrefix(k, "_") {
			out[k] = v
		}
	}
	for k, v := range r.IDs {
		out[k] = v
	}
	if r.ARN != "" {
		out["Arn"] = r.ARN
	}
	if len(r.Tags) > 0 {
		var tags []any
		for _, k := range core.SortedKeys(r.Tags) {
			tags = append(tags, map[string]any{"Key": k, "Value": r.Tags[k]})
		}
		out["Tags"] = tags
	}
	return out
}

// ccAdapter says how a type whose CloudFormation property names are not its engine's member names is made and
// shown (S3 Tables): In turns the template's properties into the create call's input, After may finish the job
// with the properties as asked (the table's maintenance), Props is what Cloud Control shows of a stored
// resource (and CloudFormation's Fn::GetAtt reads), and Delete is the delete call's input.
type ccAdapter struct {
	In     func(c *Call, props map[string]any) (map[string]any, error)
	After  func(c *Call, r *Resource, asked map[string]any) error
	Props  func(r *Resource) map[string]any
	Delete func(r *Resource) map[string]any
	ID     func(r *Resource) string                      // what Cloud Control and CloudFormation call the resource, when not its key
	Key    func(svc *Service, c *Call, id string) string // the resource key of such an identifier
}

var ccAdapters = map[string]*ccAdapter{}

// ccState0 is the properties of a create call, as asked.
func ccState0(c *Call) map[string]any { p, _ := ccState(c); return p }

// ccID is the identifier of a resource of a type; ccFetch finds the resource of an identifier.
func ccID(typeName string, r *Resource) string {
	if a := ccAdapters[typeName]; a != nil && a.ID != nil {
		return a.ID(r)
	}
	return ccIdentifier(r)
}

func ccFetch(c *Call, t *ccTarget, id string) *Resource {
	key := strings.ReplaceAll(id, "|", "/")
	if a := ccAdapters[t.typeName]; a != nil && a.Key != nil {
		key = a.Key(t.svc, c, id)
	}
	return t.svc.Get(c.Account, c.Region, t.rt.name, key)
}

func ccPropsOf(typeName string, r *Resource) map[string]any {
	if a := ccAdapters[typeName]; a != nil {
		return a.Props(r)
	}
	return ccProperties(r)
}

// ---- stored records

// A "Resource" record is a CloudFormation-backed resource Cloud Control made:
// Data.Identifier, Data.Properties (what was asked), Data.Attributes (what the handler returned).
func ccRecord(c *Call, typeName, id string) *Resource { return c.Get("Resource", typeName, id) }

func ccKey(typeName, id string) string { return typeName + "/" + id }

func ccStore(c *Call, typeName, id string, props, attrs map[string]any) {
	now := c.now()
	r := &Resource{Type: "Resource", Key: ccKey(typeName, id), IDs: map[string]string{"TypeName": typeName, "Identifier": id},
		ID: id, Account: c.Account, Region: c.Region, Created: now, Updated: now,
		Data: map[string]any{"TypeName": typeName, "Identifier": id, "Properties": props, "Attributes": attrs}}
	if old := ccRecord(c, typeName, id); old != nil {
		r.Created = old.Created
	}
	c.Put(r)
}

func ccShown(r *Resource) map[string]any {
	out := map[string]any{}
	for _, k := range []string{"Attributes", "Properties"} {
		if m, ok := r.Data[k].(map[string]any); ok {
			for n, v := range m {
				out[n] = v
			}
		}
	}
	return out
}

// ---- requests

func ccRequest(c *Call, token string) (*Resource, error) {
	r := c.Get("Request", token)
	if r == nil {
		return nil, c.m.modelErr(c.op, eNotFound, "RequestToken", fmt.Sprintf("Request with token %s was not found", token))
	}
	return r, nil
}

// ccGeneralOp is, for a handler that words a failure it has no code for by the SDK call that failed, that call.
var ccGeneralOp = map[string]map[string]string{
	"AWS::SSM::Parameter": {"CREATE": "PutParameter", "UPDATE": "PutParameter", "DELETE": "DeleteParameter"},
}

// ccDone records a finished operation and returns the output of the call that made it.
func ccDone(c *Call, op, typeName, id string, model map[string]any, fail error) (map[string]any, error) {
	now := c.now()
	r := &Resource{Type: "Request", Key: core.UUID(), Account: c.Account, Region: c.Region, Created: now, Updated: now,
		Data: map[string]any{"Operation": op, "TypeName": typeName, "Identifier": id}}
	r.ID = r.Key
	if tok := str(c.In["ClientToken"]); tok != "" {
		r.Data["ClientToken"], r.Data["Fingerprint"] = tok, ccPrint(c)
	}
	if model != nil {
		b, _ := json.Marshal(model)
		r.Data["ResourceModel"] = string(b)
	}
	if fail != nil {
		e := core.AsError(fail)
		code := "GeneralServiceException"
		switch {
		case strings.Contains(e.Code, "NotFound") || e.Status == 404:
			code = "NotFound"
		case strings.Contains(e.Code, "Exists"):
			code = "AlreadyExists"
		case strings.Contains(e.Code, "Invalid") && strings.Contains(e.Code, "Attribute") || strings.Contains(e.Code, "Validation"):
			code = "InvalidRequest"
		}
		msg := e.Msg
		if ops := ccGeneralOp[typeName]; code == "GeneralServiceException" && ops[op] != "" { // this handler says only which call failed
			msg = "Error occurred during operation '" + ops[op] + "'."
		}
		r.Data["failed"], r.Data["ErrorCode"], r.Data["StatusMessage"] = true, code, msg
	}
	c.Put(r)
	return map[string]any{"ProgressEvent": ccEvent(r)}, nil
}

func ccStatus(r *Resource) string {
	switch {
	case r.Data["failed"] == true:
		return Step(r, "req", "IN_PROGRESS", "FAILED")
	case r.Data["canceled"] == true:
		return Step(r, "cancel", "CANCEL_IN_PROGRESS", "CANCEL_COMPLETE")
	}
	return Step(r, "req", "IN_PROGRESS", "SUCCESS")
}

func ccEvent(r *Resource) map[string]any {
	ev := map[string]any{"RequestToken": r.Key, "Operation": r.Data["Operation"], "TypeName": r.Data["TypeName"],
		"OperationStatus": ccStatus(r), "EventTime": r.Updated.Format(timeFmt)}
	if r.Data["canceled"] == true {
		ev["StatusMessage"] = "User Initialized the Cancellation"
	}
	for _, k := range []string{"Identifier", "ResourceModel", "ErrorCode", "StatusMessage"} {
		if v := r.Data[k]; v != nil && v != "" {
			ev[k] = v
		}
	}
	if ev["OperationStatus"] == "FAILED" {
		delete(ev, "ResourceModel")
	}
	return ev
}

func ccListRequests(c *Call) (map[string]any, error) {
	f, _ := c.In["ResourceRequestStatusFilter"].(map[string]any)
	ops, sts := asList(f["Operations"]), asList(f["OperationStatuses"])
	for _, e := range []struct {
		name string
		vals []any
		enum []string
	}{{"operations", ops, []string{"UPDATE", "DELETE", "CREATE"}},
		{"operationStatuses", sts, []string{"CANCEL_IN_PROGRESS", "SUCCESS", "IN_PROGRESS", "PENDING", "FAILED", "CANCEL_COMPLETE"}}} {
		var bad []string
		for _, v := range e.vals {
			if !slices.Contains(e.enum, str(v)) {
				bad = append(bad, str(v))
			}
		}
		if len(bad) > 0 {
			return nil, c.Err("ValidationException", "1 validation error detected: Value '[%s]' at 'resourceRequestStatusFilter.%s' failed to satisfy constraint: Member must satisfy constraint: [Member must satisfy enum value set: [%s]]",
				strings.Join(bad, ", "), e.name, strings.Join(e.enum, ", "))
		}
	}
	var evs []any
	for _, r := range c.List("Request") {
		ev := ccEvent(r)
		if len(ops) > 0 && !slices.Contains(ops, any(ev["Operation"])) || len(sts) > 0 && !slices.Contains(sts, any(ev["OperationStatus"])) {
			continue
		}
		evs = append(evs, ev)
	}
	page, next, err := ccPage(c, evs)
	if err != nil {
		return nil, err
	}
	out := map[string]any{"ResourceRequestStatusSummaries": page}
	if next != "" {
		out["NextToken"] = next
	}
	return out, nil
}

// ccPage cuts a list by MaxResults and NextToken (an offset).
func ccPage(c *Call, all []any) ([]any, string, error) {
	if tok := str(c.In["NextToken"]); tok != "" {
		if n, err := strconv.Atoi(tok); err != nil || n < 0 {
			return nil, "", c.Err("ValidationException", "Invalid NextToken")
		}
	}
	return pageOf(c, all, "NextToken", "MaxResults")
}

// ccUndo takes back what a canceled create made, as Cloud Control does when it stops a create.
// ccHideWriteOnly takes out of a read what the type's schema says is never shown.
func ccHideWriteOnly(typeName string, props map[string]any) {
	if sc := ccSchemas[typeName]; sc != nil {
		for _, k := range sc.writeOnly {
			delete(props, k)
		}
	}
}

func ccUndo(c *Call, r *Resource) {
	if r.Data["Operation"] != "CREATE" || str(r.Data["Identifier"]) == "" {
		return
	}
	typeName, id := str(r.Data["TypeName"]), str(r.Data["Identifier"])
	if t, err := ccFind(c, typeName); err == nil {
		ccRemove(c, t, id)
	}
}

// ccPrint says what a mutating call asks for, to tell a retry from a different request under one ClientToken.
func ccPrint(c *Call) string {
	return strings.Join([]string{c.Op, str(c.In["TypeName"]), str(c.In["Identifier"]), str(c.In["DesiredState"]), str(c.In["PatchDocument"])}, "\x00")
}

var ccTypeNamePattern = regexp.MustCompile(`^[A-Za-z0-9]{2,64}::[A-Za-z0-9]{2,64}::[A-Za-z0-9]{2,64}$`)

var ccTokenPattern = regexp.MustCompile(`^[-A-Za-z0-9+/=]+$`)

// ccReplay checks the ClientToken of a mutating call. A retry of a request answers with that request's event; a
// token used for another request is refused. A nil event and error means the call is new.
func ccReplay(c *Call) (map[string]any, error) {
	tok := str(c.In["ClientToken"])
	if tok == "" {
		return nil, nil
	}
	if !ccTokenPattern.MatchString(tok) {
		return nil, c.Err("ValidationException", "1 validation error detected: Value '%s' at 'clientToken' failed to satisfy constraint: Member must satisfy regular expression pattern: [-A-Za-z0-9+/=]+", tok)
	}
	for _, r := range c.List("Request") {
		if r.Data["ClientToken"] == tok {
			if r.Data["Fingerprint"] != ccPrint(c) {
				return nil, c.Err("ClientTokenConflictException", "ClientToken %s is already associated with an existing operation with RequestToken %s", tok, r.Key)
			}
			return map[string]any{"ProgressEvent": ccEvent(r)}, nil
		}
	}
	return nil, nil
}

// ccBusy refuses a call about a resource that another request of Cloud Control is still working on.
func ccBusy(c *Call, typeName, id string) error {
	if c.Core != nil && c.Core.Internal { // CloudFormation deploys through here, one step after the other
		return nil
	}
	for _, r := range c.List("Request") {
		if r.Data["TypeName"] == typeName && r.Data["Identifier"] == id && r.Data["failed"] != true && ccStatus(r) == "IN_PROGRESS" {
			return c.Err("ConcurrentOperationException", "Concurrent operation found for resource %s with RequestToken %s", id, r.Key)
		}
	}
	return nil
}

// ---- operations

func ccState(c *Call) (map[string]any, error) {
	var props map[string]any
	if err := json.Unmarshal([]byte(str(c.In["DesiredState"])), &props); err != nil || props == nil {
		return nil, c.Invalid("DesiredState must be a JSON object")
	}
	return props, nil
}

func ccCreate(c *Call) (map[string]any, error) {
	if ev, err := ccReplay(c); ev != nil || err != nil {
		return ev, err
	}
	typeName := str(c.In["TypeName"])
	t, err := ccFind(c, typeName)
	if err != nil {
		return nil, err
	}
	props, err := ccState(c)
	if err != nil {
		return nil, err
	}
	if err := ccValidate(c, typeName, props, nil); err != nil {
		return nil, err
	}
	if t.cfn != nil {
		id, attrs, err := t.cfn.CreateResource(c.Account, c.Region, typeName, props)
		if err != nil {
			return ccDone(c, "CREATE", typeName, ccPropID(typeName, props), nil, ccExists(typeName, props, err))
		}
		id, attrs = ccOut(c, id), ccOutMap(c, attrs)
		ccStore(c, typeName, id, props, attrs)
		return ccDone(c, "CREATE", typeName, id, ccShown(ccRecord(c, typeName, id)), nil)
	}
	adapter := ccAdapters[typeName]
	if adapter != nil {
		if props, err = adapter.In(c, props); err != nil {
			return ccDone(c, "CREATE", typeName, "", nil, err)
		}
	}
	tc, _, err := t.call(c, kCreate, props)
	if err == nil && adapter != nil && adapter.After != nil {
		err = adapter.After(tc, tc.Res, ccState0(c)) // tc is the call on the target service
	}
	if err != nil {
		if ce := core.AsError(err); ce.Code == "UnsupportedActionException" {
			return nil, err
		}
		return ccDone(c, "CREATE", typeName, "", nil, err)
	}
	// CloudFormation only reports an endpoint done once it is InService, so it does not wait out the settle delay.
	if typeName == "AWS::SageMaker::Endpoint" && tc.Res != nil {
		tc.Res.Data["EndpointStatus"] = "InService"
		tc.Put(tc.Res)
	}
	return ccDone(c, "CREATE", typeName, ccID(typeName, tc.Res), ccPropsOf(typeName, tc.Res), nil)
}

func ccGet(c *Call) (map[string]any, error) {
	typeName, id := str(c.In["TypeName"]), str(c.In["Identifier"])
	t, err := ccFind(c, typeName)
	if err != nil {
		return nil, err
	}
	if typeName == "AWS::Logs::LogGroup" && !regexp.MustCompile(`^`+ccSchemas[typeName].pattern["LogGroupName"]+`$`).MatchString(id) {
		// the read handler gives the name to CloudWatch Logs as a prefix, and Logs refuses a name its pattern does not allow
		return nil, c.Err("InvalidRequestException", "%s Handler returned status FAILED: 1 validation error detected: Value '%s' at 'logGroupNamePrefix' failed to satisfy constraint: Member must satisfy regular expression pattern: [\\.\\-_/#A-Za-z0-9]+ (Service: CloudWatchLogs, Status Code: 400, Request ID: %s) (HandlerErrorCode: InvalidRequest, RequestToken: %s)",
			typeName, id, core.UUID(), core.UUID())
	}
	props := ccExisting(c, t, id)
	if props == nil {
		return nil, ccNotFound(c, typeName, id)
	}
	ccHideWriteOnly(typeName, props)
	b, _ := json.Marshal(ccOutMap(c, props))
	return map[string]any{"TypeName": typeName, "ResourceDescription": map[string]any{"Identifier": id, "Properties": string(b)}}, nil
}

// ponytail: of the CloudFormation-backed types only some list what was made outside Cloud Control (see cloudformation's listers); the rest list only what Cloud Control made.
func ccList(c *Call) (map[string]any, error) {
	typeName := str(c.In["TypeName"])
	t, err := ccFind(c, typeName)
	if err != nil && core.AsError(err).Code == "UnsupportedActionException" { // a type pogi has none of
		return map[string]any{"TypeName": typeName, "ResourceDescriptions": []any{}}, nil
	} else if err != nil {
		return nil, err
	}
	var descs []any
	add := func(id string, props map[string]any) {
		id, props = ccOut(c, id), ccOutMap(c, props)
		ccHideWriteOnly(typeName, props)
		b, _ := json.Marshal(props)
		descs = append(descs, map[string]any{"Identifier": id, "Properties": string(b)})
	}
	if live, ok := listed(c, t); ok {
		for _, id := range core.SortedKeys(live) {
			props := live[id]
			if full := ccExisting(c, t, ccOut(c, id)); full != nil {
				props = full
			}
			add(id, props)
		}
	} else if t.cfn != nil {
		for _, r := range c.List("Resource") {
			if r.IDs["TypeName"] == typeName {
				add(r.ID, ccShown(r))
			}
		}
	} else {
		for _, r := range t.svc.List(c.Account, c.Region, t.rt.name) {
			add(ccID(typeName, r), ccPropsOf(typeName, r))
		}
	}
	page, next, err := ccPage(c, descs)
	if err != nil {
		return nil, err
	}
	out := map[string]any{"TypeName": typeName, "ResourceDescriptions": page}
	if next != "" {
		out["NextToken"] = next
	}
	return out, nil
}

// listed asks the owning service for a CloudFormation-backed type's resources, when pogi can.
func listed(c *Call, t *ccTarget) (map[string]map[string]any, bool) {
	if t.cfn == nil {
		return nil, false
	}
	return t.cfn.ListResources(c.Account, c.Region, t.typeName)
}

func ccUpdate(c *Call) (map[string]any, error) {
	if ev, err := ccReplay(c); ev != nil || err != nil {
		return ev, err
	}
	typeName, id := str(c.In["TypeName"]), str(c.In["Identifier"])
	t, err := ccFind(c, typeName)
	if err != nil {
		return nil, err
	}
	patch, err := ccParsePatch(c, str(c.In["PatchDocument"]))
	if err != nil {
		return nil, err
	}
	if err := ccBusy(c, typeName, id); err != nil {
		return nil, err
	}
	if t.cfn != nil {
		cur := ccExisting(c, t, id)
		if cur == nil {
			return nil, ccNotFound(c, typeName, id)
		}
		if err := ccCheckPatch(c, typeName, patch); err != nil {
			return nil, err
		}
		old, oldAttrs := cur, map[string]any(nil) // a resource made outside Cloud Control has no record of what was asked
		if r := ccRecord(c, typeName, id); r != nil {
			old, _ = r.Data["Properties"].(map[string]any)
			oldAttrs, _ = r.Data["Attributes"].(map[string]any)
		}
		doc, err := jsonPatch(cur, patch)
		if err != nil {
			return nil, c.Err("ValidationException", "%v", err)
		}
		props := doc.(map[string]any)
		if err := ccValidate(c, typeName, props, ccChanged(cur, props)); err != nil {
			return nil, err
		}
		for k := range oldAttrs { // what the handler made up is not a property
			if _, asked := old[k]; !asked {
				delete(props, k)
			}
		}
		attrs, replace, err := t.cfn.UpdateResource(c.Account, c.Region, typeName, id, old, props)
		if err == nil && replace {
			err = core.Errorf(400, "NotUpdatable", "The patch changes a property of %s that cannot be updated in place", typeName)
		}
		if err != nil {
			return ccDone(c, "UPDATE", typeName, id, nil, err)
		}
		if attrs == nil {
			attrs = oldAttrs
		}
		ccStore(c, typeName, id, props, attrs)
		return ccDone(c, "UPDATE", typeName, id, ccExisting(c, t, id), nil)
	}
	r := ccFetch(c, t, id)
	if r == nil {
		return nil, ccNotFound(c, typeName, id)
	}
	if err := ccCheckPatch(c, typeName, patch); err != nil {
		return nil, err
	}
	cur := ccProperties(r)
	doc, err := jsonPatch(cur, patch)
	if err != nil {
		return nil, c.Err("ValidationException", "%v", err)
	}
	in := doc.(map[string]any)
	if err := ccValidate(c, typeName, in, ccChanged(cur, in)); err != nil {
		return nil, err
	}
	delete(in, "Arn")
	tc, _, err := t.call(c, kUpdate, in)
	if err != nil {
		if ce := core.AsError(err); ce.Code == "UnsupportedActionException" {
			return ccDone(c, "UPDATE", typeName, id, nil, core.Errorf(400, "NotUpdatable", "%s cannot be updated", typeName))
		}
		return ccDone(c, "UPDATE", typeName, id, nil, err)
	}
	return ccDone(c, "UPDATE", typeName, id, ccProperties(tc.Res), nil)
}

func ccDelete(c *Call) (map[string]any, error) {
	if ev, err := ccReplay(c); ev != nil || err != nil {
		return ev, err
	}
	typeName, id := str(c.In["TypeName"]), str(c.In["Identifier"])
	t, err := ccFind(c, typeName)
	if err != nil {
		return nil, err
	}
	if err := ccBusy(c, typeName, id); err != nil {
		return nil, err
	}
	if err := ccRemove(c, t, id); err != nil {
		return ccDone(c, "DELETE", typeName, id, nil, err)
	}
	return ccDone(c, "DELETE", typeName, id, nil, nil)
}

// ccRemove deletes a resource through its handler or its service.
func ccRemove(c *Call, t *ccTarget, id string) error {
	typeName := t.typeName
	if t.cfn != nil {
		if ccExisting(c, t, id) == nil {
			return core.Errorf(404, "NotFound", "%s", ccNotFoundDetail(typeName, id))
		}
		var old map[string]any
		if r := ccRecord(c, typeName, id); r != nil {
			old, _ = r.Data["Properties"].(map[string]any)
		}
		if err := t.cfn.DeleteResource(c.Account, c.Region, typeName, id, old); err != nil {
			return err
		}
		c.Svc.Delete(c.Account, c.Region, "Resource", ccKey(typeName, id))
		return nil
	}
	r := ccFetch(c, t, id)
	if r == nil {
		return core.Errorf(404, "NotFound", "%s", ccNotFoundDetail(typeName, id))
	}
	in := map[string]any{}
	for k, v := range r.IDs {
		in[k] = v
	}
	if a := ccAdapters[typeName]; a != nil {
		in = a.Delete(r)
	}
	// a delete call may also need what the resource stored (WAF's LockToken)
	if ops := t.rt.ops[kDelete]; len(ops) > 0 && shortestOp(ops).in != nil {
		for _, n := range shortestOp(ops).in.Required {
			if v, ok := r.Data[n]; ok && in[n] == nil {
				in[n] = v
			}
		}
	}
	_, _, err := t.call(c, kDelete, in)
	return err
}

// ---- JSON Patch (RFC 6902)

// ccNoPath is AWS's words for a patch operation on a path the document does not have.
func ccNoPath(op, path string) error {
	return fmt.Errorf("[%s Operation] noSuchPath in source, path provided : /%s", strings.ToUpper(op), path)
}

// jsonPatch applies a patch document to a JSON value.
func jsonPatch(doc any, ops []map[string]any) (any, error) {
	b, _ := json.Marshal(doc) // work on a copy
	var cur any
	json.Unmarshal(b, &cur)
	var err error
	for _, op := range ops {
		path, from := str(op["path"]), str(op["from"])
		switch name := str(op["op"]); name {
		case "add":
			cur, err = ptrSet(cur, ptrParts(path), op["value"], true)
		case "replace":
			if _, e := ptrGet(cur, ptrParts(path)); e != nil {
				return nil, ccNoPath("replace", path)
			}
			cur, err = ptrSet(cur, ptrParts(path), op["value"], false)
		case "remove":
			cur, err = ptrRemove(cur, ptrParts(path))
		case "move", "copy":
			var v any
			if v, err = ptrGet(cur, ptrParts(from)); err == nil {
				if name == "move" {
					cur, err = ptrRemove(cur, ptrParts(from))
				}
				if err == nil {
					cur, err = ptrSet(cur, ptrParts(path), v, true)
				}
			}
		case "test":
			var v any
			if v, err = ptrGet(cur, ptrParts(path)); err == nil {
				a, _ := json.Marshal(v)
				e, _ := json.Marshal(op["value"])
				if string(a) != string(e) {
					err = fmt.Errorf("test failed")
				}
			}
		default:
			err = fmt.Errorf("unknown operation %q", name)
		}
		if err != nil {
			if strings.Contains(err.Error(), "no member") || strings.Contains(err.Error(), "no index") {
				return nil, ccNoPath(str(op["op"]), path)
			}
			return nil, fmt.Errorf("[%s Operation] %v, path provided : /%s", strings.ToUpper(str(op["op"])), err, path)
		}
	}
	return cur, nil
}

func ptrParts(p string) []string {
	if p == "" {
		return nil
	}
	parts := strings.Split(strings.TrimPrefix(p, "/"), "/")
	for i, s := range parts {
		parts[i] = strings.NewReplacer("~1", "/", "~0", "~").Replace(s)
	}
	return parts
}

func ptrGet(doc any, parts []string) (any, error) {
	for _, p := range parts {
		switch x := doc.(type) {
		case map[string]any:
			v, ok := x[p]
			if !ok {
				return nil, fmt.Errorf("no member %q", p)
			}
			doc = v
		case []any:
			i, err := strconv.Atoi(p)
			if err != nil || i < 0 || i >= len(x) {
				return nil, fmt.Errorf("no index %q", p)
			}
			doc = x[i]
		default:
			return nil, fmt.Errorf("cannot descend into %q", p)
		}
	}
	return doc, nil
}

// ptrSet sets (or, with insert, inserts into an array) the value at a path and returns the new document.
func ptrSet(doc any, parts []string, v any, insert bool) (any, error) {
	if len(parts) == 0 {
		return v, nil
	}
	switch x := doc.(type) {
	case map[string]any:
		if len(parts) == 1 {
			x[parts[0]] = v
			return x, nil
		}
		sub, ok := x[parts[0]]
		if !ok {
			return nil, fmt.Errorf("no member %q", parts[0])
		}
		nv, err := ptrSet(sub, parts[1:], v, insert)
		x[parts[0]] = nv
		return x, err
	case []any:
		if len(parts) == 1 {
			if parts[0] == "-" {
				return append(x, v), nil
			}
			i, err := strconv.Atoi(parts[0])
			if err != nil || i < 0 || i > len(x) || !insert && i == len(x) {
				return nil, fmt.Errorf("no index %q", parts[0])
			}
			if insert {
				return slices.Insert(x, i, v), nil
			}
			x[i] = v
			return x, nil
		}
		i, err := strconv.Atoi(parts[0])
		if err != nil || i < 0 || i >= len(x) {
			return nil, fmt.Errorf("no index %q", parts[0])
		}
		nv, err := ptrSet(x[i], parts[1:], v, insert)
		x[i] = nv
		return x, err
	}
	return nil, fmt.Errorf("cannot descend into %q", parts[0])
}

func ptrRemove(doc any, parts []string) (any, error) {
	if len(parts) == 0 {
		return nil, fmt.Errorf("cannot remove the document")
	}
	switch x := doc.(type) {
	case map[string]any:
		if len(parts) == 1 {
			if _, ok := x[parts[0]]; !ok {
				return nil, fmt.Errorf("no member %q", parts[0])
			}
			delete(x, parts[0])
			return x, nil
		}
		sub, ok := x[parts[0]]
		if !ok {
			return nil, fmt.Errorf("no member %q", parts[0])
		}
		nv, err := ptrRemove(sub, parts[1:])
		x[parts[0]] = nv
		return x, err
	case []any:
		i, err := strconv.Atoi(parts[0])
		if err != nil || i < 0 || i >= len(x) {
			return nil, fmt.Errorf("no index %q", parts[0])
		}
		if len(parts) == 1 {
			return slices.Delete(x, i, i+1), nil
		}
		nv, err := ptrRemove(x[i], parts[1:])
		x[i] = nv
		return x, err
	}
	return nil, fmt.Errorf("cannot descend into %q", parts[0])
}
