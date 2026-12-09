package batch

// Service environments, quota shares, service jobs, consumable resources and
// the job queue snapshot. Service jobs wait in RUNNABLE: pogi has no SageMaker
// to run them on.

import (
	"cmp"
	"encoding/json"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/nrndev/pogi/internal/core"
)

// execErr is the message style of AWS Batch's Java validations.
func execErr(c *core.Ctx, format string, a ...any) error {
	return core.Errorf(http.StatusBadRequest, "ClientException", "%s", "Error executing request, Exception : "+sprintf(format, a...)+", RequestId: "+c.RequestID)
}

func sprintf(format string, a ...any) string {
	if len(a) == 0 {
		return format
	}
	return core.Errorf(0, "", format, a...).Msg
}

func badRequest(format string, a ...any) error {
	return core.Errorf(http.StatusBadRequest, "BadRequestException", format, a...)
}

// Limit is one capacity limit of a service environment or quota share.
type Limit struct {
	Max  *int   `json:"maxCapacity,omitempty"`
	Unit string `json:"capacityUnit,omitempty"`
}

// SvcEnv is a service environment.
type SvcEnv struct {
	Name   string            `json:"serviceEnvironmentName"`
	Arn    string            `json:"serviceEnvironmentArn"`
	Type   string            `json:"serviceEnvironmentType"`
	State  string            `json:"state"`
	Status string            `json:"status"`
	Limits []Limit           `json:"capacityLimits"`
	Tags   map[string]string `json:"tags"`
}

// Quota is a quota share of a job queue.
type Quota struct {
	Name       string            `json:"quotaShareName"`
	Arn        string            `json:"quotaShareArn"`
	Queue      string            `json:"jobQueueArn"`
	Limits     []Limit           `json:"capacityLimits"`
	Sharing    map[string]any    `json:"resourceSharingConfiguration"`
	Preemption map[string]any    `json:"preemptionConfiguration"`
	State      string            `json:"state"`
	Status     string            `json:"status"`
	Tags       map[string]string `json:"tags"`
}

// Consumable is a consumable resource.
type Consumable struct {
	Name    string            `json:"consumableResourceName"`
	Arn     string            `json:"consumableResourceArn"`
	Total   int64             `json:"totalQuantity"`
	Type    string            `json:"resourceType"`
	Created int64             `json:"createdAt"`
	Tags    map[string]string `json:"tags,omitempty"`
}

// SvcJob is a service job.
type SvcJob struct {
	ID         string            `json:"jobId"`
	Arn        string            `json:"jobArn"`
	Name       string            `json:"jobName"`
	Queue      string            `json:"jobQueue"`
	Type       string            `json:"serviceJobType"`
	Payload    string            `json:"serviceRequestPayload"`
	Status     string            `json:"status"`
	Reason     string            `json:"statusReason,omitempty"`
	Created    int64             `json:"createdAt"`
	Scheduled  int64             `json:"scheduledAt,omitempty"`
	Started    int64             `json:"startedAt"`
	Stopped    int64             `json:"stoppedAt,omitempty"`
	Terminated bool              `json:"isTerminated"`
	Priority   *int              `json:"schedulingPriority,omitempty"`
	Share      string            `json:"shareIdentifier,omitempty"`
	QuotaShare string            `json:"quotaShareName,omitempty"`
	Retry      json.RawMessage   `json:"retryStrategy,omitempty"`
	Preemption json.RawMessage   `json:"preemptionConfiguration,omitempty"`
	Timeout    json.RawMessage   `json:"timeoutConfig,omitempty"`
	Attempts   []any             `json:"attempts"`
	Usage      []any             `json:"capacityUsage"`
	Tags       map[string]string `json:"tags"`
}

func (s *Service) addServiceOps() {
	for op, h := range map[string]core.Handler{
		"CreateServiceEnvironment":     core.H(s.createSvcEnv),
		"DescribeServiceEnvironments":  core.H(s.describeSvcEnvs),
		"UpdateServiceEnvironment":     core.H(s.updateSvcEnv),
		"DeleteServiceEnvironment":     core.H(s.deleteSvcEnv),
		"CreateQuotaShare":             core.H(s.createQuota),
		"DescribeQuotaShare":           core.H(s.describeQuota),
		"ListQuotaShares":              core.H(s.listQuotas),
		"UpdateQuotaShare":             core.H(s.updateQuota),
		"DeleteQuotaShare":             core.H(s.deleteQuota),
		"CreateConsumableResource":     core.H(s.createConsumable),
		"DescribeConsumableResource":   core.H(s.describeConsumable),
		"ListConsumableResources":      core.H(s.listConsumables),
		"UpdateConsumableResource":     core.H(s.updateConsumable),
		"DeleteConsumableResource":     core.H(s.deleteConsumable),
		"ListJobsByConsumableResource": core.H(s.listJobsByConsumable),
		"SubmitServiceJob":             core.H(s.submitSvcJob),
		"DescribeServiceJob":           core.H(s.describeSvcJob),
		"ListServiceJobs":              core.H(s.listSvcJobs),
		"UpdateServiceJob":             core.H(s.updateSvcJob),
		"TerminateServiceJob":          core.H(s.terminateSvcJob),
		"TerminateServiceJobs":         core.H(s.terminateSvcJobs),
		"CancelJobs":                   core.H(s.cancelJobs),
		"TerminateJobs":                core.H(s.terminateJobs),
		"GetJobQueueSnapshot":          core.H(s.snapshot),
	} {
		s.ops[op] = h
	}
}

func checkLimits(c *core.Ctx, limits []Limit) error {
	for _, l := range limits {
		if l.Max != nil && *l.Max <= 0 {
			return execErr(c, "Max capacity must be more than 0.")
		}
	}
	return nil
}

// ---- service environments ----

func (s *Service) svcEnv(c *core.Ctx, r string) *SvcEnv {
	if e := s.st.SvcEnvs[ref(c.Account, c.Region, "service-environment", r)]; e != nil && e.Status != "DELETING" {
		return e
	}
	return nil
}

func (s *Service) createSvcEnv(c *core.Ctx, e *SvcEnv) (any, error) {
	if err := validName("serviceEnvironmentName", e.Name); err != nil {
		return nil, err
	}
	if e.Type != "SAGEMAKER_TRAINING" {
		return nil, clientErr("serviceEnvironmentType must be SAGEMAKER_TRAINING")
	}
	if len(e.Limits) == 0 {
		return nil, execErr(c, "capacityLimits is required and cannot be empty.")
	}
	if err := checkLimits(c, e.Limits); err != nil {
		return nil, err
	}
	if e.State != "" && e.State != "ENABLED" && e.State != "DISABLED" {
		return nil, clientErr("state must be ENABLED or DISABLED")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	k := prefix(c) + e.Name
	if s.st.SvcEnvs[k] != nil {
		return nil, clientErr("Object already exists")
	}
	e.Arn, e.State, e.Status = c.ARN("batch", "service-environment/"+e.Name), cmp.Or(e.State, "ENABLED"), "VALID"
	if e.Tags == nil {
		e.Tags = map[string]string{}
	}
	s.st.SvcEnvs[k] = e
	return map[string]string{"serviceEnvironmentName": e.Name, "serviceEnvironmentArn": e.Arn}, nil
}

func (s *Service) describeSvcEnvs(c *core.Ctx, in *struct {
	ServiceEnvironments []string
	MaxResults          int
	NextToken           string
}) (any, error) {
	if len(in.ServiceEnvironments) > 100 {
		return nil, execErr(c, "Number of service environments should be between 1 and 100.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return paged("serviceEnvironments", pick(s.st.SvcEnvs, c, "service-environment", in.ServiceEnvironments), in.NextToken, in.MaxResults)
}

func (s *Service) updateSvcEnv(c *core.Ctx, in *struct {
	ServiceEnvironment string
	State              string
	CapacityLimits     []Limit
}) (any, error) {
	for _, l := range in.CapacityLimits {
		if l.Max != nil && *l.Max <= 0 {
			return nil, clientErr("Max capacity must be more than 0.")
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.svcEnv(c, in.ServiceEnvironment)
	if e == nil {
		return nil, clientErr("%s does not exist", c.ARN("batch", "service-environment/"+lastPart(in.ServiceEnvironment)))
	}
	e.State = cmp.Or(in.State, e.State)
	if in.CapacityLimits != nil {
		e.Limits = in.CapacityLimits
	}
	return map[string]string{"serviceEnvironmentName": e.Name, "serviceEnvironmentArn": e.Arn}, nil
}

// lastPart is the name of a resource given by name or ARN.
func lastPart(r string) string {
	if _, _, _, res, ok := core.ParseARN(r); ok {
		return res[strings.IndexByte(res, '/')+1:]
	}
	return r
}

func (s *Service) deleteSvcEnv(c *core.Ctx, in *struct{ ServiceEnvironment string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.svcEnv(c, in.ServiceEnvironment)
	if e == nil {
		return nil, nil // deleting what is gone succeeds
	}
	if e.State != "DISABLED" {
		return nil, clientErr("Cannot delete an enabled service environment, set the state to DISABLED first.")
	}
	for _, q := range s.st.Queues {
		if q.Status != "DELETING" && slices.ContainsFunc(q.SvcOrder, func(o SvcOrder) bool { return o.Env == e.Arn }) {
			return nil, clientErr("Cannot delete, found existing JobQueue relationship.")
		}
	}
	delete(s.st.SvcEnvs, prefix(c)+e.Name)
	return nil, nil
}

// ---- quota shares ----

var quotaNameRE = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)
var quotaARNRE = regexp.MustCompile(`^arn:[^:]+:batch:[^:]*:[0-9]{12}:job-queue/([A-Za-z0-9_-]+)/quota-share/([A-Za-z0-9_-]+)$`)

// quotaKey turns a quota share ARN into its state key (account/region/queue/share).
func quotaKey(arn string) (string, bool) {
	m := quotaARNRE.FindStringSubmatch(arn)
	if m == nil {
		return "", false
	}
	_, region, account, _, _ := core.ParseARN(arn)
	return account + "/" + region + "/" + m[1] + "/" + m[2], true
}

func (s *Service) quotaByArn(c *core.Ctx, arn string) (*Quota, error) {
	k, ok := quotaKey(arn)
	if !ok {
		return nil, execErr(c, "Quota Share arn should match a valid Quota Share arn pattern")
	}
	if q := s.st.Quotas[k]; q != nil && q.Status != "DELETING" {
		return q, nil
	}
	return nil, clientErr("%s does not exist.", arn)
}

func checkSharing(c *core.Ctx, sharing, preemption map[string]any) error {
	if st, _ := sharing["strategy"].(string); st != "RESERVE" && st != "LEND" && st != "LEND_AND_BORROW" {
		return execErr(c, "strategy must be one of [RESERVE, LEND, LEND_AND_BORROW].")
	}
	if p, _ := preemption["inSharePreemption"].(string); p != "ENABLED" && p != "DISABLED" {
		return execErr(c, "inSharePreemption must be one of [ENABLED, DISABLED].")
	}
	return nil
}

func (s *Service) createQuota(c *core.Ctx, req *struct {
	Quota
	JobQueue string
}) (any, error) {
	in := &req.Quota
	in.Queue = req.JobQueue
	if !quotaNameRE.MatchString(in.Name) {
		return nil, execErr(c, "quotaShareName should match a valid pattern.")
	}
	if len(in.Limits) == 0 {
		return nil, execErr(c, "capacityLimits is required and cannot be empty.")
	}
	for _, l := range in.Limits {
		if l.Max != nil && *l.Max <= 0 {
			return nil, execErr(c, "maxCapacity must be greater than 0.")
		}
	}
	if in.Sharing == nil || in.Preemption == nil {
		return nil, execErr(c, "resourceSharingConfiguration and preemptionConfiguration are required.")
	}
	if err := checkSharing(c, in.Sharing, in.Preemption); err != nil {
		return nil, err
	}
	// in.Queue is a name or an ARN
	if strings.HasPrefix(in.Queue, "arn:") {
		if _, _, acct, res, ok := core.ParseARN(in.Queue); !ok || len(acct) != 12 || !strings.HasPrefix(res, "job-queue/") {
			return nil, badRequest("%s/quota-share/%s is not a valid AmazonResourceName (ARN)", in.Queue, in.Name)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	q := s.st.Queues[ref(c.Account, c.Region, "job-queue", in.Queue)]
	if q == nil || q.Status == "DELETING" {
		return nil, execErr(c, "%s does not exist.", in.Queue)
	}
	k := prefix(c) + q.Name + "/" + in.Name
	if old := s.st.Quotas[k]; old != nil && old.Status != "DELETING" {
		return nil, clientErr("QuotaShare with name %s already exists for job queue %s", in.Name, in.Queue)
	}
	in.Queue, in.Arn = q.Arn, q.Arn+"/quota-share/"+in.Name
	in.State, in.Status = cmp.Or(in.State, "ENABLED"), "VALID"
	if in.Tags == nil {
		in.Tags = map[string]string{}
	}
	s.st.Quotas[k] = in
	return map[string]string{"quotaShareName": in.Name, "quotaShareArn": in.Arn}, nil
}

func (s *Service) describeQuota(c *core.Ctx, in *struct{ QuotaShareArn string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	q, err := s.quotaByArn(c, in.QuotaShareArn)
	if err != nil {
		return nil, err
	}
	return q, nil
}

func (s *Service) listQuotas(c *core.Ctx, in *struct {
	JobQueue   string
	MaxResults *int
	NextToken  string
}) (any, error) {
	n, err := maxResults(c, in.MaxResults, 100, "Max Results should be greater than or equal to 1 and less than or equal to 100.")
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	list := []*Quota{}
	if q := s.st.Queues[ref(c.Account, c.Region, "job-queue", in.JobQueue)]; q != nil {
		for _, k := range core.SortedKeys(s.st.Quotas) {
			if s.st.Quotas[k].Queue == q.Arn && s.st.Quotas[k].Status != "DELETING" {
				list = append(list, s.st.Quotas[k])
			}
		}
	}
	return paged("quotaShares", list, in.NextToken, n)
}

func (s *Service) updateQuota(c *core.Ctx, in *struct {
	QuotaShareArn                                         string
	CapacityLimits                                        []Limit
	ResourceSharingConfiguration, PreemptionConfiguration map[string]any
	State                                                 string
}) (any, error) {
	if len(in.CapacityLimits) == 0 && in.CapacityLimits != nil {
		return nil, execErr(c, "capacityLimits is required and cannot be empty.")
	}
	for _, l := range in.CapacityLimits {
		if l.Max != nil && *l.Max <= 0 {
			return nil, execErr(c, "maxCapacity must be greater than 0.")
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	q, err := s.quotaByArn(c, in.QuotaShareArn)
	if err != nil {
		return nil, err
	}
	next := *q
	if in.CapacityLimits != nil {
		next.Limits = in.CapacityLimits
	}
	if in.ResourceSharingConfiguration != nil {
		next.Sharing = in.ResourceSharingConfiguration
	}
	if in.PreemptionConfiguration != nil {
		next.Preemption = in.PreemptionConfiguration
	}
	if err := checkSharing(c, next.Sharing, next.Preemption); err != nil {
		return nil, err
	}
	next.State, next.Status = cmp.Or(in.State, q.State), "VALID"
	*q = next
	return map[string]string{"quotaShareName": q.Name, "quotaShareArn": q.Arn}, nil
}

func (s *Service) deleteQuota(c *core.Ctx, in *struct{ QuotaShareArn string }) (any, error) {
	k, ok := quotaKey(in.QuotaShareArn)
	if !ok {
		return nil, execErr(c, "Quota Share arn should match a valid Quota Share arn pattern")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	q := s.st.Quotas[k]
	if q == nil || q.Status == "DELETING" {
		return nil, nil // deleting what is gone succeeds
	}
	if q.State != "DISABLED" {
		return nil, clientErr("Quota Share must be DISABLED before deleting.")
	}
	delete(s.st.Quotas, k)
	return nil, nil
}

// maxResults checks a page size given in a request (nil: not given) and returns it, 0 meaning the default.
func maxResults(c *core.Ctx, n *int, most int, msg string) (int, error) {
	if n == nil {
		return 0, nil
	}
	if *n < 1 || *n > most {
		return 0, execErr(c, "%s", msg)
	}
	return *n, nil
}

// ---- consumable resources ----

func (s *Service) consumable(c *core.Ctx, r string) *Consumable {
	return s.st.Consumables[ref(c.Account, c.Region, "consumable-resource", r)]
}

func missingConsumable(c *core.Ctx, r string, dot string) error {
	if !nameRE.MatchString(lastPart(r)) {
		return clientErr("Provided name %s is not supported pattern[a-zA-Z_0-9-]{1,128}", r)
	}
	return clientErr("%s does not exist%s", c.ARN("batch", "consumable-resource/"+lastPart(r)), dot)
}

// inUse sums the units RUNNING and STARTING jobs hold of a consumable resource. Lock held.
func (s *Service) inUse(co *Consumable) (n int64) {
	for _, j := range s.st.Jobs {
		if j.Status != "RUNNING" && j.Status != "STARTING" {
			continue
		}
		for _, u := range s.jobConsumables(j) {
			if lastPart(u.Resource) == co.Name {
				n += u.Quantity
			}
		}
	}
	return n
}

// use is one consumable resource a job needs.
type use struct {
	Resource string `json:"consumableResource"`
	Quantity int64  `json:"quantity"`
}

// jobConsumables are the consumable resources a job needs: its submission's, else its definition's. Lock held.
func (s *Service) jobConsumables(j *Job) []use {
	raw := j.Consumables
	if raw == nil {
		for _, d := range s.st.Defs {
			if d.Arn == j.Def {
				raw = d.Consumables
			}
		}
	}
	var p struct{ ConsumableResourceList []use }
	json.Unmarshal(raw, &p)
	return p.ConsumableResourceList
}

func (s *Service) createConsumable(c *core.Ctx, in *Consumable) (any, error) {
	if err := validName("consumableResourceName", in.Name); err != nil {
		return nil, err
	}
	if in.Type == "" {
		in.Type = "REPLENISHABLE"
	}
	if in.Type != "REPLENISHABLE" && in.Type != "NON_REPLENISHABLE" {
		return nil, execErr(c, "resourceType needs to be one of the following values: [REPLENISHABLE, NON_REPLENISHABLE]")
	}
	if in.Total < 0 {
		return nil, execErr(c, "Quantity cannot be a negative number.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	k := prefix(c) + in.Name
	if s.st.Consumables[k] != nil {
		return nil, clientErr("Object already exists")
	}
	in.Arn, in.Created = c.ARN("batch", "consumable-resource/"+in.Name), time.Now().UnixMilli()
	if in.Tags == nil {
		in.Tags = map[string]string{}
	}
	s.st.Consumables[k] = in
	return map[string]string{"consumableResourceName": in.Name, "consumableResourceArn": in.Arn}, nil
}

func (s *Service) describeConsumable(c *core.Ctx, in *struct{ ConsumableResource string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	co := s.consumable(c, in.ConsumableResource)
	if co == nil {
		return nil, missingConsumable(c, in.ConsumableResource, "")
	}
	used := s.inUse(co)
	return map[string]any{"consumableResourceName": co.Name, "consumableResourceArn": co.Arn, "totalQuantity": co.Total,
		"inUseQuantity": used, "availableQuantity": co.Total - used, "resourceType": co.Type, "createdAt": co.Created, "tags": co.Tags}, nil
}

func (s *Service) listConsumables(c *core.Ctx, in *struct {
	Filters    []filter
	MaxResults *int
	NextToken  string
}) (any, error) {
	n, err := maxResults(c, in.MaxResults, 100, "Max Results should be greater than 0 and less than or equal to 100")
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []map[string]any{}
	for _, co := range pick(s.st.Consumables, c, "", nil) {
		if !matches(&Job{Name: co.Name}, in.Filters) && len(in.Filters) > 0 {
			continue
		}
		out = append(out, map[string]any{"consumableResourceArn": co.Arn, "consumableResourceName": co.Name, "totalQuantity": co.Total,
			"inUseQuantity": s.inUse(co), "resourceType": co.Type})
	}
	return paged("consumableResources", out, in.NextToken, n)
}

func (s *Service) updateConsumable(c *core.Ctx, in *struct {
	ConsumableResource string
	Operation          string
	Quantity           int64
}) (any, error) {
	if in.Operation != "SET" && in.Operation != "ADD" && in.Operation != "REMOVE" {
		return nil, execErr(c, "Update operation needs to be one of the following values: [SET, ADD, REMOVE]")
	}
	if in.Quantity < 0 {
		return nil, execErr(c, "Quantity cannot be a negative number.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	co := s.consumable(c, in.ConsumableResource)
	if co == nil {
		return nil, missingConsumable(c, in.ConsumableResource, "")
	}
	switch in.Operation {
	case "SET":
		co.Total = in.Quantity
	case "ADD":
		co.Total += in.Quantity
	case "REMOVE":
		co.Total = max(co.Total-in.Quantity, 0)
	}
	return map[string]any{"consumableResourceName": co.Name, "consumableResourceArn": co.Arn, "totalQuantity": co.Total}, nil
}

func (s *Service) deleteConsumable(c *core.Ctx, in *struct{ ConsumableResource string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	co := s.consumable(c, in.ConsumableResource)
	if co == nil {
		if !nameRE.MatchString(lastPart(in.ConsumableResource)) {
			return nil, missingConsumable(c, in.ConsumableResource, "")
		}
		return nil, nil // deleting what is gone succeeds
	}
	if s.inUse(co) > 0 {
		return nil, clientErr("Consumable resource cannot be deleted when in use")
	}
	delete(s.st.Consumables, prefix(c)+co.Name)
	return nil, nil
}

func (s *Service) listJobsByConsumable(c *core.Ctx, in *struct {
	ConsumableResource string
	Filters            []filter
	MaxResults         *int
	NextToken          string
}) (any, error) {
	n, err := maxResults(c, in.MaxResults, 1000, "Max Results should be greater than 0 and less than or equal to 1000")
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	co := s.consumable(c, in.ConsumableResource)
	if co == nil {
		return nil, missingConsumable(c, in.ConsumableResource, ".")
	}
	var list []*Job
	for _, k := range core.SortedKeys(s.st.Jobs) {
		j := s.st.Jobs[k]
		if !strings.HasPrefix(k, prefix(c)) || j.Status == "SUCCEEDED" || j.Status == "FAILED" || !matches(j, in.Filters) {
			continue
		}
		if slices.ContainsFunc(s.jobConsumables(j), func(u use) bool { return lastPart(u.Resource) == co.Name }) {
			list = append(list, j)
		}
	}
	out := []map[string]any{}
	for _, j := range list {
		var qty int64
		for _, u := range s.jobConsumables(j) {
			if lastPart(u.Resource) == co.Name {
				qty = u.Quantity
			}
		}
		out = append(out, map[string]any{"jobArn": j.Arn, "jobQueueArn": j.Queue, "jobName": j.Name, "jobDefinitionArn": j.Def,
			"shareIdentifier": j.Share, "jobStatus": j.Status, "quantity": qty, "statusReason": j.Reason, "startedAt": j.Started, "createdAt": j.Created,
			"consumableResourceProperties": map[string]any{"consumableResourceList": s.jobConsumables(j)}})
	}
	return paged("jobs", out, in.NextToken, n)
}

// ---- service jobs ----

func (s *Service) svcJob(c *core.Ctx, id string) *SvcJob {
	return s.st.SvcJobs[prefix(c)+lastPart(id)]
}

func svcMissing(c *core.Ctx, id string) error {
	return clientErr("%s does not exist", c.ARN("batch", "service-job/"+id))
}

func (s *Service) submitSvcJob(c *core.Ctx, in *SvcJob) (any, error) {
	if err := validName("jobName", in.Name); err != nil {
		return nil, execErr(c, "Job name should match valid pattern")
	}
	if in.Type != "SAGEMAKER_TRAINING" {
		return nil, clientErr("serviceJobType must be SAGEMAKER_TRAINING")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	q := s.st.Queues[ref(c.Account, c.Region, "job-queue", in.Queue)]
	if q == nil || q.Status == "DELETING" {
		return nil, clientErr("JobQueue %s not found.", in.Queue)
	}
	if q.State != "ENABLED" {
		return nil, clientErr("JobQueue %s not ENABLED.", q.Arn)
	}
	if q.Type != "SAGEMAKER_TRAINING" {
		return nil, clientErr("JobQueue %s is not a service job queue.", q.Arn)
	}
	if in.QuotaShare == "" && s.quotaManaged(q) {
		return nil, clientErr("Job without quotaShareName cannot be submitted to a job queue with quota share scheduling policy.")
	}
	if in.QuotaShare != "" {
		if qs := s.st.Quotas[prefix(c)+q.Name+"/"+in.QuotaShare]; qs == nil || qs.Status == "DELETING" {
			return nil, clientErr("QuotaShare %s not found.", in.QuotaShare)
		}
	}
	in.ID = core.UUID()
	in.Arn, in.Queue = c.ARN("batch", "service-job/"+in.ID), q.Arn
	in.Status, in.Created, in.Attempts, in.Usage = "SUBMITTED", time.Now().UnixMilli(), []any{}, []any{}
	if in.Tags == nil {
		in.Tags = map[string]string{}
	}
	s.st.SvcJobs[prefix(c)+in.ID] = in
	return map[string]string{"jobArn": in.Arn, "jobName": in.Name, "jobId": in.ID}, nil
}

// quotaManaged says whether a queue's scheduling policy is a quota share policy. Lock held.
func (s *Service) quotaManaged(q *Queue) bool {
	for _, p := range s.st.Policies {
		if p.Arn == q.Policy && p.QuotaShare != nil {
			return true
		}
	}
	return false
}

func (s *Service) describeSvcJob(c *core.Ctx, in *struct{ JobId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	j := s.svcJob(c, in.JobId)
	if j == nil {
		return nil, svcMissing(c, in.JobId)
	}
	return j, nil
}

func (s *Service) listSvcJobs(c *core.Ctx, in *struct {
	JobQueue, JobStatus, NextToken string
	MaxResults                     int
	Filters                        []filter
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	queue := ""
	if q := s.st.Queues[ref(c.Account, c.Region, "job-queue", in.JobQueue)]; q != nil {
		queue = q.Arn
	}
	var list []*SvcJob
	for _, k := range core.SortedKeys(s.st.SvcJobs) {
		j := s.st.SvcJobs[k]
		switch {
		case !strings.HasPrefix(k, prefix(c)), j.Queue != queue:
		case in.JobStatus != "" && j.Status != strings.ToUpper(in.JobStatus):
		case !matches(&Job{Name: j.Name, Created: j.Created}, in.Filters):
		default:
			list = append(list, j)
		}
	}
	slices.SortFunc(list, func(a, b *SvcJob) int { return cmp.Or(cmp.Compare(b.Created, a.Created), strings.Compare(a.ID, b.ID)) })
	out := []map[string]any{}
	for _, j := range list {
		e := map[string]any{"jobArn": j.Arn, "jobId": j.ID, "jobName": j.Name, "serviceJobType": j.Type, "status": j.Status,
			"createdAt": j.Created, "isTerminated": j.Terminated, "shareIdentifier": j.Share, "quotaShareName": j.QuotaShare}
		if j.Reason != "" {
			e["statusReason"] = j.Reason
		}
		if j.Stopped != 0 {
			e["stoppedAt"] = j.Stopped
		}
		out = append(out, e)
	}
	return paged("jobSummaryList", out, in.NextToken, in.MaxResults)
}

func (s *Service) updateSvcJob(c *core.Ctx, in *struct {
	JobId              string
	SchedulingPriority *int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	j := s.svcJob(c, in.JobId)
	if j == nil {
		return nil, svcMissing(c, in.JobId)
	}
	if j.Status == "SUCCEEDED" || j.Status == "FAILED" {
		return nil, clientErr("UpdateServiceJob cannot be called on a service job which is completed.")
	}
	if in.SchedulingPriority != nil {
		j.Priority = in.SchedulingPriority
	}
	return map[string]string{"jobArn": j.Arn, "jobName": j.Name, "jobId": j.ID}, nil
}

// endSvc fails a service job that has not finished. Lock held.
func endSvc(j *SvcJob, reason string) {
	if j.Status == "SUCCEEDED" || j.Status == "FAILED" {
		return
	}
	j.Status, j.Reason, j.Terminated, j.Stopped = "FAILED", reason, true, time.Now().UnixMilli()
}

func (s *Service) terminateSvcJob(c *core.Ctx, in *struct{ JobId, Reason string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if j := s.svcJob(c, in.JobId); j != nil {
		endSvc(j, in.Reason)
	}
	return nil, nil // an unknown job is accepted, as TerminateJob does
}

// bulk runs one call on each of up to 50 job IDs and reports the malformed ones.
func (s *Service) bulk(c *core.Ctx, ids []string, each func(id string)) (any, error) {
	if len(ids) > 50 {
		return nil, execErr(c, "A maximum of 50 jobs can be specified per request.")
	}
	ok, bad := []string{}, []map[string]string{}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, id := range ids {
		if !jobIDRE.MatchString(id) {
			bad = append(bad, map[string]string{"job": id, "code": "ValidationException", "message": "Provided name " + id + " is not supported pattern[a-zA-Z_0-9-]{1,128}"})
			continue
		}
		each(id)
		ok = append(ok, id)
	}
	return map[string]any{"successful": ok, "errors": bad}, nil
}

var jobIDRE = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,128}(:[0-9]+)?$`)

func (s *Service) terminateSvcJobs(c *core.Ctx, in *struct {
	Jobs   []string
	Reason string
}) (any, error) {
	return s.bulk(c, in.Jobs, func(id string) {
		if j := s.svcJob(c, id); j != nil {
			endSvc(j, in.Reason)
		}
	})
}

func (s *Service) cancelJobs(c *core.Ctx, in *struct {
	Jobs   []string
	Reason string
}) (any, error) {
	return s.bulk(c, in.Jobs, func(id string) { s.stopLocked(c, id, in.Reason, false) })
}

func (s *Service) terminateJobs(c *core.Ctx, in *struct {
	Jobs   []string
	Reason string
}) (any, error) {
	return s.bulk(c, in.Jobs, func(id string) { s.stopLocked(c, id, in.Reason, true) })
}

// ---- the job queue snapshot ----

func (s *Service) snapshot(c *core.Ctx, in *struct{ JobQueue string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	q := s.st.Queues[ref(c.Account, c.Region, "job-queue", in.JobQueue)]
	if q == nil || q.Status == "DELETING" {
		return nil, clientErr("%s does not exist.", c.ARN("batch", "job-queue/"+lastPart(in.JobQueue)))
	}
	type entry struct {
		arn string
		at  int64
	}
	var front []entry
	for _, j := range s.st.Jobs {
		if j.Queue == q.Arn && j.Status == "RUNNABLE" && !(j.Array != nil && size(j) > 0) {
			front = append(front, entry{j.Arn, j.Created})
		}
	}
	for _, j := range s.st.SvcJobs {
		if j.Queue == q.Arn && j.Status == "RUNNABLE" {
			front = append(front, entry{j.Arn, j.Created})
		}
	}
	slices.SortFunc(front, func(a, b entry) int { return cmp.Or(cmp.Compare(a.at, b.at), strings.Compare(a.arn, b.arn)) })
	front = front[:min(len(front), 100)]
	now := time.Now().UnixMilli()
	jobs := []map[string]any{}
	for _, e := range front {
		jobs = append(jobs, map[string]any{"jobArn": e.arn, "earliestTimeAtPosition": e.at / 1000})
	}
	util := map[string]any{"totalCapacityUsage": []any{}, "lastUpdatedAt": now}
	if s.quotaManaged(q) {
		top := []map[string]any{}
		for _, k := range core.SortedKeys(s.st.Quotas) {
			if qs := s.st.Quotas[k]; qs.Queue == q.Arn && qs.Status != "DELETING" {
				top = append(top, map[string]any{"quotaShareName": qs.Name, "capacityUsage": []any{}})
			}
		}
		util["quotaShareUtilization"] = map[string]any{"topCapacityUtilization": top}
	}
	return map[string]any{"frontOfQueue": map[string]any{"jobs": jobs, "lastUpdatedAt": now}, "queueUtilization": util}, nil
}

// ---- tags ----

var tagTextOK = func(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsNumber(r) || unicode.IsSpace(r) || strings.ContainsRune("_.:/=+-@", r)
}

func checkTags(tags map[string]string) error {
	for k, v := range tags {
		if strings.IndexFunc(k+v, func(r rune) bool { return !tagTextOK(r) }) >= 0 {
			return badRequest("Tags can only contain letters, numbers, spaces, and the following special characters: _ . : / = + - @")
		}
	}
	return nil
}

func tagsOf(s *Service, kind, name, pre string) *map[string]string {
	k := pre + name
	switch kind {
	case "service-environment":
		if v := s.st.SvcEnvs[k]; v != nil {
			return &v.Tags
		}
	case "consumable-resource":
		if v := s.st.Consumables[k]; v != nil {
			return &v.Tags
		}
	case "service-job":
		if v := s.st.SvcJobs[k]; v != nil {
			return &v.Tags
		}
	case "job-queue":
		if q, share, ok := strings.Cut(name, "/quota-share/"); ok {
			if v := s.st.Quotas[pre+q+"/"+share]; v != nil {
				return &v.Tags
			}
		}
	}
	return nil
}
