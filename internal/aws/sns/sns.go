// Package sns emulates Amazon SNS over the Query protocol: standard and FIFO
// topics, subscriptions with filter policies and raw delivery, fan-out to SQS,
// Lambda, Firehose and HTTP(S) endpoints, and an outbox for email, SMS and
// mobile push, which have no local destination.
package sns

import (
	"bytes"
	"cmp"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nrndev/pogi/internal/aws/iam"
	"github.com/nrndev/pogi/internal/aws/pattern"
	"github.com/nrndev/pogi/internal/core"
)

// Service is the SNS emulator.
type Service struct {
	hub *core.Hub
	rpc *core.RPC
	mu  sync.Mutex
	st  state

	reqs atomic.Int64 // publish requests so far
}

type state struct {
	Topics    map[string]*topic                    `json:"topics"`            // by ARN
	Apps      map[string]*platformApp              `json:"apps"`              // platform applications by ARN
	Endpoints map[string]*platformEndpoint         `json:"endpoints"`         // platform endpoints by ARN
	SMS       map[string]map[string]string         `json:"sms"`               // account/region → SMS attributes
	Sandbox   map[string]map[string]*sandboxNumber `json:"sandbox,omitempty"` // account/region → SMS sandbox numbers
	Outbox    []OutboxMessage                      `json:"outbox"`
}

func newState() state {
	return state{Topics: map[string]*topic{}, Apps: map[string]*platformApp{}, Endpoints: map[string]*platformEndpoint{}, SMS: map[string]map[string]string{}}
}

type topic struct {
	ARN     string                   `json:"arn"`
	Name    string                   `json:"name"`
	Account string                   `json:"account"`
	Region  string                   `json:"region"`
	Attrs   map[string]string        `json:"attrs"`
	Tags    map[string]string        `json:"tags,omitempty"`
	Subs    map[string]*subscription `json:"subs"`
	Deleted int                      `json:"deleted,omitempty"`
	Seq     int64                    `json:"seq,omitempty"`     // FIFO: publish requests so far
	LastReq int64                    `json:"lastReq,omitempty"` // FIFO: the last request numbered
	Dedup   map[string]seen          `json:"dedup,omitempty"`   // FIFO deduplication id → first publish
}

type seen struct {
	ID  string    `json:"id"`
	Seq string    `json:"seq"`
	At  time.Time `json:"at"`
}

type subscription struct {
	ARN        string            `json:"arn"`
	Topic      string            `json:"topic"`
	Owner      string            `json:"owner"`
	Subscriber string            `json:"subscriber,omitempty"` // the principal that subscribed
	Protocol   string            `json:"protocol"`
	Endpoint   string            `json:"endpoint"`
	Attrs      map[string]string `json:"attrs,omitempty"`
	Token      string            `json:"token,omitempty"`
	Pending    bool              `json:"pending,omitempty"`
}

type platformApp struct {
	ARN      string            `json:"arn"`
	Name     string            `json:"name"`
	Platform string            `json:"platform"`
	Attrs    map[string]string `json:"attrs"`
}

type platformEndpoint struct {
	ARN   string            `json:"arn"`
	App   string            `json:"app"`
	Attrs map[string]string `json:"attrs"`
}

// New creates the SNS service.
func New(hub *core.Hub) *Service {
	s := &Service{hub: hub}
	s.Reset()
	s.rpc = &core.RPC{XMLNS: "http://sns.amazonaws.com/doc/2010-03-31/", Ops: map[string]core.Handler{
		"CreateTopic":                        core.H(s.createTopic),
		"DeleteTopic":                        core.H(s.deleteTopic),
		"ListTopics":                         core.H(s.listTopics),
		"GetTopicAttributes":                 core.H(s.getTopicAttributes),
		"SetTopicAttributes":                 core.H(s.setTopicAttributes),
		"TagResource":                        core.H(s.tagResource),
		"UntagResource":                      core.H(s.untagResource),
		"ListTagsForResource":                core.H(s.listTags),
		"AddPermission":                      core.H(s.addPermission),
		"RemovePermission":                   core.H(s.removePermission),
		"Subscribe":                          core.H(s.subscribe),
		"ConfirmSubscription":                core.H(s.confirmSubscription),
		"Unsubscribe":                        core.H(s.unsubscribe),
		"ListSubscriptions":                  core.H(s.listSubscriptions),
		"ListSubscriptionsByTopic":           core.H(s.listSubscriptions),
		"GetSubscriptionAttributes":          core.H(s.getSubscriptionAttributes),
		"SetSubscriptionAttributes":          core.H(s.setSubscriptionAttributes),
		"Publish":                            core.H(s.publish),
		"PublishBatch":                       core.H(s.publishBatch),
		"CheckIfPhoneNumberIsOptedOut":       core.H(s.checkOptedOut),
		"ListPhoneNumbersOptedOut":           core.H(s.listOptedOut),
		"OptInPhoneNumber":                   core.H(s.optIn),
		"ListOriginationNumbers":             core.H(s.listOrigination),
		"GetSMSSandboxAccountStatus":         core.H(s.sandboxStatus),
		"CreateSMSSandboxPhoneNumber":        core.H(s.createSandboxNumber),
		"VerifySMSSandboxPhoneNumber":        core.H(s.verifySandboxNumber),
		"DeleteSMSSandboxPhoneNumber":        core.H(s.deleteSandboxNumber),
		"ListSMSSandboxPhoneNumbers":         core.H(s.listSandboxNumbers),
		"GetSMSAttributes":                   core.H(s.getSMSAttributes),
		"SetSMSAttributes":                   core.H(s.setSMSAttributes),
		"CreatePlatformApplication":          core.H(s.createPlatformApplication),
		"DeletePlatformApplication":          core.H(s.deletePlatform),
		"ListPlatformApplications":           core.H(s.listPlatformApplications),
		"GetPlatformApplicationAttributes":   core.H(s.getPlatformAttributes),
		"SetPlatformApplicationAttributes":   core.H(s.setPlatformAttributes),
		"CreatePlatformEndpoint":             core.H(s.createPlatformEndpoint),
		"DeleteEndpoint":                     core.H(s.deletePlatform),
		"ListEndpointsByPlatformApplication": core.H(s.listEndpoints),
		"GetEndpointAttributes":              core.H(s.getPlatformAttributes),
		"SetEndpointAttributes":              core.H(s.setPlatformAttributes),
	}}
	if hub != nil {
		hub.OnDeliver("sns", s.receive)
		hub.Mount("/_aws/sns/", http.HandlerFunc(s.outboxHandler))
	}
	return s
}

func (s *Service) Info() core.Info {
	// The smithy service name is a JSON target for pogi's own in-process calls (hub.Call).
	return core.Info{Name: "sns", Cloud: core.AWS, Title: "SNS", Signing: []string{"sns"}, Targets: []string{"AmazonSimpleNotificationService"}, Match: isLink, Protocol: "query"}
}

// isLink claims the SubscribeURL and UnsubscribeURL links SNS hands out: they
// arrive as unsigned GETs, which the gateway would otherwise give to S3.
func isLink(r *http.Request) bool {
	if r.URL.Path != "/" || r.URL.RawQuery == "" {
		return false
	}
	q := r.URL.Query()
	switch q.Get("Action") {
	case "ConfirmSubscription":
		return q.Get("TopicArn") != "" && q.Get("Token") != ""
	case "Unsubscribe":
		return q.Get("SubscriptionArn") != ""
	}
	return false
}

func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) { s.rpc.ServeHTTP(w, r) }

func (s *Service) Reset() {
	s.mu.Lock()
	s.st = newState()
	s.mu.Unlock()
}

func (s *Service) Save() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return json.Marshal(s.st)
}

func (s *Service) Load(b []byte) error {
	st := newState()
	if err := json.Unmarshal(b, &st); err != nil {
		return err
	}
	s.mu.Lock()
	s.st = st
	s.mu.Unlock()
	return nil
}

func invalid(format string, a ...any) error {
	return core.Errorf(400, "InvalidParameter", "Invalid parameter: "+format, a...)
}

func notFound(what string) error { return core.Errorf(404, "NotFound", "%s does not exist", what) }

// arnShape refuses a value that cannot be an ARN, as SNS words it. An absent value is "no value for
// required parameter" when missing is set; an empty one is otherwise counted as one element.
func arnShape(param, arn string, missing bool) error {
	if arn == "" && missing {
		return invalid("%s Reason: no value for required parameter", param)
	}
	if n := strings.Count(arn, ":") + 1; n < 6 {
		return invalid("%s Reason: An ARN must have at least 6 elements, not %d", param, n)
	}
	return nil
}

// topicByARN finds a topic; lock held.
func (s *Service) topicByARN(arn string) (*topic, error) {
	if t := s.st.Topics[arn]; t != nil {
		return t, nil
	}
	if err := arnShape("TopicArn", arn, true); err != nil {
		return nil, err
	}
	_, _, account, res, ok := core.ParseARN(arn)
	switch {
	case !ok:
		return nil, invalid("TopicArn")
	case strings.Contains(res, ":"):
		return nil, invalid("Topic Name")
	case s.hub != nil && !s.knownAccount(account):
		return nil, core.Errorf(403, "InvalidClientTokenId", "No account found for the given parameters")
	}
	return nil, notFound("Topic")
}

// knownAccount reports whether pogi has seen an account.
func (s *Service) knownAccount(id string) bool {
	for _, a := range s.hub.Accounts(core.AWS) {
		if a.ID == id {
			return true
		}
	}
	return false
}

// subByARN finds a subscription: its ARN is the topic ARN plus ":id"; lock held.
func (s *Service) subByARN(arn string) (*topic, *subscription, error) {
	if t := s.st.Topics[arn[:max(strings.LastIndex(arn, ":"), 0)]]; t != nil && t.Subs[arn] != nil {
		return t, t.Subs[arn], nil
	}
	if err := arnShape("SubscriptionArn", arn, true); err != nil {
		return nil, nil, err
	}
	if _, _, _, res, ok := core.ParseARN(arn); !ok || !strings.Contains(res, ":") {
		return nil, nil, invalid("SubscriptionId")
	}
	return nil, nil, notFound("Subscription")
}

// pageToken is the opaque NextToken: the last key of the page, in base64 with a marker.
const pageMark = "pogi1:"

// page returns up to 100 sorted keys after token, and the next page's token. A token pogi did not hand out is refused.
func page(keys []string, token string, limit int) ([]string, string, error) {
	if limit < 1 || limit > 100 {
		limit = 100
	}
	after := ""
	if token != "" {
		b, err := base64.StdEncoding.DecodeString(token)
		if err != nil || !strings.HasPrefix(string(b), pageMark) {
			return nil, "", invalid("NextToken")
		}
		after = strings.TrimPrefix(string(b), pageMark)
	}
	slices.Sort(keys)
	var out []string
	for _, k := range keys {
		if k <= after {
			continue
		}
		if len(out) == limit {
			return out, base64.StdEncoding.EncodeToString([]byte(pageMark + out[limit-1])), nil
		}
		out = append(out, k)
	}
	return out, "", nil
}

// ---- topics ----

func (t *topic) fifo() bool { return t.Attrs["FifoTopic"] == "true" }

// subDeliveryPolicy is the effective delivery policy of an HTTP(S) subscription that sets none.
const subDeliveryPolicy = `{"healthyRetryPolicy":{"minDelayTarget":20,"maxDelayTarget":20,"numRetries":3,"numMaxDelayRetries":0,"numNoDelayRetries":0,"numMinDelayRetries":0,"backoffFunction":"linear"},"sicklyRetryPolicy":null,"throttlePolicy":null,"requestPolicy":{"headerContentType":"text/plain; charset=UTF-8"},"guaranteed":false}`

const defaultDeliveryPolicy = `{"http":{"defaultHealthyRetryPolicy":{"minDelayTarget":20,"maxDelayTarget":20,"numRetries":3,"numMaxDelayRetries":0,"numNoDelayRetries":0,"numMinDelayRetries":0,"backoffFunction":"linear"},"disableSubscriptionOverrides":false,"defaultRequestPolicy":{"headerContentType":"text/plain; charset=UTF-8"}}}`

// attributes returns set, default and computed attributes; lock held.
func (t *topic) attributes() map[string]string {
	confirmed, pending := 0, 0
	for _, sub := range t.Subs {
		if sub.Pending {
			pending++
		} else {
			confirmed++
		}
	}
	out := map[string]string{
		"TopicArn": t.ARN, "Owner": t.Account, "DisplayName": "", "EffectiveDeliveryPolicy": defaultDeliveryPolicy,
		"Policy": `{"Version":"2008-10-17","Id":"__default_policy_ID","Statement":[{"Sid":"__default_statement_ID","Effect":"Allow","Principal":{"AWS":"*"},` +
			`"Action":["SNS:GetTopicAttributes","SNS:SetTopicAttributes","SNS:AddPermission","SNS:RemovePermission","SNS:DeleteTopic","SNS:Subscribe","SNS:ListSubscriptionsByTopic","SNS:Publish"],` +
			`"Resource":"` + t.ARN + `","Condition":{"StringEquals":{"AWS:SourceOwner":"` + t.Account + `"}}}]}`,
		"SubscriptionsConfirmed": strconv.Itoa(confirmed), "SubscriptionsPending": strconv.Itoa(pending), "SubscriptionsDeleted": strconv.Itoa(t.Deleted),
	}
	if t.fifo() {
		out["ContentBasedDeduplication"] = "false"
	}
	maps.Copy(out, t.Attrs)
	if p := t.Attrs["DeliveryPolicy"]; p != "" {
		out["EffectiveDeliveryPolicy"] = mergePolicy(defaultDeliveryPolicy, p)
	}
	return out
}

// mergePolicy lays the topic's own delivery policy over the defaults, key by key.
func mergePolicy(base, over string) string {
	var a, b map[string]any
	if json.Unmarshal([]byte(base), &a) != nil || json.Unmarshal([]byte(over), &b) != nil {
		return over
	}
	var merge func(dst, src map[string]any)
	merge = func(dst, src map[string]any) {
		for k, v := range src {
			if sm, ok := v.(map[string]any); ok {
				if dm, ok := dst[k].(map[string]any); ok {
					merge(dm, sm)
					continue
				}
			}
			dst[k] = v
		}
	}
	merge(a, b)
	return jsonString(a)
}

// checkTopicAttr validates one attribute for CreateTopic (create) or SetTopicAttributes.
func checkTopicAttr(k, v string, fifo, create bool) error {
	switch k {
	case "FifoTopic":
		if !create {
			return invalid("AttributeName")
		}
	case "ContentBasedDeduplication":
		if !fifo {
			return invalid("ContentBasedDeduplication Reason: Content-based deduplication can only be set for FIFO topics")
		}
	case "Policy", "DeliveryPolicy", "ArchivePolicy":
		if v != "" && !json.Valid([]byte(v)) {
			if k == "Policy" {
				return invalid("Policy Error: null")
			}
			return invalid("%s: the value is not valid JSON", k)
		}
		if k == "ArchivePolicy" {
			if msg := archiveErr(v); msg != "" {
				return invalid("%s", msg)
			}
		}
		if k == "Policy" && v != "" {
			if err := iam.CheckResourcePolicy(v); err != nil {
				return invalid("Policy: %v", err)
			}
		}
	case "DisplayName":
		if len([]rune(v)) > 100 {
			return invalid("DisplayName")
		}
	case "SignatureVersion":
		if v != "1" && v != "2" {
			return invalid("SignatureVersion: Invalid value '[%s]'. Must be 1 or 2.", v)
		}
	case "TracingConfig":
		if v != "PassThrough" && v != "Active" {
			return invalid("Invalid tracing config value: %s", v)
		}
	case "MaximumMessageSize":
		if n, err := strconv.Atoi(v); err != nil || n < 1024 || n > 1048576 {
			return invalid("MaximumMessageSize: %s is not an integer between 1024 and 1048576 bytes", v)
		}
	case "FifoThroughputScope":
		if !fifo {
			return invalid("AttributeName")
		}
		if v != "Topic" && v != "MessageGroup" {
			return invalid("Invalid FifoThroughputScope: %s", v)
		}
	case "KmsMasterKeyId":
	default:
		switch {
		case strings.HasSuffix(k, "FeedbackSampleRate"):
			if n, err := strconv.Atoi(v); err != nil || n < 0 || n > 100 {
				return invalid("%s: %s value provided is not an integer between 0-100", k, v)
			}
		case strings.HasSuffix(k, "FeedbackRoleArn"):
			if _, _, _, res, ok := core.ParseARN(v); v != "" && (!ok || !strings.HasPrefix(res, "role/")) {
				return invalid("%s: %s is not a valid role to allow SNS to write to Cloudwatch Logs", k, v)
			}
		default:
			return invalid("AttributeName")
		}
	}
	return nil
}

// archiveErr checks an ArchivePolicy: a MessageRetentionPeriod of 1 to 365 days, written as a whole number.
func archiveErr(v string) string {
	var a map[string]any
	if v == "" || json.Unmarshal([]byte(v), &a) != nil || a["MessageRetentionPeriod"] == nil {
		return ""
	}
	days, err := strconv.Atoi(strings.TrimSuffix(fmt.Sprint(a["MessageRetentionPeriod"]), ".0"))
	if err != nil || days < 1 || days > 365 {
		return "ArchivePolicy: MessageRetentionPeriod value is invalid"
	}
	return ""
}

// stamp sets or clears BeginningArchiveTime to follow the topic's ArchivePolicy; lock held.
func (t *topic) stamp() {
	if a := t.Attrs["ArchivePolicy"]; a == "" || a == "{}" {
		delete(t.Attrs, "ArchivePolicy")
		delete(t.Attrs, "BeginningArchiveTime")
	} else if t.Attrs["BeginningArchiveTime"] == "" {
		t.Attrs["BeginningArchiveTime"] = time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
	}
}

var topicName = regexp.MustCompile(`^[A-Za-z0-9_-]{1,256}$`)

func (s *Service) createTopic(c *core.Ctx, in *struct {
	Name       string
	Attributes map[string]string
	Tags       map[string]string
}) (any, error) {
	fifo := strings.EqualFold(in.Attributes["FifoTopic"], "true")
	name := in.Name
	if fifo {
		if !strings.HasSuffix(name, ".fifo") {
			return nil, invalid("Topic Name")
		}
		name = strings.TrimSuffix(name, ".fifo")
	}
	if !topicName.MatchString(name) {
		return nil, invalid("Topic Name")
	}
	for k, v := range in.Attributes {
		if err := checkTopicAttr(k, v, fifo, true); err != nil {
			return nil, err
		}
	}
	arn := c.ARN("sns", in.Name)
	s.mu.Lock()
	defer s.mu.Unlock()
	if t := s.st.Topics[arn]; t != nil {
		have := t.attributes()
		for k, v := range in.Attributes {
			if have[k] != v {
				return nil, invalid("Attributes Reason: Topic already exists with different attributes")
			}
		}
		if in.Tags != nil && !maps.Equal(in.Tags, t.Tags) {
			return nil, invalid("Tags Reason: Topic already exists with different tags")
		}
		return map[string]string{"TopicArn": arn}, nil
	}
	attrs := map[string]string{}
	maps.Copy(attrs, in.Attributes)
	if fifo {
		attrs["FifoTopic"] = "true"
	}
	t := &topic{ARN: arn, Name: in.Name, Account: c.Account, Region: c.Region, Attrs: attrs, Tags: in.Tags, Subs: map[string]*subscription{}}
	t.stamp()
	s.st.Topics[arn] = t
	return map[string]string{"TopicArn": arn}, nil
}

// deleteTopic is idempotent, as in SNS; the topic's subscriptions go with it.
func (s *Service) deleteTopic(c *core.Ctx, in *struct{ TopicArn string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.st.Topics, in.TopicArn)
	return nil, nil
}

type topicRef struct{ TopicArn string }

func (s *Service) listTopics(c *core.Ctx, in *struct{ NextToken string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var arns []string
	for arn, t := range s.st.Topics {
		if t.Account == c.Account && t.Region == c.Region {
			arns = append(arns, arn)
		}
	}
	arns, next, err := page(arns, in.NextToken, 100)
	if err != nil {
		return nil, err
	}
	out := struct {
		Topics    []topicRef `query:",empty"`
		NextToken string
	}{NextToken: next}
	for _, arn := range arns {
		out.Topics = append(out.Topics, topicRef{arn})
	}
	return &out, nil
}

func (s *Service) getTopicAttributes(c *core.Ctx, in *struct{ TopicArn string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, err := s.topicByARN(in.TopicArn)
	if err != nil {
		return nil, err
	}
	return map[string]any{"Attributes": t.attributes()}, nil
}

func (s *Service) setTopicAttributes(c *core.Ctx, in *struct{ TopicArn, AttributeName, AttributeValue string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, err := s.topicByARN(in.TopicArn)
	if err != nil {
		return nil, err
	}
	if err := checkTopicAttr(in.AttributeName, in.AttributeValue, t.fifo(), false); err != nil {
		return nil, err
	}
	if in.AttributeName == "FifoThroughputScope" && t.Attrs[in.AttributeName] == "MessageGroup" && in.AttributeValue == "Topic" {
		return nil, invalid("Modifying FifoThroughputScope from MessageGroup to Topic is not supported")
	}
	if in.AttributeValue == "" {
		delete(t.Attrs, in.AttributeName) // back to the default
	} else {
		t.Attrs[in.AttributeName] = in.AttributeValue
	}
	t.stamp()
	return nil, nil
}

// ---- tags and permissions ----

func (s *Service) tagged(arn string) (*topic, error) {
	if t := s.st.Topics[arn]; t != nil {
		return t, nil
	}
	if err := arnShape("ResourceArn", arn, false); err != nil {
		return nil, err
	}
	return nil, core.Errorf(404, "ResourceNotFound", "Resource does not exist")
}

func (s *Service) tagResource(c *core.Ctx, in *struct {
	ResourceArn string
	Tags        map[string]string
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, err := s.tagged(in.ResourceArn)
	if err != nil {
		return nil, err
	}
	for k := range in.Tags {
		if strings.HasPrefix(strings.ToLower(k), "aws:") {
			return nil, invalid("Tags Reason: Caller is an end user and not allowed to mutate system tags")
		}
	}
	merged := maps.Clone(t.Tags)
	if merged == nil {
		merged = map[string]string{}
	}
	maps.Copy(merged, in.Tags)
	if len(merged) > 50 {
		return nil, core.Errorf(400, "TagLimitExceeded", "Could not complete request: tag quota of per resource exceeded")
	}
	t.Tags = merged
	return struct{}{}, nil
}

func (s *Service) untagResource(c *core.Ctx, in *struct {
	ResourceArn string
	TagKeys     []string
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range in.TagKeys {
		if len(k) < 1 || len(k) > 128 {
			return nil, core.Errorf(400, "ValidationError", "1 validation error detected: Value '[%s]' at 'tagKeys' failed to satisfy constraint: Member must satisfy constraint: [Member must have length less than or equal to 128, Member must have length greater than or equal to 1]", strings.Join(in.TagKeys, ", "))
		}
	}
	t, err := s.tagged(in.ResourceArn)
	if err != nil {
		return nil, err
	}
	for _, k := range in.TagKeys {
		delete(t.Tags, k)
	}
	return struct{}{}, nil
}

type tag struct {
	Key   string
	Value string `query:",empty"`
}

func (s *Service) listTags(c *core.Ctx, in *struct{ ResourceArn string }) (any, error) {
	if len(in.ResourceArn) > 1011 {
		return nil, core.Errorf(400, "ValidationError", "1 validation error detected: Value '%s' at 'resourceArn' failed to satisfy constraint: Member must have length less than or equal to 1011", in.ResourceArn)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	t, err := s.tagged(in.ResourceArn)
	if err != nil {
		return nil, err
	}
	out := struct {
		Tags []tag `query:",empty"`
	}{}
	for _, k := range core.SortedKeys(t.Tags) {
		out.Tags = append(out.Tags, tag{k, t.Tags[k]})
	}
	return &out, nil
}

// policyDoc and statement keep the order AWS writes a policy in (Sid first, Resource last).
// ponytail: a statement field outside these (NotAction, say) is dropped when AddPermission or RemovePermission rewrites the policy.
type policyDoc struct {
	Version   string
	Id        string `json:",omitempty"`
	Statement []statement
}

type statement struct {
	Sid       string `json:",omitempty"`
	Effect    string
	Principal any
	Action    any
	Resource  any
	Condition any `json:",omitempty"`
}

// policy decodes the topic's access policy; lock held.
func (t *topic) policy() *policyDoc {
	p := &policyDoc{}
	if json.Unmarshal([]byte(t.attributes()["Policy"]), p) != nil || p.Version == "" {
		p = &policyDoc{Version: "2008-10-17"}
	}
	return p
}

func (s *Service) addPermission(c *core.Ctx, in *struct {
	TopicArn, Label string
	AWSAccountId    []string
	ActionName      []string
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, err := s.topicByARN(in.TopicArn)
	if err != nil {
		return nil, err
	}
	p := t.policy()
	var who, what []string
	for _, a := range in.AWSAccountId {
		if !accountID.MatchString(a) {
			return nil, invalid("A provided account ID is not valid")
		}
		who = append(who, core.GlobalARN("iam", c.Region, a, "root"))
	}
	for _, a := range in.ActionName {
		if !slices.Contains(snsActions, a) {
			return nil, invalid("Policy statement action out of service scope!")
		}
		what = append(what, "SNS:"+a)
	}
	stmt := statement{Sid: in.Label, Effect: "Allow", Principal: map[string]any{"AWS": oneOrMany(who)}, Action: oneOrMany(what), Resource: t.ARN}
	if i := slices.IndexFunc(p.Statement, func(st statement) bool { return st.Sid == in.Label }); i >= 0 {
		if jsonString(p.Statement[i]) == jsonString(stmt) {
			return nil, nil // the same statement again changes nothing
		}
		return nil, invalid("Statement already exists")
	}
	p.Statement = append(p.Statement, stmt)
	t.Attrs["Policy"] = jsonString(p)
	return nil, nil
}

var accountID = regexp.MustCompile(`^[0-9]{12}$`)

// snsActions are the action names AddPermission accepts.
var snsActions = []string{"GetTopicAttributes", "SetTopicAttributes", "AddPermission", "RemovePermission", "DeleteTopic", "Subscribe", "ListSubscriptionsByTopic", "Publish", "Receive"}

// oneOrMany is how an IAM policy writes a list of one: as the bare value.
func oneOrMany(v []string) any {
	if len(v) == 1 {
		return v[0]
	}
	return v
}

func (s *Service) removePermission(c *core.Ctx, in *struct{ TopicArn, Label string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, err := s.topicByARN(in.TopicArn)
	if err != nil {
		return nil, err
	}
	p := t.policy()
	p.Statement = slices.DeleteFunc(p.Statement, func(st statement) bool { return st.Sid == in.Label })
	t.Attrs["Policy"] = jsonString(p)
	return nil, nil
}

// ---- subscriptions ----

// protocols maps each protocol to the service its endpoint ARN belongs to ("" when the endpoint is not an ARN).
var protocols = map[string]string{"sqs": "sqs", "lambda": "lambda", "firehose": "firehose", "application": "sns",
	"http": "", "https": "", "email": "", "email-json": "", "sms": ""}

var phone = regexp.MustCompile(`^\+?[0-9]{5,15}$`)

func checkEndpoint(protocol, ep string) error {
	ok := false
	switch svc := protocols[protocol]; {
	case svc != "":
		got, _, _, res, isARN := core.ParseARN(ep)
		ok = isARN && got == svc && (protocol != "application" || strings.HasPrefix(res, "endpoint/"))
	case protocol == "http" || protocol == "https":
		ok = strings.HasPrefix(ep, protocol+"://")
	case protocol == "sms":
		ok = phone.MatchString(ep)
	default: // email, email-json
		ok = strings.Contains(ep, "@")
	}
	switch {
	case ep == "":
		return invalid("Endpoint")
	case !ok && protocol == "lambda":
		return invalid("Lambda endpoint ARN")
	case !ok && protocol == "sqs":
		return invalid("SQS endpoint ARN")
	case !ok:
		return invalid("Endpoint Reason: %q is not a valid %s endpoint", ep, protocol)
	}
	return nil
}

// checkSubAttr returns why a subscription attribute is refused, or "".
func checkSubAttr(protocol, k, v string) string {
	switch k {
	case "FilterPolicy":
		if v != "" {
			return filterPolicyErr(v)
		}
	case "FilterPolicyScope":
		if v != "MessageAttributes" && v != "MessageBody" {
			return fmt.Sprintf("FilterPolicyScope: Invalid value [%s]. Please use either MessageBody or MessageAttributes", v)
		}
	case "RawMessageDelivery":
		if !strings.EqualFold(v, "true") && !strings.EqualFold(v, "false") {
			return fmt.Sprintf("RawMessageDelivery: Invalid value [%s]. Must be true or false.", v)
		}
		if strings.EqualFold(v, "true") && !slices.Contains([]string{"sqs", "http", "https", "firehose"}, protocol) {
			return fmt.Sprintf("Delivery protocol [%s] does not support raw message delivery.", protocol)
		}
	case "RedrivePolicy":
		if v != "" && dlqOf(v) == "" {
			return "RedrivePolicy: must be JSON with a deadLetterTargetArn"
		}
		if svc, _, _, _, ok := core.ParseARN(dlqOf(v)); v != "" && (!ok || svc != "sqs") {
			return "RedrivePolicy: deadLetterTargetArn must be a SQS queue"
		}
	case "ReplayPolicy":
		return replayPolicyErr(v)
	case "DeliveryPolicy":
		if v != "" && !json.Valid([]byte(v)) {
			return k + ": the value is not valid JSON"
		}
	case "SubscriptionRoleArn":
	default:
		return "Unknown attribute " + k
	}
	return ""
}

// filterPolicyErr words a refused filter policy: the parser's reason where the policy is not JSON, else the
// pattern checker's (Jackson's wording).
func filterPolicyErr(v string) string {
	if !json.Valid([]byte(v)) {
		tok := v[:len(v)-len(strings.TrimLeft(v, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_"))]
		return "FilterPolicy: failed to parse JSON. Unrecognized token '" + tok + "': was expecting (JSON String, Number, Array, Object or token 'null', 'true' or 'false')\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 1]"
	}
	var compact bytes.Buffer // SNS parses the policy as compact JSON, and its messages quote that
	if json.Compact(&compact, []byte(v)) == nil {
		v = compact.String()
	}
	if err := pattern.Check(v); err != nil {
		return "FilterPolicy: " + err.Error()
	}
	if _, err := pattern.Compile(v); err != nil {
		return "FilterPolicy: " + err.Error()
	}
	return ""
}

// replayPolicyErr checks a ReplayPolicy: a Timestamp point type and an ISO 8601 starting point.
func replayPolicyErr(v string) string {
	if v == "" {
		return ""
	}
	var rp struct{ PointType, StartingPoint string }
	switch {
	case json.Unmarshal([]byte(v), &rp) != nil:
		return "ReplayPolicy: JSON is invalid"
	case rp.PointType == "" || rp.StartingPoint == "":
		return "ReplayPolicy: JSON is missing required fields"
	case rp.PointType != "Timestamp":
		return "ReplayPolicy: Invalid PointType"
	}
	if _, err := time.Parse(time.RFC3339, rp.StartingPoint); err != nil {
		return "ReplayPolicy: Invalid StartingPoint value"
	}
	return ""
}

// dlqOf returns the dead-letter queue of a RedrivePolicy.
func dlqOf(policy string) string {
	var rp struct {
		Target string `json:"deadLetterTargetArn"`
	}
	json.Unmarshal([]byte(policy), &rp)
	return rp.Target
}

// attributes returns set, default and computed attributes; lock held.
func (sub *subscription) attributes() map[string]string {
	out := map[string]string{
		"SubscriptionArn": sub.ARN, "TopicArn": sub.Topic, "Owner": sub.Owner, "Protocol": sub.Protocol, "Endpoint": sub.Endpoint,
		"PendingConfirmation": strconv.FormatBool(sub.Pending), "ConfirmationWasAuthenticated": strconv.FormatBool(!sub.Pending),
		"RawMessageDelivery": "false", "SubscriptionPrincipal": cmp.Or(sub.Subscriber, "arn:aws:iam::"+sub.Owner+":root"),
	}
	if sub.Protocol == "http" || sub.Protocol == "https" {
		out["EffectiveDeliveryPolicy"] = cmp.Or(sub.Attrs["DeliveryPolicy"], subDeliveryPolicy)
	}
	maps.Copy(out, sub.Attrs)
	switch {
	case out["FilterPolicy"] == "":
		delete(out, "FilterPolicyScope") // a scope means nothing until there is a policy
	case out["FilterPolicyScope"] == "":
		out["FilterPolicyScope"] = "MessageAttributes"
	}
	return out
}

// needsConfirm: HTTP(S) and email endpoints must confirm a subscription before it delivers.
func needsConfirm(protocol string) bool {
	return slices.Contains([]string{"http", "https", "email", "email-json"}, protocol)
}

func (s *Service) subscribe(c *core.Ctx, in *struct {
	TopicArn, Protocol, Endpoint string
	Attributes                   map[string]string
	ReturnSubscriptionArn        bool
}) (any, error) {
	if in.Protocol == "" {
		return nil, core.Errorf(400, "ValidationError", "1 validation error detected: Value null at 'protocol' failed to satisfy constraint: Member must not be null")
	}
	in.Protocol = strings.ToLower(in.Protocol)
	if _, ok := protocols[in.Protocol]; !ok {
		return nil, invalid("Amazon SNS does not support this protocol string: %s", in.Protocol)
	}
	if err := checkEndpoint(in.Protocol, in.Endpoint); err != nil {
		return nil, err
	}
	for _, k := range core.SortedKeys(in.Attributes) {
		if msg := checkSubAttr(in.Protocol, k, in.Attributes[k]); msg != "" {
			return nil, invalid("Attributes Reason: %s", msg)
		}
	}
	if v, ok := in.Attributes["RawMessageDelivery"]; ok {
		in.Attributes["RawMessageDelivery"] = strings.ToLower(v) // read back as true or false
	}
	if in.Protocol == "firehose" && in.Attributes["SubscriptionRoleArn"] == "" {
		return nil, invalid("Delivery protocol firehose can only be subscribed with subscription role arn")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	t, err := s.topicByARN(in.TopicArn)
	if err != nil {
		return nil, err
	}
	switch fifoQueue := strings.HasSuffix(in.Endpoint, ".fifo"); {
	case t.fifo() && in.Protocol != "sqs":
		return nil, invalid("Protocol Reason: FIFO topics only deliver to SQS queues, not %s", in.Protocol)
	case !t.fifo() && in.Protocol == "sqs" && fifoQueue:
		return nil, invalid("Invalid parameter: Endpoint Reason: FIFO SQS Queues can not be subscribed to standard SNS topics")
	}
	var sub *subscription
	for _, old := range t.Subs {
		if old.Protocol == in.Protocol && old.Endpoint == in.Endpoint {
			sub = old
		}
	}
	if sub == nil {
		sub = &subscription{ARN: t.ARN + ":" + core.UUID(), Topic: t.ARN, Owner: c.Account, Protocol: in.Protocol, Endpoint: in.Endpoint,
			Subscriber: c.Principal, Attrs: in.Attributes, Pending: needsConfirm(in.Protocol)}
		if sub.Pending {
			sub.Token = core.RandHex(64)
		}
		t.Subs[sub.ARN] = sub
	} else {
		for k, v := range in.Attributes {
			if sub.Attrs[k] != v {
				return nil, invalid("Attributes Reason: Subscription already exists with different attributes")
			}
		}
	}
	if sub.Pending { // (re)send the confirmation; the goroutine never takes the lock
		n := note{id: core.UUID(), account: t.Account, region: t.Region, host: s.host(c.Host), topic: t.ARN, subArn: sub.ARN,
			protocol: sub.Protocol, endpoint: sub.Endpoint, at: time.Now().UTC()}
		body := n.confirmation(sub.Token)
		if sub.Protocol == "http" || sub.Protocol == "https" {
			core.Go("sns.post", func() { s.post(n, "SubscriptionConfirmation", body) })
		} else { // email: the message with the token lands in the outbox
			n.msg = body
			s.mu.Unlock()
			s.record(n)
			s.mu.Lock()
		}
	}
	arn := sub.ARN
	if sub.Pending && !in.ReturnSubscriptionArn {
		arn = "pending confirmation"
	}
	return map[string]string{"SubscriptionArn": arn}, nil
}

func (s *Service) confirmSubscription(c *core.Ctx, in *struct{ TopicArn, Token, AuthenticateOnUnsubscribe string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, err := s.topicByARN(in.TopicArn)
	if err != nil {
		return nil, err
	}
	for _, sub := range t.Subs {
		if in.Token != "" && sub.Token == in.Token {
			sub.Pending = false
			return map[string]string{"SubscriptionArn": sub.ARN}, nil
		}
	}
	return nil, core.Errorf(400, "InvalidParameter", "Invalid token")
}

func (s *Service) unsubscribe(c *core.Ctx, in *struct{ SubscriptionArn string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := arnShape("SubscriptionArn", in.SubscriptionArn, true); err != nil {
		return nil, err
	}
	t, sub, err := s.subByARN(in.SubscriptionArn)
	if err != nil {
		if core.AsError(err).Code == "NotFound" {
			return nil, nil // unsubscribing what is gone succeeds, as in SNS
		}
		return nil, err
	}
	if sub.Pending {
		return nil, invalid("SubscriptionArn Reason: Cannot unsubscribe a subscription that is pending confirmation")
	}
	delete(t.Subs, sub.ARN)
	t.Deleted++
	return nil, nil
}

type subRef struct{ SubscriptionArn, Owner, Protocol, Endpoint, TopicArn string }

// listSubscriptions serves ListSubscriptions and ListSubscriptionsByTopic.
func (s *Service) listSubscriptions(c *core.Ctx, in *struct{ TopicArn, NextToken string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	subs := map[string]*subscription{}
	if c.Op == "ListSubscriptionsByTopic" {
		t, err := s.topicByARN(in.TopicArn)
		if err != nil {
			return nil, err
		}
		subs = t.Subs
	} else {
		for _, t := range s.st.Topics {
			if t.Account == c.Account && t.Region == c.Region {
				maps.Copy(subs, t.Subs)
			}
		}
	}
	keys, next, err := page(slices.Collect(maps.Keys(subs)), in.NextToken, 100)
	if err != nil {
		return nil, err
	}
	out := struct {
		Subscriptions []subRef `query:",empty"`
		NextToken     string
	}{NextToken: next}
	for _, k := range keys {
		sub := subs[k]
		arn := sub.ARN
		if sub.Pending {
			arn = "PendingConfirmation"
		}
		out.Subscriptions = append(out.Subscriptions, subRef{arn, sub.Owner, sub.Protocol, sub.Endpoint, sub.Topic})
	}
	return &out, nil
}

func (s *Service) getSubscriptionAttributes(c *core.Ctx, in *struct{ SubscriptionArn string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, sub, err := s.subByARN(in.SubscriptionArn)
	if err != nil {
		return nil, err
	}
	return map[string]any{"Attributes": sub.attributes()}, nil
}

func (s *Service) setSubscriptionAttributes(c *core.Ctx, in *struct{ SubscriptionArn, AttributeName, AttributeValue string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, sub, err := s.subByARN(in.SubscriptionArn)
	if err != nil {
		return nil, err
	}
	if msg := checkSubAttr(sub.Protocol, in.AttributeName, in.AttributeValue); msg != "" {
		if strings.HasPrefix(msg, "Unknown attribute") {
			msg = "AttributeName" // SetSubscriptionAttributes words it shorter than Subscribe
		}
		return nil, invalid("%s", msg)
	}
	if in.AttributeName == "RawMessageDelivery" {
		in.AttributeValue = strings.ToLower(in.AttributeValue)
	}
	if in.AttributeValue == "" {
		delete(sub.Attrs, in.AttributeName)
		return nil, nil
	}
	if sub.Attrs == nil {
		sub.Attrs = map[string]string{}
	}
	sub.Attrs[in.AttributeName] = in.AttributeValue
	return nil, nil
}

// ---- SMS ----

func (s *Service) checkOptedOut(c *core.Ctx, in *struct {
	PhoneNumber string `json:"phoneNumber"`
}) (any, error) {
	if !phone.MatchString(in.PhoneNumber) {
		return nil, invalid("PhoneNumber Reason: input incorrectly formatted")
	}
	return map[string]any{"isOptedOut": false}, nil
}

var smsAttrs = []string{"MonthlySpendLimit", "DeliveryStatusIAMRole", "DeliveryStatusSuccessSamplingRate", "DefaultSenderID", "DefaultSMSType", "UsageReportS3Bucket"}

func (s *Service) getSMSAttributes(c *core.Ctx, in *struct {
	Attributes []string `json:"attributes"`
}) (any, error) {
	for _, k := range in.Attributes {
		if !slices.Contains(smsAttrs, k) {
			return nil, core.Errorf(400, "InvalidParameter", "Unknown attribute requested: %s", k)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	have := map[string]string{"MonthlySpendLimit": "1"}
	maps.Copy(have, s.st.SMS[c.Account+"/"+c.Region])
	out := map[string]string{}
	for k, v := range have {
		if len(in.Attributes) == 0 || slices.Contains(in.Attributes, k) {
			out[k] = v
		}
	}
	return &struct {
		Attributes map[string]string `json:"attributes" query:",empty"`
	}{out}, nil
}

func (s *Service) setSMSAttributes(c *core.Ctx, in *struct {
	Attributes map[string]string `json:"attributes"`
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k := range in.Attributes {
		if !slices.Contains(smsAttrs, k) {
			return nil, core.Errorf(400, "InvalidParameter", "%s is not a valid attribute", k)
		}
	}
	if t := in.Attributes["DefaultSMSType"]; t != "" && t != "Promotional" && t != "Transactional" && t != "Undefined" {
		return nil, core.Errorf(400, "InvalidParameter", "DefaultSMSType is invalid")
	}
	k := c.Account + "/" + c.Region
	if s.st.SMS[k] == nil {
		s.st.SMS[k] = map[string]string{}
	}
	maps.Copy(s.st.SMS[k], in.Attributes)
	return struct{}{}, nil
}

// ---- mobile push: platform applications and endpoints ----

var platforms = []string{"ADM", "APNS", "APNS_SANDBOX", "BAIDU", "GCM", "MPNS", "WNS"}

type platformIn struct {
	PlatformApplicationArn string
	EndpointArn            string
	Attributes             map[string]string
}

type platformItem struct {
	PlatformApplicationArn string
	EndpointArn            string
	Attributes             map[string]string
}

// platformAttrs returns the live attributes of the endpoint, or else the application, named in in; lock held.
func (s *Service) platformAttrs(in *platformIn) (map[string]string, error) {
	if in.EndpointArn != "" {
		if e := s.st.Endpoints[in.EndpointArn]; e != nil {
			return e.Attrs, nil
		}
		return nil, notFound("Endpoint")
	}
	if a := s.st.Apps[in.PlatformApplicationArn]; a != nil {
		return a.Attrs, nil
	}
	return nil, notFound("PlatformApplication")
}

func (s *Service) createPlatformApplication(c *core.Ctx, in *struct {
	Name, Platform string
	Attributes     map[string]string
}) (any, error) {
	if !topicName.MatchString(in.Name) {
		return nil, invalid("Name")
	}
	if !slices.Contains(platforms, in.Platform) {
		return nil, invalid("Platform Reason: %s is not supported", in.Platform)
	}
	arn := c.ARN("sns", "app/"+in.Platform+"/"+in.Name)
	attrs := map[string]string{"Enabled": "true"}
	maps.Copy(attrs, in.Attributes)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.st.Apps[arn] = &platformApp{ARN: arn, Name: in.Name, Platform: in.Platform, Attrs: attrs}
	return map[string]string{"PlatformApplicationArn": arn}, nil
}

// deletePlatform serves DeleteEndpoint and DeletePlatformApplication (which
// also drops the application's endpoints). Both are idempotent.
func (s *Service) deletePlatform(c *core.Ctx, in *platformIn) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.st.Endpoints, in.EndpointArn)
	if app := in.PlatformApplicationArn; app != "" {
		delete(s.st.Apps, app)
		maps.DeleteFunc(s.st.Endpoints, func(_ string, e *platformEndpoint) bool { return e.App == app })
	}
	return nil, nil
}

func (s *Service) listPlatformApplications(c *core.Ctx, in *struct{ NextToken string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	prefix := c.ARN("sns", "app/")
	var arns []string
	for arn := range s.st.Apps {
		if strings.HasPrefix(arn, prefix) {
			arns = append(arns, arn)
		}
	}
	arns, next, err := page(arns, in.NextToken, 100)
	if err != nil {
		return nil, err
	}
	out := struct {
		PlatformApplications []platformItem `query:",empty"`
		NextToken            string
	}{NextToken: next}
	for _, arn := range arns {
		out.PlatformApplications = append(out.PlatformApplications, platformItem{PlatformApplicationArn: arn, Attributes: public(s.st.Apps[arn].Attrs)})
	}
	return &out, nil
}

// public copies platform attributes for output; PlatformCredential is write-only, as in SNS.
func public(attrs map[string]string) map[string]string {
	out := maps.Clone(attrs)
	delete(out, "PlatformCredential")
	return out
}

// getPlatformAttributes serves GetEndpointAttributes and GetPlatformApplicationAttributes.
func (s *Service) getPlatformAttributes(c *core.Ctx, in *platformIn) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	attrs, err := s.platformAttrs(in)
	if err != nil {
		return nil, err
	}
	return map[string]any{"Attributes": public(attrs)}, nil
}

// setPlatformAttributes serves SetEndpointAttributes and SetPlatformApplicationAttributes.
func (s *Service) setPlatformAttributes(c *core.Ctx, in *platformIn) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	attrs, err := s.platformAttrs(in)
	if err != nil {
		return nil, err
	}
	maps.Copy(attrs, in.Attributes)
	return nil, nil
}

func (s *Service) createPlatformEndpoint(c *core.Ctx, in *struct {
	PlatformApplicationArn, Token, CustomUserData string
	Attributes                                    map[string]string
}) (any, error) {
	if in.Token == "" {
		return nil, invalid("Token")
	}
	asked := map[string]string{}
	maps.Copy(asked, in.Attributes)
	if in.CustomUserData != "" {
		asked["CustomUserData"] = in.CustomUserData
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	app := s.st.Apps[in.PlatformApplicationArn]
	if app == nil {
		return nil, notFound("PlatformApplication")
	}
	for _, e := range s.st.Endpoints { // idempotent per device token
		if e.App == app.ARN && e.Attrs["Token"] == in.Token {
			for k, v := range asked {
				if e.Attrs[k] != v {
					return nil, invalid("Token Reason: Endpoint %s already exists with the same Token, but different attributes.", e.ARN)
				}
			}
			return map[string]string{"EndpointArn": e.ARN}, nil
		}
	}
	_, region, account, _, _ := core.ParseARN(app.ARN)
	arn := core.ARN("sns", region, account, "endpoint/"+app.Platform+"/"+app.Name+"/"+core.UUID())
	attrs := map[string]string{"Enabled": "true", "Token": in.Token}
	maps.Copy(attrs, asked)
	s.st.Endpoints[arn] = &platformEndpoint{ARN: arn, App: app.ARN, Attrs: attrs}
	return map[string]string{"EndpointArn": arn}, nil
}

func (s *Service) listEndpoints(c *core.Ctx, in *struct{ PlatformApplicationArn, NextToken string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.st.Apps[in.PlatformApplicationArn] == nil {
		return nil, notFound("PlatformApplication")
	}
	var arns []string
	for arn, e := range s.st.Endpoints {
		if e.App == in.PlatformApplicationArn {
			arns = append(arns, arn)
		}
	}
	arns, next, err := page(arns, in.NextToken, 100)
	if err != nil {
		return nil, err
	}
	out := struct {
		Endpoints []platformItem `query:",empty"`
		NextToken string
	}{NextToken: next}
	for _, arn := range arns {
		out.Endpoints = append(out.Endpoints, platformItem{EndpointArn: arn, Attributes: maps.Clone(s.st.Endpoints[arn].Attrs)})
	}
	return &out, nil
}

// ---- console ----

// TaggedResources lists topics (ARN → tags) for the tagging API and Resource Explorer.
func (s *Service) TaggedResources(account, region string) map[string]map[string]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]map[string]string{}
	for _, t := range s.st.Topics {
		if t.Account == account && t.Region == region {
			out[t.ARN] = maps.Clone(t.Tags)
		}
	}
	return out
}

// Resources lists topics and subscriptions for the console.
func (s *Service) Resources() []core.Table {
	s.mu.Lock()
	defer s.mu.Unlock()
	topics := core.Table{Name: "Topics", Columns: []string{"Name", "Region", "Account", "Subscriptions", "Type"}}
	subs := core.Table{Name: "Subscriptions", Columns: []string{"ARN", "Protocol", "Endpoint", "Status", "Account"}}
	for _, arn := range core.SortedKeys(s.st.Topics) {
		t := s.st.Topics[arn]
		topics.Rows = append(topics.Rows, []string{t.Name, t.Region, t.Account, strconv.Itoa(len(t.Subs)), map[bool]string{true: "FIFO", false: "Standard"}[t.fifo()]})
		for _, k := range core.SortedKeys(t.Subs) {
			sub := t.Subs[k]
			subs.Rows = append(subs.Rows, []string{sub.ARN, sub.Protocol, sub.Endpoint, map[bool]string{true: "PendingConfirmation", false: "Confirmed"}[sub.Pending], t.Account})
		}
	}
	return []core.Table{topics, subs}
}

// Inspect returns a topic (by name or ARN) with its attributes, tags and
// subscriptions, or a subscription's attributes.
func (s *Service) Inspect(table, id string) any {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, arn := range core.SortedKeys(s.st.Topics) {
		t := s.st.Topics[arn]
		if sub := t.Subs[id]; table == "Subscriptions" && sub != nil {
			return sub.attributes()
		}
		if table == "Topics" && (t.Name == id || t.ARN == id) {
			subs := []map[string]string{}
			for _, k := range core.SortedKeys(t.Subs) {
				subs = append(subs, t.Subs[k].attributes())
			}
			return map[string]any{"name": t.Name, "arn": t.ARN, "account": t.Account, "region": t.Region,
				"attributes": t.attributes(), "tags": maps.Clone(t.Tags), "subscriptions": subs}
		}
	}
	return nil
}

// PublishConsole publishes a message to a topic from the console and returns its message ID.
func (s *Service) PublishConsole(account, region, topicArn, subject, message string) (string, error) {
	out, err := s.publishTo(account, region, "", &publishIn{TopicArn: topicArn, Subject: subject, Message: message, auto: true, trace: core.NewTrace()})
	if err != nil {
		return "", err
	}
	return out.MessageId, nil
}

// ResourcePolicy is the access policy of the topic with this ARN (the default one when none was set),
// for IAM enforcement. exists is false for a topic pogi does not have.
func (s *Service) ResourcePolicy(arn string) (doc string, exists bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t := s.st.Topics[arn]
	if t == nil {
		return "", false
	}
	return t.attributes()["Policy"], true
}
