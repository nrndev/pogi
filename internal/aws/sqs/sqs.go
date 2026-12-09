// Package sqs emulates Amazon SQS over JSON 1.0 and the legacy Query
// protocol: standard and FIFO queues, visibility timeouts, long polling,
// delays, dead-letter queues and redrive, batches and tags.
package sqs

import (
	"crypto/md5"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// Service is the SQS emulator.
type Service struct {
	hub   *core.Hub
	rpc   *core.RPC
	mu    sync.Mutex
	st    state
	j     *core.Journal // wal mode
	tasks []*MoveTask   // message move tasks, oldest first (memory only)
}

type state struct {
	Queues map[string]*Queue `json:"queues"` // account/region/name
}

// Queue is one SQS queue.
type Queue struct {
	ID       string               `json:"id,omitempty"` // names this incarnation; receipt handles carry it
	Name     string               `json:"name"`
	Account  string               `json:"account"`
	Region   string               `json:"region"`
	Created  time.Time            `json:"created"`
	Modified time.Time            `json:"modified"`
	Attrs    map[string]string    `json:"attrs"`
	Tags     map[string]string    `json:"tags,omitempty"`
	Messages []*Message           `json:"messages"`
	Dedup    map[string]string    `json:"dedup,omitempty"` // dedup id → message id (5 min window via DedupAt)
	DedupAt  map[string]time.Time `json:"dedupAt,omitempty"`
	Seq      int64                `json:"seq"`
	PurgedAt time.Time            `json:"-"`
	attempts map[string]attempt   // FIFO ReceiveRequestAttemptId → the batch it returned (memory only)
	wake     chan struct{}
}

// Message is one stored message.
type Message struct {
	ID           string                           `json:"id"`
	Body         string                           `json:"body"`
	Attrs        map[string]core.MessageAttribute `json:"attrs,omitempty"`
	SysAttrs     map[string]core.MessageAttribute `json:"sysAttrs,omitempty"`
	Sent         time.Time                        `json:"sent"`
	Enq          time.Time                        `json:"enq,omitzero"` // set when a FIFO dead-letter move restarts retention; Sent stays
	VisibleAt    time.Time                        `json:"visibleAt"`
	Receives     int                              `json:"receives"`
	FirstReceive time.Time                        `json:"firstReceive,omitempty"`
	Receipt      string                           `json:"receipt,omitempty"`
	ReceivedAt   time.Time                        `json:"receivedAt,omitempty"` // the last receive; visibility may not pass 12 hours from it
	GroupID      string                           `json:"groupId,omitempty"`
	DedupID      string                           `json:"dedupId,omitempty"`
	Seq          string                           `json:"seq,omitempty"`
	Source       string                           `json:"source,omitempty"` // original queue ARN after a DLQ move
	Trace        string                           `json:"trace,omitempty"`  // the flow that sent it
	Sender       string                           `json:"sender,omitempty"` // the sender's user id, when it is an STS or IAM identity
}

var defaults = map[string]string{
	"VisibilityTimeout": "30", "MaximumMessageSize": "1048576", "MessageRetentionPeriod": "345600",
	"DelaySeconds": "0", "ReceiveMessageWaitTimeSeconds": "0", "SqsManagedSseEnabled": "true",
}

// New creates the SQS service.
func New(hub *core.Hub) *Service {
	s := &Service{hub: hub}
	s.Reset()
	s.rpc = &core.RPC{JSONVersion: "1.0", XMLNS: "http://queue.amazonaws.com/doc/2012-11-05/", QueryCodes: queryCodes, Ops: map[string]core.Handler{
		"CreateQueue":                  core.H(s.createQueue),
		"GetQueueUrl":                  core.H(s.getQueueURL),
		"ListQueues":                   core.H(s.listQueues),
		"DeleteQueue":                  core.H(s.deleteQueue),
		"GetQueueAttributes":           core.H(s.getQueueAttributes),
		"SetQueueAttributes":           core.H(s.setQueueAttributes),
		"PurgeQueue":                   core.H(s.purgeQueue),
		"SendMessage":                  core.H(s.sendMessage),
		"SendMessageBatch":             core.H(s.sendMessageBatch),
		"ReceiveMessage":               core.H(s.receiveMessage),
		"DeleteMessage":                core.H(s.deleteMessage),
		"DeleteMessageBatch":           core.H(s.deleteMessageBatch),
		"ChangeMessageVisibility":      core.H(s.changeVisibility),
		"ChangeMessageVisibilityBatch": core.H(s.changeVisibilityBatch),
		"TagQueue":                     core.H(s.tagQueue),
		"UntagQueue":                   core.H(s.untagQueue),
		"ListQueueTags":                core.H(s.listQueueTags),
		"ListDeadLetterSourceQueues":   core.H(s.listDLQSources),
		"StartMessageMoveTask":         core.H(s.startMoveTask),
		"ListMessageMoveTasks":         core.H(s.listMoveTasks),
		"CancelMessageMoveTask":        core.H(s.cancelMoveTask),
		"AddPermission":                core.H(s.addPermission),
		"RemovePermission":             core.H(s.removePermission),
	}}
	if hub != nil {
		hub.OnDeliver("sqs", s.deliver)
		hub.Mount("/_aws/sqs/messages", http.HandlerFunc(s.peekHandler))
	}
	return s
}

// queryCodes maps JSON error codes to the legacy Query codes SDKs expect.
var queryCodes = map[string]string{
	"QueueDoesNotExist":                 "AWS.SimpleQueueService.NonExistentQueue;Sender",
	"QueueNameExists":                   "QueueAlreadyExists;Sender",
	"ReceiptHandleIsInvalid":            "ReceiptHandleIsInvalid;Sender",
	"PurgeQueueInProgress":              "AWS.SimpleQueueService.PurgeQueueInProgress;Sender",
	"BatchEntryIdsNotDistinct":          "AWS.SimpleQueueService.BatchEntryIdsNotDistinct;Sender",
	"EmptyBatchRequest":                 "AWS.SimpleQueueService.EmptyBatchRequest;Sender",
	"TooManyEntriesInBatchRequest":      "AWS.SimpleQueueService.TooManyEntriesInBatchRequest;Sender",
	"BatchRequestTooLong":               "AWS.SimpleQueueService.BatchRequestTooLong;Sender",
	"InvalidAttributeName":              "InvalidAttributeName;Sender",
	"InvalidAttributeValue":             "InvalidAttributeValue;Sender",
	"MessageNotInflight":                "AWS.SimpleQueueService.MessageNotInflight;Sender",
	"InvalidParameterValueException":    "InvalidParameterValue;Sender",
	"MissingParameter":                  "MissingParameter;Sender",
	"ResourceNotFoundException":         "ResourceNotFoundException;Sender",
	"InvalidBatchEntryId":               "AWS.SimpleQueueService.InvalidBatchEntryId;Sender",
	"SerializationException":            "MalformedInput;Sender",
	"AccessDeniedException":             "AccessDenied;Sender",
	"MissingRequiredParameterException": "MissingParameter;Sender",
}

func (s *Service) Info() core.Info {
	return core.Info{Name: "sqs", Cloud: core.AWS, Title: "SQS", Targets: []string{"AmazonSQS"}, Signing: []string{"sqs"}, Protocol: "json"}
}

func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Query clients POST to the queue URL itself instead of passing QueueUrl.
	if p := strings.Split(strings.Trim(r.URL.Path, "/"), "/"); len(p) == 2 && r.Header.Get("X-Amz-Target") == "" {
		q := r.URL.Query()
		if q.Get("QueueUrl") == "" {
			q.Set("QueueUrl", "http://"+r.Host+r.URL.Path)
			r.URL.RawQuery = q.Encode()
		}
	}
	s.rpc.ServeHTTP(w, r)
}

func (s *Service) Reset() {
	s.mu.Lock()
	s.st = state{Queues: map[string]*Queue{}}
	s.tasks = nil
	s.mu.Unlock()
}

func (s *Service) Save() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return json.Marshal(s.st)
}

func (s *Service) Load(b []byte) error {
	var st state
	if err := json.Unmarshal(b, &st); err != nil {
		return err
	}
	if st.Queues == nil {
		st.Queues = map[string]*Queue{}
	}
	s.mu.Lock()
	s.st = st
	s.mu.Unlock()
	return nil
}

// SetJournal logs every change of queues and messages (wal mode).
func (s *Service) SetJournal(j *core.Journal) {
	s.mu.Lock()
	s.j = j
	s.mu.Unlock()
}

// fifoSend is the journal record of a FIFO send: deduplication and sequence.
type fifoSend struct {
	ID  string    `json:"id"`
	At  time.Time `json:"at"`
	Seq int64     `json:"seq"`
}

// Apply replays a journal record: q/ queues (without messages), m/ messages
// and f/ FIFO sends. A message it has not seen goes to the end of its queue.
// ponytail: messages are found by a linear scan, so index them if replays of
// deep queues get slow; and a message moved out and back while a compaction
// saves can replay behind later ones. Add a per-queue sequence if that matters.
func (s *Service) Apply(jk string, v []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := strings.SplitN(jk, "/", 5) // kind, account, region, queue, message or deduplication id
	if len(p) < 4 {
		return fmt.Errorf("bad key %q", jk)
	}
	k := key(p[1], p[2], p[3])
	q := s.st.Queues[k]
	switch {
	case p[0] == "q":
		if err := core.Replay(s.st.Queues, k, v); err != nil || v == nil || q == nil {
			return err
		}
		s.st.Queues[k].Messages = q.Messages
	case q == nil || len(p) < 5: // the queue went later
	case p[0] == "f":
		var f fifoSend
		if err := json.Unmarshal(v, &f); err != nil {
			return err
		}
		if q.Dedup == nil {
			q.Dedup, q.DedupAt = map[string]string{}, map[string]time.Time{}
		}
		q.Dedup[p[4]], q.DedupAt[p[4]], q.Seq = f.ID, f.At, max(q.Seq, f.Seq)
	default: // m
		i := slices.IndexFunc(q.Messages, func(m *Message) bool { return m.ID == p[4] })
		if v == nil {
			if i >= 0 {
				q.Messages = slices.Delete(q.Messages, i, i+1)
			}
			return nil
		}
		m := &Message{}
		if err := json.Unmarshal(v, m); err != nil {
			return err
		}
		if i >= 0 {
			q.Messages[i] = m
		} else {
			q.Messages = append(q.Messages, m)
		}
	}
	return nil
}

// journal logs a queue without its messages, which have records of their own; lock held.
func (s *Service) journal(q *Queue) {
	def := *q
	def.Messages = nil
	s.j.Put("q/"+key(q.Account, q.Region, q.Name), &def)
}

// mkey is the journal key of a message in q.
func (q *Queue) mkey(m *Message) string { return "m/" + key(q.Account, q.Region, q.Name) + "/" + m.ID }

func errNoQueue() error {
	return core.Errorf(400, "QueueDoesNotExist", "The specified queue does not exist.")
}

func key(account, region, name string) string { return account + "/" + region + "/" + name }

func (q *Queue) arn() string { return core.ARN("sqs", q.Region, q.Account, q.Name) }
func (q *Queue) fifo() bool  { return q.Attrs["FifoQueue"] == "true" }
func (q *Queue) attr(k string) string {
	if v, ok := q.Attrs[k]; ok {
		return v
	}
	return defaults[k]
}
func (q *Queue) seconds(k string) time.Duration {
	n, _ := strconv.Atoi(q.attr(k))
	return time.Duration(n) * time.Second
}

// url builds the queue URL from the request host so containers can use it too.
func (q *Queue) url(host string) string {
	if host == "" {
		host = "localhost:7644"
	}
	return "http://" + host + "/" + q.Account + "/" + q.Name
}

// queue resolves a QueueUrl (or bare name) for the caller; lock must be held.
// A queue is served only in its own region. A URL whose account segment is not an account id
// is InvalidAddress; one with no queue name is a queue that does not exist.
func (s *Service) queue(c *core.Ctx, queueURL string) (*Queue, error) {
	if queueURL == "" {
		return nil, errNoQueue()
	}
	path := queueURL
	if i := strings.Index(path, "://"); i >= 0 {
		path = path[i+3:]
		if j := strings.Index(path, "/"); j >= 0 {
			path = path[j:]
		} else {
			path = ""
		}
	}
	p := strings.Split(strings.Trim(path, "/"), "/")
	name, account := p[len(p)-1], c.Account
	if len(p) >= 2 {
		account = p[len(p)-2]
		if !accountID.MatchString(account) {
			return nil, core.Errorf(404, "InvalidAddress", "The address %s is not valid for this endpoint.", endpointURL(c, queueURL))
		}
	}
	if q := s.st.Queues[key(account, c.Region, name)]; q != nil && name != "" {
		return q, nil
	}
	if name != "" {
		for _, q := range s.st.Queues { // a URL used against another region (a state machine in one region, a queue in another)
			if q.Account == account && q.Name == name {
				return q, nil
			}
		}
	}
	return nil, errNoQueue()
}

var accountID = regexp.MustCompile(`^[0-9]{12}$`)

// endpointURL is the service address InvalidAddress names: the one the QueueUrl holds, else this endpoint.
func endpointURL(c *core.Ctx, queueURL string) string {
	if i := strings.Index(queueURL, "://"); i >= 0 {
		if j := strings.Index(queueURL[i+3:], "/"); j >= 0 {
			return queueURL[:i+3+j+1]
		}
	}
	return "https://" + c.Host + "/"
}

// byARN finds a queue from its ARN; lock must be held.
func (s *Service) byARN(arn string) *Queue {
	_, region, account, name, ok := core.ParseARN(arn)
	if !ok {
		return nil
	}
	return s.st.Queues[key(account, region, name)]
}

var queueName = regexp.MustCompile(`^[A-Za-z0-9_-]{1,80}$`)

var settable = map[string]bool{"DelaySeconds": true, "MaximumMessageSize": true, "MessageRetentionPeriod": true, "Policy": true,
	"ReceiveMessageWaitTimeSeconds": true, "VisibilityTimeout": true, "RedrivePolicy": true, "RedriveAllowPolicy": true,
	"KmsMasterKeyId": true, "KmsDataKeyReusePeriodSeconds": true, "SqsManagedSseEnabled": true, "FifoQueue": true,
	"ContentBasedDeduplication": true, "DeduplicationScope": true, "FifoThroughputLimit": true}

type redrivePolicy struct {
	Target   string `json:"deadLetterTargetArn"`
	MaxCount any    `json:"maxReceiveCount"` // number or string in the wild
}

func (rp redrivePolicy) max() int {
	switch v := rp.MaxCount.(type) {
	case float64:
		return int(v)
	case string:
		n, _ := strconv.Atoi(v)
		return n
	}
	return 0
}

type createQueueInput struct {
	QueueName  string
	Attributes map[string]string `query:"Attribute,flat,key=Name,val=Value"`
	Tags       map[string]string `json:"tags" query:"Tag,flat,key=Key,val=Value"`
}

func (s *Service) createQueue(c *core.Ctx, in *createQueueInput) (any, error) {
	name := in.QueueName
	if name == "" {
		return nil, core.Errorf(400, "MissingRequiredParameterException", "The request must contain the parameter QueueName.")
	}
	fifo := strings.HasSuffix(name, ".fifo")
	flag := in.Attributes["FifoQueue"]
	const nameRule = "Can only include alphanumeric characters, hyphens, or underscores. 1 to 80 in length"
	const fifoRule = "The name of a FIFO queue can only include alphanumeric characters, hyphens, or underscores, must end with .fifo suffix and be 1 to 80 in length."
	switch {
	case fifo && flag != "true", !fifo && !queueName.MatchString(name):
		return nil, invalidParam(nameRule)
	case fifo && (len(name) > 80 || !queueName.MatchString(strings.TrimSuffix(name, ".fifo"))), !fifo && flag == "true":
		return nil, invalidParam(fifoRule)
	case !fifo && flag == "false":
		return nil, core.Errorf(400, "InvalidAttributeName", "Unknown Attribute FifoQueue.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.validateAttrs(c, in.Attributes, nil, fifo, core.ARN("sqs", c.Region, c.Account, name)); err != nil {
		return nil, err
	}
	if err := checkTags(&Queue{Name: name}, in.Tags); err != nil {
		return nil, err
	}
	attrs := map[string]string{}
	for k, v := range in.Attributes {
		attrs[k] = v
	}
	if fifo {
		attrs["FifoQueue"] = "true"
	}
	if v := attrs["RedrivePolicy"]; v != "" {
		attrs["RedrivePolicy"] = normalizeRedrive(v)
	}
	if v := attrs["Policy"]; v != "" {
		var err error
		if attrs["Policy"], err = normalizePolicy(v); err != nil {
			// CreateQueue words the statement and condition limits as a plain bad value.
			if e := core.AsError(err); e.Code == "OverLimit" && strings.Contains(e.Msg, " were found in ") {
				err = invalidParam("%s", e.Msg)
			}
			return nil, err
		}
	}
	k := key(c.Account, c.Region, name)
	if q := s.st.Queues[k]; q != nil {
		return s.sameQueue(c, q, in, attrs)
	}
	applySSE(attrs, in.Attributes)
	now := time.Now().UTC()
	q := &Queue{ID: core.UUID(), Name: name, Account: c.Account, Region: c.Region, Created: now, Modified: now, Attrs: attrs, Tags: in.Tags}
	s.st.Queues[k] = q
	s.journal(q)
	return map[string]string{"QueueUrl": q.url(c.Host)}, nil
}

// sameQueue answers CreateQueue for a name that exists: the same URL when every attribute and tag given
// matches (a Policy that differs only in its Sids matches), else QueueNameExists.
func (s *Service) sameQueue(c *core.Ctx, q *Queue, in *createQueueInput, attrs map[string]string) (any, error) {
	names := make([]string, 0, len(attrs))
	for a := range attrs {
		names = append(names, a)
	}
	sort.Strings(names)
	for _, a := range names {
		have, want := q.attr(a), attrs[a]
		if a == "Policy" || a == "RedriveAllowPolicy" {
			have, want = withoutSids(have), withoutSids(want)
		}
		if have != want {
			return nil, core.Errorf(400, "QueueNameExists", "A queue already exists with the same name and a different value for attribute %s", a)
		}
	}
	if in.Tags != nil && !maps.Equal(in.Tags, q.Tags) && (len(in.Tags) > 0 || len(q.Tags) > 0) {
		return nil, core.Errorf(400, "QueueNameExists", "A queue already exists with the same name and a different value for tags ")
	}
	return map[string]string{"QueueUrl": q.url(c.Host)}, nil
}

// withoutSids is a policy document with its statement ids removed, so two that differ only there compare equal.
func withoutSids(doc string) string {
	var p map[string]any
	if json.Unmarshal([]byte(doc), &p) != nil {
		return doc
	}
	if st, ok := p["Statement"].([]any); ok {
		for _, x := range st {
			if m, ok := x.(map[string]any); ok {
				delete(m, "Sid")
			}
		}
	}
	b, _ := json.Marshal(p)
	return string(b)
}

type queueURLInput struct {
	QueueUrl string
}

func (s *Service) getQueueURL(c *core.Ctx, in *struct {
	QueueName              string
	QueueOwnerAWSAccountId string
}) (any, error) {
	acct := c.Account
	if in.QueueOwnerAWSAccountId != "" {
		acct = in.QueueOwnerAWSAccountId
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	q := s.st.Queues[key(acct, c.Region, in.QueueName)]
	if q == nil {
		return nil, errNoQueue()
	}
	return map[string]string{"QueueUrl": q.url(c.Host)}, nil
}

type listQueuesOutput struct {
	QueueUrls []string `query:"QueueUrl,flat"`
	NextToken string   `json:",omitempty"`
}

// page cuts one page from sorted items. The token is opaque: it holds the last item the page ended on.
func page(items []string, max *int, token string) (out []string, next string, err error) {
	limit := 1000
	if max != nil {
		if *max < 1 || *max > 1000 {
			return nil, "", invalidParam("Value for parameter MaxResults is invalid. Reason: MaxResults must be an integer between 1 and 1000.")
		}
		limit = *max
	}
	if token != "" {
		b, e := base64.RawURLEncoding.DecodeString(token)
		if e != nil || !strings.HasPrefix(string(b), "pogi:") {
			return nil, "", invalidParam("Invalid or expired next token.")
		}
		after := strings.TrimPrefix(string(b), "pogi:")
		i := sort.SearchStrings(items, after)
		for i < len(items) && items[i] <= after {
			i++
		}
		items = items[i:]
	}
	if len(items) > limit {
		items, next = items[:limit], base64.RawURLEncoding.EncodeToString([]byte("pogi:"+items[limit-1]))
	}
	return append([]string{}, items...), next, nil
}

func (s *Service) listQueues(c *core.Ctx, in *struct {
	QueueNamePrefix string
	MaxResults      *int
	NextToken       string
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var urls []string
	for _, q := range s.st.Queues {
		if q.Account == c.Account && q.Region == c.Region && strings.HasPrefix(q.Name, in.QueueNamePrefix) {
			urls = append(urls, q.url(c.Host))
		}
	}
	sort.Strings(urls)
	p, next, err := page(urls, in.MaxResults, in.NextToken)
	if err != nil {
		return nil, err
	}
	return &listQueuesOutput{QueueUrls: p, NextToken: next}, nil
}

func (s *Service) deleteQueue(c *core.Ctx, in *queueURLInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	q, err := s.queue(c, in.QueueUrl)
	if err != nil {
		return nil, err
	}
	delete(s.st.Queues, key(q.Account, q.Region, q.Name))
	s.j.Delete("q/" + key(q.Account, q.Region, q.Name))
	q.signal()
	return nil, nil
}

type attrsOutput struct {
	Attributes map[string]string `query:"Attribute,flat,key=Name,val=Value"`
}

func (s *Service) getQueueAttributes(c *core.Ctx, in *struct {
	QueueUrl       string
	AttributeNames []string `query:"AttributeName,flat"`
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	q, err := s.queue(c, in.QueueUrl)
	if err != nil {
		return nil, err
	}
	all := q.attributes()
	want := in.AttributeNames
	out := map[string]string{}
	for _, n := range want {
		if n == "All" {
			out = all
			break
		}
		if v, ok := all[n]; ok {
			out[n] = v
		} else if !settable[n] && !strings.HasPrefix(n, "Approximate") && n != "QueueArn" && n != "CreatedTimestamp" && n != "LastModifiedTimestamp" {
			return nil, core.Errorf(400, "InvalidAttributeName", "Unknown Attribute %s.", n)
		}
	}
	if len(out) == 0 {
		return struct{}{}, nil
	}
	return &attrsOutput{out}, nil
}

// attributes returns configured, default and computed attributes; lock held.
func (q *Queue) attributes() map[string]string {
	now := time.Now()
	visible, inflight, delayed := 0, 0, 0
	retention := q.seconds("MessageRetentionPeriod")
	for _, m := range q.Messages {
		switch {
		case now.Sub(m.enqueued()) > retention: // expired: SQS deletes it in the background
		case m.VisibleAt.After(now) && m.Receives > 0:
			inflight++
		case m.VisibleAt.After(now):
			delayed++
		default:
			visible++
		}
	}
	out := map[string]string{}
	for k, v := range defaults {
		out[k] = v
	}
	for k, v := range q.Attrs {
		out[k] = v
	}
	if q.fifo() {
		if out["ContentBasedDeduplication"] == "" {
			out["ContentBasedDeduplication"] = "false"
		}
		if out["DeduplicationScope"] == "" {
			out["DeduplicationScope"] = "queue"
		}
		if out["FifoThroughputLimit"] == "" {
			out["FifoThroughputLimit"] = "perQueue"
		}
	}
	out["QueueArn"] = q.arn()
	out["CreatedTimestamp"] = strconv.FormatInt(q.Created.Unix(), 10)
	out["LastModifiedTimestamp"] = strconv.FormatInt(q.Modified.Unix(), 10)
	out["ApproximateNumberOfMessages"] = strconv.Itoa(visible)
	out["ApproximateNumberOfMessagesNotVisible"] = strconv.Itoa(inflight)
	out["ApproximateNumberOfMessagesDelayed"] = strconv.Itoa(delayed)
	return out
}

func (s *Service) setQueueAttributes(c *core.Ctx, in *struct {
	QueueUrl   string
	Attributes map[string]string `query:"Attribute,flat,key=Name,val=Value"`
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	q, err := s.queue(c, in.QueueUrl)
	if err != nil {
		return nil, err
	}
	if len(in.Attributes) == 0 {
		return nil, core.Errorf(400, "MissingParameter", "The request must contain the parameter Attribute.Name.")
	}
	if err := s.validateAttrs(c, in.Attributes, q, q.fifo(), q.arn()); err != nil {
		return nil, err
	}
	vals := map[string]string{}
	for k, v := range in.Attributes {
		switch {
		case k == "RedrivePolicy" && v != "":
			v = normalizeRedrive(v)
		case k == "Policy" && v != "":
			var err error
			if v, err = normalizePolicy(v); err != nil {
				return nil, err
			}
		}
		vals[k] = v
	}
	for k, v := range vals { // every value is good: apply them all
		if v == "" && (k == "RedrivePolicy" || k == "Policy" || k == "RedriveAllowPolicy") {
			delete(q.Attrs, k)
			continue
		}
		q.Attrs[k] = v
	}
	applySSE(q.Attrs, in.Attributes)
	q.Modified = time.Now().UTC()
	s.journal(q)
	return nil, nil
}

func (s *Service) purgeQueue(c *core.Ctx, in *queueURLInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	q, err := s.queue(c, in.QueueUrl)
	if err != nil {
		return nil, err
	}
	if time.Since(q.PurgedAt) < 60*time.Second {
		return nil, core.Errorf(403, "PurgeQueueInProgress", "Only one PurgeQueue operation on %s is allowed every 60 seconds.", q.Name)
	}
	s.purge(q)
	q.PurgedAt = time.Now()
	return nil, nil
}

// purge drops every message and forgets what FIFO deduplication knew; lock held.
func (s *Service) purge(q *Queue) {
	q.Dedup, q.DedupAt, q.attempts = nil, nil, nil
	for _, m := range q.Messages {
		s.j.Delete(q.mkey(m))
	}
	q.Messages = nil
}

// ---- sending ----

type msgAttr struct {
	DataType         string
	StringValue      string   `json:",omitempty"`
	BinaryValue      []byte   `json:",omitempty"`
	StringListValues []string `json:",omitempty" query:"StringListValue,flat"`
	BinaryListValues [][]byte `json:",omitempty" query:"BinaryListValue,flat"`
}

type sendInput struct {
	QueueUrl                string
	Id                      string // batch entries
	MessageBody             string
	DelaySeconds            *int
	MessageAttributes       map[string]msgAttr `query:"MessageAttribute,flat,key=Name,val=Value"`
	MessageSystemAttributes map[string]msgAttr `query:"MessageSystemAttribute,flat,key=Name,val=Value"`
	MessageDeduplicationId  *string            // a pointer: an empty id is not the same as none
	MessageGroupId          *string
	trace                   string // the sender's flow
	sender                  string // the sender's user id
}

func (in *sendInput) group() string {
	if in.MessageGroupId == nil {
		return ""
	}
	return *in.MessageGroupId
}

func (in *sendInput) dedupID() string {
	if in.MessageDeduplicationId == nil {
		return ""
	}
	return *in.MessageDeduplicationId
}

// str is a pointer to s, or nil when s is empty.
func str(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

type sendOutput struct {
	Id                           string `json:",omitempty"`
	MessageId                    string
	MD5OfMessageBody             string
	MD5OfMessageAttributes       string `json:",omitempty"`
	MD5OfMessageSystemAttributes string `json:",omitempty"`
	SequenceNumber               string `json:",omitempty"`
}

func toAttrs(in map[string]msgAttr) map[string]core.MessageAttribute {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]core.MessageAttribute, len(in))
	for k, v := range in {
		out[k] = core.MessageAttribute{DataType: v.DataType, StringValue: v.StringValue, BinaryValue: v.BinaryValue}
	}
	return out
}

func (s *Service) sendMessage(c *core.Ctx, in *sendInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	q, err := s.queue(c, in.QueueUrl)
	if err != nil {
		return nil, err
	}
	if err := s.checkSend(q, in); err != nil {
		return nil, err
	}
	in.trace, in.sender = c.Trace, s.senderID(c)
	return s.send(q, in)
}

// senderID is the caller's user id (for an assumed role: <role id>:<session name>),
// or "" when the key is not a known identity.
func (s *Service) senderID(c *core.Ctx) string {
	if id, ok := s.hub.Identity(c.AccessKey); ok {
		return id.UserID
	}
	return ""
}

// enqueued is when the retention clock started.
func (m *Message) enqueued() time.Time {
	if m.Enq.IsZero() {
		return m.Sent
	}
	return m.Enq
}

// send validates and enqueues one message; lock held.
func (s *Service) send(q *Queue, in *sendInput) (*sendOutput, error) {
	now := time.Now().UTC()
	m := &Message{ID: core.UUID(), Body: in.MessageBody, Attrs: toAttrs(in.MessageAttributes), SysAttrs: toAttrs(in.MessageSystemAttributes),
		Sent: now, VisibleAt: now, GroupID: in.group(), Trace: in.trace, Sender: in.sender}
	if t := core.TraceRoot(in.MessageSystemAttributes["AWSTraceHeader"].StringValue); t != "" {
		m.Trace = t
	}
	delay := q.seconds("DelaySeconds")
	if in.DelaySeconds != nil && !q.fifo() { // a FIFO queue takes only its own delay
		delay = time.Duration(*in.DelaySeconds) * time.Second
	}
	m.VisibleAt = now.Add(delay)
	out := &sendOutput{Id: in.Id, MessageId: m.ID, MD5OfMessageBody: md5Hex([]byte(m.Body)), MD5OfMessageAttributes: attrsMD5(m.Attrs)}
	if len(m.SysAttrs) > 0 {
		out.MD5OfMessageSystemAttributes = attrsMD5(m.SysAttrs)
	}
	if q.fifo() {
		dedup := in.dedupID()
		if dedup == "" {
			dedup = sha256Hex(m.Body)
		}
		if q.Dedup == nil {
			q.Dedup, q.DedupAt = map[string]string{}, map[string]time.Time{}
		}
		if q.attr("DeduplicationScope") == "messageGroup" {
			dedup = in.group() + "/" + dedup
		}
		if id, ok := q.Dedup[dedup]; ok && now.Sub(q.DedupAt[dedup]) < 5*time.Minute {
			out.MessageId = id // duplicate: accepted, not enqueued
			out.SequenceNumber = fmt.Sprintf("%020d", q.Seq)
			return out, nil
		}
		q.Dedup[dedup], q.DedupAt[dedup] = m.ID, now
		q.Seq++
		m.DedupID, m.Seq = in.dedupID(), fmt.Sprintf("%020d", q.Seq)
		if m.DedupID == "" {
			m.DedupID = dedup
		}
		out.SequenceNumber = m.Seq
		s.j.Put("f/"+key(q.Account, q.Region, q.Name)+"/"+dedup, fifoSend{m.ID, now, q.Seq})
	}
	q.Messages = append(q.Messages, m)
	s.j.Put(q.mkey(m), m)
	q.signal()
	return out, nil
}

type batchError struct {
	Id          string
	Code        string
	Message     string
	SenderFault bool
}

type sendBatchOutput struct {
	Successful []*sendOutput `query:"SendMessageBatchResultEntry,flat"`
	Failed     []batchError  `query:"BatchResultErrorEntry,flat"`
}

// maxBatchBytes is the most a SendMessageBatch call may carry in all (SQS raised it from 256 KiB in 2025).
const maxBatchBytes = 1 << 20

var batchID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,80}$`)

// checkBatch refuses the whole request when it has no entries, too many, ids that repeat or ids that
// are not 1 to 80 letters, digits, hyphens and underscores. kind names the entry type in the message.
func checkBatch(n int, ids []string, kind string) error {
	if n == 0 {
		return core.Errorf(400, "EmptyBatchRequest", "There should be at least one %sRequestEntry in the request.", kind)
	}
	if n > 10 {
		return core.Errorf(400, "TooManyEntriesInBatchRequest", "Maximum number of entries per request are 10. You have sent %d.", n)
	}
	seen := map[string]bool{}
	for _, id := range ids {
		if !batchID.MatchString(id) {
			return core.Errorf(400, "InvalidBatchEntryId", "A batch entry id can only contain alphanumeric characters, hyphens and underscores. It can be at most 80 letters long.")
		}
		if seen[id] {
			return core.Errorf(400, "BatchEntryIdsNotDistinct", "Id %s repeated.", id)
		}
		seen[id] = true
	}
	return nil
}

// entryError is the failure of one batch entry as SQS words it.
func entryError(id string, err error) batchError {
	ae := core.AsError(err)
	code := ae.Code
	switch code {
	case "InvalidParameterValueException":
		code = "InvalidParameterValue"
	case "MissingRequiredParameterException":
		code = "MissingParameter"
	}
	return batchError{id, code, ae.Msg, true}
}

// attrSize is what a message's attributes add to its size.
func attrSize(attrs map[string]msgAttr) int {
	n := 0
	for k, v := range attrs {
		n += len(k) + len(v.DataType) + len(v.StringValue) + len(v.BinaryValue)
	}
	return n
}

func (s *Service) sendMessageBatch(c *core.Ctx, in *struct {
	QueueUrl string
	Entries  []sendInput `query:"SendMessageBatchRequestEntry,flat"`
}) (any, error) {
	ids := make([]string, len(in.Entries))
	for i, e := range in.Entries {
		ids[i] = e.Id
	}
	if err := checkBatch(len(in.Entries), ids, "SendMessageBatch"); err != nil {
		return nil, err
	}
	total := 0
	for _, e := range in.Entries {
		total += len(e.MessageBody) + attrSize(e.MessageAttributes)
	}
	if total > maxBatchBytes { // the whole call is refused, not entry by entry
		return nil, core.Errorf(400, "BatchRequestTooLong", "Batch requests cannot be longer than %d bytes. You have sent %d bytes.", maxBatchBytes, total)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	q, err := s.queue(c, in.QueueUrl)
	if err != nil {
		return nil, err
	}
	// Each entry is checked first. A FIFO queue refuses the whole call for one bad entry; a standard
	// queue fails that entry alone.
	checked := make([]error, len(in.Entries))
	for i := range in.Entries {
		e := &in.Entries[i]
		if e.MessageBody == "" {
			checked[i] = core.Errorf(400, "EmptyValue", "No Value Found for SendMessageBatchRequestEntry.%d.MessageBody.", i+1)
		} else {
			checked[i] = s.checkSend(q, e)
			if checked[i] != nil {
				if ae := core.AsError(checked[i]); strings.HasPrefix(ae.Msg, "One or more parameters are invalid. Reason: Message must be") {
					checked[i] = core.Errorf(ae.Status, ae.Code, "One or more parameters cannot be validated.%s", strings.TrimPrefix(ae.Msg, "One or more parameters are invalid."))
				}
			}
		}
		if checked[i] != nil && q.fifo() {
			return nil, invalidParam("%s", core.AsError(checked[i]).Msg)
		}
	}
	out := &sendBatchOutput{Successful: []*sendOutput{}, Failed: []batchError{}}
	for i, e := range in.Entries {
		if checked[i] != nil {
			out.Failed = append(out.Failed, entryError(e.Id, checked[i]))
			continue
		}
		e := e
		e.trace, e.sender = c.Trace, s.senderID(c)
		res, err := s.send(q, &e)
		if err != nil {
			out.Failed = append(out.Failed, entryError(e.Id, err))
			continue
		}
		out.Successful = append(out.Successful, res)
	}
	return out, nil
}

// deliver accepts messages from other services (SNS, S3, EventBridge…).
func (s *Service) deliver(arn string, m *core.Message) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	q := s.byARN(arn)
	if q == nil {
		return fmt.Errorf("queue %s does not exist", arn)
	}
	in := &sendInput{MessageBody: m.Body, MessageGroupId: str(m.GroupID), MessageDeduplicationId: str(m.DedupID), trace: m.Trace}
	if len(m.Attributes) > 0 {
		in.MessageAttributes = map[string]msgAttr{}
		for k, v := range m.Attributes {
			in.MessageAttributes[k] = msgAttr{DataType: v.DataType, StringValue: v.StringValue, BinaryValue: v.BinaryValue}
		}
	}
	if q.fifo() && in.group() == "" {
		in.MessageGroupId = str("default")
	}
	if q.fifo() && in.dedupID() == "" {
		in.MessageDeduplicationId = str(core.NewID())
	}
	_, err := s.send(q, in)
	return err
}

// ---- receiving ----

type receiveInput struct {
	QueueUrl                    string
	MaxNumberOfMessages         *int
	VisibilityTimeout           *int
	WaitTimeSeconds             *int
	AttributeNames              []string `query:"AttributeName,flat"`
	MessageSystemAttributeNames []string `query:"MessageSystemAttributeName,flat"`
	MessageAttributeNames       []string `query:"MessageAttributeName,flat"`
	ReceiveRequestAttemptId     string
}

type outMessage struct {
	MessageId              string
	ReceiptHandle          string
	MD5OfBody              string
	Body                   string
	Attributes             map[string]string  `json:",omitempty" query:"Attribute,flat,key=Name,val=Value"`
	MD5OfMessageAttributes string             `json:",omitempty"`
	MessageAttributes      map[string]msgAttr `json:",omitempty" query:"MessageAttribute,flat,key=Name,val=Value"`
}

type receiveOutput struct {
	Messages []outMessage `json:",omitempty" query:"Message,flat"`
}

func (s *Service) receiveMessage(c *core.Ctx, in *receiveInput) (any, error) {
	max := 1
	if in.MaxNumberOfMessages != nil {
		if max = *in.MaxNumberOfMessages; max < 1 || max > 10 {
			return nil, invalidParam("Value %d for parameter MaxNumberOfMessages is invalid. Reason: Must be between 1 and 10, if provided.", max)
		}
	}
	if in.WaitTimeSeconds != nil && (*in.WaitTimeSeconds < 0 || *in.WaitTimeSeconds > 20) {
		return nil, invalidParam("Value %d for parameter WaitTimeSeconds is invalid. Reason: Must be >= 0 and <= 20, if provided.", *in.WaitTimeSeconds)
	}
	if in.VisibilityTimeout != nil && (*in.VisibilityTimeout < 0 || *in.VisibilityTimeout > 43200) {
		return nil, invalidParam("Value %d for parameter VisibilityTimeout is invalid. Reason: Must be between 0 and 43200, if provided.", *in.VisibilityTimeout)
	}
	s.mu.Lock()
	q, err := s.queue(c, in.QueueUrl)
	if err != nil {
		s.mu.Unlock()
		return nil, err
	}
	if in.ReceiveRequestAttemptId != "" && q.fifo() {
		if err := checkToken("ReceiveRequestAttemptId", in.ReceiveRequestAttemptId); err != nil {
			s.mu.Unlock()
			return nil, err
		}
		msgs, err := s.replay(q, in)
		if err != nil {
			s.mu.Unlock()
			return nil, err
		}
		if msgs != nil {
			s.mu.Unlock()
			return &receiveOutput{Messages: msgs}, nil
		}
	}
	wait := q.seconds("ReceiveMessageWaitTimeSeconds")
	if in.WaitTimeSeconds != nil {
		wait = time.Duration(*in.WaitTimeSeconds) * time.Second
	}
	deadline := time.Now().Add(wait)
	for {
		msgs := s.receive(q, max, in)
		if len(msgs) > 0 && in.ReceiveRequestAttemptId != "" && q.fifo() {
			s.remember(q, in.ReceiveRequestAttemptId, msgs)
		}
		if len(msgs) > 0 || !time.Now().Before(deadline) {
			s.mu.Unlock()
			return &receiveOutput{Messages: msgs}, nil
		}
		wake := q.wakeChan()
		s.mu.Unlock()
		// ponytail: 200ms re-check covers delays and visibility expiry without timers.
		select {
		case <-wake:
		case <-time.After(min(time.Until(deadline), 200*time.Millisecond)):
		}
		s.mu.Lock()
		if s.st.Queues[key(q.Account, q.Region, q.Name)] != q {
			s.mu.Unlock()
			return nil, errNoQueue()
		}
	}
}

// receive takes up to max visible messages, honouring FIFO groups and redrive; lock held.
func (s *Service) receive(q *Queue, max int, in *receiveInput) []outMessage {
	now := time.Now().UTC()
	vis := q.seconds("VisibilityTimeout")
	if in.VisibilityTimeout != nil {
		vis = time.Duration(*in.VisibilityTimeout) * time.Second
	}
	retention := q.seconds("MessageRetentionPeriod")
	var rp redrivePolicy
	if v := q.Attrs["RedrivePolicy"]; v != "" {
		json.Unmarshal([]byte(v), &rp)
	}
	busy := map[string]bool{} // FIFO groups with a message in flight
	if q.fifo() {
		for _, m := range q.Messages {
			if m.Receives > 0 && m.VisibleAt.After(now) {
				busy[m.GroupID] = true
			}
		}
	}
	var out []outMessage
	kept := q.Messages[:0]
	for _, m := range q.Messages {
		if now.Sub(m.enqueued()) > retention {
			s.j.Delete(q.mkey(m))
			continue // expired
		}
		if len(out) == max || m.VisibleAt.After(now) || busy[m.GroupID] && q.fifo() {
			kept = append(kept, m)
			continue
		}
		if rp.Target != "" && rp.max() > 0 && m.Receives >= rp.max() {
			if dlq := s.byARN(rp.Target); dlq != nil && allowsRedrive(dlq, q.arn()) {
				m.Source, m.Receives, m.VisibleAt = q.arn(), 0, now
				if dlq.fifo() { // a FIFO dead-letter queue takes the original message id as its deduplication id
					dlq.Seq++
					m.DedupID, m.Seq, m.Enq = m.ID, fmt.Sprintf("%020d", dlq.Seq), now // and the retention clock starts again
				}
				s.hub.Span(core.SpanRedrive, "sqs", "redrive", q.arn(), dlq.arn(), m.Trace, now, nil)
				dlq.Messages = append(dlq.Messages, m)
				s.j.Delete(q.mkey(m))
				s.j.Put(dlq.mkey(m), m)
				dlq.signal()
				continue
			}
		}
		m.Receives++
		if m.FirstReceive.IsZero() {
			m.FirstReceive = now
		}
		m.Receipt = q.newReceipt(m)
		m.ReceivedAt = now
		m.VisibleAt = now.Add(vis)
		s.j.Put(q.mkey(m), m)
		out = append(out, render(m, in.AttributeNames, in.MessageSystemAttributeNames, in.MessageAttributeNames))
		kept = append(kept, m)
	}
	clear(q.Messages[len(kept):])
	q.Messages = kept
	return out
}

func render(m *Message, attrNames, sysNames, msgAttrNames []string) outMessage {
	o := outMessage{MessageId: m.ID, ReceiptHandle: m.Receipt, MD5OfBody: md5Hex([]byte(m.Body)), Body: m.Body}
	names := append(append([]string{}, attrNames...), sysNames...)
	if len(names) > 0 {
		sender := m.Sender
		if sender == "" {
			sender = "AIDAIT2UOQQY3AUEKVGXU"
		}
		all := map[string]string{
			"SenderId": sender, "SentTimestamp": strconv.FormatInt(m.Sent.UnixMilli(), 10),
			"ApproximateReceiveCount": strconv.Itoa(m.Receives), "ApproximateFirstReceiveTimestamp": strconv.FormatInt(m.FirstReceive.UnixMilli(), 10),
		}
		if m.GroupID != "" {
			all["MessageGroupId"] = m.GroupID
		}
		if m.Seq != "" { // only a FIFO queue has these
			all["MessageDeduplicationId"], all["SequenceNumber"] = m.DedupID, m.Seq
		}
		if m.Source != "" {
			all["DeadLetterQueueSourceArn"] = m.Source
		}
		if t, ok := m.SysAttrs["AWSTraceHeader"]; ok {
			all["AWSTraceHeader"] = t.StringValue
		} else if m.Trace != "" {
			all["AWSTraceHeader"] = "Root=" + m.Trace
		}
		o.Attributes = map[string]string{}
		for _, n := range names {
			if n == "All" {
				o.Attributes = all
				break
			}
			if v, ok := all[n]; ok {
				o.Attributes[n] = v
			}
		}
	}
	sel := map[string]core.MessageAttribute{}
	for k, v := range m.Attrs {
		for _, n := range msgAttrNames {
			if n == "All" || n == "*" || n == ".*" || n == k || strings.HasSuffix(n, ".*") && strings.HasPrefix(k, strings.TrimSuffix(n, ".*")) {
				sel[k] = v
			}
		}
	}
	if len(sel) > 0 {
		o.MessageAttributes = map[string]msgAttr{}
		for k, v := range sel {
			o.MessageAttributes[k] = msgAttr{DataType: v.DataType, StringValue: v.StringValue, BinaryValue: v.BinaryValue}
		}
		o.MD5OfMessageAttributes = attrsMD5(sel)
	}
	return o
}

func (s *Service) deleteMessage(c *core.Ctx, in *struct {
	QueueUrl      string
	ReceiptHandle string
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	q, err := s.queue(c, in.QueueUrl)
	if err != nil {
		return nil, err
	}
	if in.ReceiptHandle == "" {
		return nil, core.Errorf(400, "MissingRequiredParameterException", "The request must contain the parameter ReceiptHandle.")
	}
	return nil, s.handleErr(q.deleteReceipt(s.j, in.ReceiptHandle), in.ReceiptHandle)
}

// A receipt handle is "AQEB", the queue's id, the message id, the receive count in 8 hex digits and
// random letters. Characters after that are ignored, as in SQS; characters before it break it.
var receiptShape = regexp.MustCompile(`^AQEB([0-9a-f-]{36})([0-9a-f-]{36})([0-9a-f]{8})`)

func (q *Queue) qid() string {
	if q.ID == "" {
		q.ID = core.UUID()
	}
	return q.ID
}

func (q *Queue) newReceipt(m *Message) string {
	return "AQEB" + q.qid() + m.ID + fmt.Sprintf("%08x", m.Receives) + core.RandString(48, core.AlphaNum)
}

// handleErr: a handle issued by a queue that no longer exists is answered as a missing queue.
func (s *Service) handleErr(err error, receipt string) error {
	if err == nil {
		return nil
	}
	if e := core.AsError(err); e.Code == "ReceiptHandleIsInvalid" && strings.Contains(e.Msg, "not valid for this queue") {
		if g := receiptShape.FindStringSubmatch(receipt); g != nil {
			for _, q := range s.st.Queues {
				if q.ID == g[1] {
					return err
				}
			}
			return core.Errorf(400, "QueueDoesNotExist", "The specified queue does not exist.")
		}
	}
	return err
}

// shortHandleErr: inside a batch a malformed handle always gets the short wording.
func shortHandleErr(err error) error {
	if err == nil {
		return nil
	}
	if e := core.AsError(err); e.Code == "ReceiptHandleIsInvalid" && strings.HasPrefix(e.Msg, "The input receipt handle \"") {
		return core.Errorf(e.Status, e.Code, "The input receipt handle is invalid.")
	}
	return err
}

func badHandle(receipt string) error {
	if !strings.HasPrefix(receipt, "AQEB") && len(receipt) <= 1024 {
		return core.Errorf(404, "ReceiptHandleIsInvalid", "The input receipt handle is invalid.")
	}
	return core.Errorf(404, "ReceiptHandleIsInvalid", "The input receipt handle \"%s\" is not a valid receipt handle.", receipt)
}

// findReceipt reads a handle and finds its message. m is nil when the message is gone; stale is set when
// the message has been received again since the handle was issued.
func (q *Queue) findReceipt(receipt string) (m *Message, stale bool, err error) {
	g := receiptShape.FindStringSubmatch(receipt)
	if g == nil {
		return nil, false, badHandle(receipt)
	}
	if g[1] != q.qid() {
		return nil, false, core.Errorf(404, "ReceiptHandleIsInvalid", "The receipt handle \"%s\" is not valid for this queue.", receipt)
	}
	n, _ := strconv.ParseInt(g[3], 16, 64)
	for _, m := range q.Messages {
		if m.ID == g[2] {
			return m, int(n) != m.Receives || q.fifo() && !m.VisibleAt.After(time.Now()), nil
		}
	}
	return nil, false, nil
}

func expiredHandle(receipt string) error {
	return core.Errorf(400, "InvalidParameterValueException", "Value %s for parameter ReceiptHandle is invalid. Reason: The receipt handle has expired.", receipt)
}

func (q *Queue) deleteReceipt(j *core.Journal, receipt string) error {
	m, stale, err := q.findReceipt(receipt)
	if err != nil || m == nil {
		return err // a handle of a deleted message succeeds silently, as in SQS
	}
	if stale && q.fifo() {
		return expiredHandle(receipt)
	}
	q.Messages = slices.DeleteFunc(q.Messages, func(x *Message) bool { return x == m })
	j.Delete(q.mkey(m))
	return nil
}

type batchIDOutput struct {
	Successful []struct{ Id string } `query:"DeleteMessageBatchResultEntry,flat"`
	Failed     []batchError          `query:"BatchResultErrorEntry,flat"`
}

func (s *Service) deleteMessageBatch(c *core.Ctx, in *struct {
	QueueUrl string
	Entries  []struct {
		Id            string
		ReceiptHandle string
	} `query:"DeleteMessageBatchRequestEntry,flat"`
}) (any, error) {
	ids := make([]string, len(in.Entries))
	for i, e := range in.Entries {
		ids[i] = e.Id
	}
	if err := checkBatch(len(in.Entries), ids, "DeleteMessageBatch"); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	q, err := s.queue(c, in.QueueUrl)
	if err != nil {
		return nil, err
	}
	out := &batchIDOutput{Successful: []struct{ Id string }{}, Failed: []batchError{}}
	for _, e := range in.Entries {
		if err := q.deleteReceipt(s.j, e.ReceiptHandle); err != nil {
			err = shortHandleErr(s.handleErr(err, e.ReceiptHandle))
			out.Failed = append(out.Failed, entryError(e.Id, err))
			continue
		}
		out.Successful = append(out.Successful, struct{ Id string }{e.Id})
	}
	return out, nil
}

func (q *Queue) changeVisibility(j *core.Journal, receipt string, secs int) error {
	if secs < 0 || secs > 43200 {
		return core.Errorf(400, "InvalidParameterValueException", "Value %d for parameter VisibilityTimeout is invalid. Reason: VisibilityTimeout must be an integer between 0 and 43200.", secs)
	}
	m, stale, err := q.findReceipt(receipt)
	if err != nil {
		return err
	}
	if m == nil || m.Receives == 0 {
		return core.Errorf(400, "InvalidParameterValueException", "Value %s for parameter ReceiptHandle is invalid. Reason: Message does not exist or is not available for visibility timeout change.", receipt)
	}
	if stale && q.fifo() {
		return expiredHandle(receipt)
	}
	now := time.Now()
	if !m.ReceivedAt.IsZero() && now.Add(time.Duration(secs)*time.Second).After(m.ReceivedAt.Add(43200*time.Second)) {
		return core.Errorf(400, "InvalidParameterValueException", "Value %d for parameter VisibilityTimeout is invalid. Reason: Total VisibilityTimeout for the message is beyond the limit [43200 seconds].", secs)
	}
	m.VisibleAt = now.Add(time.Duration(secs) * time.Second)
	j.Put(q.mkey(m), m)
	if secs == 0 {
		q.signal()
	}
	return nil
}

func (s *Service) changeVisibility(c *core.Ctx, in *struct {
	QueueUrl          string
	ReceiptHandle     string
	VisibilityTimeout int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	q, err := s.queue(c, in.QueueUrl)
	if err != nil {
		return nil, err
	}
	return nil, s.handleErr(q.changeVisibility(s.j, in.ReceiptHandle, in.VisibilityTimeout), in.ReceiptHandle)
}

func (s *Service) changeVisibilityBatch(c *core.Ctx, in *struct {
	QueueUrl string
	Entries  []struct {
		Id                string
		ReceiptHandle     string
		VisibilityTimeout int
	} `query:"ChangeMessageVisibilityBatchRequestEntry,flat"`
}) (any, error) {
	ids := make([]string, len(in.Entries))
	for i, e := range in.Entries {
		ids[i] = e.Id
	}
	if err := checkBatch(len(in.Entries), ids, "ChangeMessageVisibilityBatch"); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	q, err := s.queue(c, in.QueueUrl)
	if err != nil {
		return nil, err
	}
	out := struct {
		Successful []struct{ Id string } `query:"ChangeMessageVisibilityBatchResultEntry,flat"`
		Failed     []batchError          `query:"BatchResultErrorEntry,flat"`
	}{Successful: []struct{ Id string }{}, Failed: []batchError{}}
	for _, e := range in.Entries {
		if err := q.changeVisibility(s.j, e.ReceiptHandle, e.VisibilityTimeout); err != nil {
			err = shortHandleErr(s.handleErr(err, e.ReceiptHandle))
			out.Failed = append(out.Failed, entryError(e.Id, err))
			continue
		}
		out.Successful = append(out.Successful, struct{ Id string }{e.Id})
	}
	return &out, nil
}

// ---- tags, DLQ sources, move tasks, permissions ----

func (s *Service) tagQueue(c *core.Ctx, in *struct {
	QueueUrl string
	Tags     map[string]string `query:"Tag,flat,key=Key,val=Value"`
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	q, err := s.queue(c, in.QueueUrl)
	if err != nil {
		return nil, err
	}
	if len(in.Tags) == 0 {
		return nil, core.Errorf(400, "MissingParameter", "The request must contain the parameter Tags.")
	}
	if err := checkTags(q, in.Tags); err != nil {
		return nil, err
	}
	if q.Tags == nil {
		q.Tags = map[string]string{}
	}
	for k, v := range in.Tags {
		q.Tags[k] = v
	}
	s.journal(q)
	return nil, nil
}

func (s *Service) untagQueue(c *core.Ctx, in *struct {
	QueueUrl string
	TagKeys  []string `query:"TagKey,flat"`
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	q, err := s.queue(c, in.QueueUrl)
	if err != nil {
		return nil, err
	}
	if len(in.TagKeys) == 0 {
		return nil, core.Errorf(400, "MissingParameter", "The request must contain the parameter TagKeys.")
	}
	for _, k := range in.TagKeys {
		if err := checkTagKey(k); err != nil {
			return nil, err
		}
	}
	for _, k := range in.TagKeys {
		delete(q.Tags, k)
	}
	s.journal(q)
	return nil, nil
}

func (s *Service) listQueueTags(c *core.Ctx, in *queueURLInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	q, err := s.queue(c, in.QueueUrl)
	if err != nil {
		return nil, err
	}
	return &struct {
		Tags map[string]string `json:",omitempty" query:"Tag,flat,key=Key,val=Value"`
	}{maps.Clone(q.Tags)}, nil
}

func (s *Service) listDLQSources(c *core.Ctx, in *struct {
	QueueUrl   string
	MaxResults *int
	NextToken  string
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	dlq, err := s.queue(c, in.QueueUrl)
	if err != nil {
		return nil, err
	}
	var urls []string
	for _, q := range s.st.Queues {
		var rp redrivePolicy
		if json.Unmarshal([]byte(q.Attrs["RedrivePolicy"]), &rp) == nil && rp.Target == dlq.arn() {
			urls = append(urls, q.url(c.Host))
		}
	}
	sort.Strings(urls)
	p, next, err := page(urls, in.MaxResults, in.NextToken)
	if err != nil {
		return nil, err
	}
	return &struct {
		QueueUrls []string `json:"queueUrls" query:"QueueUrl,flat"`
		NextToken string   `json:",omitempty"`
	}{p, next}, nil
}

// policy returns the queue policy and its statements; an unset policy is empty.
func (q *Queue) policy() (map[string]any, []any) {
	var p map[string]any
	if json.Unmarshal([]byte(q.Attrs["Policy"]), &p) != nil || p == nil {
		p = map[string]any{"Version": "2008-10-17", "Id": q.arn() + "/SQSDefaultPolicy"}
	}
	stmts, _ := p["Statement"].([]any)
	return p, stmts
}

func hasLabel(stmts []any, label string) bool {
	return slices.ContainsFunc(stmts, func(st any) bool { m, _ := st.(map[string]any); return m["Sid"] == label })
}

func (q *Queue) setPolicy(p map[string]any, stmts []any) {
	if len(stmts) == 0 {
		delete(q.Attrs, "Policy")
		return
	}
	p["Statement"] = stmts
	b, _ := json.Marshal(p)
	q.Attrs["Policy"] = string(b)
}

// addPermission adds one statement to the queue policy, named by its label.
func (s *Service) addPermission(c *core.Ctx, in *struct {
	QueueUrl      string
	Label         string
	AWSAccountIds []string `query:"AWSAccountId,flat"`
	Actions       []string `query:"ActionName,flat"`
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	q, err := s.queue(c, in.QueueUrl)
	if err != nil {
		return nil, err
	}
	if in.Label == "" || len(in.AWSAccountIds) == 0 || len(in.Actions) == 0 {
		return nil, core.Errorf(400, "MissingRequiredParameterException", "The request must contain the parameters Label, AWSAccountId and ActionName.")
	}
	p, stmts := q.policy()
	if hasLabel(stmts, in.Label) {
		return nil, core.Errorf(400, "InvalidParameterValueException", "Value %s for parameter Label is invalid. Reason: Already exists.", in.Label)
	}
	var who, what []string
	for _, a := range in.AWSAccountIds {
		who = append(who, core.GlobalARN("iam", q.Region, a, "root"))
	}
	for _, a := range in.Actions {
		if !permActions[a] {
			return nil, invalidParam("Value SQS:%s for parameter ActionName is invalid. Reason: Please refer to the appropriate WSDL for a list of valid actions.", a)
		}
		what = append(what, "SQS:"+a)
	}
	if len(what) > 7 {
		return nil, core.Errorf(403, "OverLimit", "%d Actions were found, maximum allowed is 7. ", len(what))
	}
	if len(stmts) >= 20 {
		return nil, core.Errorf(403, "OverLimit", "%d Statements were found, maximum allowed is 20. ", len(stmts)+1)
	}
	var principal, action any = who, what // one value reads back as a plain string
	if len(who) == 1 {
		principal = who[0]
	}
	if len(what) == 1 {
		action = what[0]
	}
	q.setPolicy(p, append(stmts, map[string]any{"Sid": in.Label, "Effect": "Allow", "Principal": map[string]any{"AWS": principal}, "Action": action, "Resource": q.arn()}))
	q.Modified = time.Now().UTC()
	s.journal(q)
	return nil, nil
}

var permActions = map[string]bool{"*": true, "SendMessage": true, "ReceiveMessage": true, "DeleteMessage": true, "ChangeMessageVisibility": true,
	"GetQueueAttributes": true, "GetQueueUrl": true, "ListDeadLetterSourceQueues": true, "PurgeQueue": true, "DeleteQueue": true,
	"SetQueueAttributes": true, "TagQueue": true, "UntagQueue": true, "ListQueueTags": true, "ListQueues": true, "CreateQueue": true,
	"AddPermission": true, "RemovePermission": true, "StartMessageMoveTask": true, "CancelMessageMoveTask": true, "ListMessageMoveTasks": true}

func (s *Service) removePermission(c *core.Ctx, in *struct{ QueueUrl, Label string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	q, err := s.queue(c, in.QueueUrl)
	if err != nil {
		return nil, err
	}
	p, stmts := q.policy()
	if !hasLabel(stmts, in.Label) {
		return nil, core.Errorf(400, "InvalidParameterValueException", "Value %s for parameter Label is invalid. Reason: can't find label on existing policy.", in.Label)
	}
	q.setPolicy(p, slices.DeleteFunc(stmts, func(st any) bool { m, _ := st.(map[string]any); return m["Sid"] == in.Label }))
	q.Modified = time.Now().UTC()
	s.journal(q)
	return nil, nil
}

// ---- helpers ----

func (q *Queue) wakeChan() chan struct{} {
	if q.wake == nil {
		q.wake = make(chan struct{})
	}
	return q.wake
}

// signal wakes long-polling receivers; lock held.
func (q *Queue) signal() {
	if q.wake != nil {
		close(q.wake)
		q.wake = nil
	}
}

func md5Hex(b []byte) string {
	h := md5.Sum(b)
	return hex.EncodeToString(h[:])
}

func sha256Hex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// attrsMD5 is SQS's MD5 over message attributes (sorted, length-prefixed).
func attrsMD5(attrs map[string]core.MessageAttribute) string {
	if len(attrs) == 0 {
		return ""
	}
	var buf []byte
	put := func(b []byte) {
		buf = binary.BigEndian.AppendUint32(buf, uint32(len(b)))
		buf = append(buf, b...)
	}
	for _, k := range core.SortedKeys(attrs) {
		a := attrs[k]
		put([]byte(k))
		put([]byte(a.DataType))
		if strings.HasPrefix(a.DataType, "Binary") {
			buf = append(buf, 2)
			put(a.BinaryValue)
		} else {
			buf = append(buf, 1)
			put([]byte(a.StringValue))
		}
	}
	return md5Hex(buf)
}

// ---- console + LocalStack peek endpoint ----

// TaggedResources lists queues (ARN → tags) for the tagging API and Resource Explorer.
func (s *Service) TaggedResources(account, region string) map[string]map[string]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]map[string]string{}
	for _, q := range s.st.Queues {
		if q.Account == account && q.Region == region {
			out[core.ARN("sqs", region, account, q.Name)] = maps.Clone(q.Tags)
		}
	}
	return out
}

// Resources lists queues for the console.
func (s *Service) Resources() []core.Table {
	s.mu.Lock()
	defer s.mu.Unlock()
	t := core.Table{Name: "Queues", Columns: []string{"Queue", "Region", "Account", "Visible", "In flight", "Delayed", "Type"}}
	for _, k := range core.SortedKeys(s.st.Queues) {
		q := s.st.Queues[k]
		a := q.attributes()
		t.Rows = append(t.Rows, []string{q.Name, q.Region, q.Account, a["ApproximateNumberOfMessages"],
			a["ApproximateNumberOfMessagesNotVisible"], a["ApproximateNumberOfMessagesDelayed"], map[bool]string{true: "FIFO", false: "Standard"}[q.fifo()]})
	}
	return []core.Table{t}
}

// Inspect returns a queue's attributes and tags.
func (s *Service) Inspect(table, id string) any {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, q := range s.st.Queues {
		if q.Name == id {
			return map[string]any{"name": q.Name, "account": q.Account, "region": q.Region, "attributes": q.attributes(), "tags": q.Tags}
		}
	}
	return nil
}

// PeekedMessage is a message as seen without receiving it.
type PeekedMessage struct {
	MessageId  string                           `json:"MessageId"`
	Body       string                           `json:"Body"`
	Attributes map[string]core.MessageAttribute `json:"MessageAttributes,omitempty"`
	Sent       time.Time                        `json:"SentTimestamp"`
	Receives   int                              `json:"ApproximateReceiveCount"`
	State      string                           `json:"State"` // visible | inflight | delayed
	GroupID    string                           `json:"MessageGroupId,omitempty"`
}

// Peek returns messages without changing them.
func (s *Service) Peek(account, region, name string) ([]PeekedMessage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	q := s.st.Queues[key(account, region, name)]
	if q == nil {
		return nil, errNoQueue()
	}
	now := time.Now()
	out := []PeekedMessage{}
	for _, m := range q.Messages {
		st := "visible"
		if m.VisibleAt.After(now) {
			st = map[bool]string{true: "inflight", false: "delayed"}[m.Receives > 0]
		}
		out = append(out, PeekedMessage{m.ID, m.Body, m.Attrs, m.Sent, m.Receives, st, m.GroupID})
	}
	return out, nil
}

// Create makes a queue from the console (".fifo" names become FIFO queues).
func (s *Service) Create(account, region, name string) error {
	_, err := s.createQueue(&core.Ctx{Account: account, Region: region}, &createQueueInput{QueueName: name})
	return err
}

// Send enqueues a message from the console.
func (s *Service) Send(account, region, name, body, groupID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	q := s.st.Queues[key(account, region, name)]
	if q == nil {
		return errNoQueue()
	}
	in := &sendInput{MessageBody: body, MessageGroupId: str(groupID)}
	if q.fifo() {
		if in.group() == "" {
			in.MessageGroupId = str("console")
		}
		in.MessageDeduplicationId = str(core.NewID())
	}
	_, err := s.send(q, in)
	return err
}

// Purge empties a queue from the console.
func (s *Service) Purge(account, region, name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	q := s.st.Queues[key(account, region, name)]
	if q == nil {
		return errNoQueue()
	}
	s.purge(q)
	return nil
}

// QueueRef identifies a queue for the console.
type QueueRef struct{ Account, Region, Name string }

// Queues lists all queues.
func (s *Service) Queues() []QueueRef {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []QueueRef
	for _, k := range core.SortedKeys(s.st.Queues) {
		q := s.st.Queues[k]
		out = append(out, QueueRef{q.Account, q.Region, q.Name})
	}
	return out
}

// peekHandler serves LocalStack's /_aws/sqs/messages?QueueUrl=… (JSON).
func (s *Service) peekHandler(w http.ResponseWriter, r *http.Request) {
	account, region, name := core.DefaultAccount, core.DefaultRegion, ""
	if qu := r.URL.Query().Get("QueueUrl"); qu != "" {
		u, err := url.Parse(qu)
		if err == nil {
			p := strings.Split(strings.Trim(u.Path, "/"), "/")
			name = p[len(p)-1]
			if len(p) >= 2 {
				account = p[len(p)-2]
			}
		}
		if rg := r.URL.Query().Get("Region"); rg != "" {
			region = rg
		}
	} else if p := strings.Split(strings.Trim(strings.TrimPrefix(r.URL.Path, "/_aws/sqs/messages"), "/"), "/"); len(p) == 3 {
		region, account, name = p[0], p[1], p[2]
	}
	if region == core.DefaultRegion { // find the queue in any region when not given
		s.mu.Lock()
		for _, q := range s.st.Queues {
			if q.Name == name && q.Account == account {
				region = q.Region
			}
		}
		s.mu.Unlock()
	}
	msgs, err := s.Peek(account, region, name)
	w.Header().Set("Content-Type", "application/json")
	if err != nil {
		w.WriteHeader(400)
		json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}
	json.NewEncoder(w).Encode(map[string]any{"messages": msgs})
}

// ResourcePolicy is the access policy of the queue with this ARN, for IAM enforcement. exists is false
// for a queue pogi does not have.
func (s *Service) ResourcePolicy(arn string) (doc string, exists bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	q := s.byARN(arn)
	if _, _, account, name, ok := core.ParseARN(arn); q == nil && ok {
		for _, o := range s.st.Queues { // the ARN names another region than the queue's
			if o.Account == account && o.Name == name {
				q = o
			}
		}
	}
	if q == nil {
		return "", false
	}
	return q.Attrs["Policy"], true
}

// attempt is the batch a FIFO ReceiveMessage returned under a ReceiveRequestAttemptId.
type attempt struct {
	At   time.Time
	Msgs []outMessage
	Recv map[string]int       // message id → its receive count then
	Vis  map[string]time.Time // message id → when it turns visible; a visibility change moves it
}

func (s *Service) remember(q *Queue, id string, msgs []outMessage) {
	if q.attempts == nil {
		q.attempts = map[string]attempt{}
	}
	a := attempt{At: time.Now(), Msgs: msgs, Recv: map[string]int{}, Vis: map[string]time.Time{}}
	for _, m := range q.Messages {
		for _, o := range msgs {
			if o.MessageId == m.ID {
				a.Recv[m.ID], a.Vis[m.ID] = m.Receives, m.VisibleAt
			}
		}
	}
	q.attempts[id] = a
}

// replay answers a FIFO retry under the same ReceiveRequestAttemptId within 5 minutes with the same batch, as
// long as none of its messages has changed since; the visibility timeout starts again. A retry after a message
// was deleted or had its visibility changed is refused, and hands out nothing.
func (s *Service) replay(q *Queue, in *receiveInput) ([]outMessage, error) {
	a, ok := q.attempts[in.ReceiveRequestAttemptId]
	if !ok || time.Since(a.At) > 5*time.Minute {
		return nil, nil
	}
	now := time.Now().UTC()
	vis := q.seconds("VisibilityTimeout")
	if in.VisibilityTimeout != nil {
		vis = time.Duration(*in.VisibilityTimeout) * time.Second
	}
	var live []*Message
	for _, o := range a.Msgs {
		found := false
		for _, m := range q.Messages {
			if m.ID == o.MessageId && m.Receives == a.Recv[m.ID] && m.Receipt == o.ReceiptHandle && m.VisibleAt.Equal(a.Vis[m.ID]) {
				live, found = append(live, m), true
			}
		}
		if !found {
			id := in.ReceiveRequestAttemptId
			delete(q.attempts, id)
			return nil, invalidParam("Value %s for parameter ReceiveRequestAttemptId is invalid. Reason: The receiveRequestAttemptId is not valid anymore since the receive call is not retryable.", id)
		}
	}
	for _, m := range live {
		m.VisibleAt = now.Add(vis)
		a.Vis[m.ID] = m.VisibleAt
		s.j.Put(q.mkey(m), m)
	}
	return a.Msgs, nil
}
