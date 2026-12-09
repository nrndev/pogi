package sqs

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// MoveTask is one StartMessageMoveTask. It runs in the background at the pace of MaxNumberOfMessagesPerSecond
// (a small batch is done at once). Tasks live in memory only.
type MoveTask struct {
	Handle, Source, Destination string
	Status, FailureReason       string
	Rate                        int
	ToMove, Moved               int
	Started                     time.Time
	Finished                    time.Time
	duration                    time.Duration
}

const (
	moveDefaultRate = 500
	arnFormat       = "You must use this format to specify the %s: arn:<partition>:<service>:<region>:<account-id>:<resource-id>"
)

func (t *MoveTask) active() bool { return t.Status == "RUNNING" }

// arnQueue is the queue an ARN names. ok is false when the text is not an ARN at all; q is nil
// when it is an ARN of a queue that is not here (another region, another account, no such queue).
func (s *Service) arnQueue(c *core.Ctx, arn string) (q *Queue, ok bool) {
	p := strings.Split(arn, ":")
	if len(p) != 6 || p[0] != "arn" || p[5] == "" {
		return nil, false
	}
	if p[2] != "sqs" || p[3] != c.Region {
		return nil, true
	}
	return s.st.Queues[key(p[4], p[3], p[5])], true
}

func (s *Service) isDLQ(dlq *Queue) bool {
	for _, q := range s.st.Queues {
		var rp redrivePolicy
		if json.Unmarshal([]byte(q.Attrs["RedrivePolicy"]), &rp) == nil && rp.Target == dlq.arn() {
			return true
		}
	}
	return false
}

func notFound(param string) error {
	return core.Errorf(404, "ResourceNotFoundException", "The resource that you specified for the %s parameter doesn't exist.", param)
}

func (s *Service) startMoveTask(c *core.Ctx, in *struct {
	SourceArn                    string
	DestinationArn               string
	MaxNumberOfMessagesPerSecond *int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	src, ok := s.arnQueue(c, in.SourceArn)
	if !ok {
		return nil, core.Errorf(400, "InvalidParameterValueException", arnFormat, "SourceArn")
	}
	var dst *Queue
	if in.DestinationArn != "" {
		if dst, ok = s.arnQueue(c, in.DestinationArn); !ok {
			return nil, core.Errorf(400, "InvalidParameterValueException", arnFormat, "DestinationArn")
		}
	}
	if src == nil {
		return nil, notFound("SourceArn")
	}
	if in.DestinationArn != "" && dst == nil {
		return nil, notFound("DestinationArn")
	}
	if !s.isDLQ(src) {
		return nil, core.Errorf(400, "InvalidParameterValueException", "Source queue must be configured as a Dead Letter Queue.")
	}
	if dst != nil && dst == src {
		return nil, core.Errorf(400, "InvalidParameterValueException", "Source queue arn and destination queue arn cannot be the same.")
	}
	if dst != nil && dst.fifo() != src.fifo() {
		return nil, core.Errorf(400, "InvalidParameterValueException", "The source queue and destination queue must be of the same queue type.")
	}
	rate := moveDefaultRate
	if r := in.MaxNumberOfMessagesPerSecond; r != nil {
		if *r < 1 || *r > 500 {
			return nil, core.Errorf(400, "InvalidParameterValueException", "Value for parameter MaxNumberOfMessagesPerSecond is invalid. Reason: You must enter a number that's between 1 and 500.")
		}
		rate = *r
	}
	for _, t := range s.tasks {
		if t.Source == in.SourceArn && t.active() {
			return nil, core.Errorf(400, "InvalidParameterValueException", "There is already a task running. Only one active task is allowed for a source queue arn at a given time.")
		}
	}
	now := time.Now()
	n := len(src.Messages) // messages in flight count: the task waits for them to come back
	t := &MoveTask{Handle: core.RandString(64, core.AlphaNum), Source: in.SourceArn, Destination: in.DestinationArn, Status: "RUNNING", Rate: rate, ToMove: n, Started: now,
		duration: time.Duration(n) * time.Second / time.Duration(rate)}
	s.tasks = append(s.tasks, t)
	if s.step(t) {
		time.AfterFunc(100*time.Millisecond, func() { s.tick(t) })
	}
	return map[string]string{"TaskHandle": t.Handle}, nil
}

// tick runs one step of a task from its timer and schedules the next.
func (s *Service) tick(t *MoveTask) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.step(t) {
		time.AfterFunc(100*time.Millisecond, func() { s.tick(t) })
	}
}

// step moves the share of messages the task's pace allows and ends the task when it is done. It reports
// whether the task is still active; lock held.
func (s *Service) step(t *MoveTask) bool {
	if !t.active() || !s.hasTask(t) {
		return false
	}
	now := time.Now()
	fail := func(reason string) bool {
		t.Status, t.FailureReason, t.Finished = "FAILED", reason, now
		return false
	}
	src, _ := s.arnQueue(&core.Ctx{Region: regionOf(t.Source)}, t.Source)
	switch {
	case src == nil:
		return fail("SourceQueueDeleted")
	case t.Destination == "" && now.Sub(t.Started) >= time.Second && s.noSource(src):
		return fail("CouldNotDetermineMessageSource")
	case t.Destination == "" && s.noSource(src):
		return true // SQS takes a while to find out it cannot tell where a message came from
	}
	want := t.ToMove
	if el := now.Sub(t.Started); el < t.duration {
		want = t.ToMove * int(el) / int(t.duration)
	}
	if err := s.moveSome(t, src, want-t.Moved); err != nil {
		return fail(err.Error())
	}
	if t.Moved >= t.ToMove && now.Sub(t.Started) >= t.duration {
		t.Status, t.Finished = "COMPLETED", now
		return false
	}
	return true
}

func regionOf(arn string) string { return strings.Split(arn, ":")[3] }

func (s *Service) hasTask(t *MoveTask) bool {
	for _, x := range s.tasks {
		if x == t {
			return true
		}
	}
	return false
}

// noSource reports whether a waiting message has no queue it came from (it was sent to the DLQ directly).
func (s *Service) noSource(src *Queue) bool {
	for _, m := range src.Messages {
		if m.Source == "" && !m.VisibleAt.After(time.Now()) {
			return true
		}
	}
	return false
}

// moveSome sends up to n waiting messages of src on as new messages, to the task's destination or to the
// queue each came from; lock held.
func (s *Service) moveSome(t *MoveTask, src *Queue, n int) error {
	now := time.Now()
	for _, m := range append([]*Message(nil), src.Messages...) {
		if n <= 0 {
			break
		}
		if m.VisibleAt.After(now) {
			continue
		}
		dest := t.Destination
		if dest == "" {
			dest = m.Source
		}
		dq := s.byARN(dest)
		if dq == nil {
			return core.Errorf(400, "ResourceNotFoundException", "The destination queue %s does not exist.", dest)
		}
		in := &sendInput{MessageBody: m.Body, MessageGroupId: str(m.GroupID), trace: m.Trace, sender: m.Sender}
		if len(m.Attrs) > 0 {
			in.MessageAttributes = map[string]msgAttr{}
			for k, v := range m.Attrs {
				in.MessageAttributes[k] = msgAttr{DataType: v.DataType, StringValue: v.StringValue, BinaryValue: v.BinaryValue}
			}
		}
		if dq.fifo() {
			in.MessageDeduplicationId = str(core.NewID())
		}
		if _, err := s.send(dq, in); err != nil {
			return err
		}
		src.Messages = deleteMsg(src.Messages, m)
		s.j.Delete(src.mkey(m))
		t.Moved++
		n--
	}
	return nil
}

func deleteMsg(l []*Message, m *Message) []*Message {
	for i, x := range l {
		if x == m {
			return append(l[:i], l[i+1:]...)
		}
	}
	return l
}

type moveTaskOut struct {
	TaskHandle                        string
	Status                            string
	SourceArn                         string
	DestinationArn                    string `json:",omitempty"`
	MaxNumberOfMessagesPerSecond      int    `json:",omitempty"`
	ApproximateNumberOfMessagesMoved  int64
	ApproximateNumberOfMessagesToMove *int64 `json:",omitempty"`
	FailureReason                     string `json:",omitempty"`
	StartedTimestamp                  int64
}

func (s *Service) listMoveTasks(c *core.Ctx, in *struct {
	SourceArn  string
	MaxResults *int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.arnQueue(c, in.SourceArn); !ok {
		return nil, core.Errorf(400, "InvalidParameterValueException", arnFormat, "SourceArn")
	}
	if q, _ := s.arnQueue(c, in.SourceArn); q == nil {
		return nil, notFound("SourceArn")
	}
	limit := 1 // SQS lists one task unless asked for more
	if in.MaxResults != nil {
		if *in.MaxResults < 1 || *in.MaxResults > 10 {
			return nil, core.Errorf(400, "InvalidParameterValueException", "Value for parameter MaxResults is invalid. Reason: You must enter a number that's between 1 and 10.")
		}
		limit = *in.MaxResults
	}
	out := []moveTaskOut{}
	for i := len(s.tasks) - 1; i >= 0 && len(out) < limit; i-- { // newest first
		t := s.tasks[i]
		if t.Source == in.SourceArn {
			toMove := int64(t.ToMove)
			p := &toMove
			if t.Status == "RUNNING" && time.Since(t.Started) < 2*time.Second {
				p = nil // SQS reports the count a little after a task starts
			}
			out = append(out, moveTaskOut{t.Handle, t.Status, t.Source, t.Destination, t.Rate, int64(t.Moved), p, t.FailureReason, t.Started.UnixMilli()})
		}
	}
	if len(out) == 0 {
		return struct{}{}, nil
	}
	return map[string]any{"Results": out}, nil
}

func (s *Service) cancelMoveTask(c *core.Ctx, in *struct{ TaskHandle string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, t := range s.tasks {
		if t.Handle == in.TaskHandle {
			if t.Status != "RUNNING" {
				return nil, core.Errorf(400, "InvalidParameterValueException", "Only active tasks can be cancelled.")
			}
			t.Status, t.Finished = "CANCELLED", time.Now()
			return map[string]int64{"ApproximateNumberOfMessagesMoved": int64(t.Moved)}, nil
		}
	}
	// A handle in the shape the console hands out (base64 JSON with a taskId) names a task that is gone.
	if raw, err := base64.StdEncoding.DecodeString(in.TaskHandle); err == nil {
		var h struct{ TaskId string }
		if json.Unmarshal(raw, &h) == nil && h.TaskId != "" {
			return nil, core.Errorf(400, "ResourceNotFoundException", "Task does not exist.")
		}
	}
	return nil, core.Errorf(400, "InvalidParameterValueException", "Value for parameter TaskHandle is invalid.")
}
