package kinesis

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// SubscribeToShard (enhanced fan-out): one long response of event-stream
// frames. Each SubscribeToShardEvent carries the records after the last one
// sent. Like AWS, the subscription ends after five minutes, or when a closed
// shard has been read to its end (that last event names the child shards).
const (
	subscriptionLimit = 5 * time.Minute
	heartbeat         = 5 * time.Second
	eventRecords      = 1000
)

// pollEvery is how often a subscription looks for new records.
// ponytail: polling; a notify channel per shard if the delay matters.
var pollEvery = 100 * time.Millisecond

type subscribeInput struct {
	ConsumerARN      string
	ShardId          string
	DryRun           bool
	StartingPosition struct {
		Type           string
		SequenceNumber string
		Timestamp      *float64
	}
}

// sub is one open subscription; a second one for the same consumer and
// shard ends both (AWS allows one), each with a ResourceInUseException event.
type sub struct {
	conflict chan struct{}
	once     sync.Once
}

func (b *sub) stop() { b.once.Do(func() { close(b.conflict) }) }

// join registers a subscription and returns it; lock held.
func (s *Service) join(key string) *sub {
	if s.subs == nil {
		s.subs = map[string][]*sub{}
	}
	me := &sub{conflict: make(chan struct{})}
	if others := s.subs[key]; len(others) > 0 {
		for _, o := range others {
			o.stop()
		}
		me.stop()
	}
	s.subs[key] = append(s.subs[key], me)
	return me
}

func (s *Service) leave(key string, me *sub) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.subs[key] = slices.DeleteFunc(s.subs[key], func(o *sub) bool { return o == me })
}

// subscribe checks the request like any operation (errors are plain JSON),
// then keeps the response open and writes events.
func (s *Service) subscribe(w http.ResponseWriter, r *http.Request) {
	c := core.C(r)
	c.Op = "SubscribeToShard"
	var in subscribeInput
	var it iterator
	err := json.Unmarshal(core.Body(r), &in)
	if err != nil {
		err = core.Errorf(400, "SerializationException", "%v", err)
	}
	if err == nil {
		err = c.Intercept()
	}
	var me *sub
	var key string
	var shardName, streamName string
	if err == nil {
		s.mu.Lock()
		err = s.begin(c, &in, &it)
		if err == nil && in.DryRun {
			err = dryRun(c)
		}
		if err == nil {
			key = in.ConsumerARN + "|" + in.ShardId
			me = s.join(key)
			_, _, acct, res, _ := core.ParseARN(in.ConsumerARN)
			streamName, _, _ = strings.Cut(strings.TrimPrefix(res, "stream/"), "/consumer/")
			shardName = fmt.Sprintf("%s:%s:%s:%s", acct, streamName, in.ShardId, consumerName(in.ConsumerARN))
		}
		s.mu.Unlock()
	}
	if err != nil {
		e := core.AsError(err)
		c.ErrCode = e.Code
		core.WriteJSONError(w, c, "1.1", e)
		return
	}
	h := w.Header()
	h.Set("Content-Type", "application/vnd.amazon.eventstream")
	h.Set("x-amzn-RequestId", c.RequestID)
	w.WriteHeader(http.StatusOK)
	flush, _ := w.(http.Flusher)
	write := func(kind string, ev any) bool {
		b, _ := json.Marshal(ev)
		if _, err := w.Write(core.EventFrame(kind, "application/x-amz-json-1.1", b)); err != nil {
			return false
		}
		if flush != nil {
			flush.Flush()
		}
		return true
	}
	defer s.leave(key, me)
	fail := func(code, msg string) {
		b, _ := json.Marshal(map[string]string{"message": msg})
		w.Write(core.ExceptionFrame(strings.ToLower(code[:1])+code[1:], b))
		if flush != nil {
			flush.Flush()
		}
	}
	if !write("initial-response", struct{}{}) { // the SDK reads this first; it also flushes the headers
		return
	}
	send := func(ev map[string]any) bool { return write("SubscribeToShardEvent", ev) }

	end := time.Now().Add(subscriptionLimit)
	last := time.Time{} // the last event sent; zero sends one at once
	tick := time.NewTicker(pollEvery)
	defer tick.Stop()
	for first := true; ; first = false {
		if !first {
			select {
			case <-tick.C:
			case <-me.conflict:
				fail("ResourceInUseException", "Another active subscription exists for this consumer: "+shardName)
				return
			case <-r.Context().Done():
				return
			}
		} else {
			select {
			case <-me.conflict:
				fail("ResourceInUseException", "Another active subscription exists for this consumer: "+shardName)
				return
			default:
			}
		}
		s.mu.Lock()
		st, sh, err := s.shardOf(c, &in)
		if err != nil { // the stream or shard was deleted
			s.mu.Unlock()
			e := core.AsError(err)
			fail(e.Code, e.Msg)
			return
		}
		st.trim(sh)
		unread := sh.after(it)
		batch := unread[:min(eventRecords, len(unread))]
		finished := len(batch) == len(unread) && sh.EndSeq != ""
		var children []map[string]any
		if finished {
			children = st.children(sh)
		}
		s.mu.Unlock()
		if len(batch) == 0 && !finished && time.Since(last) < heartbeat {
			if time.Now().After(end) {
				return
			}
			continue
		}
		recs := []outRecord{}
		for _, rec := range batch {
			recs = append(recs, outRecord{rec.Seq, core.Unix(rec.At), rec.Data, rec.Key, ""})
		}
		behind := 0
		if n := len(unread) - len(batch); n > 0 {
			behind = int(time.Since(unread[len(batch)].At).Milliseconds())
		}
		if len(batch) > 0 {
			it.After, it.At = batch[len(batch)-1].Seq, false
		}
		cont := it.After
		if cont == "" {
			cont = sh.StartSeq
		}
		ev := map[string]any{"Records": recs, "ContinuationSequenceNumber": cont, "MillisBehindLatest": behind}
		if finished { // a closed shard's end has nowhere to continue
			delete(ev, "ContinuationSequenceNumber")
			ev["ChildShards"] = children
		}
		if !send(ev) || finished {
			return
		}
		last = time.Now()
		if time.Now().After(end) {
			return
		}
	}
}

// shardOf finds the stream and shard of a subscription; lock held.
func (s *Service) shardOf(c *core.Ctx, in *subscribeInput) (*Stream, *Shard, error) {
	st, _, err := s.consumer(c, "", "", in.ConsumerARN)
	if err != nil {
		if e := core.AsError(err); strings.HasPrefix(e.Msg, "Consumer ") { // SubscribeToShard names the creation timestamp
			name, ts := consumerName(in.ConsumerARN), in.ConsumerARN[strings.LastIndex(in.ConsumerARN, ":")+1:]
			e.Msg = strings.Replace(e.Msg, "Consumer "+name+" under", "Consumer "+name+" with creation timestamp "+ts+" under", 1)
		}
		return nil, nil, err
	}
	sh, err := st.shard(in.ShardId)
	if err != nil { // SubscribeToShard words this one differently from the other calls
		return nil, nil, core.Errorf(400, "ResourceNotFoundException", "Shard %s in stream %s under account %s does not exist", in.ShardId, st.Name, st.Account)
	}
	return st, sh, nil
}

// begin checks a subscription and sets its starting position; lock held.
func (s *Service) begin(c *core.Ctx, in *subscribeInput, it *iterator) error {
	if in.ConsumerARN == "" || in.ShardId == "" || in.StartingPosition.Type == "" {
		return validation("ConsumerARN, ShardId and StartingPosition are required.")
	}
	if n := in.StartingPosition.SequenceNumber; n != "" && !seqRe.MatchString(n) {
		return validation("1 validation error detected: Value '%s' at 'startingPosition.sequenceNumber' failed to satisfy constraint: Member must satisfy regular expression pattern: %s", n, seqRe)
	}
	st, sh, err := s.shardOf(c, in)
	if err != nil {
		return err
	}
	p := in.StartingPosition
	*it, err = st.position(sh, p.Type, p.SequenceNumber, p.Timestamp)
	return err
}
