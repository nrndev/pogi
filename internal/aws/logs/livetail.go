package logs

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// StartLiveTail answers with an event stream: one sessionStart event, then a
// sessionUpdate every second, carrying the events put since the last one.
// RPC cannot send a stream, so ServeHTTP routes this call here (as Kinesis
// does for SubscribeToShard). A session ends after three hours, like AWS.
const (
	tailLimit    = 3 * time.Hour
	tailBeat     = time.Second
	tailMaxGroup = 10
	tailMaxList  = 100
	tailBuffer   = 1000 // lines held for a slow reader; more are dropped, as AWS samples
)

// tail is one open session, fed by add().
type tail struct {
	groups   map[*Group]bool
	names    []string
	prefixes []string
	match    matcher
	ch       chan tailLine
}

type tailLine struct {
	Stream  string `json:"logStreamName"`
	Group   string `json:"logGroupIdentifier"`
	Message string `json:"message"`
	T       int64  `json:"timestamp"`
	In      int64  `json:"ingestionTime"`
}

// feed offers new events to the open sessions; lock held.
func (s *Service) feed(g *Group, stream string, evs []event) {
	for t := range s.tails {
		if !t.groups[g] || (len(t.names) > 0 && !slices.Contains(t.names, stream)) {
			continue
		}
		if len(t.prefixes) > 0 && !slices.ContainsFunc(t.prefixes, func(p string) bool { return strings.HasPrefix(stream, p) }) {
			continue
		}
		for _, e := range evs {
			if t.match != nil && !t.match(e.M) {
				continue
			}
			select {
			case t.ch <- tailLine{stream, g.Account + ":" + g.Name, e.M, e.T, e.In}:
			default:
			}
		}
	}
}

type tailInput struct {
	LogGroupIdentifiers   []string
	LogStreamNames        []string
	LogStreamNamePrefixes []string
	LogEventFilterPattern string
}

func tooLong(field string, vals []string, max int) error {
	return invalidParam("1 validation error detected: Value '[%s]' at '%s' failed to satisfy constraint: Member must have length less than or equal to %d", strings.Join(vals, ", "), field, max)
}

// openTail checks the request and registers the session.
func (s *Service) openTail(c *core.Ctx, in *tailInput) (*tail, []string, error) {
	switch {
	case len(in.LogGroupIdentifiers) == 0:
		return nil, nil, invalidParam("1 validation error detected: Value '[]' at 'logGroupIdentifiers' failed to satisfy constraint: Member must have length greater than or equal to 1")
	case len(in.LogGroupIdentifiers) > tailMaxGroup:
		return nil, nil, tooLong("logGroupIdentifiers", in.LogGroupIdentifiers, tailMaxGroup)
	case len(in.LogStreamNames) > tailMaxList:
		return nil, nil, tooLong("logStreamNames", in.LogStreamNames, tailMaxList)
	case len(in.LogStreamNamePrefixes) > tailMaxList:
		return nil, nil, tooLong("logStreamNamePrefixes", in.LogStreamNamePrefixes, tailMaxList)
	}
	for _, p := range in.LogStreamNamePrefixes {
		if len(p) > 512 || p == "" || strings.ContainsAny(p, ":*") {
			return nil, nil, invalidParam("1 validation error detected: Value '[%s]' at 'logStreamNamePrefixes' failed to satisfy constraint: Member must satisfy constraint: [Member must have length less than or equal to 512, Member must have length greater than or equal to 1, Member must satisfy regular expression pattern: [^:*]*]", strings.Join(in.LogStreamNamePrefixes, ", "))
		}
	}
	if len(in.LogStreamNames) > 0 && len(in.LogStreamNamePrefixes) > 0 {
		return nil, nil, invalidParam("LogStreamNames provided with LogStreamPrefixes. LogStreamPrefixes is disabled if log stream names is provided.")
	}
	if len(in.LogGroupIdentifiers) > 1 {
		for _, f := range []struct {
			n    string
			used bool
		}{{"LogStreamNames", len(in.LogStreamNames) > 0}, {"LogStreamPrefixes", len(in.LogStreamNamePrefixes) > 0}} {
			if f.used {
				return nil, nil, invalidParam("%s provided with more than one LogGroupIdentifier. %s is disabled if more than one LogGroupIdentifier is provided.", f.n, f.n)
			}
		}
	}
	t := &tail{groups: map[*Group]bool{}, names: in.LogStreamNames, prefixes: in.LogStreamNamePrefixes, ch: make(chan tailLine, tailBuffer)}
	if in.LogEventFilterPattern != "" {
		m, err := compile(in.LogEventFilterPattern)
		if err != nil {
			return nil, nil, invalidParam("Invalid pattern: %v", err)
		}
		t.match = m
	}
	var arns []string
	for _, id := range in.LogGroupIdentifiers {
		g, err := s.group(c, "", id)
		if err != nil {
			return nil, nil, core.Errorf(400, "ResourceNotFoundException", "Provided LogGroup doesn't exist.")
		}
		if g.Class != "STANDARD" {
			return nil, nil, invalidParam("This operation is only supported on the Standard log class.")
		}
		t.groups[g] = true
		arns = append(arns, g.arn())
	}
	if s.tails == nil {
		s.tails = map[*tail]bool{}
	}
	s.tails[t] = true
	return t, arns, nil
}

func (s *Service) startLiveTail(w http.ResponseWriter, r *http.Request) {
	c := core.C(r)
	c.Op = "StartLiveTail"
	var in tailInput
	err := json.Unmarshal(core.Body(r), &in)
	if err != nil {
		err = core.Errorf(400, "SerializationException", "%v", err)
	}
	if err == nil {
		err = c.Intercept()
	}
	var t *tail
	var arns []string
	if err == nil {
		s.mu.Lock()
		t, arns, err = s.openTail(c, &in)
		s.mu.Unlock()
	}
	if err != nil {
		e := core.AsError(err)
		c.ErrCode = e.Code
		core.WriteJSONError(w, c, "1.1", e)
		return
	}
	defer func() {
		s.mu.Lock()
		delete(s.tails, t)
		s.mu.Unlock()
	}()
	h := w.Header()
	h.Set("Content-Type", "application/vnd.amazon.eventstream")
	h.Set("x-amzn-RequestId", c.RequestID)
	w.WriteHeader(http.StatusOK)
	flush, _ := w.(http.Flusher)
	write := func(kind string, ev any) bool {
		b, _ := json.Marshal(ev)
		if _, err := w.Write(core.EventFrame(kind, "application/json", b)); err != nil {
			return false
		}
		if flush != nil {
			flush.Flush()
		}
		return true
	}
	start := map[string]any{"requestId": c.RequestID, "sessionId": c.Account + ":" + core.UUID(), "logGroupIdentifiers": arns}
	if len(in.LogStreamNames) > 0 {
		start["logStreamNames"] = in.LogStreamNames
	}
	if len(in.LogStreamNamePrefixes) > 0 {
		start["logStreamNamePrefixes"] = in.LogStreamNamePrefixes
	}
	if in.LogEventFilterPattern != "" {
		start["logEventFilterPattern"] = in.LogEventFilterPattern
	}
	if !write("initial-response", struct{}{}) || !write("sessionStart", start) { // the SDKs read the initial response first
		return
	}
	end := time.NewTimer(tailLimit)
	defer end.Stop()
	tick := time.NewTicker(tailBeat)
	defer tick.Stop()
	for {
		select {
		case <-tick.C:
			lines := []tailLine{}
			for len(lines) < 500 {
				select {
				case l := <-t.ch:
					lines = append(lines, l)
					continue
				default:
				}
				break
			}
			if !write("sessionUpdate", map[string]any{"sessionMetadata": map[string]any{"sampled": false}, "sessionResults": lines}) {
				return
			}
		case <-end.C:
			w.Write(core.ExceptionFrame("sessionTimeoutException", []byte(`{"message":"Session timed out."}`)))
			return
		case <-r.Context().Done():
			return
		}
	}
}
