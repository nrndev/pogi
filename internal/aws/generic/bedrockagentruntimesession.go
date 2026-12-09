package generic

import (
	"encoding/base64"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Bedrock Agents runtime sessions: a session holds invocations, an invocation holds steps. The engine
// stores the session itself (and its tags); this file keeps the invocations and steps, and the
// session's life cycle: ACTIVE, then ENDED by EndSession, and only an ended session can be deleted.

const (
	rtInvocation = "RtInvocation"
	rtStep       = "RtInvocationStep"
)

// rtMu makes a check followed by a write one step, so that two racing calls have one winner.
var rtMu sync.Mutex

func rtUUID() string {
	return randHex(8) + "-" + randHex(4) + "-" + randHex(4) + "-" + randHex(4) + "-" + randHex(12)
}

// rtSessionID is the session id of a sessionIdentifier, which is an id or a session ARN.
func rtSessionID(v string) string {
	if i := strings.LastIndex(v, "session/"); i >= 0 {
		return v[i+len("session/"):]
	}
	return v
}

func rtSession(c *Call) (*Resource, error) {
	id := rtSessionID(str(c.In["sessionIdentifier"]))
	if r := c.Get("Session", id); r != nil {
		r.ID = id
		if r.Data == nil {
			r.Data = map[string]any{}
		}
		return r, nil
	}
	return nil, c.NotFound("Session with ID %s not found", id)
}

// rtActive is the session of a call that writes to it, which an ended session refuses.
func rtActive(c *Call) (*Resource, error) {
	s, err := rtSession(c)
	if err == nil && str(s.Data["sessionStatus"]) == "ENDED" {
		return nil, c.Exists("Session with id %s is in a terminal state and cannot be updated anymore.", s.ID)
	}
	return s, err
}

func rtInvocationOf(c *Call, sid, id string) (*Resource, error) {
	if r := c.Get(rtInvocation, sid, id); r != nil {
		return r, nil
	}
	return nil, c.NotFound("Invocation with ID %s not found", id)
}

func rtStepSummary(r *Resource, withPayload bool) map[string]any {
	out := map[string]any{"invocationId": r.Data["invocationId"], "invocationStepId": r.ID, "invocationStepTime": wireTime(str(r.Data["invocationStepTime"])), "sessionId": r.Data["sessionId"]}
	if withPayload {
		out["payload"] = r.Data["payload"]
	}
	return out
}

// rtPage cuts a list at maxResults. The token holds the offset of the next page and the session it was
// issued for, so a token that was never issued here, or came from another session, is refused.
func rtPage(c *Call, scope string, n int) (from, to int, next string, err error) {
	if tok := str(c.In["nextToken"]); tok != "" {
		b, _ := base64.RawURLEncoding.DecodeString(tok)
		off, sc, ok := strings.Cut(string(b), ":")
		if from, err = strconv.Atoi(off); !ok || err != nil || from < 0 || sc != scope {
			return 0, 0, "", c.Invalid("Next token for pagination is invalid")
		}
	}
	from = min(from, n)
	to = n
	// AWS hands out a token whenever the page is full, even when nothing follows
	if m := int(aiNum(c.In["maxResults"])); m > 0 && from+m <= n {
		to = from + m
		next = base64.RawURLEncoding.EncodeToString([]byte(strconv.Itoa(to) + ":" + scope))
	}
	return from, to, next, nil
}

// wireTime is a timestamp that is already in its wire form: the JSON writer leaves it as it is
// (it would cut a time of the RFC 3339 string type to milliseconds).
type wireTime string

func rtTimeString(v any) wireTime {
	if f, ok := v.(float64); ok { // an SDK sends epoch seconds
		return wireTime(time.Unix(0, int64(f*1e9)).UTC().Format(time.RFC3339Nano))
	}
	return wireTime(str(v))
}

func init() {
	badTokenText["bedrock-agent-runtime"] = "Next token for pagination is invalid"
	Override("bedrock-agent-runtime", "GetSession", func(c *Call) (map[string]any, error) {
		if _, err := rtSession(c); err != nil {
			return nil, err
		}
		return c.Default()
	})
	Override("bedrock-agent-runtime", "UpdateSession", func(c *Call) (map[string]any, error) {
		s, err := rtSession(c)
		if err != nil {
			return nil, err
		}
		if str(s.Data["sessionStatus"]) == "ENDED" {
			return nil, c.Exists("Session with id %s is in a terminal state and cannot be updated anymore.", s.ID)
		}
		return c.Default()
	})
	Override("bedrock-agent-runtime", "EndSession", func(c *Call) (map[string]any, error) {
		rtMu.Lock()
		defer rtMu.Unlock()
		s, err := rtSession(c)
		if err != nil {
			return nil, err
		}
		if str(s.Data["sessionStatus"]) == "ENDED" {
			return nil, c.Exists("Cannot end a terminated session")
		}
		s.Data["sessionStatus"], s.Updated = "ENDED", c.now()
		c.Put(s)
		return c.Fill(s), nil
	})
	Override("bedrock-agent-runtime", "DeleteSession", func(c *Call) (map[string]any, error) {
		s, err := rtSession(c)
		if err != nil {
			return nil, err
		}
		if str(s.Data["sessionStatus"]) != "ENDED" {
			return nil, c.Exists("Cannot delete session in ACTIVE state")
		}
		for _, t := range []string{rtInvocation, rtStep} {
			for _, r := range c.List(t) {
				if r.Data["sessionId"] == s.ID {
					c.Svc.Delete(c.Account, c.Region, t, r.Key)
				}
			}
		}
		return c.Default()
	})
	// the tag calls of a session that is gone say so in their own words
	for _, op := range []string{"TagResource", "UntagResource", "ListTagsForResource"} {
		Override("bedrock-agent-runtime", op, func(c *Call) (map[string]any, error) {
			if c.Get("Session", rtSessionID(str(c.In["resourceArn"]))) == nil {
				return nil, c.NotFound("Session resource not found.")
			}
			out, err := c.Default()
			if err == nil && c.Op == "ListTagsForResource" && out["tags"] == nil {
				out = map[string]any{"tags": map[string]any{}}
			}
			return out, err
		})
	}

	Override("bedrock-agent-runtime", "CreateInvocation", func(c *Call) (map[string]any, error) {
		rtMu.Lock()
		defer rtMu.Unlock()
		s, err := rtActive(c)
		if err != nil {
			return nil, err
		}
		id := str(c.In["invocationId"])
		if id == "" {
			id = rtUUID()
		}
		if c.Get(rtInvocation, s.ID, id) != nil {
			return nil, c.Exists("Invocation with ID %s already exists", id)
		}
		now := c.now()
		c.Put(&Resource{Type: rtInvocation, Key: s.ID + "/" + id, ID: id, Account: c.Account, Region: c.Region, Created: now, Updated: now,
			Data: map[string]any{"sessionId": s.ID, "description": c.In["description"], "createdAt": now.Format(timeFmt)}})
		return map[string]any{"invocationId": id}, nil
	})
	Override("bedrock-agent-runtime", "ListInvocations", func(c *Call) (map[string]any, error) {
		s, err := rtSession(c)
		if err != nil {
			return nil, err
		}
		var all []*Resource
		for _, r := range c.List(rtInvocation) {
			if r.Data["sessionId"] == s.ID {
				all = append(all, r)
			}
		}
		sort.SliceStable(all, func(i, j int) bool { return all[i].Created.After(all[j].Created) })
		from, to, next, err := rtPage(c, s.ID, len(all))
		if err != nil {
			return nil, err
		}
		sums := []any{}
		for _, r := range all[from:to] {
			sums = append(sums, map[string]any{"createdAt": r.Data["createdAt"], "invocationId": r.ID, "sessionId": s.ID})
		}
		out := map[string]any{"invocationSummaries": sums}
		if next != "" {
			out["nextToken"] = next
		}
		return out, nil
	})
	Override("bedrock-agent-runtime", "PutInvocationStep", func(c *Call) (map[string]any, error) {
		rtMu.Lock()
		defer rtMu.Unlock()
		s, err := rtActive(c)
		if err != nil {
			return nil, err
		}
		inv := str(c.In["invocationIdentifier"])
		if _, err := rtInvocationOf(c, s.ID, inv); err != nil {
			return nil, err
		}
		id := str(c.In["invocationStepId"])
		if id == "" {
			id = rtUUID()
		}
		if c.Get(rtStep, s.ID, inv, id) != nil {
			return nil, c.Exists("Combination of Invocation with ID %s and Invcoation Step with ID %s already exists", inv, id)
		}
		now := c.now()
		c.Put(&Resource{Type: rtStep, Key: s.ID + "/" + inv + "/" + id, ID: id, Account: c.Account, Region: c.Region, Created: now, Updated: now,
			Data: map[string]any{"sessionId": s.ID, "invocationId": inv, "invocationStepTime": string(rtTimeString(c.In["invocationStepTime"])), "payload": c.In["payload"]}})
		return map[string]any{"invocationStepId": id}, nil
	})
	Override("bedrock-agent-runtime", "GetInvocationStep", func(c *Call) (map[string]any, error) {
		s, err := rtSession(c)
		if err != nil {
			return nil, err
		}
		inv, id := str(c.In["invocationIdentifier"]), str(c.In["invocationStepId"])
		r := c.Get(rtStep, s.ID, inv, id)
		if r == nil {
			return nil, c.NotFound("Combination of Invocation with ID %s and Invcoation Step with ID %s not found", inv, id)
		}
		return map[string]any{"invocationStep": rtStepSummary(r, true)}, nil
	})
	Override("bedrock-agent-runtime", "ListInvocationSteps", func(c *Call) (map[string]any, error) {
		s, err := rtSession(c)
		if err != nil {
			return nil, err
		}
		inv := str(c.In["invocationIdentifier"])
		if inv != "" {
			if _, err := rtInvocationOf(c, s.ID, inv); err != nil {
				return nil, err
			}
		}
		var all []*Resource
		for _, r := range c.List(rtStep) {
			if r.Data["sessionId"] == s.ID && (inv == "" || r.Data["invocationId"] == inv) {
				all = append(all, r)
			}
		}
		sort.SliceStable(all, func(i, j int) bool {
			return str(all[i].Data["invocationStepTime"]) > str(all[j].Data["invocationStepTime"])
		})
		from, to, next, err := rtPage(c, s.ID, len(all))
		if err != nil {
			return nil, err
		}
		sums := []any{}
		for _, r := range all[from:to] {
			sums = append(sums, rtStepSummary(r, false))
		}
		out := map[string]any{"invocationStepSummaries": sums}
		if next != "" {
			out["nextToken"] = next
		}
		return out, nil
	})
}
