package cloudtrail

// CloudTrail Data (cloudtrail-data): PutAuditEvents delivers events to a channel.

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"

	"github.com/nrndev/pogi/internal/core"
)

var auditID = regexp.MustCompile(`^[-_A-Za-z0-9]+$`)

type auditEvent struct {
	ID                string  `json:"id"`
	EventData         string  `json:"eventData"`
	EventDataChecksum *string `json:"eventDataChecksum"`
}

// toString is the Java form AWS echoes in a validation message.
func (a auditEvent) toString() string {
	sum := "null"
	if a.EventDataChecksum != nil {
		sum = *a.EventDataChecksum
	}
	return fmt.Sprintf("AuditEvent(id=%s, eventData=%s, eventDataChecksum=%s)", a.ID, a.EventData, sum)
}

// putAuditEvents answers POST /PutAuditEvents: the channel ARN, then the
// constraints, then whether the channel exists, in AWS's order.
func (s *Service) putAuditEvents(w http.ResponseWriter, r *http.Request) {
	c := core.C(r)
	c.Op = "PutAuditEvents"
	out, err := s.audit(c, r)
	if err != nil {
		core.RESTJSONError(w, c, err)
		return
	}
	core.RESTJSON(w, c, http.StatusOK, out)
}

func (s *Service) audit(c *core.Ctx, r *http.Request) (any, error) {
	if err := c.Intercept(); err != nil {
		return nil, err
	}
	arn := r.URL.Query().Get("channelArn")
	if !channelARN.MatchString(arn) {
		return nil, invalid("InvalidChannelARN", "The specified channel ARN is not a valid channel ARN.")
	}
	var in struct {
		AuditEvents []auditEvent `json:"auditEvents"`
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, 8<<20))
	if json.Unmarshal(body, &in) != nil {
		return nil, core.Errorf(400, "SerializationException", "The request body is not valid JSON.")
	}
	var bad []string
	switch n := len(in.AuditEvents); {
	case n < 1:
		bad = append(bad, "Value '[]' at 'auditEvents' failed to satisfy constraint: Member must have length greater than or equal to 1")
	case n > 100:
		list := make([]string, n)
		for i, e := range in.AuditEvents {
			list[i] = e.toString()
		}
		bad = append(bad, "Value '["+strings.Join(list, ", ")+"]' at 'auditEvents' failed to satisfy constraint: Member must have length less than or equal to 100")
	}
	for i, e := range in.AuditEvents {
		if !auditID.MatchString(e.ID) {
			bad = append(bad, fmt.Sprintf("Value '%s' at 'auditEvents.%d.member.id' failed to satisfy constraint: Member must satisfy regular expression pattern: [-_A-Za-z0-9]+", e.ID, i+1))
		}
		if len(e.ID) > 128 {
			bad = append(bad, fmt.Sprintf("Value '%s' at 'auditEvents.%d.member.id' failed to satisfy constraint: Member must have length less than or equal to 128", e.ID, i+1))
		}
	}
	if len(bad) > 0 {
		noun := "error"
		if len(bad) > 1 {
			noun = "errors"
		}
		return nil, validation("%d validation %s detected: %s", len(bad), noun, strings.Join(bad, "; "))
	}
	if !strings.Contains(arn, ":"+c.Account+":") {
		return nil, core.Errorf(403, "AccessDeniedException", "User: %s is not authorized to perform: cloudtrail-data:PutAuditEvents on resource: %s", c.Principal, arn)
	}
	s.mu.Lock()
	_, ok := s.st.Channels[arn]
	s.mu.Unlock()
	if !ok {
		return nil, invalid("ChannelNotFound", "The channel %s could not be found.", arn)
	}
	// pogi keeps no audit events beyond the receipt.
	ok1 := make([]map[string]string, len(in.AuditEvents))
	for i, e := range in.AuditEvents {
		ok1[i] = map[string]string{"id": e.ID, "eventID": core.UUID()}
	}
	return map[string]any{"successful": ok1, "failed": []any{}}, nil
}
