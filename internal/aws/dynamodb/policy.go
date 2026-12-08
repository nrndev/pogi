package dynamodb

import (
	"bytes"
	"encoding/json"
	"strings"

	"github.com/nrndev/pogi/internal/aws/iam"
	"github.com/nrndev/pogi/internal/core"
)

// Resource-based policies of tables and streams. IAM enforcement reads them through ResourcePolicy.

func errNoPolicy(format string, a ...any) error {
	return core.Errorf(400, "PolicyNotFoundException", "Resource-based policy not found for the provided ResourceArn: "+format, a...)
}

// policyHolder is the table or stream a policy belongs to.
type policyHolder struct {
	kind, name string // "table" or "stream", and the table's name
	policy     *string
	rev        *string
	save       func(s *Service)
}

// holder finds the table or stream a ResourceArn names; lock held. It words the bad ARNs as DynamoDB does.
func (s *Service) holder(c *core.Ctx, arn string) (*policyHolder, error) {
	const bad = "One or more parameter values were invalid: "
	if !strings.HasPrefix(arn, "arn:") {
		return nil, errVal(bad+"ARNs must start with 'arn:': %s", arn)
	}
	svc, region, account, res, ok := core.ParseARN(arn)
	switch {
	case !ok || svc != "dynamodb" || region != c.Region || account != c.Account:
		return nil, errVal(bad+"Invalid resource Arn: %s", arn)
	case !strings.HasPrefix(res, "table/"):
		return nil, errVal(bad+"Provided Arn is not a DynamoDB resource arn: %s", arn)
	}
	name, rest, _ := strings.Cut(strings.TrimPrefix(res, "table/"), "/")
	if rest != "" && !strings.HasPrefix(rest, "stream/") {
		return nil, errVal(bad+"Invalid resource arn provided, only table or stream is accepted. Provided resource arn: %s", arn)
	}
	t := s.st.Tables[tkey(account, region, name)]
	if t == nil {
		return nil, errNoTable(c.Op, name)
	}
	if rest == "" {
		return &policyHolder{"table", t.Name, &t.Policy, &t.PolicyRev, func(s *Service) { s.journalTable(t) }}, nil
	}
	st := s.st.Streams[arn]
	if st == nil {
		return nil, core.Errorf(400, "ResourceNotFoundException", "Requested resource not found: Stream: %s not found for Table: %s", strings.TrimPrefix(rest, "stream/"), t.Name)
	}
	return &policyHolder{"stream", t.Name, &st.Policy, &st.PolicyRev, func(s *Service) { s.j.Put("s/"+st.Arn, st) }}, nil
}

// checkRevision rejects an ExpectedRevisionId that does not match the policy now in place.
func (h *policyHolder) checkRevision(expected string) error {
	if expected == "" {
		return nil
	}
	switch {
	case *h.policy == "" && expected != "NO_POLICY":
		return errNoPolicy("Requested update for policy with revision id %s, but %s %s has no associated policy.", expected, h.kind, h.name)
	case *h.policy != "" && expected != *h.rev:
		return errNoPolicy("Requested update for policy with revision id %s, but the policy associated to target %s %s has revision id %s.", expected, h.kind, h.name, *h.rev)
	}
	return nil
}

func (s *Service) putResourcePolicy(c *core.Ctx, in *struct {
	ResourceArn, Policy, ExpectedRevisionId string
	ConfirmRemoveSelfResourceAccess         bool
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	h, err := s.holder(c, in.ResourceArn)
	if err != nil {
		return nil, err
	}
	if err := h.checkRevision(in.ExpectedRevisionId); err != nil {
		return nil, err
	}
	var doc bytes.Buffer
	if err := json.Compact(&doc, []byte(in.Policy)); err != nil {
		return nil, errVal("One or more parameter values were invalid: Invalid policy document: %v", err)
	}
	if err := iam.CheckResourcePolicy(doc.String()); err != nil {
		return nil, errVal("One or more parameter values were invalid: %v", err)
	}
	*h.policy, *h.rev = doc.String(), core.NewID()
	h.save(s)
	return map[string]any{"RevisionId": *h.rev}, nil
}

func (s *Service) getResourcePolicy(c *core.Ctx, in *struct{ ResourceArn string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	h, err := s.holder(c, in.ResourceArn)
	if err != nil {
		return nil, err
	}
	if *h.policy == "" {
		return nil, errNoPolicy("%s", in.ResourceArn)
	}
	return map[string]any{"Policy": *h.policy, "RevisionId": *h.rev}, nil
}

func (s *Service) deleteResourcePolicy(c *core.Ctx, in *struct{ ResourceArn, ExpectedRevisionId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	h, err := s.holder(c, in.ResourceArn)
	if err != nil {
		return nil, err
	}
	if err := h.checkRevision(in.ExpectedRevisionId); err != nil {
		return nil, err
	}
	if *h.policy == "" { // nothing to remove
		return map[string]any{}, nil
	}
	rev := *h.rev
	*h.policy, *h.rev = "", ""
	h.save(s)
	return map[string]any{"RevisionId": rev}, nil
}

// ResourcePolicy is the policy of the table (or of the table a stream or index ARN names), for IAM
// enforcement. exists is false for a table pogi does not have.
func (s *Service) ResourcePolicy(arn string) (doc string, exists bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, region, account, res, ok := core.ParseARN(arn)
	if !ok || !strings.HasPrefix(res, "table/") {
		return "", false
	}
	name, rest, _ := strings.Cut(strings.TrimPrefix(res, "table/"), "/")
	t := s.st.Tables[tkey(account, region, name)]
	if t == nil {
		return "", false
	}
	if strings.HasPrefix(rest, "stream/") {
		if st := s.st.Streams[arn]; st != nil {
			return st.Policy, true
		}
	}
	return t.Policy, true
}
