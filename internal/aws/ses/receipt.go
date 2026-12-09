package ses

import (
	"encoding/json"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// Receipt rule sets, rules and IP filters (SES v1 only). pogi stores and orders them as AWS does and checks
// that the resources a rule names exist. It does not run the rules on mail it receives.

// RuleSet is an ordered list of receipt rules.
type RuleSet struct {
	Name    string    `json:"name"`
	Created time.Time `json:"created"`
	Rules   []Rule    `json:"rules"`
}

// Rule is one receipt rule. Recipients is a pointer so that an empty list and an absent one stay apart.
type Rule struct {
	Name        string
	Enabled     bool
	TlsPolicy   string
	Recipients  *[]string `query:",empty"`
	Actions     []Action
	ScanEnabled bool
}

// Action is one receipt rule action: exactly one member is set.
type Action struct {
	S3Action        *struct{ TopicArn, BucketName, ObjectKeyPrefix, KmsKeyArn, IamRoleArn string }
	BounceAction    *struct{ TopicArn, SmtpReplyCode, StatusCode, Message, Sender string }
	WorkmailAction  *struct{ TopicArn, OrganizationArn string }
	LambdaAction    *struct{ TopicArn, FunctionArn, InvocationType string }
	StopAction      *struct{ Scope, TopicArn string }
	AddHeaderAction *struct{ HeaderName, HeaderValue string }
	SNSAction       *struct{ TopicArn, Encoding string }
}

// Filter is an IP address filter.
type Filter struct {
	Name     string
	IpFilter struct{ Cidr, Policy string }
}

func noRuleSet(name string) error {
	return core.Errorf(400, "RuleSetDoesNotExist", "Rule set does not exist: %s", name)
}

func noRule(name string) error {
	return core.Errorf(400, "RuleDoesNotExist", "Rule does not exist: %s", name)
}

// has reports whether another service holds the resource; a service pogi runs without is not asked.
func (s *Service) has(service, table, id string) bool {
	if s.hub == nil {
		return true
	}
	i, ok := s.hub.Service(service).(core.Inspectable)
	return !ok || i.Inspect(table, id) != nil
}

var headerName = regexp.MustCompile(`^[A-Za-z0-9-]+$`)

// check validates a rule and the resources its actions name.
func (s *Service) checkRule(r *Rule) error {
	if r.Name == "" {
		return invalid("Rule name is required.")
	}
	if r.TlsPolicy == "" {
		r.TlsPolicy = "Optional"
	}
	if r.TlsPolicy != "Optional" && r.TlsPolicy != "Require" {
		return invalid("Invalid TLS policy: %s", r.TlsPolicy)
	}
	for i := range r.Actions {
		a := &r.Actions[i]
		switch {
		case a.AddHeaderAction != nil:
			if !headerName.MatchString(a.AddHeaderAction.HeaderName) || len(a.AddHeaderAction.HeaderName) > 50 {
				return invalid("Invalid header name: %s", a.AddHeaderAction.HeaderName)
			}
		case a.SNSAction != nil:
			if a.SNSAction.Encoding == "" {
				a.SNSAction.Encoding = "UTF-8"
			}
			if !s.has("sns", "Topics", a.SNSAction.TopicArn) {
				return core.Errorf(400, "InvalidSnsTopic", "Could not publish to SNS topic: %s", a.SNSAction.TopicArn)
			}
		case a.S3Action != nil:
			if !s.has("s3", "Buckets", a.S3Action.BucketName) {
				return core.Errorf(400, "InvalidS3Configuration", "No such bucket: %s", a.S3Action.BucketName)
			}
		case a.LambdaAction != nil:
			arn := a.LambdaAction.FunctionArn
			_, fn, ok := strings.Cut(arn, ":function:")
			fn, _, _ = strings.Cut(fn, ":")
			if !ok || !s.has("lambda", "Functions", fn) {
				return core.Errorf(400, "InvalidLambdaFunction", "Could not invoke Lambda function: %s", arn)
			}
			if a.LambdaAction.InvocationType == "" {
				a.LambdaAction.InvocationType = "Event"
			}
		}
	}
	return nil
}

// ruleSet returns the named set; lock held.
func (s *Service) ruleSet(c *core.Ctx, name string) (*RuleSet, error) {
	if rs := s.st.RuleSets[scope(c)+name]; rs != nil {
		return rs, nil
	}
	return nil, noRuleSet(name)
}

func (s *Service) createReceiptRuleSet(c *core.Ctx, in *struct{ RuleSetName string }) (any, error) {
	if in.RuleSetName == "" {
		return nil, invalid("Rule set name is required.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	k := scope(c) + in.RuleSetName
	if s.st.RuleSets[k] != nil {
		return nil, core.Errorf(400, "AlreadyExists", "Rule set already exists: %s", in.RuleSetName)
	}
	if s.st.RuleSets == nil {
		s.st.RuleSets = map[string]*RuleSet{}
	}
	s.st.RuleSets[k] = &RuleSet{Name: in.RuleSetName, Created: time.Now().UTC()}
	return empty, nil
}

func (s *Service) cloneReceiptRuleSet(c *core.Ctx, in *struct{ RuleSetName, OriginalRuleSetName string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	orig, err := s.ruleSet(c, in.OriginalRuleSetName)
	if err != nil {
		return nil, err
	}
	k := scope(c) + in.RuleSetName
	if s.st.RuleSets[k] != nil {
		return nil, core.Errorf(400, "AlreadyExists", "Rule set already exists: %s", in.RuleSetName)
	}
	b, _ := json.Marshal(orig.Rules)
	cp := &RuleSet{Name: in.RuleSetName, Created: time.Now().UTC()}
	json.Unmarshal(b, &cp.Rules)
	s.st.RuleSets[k] = cp
	return empty, nil
}

func (s *Service) deleteReceiptRuleSet(c *core.Ctx, in *struct{ RuleSetName string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.st.ActiveRules[scope(c)] == in.RuleSetName && s.st.RuleSets[scope(c)+in.RuleSetName] != nil {
		return nil, core.Errorf(400, "CannotDelete", "Cannot delete active rule set: %s", in.RuleSetName)
	}
	delete(s.st.RuleSets, scope(c)+in.RuleSetName)
	return empty, nil
}

type ruleSetMeta struct {
	Name             string
	CreatedTimestamp core.Time
}

type ruleSetOut struct {
	Metadata ruleSetMeta
	Rules    []Rule `query:",empty"`
}

func (rs *RuleSet) out() ruleSetOut {
	return ruleSetOut{ruleSetMeta{rs.Name, core.Time(rs.Created)}, slices.Clone(rs.Rules)}
}

func (s *Service) describeReceiptRuleSet(c *core.Ctx, in *struct{ RuleSetName string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rs, err := s.ruleSet(c, in.RuleSetName)
	if err != nil {
		return nil, err
	}
	return rs.out(), nil
}

func (s *Service) describeActiveReceiptRuleSet(c *core.Ctx, _ *struct{}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if rs := s.st.RuleSets[scope(c)+s.st.ActiveRules[scope(c)]]; rs != nil {
		return rs.out(), nil
	}
	return empty, nil
}

func (s *Service) setActiveReceiptRuleSet(c *core.Ctx, in *struct{ RuleSetName string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if in.RuleSetName == "" { // no name turns receiving off
		delete(s.st.ActiveRules, scope(c))
		return empty, nil
	}
	if _, err := s.ruleSet(c, in.RuleSetName); err != nil {
		return nil, err
	}
	if s.st.ActiveRules == nil {
		s.st.ActiveRules = map[string]string{}
	}
	s.st.ActiveRules[scope(c)] = in.RuleSetName
	return empty, nil
}

func (s *Service) listReceiptRuleSets(c *core.Ctx, _ *struct{ NextToken string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := &struct {
		RuleSets []ruleSetMeta `query:",empty"`
	}{}
	for _, k := range core.SortedKeys(s.st.RuleSets) {
		if rs := s.st.RuleSets[k]; strings.HasPrefix(k, scope(c)) {
			out.RuleSets = append(out.RuleSets, ruleSetMeta{rs.Name, core.Time(rs.Created)})
		}
	}
	return out, nil
}

// at is the index a rule goes to after the rule named after (empty: first); -1 when after is not in rs.
func at(rs *RuleSet, after string) int {
	if after == "" {
		return 0
	}
	return slices.IndexFunc(rs.Rules, func(r Rule) bool { return r.Name == after }) + 1
}

func (s *Service) createReceiptRule(c *core.Ctx, in *struct {
	RuleSetName, After string
	Rule               Rule
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rs, err := s.ruleSet(c, in.RuleSetName)
	if err != nil {
		return nil, err
	}
	r := in.Rule
	if slices.ContainsFunc(rs.Rules, func(x Rule) bool { return x.Name == r.Name }) {
		return nil, core.Errorf(400, "AlreadyExists", "Rule already exists: %s", r.Name)
	}
	i := at(rs, in.After)
	if i == 0 && in.After != "" {
		return nil, noRule(in.After)
	}
	if err := s.checkRule(&r); err != nil {
		return nil, err
	}
	rs.Rules = slices.Insert(rs.Rules, i, r)
	return empty, nil
}

func (s *Service) updateReceiptRule(c *core.Ctx, in *struct {
	RuleSetName string
	Rule        Rule
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rs, err := s.ruleSet(c, in.RuleSetName)
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(rs.Rules, func(x Rule) bool { return x.Name == in.Rule.Name })
	if i < 0 {
		return nil, noRule(in.Rule.Name)
	}
	r := in.Rule
	if err := s.checkRule(&r); err != nil {
		return nil, err
	}
	rs.Rules[i] = r // a full replace: whatever the call leaves out is reset
	return empty, nil
}

func (s *Service) describeReceiptRule(c *core.Ctx, in *struct{ RuleSetName, RuleName string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rs, err := s.ruleSet(c, in.RuleSetName)
	if err != nil {
		return nil, err
	}
	for _, r := range rs.Rules {
		if r.Name == in.RuleName {
			return struct{ Rule Rule }{r}, nil
		}
	}
	return nil, noRule(in.RuleName)
}

func (s *Service) deleteReceiptRule(c *core.Ctx, in *struct{ RuleSetName, RuleName string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rs, err := s.ruleSet(c, in.RuleSetName)
	if err != nil {
		return nil, err
	}
	rs.Rules = slices.DeleteFunc(rs.Rules, func(r Rule) bool { return r.Name == in.RuleName })
	return empty, nil
}

func (s *Service) setReceiptRulePosition(c *core.Ctx, in *struct{ RuleSetName, RuleName, After string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rs, err := s.ruleSet(c, in.RuleSetName)
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(rs.Rules, func(r Rule) bool { return r.Name == in.RuleName })
	if i < 0 {
		return nil, noRule(in.RuleName)
	}
	r := rs.Rules[i]
	rs.Rules = slices.Delete(rs.Rules, i, i+1)
	j := at(rs, in.After)
	if j == 0 && in.After != "" {
		rs.Rules = slices.Insert(rs.Rules, i, r)
		return nil, noRule(in.After)
	}
	rs.Rules = slices.Insert(rs.Rules, j, r)
	return empty, nil
}

func (s *Service) reorderReceiptRuleSet(c *core.Ctx, in *struct {
	RuleSetName string
	RuleNames   []string
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rs, err := s.ruleSet(c, in.RuleSetName)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var next []Rule
	for _, n := range in.RuleNames {
		if seen[n] {
			return nil, invalid("Multiple positions found for rule: %s", n)
		}
		seen[n] = true
		i := slices.IndexFunc(rs.Rules, func(r Rule) bool { return r.Name == n })
		if i < 0 {
			return nil, noRule(n)
		}
		next = append(next, rs.Rules[i])
	}
	var missing []string
	for _, r := range rs.Rules {
		if !seen[r.Name] {
			missing = append(missing, r.Name)
		}
	}
	if len(missing) > 0 {
		return nil, invalid("Positions for rules not found: %s", strings.Join(missing, ", "))
	}
	rs.Rules = next
	return empty, nil
}

func (s *Service) createReceiptFilter(c *core.Ctx, in *struct{ Filter Filter }) (any, error) {
	f := in.Filter
	if f.Name == "" {
		return nil, invalid("Filter name is required.")
	}
	if p, err := netip.ParsePrefix(f.IpFilter.Cidr); err != nil || !p.Addr().Is4() {
		return nil, invalid("Invalid CIDR block: %s", f.IpFilter.Cidr)
	}
	if f.IpFilter.Policy != "Allow" && f.IpFilter.Policy != "Block" {
		return nil, invalid("Invalid IP filter policy: %s", f.IpFilter.Policy)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	k := scope(c) + f.Name
	if s.st.Filters[k] != nil {
		return nil, core.Errorf(400, "AlreadyExists", "Filter already exists: %s", f.Name)
	}
	if s.st.Filters == nil {
		s.st.Filters = map[string]*Filter{}
	}
	s.st.Filters[k] = &f
	return empty, nil
}

func (s *Service) deleteReceiptFilter(c *core.Ctx, in *struct{ FilterName string }) (any, error) {
	s.mu.Lock()
	delete(s.st.Filters, scope(c)+in.FilterName)
	s.mu.Unlock()
	return empty, nil
}

func (s *Service) listReceiptFilters(c *core.Ctx, _ *struct{}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := &struct {
		Filters []Filter `query:",empty"`
	}{}
	for _, k := range core.SortedKeys(s.st.Filters) {
		if strings.HasPrefix(k, scope(c)) {
			out.Filters = append(out.Filters, *s.st.Filters[k])
		}
	}
	return out, nil
}
