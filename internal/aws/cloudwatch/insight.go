package cloudwatch

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// Contributor Insights rules, and the managed rules that AWS builds from a template.
// ponytail: rules are stored and listed; reports are empty because pogi does not scan log events.

const maxInsightRules = 100

type insightRule struct {
	Name, Account, Region, State, Schema, Definition string
	Managed                                          bool
	Template, Resource                               string // managed rules only
	Transformed                                      bool
	Tags                                             map[string]string
	Keys                                             []string
}

func noInsight(code, format string, a ...any) error {
	return core.Errorf(400, "InvalidParameterValueException", code+": "+format, a...)
}

// managedTemplates lists the templates of each resource type (the ARN service and resource kind).
var managedTemplates = map[string][]string{
	"ec2:vpc-endpoint-service": {"VpcEndpointService-NewConnectionsByEndpointId-v1", "VpcEndpointService-BytesByEndpointId-v1",
		"VpcEndpointService-RstPacketsByEndpointId-v1", "VpcEndpointService-ActiveConnectionsByEndpointId-v1"},
}

func arnAccount(arn string) string {
	_, _, account, _, _ := core.ParseARN(arn)
	return account
}

func resourceType(arn string) (typ, name string, ok bool) {
	svc, _, _, res, ok := core.ParseARN(arn)
	if !ok {
		return "", "", false
	}
	kind, name, _ := strings.Cut(strings.ReplaceAll(res, ":", "/"), "/")
	return svc + ":" + kind, name, true
}

// parseRule checks a rule definition: JSON with a schema, log groups, a format, keys and an aggregate.
func parseRule(def string) (schema string, keys []string, err error) {
	var d struct {
		Schema *struct {
			Name    string
			Version int
		}
		LogGroupNames []string
		LogFormat     string
		Contribution  *struct{ Keys []string }
		AggregateOn   string
	}
	if json.Unmarshal([]byte(def), &d) != nil || d.Schema == nil {
		return "", nil, noInsight("INVALID_RULE_BODY", "The RuleBody could not be parsed.")
	}
	for _, k := range []struct {
		name string
		ok   bool
	}{{"Contribution", d.Contribution != nil}, {"LogGroupNames", len(d.LogGroupNames) > 0}, {"LogFormat", d.LogFormat != ""}, {"AggregateOn", d.AggregateOn != ""}} {
		if !k.ok {
			return "", nil, noInsight("INVALID_RULE_BODY", "MissingKey encountered at %s in the RuleBody.", k.name)
		}
	}
	return fmt.Sprintf("%s/%d", d.Schema.Name, d.Schema.Version), d.Contribution.Keys, nil
}

func (s *Service) putInsightRule(c *core.Ctx, in *struct {
	RuleName, RuleState, RuleDefinition string
	Tags                                []Tag
	ApplyOnTransformedLogs              bool
}) (any, error) {
	if in.RuleName == "" || in.RuleDefinition == "" {
		return nil, missing(map[bool]string{true: "RuleName", false: "RuleDefinition"}[in.RuleName == ""])
	}
	if in.RuleState != "" && in.RuleState != "ENABLED" && in.RuleState != "DISABLED" {
		return nil, noInsight("INVALID_RULE_STATE", "RuleState must be ENABLED or DISABLED.")
	}
	schema, keys, err := parseRule(in.RuleDefinition)
	if err != nil {
		return nil, err
	}
	if in.RuleState == "" {
		in.RuleState = "ENABLED"
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	k := scope(c) + in.RuleName
	if s.st.Insights[k] == nil && s.countInsights(c) >= maxInsightRules {
		return nil, core.Errorf(400, "LimitExceededException", "TOTAL_RULES_EXCEEDED: Put would exceed the total rule limit of %d.", maxInsightRules)
	}
	r := &insightRule{Name: in.RuleName, Account: c.Account, Region: c.Region, State: in.RuleState, Schema: schema,
		Definition: in.RuleDefinition, Transformed: in.ApplyOnTransformedLogs, Tags: tagMap(in.Tags), Keys: keys}
	if old := s.st.Insights[k]; old != nil && in.Tags == nil {
		r.Tags = old.Tags
	}
	s.st.Insights[k] = r
	return struct{}{}, nil
}

func (s *Service) countInsights(c *core.Ctx) int {
	n := 0
	for _, r := range s.st.Insights {
		if r.Account == c.Account && r.Region == c.Region {
			n++
		}
	}
	return n
}

func (s *Service) describeInsightRules(c *core.Ctx, in *struct {
	NextToken  string
	MaxResults *int
}) (any, error) {
	max := 500
	if in.MaxResults != nil {
		max = *in.MaxResults
		if max < 1 {
			return nil, core.Errorf(400, "InvalidParameterValueException", "INVALID_MAX_RESULTS: MaxResults must be greater than 0.")
		}
		if max > 500 {
			return nil, noInsight("INVALID_MAX_RESULTS", "MaxResults must be at most 500.")
		}
	}
	start, err := pageStart(in.NextToken)
	if err != nil {
		return nil, err
	}
	type view struct {
		Name, State, Schema, Definition     string
		ManagedRule, ApplyOnTransformedLogs bool
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var all []view
	for _, k := range core.SortedKeys(s.st.Insights) {
		if r := s.st.Insights[k]; r.Account == c.Account && r.Region == c.Region {
			all = append(all, view{r.Name, r.State, r.Schema, r.Definition, r.Managed, r.Transformed})
		}
	}
	out := struct {
		InsightRules []view
		NextToken    string `json:",omitempty"`
	}{InsightRules: []view{}}
	if start < len(all) {
		end := min(start+max, len(all))
		out.InsightRules = all[start:end]
		if end < len(all) {
			out.NextToken = encodeToken(end)
		}
	}
	return out, nil
}

// pageStart reads a page token; a bad one is an InvalidNextToken error.
func pageStart(token string) (int, error) {
	if token == "" {
		return 0, nil
	}
	n, ok := decodeToken(token)
	if !ok {
		// ponytail: AWS reads a short token as an unknown version and a long or padded one as garbage; 37 and "=" come from recordings
		if len(token) < 37 && !strings.Contains(token, "=") {
			return 0, core.Errorf(400, "InvalidNextToken", "INVALID_TOKEN: Unsupported token version.")
		}
		return 0, core.Errorf(400, "InvalidNextToken", "INVALID_TOKEN: Invalid token.")
	}
	return n, nil
}

var ruleNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,126}[A-Za-z0-9]$`)

type ruleFailure struct{ FailureResource, ExceptionType, FailureCode, FailureDescription string }

// ruleNames applies fn to each rule name; names that are malformed or unknown come back as failures.
func (s *Service) ruleNames(c *core.Ctx, names []string, ignoreUnknown bool, emptyCode, emptyText string, fn func(k string)) (any, error) {
	if names == nil {
		return nil, missing("RuleNames")
	}
	if len(names) == 0 {
		return nil, noInsight(emptyCode, "%s", emptyText)
	}
	out := struct{ Failures []ruleFailure }{[]ruleFailure{}}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, n := range names {
		k := scope(c) + n
		switch {
		case n == "":
			out.Failures = append(out.Failures, ruleFailure{n, "InvalidParameterException", "INVALID_RULE_NAME", "RuleName cannot be an empty string."})
		case !ruleNameRE.MatchString(n):
			out.Failures = append(out.Failures, ruleFailure{n, "InvalidParameterException", "INVALID_RULE_NAME",
				`RuleName "` + n + `" does not match the pattern: [A-Za-z0-9][A-Za-z0-9\-\_\.]{0,126}[A-Za-z0-9]`})
		case s.st.Insights[k] == nil && ignoreUnknown:
		case s.st.Insights[k] == nil:
			out.Failures = append(out.Failures, ruleFailure{n, "ResourceNotFoundException", "RULE_NAME", "Rule " + n + " does not exist."})
		default:
			fn(k)
		}
	}
	return out, nil
}

func (s *Service) setInsightState(state string) func(*core.Ctx, *struct{ RuleNames []string }) (any, error) {
	return func(c *core.Ctx, in *struct{ RuleNames []string }) (any, error) {
		return s.ruleNames(c, in.RuleNames, false, "EMPTY_RULE_STATES", "RuleStates cannot be an empty array.", func(k string) { s.st.Insights[k].State = state })
	}
}

func (s *Service) deleteInsightRules(c *core.Ctx, in *struct{ RuleNames []string }) (any, error) {
	return s.ruleNames(c, in.RuleNames, true, "EMPTY_RULE_NAMES", "RuleNames cannot be an empty array.", func(k string) { delete(s.st.Insights, k) })
}

func (s *Service) getInsightRuleReport(c *core.Ctx, in *struct {
	RuleName           string
	StartTime, EndTime *core.Time
	Period             int
}) (any, error) {
	switch {
	case in.RuleName == "":
		return nil, missing("RuleName")
	case in.StartTime == nil:
		return nil, missing("StartTime")
	case in.EndTime == nil:
		return nil, missing("EndTime")
	case in.Period == 0:
		return nil, missing("Period")
	case in.Period < 60 || in.Period > 86400 || in.Period%60 != 0:
		return nil, noInsight("INVALID_PERIOD", "A Period must be a multiple of 60 seconds, from 60 to 86400.")
	case !time.Time(*in.StartTime).Before(time.Time(*in.EndTime)):
		return nil, noInsight("INVALID_TIME_RANGE", "The StartTime must precede the EndTime.")
	}
	s.mu.Lock()
	r := s.st.Insights[scope(c)+in.RuleName]
	s.mu.Unlock()
	if r == nil {
		return nil, noInsight("RULE_NAME", "%s", in.RuleName)
	}
	return struct {
		KeyLabels                    []string
		AggregationStatistic         string
		AggregateValue               float64
		ApproximateUniqueCount       int
		Contributors, RuleAttributes []any
	}{append([]string{}, r.Keys...), "SampleCount", 0, 0, []any{}, []any{}}, nil
}

func (s *Service) putManagedInsightRules(c *core.Ctx, in *struct {
	ManagedRules []struct {
		TemplateName, ResourceARN string
		Tags                      []Tag
	}
}) (any, error) {
	if in.ManagedRules == nil {
		return nil, missing("ManagedRules")
	}
	if len(in.ManagedRules) == 0 {
		return nil, noInsight("EMPTY_MANAGED_RULES", "ManagedRules cannot be an empty array.")
	}
	out := struct{ Failures []ruleFailure }{[]ruleFailure{}}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, m := range in.ManagedRules {
		typ, res, ok := resourceType(m.ResourceARN)
		var known, offered bool
		for t, names := range managedTemplates {
			for _, n := range names {
				if n == m.TemplateName {
					known, offered = true, offered || t == typ
				}
			}
		}
		switch {
		case !ok:
			out.Failures = append(out.Failures, ruleFailure{m.TemplateName, "InvalidParameterException", "TEMPLATE_NAME", "Invalid ARN."})
		case arnAccount(m.ResourceARN) != c.Account: // a resource in another account cannot be named
			out.Failures = append(out.Failures, ruleFailure{m.TemplateName, "InvalidParameterException", "TEMPLATE_NAME", "Invalid ResourceArn."})
		case !known:
			out.Failures = append(out.Failures, ruleFailure{m.TemplateName, "ResourceNotFoundException", "TEMPLATE_NAME", "Could not find template with the specified templateName."})
		case !offered:
			out.Failures = append(out.Failures, ruleFailure{FailureResource: m.TemplateName, ExceptionType: "InternalFailure", FailureCode: "TEMPLATE_NAME"})
		default:
			i := strings.LastIndex(m.TemplateName, "-v")
			name := m.TemplateName[:i] + "-" + res + m.TemplateName[i:]
			s.st.Insights[scope(c)+name] = &insightRule{Name: name, Account: c.Account, Region: c.Region, State: "ENABLED", Schema: "ServiceRule/1",
				Managed: true, Template: m.TemplateName, Resource: m.ResourceARN, Tags: tagMap(m.Tags)}
			s.st.Applied[scope(c)+m.ResourceARN+"|"+m.TemplateName] = true
		}
	}
	return out, nil
}

func (s *Service) listManagedInsightRules(c *core.Ctx, in *struct {
	ResourceARN string
	NextToken   string
	MaxResults  *int
}) (any, error) {
	if in.ResourceARN == "" {
		return nil, core.Errorf(400, "MissingRequiredParameterException", "MISSING_RESOURCE_ARN: The ResourceARN parameter must be present.")
	}
	typ, _, ok := resourceType(in.ResourceARN)
	if !ok {
		return nil, noInsight("INVALID_RESOURCE_ARN", "Invalid ARN.")
	}
	start, err := pageStart(in.NextToken)
	if err != nil {
		return nil, err
	}
	type state struct{ RuleName, State string }
	type view struct {
		TemplateName, ResourceARN string
		RuleState                 state
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	live := map[string]*insightRule{}
	for _, r := range s.st.Insights {
		if r.Managed && r.Resource == in.ResourceARN && r.Account == c.Account && r.Region == c.Region {
			live[r.Template] = r
		}
	}
	// ponytail: once a rule is live, every template of the resource type is listed (as AWS does); with none live, only the templates applied before.
	var all []view
	for _, t := range managedTemplates[typ] {
		r := live[t]
		if r == nil && len(live) == 0 && !s.st.Applied[scope(c)+in.ResourceARN+"|"+t] {
			continue
		}
		v := view{TemplateName: t, ResourceARN: in.ResourceARN}
		if r != nil {
			v.RuleState = state{r.Name, r.State}
		}
		all = append(all, v)
	}
	out := struct {
		ManagedRules []view
		NextToken    string `json:",omitempty"`
	}{ManagedRules: []view{}}
	if start < len(all) {
		out.ManagedRules = all[start:]
	}
	return out, nil
}
