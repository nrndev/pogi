package cloudwatch

import (
	"fmt"
	"strings"

	"github.com/nrndev/pogi/internal/core"
)

// Log alarms: an alarm over the results of a scheduled CloudWatch Logs query. pogi stores and describes
// them; it does not run the query, so they stay in INSUFFICIENT_DATA.

type scheduleConfig struct {
	ScheduleExpression string
	StartTimeOffset    int
	EndTimeOffset      *int `json:",omitempty"`
}

type scheduledQuery struct {
	QueryString           string
	LogGroupIdentifiers   []string `query:",empty"`
	QueryARN              string   `json:",omitempty"`
	ScheduledQueryRoleARN string
	ScheduleConfiguration scheduleConfig
	AggregationExpression string
}

// logAlarmQuota is the number of log alarms an account may hold.
const logAlarmQuota = 1000

// logGroupChecker is what the Logs service offers other services.
type logGroupChecker interface {
	GroupExists(account, region, ref string) bool
}

type logAlarm struct {
	AlarmName                          string
	AlarmArn                           string
	AlarmDescription                   string `json:",omitempty"`
	AlarmConfigurationUpdatedTimestamp core.Time
	ActionsEnabled                     bool
	OKActions                          []string `query:",empty"`
	AlarmActions                       []string `query:",empty"`
	InsufficientDataActions            []string `query:",empty"`
	StateValue                         string
	StateReason                        string `json:",omitempty"`
	StateReasonData                    string `json:",omitempty"`
	StateUpdatedTimestamp              core.Time
	StateTransitionedTimestamp         core.Time
	ScheduledQueryConfiguration        *scheduledQuery
	QueryResultsToEvaluate             int
	QueryResultsToAlarm                int
	Threshold                          float64 `query:",double"`
	ComparisonOperator                 string
	TreatMissingData                   string `json:",omitempty"`
}

func logView(a Alarm) logAlarm {
	nz := func(l []string) []string { return append([]string{}, l...) }
	return logAlarm{a.AlarmName, a.AlarmArn, a.AlarmDescription, a.AlarmConfigurationUpdatedTimestamp, a.ActionsEnabled, nz(a.OKActions), nz(a.AlarmActions),
		nz(a.InsufficientDataActions), a.StateValue, a.StateReason, a.StateReasonData, a.StateUpdatedTimestamp, a.StateTransitionedTimestamp,
		a.ScheduledQueryConfiguration, a.QueryResultsToEvaluate, a.QueryResultsToAlarm, *a.Threshold, a.ComparisonOperator, a.TreatMissingData}
}

func (s *Service) putLogAlarm(c *core.Ctx, in *struct {
	AlarmName                   string
	AlarmDescription            string
	ScheduledQueryConfiguration *scheduledQuery
	ActionsEnabled              *bool
	OKActions                   []string
	AlarmActions                []string
	InsufficientDataActions     []string
	QueryResultsToEvaluate      *int
	QueryResultsToAlarm         *int
	Threshold                   *float64
	ComparisonOperator          string
	TreatMissingData            string
	Tags                        []Tag
}) (any, error) {
	switch {
	case in.AlarmName == "":
		return nil, missing("AlarmName")
	case in.ScheduledQueryConfiguration == nil:
		return nil, missing("ScheduledQueryConfiguration")
	case in.QueryResultsToEvaluate == nil:
		return nil, missing("QueryResultsToEvaluate")
	case in.QueryResultsToAlarm == nil:
		return nil, missing("QueryResultsToAlarm")
	case in.Threshold == nil:
		return nil, missing("Threshold")
	case in.ComparisonOperator == "":
		return nil, missing("ComparisonOperator")
	}
	if !strings.HasSuffix(in.ComparisonOperator, "Threshold") && !strings.HasSuffix(in.ComparisonOperator, "ToThreshold") {
		return nil, enumError(in.ComparisonOperator, "comparisonOperator", "GreaterThanOrEqualToThreshold", "GreaterThanThreshold", "LessThanThreshold", "LessThanOrEqualToThreshold")
	}
	q := in.ScheduledQueryConfiguration
	if strings.TrimSpace(q.QueryString) == "" {
		return nil, validation("Failed to create Scheduled Query: Invalid syntax while using query definition snippets: unexpected symbol found <EOF> at line 1 and position 0 (Service: AWSLogs; Status Code: 400; Error Code: MalformedQueryException; Request ID: %s; Proxy: null)", core.UUID())
	}
	if *in.QueryResultsToAlarm > *in.QueryResultsToEvaluate {
		return nil, validation("QueryResultsToAlarm must be less than or equal to QueryResultsToEvaluate.")
	}
	if lg, ok := s.hub.Service("logs").(logGroupChecker); ok {
		for _, g := range q.LogGroupIdentifiers {
			if !lg.GroupExists(c.Account, c.Region, g) {
				return nil, validation("Failed to create Scheduled Query: The specified log group does not exist. (Service: AWSLogs; Status Code: 400; Error Code: ResourceNotFoundException; Request ID: %s; Proxy: null)", core.UUID())
			}
		}
	}
	s.mu.Lock()
	other := s.st.Alarms[scope(c)+in.AlarmName]
	count := 0
	for _, a := range s.st.Alarms {
		if a.kind() == "LogAlarm" && a.Account == c.Account && a.Region == c.Region {
			count++
		}
	}
	s.mu.Unlock()
	switch {
	case other != nil && other.kind() != "LogAlarm":
		return nil, validation("AlarmName [%s] is already used by another alarm of a different type", in.AlarmName)
	case other == nil && count >= logAlarmQuota:
		return nil, core.Errorf(400, "LimitExceededFault", "The quota for the number of log alarms in this account (%d) has been reached.", logAlarmQuota)
	}
	cfg := *q
	cfg.QueryARN = fmt.Sprintf("arn:aws:logs:%s:%s:scheduled-query:%s", c.Region, c.Account, in.AlarmName)
	s.upsert(c, Alarm{AlarmName: in.AlarmName, AlarmDescription: in.AlarmDescription, ActionsEnabled: in.ActionsEnabled == nil || *in.ActionsEnabled,
		OKActions: in.OKActions, AlarmActions: in.AlarmActions, InsufficientDataActions: in.InsufficientDataActions, Threshold: in.Threshold,
		ComparisonOperator: in.ComparisonOperator, TreatMissingData: in.TreatMissingData, ScheduledQueryConfiguration: &cfg,
		QueryResultsToEvaluate: *in.QueryResultsToEvaluate, QueryResultsToAlarm: *in.QueryResultsToAlarm}, in.Tags)
	return struct{}{}, nil
}
