package cloudwatch

import (
	"encoding/base64"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// Alarm mute rules: a schedule during which the actions of the target alarms do not run.

const (
	maxMuteRules   = 2000
	maxMuteTargets = 100
	maxMuteLength  = 15 * 24 * time.Hour
)

type schedule struct {
	Expression string
	Duration   string
	Timezone   string `json:",omitempty"`
}

type muteRule struct {
	Name        string            `json:"name"`
	Account     string            `json:"account"`
	Region      string            `json:"region"`
	Description string            `json:"description,omitempty"`
	Schedule    schedule          `json:"schedule"`
	Targets     []string          `json:"targets,omitempty"`
	Start       time.Time         `json:"start,omitempty"`
	Expire      time.Time         `json:"expire,omitempty"`
	Updated     time.Time         `json:"updated"`
	CreationId  string            `json:"creationId"`
	Tags        map[string]string `json:"tags,omitempty"`
}

func validation(format string, a ...any) error {
	return core.Errorf(400, "ValidationException", format, a...)
}

var (
	atExpr   = regexp.MustCompile(`^at\((\d{4}-\d{2}-\d{2}T\d{2}:\d{2})\)$`)
	cronExpr = regexp.MustCompile(`^cron\(([^()]+)\)$`)
	duration = regexp.MustCompile(`^P(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?)?$`)
)

// parseDuration reads an ISO 8601 duration such as PT2H or P1DT30M.
func parseDuration(s string) (time.Duration, bool) {
	m := duration.FindStringSubmatch(s)
	if m == nil || s == "P" || strings.HasSuffix(s, "T") {
		return 0, false
	}
	var d time.Duration
	for i, unit := range []time.Duration{24 * time.Hour, time.Hour, time.Minute, time.Second} {
		if m[i+1] != "" {
			n, _ := strconv.Atoi(m[i+1])
			d += time.Duration(n) * unit
		}
	}
	return d, true
}

func (r *muteRule) location() *time.Location {
	if r.Schedule.Timezone == "" {
		return time.UTC
	}
	l, err := time.LoadLocation(r.Schedule.Timezone)
	if err != nil {
		return time.UTC
	}
	return l
}

func (r *muteRule) muteType() string {
	if strings.HasPrefix(r.Schedule.Expression, "at(") {
		return "one-time"
	}
	return "recurring"
}

// status is SCHEDULED, ACTIVE or EXPIRED at now.
func (r *muteRule) status(now time.Time) string {
	if !r.Expire.IsZero() && !now.Before(r.Expire) {
		return "EXPIRED"
	}
	if !r.Start.IsZero() && now.Before(r.Start) {
		return "SCHEDULED"
	}
	length, _ := parseDuration(r.Schedule.Duration)
	if m := atExpr.FindStringSubmatch(r.Schedule.Expression); m != nil {
		from, _ := time.ParseInLocation("2006-01-02T15:04", m[1], r.location())
		switch {
		case now.Before(from):
			return "SCHEDULED"
		case now.Before(from.Add(length)):
			return "ACTIVE"
		}
		return "EXPIRED"
	}
	// A recurring rule is active when a firing of its cron lies within Duration before now.
	f := strings.Fields(cronExpr.FindStringSubmatch(r.Schedule.Expression)[1])
	t := now.In(r.location()).Truncate(time.Minute)
	for i := time.Duration(0); i <= length && i <= maxMuteLength; i += time.Minute {
		if cronMatches(f, t.Add(-i)) {
			return "ACTIVE"
		}
	}
	return "SCHEDULED"
}

// cronMatches checks minute, hour, day of month, month and day of week fields
// (1-7 or SUN-SAT for the weekday) against t. ponytail: no L, W, # or year field.
func cronMatches(f []string, t time.Time) bool {
	wd := int(t.Weekday()) + 1
	for i, v := range []int{t.Minute(), t.Hour(), t.Day(), int(t.Month()), wd} {
		if !cronField(f[i], v) {
			return false
		}
	}
	return true
}

var weekdays = strings.NewReplacer("SUN", "1", "MON", "2", "TUE", "3", "WED", "4", "THU", "5", "FRI", "6", "SAT", "7")

func cronField(f string, v int) bool {
	f = weekdays.Replace(strings.ToUpper(f))
	for _, part := range strings.Split(f, ",") {
		rng, step, hasStep := strings.Cut(part, "/")
		lo, hi := 0, 1<<30
		if rng != "*" && rng != "?" {
			a, b, isRange := strings.Cut(rng, "-")
			lo, _ = strconv.Atoi(a)
			hi = lo
			if isRange {
				hi, _ = strconv.Atoi(b)
			} else if hasStep {
				hi = 1 << 30
			}
		}
		n := 1
		if hasStep {
			n, _ = strconv.Atoi(step)
			n = max(n, 1)
		}
		if v >= lo && v <= hi && (v-lo)%n == 0 {
			return true
		}
	}
	return false
}

func validCron(expr string) bool {
	m := cronExpr.FindStringSubmatch(expr)
	if m == nil {
		return false
	}
	f := strings.Fields(m[1])
	if len(f) != 5 && len(f) != 6 {
		return false
	}
	return regexp.MustCompile(`^[0-9A-Za-z*?/,\-]+$`).MatchString(strings.Join(f, ""))
}

func noMute() error { return core.Errorf(404, "ResourceNotFoundException", "") }

func muteARN(c *core.Ctx, name string) string { return c.ARN("cloudwatch", "alarm-mute-rule:"+name) }

func (s *Service) putAlarmMuteRule(c *core.Ctx, in *struct {
	Name        string
	Description string
	Rule        struct{ Schedule *schedule }
	MuteTargets *struct{ AlarmNames []string }
	Tags        []Tag
	StartDate   *core.Time
	ExpireDate  *core.Time
}) (any, error) {
	if in.Name == "" {
		return nil, validation("1 validation error detected: Value null at 'name' failed to satisfy constraint: Member must not be null")
	}
	sc := in.Rule.Schedule
	if sc == nil || sc.Expression == "" || sc.Duration == "" {
		return nil, validation("1 validation error detected: Value null at 'rule.schedule' failed to satisfy constraint: Member must not be null")
	}
	length, ok := parseDuration(sc.Duration)
	if !ok || !atExpr.MatchString(sc.Expression) && !validCron(sc.Expression) {
		return nil, validation("Schedule is malformed.")
	}
	if sc.Timezone != "" {
		if _, err := time.LoadLocation(sc.Timezone); err != nil {
			return nil, validation("Schedule is malformed.")
		}
	}
	if length > maxMuteLength {
		return nil, validation("The Alarm Mute Rule Duration cannot exceed 15 days.")
	}
	r := &muteRule{Name: in.Name, Account: c.Account, Region: c.Region, Description: in.Description, Schedule: *sc, Tags: tagMap(in.Tags)}
	if in.MuteTargets != nil {
		r.Targets = in.MuteTargets.AlarmNames
		if len(r.Targets) > maxMuteTargets {
			return nil, validation("1 validation error detected: Value '[%s]' at 'muteTargets.alarmNames' failed to satisfy constraint: Member must have length less than or equal to %d",
				strings.Join(r.Targets, ", "), maxMuteTargets)
		}
	}
	if in.StartDate != nil {
		r.Start = time.Time(*in.StartDate)
	}
	if in.ExpireDate != nil {
		r.Expire = time.Time(*in.ExpireDate)
	}
	now := time.Now().UTC()
	if !r.Expire.IsZero() && (!r.Expire.After(r.Start) || !r.Expire.After(now)) {
		return nil, validation("The Alarm Mute Rule is expired.")
	}
	r.Updated = now
	s.mu.Lock()
	defer s.mu.Unlock()
	k := scope(c) + in.Name
	if old := s.st.Mutes[k]; old != nil {
		r.CreationId, r.Tags = old.CreationId, old.Tags
		if in.Tags != nil {
			r.Tags = tagMap(in.Tags)
		}
	} else {
		if n := s.countMutes(c); n >= maxMuteRules {
			return nil, core.Errorf(400, "LimitExceededFault", "The maximum number of Alarm Mute Rules (%d) has been reached.", maxMuteRules)
		}
		r.CreationId = core.UUID() + "/" + strconv.FormatInt(now.UnixMilli(), 10)
	}
	s.st.Mutes[k] = r
	return nil, nil
}

func (s *Service) countMutes(c *core.Ctx) int {
	n := 0
	for _, r := range s.st.Mutes {
		if r.Account == c.Account && r.Region == c.Region {
			n++
		}
	}
	return n
}

type muteScheduleOut struct{ Schedule schedule }

func (s *Service) getAlarmMuteRule(c *core.Ctx, in *struct{ AlarmMuteRuleName string }) (any, error) {
	if in.AlarmMuteRuleName == "" {
		return nil, validation("1 validation error detected: Value null at 'alarmMuteRuleName' failed to satisfy constraint: Member must not be null")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.st.Mutes[scope(c)+strings.TrimPrefix(in.AlarmMuteRuleName, "arn:aws:cloudwatch:"+c.Region+":"+c.Account+":alarm-mute-rule:")]
	if r == nil {
		return nil, noMute()
	}
	out := struct {
		Name, AlarmMuteRuleArn, Description string
		CreationId                          string
		Rule                                muteScheduleOut
		MuteTargets                         *struct{ AlarmNames []string } `json:",omitempty"`
		StartDate, ExpireDate               *core.Time                     `json:",omitempty"`
		Status, MuteType                    string
		LastUpdatedTimestamp                core.Time
	}{Name: r.Name, AlarmMuteRuleArn: muteARN(c, r.Name), Description: r.Description, CreationId: r.CreationId, Rule: muteScheduleOut{r.Schedule},
		Status: r.status(time.Now()), MuteType: r.muteType(), LastUpdatedTimestamp: core.Time(r.Updated)}
	if r.Targets != nil {
		out.MuteTargets = &struct{ AlarmNames []string }{r.Targets}
	}
	if !r.Start.IsZero() {
		t := core.Time(r.Start)
		out.StartDate = &t
	}
	if !r.Expire.IsZero() {
		t := core.Time(r.Expire)
		out.ExpireDate = &t
	}
	return out, nil
}

func (s *Service) deleteAlarmMuteRule(c *core.Ctx, in *struct{ AlarmMuteRuleName string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.st.Mutes, scope(c)+in.AlarmMuteRuleName)
	return nil, nil
}

// encodeToken and decodeToken make an opaque page token from an offset.
func encodeToken(n int) string {
	return base64.StdEncoding.EncodeToString([]byte("o" + strconv.Itoa(n)))
}

func decodeToken(t string) (int, bool) {
	b, err := base64.StdEncoding.DecodeString(t)
	if err != nil || len(b) < 2 || b[0] != 'o' {
		return 0, false
	}
	n, err := strconv.Atoi(string(b[1:]))
	return n, err == nil && n >= 0
}

func (s *Service) listAlarmMuteRules(c *core.Ctx, in *struct {
	AlarmName  string
	Statuses   []string
	MaxRecords *int
	NextToken  string
}) (any, error) {
	max := 100
	if in.MaxRecords != nil {
		max = *in.MaxRecords
		if max < 1 {
			return nil, validation("1 validation error detected: Value '%d' at 'maxRecords' failed to satisfy constraint: Member must have value greater than or equal to 1", max)
		}
		if max > 100 {
			return nil, validation("1 validation error detected: Value '%d' at 'maxRecords' failed to satisfy constraint: Member must have value less than or equal to 100", max)
		}
	}
	start := 0
	if in.NextToken != "" {
		var ok bool
		if start, ok = decodeToken(in.NextToken); !ok {
			return &struct{ AlarmMuteRuleSummaries []any }{[]any{}}, nil // AWS reads an unknown token as past the end
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if in.AlarmName != "" && s.st.Alarms[scope(c)+in.AlarmName] == nil {
		return nil, noMute()
	}
	type summary struct {
		AlarmMuteRuleArn     string
		ExpireDate           *core.Time `json:",omitempty"`
		Status, MuteType     string
		LastUpdatedTimestamp core.Time
	}
	var all []summary
	now := time.Now()
	for _, k := range core.SortedKeys(s.st.Mutes) {
		r := s.st.Mutes[k]
		st := r.status(now)
		if r.Account != c.Account || r.Region != c.Region || in.AlarmName != "" && !slices.Contains(r.Targets, in.AlarmName) ||
			len(in.Statuses) > 0 && !slices.Contains(in.Statuses, st) {
			continue
		}
		x := summary{AlarmMuteRuleArn: muteARN(c, r.Name), Status: st, MuteType: r.muteType(), LastUpdatedTimestamp: core.Time(r.Updated)}
		if !r.Expire.IsZero() {
			t := core.Time(r.Expire)
			x.ExpireDate = &t
		}
		all = append(all, x)
	}
	out := struct {
		AlarmMuteRuleSummaries []summary
		NextToken              string `json:",omitempty"`
	}{AlarmMuteRuleSummaries: []summary{}}
	if start < len(all) {
		end := min(start+max, len(all))
		out.AlarmMuteRuleSummaries = all[start:end]
		if end < len(all) {
			out.NextToken = encodeToken(end)
		}
	}
	return out, nil
}

// mutedBy names the active mute rule that silences the actions of an alarm, or "". Lock held.
func (s *Service) mutedBy(a *stored, now time.Time) string {
	for _, k := range core.SortedKeys(s.st.Mutes) {
		if r := s.st.Mutes[k]; r.Account == a.Account && r.Region == a.Region && slices.Contains(r.Targets, a.AlarmName) && r.status(now) == "ACTIVE" {
			return r.Name
		}
	}
	return ""
}
