package cloudwatch

import (
	"encoding/json"
	"strconv"
	"strings"
	"time"
)

// The JSON that AWS puts in an alarm's history items and in StateReasonData is a document with its
// keys in a fixed order and doubles written as 1.0. Go's map encoding cannot do that, so it is built here.

const isoMillis = "2006-01-02T15:04:05.000-0700"

type kv struct {
	k string
	v any
}

// double writes a float the way Java does: 5 as 5.0.
func double(f float64) json.RawMessage {
	s := strconv.FormatFloat(f, 'f', -1, 64)
	if !strings.Contains(s, ".") {
		s += ".0"
	}
	return json.RawMessage(s)
}

// object writes the pairs as a JSON object, in the order given.
func object(pairs ...kv) json.RawMessage {
	var b strings.Builder
	b.WriteByte('{')
	for i, p := range pairs {
		if i > 0 {
			b.WriteByte(',')
		}
		k, _ := json.Marshal(p.k)
		v, _ := json.Marshal(p.v)
		b.Write(k)
		b.WriteByte(':')
		b.Write(v)
	}
	b.WriteByte('}')
	return json.RawMessage(b.String())
}

// configFields are the settings of an alarm as its history documents list them, in AWS's order.
func configFields(a Alarm) []kv {
	list := func(l []string) []string { return append([]string{}, l...) }
	dims := []json.RawMessage{}
	for _, d := range a.Dimensions {
		dims = append(dims, object(kv{"value", d.Value}, kv{"name", d.Name}))
	}
	f := []kv{{"alarmName", a.AlarmName}}
	add := func(cond bool, k string, v any) {
		if cond {
			f = append(f, kv{k, v})
		}
	}
	add(a.AlarmDescription != "", "alarmDescription", a.AlarmDescription)
	f = append(f, kv{"alarmArn", a.AlarmArn}, kv{"alarmConfigurationUpdatedTimestamp", time.Time(a.AlarmConfigurationUpdatedTimestamp).UTC().Format(isoMillis)})
	add(a.AlarmRule != "", "alarmRule", a.AlarmRule)
	add(a.Namespace != "", "namespace", a.Namespace)
	add(a.MetricName != "", "metricName", a.MetricName)
	stat := a.ExtendedStatistic
	if stat == "" {
		stat = strings.ToUpper(a.Statistic)
	}
	add(stat != "", "extendedStatistic", stat)
	add(a.Period > 0, "period", a.Period)
	add(a.Unit != "", "unit", a.Unit)
	add(a.MetricName != "", "dimensions", dims)
	if a.Threshold != nil {
		f = append(f, kv{"threshold", double(*a.Threshold)})
	}
	add(a.ComparisonOperator != "", "comparisonOperator", a.ComparisonOperator)
	add(a.EvaluationPeriods > 0, "evaluationPeriods", a.EvaluationPeriods)
	add(a.DatapointsToAlarm > 0, "datapointsToAlarm", a.DatapointsToAlarm)
	add(a.TreatMissingData != "", "treatMissingData", a.TreatMissingData)
	f = append(f, kv{"stateValue", a.StateValue}, kv{"stateUpdatedTimestamp", time.Time(a.StateUpdatedTimestamp).UTC().Format(isoMillis)},
		kv{"actionsEnabled", a.ActionsEnabled}, kv{"alarmActions", list(a.AlarmActions)}, kv{"insufficientDataActions", list(a.InsufficientDataActions)},
		kv{"okactions", list(a.OKActions)})
	return f
}

// configHistory is the HistoryData of a ConfigurationUpdate item. For an update, old is the alarm before it:
// originalUpdatedFields lists the old value of every setting that changed.
func configHistory(cur Alarm, old *Alarm) string {
	if old == nil {
		return string(object(kv{"version", "1.0"}, kv{"type", "Create"}, kv{"createdAlarm", object(configFields(cur)...)}))
	}
	was, now := configFields(*old), configFields(cur)
	changed := []kv{}
	for i, p := range now {
		switch p.k {
		case "alarmArn", "stateValue", "stateUpdatedTimestamp":
			continue
		}
		var before any
		for _, q := range was {
			if q.k == p.k {
				before = q.v
			}
		}
		if p.k == "alarmConfigurationUpdatedTimestamp" || before == nil || string(object(kv{"v", before})) != string(object(kv{"v", now[i].v})) {
			changed = append(changed, kv{p.k, before})
		}
	}
	return string(object(kv{"version", "1.0"}, kv{"type", "Update"}, kv{"updatedAlarm", object(now...)}, kv{"originalUpdatedFields", object(changed...)}))
}

// stateData is StateReasonData for a metric alarm. unknown is how many of the evaluated periods had no data.
func stateData(now time.Time, stat string, period int, thr float64, recent []float64, unknown int) string {
	pts := []json.RawMessage{}
	for _, v := range recent {
		pts = append(pts, double(v))
	}
	pairs := []kv{{"version", "1.0"}, {"queryDate", now.UTC().Format(isoMillis)}}
	if stat != "" { // an expression alarm names no statistic
		pairs = append(pairs, kv{"statistic", stat})
	}
	pairs = append(pairs, kv{"period", period}, kv{"recentDatapoints", pts}, kv{"threshold", double(thr)})
	if unknown > 0 {
		ev := []json.RawMessage{}
		for k := range unknown {
			ev = append(ev, object(kv{"timestamp", now.UTC().Add(-time.Duration(k*period) * time.Second).Truncate(time.Duration(period) * time.Second).Format(isoMillis)}))
		}
		pairs = append(pairs, kv{"evaluatedDatapoints", ev})
	}
	return string(object(pairs...))
}

// stateDataCited is stateData for an alarm that had datapoints: the evaluated ones are listed newest first.
func stateDataCited(now, start time.Time, stat string, period int, thr float64, recent []float64, cited []datapointAt) string {
	pts := []json.RawMessage{}
	for _, v := range recent {
		pts = append(pts, double(v))
	}
	ev := []json.RawMessage{}
	for i := len(cited) - 1; i >= 0; i-- {
		d := cited[i]
		pairs := []kv{{"timestamp", d.t.UTC().Format(isoMillis)}}
		if d.count != nil {
			pairs = append(pairs, kv{"sampleCount", double(*d.count)})
		}
		ev = append(ev, object(append(pairs, kv{"value", double(d.v)})...))
	}
	pairs := []kv{{"version", "1.0"}, {"queryDate", now.UTC().Format(isoMillis)}, {"startDate", start.UTC().Format(isoMillis)}}
	if stat != "" {
		pairs = append(pairs, kv{"statistic", stat})
	}
	return string(object(append(pairs, kv{"period", period}, kv{"recentDatapoints", pts}, kv{"threshold", double(thr)}, kv{"evaluatedDatapoints", ev})...))
}

// stateHistory is the HistoryData of a StateUpdate item.
func stateHistory(old, oldReason, oldData, state, reason, data string) string {
	oldState := []kv{{"stateValue", old}, {"stateReason", oldReason}}
	if oldData != "" {
		oldState = append(oldState, kv{"stateReasonData", json.RawMessage(oldData)})
	}
	n := []kv{{"stateValue", state}, {"stateReason", reason}}
	if data != "" {
		n = append(n, kv{"stateReasonData", json.RawMessage(data)})
	}
	return string(object(kv{"version", "1.0"}, kv{"oldState", object(oldState...)}, kv{"newState", object(n...)}))
}
