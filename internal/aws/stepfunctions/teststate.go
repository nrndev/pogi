package stepfunctions

import (
	"cmp"
	"encoding/json"
	"strings"

	"github.com/nrndev/pogi/internal/core"
)

// testMock is what a TestState request says the state should do instead of calling its service.
type testMock struct {
	result     any      // the parsed mock result, when the request has one
	errOut     *failure // the mock error, when the request has one
	mode       string   // fieldValidationMode: STRICT (the default), PRESENT or NONE
	retryCount int      // stateConfiguration.retrierRetryCount
	mapFailed  int      // stateConfiguration.mapIterationFailureCount, -1 when not given
}

type mockIn struct {
	Result              string
	ErrorOutput         *struct{ Error, Cause string }
	FieldValidationMode string
}

type stateConfig struct {
	RetrierRetryCount        *int
	ErrorCausedByState       string
	MapIterationFailureCount *int
}

func rangeError(member string, v int) error {
	return core.Errorf(400, "ValidationException", "1 validation error detected: Value '%d' at 'stateConfiguration.%s' failed to satisfy constraint: Member must have value greater than or equal to 0", v, member)
}

// newMock checks the mock and the state configuration of a TestState request.
func newMock(st *State, in *mockIn, cfg *stateConfig) (*testMock, error) {
	if in == nil {
		return nil, nil
	}
	m := &testMock{mode: in.FieldValidationMode, mapFailed: -1}
	if cfg != nil {
		if cfg.RetrierRetryCount != nil {
			if *cfg.RetrierRetryCount < 0 {
				return nil, rangeError("retrierRetryCount", *cfg.RetrierRetryCount)
			}
			m.retryCount = *cfg.RetrierRetryCount
		}
		if cfg.MapIterationFailureCount != nil {
			if *cfg.MapIterationFailureCount < 0 {
				return nil, rangeError("mapIterationFailureCount", *cfg.MapIterationFailureCount)
			}
			m.mapFailed = *cfg.MapIterationFailureCount
		}
		if cfg.ErrorCausedByState != "" && !innerStates(st, cfg.ErrorCausedByState) {
			return nil, core.Errorf(400, "ValidationException", "The ErrorCausedByState specified was not found in the state definition")
		}
	}
	if in.ErrorOutput != nil && in.Result != "" {
		return nil, core.Errorf(400, "ValidationException", "A test mock should have only one of the following fields: [result, errorOutput].")
	}
	switch {
	case in.ErrorOutput != nil:
		m.errOut = &failure{in.ErrorOutput.Error, in.ErrorOutput.Cause}
	case in.Result != "":
		if err := json.Unmarshal([]byte(in.Result), &m.result); err != nil {
			return nil, core.Errorf(400, "ValidationException", "Mocked result must be valid JSON")
		}
	}
	return m, nil
}

// innerStates reports whether name is a state inside a Map or Parallel state.
func innerStates(st *State, name string) bool {
	var machines []*Def
	if p := cmp.Or(st.ItemProcessor, st.Iterator); p != nil {
		machines = append(machines, p)
	}
	for i := range st.Branches {
		machines = append(machines, st.Branches[i])
	}
	for _, d := range machines {
		if d.States[name] != nil {
			return true
		}
	}
	return false
}

// mocked stands in for the call a state makes. n is the number of Parallel branches or Map items, or -1.
func (t *thread) mocked(st *State, n int) (any, error) {
	m := t.mock
	if m.errOut != nil {
		return nil, m.errOut
	}
	if st.Type == "Parallel" {
		if list, ok := m.result.([]any); !ok || len(list) != n {
			return nil, core.Errorf(400, "ValidationException", "Mocked result must contain the same number of items as number of Parallel branches.")
		}
	}
	if st.Type == "Task" && m.mode != "NONE" {
		if err := checkMockFields(st.Resource, m.result); err != nil {
			return nil, err
		}
	}
	return m.result, nil
}

// mockedMap does what a Map state does before its iterations run, then returns the mock.
func (t *thread) mockedMap(st *State, items []any, eff any, sel any, n int) (any, error) {
	if t.inspect != nil {
		t.inspect["maxConcurrency"] = n
	}
	if sel != nil {
		out := make([]any, len(items))
		for i := range items {
			t.item = map[string]any{"Index": float64(i), "Value": items[i]}
			var err error
			if st.lang == "JSONata" {
				out[i], err = t.jtemplate(sel, "ItemSelector", bind{input: eff})
			} else {
				out[i], err = t.template(sel, eff)
			}
			t.item = nil
			if err != nil {
				return nil, err
			}
		}
		t.note("afterItemSelector", out)
	}
	count, pct, err := t.tolerance(st, eff)
	if err != nil {
		return nil, err
	}
	if t.inspect != nil && (count > 0 || pct > 0) {
		if count > 0 {
			t.inspect["toleratedFailureCount"] = count
		}
		if pct > 0 {
			t.inspect["toleratedFailurePercentage"] = pct
		}
	}
	m := t.mock
	if m.mapFailed > len(items) {
		return nil, core.Errorf(400, "ValidationException", "Map iteration failure count must be less than or equal to the number of Map iterations")
	}
	if m.errOut != nil && m.mapFailed > 0 && (m.mapFailed > count && pct == 0 || pct > 0 && float64(m.mapFailed)*100 > pct*float64(len(items))) {
		return nil, &failure{"States.ExceedToleratedFailureThreshold", thresholdCause}
	}
	return t.mocked(st, len(items))
}

// mockFields are the response fields pogi knows the type of, by the service call that returns them.
var mockFields = map[string]map[string]string{
	":lambda:invoke":         {"Payload": "string"},
	":dynamodb:getItem":      {"Item": "object"},
	":glue:startJobRun.sync": {"JobRun": "object"},
}

// checkMockFields rejects a mock result whose known fields have the wrong type.
func checkMockFields(resource string, result any) error {
	obj, _ := result.(map[string]any)
	for suffix, fields := range mockFields {
		if !strings.HasSuffix(resource, suffix) {
			continue
		}
		for name, want := range fields {
			v, ok := obj[name]
			if !ok {
				continue
			}
			if _, isObj := v.(map[string]any); (want == "object") != isObj || want == "string" && !isString(v) {
				return core.Errorf(400, "ValidationException", "Mock result schema validation error: Field '%s' must be %s", name, map[string]string{"string": "a string", "object": "an object"}[want])
			}
		}
	}
	return nil
}

func isString(v any) bool { _, ok := v.(string); return ok }
