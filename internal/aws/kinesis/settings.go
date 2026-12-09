package kinesis

import (
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// commitment is the account's minimum throughput billing commitment:
// DISABLED, ENABLED, or ENABLED_UNTIL_EARLIEST_ALLOWED_END (a disable
// requested inside the first 24 hours waits for that window to end).
type commitment struct {
	Status   string    `json:"status"`
	Started  time.Time `json:"started,omitzero"`
	Earliest time.Time `json:"earliest,omitzero"`
	Ended    time.Time `json:"ended,omitzero"`
}

// current moves a scheduled disable to DISABLED once its window has ended.
func (cm *commitment) current() map[string]any {
	if cm.Status == "ENABLED_UNTIL_EARLIEST_ALLOWED_END" && time.Now().After(cm.Earliest) {
		cm.Status, cm.Ended = "DISABLED", cm.Earliest
	}
	out := map[string]any{"Status": cmpStatus(cm.Status)}
	for k, t := range map[string]time.Time{"StartedAt": cm.Started, "EarliestAllowedEndAt": cm.Earliest, "EndedAt": cm.Ended} {
		if !t.IsZero() {
			out[k] = core.Unix(t)
		}
	}
	return out
}

func cmpStatus(s string) string {
	if s == "" {
		return "DISABLED"
	}
	return s
}

func (s *Service) billing(c *core.Ctx) *commitment {
	k := c.Account + "/" + c.Region
	if s.st.Billing == nil {
		s.st.Billing = map[string]*commitment{}
	}
	if s.st.Billing[k] == nil {
		s.st.Billing[k] = &commitment{}
	}
	return s.st.Billing[k]
}

func (s *Service) describeAccountSettings(c *core.Ctx, _ *struct{}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return map[string]any{"MinimumThroughputBillingCommitment": s.billing(c).current()}, nil
}

func (s *Service) updateAccountSettings(c *core.Ctx, in *struct {
	MinimumThroughputBillingCommitment *struct{ Status *string }
}) (any, error) {
	switch m := in.MinimumThroughputBillingCommitment; {
	case m == nil:
		return nil, validation("1 validation error detected: Value null at 'minimumThroughputBillingCommitment' failed to satisfy constraint: Member must not be null")
	case m.Status == nil:
		return nil, validation("1 validation error detected: Value null at 'minimumThroughputBillingCommitment.status' failed to satisfy constraint: Member must not be null")
	case *m.Status != "ENABLED" && *m.Status != "DISABLED":
		return nil, validation("1 validation error detected: Value '%s' at 'minimumThroughputBillingCommitment.status' failed to satisfy constraint: Member must satisfy enum value set: [ENABLED, DISABLED]", *m.Status)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cm := s.billing(c)
	cm.current()
	switch want := *in.MinimumThroughputBillingCommitment.Status; {
	case want == "ENABLED" && cm.Status != "ENABLED":
		if cm.Status == "" || cm.Status == "DISABLED" {
			now := time.Now().UTC()
			cm.Started, cm.Earliest, cm.Ended = now, now.Add(24*time.Hour), time.Time{}
		}
		cm.Status = "ENABLED"
	case want == "DISABLED" && cm.Status == "ENABLED":
		cm.Status = "ENABLED_UNTIL_EARLIEST_ALLOWED_END"
	case want == "DISABLED" && cmpStatus(cm.Status) == "DISABLED":
		return nil, validation("Account isn't opted in.")
	}
	return map[string]any{"MinimumThroughputBillingCommitment": cm.current()}, nil
}

func (s *Service) updateMaxRecordSize(c *core.Ctx, in *struct {
	ref
	MaxRecordSizeInKiB *int
}) (any, error) {
	if in.MaxRecordSizeInKiB == nil {
		return nil, validation("1 validation error detected: Value null at 'maxRecordSizeInKiB' failed to satisfy constraint: Member must not be null")
	}
	if err := rangeError("maxRecordSizeInKiB", *in.MaxRecordSizeInKiB, 1024, 10240); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st, err := s.stream(c, in.ref)
	if err != nil {
		return nil, err
	}
	st.MaxKiB = *in.MaxRecordSizeInKiB
	return nil, nil
}

func (s *Service) updateStrategy(c *core.Ctx, in *struct {
	ref
	RecordDistributionStrategy string
}) (any, error) {
	if in.RecordDistributionStrategy == "" {
		return nil, validation("1 validation error detected: Value null at 'recordDistributionStrategy' failed to satisfy constraint: Member must not be null")
	}
	if in.RecordDistributionStrategy != "AUTO" && in.RecordDistributionStrategy != "USER_PARTITION_KEY" {
		return nil, validation("1 validation error detected: Value at 'recordDistributionStrategy' failed to satisfy constraint: Member must satisfy enum value set: [AUTO, USER_PARTITION_KEY]")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st, err := s.stream(c, in.ref)
	if err != nil {
		return nil, err
	}
	if st.Mode != "ON_DEMAND" {
		return nil, validation("Request is invalid. Stream %s under account %s is in Provisioned mode.", st.Name, st.Account)
	}
	st.Strategy = in.RecordDistributionStrategy
	return nil, nil
}

const warmLimit = 100000 // MiB/s

func (s *Service) updateWarmThroughput(c *core.Ctx, in *struct {
	ref
	WarmThroughputMiBps *int
}) (any, error) {
	if in.WarmThroughputMiBps == nil {
		return nil, validation("1 validation error detected: Value null at 'warmThroughputMiBps' failed to satisfy constraint: Member must not be null")
	}
	if *in.WarmThroughputMiBps < 0 {
		return nil, validation("1 validation error detected: Value '%d' at 'warmThroughputMiBps' failed to satisfy constraint: Member must have value greater than or equal to 0", *in.WarmThroughputMiBps)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st, err := s.stream(c, in.ref)
	if err != nil {
		return nil, err
	}
	if st.Mode != "ON_DEMAND" {
		return nil, validation("Request is invalid. Stream %s under account %s is in Provisioned mode.", st.Name, st.Account)
	}
	if status := s.billing(c); status.current()["Status"] == "DISABLED" {
		return nil, validation("Account isn't opted in to minimum throughput billing commitment.")
	}
	if *in.WarmThroughputMiBps > warmLimit {
		return nil, core.Errorf(400, "LimitExceededException", "WarmThroughputMiBps %d exceeds the limit of %d MiB/s for stream %s under account %s.", *in.WarmThroughputMiBps, warmLimit, st.Name, st.Account)
	}
	st.Warm = *in.WarmThroughputMiBps
	return map[string]any{"StreamARN": st.arn(), "StreamName": st.Name, "WarmThroughput": map[string]int{"TargetMiBps": st.Warm, "CurrentMiBps": st.Warm}}, nil
}
