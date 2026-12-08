package logs

import (
	"regexp"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// Log anomaly detectors. pogi keeps them and answers as AWS does, but finds no anomalies:
// ListAnomalies is always empty and UpdateAnomaly finds no anomaly by id.

type Detector struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	Groups     []string `json:"groups"`
	Frequency  string   `json:"frequency"`
	Filter     string   `json:"filter,omitempty"`
	Kms        string   `json:"kms,omitempty"`
	Visibility int      `json:"visibility"`
	Paused     bool     `json:"paused"`
	Created    int64    `json:"created"`
	Updated    int64    `json:"updated"`
}

func (d *Detector) arn(c *core.Ctx) string {
	return core.ARN("logs", c.Region, c.Account, "anomaly-detector:"+d.ID)
}

func (d *Detector) out(c *core.Ctx, withArn bool) map[string]any {
	m := map[string]any{"detectorName": d.Name, "logGroupArnList": d.Groups, "evaluationFrequency": d.Frequency,
		"anomalyDetectorStatus": "TRAINING", "anomalyVisibilityTime": d.Visibility,
		"creationTimeStamp": d.Created, "lastModifiedTimeStamp": d.Updated}
	if d.Paused {
		m["anomalyDetectorStatus"] = "PAUSED"
	}
	if d.Filter != "" {
		m["filterPattern"] = d.Filter
	}
	if d.Kms != "" {
		m["kmsKeyId"] = d.Kms
	}
	if withArn {
		m["anomalyDetectorArn"] = d.arn(c)
	}
	return m
}

var (
	detectorArnRe = regexp.MustCompile(`^arn:aws:logs:[a-z0-9-]+:\d{12}:anomaly-detector:[a-zA-Z0-9-]+$`)
	kmsKeyRe      = regexp.MustCompile(`^arn:aws[a-z\-]*:kms:[-a-z0-9]*:[0-9]*:key/[-a-z0-9]*$`)
	filterArnRe   = regexp.MustCompile(`^[\w#+=/:,.@-]*$`)
)

// looksLikeARN is true for text of the form arn:aws...:service:region:account:resource.
func looksLikeARN(s string) bool {
	p := strings.SplitN(s, ":", 6)
	return len(p) == 6 && p[0] == "arn" && regexp.MustCompile(`^aws[a-z-]{0,10}$`).MatchString(p[1])
}

func noDetector(arn string) error {
	return core.Errorf(400, "ResourceNotFoundException", "The specified ARN does not exist or already deleted : %s", arn)
}

// detector finds a detector by ARN. The shared input check skips the ARN member (see limitSkip) because
// AWS answers "Invalid ARN" for text that is no ARN and the pattern error for an ARN of the wrong kind.
// Lock held.
func (s *Service) detector(c *core.Ctx, arn string) (*Detector, error) {
	if !looksLikeARN(arn) {
		return nil, invalidParam("Invalid ARN")
	}
	if !detectorArnRe.MatchString(arn) {
		return nil, invalidParam("1 validation error detected: Value at 'anomalyDetectorArn' failed to satisfy constraint: Member must satisfy regular expression pattern: %s", strings.TrimSuffix(detectorArnRe.String(), "$"))
	}
	_, _, _, res, _ := core.ParseARN(arn)
	for _, d := range s.acct(c).Detectors {
		if d.ID == strings.TrimPrefix(res, "anomaly-detector:") {
			return d, nil
		}
	}
	return nil, noDetector(arn)
}

func (s *Service) createLogAnomalyDetector(c *core.Ctx, in *struct {
	LogGroupArnList                                  []string
	DetectorName, EvaluationFrequency, FilterPattern string
	KmsKeyId                                         *string
	AnomalyVisibilityTime                            int
	Tags                                             map[string]string
}) (any, error) {
	if len(in.LogGroupArnList) == 0 {
		return nil, validation("LogGroupArn(s) must be provided.")
	}
	kms := ""
	if in.KmsKeyId != nil { // an empty key is bad input, not a missing one
		kms = *in.KmsKeyId
		if len(kms) > 256 {
			return nil, invalidParam("1 validation error detected: Value at 'kmsKeyId' failed to satisfy constraint: Member must have length less than or equal to 256")
		}
		if !kmsKeyRe.MatchString(kms) {
			return nil, invalidParam("1 validation error detected: Value at 'kmsKeyId' failed to satisfy constraint: Member must satisfy regular expression pattern: %s", kmsKeyRe)
		}
		if p := strings.Split(kms, ":"); p[3] == "" || p[4] == "" { // a key ARN always names its region and account
			return nil, invalidParam("The specified KMS Key Id could not be found.")
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, ref := range in.LogGroupArnList {
		if _, err := s.group(c, ref, ""); err != nil {
			return nil, core.Errorf(400, "ResourceNotFoundException", "Log group '%s' for owner '%s' cannot be found.", ref, c.Account)
		}
	}
	now := time.Now().UnixMilli()
	d := &Detector{ID: core.UUID(), Name: in.DetectorName, Groups: in.LogGroupArnList, Frequency: cmpOrStr(in.EvaluationFrequency, "FIVE_MIN"),
		Filter: in.FilterPattern, Kms: kms, Visibility: cmpOrInt(in.AnomalyVisibilityTime, 7), Created: now, Updated: now}
	a := s.acct(c)
	a.Detectors[d.ID] = d
	a.setTags(d.arn(c), in.Tags)
	return map[string]any{"anomalyDetectorArn": d.arn(c)}, nil
}

func cmpOrStr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func cmpOrInt(a, b int) int {
	if a != 0 {
		return a
	}
	return b
}

func (s *Service) getLogAnomalyDetector(c *core.Ctx, in *struct{ AnomalyDetectorArn string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.detector(c, in.AnomalyDetectorArn)
	if err != nil {
		return nil, err
	}
	return d.out(c, false), nil
}

func (s *Service) deleteLogAnomalyDetector(c *core.Ctx, in *struct{ AnomalyDetectorArn string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.detector(c, in.AnomalyDetectorArn)
	if err != nil {
		return nil, err
	}
	a := s.acct(c)
	delete(a.Tags, d.arn(c))
	delete(a.Detectors, d.ID)
	return map[string]any{}, nil
}

func (s *Service) updateLogAnomalyDetector(c *core.Ctx, in *struct {
	AnomalyDetectorArn, EvaluationFrequency, FilterPattern string
	AnomalyVisibilityTime                                  int
	Enabled                                                *bool
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.detector(c, in.AnomalyDetectorArn)
	if err != nil {
		return nil, err
	}
	if in.Enabled != nil {
		d.Paused = !*in.Enabled
	}
	d.Frequency = cmpOrStr(in.EvaluationFrequency, d.Frequency)
	d.Filter = cmpOrStr(in.FilterPattern, d.Filter)
	d.Visibility = cmpOrInt(in.AnomalyVisibilityTime, d.Visibility)
	d.Updated = time.Now().UnixMilli()
	return map[string]any{}, nil
}

func (s *Service) listLogAnomalyDetectors(c *core.Ctx, in *struct {
	FilterLogGroupArn, NextToken string
	Limit                        int
}) (any, error) {
	if f := in.FilterLogGroupArn; f != "" {
		if !filterArnRe.MatchString(f) {
			return nil, invalidParam("1 validation error detected: Value '%s' at 'filterLogGroupArn' failed to satisfy constraint: Member must satisfy regular expression pattern: [\\w#+=/:,.@-]*", f)
		}
		if !looksLikeARN(f) {
			return nil, invalidParam("Invalid ARN")
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	all := []map[string]any{}
	for _, id := range core.SortedKeys(s.acct(c).Detectors) {
		d := s.acct(c).Detectors[id]
		if f := strings.TrimSuffix(in.FilterLogGroupArn, ":*"); f == "" || containsStr(d.Groups, f) || containsStr(d.Groups, f+":*") {
			all = append(all, d.out(c, true))
		}
	}
	start, end, next, err := page(len(all), in.NextToken, in.Limit, 50)
	if err != nil {
		return nil, err
	}
	res := map[string]any{"anomalyDetectors": all[start:end]}
	if next != "" {
		res["nextToken"] = next
	}
	return res, nil
}

func containsStr(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func (s *Service) listAnomalies(c *core.Ctx, in *struct {
	AnomalyDetectorArn, NextToken string
	Limit                         *int
}) (any, error) {
	if in.Limit != nil && *in.Limit < 1 {
		return nil, invalidParam("1 validation error detected: Value at 'limit' failed to satisfy constraint: Member must have value greater than or equal to 1")
	}
	if in.AnomalyDetectorArn != "" {
		s.mu.Lock()
		defer s.mu.Unlock()
		if _, err := s.detector(c, in.AnomalyDetectorArn); err != nil {
			return nil, err
		}
	}
	return map[string]any{"anomalies": []any{}}, nil
}

func (s *Service) updateAnomaly(c *core.Ctx, in *struct {
	AnomalyDetectorArn, AnomalyId, PatternId string
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.detector(c, in.AnomalyDetectorArn); err != nil {
		return nil, err
	}
	if in.AnomalyId != "" { // pogi finds no anomalies, so no id matches
		return nil, core.Errorf(400, "ResourceNotFoundException", "No matching anomaly found for anomalyId: %s", in.AnomalyId)
	}
	return map[string]any{}, nil
}
