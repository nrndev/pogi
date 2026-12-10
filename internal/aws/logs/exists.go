package logs

import "strings"

// GroupExists reports whether the log group exists; ref is its name or its ARN. Other services that
// name a log group (CloudWatch log alarms) check it here.
func (s *Service) GroupExists(account, region, ref string) bool {
	name := strings.TrimSuffix(ref, ":*")
	if i := strings.Index(name, ":log-group:"); i >= 0 {
		name = name[i+len(":log-group:"):]
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.st.Groups[key(account, region, name)] != nil
}
