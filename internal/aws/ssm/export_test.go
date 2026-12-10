package ssm

import "time"

// AgeDeletedOps moves the deletion time of every deleted OpsItem back by d, so a test need not wait for it.
func (s *Service) AgeDeletedOps(d time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, o := range s.st.OpsItems {
		if o.Deleting {
			o.DeletedAt = o.DeletedAt.Add(-d)
		}
	}
}
