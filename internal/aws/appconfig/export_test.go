package appconfig

import "time"

// ForgetPollWait lets every poll token be used now, so a test can poll without waiting out the interval.
func (s *Service) ForgetPollWait() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, ss := range s.st.Sessions {
		ss.NotBefore = time.Time{}
	}
}
