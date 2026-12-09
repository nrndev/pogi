package appconfig

import (
	"net/http"

	"github.com/nrndev/pogi/internal/core"
)

// AccountSettings are an account's AppConfig settings.
type AccountSettings struct {
	DeletionProtection struct {
		Enabled                   bool
		ProtectionPeriodInMinutes int
	}
	VendedMetrics struct{ Enabled bool }
}

func (s *Service) getSettings(c *core.Ctx, r *http.Request) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.settings(c), nil
}

// settings are the account's settings, or AWS's defaults; lock held.
func (s *Service) settings(c *core.Ctx) AccountSettings {
	if v, ok := s.st.Settings[c.Account]; ok {
		return *v
	}
	var out AccountSettings
	out.DeletionProtection.ProtectionPeriodInMinutes = 60
	return out
}

func (s *Service) updateSettings(c *core.Ctx, r *http.Request) (any, error) {
	var in struct {
		DeletionProtection *struct {
			Enabled                   *bool
			ProtectionPeriodInMinutes *int
		}
		VendedMetrics *struct{ Enabled *bool }
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.settings(c)
	if d := in.DeletionProtection; d != nil {
		if d.Enabled != nil {
			out.DeletionProtection.Enabled = *d.Enabled
		}
		if d.ProtectionPeriodInMinutes != nil {
			out.DeletionProtection.ProtectionPeriodInMinutes = *d.ProtectionPeriodInMinutes
		}
	}
	if v := in.VendedMetrics; v != nil && v.Enabled != nil {
		out.VendedMetrics.Enabled = *v.Enabled
	}
	if s.st.Settings == nil {
		s.st.Settings = map[string]*AccountSettings{}
	}
	s.st.Settings[c.Account] = &out
	return out, nil
}
