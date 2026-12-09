package sns

import (
	"fmt"
	"math/rand/v2"
	"regexp"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// The SMS sandbox: every account starts in it. A number added to it is Pending until its one-time password
// is verified. pogi sends the password to the outbox (as an SMS), where a test can read it.

type sandboxNumber struct {
	Status string `json:"status"` // Pending or Verified
	OTP    string `json:"otp"`
}

var (
	sandboxPattern = regexp.MustCompile(`^(\+[0-9]{8,}|[0-9]{0,9})$`)
	e164           = regexp.MustCompile(`^\+[1-9][0-9]{7,14}$`)
)

// sandbox returns the numbers of an account and region; lock held.
func (s *Service) sandbox(c *core.Ctx) map[string]*sandboxNumber {
	k := c.Account + "/" + c.Region
	if s.st.Sandbox == nil {
		s.st.Sandbox = map[string]map[string]*sandboxNumber{}
	}
	if s.st.Sandbox[k] == nil {
		s.st.Sandbox[k] = map[string]*sandboxNumber{}
	}
	return s.st.Sandbox[k]
}

func (s *Service) sandboxStatus(c *core.Ctx, _ *struct{}) (any, error) {
	return map[string]bool{"IsInSandbox": true}, nil
}

func (s *Service) createSandboxNumber(c *core.Ctx, in *struct{ PhoneNumber, LanguageCode string }) (any, error) {
	downstream := func(why string) error {
		return invalid("%s (Service: PinpointSmsVoiceV2, Status Code: 400, Request ID: %s)", why, core.UUID())
	}
	switch {
	case !sandboxPattern.MatchString(in.PhoneNumber):
		return nil, core.Errorf(400, "ValidationError", "1 validation error detected: Value at 'phoneNumber' failed to satisfy constraint: Member must satisfy regular expression pattern: ^(\\+[0-9]{8,}|[0-9]{0,9})$")
	case strings.HasPrefix(in.PhoneNumber, "+0"):
		return nil, downstream("The following parameter is null, empty or invalid: ['destinationPhoneNumber']")
	case !e164.MatchString(in.PhoneNumber):
		return nil, downstream(`Validation Error Occurred - Reason="INVALID_PARAMETER" Fields="destinationPhoneNumber"`)
	}
	otp := fmt.Sprintf("%06d", rand.IntN(1_000_000))
	s.mu.Lock()
	n := s.sandbox(c)
	if n[in.PhoneNumber] == nil {
		n[in.PhoneNumber] = &sandboxNumber{Status: "Pending"}
	}
	n[in.PhoneNumber].OTP = otp
	s.mu.Unlock()
	s.record(note{id: core.UUID(), account: c.Account, region: c.Region, protocol: "sms", endpoint: in.PhoneNumber,
		msg: "Your verification code is " + otp, at: time.Now().UTC()})
	return struct{}{}, nil
}

func (s *Service) verifySandboxNumber(c *core.Ctx, in *struct{ PhoneNumber, OneTimePassword string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := s.sandbox(c)[in.PhoneNumber]
	switch {
	case n == nil:
		return nil, core.Errorf(404, "ResourceNotFound", "Resource does not exist")
	case n.OTP != in.OneTimePassword:
		return nil, core.Errorf(400, "VerificationException", "Verification code has expired, cannot verify the destination phone number.")
	}
	n.Status = "Verified"
	return struct{}{}, nil
}

func (s *Service) deleteSandboxNumber(c *core.Ctx, in *struct{ PhoneNumber string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := s.sandbox(c)
	if n[in.PhoneNumber] == nil {
		return nil, core.Errorf(404, "ResourceNotFound", "Resource does not exist")
	}
	delete(n, in.PhoneNumber)
	return struct{}{}, nil
}

type sandboxItem struct{ PhoneNumber, Status string }

func (s *Service) listSandboxNumbers(c *core.Ctx, in *struct {
	NextToken  string
	MaxResults int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := s.sandbox(c)
	keys, next, err := page(core.SortedKeys(n), in.NextToken, in.MaxResults)
	if err != nil {
		return nil, err
	}
	out := struct {
		PhoneNumbers []sandboxItem `query:",empty"`
		NextToken    string
	}{NextToken: next}
	for _, k := range keys {
		out.PhoneNumbers = append(out.PhoneNumbers, sandboxItem{k, n[k].Status})
	}
	return &out, nil
}

// listOrigination: pogi has no origination numbers.
func (s *Service) listOrigination(c *core.Ctx, _ *struct{}) (any, error) {
	return struct {
		PhoneNumbers []string `query:",empty"`
	}{}, nil
}

func (s *Service) listOptedOut(c *core.Ctx, _ *struct{}) (any, error) {
	return struct {
		PhoneNumbers []string `json:"phoneNumbers" query:",empty"`
	}{}, nil
}

func (s *Service) optIn(c *core.Ctx, in *struct {
	PhoneNumber string `json:"phoneNumber"`
}) (any, error) {
	if !phone.MatchString(in.PhoneNumber) {
		return nil, invalid("PhoneNumber")
	}
	return struct{}{}, nil
}
