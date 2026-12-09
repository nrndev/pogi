package ssm

import (
	"regexp"

	"github.com/nrndev/pogi/internal/core"
)

// Just-In-Time node access is never switched on in pogi, so both calls end in the error AWS gives
// for an account without it.
func notEnabled() error {
	return validation("Just-In-Time Node Access service is not enabled in this account.")
}

const accessTargetText = `^(?:arn:aws:ec2:[a-z\-0-9]+:[0-9]{12}:instance\/i-[a-f0-9]{8,17}|arn:aws:ssm:[a-z\-0-9]+:[0-9]{12}:managed-instance\/mi-[a-f0-9]{17}|i-[0-9a-f]{8,17}|mi-[0-9a-f]{17})$`

var accessTargetRe = regexp.MustCompile(accessTargetText)

func (s *Service) startAccessRequest(c *core.Ctx, in *struct {
	Reason  string
	Targets []struct {
		Key    string
		Values []string
	}
}) (any, error) {
	for i, t := range in.Targets {
		for _, v := range t.Values {
			if !accessTargetRe.MatchString(v) {
				return nil, validation("1 validation error detected: Value at 'targets.%d.member.values' failed to satisfy constraint: Member must satisfy constraint: [Member must satisfy regular expression pattern: %s]", i+1, accessTargetText)
			}
		}
	}
	return nil, notEnabled()
}

func (s *Service) getAccessToken(c *core.Ctx, in *struct{ AccessRequestId string }) (any, error) {
	return nil, notEnabled()
}
