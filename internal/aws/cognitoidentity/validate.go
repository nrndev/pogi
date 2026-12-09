package cognitoidentity

import (
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/nrndev/pogi/internal/core"
)

var tagChars = regexp.MustCompile(`^[\p{L}\p{Z}\p{N}_.:/=+\-@]*$`)

// checkTags checks the characters of tags and refuses AWS's own "aws:" keys; the lengths are checked
// by the shared input check (limitrules.go).
func checkTags(tags map[string]string) error {
	for k, v := range tags {
		if strings.HasPrefix(strings.ToLower(k), "aws:") {
			return invalid("Caller is an end user and not allowed to mutate system tags")
		}
		if !tagChars.MatchString(k) || !tagChars.MatchString(v) {
			return invalid("Tags can only contain letters, numbers, spaces, and the following special characters: _ . : / = + - @")
		}
	}
	return nil
}

// checkPoolInput checks the tags of a Create or Update request.
func checkPoolInput(in *poolShape) error {
	if len(in.IdentityPoolTags) > 50 {
		return invalid("The resultant tag set must not have more than 50 user tags.")
	}
	return checkTags(in.IdentityPoolTags)
}

// ---- principal tags ----

// PrincipalTags maps token claims to the session tags of a provider's identities.
type PrincipalTags struct {
	UseDefaults bool              `json:"useDefaults"`
	Tags        map[string]string `json:"tags"`
}

var defaultPrincipalTags = map[string]string{"username": "sub", "client": "aud"}

// providerKnown reports whether p lets provider sign in.
func (p Pool) providerKnown(provider string) bool {
	_, social := p.SupportedLoginProviders[provider]
	return social || provider == p.DeveloperProviderName && provider != "" ||
		slices.ContainsFunc(p.CognitoIdentityProviders, func(x Provider) bool { return x.ProviderName == provider }) ||
		slices.ContainsFunc(p.OpenIdConnectProviderARNs, func(arn string) bool { return strings.HasSuffix(arn, ":oidc-provider/"+provider) }) ||
		slices.Contains(p.SamlProviderARNs, provider)
}

func (s *Service) setPrincipalTags(c *core.Ctx, in *struct {
	IdentityPoolId, IdentityProviderName string
	UseDefaults                          *bool
	PrincipalTags                        map[string]string
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, err := s.pool(in.IdentityPoolId)
	if err != nil {
		return nil, err
	}
	if in.IdentityProviderName == p.DeveloperProviderName || !p.providerKnown(in.IdentityProviderName) {
		return nil, invalid("Provider %s not configured for Identity Pool", in.IdentityProviderName)
	}
	pt := &PrincipalTags{UseDefaults: in.UseDefaults != nil && *in.UseDefaults, Tags: in.PrincipalTags}
	if pt.UseDefaults { // the defaults replace any mapping sent with them
		pt.Tags = defaultPrincipalTags
	}
	if pt.Tags == nil {
		pt.Tags = map[string]string{}
	}
	all := maps.Clone(p.PrincipalTags)
	if all == nil {
		all = map[string]*PrincipalTags{}
	}
	all[in.IdentityProviderName] = pt
	p.PrincipalTags = all
	return principalOut(in.IdentityPoolId, in.IdentityProviderName, pt), nil
}

func principalOut(pool, provider string, pt *PrincipalTags) map[string]any {
	return map[string]any{"IdentityPoolId": pool, "IdentityProviderName": provider, "PrincipalTags": pt.Tags, "UseDefaults": pt.UseDefaults}
}

func (s *Service) getPrincipalTags(c *core.Ctx, in *struct{ IdentityPoolId, IdentityProviderName string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, err := s.pool(in.IdentityPoolId)
	if err != nil {
		return nil, err
	}
	pt := p.PrincipalTags[in.IdentityProviderName]
	if pt == nil {
		return nil, notFound("No Principal Tags configured for Provider %s", in.IdentityProviderName)
	}
	return principalOut(in.IdentityPoolId, in.IdentityProviderName, pt), nil
}
