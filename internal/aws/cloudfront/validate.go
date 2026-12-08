package cloudfront

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/nrndev/pogi/internal/core"
)

// What CloudFront refuses in a DistributionConfig before it looks at any other resource.
// Messages are AWS's, from the recorded exchanges.

var (
	rootObject = regexp.MustCompile(`^[a-zA-Z0-9_\-.*$/~"'&]*$`)
	// countries are the ISO 3166-1 alpha-2 codes a geo restriction accepts.
	countries = strings.Fields(`AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ
		CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY
		HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ
		NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ
		UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW`)
	errorCodesAllowed = []int{400, 403, 404, 405, 414, 416, 500, 501, 502, 503, 504}
	groupCodes        = []int{400, 403, 404, 416, 429, 500, 502, 503, 504}
	// blockedHeaders cannot be an origin custom header (an X-Amz-, X-Edge- or X-Real- name is blocked too).
	blockedHeaders = strings.Fields(`accept-encoding accept-charset authorization connection content-length cookie host if-match if-modified-since
		if-none-match if-range if-unmodified-since max-forwards pragma proxy-authorization proxy-connection range request-range te trailer
		transfer-encoding upgrade via x-forwarded-for x-forwarded-proto`)
)

func mismatch(what string, declared, actual int) error {
	return core.Errorf(400, "InconsistentQuantities", "The specified quantity of %s (%d) does not match the actual quantity supplied (%d).", what, declared, actual)
}

// validate checks what a DistributionConfig says about itself: sizes, ranges, allowed
// values and quantities that match their lists. References to other resources are
// checked by check.
func validate(cfg *distConfig) error {
	if cfg.OriginsQ != nil && *cfg.OriginsQ != len(cfg.Origins) {
		return mismatch("Origins", *cfg.OriginsQ, len(cfg.Origins))
	}
	if cfg.BehaviorsQ != nil && *cfg.BehaviorsQ != len(cfg.Behaviors) {
		return mismatch("CacheBehaviors", *cfg.BehaviorsQ, len(cfg.Behaviors))
	}
	if cfg.DefaultRootObject != "" && !rootObject.MatchString(cfg.DefaultRootObject) {
		return core.Errorf(400, "InvalidDefaultRootObject", `The parameter DefaultRootObject can only contain these characters: [a-zA-Z0-9_-.*$/~"'&]`)
	}
	if g := cfg.Restrictions; g.Type == "whitelist" || g.Type == "blacklist" {
		if len(g.Locations) == 0 {
			return core.Errorf(400, "InvalidGeoRestrictionParameter", "Your request contains invalid Restriction parameters.")
		}
		for _, l := range g.Locations {
			if !slices.Contains(countries, l) {
				return core.Errorf(400, "InvalidLocationCode", "Your request contains one or more invalid location codes.")
			}
		}
	}
	headers := 0
	for _, o := range cfg.Origins {
		if o.ConnectionAttempts != nil && (*o.ConnectionAttempts < 1 || *o.ConnectionAttempts > 3) {
			return invalid("The parameter Origin connection attempts  out of range: [1,3].")
		}
		if o.ConnectionTimeout != nil && (*o.ConnectionTimeout < 1 || *o.ConnectionTimeout > 10) {
			return invalid("The parameter Origin connection timeout  out of range: [1,10].")
		}
		if o.Custom != nil {
			if t := o.Custom.OriginReadTimeout; t != 0 && (t < 1 || t > 60) {
				return core.Errorf(400, "InvalidOriginReadTimeout", "Your request of setting originReadTimeout is not within the valid range.")
			}
			if t := o.Custom.OriginKeepaliveTimeout; t != 0 && (t < 1 || t > 60) {
				return core.Errorf(400, "InvalidOriginKeepaliveTimeout", "Your request of setting originKeepaliveTimeout is not within the valid range.")
			}
		}
		if o.S3 != nil && o.S3.OriginAccessIdentity != "" && o.OriginAccessControlId != "" {
			return core.Errorf(400, "IllegalOriginAccessConfiguration", "Cannot use both Origin Access Control and Origin Access Identity on an origin")
		}
		seen := map[string]bool{}
		for _, h := range o.Headers {
			n := strings.ToLower(h.HeaderName)
			switch {
			case slices.Contains(blockedHeaders, n) || strings.HasPrefix(n, "x-amz-") || strings.HasPrefix(n, "x-edge-") || strings.HasPrefix(n, "x-real-"):
				return invalid("The parameter HeaderName : %s is not allowed.", h.HeaderName)
			case seen[n]:
				return invalid("The parameter HeaderName : %s is invalid as it is a duplicate.", h.HeaderName)
			}
			seen[n] = true
			headers++
		}
	}
	if headers > 30 {
		return core.Errorf(400, "TooManyOriginCustomHeaders", "Your request contains more OriginCustomHeaders than allowed per distribution.")
	}
	for _, g := range cfg.OriginGroups {
		for _, c := range g.Codes {
			if !slices.Contains(groupCodes, c) {
				return invalid("The parameter StatusCodes cannot include [%d] status codes for an origin group. Valid status codes are the following: [400, 403, 404, 416, 429, 500, 502, 503, 504].", c)
			}
		}
	}
	if err := cfg.Default.validate("distributionConfig.defaultCacheBehavior"); err != nil {
		return err
	}
	for i, b := range cfg.Behaviors {
		if err := b.validate(fmt.Sprintf("distributionConfig.cacheBehaviors.items.%d.member", i+1)); err != nil {
			return err
		}
	}
	for _, e := range cfg.ErrorResponses {
		switch {
		case !slices.Contains(errorCodesAllowed, e.ErrorCode):
			return invalid("The parameter ErrorCode is invalid.")
		case e.ResponseCode != "" && !validStatus(e.ResponseCode):
			return invalid("The parameter ResponseCode is invalid.")
		case e.ResponsePagePath != "" && !strings.HasPrefix(e.ResponsePagePath, "/"):
			return invalid("The parameter ResponsePagePath is invalid.")
		}
	}
	return nil
}

func validStatus(s string) bool {
	var n int
	_, err := fmt.Sscanf(s, "%d", &n)
	return err == nil && fmt.Sprint(n) == s && n >= 200 && n <= 599
}

var functionARN = regexp.MustCompile(`^arn:aws(-[a-z]+)*:cloudfront::[0-9]{12}:function/[a-zA-Z0-9-_]{1,64}$`)

// malformed is the error CloudFront's request parser gives for a value outside its model.
func malformed(value, path, rule string) error {
	return core.Errorf(400, "MalformedXML", "1 validation error detected: Value '%s' at '%s' failed to satisfy constraint: Member must satisfy %s", value, path, rule)
}

func (b *behavior) validate(path string) error {
	if b.CachePolicyId == "" && b.Forwarded == nil {
		return invalid("The parameter MinTTL is required.")
	}
	if b.CachePolicyId == "" && b.MinTTL == nil {
		return invalid("The parameter MinTTL is required.")
	}
	if b.MinTTL != nil && b.MaxTTL != nil && *b.MinTTL > *b.MaxTTL {
		return core.Errorf(400, "InvalidTTLOrder", "MinTTL should be less than or equal to MaxTTL")
	}
	if f := b.Forwarded; f != nil && !f.QueryString && len(f.QueryKeys) > 0 {
		return invalid("The parameter QueryString cannot be false if query strings are set in QueryStringCacheKeys.")
	}
	for i, f := range b.Functions {
		at := fmt.Sprintf("%s.functionAssociations.items.%d.member.", path, i+1)
		switch {
		case !functionARN.MatchString(f.FunctionARN):
			return malformed(f.FunctionARN, at+"functionARN", `regular expression pattern: arn:aws(-[a-z]+)*:cloudfront::[0-9]{12}:function\/[a-zA-Z0-9-_]{1,64}`)
		case f.EventType != "viewer-request" && f.EventType != "viewer-response":
			e := malformed(f.EventType, at+"eventType", "value set: [viewer-request, viewer-response]")
			ae := core.AsError(e)
			ae.Msg = strings.Replace(ae.Msg, "1 validation error ", "1 validation errors ", 1)
			return ae
		}
	}
	if b.FunctionsQ != nil && *b.FunctionsQ != len(b.Functions) {
		return mismatch("FunctionAssociations", *b.FunctionsQ, len(b.Functions))
	}
	return nil
}

var tenantParam = regexp.MustCompile(`\{\{([A-Za-z0-9_-]+)\}\}`)

// tenantDoc is what the multi-tenant rules read of a DistributionConfig.
type tenantDoc struct {
	Mode   string   `xml:"ConnectionMode"`
	IPv6   string   `xml:"IsIPV6Enabled"`
	Paths  []string `xml:"Origins>Items>Origin>OriginPath"`
	Params []struct {
		Name     string `xml:"Name"`
		Required string `xml:"Definition>StringSchema>Required"`
		Default  string `xml:"Definition>StringSchema>DefaultValue"`
	} `xml:"TenantConfig>ParameterDefinitions>member"`
}

func readTenantDoc(cfg string) (t tenantDoc) {
	_ = parse(cfg, &t)
	return t
}

// tenantRules holds a config as sent (before defaults) to what multi-tenant distributions allow.
// prior is the stored config on an update.
func tenantRules(cfg, prior string) error {
	t := readTenantDoc(cfg)
	tenant := t.Mode == "tenant-only"
	if prior != "" && (readTenantDoc(prior).Mode == "tenant-only") != tenant {
		return core.Errorf(400, "IllegalUpdate", "You can't update the ConnectionMode field for this distribution.")
	}
	if !tenant {
		if strings.Contains(cfg, "<TenantConfig") {
			return invalid("The parameter TenantConfig cannot be set for a direct distribution.")
		}
		if slices.ContainsFunc(t.Paths, func(p string) bool { return tenantParam.MatchString(p) }) {
			return invalid("The parameter originPath contains one or more parameters that are not valid.")
		}
		return nil
	}
	if strings.Contains(cfg, "<ForwardedValues") {
		return invalid("You can't specify the ForwardedValues field for a multi-tenant distribution.")
	}
	if t.IPv6 == "true" {
		return invalid("You can't specify the IsIPV6Enabled field for a multi-tenant distribution.")
	}
	for _, p := range t.Paths {
		for _, m := range tenantParam.FindAllStringSubmatch(p, -1) {
			if !slices.ContainsFunc(t.Params, func(d struct {
				Name     string `xml:"Name"`
				Required string `xml:"Definition>StringSchema>Required"`
				Default  string `xml:"Definition>StringSchema>DefaultValue"`
			}) bool {
				return d.Name == m[1]
			}) {
				return invalid("A parameter in the DistributionConfig doesn't exist in the ParameterDefinitions list. Remove the parameter and try again.")
			}
		}
	}
	return nil
}
