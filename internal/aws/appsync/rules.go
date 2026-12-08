package appsync

import (
	"encoding/json"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/nrndev/pogi/internal/core"
)

// The rules AppSync enforces itself on a GraphQL API, a resolver and a function, worded as AWS does.
// The generic limit checker skips these members (limitSkip in internal/aws/generic/limits.go).

var (
	fnIDRE    = regexp.MustCompile(`^[a-z0-9]{26}$`)
	lambdaARN = regexp.MustCompile(`^arn:aws(?:-[a-z]+)*:lambda:[a-z0-9-]+:(\d{12}):function:.+$`)
)

// checkLimits checks the numeric limits and metrics settings of a GraphQL API.
func (cfg *apiConfig) checkLimits() error {
	if cfg.QueryDepthLimit < 0 || cfg.QueryDepthLimit > 75 {
		return badRequest("Invalid queryDepthLimit given. Must fall within range 0 to 75")
	}
	if cfg.ResolverCountLimit < 0 || cfg.ResolverCountLimit > 10000 {
		return badRequest("Invalid resolverLimit given. Must fall within range 0 to 10,000")
	}
	if len(cfg.EnhancedMetricsConfig) > 0 && string(cfg.EnhancedMetricsConfig) != "null" {
		var raw struct {
			D string `json:"dataSourceLevelMetricsBehavior"`
			R string `json:"resolverLevelMetricsBehavior"`
			O string `json:"operationLevelMetricsConfig"`
		}
		json.Unmarshal(cfg.EnhancedMetricsConfig, &raw)
		switch {
		case raw.D != "FULL_REQUEST_DATA_SOURCE_METRICS" && raw.D != "PER_DATA_SOURCE_METRICS":
			return badRequest("Invalid dataSourceLevelMetricsBehavior given.")
		case raw.R != "FULL_REQUEST_RESOLVER_METRICS" && raw.R != "PER_RESOLVER_METRICS":
			return badRequest("Invalid resolverLevelMetricBehavior given.")
		case raw.O != "ENABLED" && raw.O != "DISABLED":
			return badRequest("Invalid operationLevelMetricConfig given.")
		}
	}
	if l := cfg.LambdaAuthorizerConfig; l != nil {
		switch {
		case l.AuthorizerResultTtlInSeconds > 3600:
			return badRequest("Authorizer result TTL cannot be > 3600")
		case l.AuthorizerResultTtlInSeconds < 0:
			return badRequest("Authorizer result TTL cannot be < 0")
		}
	}
	return nil
}

// checkOIDC checks the OpenID Connect settings of the default and the additional providers.
func (cfg *apiConfig) checkOIDC() error {
	seen := map[string]bool{cfg.AuthenticationType: true}
	if cfg.AuthenticationType == "OPENID_CONNECT" && cfg.OpenIDConnectConfig == nil {
		return badRequest("OpenID Connect Config missing")
	}
	if err := checkIssuer(cfg.OpenIDConnectConfig); err != nil {
		return err
	}
	for i, p := range cfg.AdditionalAuthenticationProviders {
		switch {
		case seen[p.AuthenticationType]:
			return badRequest("Authentication type %s for additional authentication provider %d already specified on the API. It can only be specified once.", p.AuthenticationType, i+1)
		case p.AuthenticationType == "OPENID_CONNECT" && p.OpenIDConnectConfig == nil:
			return badRequest("OpenID Connect Config is missing for additional authentication provider %d", i+1)
		}
		seen[p.AuthenticationType] = true
		if err := checkIssuer(p.OpenIDConnectConfig); err != nil {
			return err
		}
	}
	return nil
}

func checkIssuer(o *oidcConfig) error {
	if o == nil {
		return nil
	}
	if u, err := url.Parse(o.Issuer); err != nil || u.Scheme == "" || u.Host == "" {
		return badRequest("Issuer is not a valid URL")
	}
	return nil
}

// checkBatching checks maxBatchSize, sync, caching and metrics settings of a resolver or function
// that runs on data source ds (nil for a pipeline resolver).
func checkBatching(c *core.Ctx, ds *DataSource, maxBatch int, sync, caching json.RawMessage, metrics, kind string, isResolver bool) error {
	switch {
	case maxBatch < 0 || maxBatch > 2000:
		return badRequest("Invalid value for maxBatchSize. Must be between 0 and 2000 (inclusive)")
	case maxBatch > 0 && ds != nil && ds.Type != "AWS_LAMBDA":
		return badRequest("maxBatchSize is not supported for this data source.")
	case isResolver && kind != "" && kind != "UNIT" && kind != "PIPELINE":
		return badRequest("Invalid Resolver kind.")
	case metrics != "" && metrics != "ENABLED" && metrics != "DISABLED":
		return badRequest("Invalid metricsConfig for resolver given.")
	}
	if len(sync) > 0 && string(sync) != "null" {
		var sc struct {
			Handler string `json:"conflictHandler"`
			Lambda  *struct {
				Arn string `json:"lambdaConflictHandlerArn"`
			} `json:"lambdaConflictHandlerConfig"`
		}
		json.Unmarshal(sync, &sc)
		if sc.Handler != "" && !slices.Contains([]string{"OPTIMISTIC_CONCURRENCY", "LAMBDA", "AUTOMERGE", "NONE"}, sc.Handler) {
			return badRequest("Conflict Handler specified must be a valid Conflict Handler type.")
		}
		if sc.Handler == "LAMBDA" {
			if sc.Lambda == nil {
				return badRequest("Lambda config must not be null when configuring Lambda as the conflict handler.")
			}
			if m := lambdaARN.FindStringSubmatch(sc.Lambda.Arn); m == nil || m[1] != c.Account {
				return badRequest("LambdaConflictHandlerArn is not a valid Lambda Arn in the calling account.")
			}
		}
		if ds != nil && ds.Type != "AMAZON_DYNAMODB" {
			return badRequest("SyncConfig can only be specified for a resolver attached to a DynamoDB data source.")
		}
		if ds != nil && isResolver {
			var d struct {
				Versioned bool `json:"versioned"`
			}
			json.Unmarshal(ds.DynamodbConfig, &d)
			if !d.Versioned {
				return badRequest("Data source must be configured for versioned items when specifying SyncConfig on the resolver.")
			}
		}
	}
	if len(caching) > 0 && string(caching) != "null" {
		var cc struct {
			TTL  int64    `json:"ttl"`
			Keys []string `json:"cachingKeys"`
		}
		json.Unmarshal(caching, &cc)
		for _, k := range cc.Keys {
			if !slices.ContainsFunc([]string{"$context.args", "$context.arguments", "$context.identity", "$context.source"}, func(p string) bool { return strings.HasPrefix(k, p) }) {
				return badRequest("Caching keys need to start with $context.args, $context.arguments, $context.identity, or $context.source.")
			}
		}
		if cc.TTL < 1 || cc.TTL > 3600 {
			return badRequest(ttlMsg)
		}
	}
	return nil
}

// checkFunctionID refuses an id that cannot be a function id; AWS answers it 400, not 404.
func checkFunctionID(id string) error {
	if !fnIDRE.MatchString(id) {
		return badRequest("The Function Id is invalid. Please refer to the documentation for more details.")
	}
	return nil
}
