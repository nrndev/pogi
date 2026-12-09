package elasticache

import (
	"regexp"
	"strings"

	"github.com/nrndev/pogi/internal/core"
)

const idRule = "Identifiers must begin with a letter; must contain only ASCII letters, digits, and hyphens; and must not end with a hyphen or contain two consecutive hyphens."

var idRe = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9-]*$`)

func idOK(id string) bool {
	return idRe.MatchString(id) && !strings.HasSuffix(id, "-") && !strings.Contains(id, "--")
}

func tooLong(param string, max int) error {
	return invalid("The parameter %s is not a valid identifier because it is longer than %d characters.", param, max)
}

func badID(param string) error {
	return invalid("The parameter %s is not a valid identifier. %s", param, idRule)
}

// clusterID checks a cache cluster id.
func clusterID(id string) error {
	switch {
	case len(id) > 50:
		return tooLong("CacheClusterIdentifier", 50)
	case !idOK(id):
		return badID("CacheClusterIdentifier")
	}
	return nil
}

// How the operations word an overlong replication group id.
type rgCheck int

const (
	rgCreate   rgCheck = iota // "Replication Group ID cannot be longer than 40 characters."
	rgDescribe                // the same, for 50
	rgModify                  // "The parameter ReplicationGroupId is not a valid identifier because it is longer than 40 characters."
)

func rgID(id string, k rgCheck) error {
	switch {
	case k == rgCreate && len(id) > 40:
		return invalid("Replication Group ID cannot be longer than 40 characters.")
	case k == rgDescribe && len(id) > 50:
		return invalid("Replication Group ID cannot be longer than 50 characters.")
	case k == rgModify && len(id) > 40:
		return tooLong("ReplicationGroupId", 40)
	case !idOK(id):
		return invalid("Replication Group ID specified is not a valid identifier. %s", idRule)
	}
	return nil
}

var windowRe = regexp.MustCompile(`^(?i)(mon|tue|wed|thu|fri|sat|sun):([01][0-9]|2[0-3]):[0-5][0-9]-(mon|tue|wed|thu|fri|sat|sun):([01][0-9]|2[0-3]):[0-5][0-9]$`)

// checkWindow validates a preferred maintenance window.
func checkWindow(w string) error {
	if w != "" && !windowRe.MatchString(w) {
		return invalid("Invalid maintenance window format. Should be specified as a range ddd:hh24:mi-ddd:hh24:mi (24H Clock UTC). Example: Sun:23:15-Mon:03:15")
	}
	return nil
}

var snapWindowRe = regexp.MustCompile(`^([01][0-9]|2[0-3]):[0-5][0-9]-([01][0-9]|2[0-3]):[0-5][0-9]$`)

func checkSnapWindow(w string) error {
	if w != "" && !snapWindowRe.MatchString(w) {
		return invalid("Invalid snapshot window format. Should be specified as a range hh24:mi-hh24:mi (24H Clock UTC). Example: 05:00-09:00")
	}
	return nil
}

// checkNodeType validates a cache node type.
func checkNodeType(t string) error {
	if !validNodeType(t) {
		return invalid("Invalid Cache Node Type: %s.", t)
	}
	return nil
}

// checkVersion validates an engine and its version for a new or changed cache.
func checkVersion(engine, v string) error {
	if v != "" && !engineVersionOK(engine, v) {
		return combo("Cannot find version %s for %s", v, engine)
	}
	return nil
}

// famEngine is the engine of a parameter group family: redis6.x is redis.
func famEngine(fam string) string { return strings.TrimRight(fam, "0123456789.x") }

// checkAuthToken validates an auth token (16 to 128 printable characters, none of / " @ or space).
func checkAuthToken(tok string, transit bool) error {
	switch {
	case tok == "":
		return nil
	case !transit:
		return invalid("The AUTH token is only supported when encryption-in-transit is enabled")
	case len(tok) < 16 || len(tok) > 128 || strings.ContainsAny(tok, "/\"@ ") || strings.ContainsFunc(tok, func(r rune) bool { return r < 33 || r > 126 }):
		return invalid("Invalid AuthToken provided.")
	}
	return nil
}

func notFound(code, format string, a ...any) error { return core.Errorf(404, code, format, a...) }
