package generic

import (
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// CloudWatch RUM: an app monitor's ARN is appmonitor/<name>, its Id is a UUID and its dates are ISO strings with
// milliseconds. The monitor's policy, metrics destinations and metric definitions live in "_" members of its data
// (see rum_policy.go and rum_metrics.go).
func init() {
	arnTemplates["rum/AppMonitor"] = "appmonitor/{Name}"
	respCodes["rum/TagResource"], respCodes["rum/UntagResource"] = 204, 204
	errText["rum"] = rumErrText
	noRequired["rum/UntagResource"] = true // RUM accepts an Untag call with no tagKeys

	Override("rum", "CreateAppMonitor", rumCreate)
	Override("rum", "UpdateAppMonitor", rumUpdate)
	Override("rum", "GetAppMonitor", func(c *Call) (map[string]any, error) {
		out, err := c.Default()
		if err != nil {
			return nil, err
		}
		if m := s2Map(out["AppMonitor"]); m != nil && m["Tags"] == nil {
			m["Tags"] = map[string]any{}
		}
		return out, nil
	})
	for _, op := range []string{"TagResource", "UntagResource", "ListTagsForResource"} {
		Override("rum", op, rumTagOp)
	}
}

func rumNow() string { return time.Now().UTC().Format("2006-01-02T15:04:05.000Z") }

// rumErr is an error of the RUM API: its resource errors carry resourceName and resourceType members.
func rumErr(status int, code, msg string, extra map[string]any) error {
	e := core.Errorf(status, code, "%s", msg)
	if extra == nil {
		return e
	}
	return &core.ErrorWith{E: core.AsError(e), Extra: extra}
}

// rumMissing is the 404 for an app monitor that does not exist.
func rumMissing(name string) error {
	return rumErr(http.StatusNotFound, "ResourceNotFoundException", "Resource not found "+name, map[string]any{"resourceName": nil, "resourceType": nil})
}

func rumNameOf(c *Call) string {
	for _, k := range []string{"Name", "AppMonitorName"} {
		if v := str(c.In[k]); v != "" {
			return v
		}
	}
	return ""
}

func rumErrText(c *Call, dup bool) error {
	name := rumNameOf(c)
	switch {
	case dup:
		return rumErr(http.StatusConflict, "ConflictException", "Resource "+name+" already exists",
			map[string]any{"resourceName": name, "resourceType": "RUM application"})
	case c.Op == "TagResource" || c.Op == "UntagResource" || c.Op == "ListTagsForResource":
		return rumErr(http.StatusNotFound, "NotFoundException", "Resource was not found", nil)
	}
	return rumMissing(name)
}

var rumARN = regexp.MustCompile(`^arn:[^:]+:rum:[^:]*:[^:]*:appmonitor/.+$`)
var rumTagKey = regexp.MustCompile(`^[\p{L}\p{Z}\p{N}_.:/=+\-@]+$`)

// rumTagOp checks the ARN and the tag keys as RUM does, then lets the engine tag.
func rumTagOp(c *Call) (map[string]any, error) {
	if !rumARN.MatchString(str(c.In["ResourceArn"])) {
		return nil, rumErr(http.StatusBadRequest, "BadRequestException", "Invalid input resource arn: bad syntax", nil)
	}
	if c.Op == "TagResource" {
		for k := range s2Map(c.In["Tags"]) {
			switch {
			case strings.HasPrefix(strings.ToLower(k), "aws:"):
				return nil, rumErr(http.StatusBadRequest, "BadRequestException", "Invalid tag key. Customers cannot set tag keys starting with aws: (case insensitive)", nil)
			case !rumTagKey.MatchString(k):
				return nil, rumErr(http.StatusBadRequest, "BadRequestException", "Tags can only contain letters, numbers, spaces, and the following special characters: _ . : / = + - @", nil)
			}
		}
	}
	return c.Default()
}

var rumURL = regexp.MustCompile(`.*https?:\/\/(www\.)?[-a-zA-Z0-9@:%._\+~#=]{1,256}\.[a-zA-Z0-9()]{1,6}\b([-a-zA-Z0-9()@:%_\+.~#?&*//=]*).*`)

// rumCheckPages refuses an ExcludedPages or IncludedPages entry that is not a URL, in the model's words for a list.
func rumCheckPages(c *Call) error {
	cfg := s2Map(c.In["AppMonitorConfiguration"])
	for _, k := range []string{"ExcludedPages", "IncludedPages"} {
		l, _ := cfg[k].([]any)
		for _, x := range l {
			if u := str(x); len(u) > 1260 || !rumURL.MatchString(u) {
				return c.Invalid("1 validation error detected: Value '[%s]' at 'appMonitorConfiguration.%s%s' failed to satisfy constraint: Member must satisfy constraint: [Member must have length less than or equal to 1260, Member must have length greater than or equal to 1, Member must satisfy regular expression pattern: %s]",
					strings.Join(rumStrs(l), ", "), strings.ToLower(k[:1]), k[1:], rumURL.String())
			}
		}
	}
	return nil
}

// rumEnsureLogGroup makes the log group RUM delivers to, in the Logs service when it runs.
func rumEnsureLogGroup(c *Call, name string) {
	if l, ok := c.Hub().Service("logs").(interface {
		EnsureGroup(account, region, name string)
	}); ok {
		l.EnsureGroup(c.Account, c.Region, name)
	}
}

// rumLogGroup is the log group RUM makes when CloudWatch Logs delivery is on.
func rumLogGroup(name, id string) string { return "/aws/vendedlogs/RUMService_" + name + id[:8] }

func rumCreate(c *Call) (map[string]any, error) {
	if err := rumCheckDomain(c); err != nil {
		return nil, err
	}
	out, err := c.Default()
	if err != nil {
		return nil, err
	}
	id := core.UUID()
	name := str(c.In["Name"])
	cfg := map[string]any{"SessionSampleRate": 0.1}
	for k, v := range s2Map(c.In["AppMonitorConfiguration"]) {
		cfg[k] = v
	}
	custom := map[string]any{"Status": "DISABLED"}
	if m := s2Map(c.In["CustomEvents"]); m["Status"] != nil {
		custom = m
	}
	cw := map[string]any{"CwLogEnabled": false}
	if b, _ := c.In["CwLogEnabled"].(bool); b {
		cw = map[string]any{"CwLogEnabled": true, "CwLogGroup": rumLogGroup(name, id)}
	}
	deob := map[string]any{"JavaScriptSourceMaps": map[string]any{"Status": "DISABLED"}}
	if c.In["DeobfuscationConfiguration"] != nil {
		deob = s2Map(c.In["DeobfuscationConfiguration"])
	}
	platform := "Web"
	if p := str(c.In["Platform"]); p != "" {
		platform = p
	}
	c.Res.ID = id
	delete(c.Res.Data, "CwLogEnabled")
	delete(c.Res.Data, "Tags")
	if cw["CwLogEnabled"] == true {
		rumEnsureLogGroup(c, str(cw["CwLogGroup"]))
	}
	s2Set(c, out, map[string]any{"Id": id, "Created": rumNow(), "State": "CREATED", "Platform": platform, "AppMonitorConfiguration": cfg,
		"CustomEvents": custom, "DataStorage": map[string]any{"CwLog": cw}, "DeobfuscationConfiguration": deob})
	return out, nil
}

func rumUpdate(c *Call) (map[string]any, error) {
	name := str(c.In["Name"])
	if err := rumCheckDomain(c); err != nil {
		return nil, err
	}
	r := c.Get("AppMonitor", name)
	if r == nil {
		return nil, rumMissing(name)
	}
	c.Res = r
	set := map[string]any{"LastModified": rumNow()}
	if c.In["Domain"] != nil || c.In["DomainList"] != nil { // one replaces the other
		set["Domain"], set["DomainList"] = c.In["Domain"], c.In["DomainList"]
	}
	if m := s2Map(c.In["AppMonitorConfiguration"]); c.In["AppMonitorConfiguration"] != nil {
		cfg := map[string]any{}
		for k, v := range s2Map(r.Data["AppMonitorConfiguration"]) {
			cfg[k] = v
		}
		for k, v := range m {
			cfg[k] = v
		}
		set["AppMonitorConfiguration"] = cfg
	}
	for _, k := range []string{"CustomEvents", "DeobfuscationConfiguration"} {
		if c.In[k] != nil {
			set[k] = c.In[k]
		}
	}
	if b, ok := c.In["CwLogEnabled"].(bool); ok {
		cw := map[string]any{"CwLogEnabled": b}
		if b {
			cw["CwLogGroup"] = rumLogGroup(name, str(r.Data["Id"]))
			rumEnsureLogGroup(c, str(cw["CwLogGroup"]))
		} else if g := s2Map(s2Map(r.Data["DataStorage"])["CwLog"])["CwLogGroup"]; g != nil {
			cw["CwLogGroup"] = g
		}
		set["DataStorage"] = map[string]any{"CwLog": cw}
	}
	s2Set(c, nil, set)
	return map[string]any{}, nil
}

var rumIP = regexp.MustCompile(`^((25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$`)
var rumHostChars = regexp.MustCompile(`^[a-zA-Z0-9.*-]{4,253}$`)

// rumDomainOK is the model's Domain pattern (it has lookaheads, which Go's regexp lacks): localhost, an IPv4 address,
// or a host name of letters, digits, dots and dashes, with an optional "*." in front.
func rumDomainOK(d string) bool {
	if d == "localhost" || rumIP.MatchString(d) {
		return true
	}
	if !rumHostChars.MatchString(d) || strings.Contains(d, ".-") || strings.Contains(d, "-.") || strings.Contains(d, "..") {
		return false
	}
	for _, label := range strings.Split(d, ".") {
		if len(label) > 63 {
			return false
		}
	}
	for _, rest := range []string{d, strings.TrimPrefix(d, "*.")} {
		if rest == "" || strings.ContainsAny(rest[:1], "-.*") {
			continue
		}
		for i := 1; i < len(rest); i++ {
			tail := rest[i+1:]
			if rest[i] != '.' || strings.Contains(rest[:i], "*") || tail == "" {
				continue
			}
			if tail == "*" || (len(tail) >= 2 && !strings.ContainsAny(tail, "*") && !strings.Contains(tail, "--") && !strings.HasSuffix(tail, "-") &&
				strings.IndexFunc(tail, func(r rune) bool { return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' }) >= 0) {
				return true
			}
		}
	}
	return false
}

// rumCheckDomain refuses a Domain or a DomainList the model's pattern does not allow.
func rumCheckDomain(c *Call) error {
	if err := rumCheckPages(c); err != nil {
		return err
	}
	const pat = `(localhost)$|^((25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$|(?=^[a-zA-Z0-9\.\*-]{4,253}$)(?!.*\.-)(?!.*-\.)(?!.*\.\.)(?!.*[^\.]{64,})^(\*\.)?(?![-\.\*])[^\*]{1,}\.(\*|(?!.*--)(?=.*[a-zA-Z])[^\*]{1,}[^\*-])`
	if d := str(c.In["Domain"]); d != "" && !rumDomainOK(d) {
		return c.Invalid("1 validation error detected: Value '%s' at 'domain' failed to satisfy constraint: Member must satisfy regular expression pattern: %s", d, pat)
	}
	l, _ := c.In["DomainList"].([]any)
	for _, x := range l {
		if d := str(x); !rumDomainOK(d) {
			return c.Invalid("1 validation error detected: Value '[%s]' at 'domainList' failed to satisfy constraint: Member must satisfy constraint: [Member must satisfy regular expression pattern: %s]", strings.Join(rumStrs(l), ", "), pat)
		}
	}
	return nil
}

func rumStrs(l []any) []string {
	out := make([]string, len(l))
	for i, x := range l {
		out[i] = str(x)
	}
	return out
}
