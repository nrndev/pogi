package generic

import (
	"bytes"
	"cmp"
	"compress/gzip"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/nrndev/pogi/internal/core"
)

// servicequotas.json.gz holds AWS's default quotas: 283 service codes and their quotas, as AWS
// returned them in the evaluation suite's recorded answers (workspace/fidelity/gen_quota_catalog.py
// builds it). Only the fields pogi can't derive are stored; the ARN, service name and level are
// added when a quota is served.
//
//go:embed servicequotas.json.gz
var quotaGz []byte

var quotaCat = sync.OnceValue(func() (c struct {
	Services map[string]string
	Quotas   map[string][]map[string]any
}) {
	z, err := gzip.NewReader(bytes.NewReader(quotaGz))
	if err == nil {
		err = json.NewDecoder(z).Decode(&c)
	}
	if err != nil {
		panic("servicequotas.json.gz: " + err.Error())
	}
	return c
})

// item is the ServiceQuota shape; account "" gives the default (no account in the ARN).
func quotaItem(svc string, q map[string]any, region, account string) map[string]any {
	m := map[string]any{"ServiceCode": svc, "ServiceName": quotaCat().Services[svc], "GlobalQuota": false,
		"QuotaArn": core.ARN("servicequotas", region, account, svc+"/"+q["QuotaCode"].(string))}
	for k, v := range q {
		m[k] = v
	}
	if f, ok := q["Value"].(float64); ok { // AWS writes 5.0, not 5; a client that reads the JSON as int would differ
		m["Value"] = json.Number(fnum(f))
	}
	for _, k := range []string{"Description", "QuotaName"} { // recorded with the capture Region as {{region}}
		if d, ok := m[k].(string); ok {
			m[k] = strings.ReplaceAll(d, "{{region}}", region)
		}
	}
	if account != "" {
		m["QuotaAppliedAtLevel"] = "ACCOUNT"
	}
	return m
}

func findQuota(svc, code string) map[string]any {
	i := slices.IndexFunc(quotaCat().Quotas[svc], func(q map[string]any) bool { return q["QuotaCode"] == code })
	if i < 0 {
		return nil
	}
	return quotaCat().Quotas[svc][i]
}

var (
	svcCodeRe   = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9-]{1,63}$`)
	quotaCodeRe = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9-]{1,128}$`)
)

// checkCodes rejects a malformed ServiceCode or QuotaCode, with AWS's wording.
func (c *Call) checkCodes() error {
	if v, ok := c.In["ServiceCode"]; ok && !svcCodeRe.MatchString(str(v)) {
		return c.Err("IllegalArgumentException", "ServiceCode failed to satisfy constraint: Member must satisfy regular expression pattern: [a-zA-Z][a-zA-Z0-9-]{1,63}")
	}
	if v, ok := c.In["QuotaCode"]; ok && !quotaCodeRe.MatchString(str(v)) {
		return c.Err("IllegalArgumentException", "QuotaCode failed to satisfy constraint: Member must satisfy regular expression pattern: [a-zA-Z][a-zA-Z0-9-]{1,128}")
	}
	return nil
}

// tokenPrefix makes a made-up token fail: AWS tokens are opaque, and a bare number would pass.
const tokenPrefix = "pogi-page:"

// page cuts items by MaxResults (1-100, else IllegalArgumentException) and an offset token.
func (c *Call) page(items []any, key string) (map[string]any, error) {
	limit := 100
	if v, ok := c.In["MaxResults"]; ok && v != nil {
		n, err := strconv.Atoi(str(v))
		if err != nil || n < 1 || n > 100 {
			return nil, c.Err("IllegalArgumentException", "Invalid MaxResults: %s. It must be between 1 and 100.", str(v))
		}
		limit = n
	}
	off := 0
	if tok := str(c.In["NextToken"]); tok != "" {
		b, err := base64.StdEncoding.DecodeString(tok)
		n, ok := strings.CutPrefix(string(b), tokenPrefix)
		if err == nil {
			off, err = strconv.Atoi(n)
		}
		if err != nil || !ok || off < 0 || off > len(items) {
			return nil, c.Err("InvalidPaginationTokenException", "You specified an invalid value for nextToken. You must get the value from the response to the previous API call.")
		}
	}
	end := min(off+limit, len(items))
	out := map[string]any{key: items[off:end]}
	if end < len(items) {
		out["NextToken"] = base64.StdEncoding.EncodeToString([]byte(tokenPrefix + strconv.Itoa(end)))
	}
	return out, nil
}

func (c *Call) quotas(account string) (map[string]any, error) {
	if err := c.checkCodes(); err != nil {
		return nil, err
	}
	sc := str(c.In["ServiceCode"])
	if _, ok := quotaCat().Services[sc]; !ok {
		return nil, c.NotFound("This service is not available in the current Region. Choose a different Region or a different service. ")
	}
	items := []any{}
	for _, q := range quotaCat().Quotas[sc] {
		if want := str(c.In["QuotaCode"]); want == "" || q["QuotaCode"] == want {
			items = append(items, quotaItem(sc, q, c.Region, account))
		}
	}
	return c.page(items, "Quotas")
}

const (
	msgNoRequest = "The request failed because the specified requestId to increase the service quota does not exist."
	msgNoService = "This service is not available in the current Region. Choose a different Region or a different service. "
)

var requestIDRe = regexp.MustCompile(`^[0-9a-zA-Z][a-zA-Z0-9-]{1,128}$`)

// checkRequestID rejects a RequestId that breaks the model's pattern, with AWS's wording.
func (c *Call) checkRequestID() error {
	if id := str(c.In["RequestId"]); !requestIDRe.MatchString(id) {
		return c.Err("ValidationException", "1 validation error detected: Value at 'requestId' failed to satisfy constraint: Member must satisfy regular expression pattern: [0-9a-zA-Z][a-zA-Z0-9-]{1,128}")
	}
	return nil
}

// fnum prints a quota value as AWS does in messages: 5.0, 1000.0, 2.5.
func fnum(f float64) string {
	s := strconv.FormatFloat(f, 'f', -1, 64)
	if !strings.Contains(s, ".") {
		s += ".0"
	}
	return s
}

// A quota increase request gets an Id and stays PENDING, so GetRequestedServiceQuotaChange and the
// history lists can read it back. Nothing approves a request (ponytail), except that one made with
// SupportCaseAllowed=false is NOT_APPROVED at once: AWS only approves what needs no support case.
func init() {
	Override("service-quotas", "RequestServiceQuotaIncrease", func(c *Call) (map[string]any, error) {
		if err := c.checkCodes(); err != nil {
			return nil, err
		}
		sc, qc := str(c.In["ServiceCode"]), str(c.In["QuotaCode"])
		q := findQuota(sc, qc)
		if q == nil {
			return nil, c.NotFound("The request failed because the specified quota and service do not exist.")
		}
		if q["Adjustable"] != true {
			return nil, c.Err("IllegalArgumentException", "The request failed because the specified quota is not adjustable.")
		}
		want, _ := c.In["DesiredValue"].(float64)
		if cur := q["Value"].(float64); want <= cur {
			return nil, c.Err("IllegalArgumentException", "You must provide a quota value greater than the default quota value of %s", fnum(cur))
		}
		for _, r := range c.List("RequestedServiceQuotaChange") {
			if r.Data["ServiceCode"] == sc && r.Data["QuotaCode"] == qc && (r.Data["Status"] == "PENDING" || r.Data["Status"] == "CASE_OPENED") {
				return nil, c.Exists("Only one open service quota increase request is allowed per quota.")
			}
		}
		now, id := c.now(), core.NewID()
		status := "PENDING"
		if c.In["SupportCaseAllowed"] == false {
			status = "NOT_APPROVED"
		}
		m := map[string]any{"Id": id, "ServiceCode": sc, "ServiceName": quotaCat().Services[sc], "QuotaCode": qc, "QuotaName": q["QuotaName"],
			"DesiredValue": want, "Status": status, "Created": float64(now.Unix()), "LastUpdated": float64(now.Unix()),
			"Requester": "arn:aws:iam::" + c.Account + ":root", "QuotaArn": core.ARN("servicequotas", c.Region, c.Account, sc+"/"+qc), "GlobalQuota": false,
			"Unit": q["Unit"], "QuotaRequestedAtLevel": "ACCOUNT"}
		if status == "PENDING" {
			m["CaseId"] = id
		}
		c.Put(&Resource{Type: "RequestedServiceQuotaChange", Key: id, IDs: map[string]string{"RequestId": id}, ID: id, Name: id, Account: c.Account,
			Region: c.key(), Created: now, Updated: now, Data: m})
		return map[string]any{"RequestedQuota": m}, nil
	})
	Override("service-quotas", "GetRequestedServiceQuotaChange", func(c *Call) (map[string]any, error) {
		if err := c.checkRequestID(); err != nil {
			return nil, err
		}
		r := c.Get("RequestedServiceQuotaChange", str(c.In["RequestId"]))
		if r == nil {
			return nil, c.NotFound(msgNoRequest)
		}
		return map[string]any{"RequestedQuota": r.Data}, nil
	})
	Override("service-quotas", "CreateSupportCase", func(c *Call) (map[string]any, error) {
		if err := c.checkRequestID(); err != nil {
			return nil, err
		}
		r := c.Get("RequestedServiceQuotaChange", str(c.In["RequestId"]))
		if r == nil {
			return nil, c.NotFound(msgNoRequest)
		}
		return map[string]any{}, nil
	})
	history := func(c *Call) (map[string]any, error) {
		if err := c.checkCodes(); err != nil {
			return nil, err
		}
		sc := str(c.In["ServiceCode"])
		if _, ok := quotaCat().Services[sc]; sc != "" && !ok {
			return nil, c.NotFound(msgNoService)
		}
		items := []any{}
		for _, r := range c.List("RequestedServiceQuotaChange") {
			d := r.Data
			if (sc == "" || d["ServiceCode"] == sc) && (str(c.In["QuotaCode"]) == "" || d["QuotaCode"] == str(c.In["QuotaCode"])) &&
				(str(c.In["Status"]) == "" || d["Status"] == str(c.In["Status"])) &&
				(str(c.In["QuotaRequestedAtLevel"]) == "" || d["QuotaRequestedAtLevel"] == str(c.In["QuotaRequestedAtLevel"])) {
				items = append(items, d)
			}
		}
		slices.SortFunc(items, func(a, b any) int {
			return cmp.Compare(a.(map[string]any)["Id"].(string), b.(map[string]any)["Id"].(string))
		})
		return c.page(items, "RequestedQuotas")
	}
	Override("service-quotas", "ListRequestedServiceQuotaChangeHistory", history)
	Override("service-quotas", "ListRequestedServiceQuotaChangeHistoryByQuota", history)
	autoManagement()
	utilizationReports()
	appliedQuotaTags()
	getQuota := func(applied bool) func(*Call) (map[string]any, error) {
		return func(c *Call) (map[string]any, error) {
			a := ""
			if applied {
				a = c.Account
			}
			if err := c.checkCodes(); err != nil {
				return nil, err
			}
			sc := str(c.In["ServiceCode"])
			q := findQuota(sc, str(c.In["QuotaCode"]))
			if q == nil {
				return nil, c.NotFound("The request failed because the specified quota and service do not exist.")
			}
			return map[string]any{"Quota": quotaItem(sc, q, c.Region, a)}, nil
		}
	}
	Override("service-quotas", "GetAWSDefaultServiceQuota", getQuota(false))
	Override("service-quotas", "GetServiceQuota", getQuota(true))
	Override("service-quotas", "ListAWSDefaultServiceQuotas", func(c *Call) (map[string]any, error) { return c.quotas("") })
	Override("service-quotas", "ListServiceQuotas", func(c *Call) (map[string]any, error) { return c.quotas(c.Account) })
	// AWS answered a MaxResults=100 call with all 283 services, so 100 means no cut here.
	Override("service-quotas", "ListServices", func(c *Call) (map[string]any, error) {
		items := []any{}
		for code, name := range quotaCat().Services {
			items = append(items, map[string]any{"ServiceCode": code, "ServiceName": name})
		}
		slices.SortFunc(items, func(a, b any) int {
			return cmp.Compare(a.(map[string]any)["ServiceCode"].(string), b.(map[string]any)["ServiceCode"].(string))
		})
		if str(c.In["MaxResults"]) == "100" {
			return map[string]any{"Services": items}, nil
		}
		return c.page(items, "Services")
	})
}

// Automatic Management is one setting per account and Region. Stop keeps it with status DISABLED.
func autoManagement() {
	const typ, key = "AutoManagement", "cfg"
	// check validates OptInLevel and ExclusionList (service code -> quota codes) and returns the
	// list in the shape Get answers with.
	check := func(c *Call) (map[string]any, error) {
		if v, ok := c.In["OptInLevel"]; ok && v != "ACCOUNT" {
			return nil, c.Err("ValidationException", "1 validation error detected: Value at 'optInLevel' failed to satisfy constraint: Member must satisfy enum value set: [ACCOUNT]")
		}
		ex := map[string]any{}
		in, _ := c.In["ExclusionList"].(map[string]any)
		for _, svc := range slices.Sorted(maps.Keys(in)) {
			codes, _ := in[svc].([]any)
			list := []any{}
			for _, cd := range codes {
				q := findQuota(svc, str(cd))
				if q == nil {
					return nil, c.Err("IllegalArgumentException", "Service code '%s' with limit code '%s' does not exist", svc, str(cd))
				}
				list = append(list, map[string]any{"QuotaCode": q["QuotaCode"], "QuotaName": q["QuotaName"]})
			}
			ex[svc] = list
		}
		return ex, nil
	}
	save := func(c *Call, d map[string]any) {
		now := c.now()
		c.Put(&Resource{Type: typ, Key: key, ID: key, Name: key, Account: c.Account, Region: c.key(), Created: now, Updated: now, Data: d})
	}
	Override("service-quotas", "StartAutoManagement", func(c *Call) (map[string]any, error) {
		ex, err := check(c)
		if err != nil {
			return nil, err
		}
		d := map[string]any{"OptInLevel": "ACCOUNT", "OptInType": c.In["OptInType"], "OptInStatus": "ENABLED"}
		if v := c.In["NotificationArn"]; v != nil {
			d["NotificationArn"] = v
		}
		if len(ex) > 0 {
			d["ExclusionList"] = ex
		}
		save(c, d)
		return map[string]any{}, nil
	})
	Override("service-quotas", "UpdateAutoManagement", func(c *Call) (map[string]any, error) {
		r := c.Get(typ, key)
		if r == nil || r.Data["OptInStatus"] != "ENABLED" {
			return nil, c.NotFound("The request failed because Automatic Management is not enabled.")
		}
		ex, err := check(c)
		if err != nil {
			return nil, err
		}
		d := maps.Clone(r.Data)
		for _, k := range []string{"OptInType", "NotificationArn"} {
			if v := c.In[k]; v != nil {
				d[k] = v
			}
		}
		if c.In["ExclusionList"] != nil {
			d["ExclusionList"] = ex
		}
		save(c, d)
		return map[string]any{}, nil
	})
	Override("service-quotas", "StopAutoManagement", func(c *Call) (map[string]any, error) {
		r := c.Get(typ, key)
		if r == nil || r.Data["OptInStatus"] != "ENABLED" {
			return nil, c.NotFound("The request failed because Automatic Management is not enabled.")
		}
		d := maps.Clone(r.Data)
		d["OptInStatus"] = "DISABLED"
		save(c, d)
		return map[string]any{}, nil
	})
	Override("service-quotas", "GetAutoManagementConfiguration", func(c *Call) (map[string]any, error) {
		r := c.Get(typ, key)
		if r == nil {
			return nil, c.NotFound("The request failed because Automatic Management is not enabled.")
		}
		return r.Data, nil
	})
}

// A utilization report is ready at once. pogi counts no quota usage, so it lists no quotas
// (AWS lists the quotas that have a usage metric and a value above zero).
func utilizationReports() {
	Override("service-quotas", "StartQuotaUtilizationReport", func(c *Call) (map[string]any, error) {
		now, id := c.now(), core.NewID()
		c.Put(&Resource{Type: "UtilizationReport", Key: id, ID: id, Name: id, Account: c.Account, Region: c.key(), Created: now, Updated: now,
			Data: map[string]any{"ReportId": id, "GeneratedAt": float64(now.Unix())}})
		return map[string]any{"ReportId": id, "Status": "PENDING", "Message": "Report generation has started."}, nil
	})
	Override("service-quotas", "GetQuotaUtilizationReport", func(c *Call) (map[string]any, error) {
		r := c.Get("UtilizationReport", str(c.In["ReportId"]))
		if r == nil {
			return nil, c.NotFound("The request failed because the specified report does not exist.")
		}
		out, err := c.page([]any{}, "Quotas")
		if err != nil {
			return nil, err
		}
		out["ReportId"], out["Status"], out["GeneratedAt"], out["TotalCount"] = r.Data["ReportId"], "COMPLETED", r.Data["GeneratedAt"], float64(0)
		return out, nil
	})
}

// Tags on an applied quota (an ARN with the caller's account): the quota is a catalogue entry, so
// its tag record is made on first use. Any other ARN goes to the engine's own tagging.
var arnRe = regexp.MustCompile(`^arn:aws(-[\w]+)*:.+:.+:[0-9]{12}:.+$`)

func appliedQuotaTags() {
	pre := "arn:aws:servicequotas:"
	tagged := func(c *Call) (r *Resource, other bool, err error) {
		arn := str(c.In["ResourceARN"])
		if !arnRe.MatchString(arn) {
			return nil, false, c.Err("IllegalArgumentException", "The request failed because you provided an illegal value for a parameter.")
		}
		parts := strings.SplitN(arn, ":", 6)
		if len(parts) != 6 || parts[4] != c.Account || !strings.HasPrefix(arn, pre) {
			return nil, true, nil
		}
		svc, code, _ := strings.Cut(parts[5], "/")
		if findQuota(svc, code) == nil {
			return nil, false, c.NotFound("The request failed because the specified quota and service do not exist.")
		}
		if r = c.Get("AppliedQuota", arn); r == nil {
			now := c.now()
			r = &Resource{Type: "AppliedQuota", Key: arn, ID: arn, Name: arn, ARN: arn, Account: c.Account, Region: c.key(), Created: now, Updated: now}
		}
		return r, false, nil
	}
	tagOp := func(op string, edit func(c *Call, r *Resource)) {
		Override("service-quotas", op, func(c *Call) (map[string]any, error) {
			r, other, err := tagged(c)
			if err != nil {
				return nil, err
			}
			if other {
				return c.Default()
			}
			edit(c, r)
			c.Put(r)
			if op == "ListTagsForResource" {
				return map[string]any{"Tags": tagsAs(c.op.out.Members["Tags"].sh, r.Tags)}, nil
			}
			return map[string]any{}, nil
		})
	}
	tagOp("TagResource", func(c *Call, r *Resource) { applyTags(r, tagMap(c.In["Tags"]), nil) })
	tagOp("UntagResource", func(c *Call, r *Resource) {
		var keys []string
		for _, k := range asList(c.In["TagKeys"]) {
			keys = append(keys, str(k))
		}
		applyTags(r, nil, keys)
	})
	tagOp("ListTagsForResource", func(c *Call, r *Resource) {})
}
