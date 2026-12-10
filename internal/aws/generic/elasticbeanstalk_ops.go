package generic

import (
	"archive/zip"
	"bytes"
	"io"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
	"go.yaml.in/yaml/v3"
)

// Elastic Beanstalk, part two: events, operations roles, managed actions, CNAME swaps,
// ComposeEnvironments, custom platform versions and version processing. Nothing here runs
// an application (that needs a container engine).

const ebCustomPlatformQuota = 50

func ebErr(code, format string, a ...any) error { return core.Errorf(400, code, format, a...) }

// ---- events

// ebEvent records an event for the account. f names the resource it is about
// (ApplicationName, EnvironmentName, VersionLabel, TemplateName, PlatformArn).
func ebEvent(c *Call, severity, msg string, f map[string]string) {
	now := time.Now().UTC()
	d := map[string]any{"Message": msg, "Severity": severity, "EventDate": now.Format(timeFmt), "RequestId": core.UUID()}
	for k, v := range f {
		if v != "" {
			d[k] = v
		}
	}
	key := now.Format("20060102T150405.000000000") + "-" + randHex(4)
	c.Put(&Resource{Type: "Event", Key: key, Name: key, Account: c.Account, Region: c.Region, Data: d, Created: now, Updated: now})
}

var ebSeverities = []string{"TRACE", "DEBUG", "INFO", "WARN", "ERROR", "FATAL"}

func ebTime(v any) (time.Time, bool) {
	switch t := v.(type) {
	case time.Time:
		return t, true
	case string:
		if x, err := time.Parse(time.RFC3339Nano, t); err == nil {
			return x, true
		}
		if f, err := strconv.ParseFloat(t, 64); err == nil {
			return time.Unix(int64(f), 0).UTC(), true
		}
	case float64:
		return time.Unix(int64(t), 0).UTC(), true
	case int64:
		return time.Unix(t, 0).UTC(), true
	}
	return time.Time{}, false
}

func ebDescribeEvents(c *Call) (map[string]any, error) {
	min := 0
	if s := str(c.In["Severity"]); s != "" {
		min = slicesIndex(ebSeverities, s)
	}
	envName := str(c.In["EnvironmentName"])
	if id := str(c.In["EnvironmentId"]); id != "" && envName == "" {
		for _, e := range c.List("Environment") {
			if e.Data["EnvironmentId"] == id {
				envName = e.Name
			}
		}
	}
	start, hasStart := ebTime(c.In["StartTime"])
	end, hasEnd := ebTime(c.In["EndTime"])
	var rows []*Resource
	for _, r := range c.List("Event") {
		d := r.Data
		when, _ := ebTime(d["EventDate"])
		switch {
		case str(c.In["ApplicationName"]) != "" && d["ApplicationName"] != c.In["ApplicationName"],
			str(c.In["VersionLabel"]) != "" && d["VersionLabel"] != c.In["VersionLabel"],
			str(c.In["TemplateName"]) != "" && d["TemplateName"] != c.In["TemplateName"],
			envName != "" && d["EnvironmentName"] != envName,
			str(c.In["PlatformArn"]) != "" && d["PlatformArn"] != c.In["PlatformArn"],
			str(c.In["RequestId"]) != "" && d["RequestId"] != c.In["RequestId"],
			slicesIndex(ebSeverities, str(d["Severity"])) < min,
			hasStart && when.Before(start), hasEnd && !when.Before(end):
			continue
		}
		rows = append(rows, r)
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Key > rows[j].Key })
	var items []any
	for _, r := range rows {
		items = append(items, r.Data)
	}
	page, next, err := costPageOf(c, items, c.In["NextToken"], c.In["MaxRecords"], 1000)
	if err != nil {
		return nil, err
	}
	return map[string]any{"Events": orEmpty(page), "NextToken": next}, nil
}

func slicesIndex(l []string, s string) int {
	for i, x := range l {
		if x == s {
			return i
		}
	}
	return 0
}

// ---- environment helpers

// ebLive finds a not-terminated environment by name or id. With neither given it is a
// MissingParameter error.
func ebLive(c *Call) (*Resource, error) {
	name, id := str(c.In["EnvironmentName"]), str(c.In["EnvironmentId"])
	if name == "" && id == "" {
		return nil, ebErr("MissingParameter", "You must specify either EnvironmentName or EnvironmentId.")
	}
	for _, r := range c.List("Environment") {
		if ((name != "" && r.Name == name) || (id != "" && r.Data["EnvironmentId"] == id)) && ebEnvPhase(r) != "Terminated" {
			return r, nil
		}
	}
	if name == "" {
		return nil, ebErr("InvalidParameterValue", "No Environment found for EnvironmentId = '%s'.", id)
	}
	return nil, ebErr("InvalidParameterValue", "No Environment found for EnvironmentName = '%s'.", name)
}

// ebReady fails unless the environment is Ready, as AWS does for calls that change it.
func ebReady(r *Resource) error {
	if ebEnvPhase(r) != "Ready" {
		return ebErr("InvalidParameterValue", "Environment named %s is in an invalid state for this operation. Must be Ready.", r.Name)
	}
	return nil
}

// ebUpdate starts an update of the environment (Updating, then Ready).
func ebUpdate(r *Resource) {
	r.Data["_phase"] = "update"
	Begin(r, "env")
}

// ebOptions merges option settings: later ones win, and an option removal drops one.
func ebOptions(old []any, add []any, remove []any) []any {
	key := func(m map[string]any) string {
		return str(m["Namespace"]) + "\x00" + str(m["OptionName"]) + "\x00" + str(m["ResourceName"])
	}
	var out []any
	idx := map[string]int{}
	put := func(v any) {
		m, _ := v.(map[string]any)
		if m == nil {
			return
		}
		if i, ok := idx[key(m)]; ok {
			out[i] = m
			return
		}
		idx[key(m)] = len(out)
		out = append(out, m)
	}
	for _, o := range old {
		put(o)
	}
	for _, o := range add {
		put(o)
	}
	for _, rm := range remove {
		m, _ := rm.(map[string]any)
		if m == nil {
			continue
		}
		if i, ok := idx[key(m)]; ok {
			out[i] = nil
		}
	}
	var res []any
	for _, o := range out {
		if o != nil {
			res = append(res, o)
		}
	}
	return res
}

func init() {
	Override("elasticbeanstalk", "DescribeEvents", ebDescribeEvents)
	Override("elasticbeanstalk", "DescribeInstancesHealth", func(c *Call) (map[string]any, error) {
		// the attribute names are checked before the environment is looked up
		ok := strings.Fields("All Color Deployment LaunchedAt AvailabilityZone Causes RefreshedAt HealthStatus InstanceType System ApplicationMetrics")
		for _, a := range asList(c.In["AttributeNames"]) {
			if !slices.Contains(ok, str(a)) {
				return nil, ebErr("ValidationError", "1 validation error detected: Value '[%s]' at 'attributeNames' failed to satisfy constraint: Member must satisfy constraint: [Member must satisfy enum value set: [All, Color, Deployment, LaunchedAt, AvailabilityZone, Causes, RefreshedAt, HealthStatus, InstanceType, System, ApplicationMetrics]]", str(a))
			}
		}
		if _, err := ebEnv(c); err != nil {
			return nil, err
		}
		return map[string]any{"InstanceHealthList": []any{}, "RefreshedAt": time.Now().UTC().Format(time.RFC3339)}, nil
	})

	// ---- operations role
	Override("elasticbeanstalk", "AssociateEnvironmentOperationsRole", func(c *Call) (map[string]any, error) {
		r, err := ebLive(c)
		if err != nil {
			return nil, err
		}
		role := str(c.In["OperationsRole"])
		if _, known, found := emrRoleLookup(c, role); known && !found || !strings.HasPrefix(role, "arn:") {
			return nil, ebErr("InvalidParameterValue", "Operations role ARN '%s' isn't valid. Specify an existing IAM role.", role)
		}
		r.Data["OperationsRole"] = role
		c.Put(r)
		return map[string]any{}, nil
	})
	Override("elasticbeanstalk", "DisassociateEnvironmentOperationsRole", func(c *Call) (map[string]any, error) {
		r, err := ebLive(c)
		if err != nil {
			return nil, err
		}
		delete(r.Data, "OperationsRole")
		c.Put(r)
		return map[string]any{}, nil
	})

	// ---- CNAME swap
	Override("elasticbeanstalk", "SwapEnvironmentCNAMEs", func(c *Call) (map[string]any, error) {
		find := func(side string) (*Resource, error) {
			name, id := str(c.In[side+"EnvironmentName"]), str(c.In[side+"EnvironmentId"])
			if name == "" && id == "" {
				return nil, ebErr("MissingParameter", "You must specify either %sEnvironmentName or %sEnvironmentId.", side, side)
			}
			for _, r := range c.List("Environment") {
				if ((name != "" && r.Name == name) || (id != "" && r.Data["EnvironmentId"] == id)) && ebEnvPhase(r) != "Terminated" {
					return r, nil
				}
			}
			if name == "" {
				return nil, ebErr("InvalidParameterValue", "%s environment not found with ID: %s in account '%s'", strings.ToLower(side), id, c.Account)
			}
			return nil, ebErr("InvalidParameterValue", "%s environment not found with Name: %s in account '%s'", strings.ToLower(side), name, c.Account)
		}
		src, err := find("Source")
		if err != nil {
			return nil, err
		}
		dst, err := find("Destination")
		if err != nil {
			return nil, err
		}
		src.Data["_cname"], dst.Data["_cname"] = dst.Data["_cname"], src.Data["_cname"]
		// AWS releases both prefixes without handing them over
		delete(src.Data, "_prefix")
		delete(dst.Data, "_prefix")
		c.Put(src)
		c.Put(dst)
		return map[string]any{}, nil
	})

	// ---- environment info (no instances run, so nothing is ever collected)
	Override("elasticbeanstalk", "RequestEnvironmentInfo", func(c *Call) (map[string]any, error) {
		if _, err := ebLive(c); err != nil {
			return nil, err
		}
		if t := str(c.In["InfoType"]); t != "tail" && t != "bundle" {
			return nil, ebErr("ValidationError", "Invalid InfoType: %s", t)
		}
		return map[string]any{}, nil
	})
	Override("elasticbeanstalk", "RetrieveEnvironmentInfo", func(c *Call) (map[string]any, error) {
		if _, err := ebLive(c); err != nil {
			return nil, err
		}
		return map[string]any{"EnvironmentInfo": []any{}}, nil
	})

	// ---- configuration drafts and application lifecycle
	Override("elasticbeanstalk", "DeleteEnvironmentConfiguration", func(c *Call) (map[string]any, error) {
		app := str(c.In["ApplicationName"])
		if c.Get("Application", app) == nil {
			return nil, ebNoApp(app)
		}
		return map[string]any{}, nil // pogi keeps no draft configurations
	})
	Override("elasticbeanstalk", "UpdateApplicationResourceLifecycle", func(c *Call) (map[string]any, error) {
		app := str(c.In["ApplicationName"])
		r := c.Get("Application", app)
		if r == nil {
			return nil, ebNoApp(app)
		}
		rc, _ := c.In["ResourceLifecycleConfig"].(map[string]any)
		if role := str(rc["ServiceRole"]); !strings.HasPrefix(role, "arn:") {
			return nil, ebErr("InvalidParameterValue", "Parameter ServiceRole is invalid. Must be a valid IAM Role ARN.")
		}
		r.Data["ResourceLifecycleConfig"] = rc
		r.Updated = time.Now().UTC()
		c.Put(r)
		out := map[string]any{"ApplicationName": app, "ResourceLifecycleConfig": rc}
		a := map[string]any{"ResourceLifecycleConfig": rc}
		ebApp(c, a)
		out["ResourceLifecycleConfig"] = a["ResourceLifecycleConfig"]
		return out, nil
	})
	Override("elasticbeanstalk", "DeleteApplication", func(c *Call) (map[string]any, error) {
		app := str(c.In["ApplicationName"])
		if c.Get("Application", app) == nil {
			return map[string]any{}, nil // deleting what is not there is not an error
		}
		for _, e := range c.List("Environment") {
			if str(e.Data["ApplicationName"]) == app && ebEnvPhase(e) != "Terminated" {
				if c.In["TerminateEnvByForce"] != true {
					return nil, ebErr("InvalidParameterValue", "Unable to delete application %s because it has a version that is deployed to a running environment.", app)
				}
				e.Data["_phase"] = "terminate"
				Begin(e, "env")
				c.Put(e)
			}
		}
		for _, typ := range []string{"ApplicationVersion", "ConfigurationTemplate"} {
			for _, r := range c.List(typ) {
				if r.IDs["ApplicationName"] == app {
					c.Svc.Delete(c.Account, c.Region, typ, r.Key)
				}
			}
		}
		c.Svc.Delete(c.Account, c.Region, "Application", app)
		ebEvent(c, "INFO", "deleteApplication is starting.", map[string]string{"ApplicationName": app})
		return map[string]any{}, nil
	})

	// ---- ComposeEnvironments: AWS withdrew the manifest path, so a valid call composes nothing
	Override("elasticbeanstalk", "ComposeEnvironments", func(c *Call) (map[string]any, error) {
		app := str(c.In["ApplicationName"])
		if app == "" || c.Get("Application", app) == nil {
			return nil, ebErr("MissingParameter", "Application could not be found")
		}
		var found int
		for _, l := range asList(c.In["VersionLabels"]) {
			v := c.Get("ApplicationVersion", app, str(l))
			if v == nil {
				continue
			}
			found++
			if st := str(ebVerState(v)["Status"]); st != "PROCESSED" {
				return nil, ebErr("ConfigurationValidationException", "ApplicationVersion %s has not been successfully processed. Current status: %s", v.Name, st)
			}
		}
		if found == 0 {
			return nil, ebErr("MissingParameter", "No valid application version found.")
		}
		return map[string]any{"Environments": []any{}}, nil
	})

	// ---- application versions: UNPROCESSED, or processed in the background
	Derive("elasticbeanstalk", "ApplicationVersion", ebVerState)

	// ---- managed actions
	Override("elasticbeanstalk", "DescribeEnvironmentManagedActions", func(c *Call) (map[string]any, error) {
		r, err := ebLive(c)
		if err != nil {
			return nil, err
		}
		var items []any
		for _, a := range ebActions(r) {
			if st := str(a["Status"]); st == "Scheduled" || st == "Pending" || st == "Running" {
				if f := str(c.In["Status"]); f == "" || f == st {
					items = append(items, a)
				}
			}
		}
		return map[string]any{"ManagedActions": orEmpty(items)}, nil
	})
	Override("elasticbeanstalk", "DescribeEnvironmentManagedActionHistory", func(c *Call) (map[string]any, error) {
		r, err := ebLive(c)
		if err != nil {
			return nil, err
		}
		var items []any
		for _, a := range ebActions(r) {
			if st := str(a["Status"]); st == "Completed" || st == "Failed" || st == "Unknown" {
				items = append(items, map[string]any{"ActionId": a["ActionId"], "ActionType": a["ActionType"], "ActionDescription": a["ActionDescription"],
					"Status": st, "ExecutedTime": a["ExecutedTime"], "FinishedTime": a["FinishedTime"]})
			}
		}
		sort.Slice(items, func(i, j int) bool {
			return str(items[i].(map[string]any)["FinishedTime"]) > str(items[j].(map[string]any)["FinishedTime"])
		})
		page, next, err := costPageOf(c, items, c.In["NextToken"], c.In["MaxItems"], 100)
		if err != nil {
			return nil, err
		}
		return map[string]any{"ManagedActionHistoryItems": orEmpty(page), "NextToken": next}, nil
	})
	Override("elasticbeanstalk", "ApplyEnvironmentManagedAction", func(c *Call) (map[string]any, error) {
		r, err := ebLive(c)
		if err != nil {
			return nil, err
		}
		if err := ebReady(r); err != nil {
			return nil, err
		}
		id := str(c.In["ActionId"])
		list := asList(r.Data["_actions"])
		for _, x := range list {
			a := x.(map[string]any)
			if a["ActionId"] != id {
				continue
			}
			if ebActionStatus(r, a) != "Scheduled" {
				return nil, ebErr("ManagedActionInvalidStateException", "Managed action is scheduled to execute imminently, is going to be retried, or is already running")
			}
			a["_applied"] = time.Now().UTC().Format(time.RFC3339Nano)
			c.Put(r)
			ebEvent(c, "INFO", "Managed action "+id+" is starting.", map[string]string{"EnvironmentName": r.Name, "ApplicationName": str(r.Data["ApplicationName"])})
			return map[string]any{"ActionId": id, "ActionType": a["ActionType"], "ActionDescription": a["ActionDescription"], "Status": "Scheduled"}, nil
		}
		return nil, ebErr("ElasticBeanstalkServiceException", "Managed update data not found for this environment.")
	})

	// ---- custom platform versions
	Override("elasticbeanstalk", "CreatePlatformVersion", ebCreatePlatform)
	Override("elasticbeanstalk", "DeletePlatformVersion", func(c *Call) (map[string]any, error) {
		a := str(c.In["PlatformArn"])
		for _, p := range ebCustom(c) {
			if p.cust.ARN == a {
				if ebPlatStatus(p.cust) == "Creating" {
					return nil, ebErr("OperationInProgressFailure", "Platform %s is being created and can't be deleted yet.", a)
				}
				c.Svc.Delete(c.Account, c.Region, "PlatformVersion", p.cust.Key)
				return map[string]any{"PlatformSummary": map[string]any{"PlatformArn": a, "PlatformOwner": c.Account, "PlatformStatus": "Deleting", "PlatformVersion": p.Version}}, nil
			}
		}
		if ebFindPlat(c, a) != nil {
			return nil, ebErr("InvalidParameterValue", "Platform '%s' does not belong to your account.", a)
		}
		return nil, ebErr("InvalidParameterValue", "Platform '%s' does not exist.", a)
	})
}

// ---- version processing

// ebVerState is the status of an application version. With Process=true it is PROCESSING
// for a moment, then PROCESSED, or FAILED when the source bundle is not a zip or an
// .ebextensions file is not valid YAML.
func ebVerState(r *Resource) map[string]any {
	st := "UNPROCESSED"
	if r.Data["_process"] != nil {
		st = Step(r, "ver", "PROCESSING", str(r.Data["_process"]))
	}
	return map[string]any{"Status": st}
}

// ebBundleOK reads the source bundle and says whether processing it would succeed.
func ebBundleOK(c *Call, bucket, key string) bool {
	st, _, body := c.Hub().Do(c.Account, c.Region, "s3", http.MethodGet, "/"+bucket+"/"+key, nil, nil)
	if st >= 300 {
		return false
	}
	zr, err := zip.NewReader(bytes.NewReader(body), int64(len(body)))
	if err != nil {
		return false
	}
	for _, f := range zr.File {
		if !strings.HasPrefix(f.Name, ".ebextensions/") || !strings.HasSuffix(f.Name, ".config") {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return false
		}
		b, _ := io.ReadAll(io.LimitReader(rc, 1<<20))
		rc.Close()
		var v any
		if yaml.Unmarshal(b, &v) != nil {
			return false
		}
	}
	return true
}

// ---- managed actions

// ebActionStatus moves an applied action Pending, Running, then Completed.
func ebActionStatus(r *Resource, a map[string]any) string {
	ap, _ := a["_applied"].(string)
	if ap == "" {
		return "Scheduled"
	}
	t, err := time.Parse(time.RFC3339Nano, ap)
	if err != nil {
		return "Completed"
	}
	d := time.Duration(lifecycleDelay.Load())
	if d <= 0 {
		return "Completed"
	}
	switch i := int(time.Since(t) / d); {
	case i < 1:
		return "Pending"
	case i < 2:
		return "Running"
	}
	return "Completed"
}

// ebActions are the managed actions of an environment, scheduled when managed actions
// are on (one InstanceRefresh in the next window).
func ebActions(r *Resource) []map[string]any {
	var out []map[string]any
	for _, x := range asList(r.Data["_actions"]) {
		a := x.(map[string]any)
		st := ebActionStatus(r, a)
		o := map[string]any{"ActionId": a["ActionId"], "ActionType": a["ActionType"], "ActionDescription": a["ActionDescription"], "Status": st,
			"WindowStartTime": a["WindowStartTime"]}
		if st == "Completed" {
			ap, _ := time.Parse(time.RFC3339Nano, str(a["_applied"]))
			o["ExecutedTime"] = ap.UTC().Format(timeFmt)
			o["FinishedTime"] = ap.Add(2 * time.Duration(lifecycleDelay.Load())).UTC().Format(timeFmt)
		}
		out = append(out, o)
	}
	sort.Slice(out, func(i, j int) bool { return str(out[i]["WindowStartTime"]) < str(out[j]["WindowStartTime"]) })
	return out
}

// ebSchedule adds the next managed action when the environment's options turn them on.
func ebSchedule(r *Resource) {
	on, start := false, ""
	for _, o := range asList(r.Data["OptionSettings"]) {
		m, _ := o.(map[string]any)
		if str(m["Namespace"]) != "aws:elasticbeanstalk:managedactions" {
			continue
		}
		switch str(m["OptionName"]) {
		case "ManagedActionsEnabled":
			on = str(m["Value"]) == "true"
		case "PreferredStartTime":
			start = str(m["Value"])
		}
	}
	if !on || len(asList(r.Data["_actions"])) > 0 {
		return
	}
	when := ebNextWindow(start, time.Now().UTC())
	r.Data["_actions"] = []any{map[string]any{"ActionId": "mgd-a-" + randHex(16), "ActionType": "InstanceRefresh",
		"ActionDescription": "Instance refresh", "Status": "Scheduled", "WindowStartTime": when.Format(timeFmt)}}
}

// ebNextWindow is the next time that matches "Tue:09:00" (a weekday and a time), or a week
// from now when the text does not parse.
func ebNextWindow(s string, now time.Time) time.Time {
	parts := strings.SplitN(s, ":", 2)
	if len(parts) == 2 {
		for d := 0; d < 7; d++ {
			t := now.AddDate(0, 0, d)
			if !strings.EqualFold(t.Weekday().String()[:3], parts[0]) {
				continue
			}
			if hm, err := time.Parse("15:04", parts[1]); err == nil {
				w := time.Date(t.Year(), t.Month(), t.Day(), hm.Hour(), hm.Minute(), 0, 0, time.UTC)
				if w.After(now) {
					return w
				}
				return w.AddDate(0, 0, 7)
			}
		}
	}
	return now.AddDate(0, 0, 7)
}

// ---- custom platforms

func ebPlatStatus(r *Resource) string {
	if str(r.Data["_ok"]) == "false" {
		return Step(r, "plat", "Creating", "Failed")
	}
	return Step(r, "plat", "Creating", "Ready")
}

func ebCreatePlatform(c *Call) (map[string]any, error) {
	name, ver := str(c.In["PlatformName"]), str(c.In["PlatformVersion"])
	bundle, _ := c.In["PlatformDefinitionBundle"].(map[string]any)
	bucket, key := str(bundle["S3Bucket"]), str(bundle["S3Key"])
	if len(ebCustom(c)) >= ebCustomPlatformQuota {
		return nil, core.Errorf(400, "TooManyPlatformsException", "") // AWS sends no message
	}
	st, _, body := c.Hub().Do(c.Account, c.Region, "s3", http.MethodGet, "/"+bucket+"/"+key, nil, nil)
	if st >= 300 {
		return nil, ebErr("InvalidParameterValue", "Unable to download from S3 location (Bucket: %s  Key: %s). Reason: Not Found", bucket, key)
	}
	arn := core.ARN("elasticbeanstalk", c.Region, c.Account, "platform/"+name+"/"+ver)
	if c.Svc.byARN(c.Account, arn) != nil {
		return nil, ebErr("InvalidParameterValue", "Platform %s version %s already exists.", name, ver)
	}
	ok := false
	if zr, err := zip.NewReader(bytes.NewReader(body), int64(len(body))); err == nil {
		for _, f := range zr.File {
			if f.Name == "platform.yaml" {
				ok = true
			}
		}
	}
	now := time.Now().UTC()
	r := &Resource{Type: "PlatformVersion", Key: name + "/" + ver, Name: name, ARN: arn, Account: c.Account, Region: c.Region,
		Data: map[string]any{"PlatformVersion": ver, "_ok": strconv.FormatBool(ok)}, Tags: tagMap(c.In["Tags"]), Created: now, Updated: now}
	Begin(r, "plat")
	c.Put(r)
	ebEvent(c, "INFO", "Creating platform "+name+" version "+ver+".", map[string]string{"PlatformArn": arn})
	return map[string]any{"PlatformSummary": map[string]any{"PlatformArn": arn, "PlatformOwner": c.Account, "PlatformStatus": "Creating", "PlatformVersion": ver,
		"SupportedTierList": []any{}, "SupportedAddonList": []any{}}, "Builder": map[string]any{"ARN": core.ARN("codebuild", c.Region, c.Account, "project/"+name)}}, nil
}
