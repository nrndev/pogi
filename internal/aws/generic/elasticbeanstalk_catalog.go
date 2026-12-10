package generic

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/nrndev/pogi/internal/core"
)

// ebBranch is one row of the platform catalog.
type ebBranch struct {
	Platform, Name, Order, State string
	Tiers                        []string
}

const ebAL2023 = "running on 64bit Amazon Linux 2023"

var (
	ebBranches = ebParseBranches()
	// The newest version of each platform (the catalog has one version per branch).
	ebVersions = map[string]string{".NET Core on Linux": "3.11.9", "Tomcat": "5.14.9", "Python": "4.13.5", "Node.js": "6.9.0"}
	ebWindows  = []string{"Windows Server Core 2025", "Windows Server 2016", "Windows Server 2022", "Windows Server Core 2016",
		"Windows Server Core 2022", "Windows Server 2019", "Windows Server 2025", "Windows Server Core 2019"}
	ebLangRe = regexp.MustCompile(`^(Python|Node\.js|PHP|Ruby|Go) (\d[\d.]*)`)
)

func ebParseBranches() []ebBranch {
	var out []ebBranch
	for _, l := range strings.Split(ebBranchData, "\n") {
		f := strings.Split(l, "|")
		if len(f) != 5 {
			continue
		}
		b := ebBranch{f[0], f[1], f[2], f[3], nil}
		switch f[4] {
		case "WW":
			b.Tiers = []string{"WebServer/Standard", "Worker/SQS/HTTP"}
		case "W":
			b.Tiers = []string{"WebServer/Standard"}
		}
		out = append(out, b)
	}
	return out
}

func ebTiers(t []string) []any {
	out := []any{}
	for _, s := range t {
		out = append(out, s)
	}
	return out
}

// ebFilter keeps the rows a Filters list lets through. get returns a row's value for a
// filter attribute; an attribute nobody knows is an error, as in AWS.
func ebFilter[T any](in any, rows []T, get func(T, string) ([]string, bool)) ([]T, error) {
	for _, f := range asList(in) {
		fm, _ := f.(map[string]any)
		attr := str(fm["Attribute"])
		if attr == "" {
			attr = str(fm["Type"])
		}
		op := str(fm["Operator"])
		var vals []string
		for _, v := range asList(fm["Values"]) {
			vals = append(vals, str(v))
		}
		if _, ok := get(*new(T), attr); !ok {
			return nil, core.Errorf(400, "InvalidParameterValue", "Unknown filter attribute '%s'.", attr)
		}
		var kept []T
		for _, r := range rows {
			have, _ := get(r, attr)
			if ebMatch(have, op, vals) {
				kept = append(kept, r)
			}
		}
		rows = kept
	}
	return rows, nil
}

func ebMatch(have []string, op string, vals []string) bool {
	any1 := func(f func(h, v string) bool) bool {
		for _, h := range have {
			for _, v := range vals {
				if f(strings.ToLower(h), strings.ToLower(v)) {
					return true
				}
			}
		}
		return false
	}
	num := func(f func(a, b int) bool) bool {
		return any1(func(h, v string) bool {
			a, e1 := strconv.Atoi(h)
			b, e2 := strconv.Atoi(v)
			return e1 == nil && e2 == nil && f(a, b)
		})
	}
	switch op {
	case "!=":
		return !any1(func(h, v string) bool { return h == v })
	case "<":
		return num(func(a, b int) bool { return a < b })
	case "<=":
		return num(func(a, b int) bool { return a <= b })
	case ">":
		return num(func(a, b int) bool { return a > b })
	case ">=":
		return num(func(a, b int) bool { return a >= b })
	case "contains":
		return any1(strings.Contains)
	case "begins_with":
		return any1(strings.HasPrefix)
	case "ends_with":
		return any1(strings.HasSuffix)
	}
	return any1(func(h, v string) bool { return h == v })
}

func ebBranchVal(b ebBranch, attr string) ([]string, bool) {
	switch attr {
	case "PlatformName":
		return []string{b.Platform}, true
	case "BranchName":
		return []string{b.Name}, true
	case "LifecycleState":
		return []string{b.State}, true
	case "BranchOrder":
		return []string{b.Order}, true
	case "SupportedTier":
		return b.Tiers, true
	}
	return nil, false
}

// ebPlat is a platform version: one for each Amazon Linux 2023 branch.
type ebPlat struct {
	b       ebBranch
	Version string
	cust    *Resource // set for a custom platform made with CreatePlatformVersion
}

func ebPlats() []ebPlat {
	var out []ebPlat
	for _, b := range ebBranches {
		if strings.HasSuffix(b.Name, ebAL2023) {
			v := ebVersions[b.Platform]
			if v == "" {
				v = "4.9.0"
			}
			out = append(out, ebPlat{b, v, nil})
		}
	}
	return out
}

func (p ebPlat) lifecycle() string {
	if p.cust != nil {
		return "Recommended"
	}
	if p.b.State == "Supported" {
		return "Recommended"
	}
	return "Retired"
}

func (p ebPlat) arn(region string) string {
	if p.cust != nil {
		return p.cust.ARN
	}
	return "arn:aws:elasticbeanstalk:" + region + "::platform/" + p.b.Name + "/" + p.Version
}

// stack is the solution stack name of the platform version.
func (p ebPlat) stack() string {
	what := strings.TrimSuffix(p.b.Name, " "+ebAL2023)
	what = strings.Replace(what, " with ", " ", 1)
	return "64bit Amazon Linux 2023 v" + p.Version + " running " + what
}

func (p ebPlat) category() string {
	return strings.TrimSuffix(p.b.Platform, " on Linux")
}

func ebPlatVal(p ebPlat, attr string) ([]string, bool) {
	if p.cust != nil {
		switch attr {
		case "PlatformStatus":
			return []string{ebPlatStatus(p.cust)}, true
		case "PlatformVersion":
			return []string{p.Version}, true
		case "PlatformName":
			return []string{p.cust.Name}, true
		case "PlatformOwner":
			return []string{p.cust.Account, "self"}, true
		case "PlatformBranchName", "PlatformLifecycleState", "SupportedTier", "SupportedAddon", "ProgrammingLanguageName", "OperatingSystemName":
			return nil, true
		}
		return nil, false
	}
	switch attr {
	case "PlatformName":
		return []string{p.b.Name}, true
	case "PlatformStatus":
		return []string{"Ready"}, true
	case "PlatformVersion":
		return []string{p.Version}, true
	case "PlatformBranchName":
		return []string{p.b.Name}, true
	case "PlatformLifecycleState":
		return []string{p.lifecycle()}, true
	case "PlatformOwner":
		return []string{"AWSElasticBeanstalk"}, true
	case "SupportedTier":
		return p.b.Tiers, true
	case "SupportedAddon":
		return ebAddons(p), true
	case "ProgrammingLanguageName":
		if m := ebLangRe.FindStringSubmatch(p.b.Name); m != nil {
			return []string{m[1]}, true
		}
		return nil, true
	case "OperatingSystemName":
		return []string{"Amazon Linux"}, true
	}
	return nil, false
}

func ebAddons(p ebPlat) []string {
	return []string{"Log/CloudWatch", "Log/S3", "Monitoring/Healthd", "WorkerDaemon/SQSD"}
}

func (p ebPlat) summary(region string) map[string]any {
	if p.cust != nil {
		return map[string]any{"PlatformArn": p.cust.ARN, "PlatformOwner": p.cust.Account, "PlatformStatus": ebPlatStatus(p.cust),
			"PlatformVersion": p.Version, "SupportedTierList": []any{}, "SupportedAddonList": []any{}}
	}
	return map[string]any{"PlatformArn": p.arn(region), "PlatformOwner": "AWSElasticBeanstalk", "PlatformStatus": "Ready",
		"PlatformCategory": p.category(), "OperatingSystemName": "Amazon Linux", "OperatingSystemVersion": "2023",
		"SupportedTierList": ebTiers(p.b.Tiers), "SupportedAddonList": ebTiers(ebAddons(p)), "PlatformVersion": p.Version,
		"PlatformLifecycleState": p.lifecycle(), "PlatformBranchName": p.b.Name, "PlatformBranchLifecycleState": p.b.State}
}

func (p ebPlat) describe(region string) map[string]any {
	if p.cust != nil {
		return map[string]any{"PlatformArn": p.cust.ARN, "PlatformOwner": p.cust.Account, "PlatformName": p.cust.Name, "PlatformVersion": p.Version,
			"PlatformStatus": ebPlatStatus(p.cust), "DateCreated": p.cust.Created.Format(timeFmt), "DateUpdated": p.cust.Updated.Format(timeFmt),
			"SupportedTierList": []any{}, "SupportedAddonList": []any{}, "Frameworks": []any{}, "CustomAmiList": []any{}, "ProgrammingLanguages": []any{}}
	}
	what := strings.TrimSuffix(p.b.Name, " "+ebAL2023)
	d := map[string]any{"PlatformArn": p.arn(region), "PlatformOwner": "AWSElasticBeanstalk", "PlatformName": p.b.Name, "PlatformVersion": p.Version,
		"SolutionStackName": p.stack(), "PlatformStatus": "Ready", "DateCreated": "2025-01-01T00:00:00Z", "DateUpdated": "2025-01-01T00:00:00Z",
		"PlatformCategory": p.category(), "Description": "64bit Amazon Linux 2023 running " + what, "Maintainer": "aws-elasticbeanstalk-platforms@amazon.com",
		"OperatingSystemName": "Amazon Linux", "OperatingSystemVersion": "2023",
		"Frameworks":        []any{map[string]any{"Name": "", "Version": ""}},
		"CustomAmiList":     []any{map[string]any{"VirtualizationType": "pv", "ImageId": ""}, map[string]any{"VirtualizationType": "hvm", "ImageId": "ami-0" + randHex(16)}},
		"SupportedTierList": ebTiers(p.b.Tiers), "SupportedAddonList": ebTiers(ebAddons(p)),
		"PlatformLifecycleState": p.lifecycle(), "PlatformBranchName": p.b.Name, "PlatformBranchLifecycleState": p.b.State}
	if m := ebLangRe.FindStringSubmatch(p.b.Name); m != nil {
		d["ProgrammingLanguages"] = []any{map[string]any{"Name": m[1], "Version": m[2]}}
	}
	return d
}

// ebStacks are the solution stack names of the catalog: the supported Amazon Linux 2023
// platforms and the Windows Server ones.
func ebStacks() (names []string, types map[string][]any) {
	types = map[string][]any{}
	for _, w := range ebWindows {
		n := "64bit " + w + " v2.23.6 running IIS 10.0"
		names = append(names, n)
		types[n] = []any{"zip"}
	}
	for _, p := range ebPlats() {
		if p.b.State != "Supported" {
			continue
		}
		names = append(names, p.stack())
		types[p.stack()] = []any{"zip"}
		if p.b.Platform == "Tomcat" {
			types[p.stack()] = []any{"war", "zip"}
		}
	}
	return
}

// ebCheckStack rejects a solution stack or platform ARN the catalog doesn't have.
func ebCheckStack(c *Call) error {
	if s := str(c.In["SolutionStackName"]); s != "" {
		names, _ := ebStacks()
		for _, n := range names {
			if n == s {
				return nil
			}
		}
		// ponytail: stacks of retired platforms are refused too; AWS still lists some of them
		for _, p := range ebPlats() {
			if p.stack() == s {
				return nil
			}
		}
		return core.Errorf(400, "InvalidParameterValue", "No Solution Stack named '%s' found.", s)
	}
	if a := str(c.In["PlatformArn"]); a != "" && ebFindPlat(c, a) == nil {
		return core.Errorf(400, "InvalidParameterValue", "Platform '%s' does not exist.", a)
	}
	return nil
}

// ebCustom lists the custom platform versions of the account.
func ebCustom(c *Call) []ebPlat {
	var out []ebPlat
	for _, r := range c.List("PlatformVersion") {
		out = append(out, ebPlat{ebBranch{}, str(r.Data["PlatformVersion"]), r})
	}
	return out
}

func ebFindPlat(c *Call, arn string) *ebPlat {
	for _, p := range append(ebPlats(), ebCustom(c)...) {
		if p.arn(c.Region) == arn {
			return &p
		}
	}
	return nil
}

func init() {
	Override("elasticbeanstalk", "ListPlatformBranches", func(c *Call) (map[string]any, error) {
		rows, err := ebFilter(c.In["Filters"], ebBranches, ebBranchVal)
		if err != nil {
			return nil, err
		}
		var items []any
		for _, b := range rows {
			o, _ := strconv.Atoi(b.Order)
			items = append(items, map[string]any{"PlatformName": b.Platform, "BranchName": b.Name, "LifecycleState": b.State,
				"BranchOrder": o, "SupportedTierList": ebTiers(b.Tiers)})
		}
		page, next, err := costPageOf(c, items, c.In["NextToken"], c.In["MaxRecords"], 1000)
		if err != nil {
			return nil, err
		}
		return map[string]any{"PlatformBranchSummaryList": orEmpty(page), "NextToken": next}, nil
	})
	Override("elasticbeanstalk", "ListPlatformVersions", func(c *Call) (map[string]any, error) {
		rows, err := ebFilter(c.In["Filters"], append(ebPlats(), ebCustom(c)...), ebPlatVal)
		if err != nil {
			return nil, err
		}
		var items []any
		for _, p := range rows {
			items = append(items, p.summary(c.Region))
		}
		page, next, err := costPageOf(c, items, c.In["NextToken"], c.In["MaxRecords"], 1000)
		if err != nil {
			return nil, err
		}
		return map[string]any{"PlatformSummaryList": orEmpty(page), "NextToken": next}, nil
	})
	Override("elasticbeanstalk", "DescribePlatformVersion", func(c *Call) (map[string]any, error) {
		a := str(c.In["PlatformArn"])
		if p := ebFindPlat(c, a); p != nil {
			return map[string]any{"PlatformDescription": p.describe(c.Region)}, nil
		}
		return nil, core.Errorf(400, "InvalidParameterValue", "Platform '%s' does not exist.", a)
	})
	Override("elasticbeanstalk", "ListAvailableSolutionStacks", func(c *Call) (map[string]any, error) {
		names, types := ebStacks()
		var n, d []any
		for _, s := range names {
			n = append(n, s)
			d = append(d, map[string]any{"SolutionStackName": s, "PermittedFileTypes": types[s]})
		}
		return map[string]any{"SolutionStacks": n, "SolutionStackDetails": d}, nil
	})
	Override("elasticbeanstalk", "DescribeAccountAttributes", func(c *Call) (map[string]any, error) {
		q := func(n int) any { return map[string]any{"Maximum": n} }
		return map[string]any{"ResourceQuotas": map[string]any{"ApplicationQuota": q(75), "ApplicationVersionQuota": q(1000),
			"EnvironmentQuota": q(200), "ConfigurationTemplateQuota": q(2000), "CustomPlatformQuota": q(50), "HealthGroupQuota": q(10)}}, nil
	})
}
