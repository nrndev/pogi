package generic

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/nrndev/pogi/internal/core"
)

// The option catalog of an Elastic Beanstalk platform: the default settings in
// elasticbeanstalk_options_data.go, typed by the rules below. One catalog serves every
// platform (the defaults are those of an Amazon Linux 2023 Python platform).

type ebOpt struct {
	ebDefault
	Type     string
	Min, Max *int
	Values   []string
	Severity string
	Desc     string
}

// ebTyped says what the catalog knows about an option beyond its default.
var ebTyped = map[string]struct {
	min, max *int
	values   []string
	desc     string
}{
	"aws:autoscaling:asg/MaxSize":  {min: ip(0), max: ip(10000), desc: "Maximum number of instances you want running. Must be a positive integer that is less than 10000."},
	"aws:autoscaling:asg/MinSize":  {min: ip(0), max: ip(10000), desc: "Minimum number of instances you want running. Must be a positive integer no greater than MaxSize."},
	"aws:autoscaling:asg/Cooldown": {min: ip(0), max: ip(10000)},

	"aws:elasticbeanstalk:environment/EnvironmentType":             {values: []string{"SingleInstance", "LoadBalanced"}},
	"aws:elasticbeanstalk:environment/LoadBalancerType":            {values: []string{"classic", "application", "network"}},
	"aws:elasticbeanstalk:command/DeploymentPolicy":                {values: []string{"AllAtOnce", "Rolling", "RollingWithAdditionalBatch", "Immutable", "TrafficSplitting"}},
	"aws:elasticbeanstalk:command/BatchSizeType":                   {values: []string{"Percentage", "Fixed"}},
	"aws:autoscaling:updatepolicy:rollingupdate/RollingUpdateType": {values: []string{"Health", "Time", "Immutable"}},
	"aws:ec2:vpc/ELBScheme":                                        {values: []string{"public", "internal"}},
}

func ip(n int) *int { return &n }

// ebNamespaces are the namespaces AWS has beyond the default settings: any option name is
// accepted in them, because pogi does not list every one.
var ebNamespaces = strings.Fields("aws:elasticbeanstalk:application:environment aws:elasticbeanstalk:managedactions " +
	"aws:elasticbeanstalk:managedactions:platformupdate aws:elasticbeanstalk:managedactions:platformupdate:instancerefresh " +
	"aws:elasticbeanstalk:healthreporting:system aws:elasticbeanstalk:hostmanager aws:elasticbeanstalk:xray " +
	"aws:elasticbeanstalk:environment:process:default aws:elasticbeanstalk:environment:proxy aws:elasticbeanstalk:environment:proxy:staticfiles " +
	"aws:elasticbeanstalk:sns:topics aws:elasticbeanstalk:trafficsplitting aws:elasticbeanstalk:container:python:staticfiles " +
	"aws:elasticbeanstalk:container:nodejs aws:elasticbeanstalk:container:php:phpini aws:elasticbeanstalk:container:tomcat:jvmoptions " +
	"aws:elasticbeanstalk:cloudwatch:logs:health aws:elasticbeanstalk:sqsd aws:elasticbeanstalk:application " +
	"aws:autoscaling:scheduledaction aws:elbv2:listener:default aws:elbv2:loadbalancer aws:elb:loadbalancer aws:elb:listener aws:elb:healthcheck " +
	"aws:elbv2:listenerrule:default aws:rds:dbinstance aws:ec2:instances aws:ec2:vpc aws:elasticbeanstalk:control")

func ebNamespaceKnown(ns string) bool {
	for _, d := range ebDefaults {
		if d.NS == ns {
			return true
		}
	}
	for _, n := range ebNamespaces {
		if n == ns {
			return true
		}
	}
	return !strings.HasPrefix(ns, "aws:") // a namespace of your own
}

// ebStrict namespaces are fully listed: an option name outside them is unknown.
func ebStrict(ns string) bool {
	return ns == "aws:autoscaling:asg" || ns == "aws:elasticbeanstalk:command"
}

func ebCatalog(region string) []ebOpt {
	var out []ebOpt
	for _, d := range ebDefaults {
		o := ebOpt{ebDefault: d, Type: "Scalar", Severity: "NoInterruption"}
		if d.Val != nil {
			v := strings.ReplaceAll(*d.Val, "%REGION%", region)
			o.Val = &v
			if v == "true" || v == "false" {
				o.Type = "Boolean"
			}
		}
		if t, ok := ebTyped[d.NS+"/"+d.Name]; ok {
			o.Min, o.Max, o.Values, o.Desc = t.min, t.max, t.values, t.desc
			if t.values != nil {
				o.Type = "Scalar"
			}
		}
		switch {
		case strings.HasPrefix(d.NS, "aws:ec2:vpc"), d.NS == "aws:autoscaling:launchconfiguration", d.NS == "aws:ec2:instances":
			o.Severity = "RestartEnvironment"
		case strings.HasPrefix(d.NS, "aws:elasticbeanstalk:container"), d.NS == "aws:elasticbeanstalk:application:environment":
			o.Severity = "RestartApplicationServer"
		}
		out = append(out, o)
	}
	return out
}

func (o ebOpt) describe() map[string]any {
	m := map[string]any{"Namespace": o.NS, "Name": o.Name, "ChangeSeverity": o.Severity, "UserDefined": false, "ValueType": o.Type}
	if o.Val != nil {
		m["DefaultValue"] = *o.Val
	}
	if o.Min != nil {
		m["MinValue"] = *o.Min
	}
	if o.Max != nil {
		m["MaxValue"] = *o.Max
	}
	if o.Values != nil {
		m["ValueOptions"] = ebTiers(o.Values)
	}
	return m
}

// ebEffective is the settings an environment or template really has: the defaults, then its own.
func ebEffective(region string, own []any) []any {
	set := map[string]map[string]any{}
	var order []string
	for _, o := range ebCatalog(region) {
		k := o.NS + "\x00" + o.Name
		m := map[string]any{"Namespace": o.NS, "OptionName": o.Name}
		if o.Res != "" {
			m["ResourceName"] = o.Res
		}
		if o.Val != nil {
			m["Value"] = *o.Val
		}
		set[k] = m
		order = append(order, k)
	}
	for _, x := range own {
		m, _ := x.(map[string]any)
		if m == nil {
			continue
		}
		k := str(m["Namespace"]) + "\x00" + str(m["OptionName"])
		if old, ok := set[k]; ok {
			if m["Value"] != nil {
				old["Value"] = m["Value"]
			}
			continue
		}
		set[k] = map[string]any{"Namespace": m["Namespace"], "OptionName": m["OptionName"], "Value": m["Value"]}
		order = append(order, k)
	}
	out := make([]any, 0, len(order))
	for _, k := range order {
		out = append(out, set[k])
	}
	return out
}

// ebValidate checks option settings against the catalog, as ValidateConfigurationSettings does.
// have is what the environment or template already stores. The messages are errors first,
// then warnings.
func ebValidate(region string, in, have []any) []map[string]any {
	cat := ebCatalog(region)
	find := func(ns, name string) *ebOpt {
		for i := range cat {
			if cat[i].NS == ns && cat[i].Name == name {
				return &cat[i]
			}
		}
		return nil
	}
	merged := ebOptions(have, in, nil)
	val := func(ns, name string) string {
		for _, x := range merged {
			if m := x.(map[string]any); str(m["Namespace"]) == ns && str(m["OptionName"]) == name {
				return str(m["Value"])
			}
		}
		if o := find(ns, name); o != nil && o.Val != nil {
			return *o.Val
		}
		return ""
	}
	var errs, warns []map[string]any
	bad := func(ns, name, msg string) {
		errs = append(errs, map[string]any{"Severity": "error", "Namespace": ns, "OptionName": name, "Message": msg})
	}
	invalid := func(ns, name, v, why string) {
		bad(ns, name, fmt.Sprintf("Invalid option value: '%s' (Namespace: '%s', OptionName: '%s'): %s", v, ns, name, why))
	}
	for _, x := range in {
		m, _ := x.(map[string]any)
		ns, name, v := str(m["Namespace"]), str(m["OptionName"]), str(m["Value"])
		o := find(ns, name)
		switch {
		case !ebNamespaceKnown(ns), o == nil && ebStrict(ns):
			bad(ns, name, fmt.Sprintf("Invalid option specification (Namespace: '%s', OptionName: '%s'): Unknown configuration setting.", ns, name))
			continue
		case o == nil:
			continue
		}
		if o.Min != nil || o.Max != nil {
			n, err := strconv.Atoi(v)
			switch {
			case err != nil:
				invalid(ns, name, v, "Value is not a number")
			case o.Min != nil && n < *o.Min:
				invalid(ns, name, v, fmt.Sprintf("Value is less than minimum allowed value: %d", *o.Min))
			case o.Max != nil && n > *o.Max:
				invalid(ns, name, v, fmt.Sprintf("Value exceeds maximum allowed value: %d", *o.Max))
			}
		}
		if o.Values != nil && v != "" {
			ok := false
			for _, a := range o.Values {
				ok = ok || a == v
			}
			if !ok {
				invalid(ns, name, v, "Value is not one of the allowed values: "+strings.Join(o.Values, ", "))
			}
		}
		if ns == "aws:elasticbeanstalk:command" && name == "BatchSize" {
			if n, err := strconv.Atoi(v); err == nil && val(ns, "BatchSizeType") == "Percentage" && n > 100 {
				invalid(ns, name, v, "Value exceeds maximum allowed value: 100 for Percentage Batch Size Type.")
			}
		}
	}
	if len(errs) == 0 {
		lo, e1 := strconv.Atoi(val("aws:autoscaling:asg", "MinSize"))
		hi, e2 := strconv.Atoi(val("aws:autoscaling:asg", "MaxSize"))
		if e1 == nil && e2 == nil && lo > hi {
			const ns = "aws:autoscaling:asg"
			invalid(ns, "MinSize", val(ns, "MinSize"), "MinSize is greater than MaxSize")
			invalid(ns, "MaxSize", val(ns, "MaxSize"), "MaxSize is less than MinSize")
		}
	}
	if val("aws:autoscaling:launchconfiguration", "IamInstanceProfile") == "" {
		warns = append(warns, map[string]any{"Severity": "warning", "Namespace": "aws:autoscaling:launchconfiguration", "OptionName": "IamInstanceProfile",
			"Message": "The environment does not have an IAM instance profile associated with it. To improve deployment speed please associate an IAM instance profile with the environment."})
	}
	return append(errs, warns...)
}

// ebCheckOptions refuses option settings with an error message, as the calls that store them do.
func ebCheckOptions(c *Call, have []any) error {
	for _, m := range ebValidate(c.Region, asList(c.In["OptionSettings"]), have) {
		if m["Severity"] == "error" {
			return ebErr("ConfigurationValidationException", "Configuration validation exception: %s", m["Message"])
		}
	}
	return nil
}

func init() {
	Override("elasticbeanstalk", "ValidateConfigurationSettings", func(c *Call) (map[string]any, error) {
		app := str(c.In["ApplicationName"])
		if c.Get("Application", app) == nil {
			return nil, ebNoApp(app)
		}
		var have []any
		switch {
		case str(c.In["TemplateName"]) != "":
			t := c.Get("ConfigurationTemplate", app, str(c.In["TemplateName"]))
			if t == nil {
				return nil, ebErr("InvalidParameterValue", "No Configuration Template named '%s/%s' found.", app, str(c.In["TemplateName"]))
			}
			have = asList(t.Data["OptionSettings"])
		case str(c.In["EnvironmentName"]) != "":
			e := c.Get("Environment", str(c.In["EnvironmentName"]))
			if e == nil || str(e.Data["ApplicationName"]) != app {
				return nil, ebErr("InvalidParameterValue", "No Environment found for EnvironmentName = '%s'.", str(c.In["EnvironmentName"]))
			}
			have = asList(e.Data["OptionSettings"])
		default:
			return nil, core.Errorf(400, "MissingParameter", "You must specify either TemplateName or EnvironmentName.")
		}
		var out []any
		for _, m := range ebValidate(c.Region, asList(c.In["OptionSettings"]), have) {
			out = append(out, m)
		}
		return map[string]any{"Messages": orEmpty(out)}, nil
	})
	Override("elasticbeanstalk", "DescribeConfigurationOptions", func(c *Call) (map[string]any, error) {
		stack, arn := str(c.In["SolutionStackName"]), str(c.In["PlatformArn"])
		switch {
		case str(c.In["TemplateName"]) != "":
			t := c.Get("ConfigurationTemplate", str(c.In["ApplicationName"]), str(c.In["TemplateName"]))
			if t == nil {
				return nil, ebErr("InvalidParameterValue", "No Configuration Template named '%s/%s' found.", str(c.In["ApplicationName"]), str(c.In["TemplateName"]))
			}
			stack, arn = str(t.Data["SolutionStackName"]), str(t.Data["PlatformArn"])
		case str(c.In["EnvironmentName"]) != "":
			e := c.Get("Environment", str(c.In["EnvironmentName"]))
			if e == nil {
				return nil, ebErr("InvalidParameterValue", "No Environment found for EnvironmentName = '%s'.", str(c.In["EnvironmentName"]))
			}
			stack, arn = str(e.Data["SolutionStackName"]), str(e.Data["PlatformArn"])
		case stack == "" && arn == "":
			return nil, core.Errorf(400, "MissingParameter", "You must specify one of ApplicationName and TemplateName, EnvironmentName, SolutionStackName or PlatformArn.")
		}
		c.In["SolutionStackName"], c.In["PlatformArn"] = stack, arn
		if err := ebCheckStack(c); err != nil {
			return nil, err
		}
		ebStackFields(c)
		want := map[string]bool{}
		for _, x := range asList(c.In["Options"]) {
			m, _ := x.(map[string]any)
			want[str(m["Namespace"])+"\x00"+str(m["OptionName"])] = true
		}
		var opts []any
		for _, o := range ebCatalog(c.Region) {
			if len(want) == 0 || want[o.NS+"\x00"+o.Name] {
				opts = append(opts, o.describe())
			}
		}
		out := map[string]any{"Options": orEmpty(opts)}
		if s := str(c.In["SolutionStackName"]); s != "" {
			out["SolutionStackName"] = s
		}
		if a := str(c.In["PlatformArn"]); a != "" {
			out["PlatformArn"] = a
		}
		return out, nil
	})
}
