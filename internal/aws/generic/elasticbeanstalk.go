package generic

import (
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// Elastic Beanstalk: applications, versions (source bundle in S3), configuration
// templates and environments, as metadata. An environment goes Launching to
// Ready (Health Grey to Green) with a CNAME; no containers run.
func init() {
	Derive("elasticbeanstalk", "Environment", ebEnvState)

	// The account's bucket for source bundles and logs, made on first use.
	Override("elasticbeanstalk", "CreateStorageLocation", func(c *Call) (map[string]any, error) {
		bucket := "elasticbeanstalk-" + c.Region + "-" + c.Account
		if st, _, _ := c.Hub().Do(c.Account, c.Region, "s3", http.MethodHead, "/"+bucket, nil, nil); st >= 300 {
			var body []byte
			if c.Region != "us-east-1" {
				body = []byte("<CreateBucketConfiguration><LocationConstraint>" + c.Region + "</LocationConstraint></CreateBucketConfiguration>")
			}
			if st, _, b := c.Hub().Do(c.Account, c.Region, "s3", http.MethodPut, "/"+bucket, nil, body); st >= 300 {
				return nil, core.Errorf(500, "InsufficientPrivilegesException", "Cannot create the storage location: %s", b)
			}
		}
		return map[string]any{"S3Bucket": bucket}, nil
	})

	// An S3 source bundle has to exist.
	Override("elasticbeanstalk", "CreateApplicationVersion", func(c *Call) (map[string]any, error) {
		if c.In["SourceBundle"] == nil {
			c.In["SourceBundle"] = map[string]any{"S3Bucket": "elasticbeanstalk-" + c.Region, "S3Key": "GenericSampleApplication"}
		} else if sb, _ := c.In["SourceBundle"].(map[string]any); sb != nil {
			bucket, key := str(sb["S3Bucket"]), str(sb["S3Key"])
			if st, _, _ := c.Hub().Do(c.Account, c.Region, "s3", http.MethodHead, "/"+bucket+"/"+key, nil, nil); st >= 300 {
				return nil, core.Errorf(400, "InvalidParameterCombination", "Unable to download from S3 location (Bucket: %s  Key: %s). Reason: Not Found", bucket, key)
			}
		}
		if c.Get("Application", str(c.In["ApplicationName"])) == nil {
			return nil, ebNoApp(str(c.In["ApplicationName"]))
		}
		if _, err := c.Default(); err != nil {
			return nil, err
		}
		r := c.Res
		r.ARN = c.arnOf("applicationversion/"+str(c.In["ApplicationName"])+"/"+str(c.In["VersionLabel"]), nil)
		delete(r.Data, "Status")
		if c.In["Process"] == true {
			final := "FAILED"
			if sb, _ := c.In["SourceBundle"].(map[string]any); sb == nil || str(sb["S3Key"]) == "GenericSampleApplication" || ebBundleOK(c, str(sb["S3Bucket"]), str(sb["S3Key"])) {
				final = "PROCESSED"
			}
			r.Data["_process"] = final
			Begin(r, "ver")
		}
		c.Put(r)
		ebEvent(c, "INFO", "Created new Application Version: "+str(c.In["VersionLabel"]), map[string]string{"ApplicationName": str(c.In["ApplicationName"]), "VersionLabel": str(c.In["VersionLabel"])})
		return c.Fill(r), nil
	})
	Override("elasticbeanstalk", "CreateConfigurationTemplate", func(c *Call) (map[string]any, error) {
		if c.Get("Application", str(c.In["ApplicationName"])) == nil {
			return nil, ebNoApp(str(c.In["ApplicationName"]))
		}
		if err := ebCheckStack(c); err != nil {
			return nil, err
		}
		ebStackFields(c)
		if err := ebCheckOptions(c, nil); err != nil {
			return nil, err
		}
		out, err := c.Default()
		if err != nil {
			return nil, err
		}
		out["TemplateUrl"] = "https://s3-" + c.Region + ".amazonaws.com/elasticbeanstalk-" + c.Region + "-" + c.Account + "/resources/templates/" + str(c.In["ApplicationName"]) + "/" + str(c.In["TemplateName"])
		return out, nil
	})
	for _, op := range []string{"DescribeApplications", "DescribeApplicationVersions"} {
		Override("elasticbeanstalk", op, func(c *Call) (map[string]any, error) {
			out, err := c.Default()
			if err != nil { // a name that matches nothing is an empty list here
				return map[string]any{c.Op[len("Describe"):]: []any{}}, nil
			}
			if c.Op == "DescribeApplications" {
				ebApps(c, out)
			}
			return out, nil
		})
	}
	Override("elasticbeanstalk", "CreateApplication", func(c *Call) (map[string]any, error) {
		out, err := c.Default()
		if err != nil {
			return nil, err
		}
		if a, ok := out["Application"].(map[string]any); ok {
			ebApp(c, a)
		}
		f := map[string]string{"ApplicationName": str(c.In["ApplicationName"])}
		ebEvent(c, "INFO", "createApplication is starting.", f)
		ebEvent(c, "INFO", "Created new Application: "+str(c.In["ApplicationName"]), f)
		ebEvent(c, "INFO", "createApplication completed successfully.", f)
		return out, nil
	})
	Override("elasticbeanstalk", "UpdateConfigurationTemplate", func(c *Call) (map[string]any, error) {
		app, name := str(c.In["ApplicationName"]), str(c.In["TemplateName"])
		r := c.Get("ConfigurationTemplate", app, name)
		if r == nil {
			if c.Get("Application", app) == nil {
				return nil, ebNoApp(app)
			}
			return nil, core.Errorf(400, "InvalidParameterValue", "No Configuration Template named '%s/%s' found.", app, name)
		}
		have := asList(r.Data["OptionSettings"])
		if err := ebCheckOptions(c, have); err != nil {
			return nil, err
		}
		if c.In["OptionSettings"] != nil || c.In["OptionsToRemove"] != nil {
			r.Data["OptionSettings"] = ebOptions(have, asList(c.In["OptionSettings"]), asList(c.In["OptionsToRemove"]))
		}
		if c.In["Description"] != nil {
			r.Data["Description"] = c.In["Description"]
		}
		r.Updated = time.Now().UTC()
		c.Put(r)
		return c.Fill(r), nil
	})
	for _, op := range []string{"UpdateApplication", "DeleteApplicationVersion", "UpdateApplicationVersion", "DeleteConfigurationTemplate"} {
		Override("elasticbeanstalk", op, func(c *Call) (map[string]any, error) {
			app := str(c.In["ApplicationName"])
			if c.Get("Application", app) == nil {
				return nil, ebNoApp(app)
			}
			switch c.Op {
			case "UpdateApplicationVersion", "DeleteApplicationVersion":
				if c.Get("ApplicationVersion", app, str(c.In["VersionLabel"])) == nil {
					if c.Op == "DeleteApplicationVersion" {
						return map[string]any{}, nil // nothing to delete
					}
					return nil, ebErr("InvalidParameterValue", "Application version with label '%s' not found in application '%s'", str(c.In["VersionLabel"]), app)
				}
			case "DeleteConfigurationTemplate":
				if c.Get("ConfigurationTemplate", app, str(c.In["TemplateName"])) == nil {
					return nil, ebErr("InvalidParameterValue", "No Configuration Template named '%s/%s' found.", app, str(c.In["TemplateName"]))
				}
			}
			out, err := c.Default()
			if err != nil {
				return nil, err
			}
			if a, ok := out["Application"].(map[string]any); ok {
				ebApp(c, a)
			}
			return out, nil
		})
	}

	// ---- environments
	Override("elasticbeanstalk", "CreateEnvironment", func(c *Call) (map[string]any, error) {
		app, name := str(c.In["ApplicationName"]), str(c.In["EnvironmentName"])
		if str(c.In["TemplateName"]) == "" && str(c.In["SolutionStackName"]) == "" && str(c.In["PlatformArn"]) == "" {
			return nil, core.Errorf(400, "MissingParameter", "You must specify either Configuration Template name or Solution Stack name.")
		}
		if c.Get("Application", app) == nil {
			return nil, ebNoApp(app)
		}
		if old := c.Get("Environment", name); old != nil {
			if ebEnvPhase(old) != "Terminated" {
				return nil, core.Errorf(400, "InvalidParameterValue", "Environment %s already exists.", name)
			}
			c.Svc.Delete(c.Account, c.Region, "Environment", name) // a terminated name can be used again
		}
		if v := str(c.In["VersionLabel"]); v != "" && c.Get("ApplicationVersion", app, v) == nil {
			return nil, core.Errorf(400, "InvalidParameterValue", "No Application Version named '%s' found.", v)
		}
		if t := str(c.In["TemplateName"]); t != "" {
			tm := c.Get("ConfigurationTemplate", app, t)
			if tm == nil {
				return nil, core.Errorf(400, "InvalidParameterValue", "No Configuration Template named '%s/%s' found.", app, t)
			}
			// the environment starts from the template's platform and options
			for _, k := range []string{"SolutionStackName", "PlatformArn"} {
				if str(c.In[k]) == "" && tm.Data[k] != nil {
					c.In[k] = tm.Data[k]
				}
			}
			c.In["OptionSettings"] = ebOptions(asList(tm.Data["OptionSettings"]), asList(c.In["OptionSettings"]), nil)
		}
		if err := ebCheckStack(c); err != nil {
			return nil, err
		}
		ebStackFields(c)
		if err := ebCheckOptions(c, nil); err != nil {
			return nil, err
		}
		if _, err := c.Default(); err != nil {
			return nil, err
		}
		r := c.Res
		prefix := str(c.In["CNAMEPrefix"])
		if prefix == "" {
			prefix = strings.ToLower(name)
		}
		r.ARN = c.arnOf("environment/"+app+"/"+name, nil)
		r.Data["EnvironmentId"] = "e-" + randHex(10)
		r.Data["_prefix"] = prefix
		r.Data["_cname"] = prefix + ".eba-" + randHex(4) + "." + c.Region + ".elasticbeanstalk.localhost"
		r.Data["_endpoint"] = "awseb-e-" + randHex(10) + "-stack-AWSEBLoadBalancer-" + randHex(8) + "." + c.Region + ".elb.localhost"
		if ebSingle(r) { // a single instance has an address, not a load balancer
			r.Data["_endpoint"] = "127.0.0.1"
		}
		r.Data["_phase"] = "launch"
		if r.Data["Tier"] == nil {
			r.Data["Tier"] = map[string]any{"Name": "WebServer", "Type": "Standard", "Version": "1.0"}
		}
		Begin(r, "env")
		ebSchedule(r)
		c.Put(r)
		ebEvent(c, "INFO", "createEnvironment is starting.", map[string]string{"ApplicationName": app, "EnvironmentName": name})
		return c.Fill(r), nil
	})
	Override("elasticbeanstalk", "DescribeEnvironments", func(c *Call) (map[string]any, error) {
		names, ids := asList(c.In["EnvironmentNames"]), asList(c.In["EnvironmentIds"])
		var items []any
		for _, r := range c.List("Environment") {
			switch {
			case len(names) > 0 && !slices.Contains(names, any(r.Name)),
				len(ids) > 0 && !slices.Contains(ids, r.Data["EnvironmentId"]),
				str(c.In["ApplicationName"]) != "" && str(r.Data["ApplicationName"]) != str(c.In["ApplicationName"]),
				str(c.In["VersionLabel"]) != "" && str(r.Data["VersionLabel"]) != str(c.In["VersionLabel"]),
				c.In["IncludeDeleted"] != true && ebEnvPhase(r) == "Terminated":
				continue
			}
			items = append(items, c.fillItem(c.op.out.Members["Environments"].sh.Member.sh, r, "Environments"))
		}
		return map[string]any{"Environments": orEmpty(items)}, nil
	})
	Override("elasticbeanstalk", "UpdateEnvironment", func(c *Call) (map[string]any, error) {
		r, err := ebEnvNamed(c, "")
		if err != nil {
			return nil, err
		}
		if err := ebReady(r); err != nil {
			return nil, err
		}
		if t, _ := c.In["Tier"].(map[string]any); t != nil {
			old, _ := r.Data["Tier"].(map[string]any)
			if str(t["Name"]) != str(old["Name"]) || str(t["Type"]) != str(old["Type"]) {
				return nil, core.Errorf(400, "InvalidParameterValue", "Unsupported environment tier %s version %s for solution stack '%s'", str(t["Name"]), str(t["Version"]), str(r.Data["SolutionStackName"]))
			}
		}
		if t := str(c.In["TemplateName"]); t != "" && c.Get("ConfigurationTemplate", str(r.Data["ApplicationName"]), t) == nil {
			return nil, core.Errorf(400, "InvalidParameterValue", "No Configuration Template named '%s' found.", t)
		}
		if v := str(c.In["VersionLabel"]); v != "" && c.Get("ApplicationVersion", str(r.Data["ApplicationName"]), v) == nil {
			return nil, core.Errorf(400, "InvalidParameterValue", "No Application Version named '%s' found.", v)
		}
		c.In["EnvironmentName"] = r.Name
		delete(c.In, "EnvironmentId")
		prev := r.Data["OptionSettings"]
		if c.In["OptionSettings"] != nil || c.In["OptionsToRemove"] != nil {
			if err := ebCheckOptions(c, asList(prev)); err != nil {
				return nil, err
			}
			c.In["OptionSettings"] = ebOptions(asList(prev), asList(c.In["OptionSettings"]), asList(c.In["OptionsToRemove"]))
		}
		if _, err := c.Default(); err != nil {
			return nil, err
		}
		r = c.Res
		r.Data["_prevOptions"] = prev
		ebUpdate(r)
		ebSchedule(r)
		c.Put(r)
		ebEvent(c, "INFO", "Environment update is starting.", map[string]string{"ApplicationName": str(r.Data["ApplicationName"]), "EnvironmentName": r.Name})
		return c.Fill(r), nil
	})
	Override("elasticbeanstalk", "TerminateEnvironment", func(c *Call) (map[string]any, error) {
		r, err := ebEnvNamed(c, "")
		if err != nil {
			return nil, err
		}
		if ebEnvPhase(r) == "Launching" {
			return nil, core.Errorf(400, "InvalidParameterValue", "Cannot terminate environment named %s. It is currently initial.", r.Name)
		}
		r.Data["_phase"] = "terminate"
		Begin(r, "env")
		c.Put(r)
		ebEvent(c, "INFO", "terminateEnvironment is starting.", map[string]string{"ApplicationName": str(r.Data["ApplicationName"]), "EnvironmentName": r.Name})
		return c.Fill(r), nil
	})
	for _, op := range []string{"RebuildEnvironment", "RestartAppServer", "AbortEnvironmentUpdate"} {
		Override("elasticbeanstalk", op, func(c *Call) (map[string]any, error) {
			r, err := ebEnv(c)
			if err != nil {
				return nil, err
			}
			switch c.Op {
			case "RebuildEnvironment":
				if err := ebReady(r); err != nil {
					return nil, err
				}
				r.Data["_phase"] = "update"
				Begin(r, "env")
				c.Put(r)
			case "AbortEnvironmentUpdate":
				if ebEnvPhase(r) != "Updating" {
					return nil, core.Errorf(400, "InvalidParameterValue", "Environment named %s is in an invalid state for this operation. Must be pending deployment.", r.Name)
				}
				// the update is cancelled: the options go back and the environment is Ready at once
				r.Data["OptionSettings"] = r.Data["_prevOptions"]
				r.Data["_phase"] = "ready"
				Begin(r, "env")
				c.Put(r)
			}
			return map[string]any{}, nil
		})
	}
	Override("elasticbeanstalk", "DescribeEnvironmentHealth", func(c *Call) (map[string]any, error) {
		r, err := ebEnv(c)
		if err != nil {
			return nil, err
		}
		d := ebEnvState(r)
		return map[string]any{"EnvironmentName": r.Name, "HealthStatus": d["HealthStatus"], "Status": d["Status"], "Color": d["Health"],
			"Causes": []any{}, "RefreshedAt": time.Now().UTC().Format(time.RFC3339)}, nil
	})
	Override("elasticbeanstalk", "DescribeEnvironmentResources", func(c *Call) (map[string]any, error) {
		r, err := ebEnv(c)
		if err != nil {
			return nil, err
		}
		return map[string]any{"EnvironmentResources": map[string]any{"EnvironmentName": r.Name, "AutoScalingGroups": []any{}, "Instances": []any{},
			"LaunchConfigurations": []any{}, "LaunchTemplates": []any{}, "LoadBalancers": []any{}, "Queues": []any{}, "Triggers": []any{}}}, nil
	})
	Override("elasticbeanstalk", "CheckDNSAvailability", func(c *Call) (map[string]any, error) {
		cname := str(c.In["CNAMEPrefix"]) + "." + c.Region + ".elasticbeanstalk.localhost"
		for _, r := range c.List("Environment") {
			if r.Data["_prefix"] == c.In["CNAMEPrefix"] && ebEnvPhase(r) != "Terminated" {
				return map[string]any{"Available": false}, nil
			}
		}
		return map[string]any{"Available": true, "FullyQualifiedCNAME": cname}, nil
	})

	// ---- configuration: what the environment or template stores
	Override("elasticbeanstalk", "DescribeConfigurationSettings", func(c *Call) (map[string]any, error) {
		app := str(c.In["ApplicationName"])
		var r *Resource
		switch {
		case str(c.In["TemplateName"]) != "":
			r = c.Get("ConfigurationTemplate", app, str(c.In["TemplateName"]))
		case str(c.In["EnvironmentName"]) != "":
			r = c.Get("Environment", str(c.In["EnvironmentName"]))
			if r != nil && str(r.Data["ApplicationName"]) != app {
				r = nil
			}
		}
		if r == nil && str(c.In["TemplateName"]) != "" {
			return nil, core.Errorf(400, "InvalidParameterValue", "No Configuration Template named '%s/%s' found.", app, str(c.In["TemplateName"]))
		}
		if r == nil {
			return nil, core.Errorf(400, "InvalidParameterValue", "No Environment found for EnvironmentName = '%s'.", str(c.In["EnvironmentName"]))
		}
		s := map[string]any{"ApplicationName": app, "DeploymentStatus": "deployed", "DateCreated": r.Created.Format(timeFmt), "DateUpdated": r.Updated.Format(timeFmt),
			"OptionSettings": ebEffective(c.Region, asList(r.Data["OptionSettings"])), "SolutionStackName": r.Data["SolutionStackName"], "PlatformArn": r.Data["PlatformArn"]}
		if r.Type == "Environment" {
			s["EnvironmentName"] = r.Name
		} else {
			s["TemplateName"] = r.Name
		}
		if d := r.Data["Description"]; d != nil {
			s["Description"] = d
		}
		return map[string]any{"ConfigurationSettings": []any{s}}, nil
	})

	// ---- tags
	Override("elasticbeanstalk", "UpdateTagsForResource", func(c *Call) (map[string]any, error) {
		r, err := ebTagTarget(c, str(c.In["ResourceArn"]))
		if err != nil {
			return nil, err
		}
		var remove []string
		for _, k := range asList(c.In["TagsToRemove"]) {
			remove = append(remove, str(k))
		}
		add := tagMap(c.In["TagsToAdd"])
		for _, k := range remove {
			if _, dup := add[k]; dup {
				return nil, ebErr("InvalidParameterValue", "A tag with the same key can't be added and removed in a single operation.")
			}
		}
		applyTags(r, add, remove)
		if len(r.Tags) > 50 {
			return nil, core.Errorf(400, "TooManyTagsException", "The maximum number of tags per resource is exceeded. The number of allowed tags is 50.")
		}
		c.Put(r)
		return map[string]any{}, nil
	})
	Override("elasticbeanstalk", "ListTagsForResource", func(c *Call) (map[string]any, error) {
		r, err := ebTagTarget(c, str(c.In["ResourceArn"]))
		if err != nil {
			return nil, err
		}
		return map[string]any{"ResourceArn": r.ARN, "ResourceTags": tagsAs(c.op.out.Members["ResourceTags"].sh, r.Tags)}, nil
	})
}

// ebTagTarget finds the resource an ARN of an Elastic Beanstalk resource names, or says why not.
func ebTagTarget(c *Call, arn string) (*Resource, error) {
	parts := strings.SplitN(arn, ":", 6)
	if len(parts) < 6 || parts[0] != "arn" || parts[2] != "elasticbeanstalk" {
		return nil, ebErr("InvalidParameterValue", "The name '%s' isn't a valid ARN of an Elastic Beanstalk resource.", arn)
	}
	switch strings.SplitN(parts[5], "/", 2)[0] {
	case "application", "applicationversion", "environment", "configurationtemplate", "platform":
	default:
		return nil, ebErr("ResourceTypeNotSupportedException", "Tags aren't supported for the resource type of the ARN '%s'.", arn)
	}
	if r := c.Svc.byARN(c.Account, arn); r != nil {
		return r, nil
	}
	return nil, ebNoResource(arn)
}

func ebNoResource(arn string) error {
	return core.Errorf(400, "ResourceNotFoundException", "Resource not found for ARN '%s'.", arn)
}

// ebStackFields fills the platform ARN of a solution stack, or the stack of a platform ARN.
func ebStackFields(c *Call) {
	for _, p := range ebPlats() {
		if str(c.In["SolutionStackName"]) == p.stack() {
			c.In["PlatformArn"] = p.arn(c.Region)
		} else if str(c.In["PlatformArn"]) == p.arn(c.Region) && str(c.In["SolutionStackName"]) == "" {
			c.In["SolutionStackName"] = p.stack()
		}
	}
}

func init() {
	// a name that is taken is InvalidParameterValue here, not a conflict
	errText["elasticbeanstalk"] = func(c *Call, dup bool) error {
		if !dup {
			return nil
		}
		switch c.typeName() {
		case "Application":
			return ebErr("InvalidParameterValue", "Application %s already exists.", str(c.In["ApplicationName"]))
		case "ApplicationVersion":
			return ebErr("InvalidParameterValue", "Application Version %s already exists.", str(c.In["VersionLabel"]))
		case "ConfigurationTemplate":
			return ebErr("InvalidParameterValue", "Configuration Template %s already exists.", str(c.In["TemplateName"]))
		}
		return nil
	}
}

func ebNoApp(name string) error {
	return core.Errorf(400, "InvalidParameterValue", "No Application named '%s' found.", name)
}

// ebEnv finds the environment a request names, by name or id.
func ebEnv(c *Call) (*Resource, error) {
	return ebEnvNamed(c, "No Environment found for EnvironmentName = '%s'.")
}

// ebEnvNamed is ebEnv with the message of a missing environment (UpdateEnvironment and
// TerminateEnvironment word it their own way when msg is empty).
func ebEnvNamed(c *Call, msg string) (*Resource, error) {
	name, id := str(c.In["EnvironmentName"]), str(c.In["EnvironmentId"])
	for _, r := range c.List("Environment") {
		if ((name != "" && r.Name == name) || (id != "" && r.Data["EnvironmentId"] == id)) && ebEnvPhase(r) != "Terminated" {
			return r, nil
		}
	}
	if name == "" && id == "" {
		return nil, core.Errorf(400, "MissingParameter", "You must specify either EnvironmentName or EnvironmentId.")
	}
	if msg == "" {
		if name == "" {
			return nil, core.Errorf(400, "InvalidParameterValue", "Environment not found with ID: %s in account '%s'", id, c.Account)
		}
		return nil, core.Errorf(400, "InvalidParameterValue", "Environment not found with Name: %s in account '%s'", name, c.Account)
	}
	if name == "" {
		return nil, core.Errorf(400, "InvalidParameterValue", "No Environment found for EnvironmentId = '%s'.", id)
	}
	return nil, core.Errorf(400, "InvalidParameterValue", msg, name)
}

func ebSingle(r *Resource) bool {
	for _, o := range asList(r.Data["OptionSettings"]) {
		m, _ := o.(map[string]any)
		if str(m["OptionName"]) == "EnvironmentType" && str(m["Value"]) == "SingleInstance" {
			return true
		}
	}
	return false
}

// ebEnvPhase is the name of the environment's status.
func ebEnvPhase(r *Resource) string { return str(ebEnvState(r)["Status"]) }

func ebEnvState(r *Resource) map[string]any {
	var status, health, hs string
	switch r.Data["_phase"] {
	case "terminate":
		status = Step(r, "env", "Terminating", "Terminated")
		health, hs = "Grey", "Unknown"
	case "update":
		status = Step(r, "env", "Updating", "Ready")
	case "ready":
		status = "Ready"
	default:
		status = Step(r, "env", "Launching", "Ready")
	}
	if health == "" {
		health, hs = "Grey", "Pending"
		if status == "Ready" {
			health, hs = "Green", "Ok"
		}
	}
	d := map[string]any{"Status": status, "Health": health, "HealthStatus": hs, "AbortableOperationInProgress": status == "Updating", "MinCapacityEnabled": false, "Alerts": []any{}, "EnvironmentLinks": []any{}}
	if status != "Launching" { // the address exists once the environment is up
		d["CNAME"], d["EndpointURL"] = r.Data["_cname"], r.Data["_endpoint"]
	}
	return d
}

// ebApp adds the names of an application's versions and templates.
func ebApp(c *Call, a map[string]any) {
	app := str(a["ApplicationName"])
	var versions, templates []any
	for _, v := range c.List("ApplicationVersion") {
		if v.IDs["ApplicationName"] == app {
			versions = append(versions, v.IDs["VersionLabel"])
		}
	}
	for _, t := range c.List("ConfigurationTemplate") {
		if t.IDs["ApplicationName"] == app {
			templates = append(templates, t.IDs["TemplateName"])
		}
	}
	a["Versions"], a["ConfigurationTemplates"] = orEmpty(versions), orEmpty(templates)
	// AWS always shows the lifecycle rules; both are off until set.
	rc, _ := a["ResourceLifecycleConfig"].(map[string]any)
	if rc == nil {
		rc = map[string]any{}
		a["ResourceLifecycleConfig"] = rc
	}
	vc, _ := rc["VersionLifecycleConfig"].(map[string]any)
	if vc == nil {
		vc = map[string]any{}
		rc["VersionLifecycleConfig"] = vc
	}
	if vc["MaxAgeRule"] == nil {
		vc["MaxAgeRule"] = map[string]any{"Enabled": false, "MaxAgeInDays": 180, "DeleteSourceFromS3": false}
	}
	if vc["MaxCountRule"] == nil {
		vc["MaxCountRule"] = map[string]any{"Enabled": false, "MaxCount": 200, "DeleteSourceFromS3": false}
	}
}

func ebApps(c *Call, out map[string]any) {
	for _, a := range asList(out["Applications"]) {
		ebApp(c, a.(map[string]any))
	}
}
