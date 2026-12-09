package generic

import (
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/nrndev/pogi/internal/core"
)

// EMR's errors and checks on RunJobFlow, worded as AWS words them (from the recorded exchanges). EMR has
// no not-found error: an unknown thing is an InvalidRequestException with an ErrorCode, or a
// ValidationException, and which one depends on the operation.

// emrReq is an InvalidRequestException that also carries EMR's ErrorCode member.
func emrReq(code, format string, a ...any) error {
	return &core.ErrorWith{E: core.Errorf(http.StatusBadRequest, "InvalidRequestException", format, a...), Extra: map[string]any{"ErrorCode": code}}
}

func emrVal(format string, a ...any) error {
	return core.Errorf(http.StatusBadRequest, "ValidationException", format, a...)
}

// emrEditorsf is an InvalidRequestException of EMR Studio or the notebook service, which end their message
// with the Java service line.
func emrEditorsf(service, format string, a ...any) error {
	h := core.RandHex(16)
	id := h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
	return core.Errorf(http.StatusBadRequest, "InvalidRequestException", "%s (Service: %s; Status Code: 400; Error Code: InvalidRequestException; Request ID: %s; Proxy: null)", fmt.Sprintf(format, a...), service, id)
}

// emrKind says how an operation words an unknown cluster id: "j" a job flow (ValidationException), "j2" a
// job flow with its id, "v" a ValidationException with the cluster id, "f" an InvalidRequestException for
// job flows; every other operation: MalformedClusterId.
var emrKind = map[string]string{
	"AddJobFlowSteps": "j", "SetTerminationProtection": "j", "SetKeepJobFlowAliveWhenNoSteps": "j", "TerminateJobFlows": "j",
	"AddInstanceGroups": "j", "PutManagedScalingPolicy": "j", "RemoveManagedScalingPolicy": "j",
	"SetVisibleToAllUsers":        "j2",
	"SetUnhealthyNodeReplacement": "v", "ModifyInstanceGroups": "v", "GetManagedScalingPolicy": "v", "PutAutoTerminationPolicy": "v",
	"GetAutoTerminationPolicy": "v", "RemoveAutoTerminationPolicy": "v", "PutAutoScalingPolicy": "v", "RemoveAutoScalingPolicy": "v",
	"AddInstanceFleet": "f",
}

func emrNoCluster(op, id string) error {
	arn := strings.HasPrefix(id, "arn:")
	switch emrKind[op] {
	case "j":
		return emrVal("Specified job flow ID not valid.")
	case "j2":
		return emrVal("Job flow id '%s' is not valid.", id)
	case "f":
		return emrReq("INVALID_JOB_ID_MALFORMED", "Specified job flow ID not valid.")
	case "v":
		if arn {
			return emrVal("clusterId '%s' is not valid.", id)
		}
		return emrVal("Cluster id '%s' is not valid.", id)
	}
	if arn {
		return emrVal("clusterId '%s' is not valid.", id)
	}
	return emrReq("MalformedClusterId", "Cluster id '%s' is not valid.", id)
}

// emrOnError makes the engine's model messages ValidationExceptions: EMR has none of its own for them.
func emrOnError(c *Call, err error) error {
	e := core.AsError(err)
	if e.Code == "InvalidRequestException" && regexp.MustCompile(`^\d+ validation errors? detected: `).MatchString(e.Msg) {
		return core.Errorf(http.StatusBadRequest, "ValidationException", "%s", e.Msg)
	}
	return err
}

// emrForm sends a Query-protocol call to another service (EC2 or IAM) as the account, and returns the answer.
func emrForm(c *Call, svc string, f url.Values) (int, string) {
	h := c.Hub()
	if h == nil || h.Service(svc) == nil {
		return 0, ""
	}
	if svc == "iam" {
		f.Set("Version", "2010-05-08")
	} else {
		f.Set("Version", "2016-11-15")
	}
	req, _ := http.NewRequest(http.MethodPost, "http://localhost/", strings.NewReader(f.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	st, body := h.DoServiceAs(svc, c.Account, c.Region, req)
	return st, string(body)
}

// emrRoleTrusts reports whether the role named by an ARN or a name exists and its trust policy names
// elasticmapreduce. known is false when IAM is not running (nothing to check).
func emrRoleTrusts(c *Call, role string) (trusts, known bool) {
	trusts, known, _ = emrRoleLookup(c, role)
	return
}

// emrRoleLookup is emrRoleTrusts that also says whether the role exists at all.
func emrRoleLookup(c *Call, role string) (trusts, known, found bool) {
	h := c.Hub()
	if h == nil {
		return true, false, true
	}
	iam, ok := h.Service("iam").(interface {
		RoleTrust(account, name string) (trust string, maxSession int, ok bool)
	})
	if !ok {
		return true, false, true
	}
	name := role[strings.LastIndex(role, "/")+1:]
	doc, _, found := iam.RoleTrust(c.Account, name)
	return found && strings.Contains(doc, "elasticmapreduce.amazonaws.com"), true, found
}

var emrClassRe = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)

// emrClassifications are the configuration classifications EMR knows (a classification outside this list is
// refused). A nested classification is allowed only as "export" under an "-env" parent.
var emrClassifications = strings.Fields("capacity-scheduler container-executor core-site emrfs-site flink-conf flink-log4j flink-log4j-cli " +
	"flink-log4j-yarn-session flink-log4j-session hadoop-env hadoop-log4j hadoop-ssl-client hadoop-ssl-server hbase hbase-env hbase-log4j " +
	"hbase-metrics hbase-policy hbase-site hcatalog-env hcatalog-server-jndi hcatalog-server-proto-hive-site hdfs-env hdfs-site hive-env " +
	"hive-exec-log4j hive-llap-log4j hive-log4j hive-site httpfs-env httpfs-site hudi-env hue-ini iceberg-defaults jupyter-s3-conf " +
	"livy-conf livy-env livy-log4j mapred-env mapred-site oozie-env oozie-log4j oozie-site phoenix-hbase-metrics phoenix-hbase-site " +
	"phoenix-log4j phoenix-metrics pig-env pig-properties pig-log4j presto-config presto-connector-hive presto-env presto-log " +
	"presto-node spark spark-defaults spark-env spark-hive-site spark-log4j spark-log4j2 spark-metrics sqoop-env sqoop-oraoop-site " +
	"sqoop-site tez-site trino-config trino-connector-hive trino-env trino-log trino-node yarn-env yarn-site zeppelin-env zookeeper-config zookeeper-log4j")

// emrCheckConfigs rejects a configuration list the way EMR does: a property value that is not a string (a
// SerializationException), an unknown classification, or a child classification that does not belong.
func emrCheckConfigs(list []any, parent string) error {
	for _, e := range list {
		m, _ := e.(map[string]any)
		for _, v := range mapOf(m["Properties"]) {
			switch x := v.(type) {
			case float64:
				return core.Errorf(http.StatusBadRequest, "SerializationException", "NUMBER_VALUE can not be converted to a String")
			case bool:
				if x {
					return core.Errorf(http.StatusBadRequest, "SerializationException", "TRUE_VALUE can not be converted to a String")
				}
				return core.Errorf(http.StatusBadRequest, "SerializationException", "FALSE_VALUE can not be converted to a String")
			}
		}
		if err := emrCheckConfigs(asList(m["Configurations"]), str(m["Classification"])); err != nil {
			return err
		}
	}
	return nil
}

func emrClassOK(list []any, parent string) error {
	for _, e := range list {
		m, _ := e.(map[string]any)
		cl := str(m["Classification"])
		okTop := parent == "" && containsStr(emrClassifications, cl)
		okChild := parent != "" && cl == "export" && strings.HasSuffix(parent, "-env")
		if !okTop && !okChild {
			p := "null"
			if parent != "" {
				p = parent
			}
			return emrVal("Classification '%s' is not valid for parent classification '%s'.", cl, p)
		}
		if err := emrClassOK(asList(m["Configurations"]), cl); err != nil {
			return err
		}
	}
	return nil
}

func mapOf(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

func containsStr(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

var emrSize = regexp.MustCompile(`^[a-z]+[0-9]+[a-z-]*\.(large|xlarge|[0-9]*xlarge|metal)$`)
var emrSizeOK = map[string]bool{"large": true, "xlarge": true, "2xlarge": true, "4xlarge": true, "8xlarge": true, "9xlarge": true, "12xlarge": true,
	"16xlarge": true, "18xlarge": true, "24xlarge": true, "32xlarge": true, "48xlarge": true, "metal": true}

// emrTypeOK says whether an instance type name can exist: a family and a size EC2 has (there is no 3xlarge).
func emrTypeOK(t string) bool {
	if !emrSize.MatchString(t) {
		return false
	}
	return emrSizeOK[t[strings.Index(t, ".")+1:]]
}

// emrReleaseLess says whether release label a is older than b (both "emr-X.Y.Z").
func emrReleaseLess(a, b string) bool {
	parse := func(s string) [3]int {
		var v [3]int
		fmt.Sscanf(strings.TrimPrefix(s, "emr-"), "%d.%d.%d", &v[0], &v[1], &v[2])
		return v
	}
	x, y := parse(a), parse(b)
	for i := range 3 {
		if x[i] != y[i] {
			return x[i] < y[i]
		}
	}
	return false
}

// emrSupportsType says whether a release label offers an instance type: Graviton3 (m7g and kin) came with 6.9.0.
func emrSupportsType(label, t string) bool {
	fam := t[:strings.Index(t, ".")]
	if strings.HasPrefix(fam, "m7g") || strings.HasPrefix(fam, "c7g") || strings.HasPrefix(fam, "r7g") {
		return !emrReleaseLess(label, "emr-6.9.0")
	}
	return true
}

func intOf(v any) (int, bool) {
	f, ok := v.(float64)
	return int(f), ok
}

// emrCheckRun is every check RunJobFlow makes before it creates a cluster, in the order EMR makes them.
func emrCheckRun(c *Call) error {
	in := c.In
	if err := emrCheckConfigs(asList(in["Configurations"]), ""); err != nil {
		return err
	}
	if str(in["Name"]) == "" {
		return emrVal("1 validation error detected: Value null at 'name' failed to satisfy constraint: Member must not be null")
	}
	if err := emrCheckProfile(c); err != nil {
		return err
	}
	if str(in["ServiceRole"]) == "" {
		return emrVal("ServiceRole is required for creating cluster.")
	}
	inst, ok := in["Instances"].(map[string]any)
	if !ok {
		return emrVal("1 validation error detected: Value null at 'instances' failed to satisfy constraint: Member must not be null")
	}
	if err := emrClassOK(asList(in["Configurations"]), ""); err != nil {
		return err
	}
	label := str(in["ReleaseLabel"])
	if label != "" {
		if str(in["AmiVersion"]) != "" {
			return emrVal("Only one AMI version and release label may be specified. Provided AMI: %s, release label: %s.", str(in["AmiVersion"]), label)
		}
		if !containsStr(emrReleaseLabels, label) {
			return emrVal("The supplied release label is invalid: %s.", label)
		}
	}
	if lv, has := in["StepConcurrencyLevel"]; has {
		if err := emrCheckConcurrency(lv, str(in["StepExecutionMode"])); err != nil {
			return err
		}
	}
	return emrCheckInstances(label, inst, asList(in["PlacementGroupConfigs"]))
}

func emrCheckConcurrency(v any, mode string) error {
	n, _ := intOf(v)
	if n < 1 {
		return emrVal("Invalid step concurrency level. Allowed level is from 1 to 256")
	}
	if n > 256 && mode != "DISTRIBUTED" {
		return emrVal("StepConcurrencyLevel %d exceeds the maximum (256) for StepExecutionMode STANDARD. Set StepExecutionMode to DISTRIBUTED for up to 6400 concurrent steps.", n)
	}
	if n > 6400 {
		return emrVal("StepConcurrencyLevel %d exceeds the maximum (6400) for StepExecutionMode DISTRIBUTED.", n)
	}
	return nil
}

// emrProfileName is the instance profile name of a JobFlowRole, which may be an ARN.
func emrProfileName(s string) string { return s[strings.LastIndex(s, "/")+1:] }

// emrCheckProfile checks the EC2 instance profile of a cluster: it is required, it exists, and it has a role.
func emrCheckProfile(c *Call) error {
	p := str(c.In["JobFlowRole"])
	if p == "" {
		return emrVal("InstanceProfile is required for creating cluster.")
	}
	name := emrProfileName(p)
	st, body := emrForm(c, "iam", url.Values{"Action": {"GetInstanceProfile"}, "InstanceProfileName": {name}})
	switch {
	case st == 0:
		return nil
	case st >= 300:
		return emrVal("Invalid InstanceProfile: %s.", name)
	case !strings.Contains(body, "<RoleName>"):
		return core.Errorf(http.StatusBadRequest, "AccessDeniedException", "Failed to authorize instance profile arn:aws:iam::%s:instance-profile/%s", c.Account, name)
	}
	return nil
}

// emrCheckInstances checks the instance setup of RunJobFlow: groups, fleets, or the flat count form.
func emrCheckInstances(label string, inst map[string]any, placement []any) error {
	groups, fleets := asList(inst["InstanceGroups"]), asList(inst["InstanceFleets"])
	_, hasCount := inst["InstanceCount"]
	flat := hasCount || str(inst["MasterInstanceType"]) != "" || str(inst["SlaveInstanceType"]) != ""
	n := 0
	for _, b := range []bool{len(groups) > 0, len(fleets) > 0, flat} {
		if b {
			n++
		}
	}
	if n != 1 {
		return emrVal("Please configure instances using one and only one of the following: instance groups; instance fleets; instance count, master and slave instance type.")
	}
	if len(fleets) > 0 {
		return emrCheckFleets(label, fleets)
	}
	var masters, hasCore int
	masterCount := 1
	var types []string
	if flat {
		types = append(types, str(inst["MasterInstanceType"]), str(inst["SlaveInstanceType"]))
		masters = 1
	}
	for _, g := range groups {
		m, _ := g.(map[string]any)
		types = append(types, str(m["InstanceType"]))
		switch str(m["InstanceRole"]) {
		case "MASTER":
			masters++
			masterCount, _ = intOf(m["InstanceCount"])
		case "CORE":
			hasCore++
		}
	}
	if err := emrCheckPlacement(placement, masterCount == 3); err != nil {
		return err
	}
	if len(groups) > 0 && masters != 1 {
		return emrVal("Zero master instance groups supplied, you must specify exactly one master instance group.")
	}
	if masterCount > 1 && emrReleaseLess(label, "emr-5.23.0") && label != "" {
		return emrVal("A master instance group must specify a single instance.")
	}
	for _, t := range types {
		if t == "" {
			continue
		}
		if !emrTypeOK(t) {
			return emrVal("Instance type '%s' is not supported.", t)
		}
		if label != "" && !emrSupportsType(label, t) {
			return emrVal("Instance type %s not supported for release %s.", t, label)
		}
	}
	if masterCount == 3 && hasCore == 0 {
		return emrVal("A HA based cluster must have core instance group. Please specify a core instance group and resubmit.")
	}
	return nil
}

func emrCheckPlacement(cfgs []any, multi bool) error {
	seen := map[string]int{}
	for _, p := range cfgs {
		m, _ := p.(map[string]any)
		role, strat := str(m["InstanceRole"]), str(m["PlacementStrategy"])
		if role != "MASTER" {
			return emrVal("Placement group supports only the following instance role: [MASTER]")
		}
		if seen[role]++; seen[role] > 1 {
			return emrVal("Placement group supports single placement strategy for an instance role. Found multiple strategy for the following instance role: %s", role)
		}
		if strat != "SPREAD" && strat != "NONE" {
			return emrVal("Placement group for master node supports only the following placement strategy: [SPREAD, NONE]")
		}
		if !multi {
			return emrVal("Placement group support for master node is available only for multi-master cluster and not for single-master cluster.")
		}
	}
	return nil
}

func emrCheckFleets(label string, fleets []any) error {
	for _, f := range fleets {
		m, _ := f.(map[string]any)
		name := str(m["Name"])
		od, _ := intOf(m["TargetOnDemandCapacity"])
		sp, _ := intOf(m["TargetSpotCapacity"])
		master := str(m["InstanceFleetType"]) == "MASTER"
		switch {
		case od+sp < 1:
			return emrVal("The instance fleet (%s) should have a value of one or greater for either targetOnDemandCapacity or targetSpotCapacity.", name)
		case master && od > 0 && sp > 0:
			return emrVal("Configure the master instance fleet using either targetOnDemandCapacity or targetSpotCapacity, but not both.")
		case master && od+sp != 1 && od+sp != 3:
			return emrVal("The primary instance fleet can only have a target capacity of 1 or 3. Revise the configuration and resubmit.")
		}
		cfgs := asList(m["InstanceTypeConfigs"])
		max := 5
		if m["LaunchSpecifications"] != nil {
			max = 30
		}
		if len(cfgs) > max {
			return emrVal("The number of instance types in the instance fleet: %s exceeded the max value (%d). Revise the configuration and resubmit.", name, max)
		}
		for _, t := range cfgs {
			ty := str(mapOf(t)["InstanceType"])
			if !emrTypeOK(ty) {
				return emrVal("Instance type '%s' is not supported.", ty)
			}
			if label != "" && !emrSupportsType(label, ty) {
				return emrVal("Instance type %s not supported for release %s.", ty, label)
			}
		}
	}
	return nil
}
