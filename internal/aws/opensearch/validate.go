package opensearch

import (
	"encoding/json"
	"regexp"
	"strings"

	"github.com/nrndev/pogi/internal/core"
)

// invalidType and limitExceeded are the 409s AWS answers a configuration it cannot apply with.
func invalidType(format string, a ...any) error {
	return core.Errorf(409, "InvalidTypeException", format, a...)
}

func limitExceeded(format string, a ...any) error {
	return core.Errorf(409, "LimitExceededException", format, a...)
}

// gp3Limits are the IOPS and throughput ceilings AWS recorded for small
// instance types; any other type gets the gp3 maximum.
var gp3Limits = map[string][2]int{"t3.small.search": {11800, 260}}

// maxVolume is the largest EBS volume (GiB) an instance size takes.
func maxVolume(instance, volume string) int {
	size, _, _ := strings.Cut(strings.TrimPrefix(instance, strings.SplitN(instance, ".", 2)[0]+"."), ".")
	switch {
	case volume == "standard", size == "small":
		return 100
	case size == "medium":
		return 200
	case size == "large":
		return 512
	case size == "xlarge":
		return 1024
	}
	return 1536
}

func num(v any) (int, bool) {
	f, ok := v.(float64)
	return int(f), ok
}

// validate checks the rules AWS applies to a domain's configuration (the
// merged options of a create or an update) that the model's limits cannot say.
func validate(cfg map[string]any) error {
	if p, _ := cfg["AccessPolicies"].(string); p != "" && !json.Valid([]byte(p)) {
		return invalid("This policy contains invalid Json")
	}
	if so, _ := cfg["SnapshotOptions"].(map[string]any); so != nil {
		if h, ok := num(so["AutomatedSnapshotStartHour"]); ok && (h < 0 || h > 23) {
			return invalid("AutomatedSnapshotStartHour specified, %d, is not a valid hour of the day. Please specify a number between 0 and 23.", h)
		}
	}
	cc, _ := cfg["ClusterConfig"].(map[string]any)
	instance, _ := cc["InstanceType"].(string)
	if strings.HasPrefix(instance, "ultrawarm") || strings.HasPrefix(instance, "cold") {
		return invalidType("Invalid instance type: %s", strings.Replace(instance, ".search", ".elasticsearch", 1))
	}
	if ebs, _ := cfg["EBSOptions"].(map[string]any); ebs != nil && ebs["EBSEnabled"] != false {
		vt, _ := ebs["VolumeType"].(string)
		if _, ok := num(ebs["Iops"]); ok && vt != "io1" && vt != "gp3" {
			return invalid("IOPS is only valid when volume type is io1 or gp3.")
		}
		if _, ok := num(ebs["Throughput"]); ok && vt != "gp3" {
			return invalid("Throughput is only valid when volume type is GP3.")
		}
		lim, ok := gp3Limits[instance]
		if !ok {
			lim = [2]int{16000, 1000}
		}
		if n, ok := num(ebs["Iops"]); ok && vt == "gp3" && (n < 3000 || n > lim[0]) {
			return limitExceeded("IOPS must be between 3000 and %d", lim[0])
		}
		if n, ok := num(ebs["Throughput"]); ok && vt == "gp3" && (n < 125 || n > lim[1]) {
			return limitExceeded("Throughput must be between 125 and %d", lim[1])
		}
		if n, ok := num(ebs["VolumeSize"]); ok && instance != "" {
			if max := maxVolume(instance, vt); n < 10 || n > max {
				return limitExceeded("Volume size must be between 10 and %d for %s instance type and version %v", max, instance, cfg["EngineVersion"])
			}
		}
	}
	if zone, _ := cc["ZoneAwarenessEnabled"].(bool); zone {
		azs := 2
		if zc, _ := cc["ZoneAwarenessConfig"].(map[string]any); zc != nil {
			if n, ok := num(zc["AvailabilityZoneCount"]); ok {
				azs = n
			}
		}
		count, _ := num(cc["InstanceCount"])
		standby, _ := cc["MultiAZWithStandbyEnabled"].(bool)
		switch {
		case azs == 3 && count < 3 && !standby:
			return invalid("You must choose a minimum of three data nodes for a three Availability Zone deployment")
		case azs > 0 && count%azs != 0:
			return invalid("The number of data nodes must be a multiple of the number of Availability Zones configured for the domain.")
		}
	}
	return nil
}

var domainPattern = regexp.MustCompile(`^[a-z][a-z0-9-]+$`)

// checkName applies the domain name rules of the model to a name in a path, worded as AWS words them.
func checkName(name string) error {
	var bad []string
	add := func(what string) {
		bad = append(bad, "Value '"+name+"' at 'domainName' failed to satisfy constraint: Member must "+what)
	}
	if len(name) > 28 {
		add("have length less than or equal to 28")
	}
	if len(name) < 3 {
		add("have length greater than or equal to 3")
	}
	if !domainPattern.MatchString(name) {
		add(`satisfy regular expression pattern: [a-z][a-z0-9\-]+`)
	}
	switch len(bad) {
	case 0:
		return nil
	case 1:
		return invalid("1 validation error detected: %s", bad[0])
	}
	return invalid("%d validation errors detected: %s", len(bad), strings.Join(bad, "; "))
}
