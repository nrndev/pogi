package ecs

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
)

var (
	volumeNameRe = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,255}$`)
	portNameRe   = regexp.MustCompile(`^[a-z0-9_][a-z0-9_-]{0,63}$`)
)

// networkMode is the task's network mode; Linux tasks without one use bridge.
func (d *defSpec) networkMode() string {
	if d.NetworkMode == "" {
		return "bridge"
	}
	return d.NetworkMode
}

// validateDetails holds the rules that need the whole definition: sizes,
// volumes, links, ports, health checks and what Fargate does not support.
// names is the set of container names.
func (d *defSpec) validateDetails(names map[string]bool) error {
	nm, onFargate := d.networkMode(), slices.Contains(d.RequiresCompatibilities, "FARGATE")
	vols := map[string]bool{}
	for _, v := range d.Volumes {
		if !volumeNameRe.MatchString(v.Name) {
			return clientErr("volume.name contains invalid characters.")
		}
		vols[v.Name] = true
	}
	cpu, router := 0, false
	for _, cd := range d.ContainerDefinitions {
		router = router || cd.FirelensConfiguration != nil
	}
	for _, cd := range d.ContainerDefinitions {
		if lc := cd.LogConfiguration; lc != nil && lc.LogDriver == "awsfirelens" && !router {
			return clientErr("When awsfirelens log driver is specified in log configuration, a firelens configuration object must be configured in one of the containers.")
		}
		cpu += cd.Cpu
		if d.Memory != "" && cd.Memory > units(d.Memory) {
			return clientErr("The 'memory' setting for container '%s' is greater than for the task.", cd.Name)
		}
		if cd.Memory > 0 && cd.MemoryReservation > cd.Memory {
			return clientErr("Invalid setting for container '%s'. 'memory' must be greater than or equal to 'memoryReservation'.", cd.Name)
		}
		for _, ul := range cd.Ulimits {
			if ul.SoftLimit > ul.HardLimit {
				return clientErr("Soft limit exceeds hard limit for ulimit %s", ul.Name)
			}
		}
		if nm == "awsvpc" && len(cd.Links) > 0 {
			return clientErr("Links are not supported when networkMode=awsvpc.")
		}
		for _, pm := range cd.PortMappings {
			if pm.Name != "" && !portNameRe.MatchString(pm.Name) {
				return clientErr("When networkMode=%s, port mapping name must match the expected pattern %s", nm, portNameRe)
			}
			if (nm == "awsvpc" || nm == "host") && pm.HostPort != 0 && pm.HostPort != pm.ContainerPort {
				return clientErr("When networkMode=%s, the host ports and container ports in port mappings must match.", nm)
			}
		}
		for _, mp := range cd.MountPoints {
			if !vols[mp.SourceVolume] {
				return clientErr("Unknown volume '%s'.", mp.SourceVolume)
			}
		}
		for _, vf := range cd.VolumesFrom {
			if !names[vf.SourceContainer] {
				return clientErr("Invalid 'volumesFrom' setting. Unknown container: '%s'.", vf.SourceContainer)
			}
		}
		if hc := cd.HealthCheck; hc != nil && hc.Interval != 0 && hc.Interval < 5 {
			return clientErr("Health check interval must be greater than or equal to the minimum allowed value 5 for container '%s'", cd.Name)
		}
		if onFargate {
			for _, f := range []string{"sharedMemorySize", "maxSwap", "swappiness", "devices", "tmpfs"} {
				if _, ok := cd.LinuxParameters[f]; ok {
					return clientErr("Fargate compatible task definitions do not support %s", f)
				}
			}
			if lc := cd.LogConfiguration; lc != nil && lc.LogDriver == "awslogs" && lc.Options["awslogs-stream-prefix"] == "" {
				return clientErr("Fargate requires log configuration options to include awslogs-stream-prefix to support log driver awslogs.")
			}
		}
	}
	if d.Cpu != "" && cpu > units(d.Cpu) {
		return clientErr("The sum of all container 'cpu' values cannot be greater than the value of the task 'cpu'.")
	}
	for _, cd := range d.ContainerDefinitions {
		for _, dep := range cd.DependsOn {
			if dep.Condition != "HEALTHY" {
				continue
			}
			if i := slices.IndexFunc(d.ContainerDefinitions, func(x containerDef) bool { return x.Name == dep.ContainerName }); d.ContainerDefinitions[i].HealthCheck == nil {
				return clientErr("A dependency container with HEALTHY condition must have health check configured")
			}
		}
	}
	return nil
}

// fillDefaults adds what AWS writes into a registered task definition when the
// request left it out: empty lists, container cpu 0, port protocol and host
// port, the compatibilities and the attributes tasks need from their hosts.
func fillDefaults(def map[string]any, sp *defSpec) {
	for _, k := range []string{"cpu", "memory"} { // "1 vCPU" and "2 GB" are stored as units and MiB
		if v, ok := def[k].(string); ok {
			def[k] = strconv.Itoa(units(v))
		}
	}
	for _, k := range []string{"placementConstraints", "volumes"} {
		if _, ok := def[k]; !ok {
			def[k] = []any{}
		}
	}
	for _, v := range def["volumes"].([]any) {
		m, ok := v.(map[string]any)
		if ok && m["configuredAtLaunch"] == false { // AWS leaves out the default
			delete(m, "configuredAtLaunch")
		}
		if ok && m["configuredAtLaunch"] == nil && m["dockerVolumeConfiguration"] == nil &&
			m["efsVolumeConfiguration"] == nil && m["fsxWindowsFileServerVolumeConfiguration"] == nil && m["host"] == nil {
			m["host"] = map[string]any{}
		}
	}
	cds, _ := def["containerDefinitions"].([]any)
	for _, c := range cds {
		m, ok := c.(map[string]any)
		if !ok {
			continue
		}
		if _, ok := m["cpu"]; !ok {
			m["cpu"] = 0
		}
		if _, ok := m["user"]; !ok && m["firelensConfiguration"] != nil { // ECS runs a FireLens router as root
			m["user"] = "0"
		}
		if _, ok := m["essential"]; !ok {
			m["essential"] = true
		}
		for _, k := range []string{"environment", "mountPoints", "portMappings", "systemControls", "volumesFrom"} {
			if _, ok := m[k]; !ok {
				m[k] = []any{}
			}
		}
		pms, _ := m["portMappings"].([]any)
		for _, p := range pms {
			if pm, ok := p.(map[string]any); ok {
				if _, ok := pm["protocol"]; !ok {
					pm["protocol"] = "tcp"
				}
				if _, ok := pm["hostPort"]; !ok {
					if sp.networkMode() == "bridge" {
						pm["hostPort"] = 0
					} else {
						pm["hostPort"] = pm["containerPort"]
					}
				}
			}
		}
	}
	if sp.Cpu != "" && sp.Memory != "" && slices.Contains(sp.RequiresCompatibilities, "FARGATE") {
		if _, ok := def["runtimePlatform"]; !ok {
			def["runtimePlatform"] = nil
		}
	}
	if attrs := sp.requiredAttributes(); len(attrs) > 0 {
		out := make([]any, len(attrs))
		for i, a := range attrs {
			out[i] = map[string]any{"name": a}
		}
		def["requiresAttributes"] = out
	}
}

// compatibilities lists where the definition can run. EXTERNAL hosts have no
// awsvpc networking; awsvpc definitions with task size also fit Fargate.
func (d *defSpec) compatibilities() []string {
	compat := []string{"EC2"}
	if d.NetworkMode == "" {
		compat = []string{"EC2"}
	} else if d.networkMode() != "awsvpc" {
		compat = []string{"EXTERNAL", "EC2"}
	} else {
		compat = append(compat, "MANAGED_INSTANCES")
		if d.Cpu != "" && d.Memory != "" {
			compat = append(compat, "FARGATE")
		}
	}
	for _, r := range d.RequiresCompatibilities {
		if !slices.Contains(compat, r) {
			compat = append(compat, r)
		}
	}
	return compat
}

// requiredAttributes are the host features the definition needs, as ECS lists
// them in requiresAttributes.
func (d *defSpec) requiredAttributes() []string {
	var a []string
	add := func(n string) {
		if !slices.Contains(a, n) {
			a = append(a, n)
		}
	}
	api := ""
	for _, cd := range d.ContainerDefinitions {
		for _, sec := range cd.Secrets {
			if strings.Contains(sec.ValueFrom, ":secretsmanager:") {
				add("ecs.capability.secrets.asm.environment-variables")
			} else {
				add("ecs.capability.secrets.ssm.environment-variables")
			}
		}
		if cd.HealthCheck != nil {
			add("ecs.capability.container-health-check")
		}
		if len(cd.DependsOn) > 0 {
			add("ecs.capability.container-ordering")
			api = "1.29"
		}
		if cd.LogConfiguration != nil && cd.LogConfiguration.LogDriver == "awslogs" {
			add("com.amazonaws.ecs.capability.logging-driver.awslogs")
			if d.ExecutionRoleArn != "" {
				add("ecs.capability.execution-role-awslogs")
			}
			add("com.amazonaws.ecs.capability.docker-remote-api.1.19")
		}
		if len(cd.LinuxParameters) > 0 {
			add("com.amazonaws.ecs.capability.docker-remote-api.1.22")
		}
	}
	if d.TaskRoleArn != "" {
		add("com.amazonaws.ecs.capability.task-iam-role")
	}
	if d.networkMode() == "awsvpc" {
		add("com.amazonaws.ecs.capability.docker-remote-api.1.18")
		add("ecs.capability.task-eni")
	}
	if api != "" {
		add("com.amazonaws.ecs.capability.docker-remote-api." + api)
	}
	return a
}
