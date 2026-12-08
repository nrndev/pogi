package autoscaling

import (
	"cmp"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/nrndev/pogi/internal/core"
)

// What a group needs from EC2 when it is created or changed: subnets and zones that exist, and a launch template
// that is complete. When EC2 is not enabled nothing can be checked, and the request goes through.

const ltBad = "You must use a valid fully-formed launch template. "

func (s *Service) ec2(c *core.Ctx, op string, in, out any) error {
	return s.hub.Call(c.Account, c.Region, "AmazonEC2", op, in, out)
}

func noEC2(err error) bool { return err != nil && core.AsError(err).Code == "ServiceNotEnabled" }

type subnet struct{ SubnetId, AvailabilityZone, AvailabilityZoneId, VpcId string }

// placement checks and fills in where a group runs: its subnets (VPCZoneIdentifier) and zones. Zones come from the
// subnets when there are any. It returns the VPC ids of the subnets.
func (s *Service) placement(c *core.Ctx, g *Group) (vpcs []string, err error) {
	if len(g.AvailabilityZones) == 0 && len(g.AvailabilityZoneIds) == 0 && g.VPCZoneIdentifier == "" {
		return nil, invalid("You must specify 1 of either AvailabilityZones, AvailabilityZoneIds, or Subnets")
	}
	var zones struct {
		Zones []struct{ ZoneName, ZoneId string }
	}
	if err := s.ec2(c, "DescribeAvailabilityZones", map[string]any{}, &zones); err != nil {
		if noEC2(err) {
			return nil, nil
		}
		return nil, err
	}
	zoneID := map[string]string{}
	for _, z := range zones.Zones {
		zoneID[z.ZoneName] = z.ZoneId
	}
	var bad []string
	for _, z := range g.AvailabilityZones {
		if zoneID[z] == "" {
			bad = append(bad, z)
		}
	}
	if len(bad) > 0 {
		return nil, invalid(ltBad+"Invalid availability zone: [%s]", strings.Join(bad, ", "))
	}
	for _, id := range g.AvailabilityZoneIds { // zone ids name zones too
		name := ""
		for n, i := range zoneID {
			if i == id {
				name = n
			}
		}
		if name == "" {
			return nil, invalid(ltBad+"Invalid availability zone: [%s]", id)
		}
		if !slices.Contains(g.AvailabilityZones, name) {
			g.AvailabilityZones = append(g.AvailabilityZones, name)
		}
	}
	if g.VPCZoneIdentifier == "" {
		g.AvailabilityZoneIds = nil
		for _, z := range g.AvailabilityZones {
			g.AvailabilityZoneIds = append(g.AvailabilityZoneIds, zoneID[z])
		}
		return nil, nil
	}
	// AWS drops spaces from the subnet list; it splits on commas only.
	ids := strings.Split(strings.Join(strings.Fields(g.VPCZoneIdentifier), ""), ",")
	g.VPCZoneIdentifier = strings.Join(ids, ",")
	var subs struct{ Subnets []subnet }
	if err := s.ec2(c, "DescribeSubnets", map[string]any{"Filters": []map[string]any{{"Name": "subnet-id", "Values": ids}}}, &subs); err != nil {
		return nil, err
	}
	byID := map[string]subnet{}
	for _, sn := range subs.Subnets {
		byID[sn.SubnetId] = sn
	}
	var zs []string
	for _, id := range ids {
		sn, ok := byID[id]
		if !ok {
			return nil, invalid("The subnet ID '%s' does not exist", id)
		}
		if !slices.Contains(zs, sn.AvailabilityZone) {
			zs = append(zs, sn.AvailabilityZone)
		}
		if !slices.Contains(vpcs, sn.VpcId) {
			vpcs = append(vpcs, sn.VpcId)
		}
	}
	slices.Sort(zs)
	if len(g.AvailabilityZones) > 0 {
		have := slices.Clone(g.AvailabilityZones)
		slices.Sort(have)
		if !slices.Equal(have, zs) {
			return nil, invalid("The availability zones of the specified subnets and the Auto Scaling group do not match")
		}
	}
	g.AvailabilityZones, g.AvailabilityZoneIds = zs, nil
	for _, z := range zs {
		g.AvailabilityZoneIds = append(g.AvailabilityZoneIds, zoneID[z])
	}
	return vpcs, nil
}

var (
	versionName = regexp.MustCompile(`^(\$Default|\$Latest|\d+)$`)
	// AWS answers "Malformed" for a well-formed-looking id it cannot decode; pogi's own ids are found first.
	ltIDForm = regexp.MustCompile(`^lt-[0-9a-f]{17}$`)
)

// template checks a launch template reference, fills in its id and name, and checks what the template holds.
// mixed is true for a mixed instances policy: its overrides may supply the instance type.
func (s *Service) template(c *core.Ctx, t *TemplateSpec, mixed bool, vpcs []string) error {
	if (t.LaunchTemplateId == "") == (t.LaunchTemplateName == "") {
		return invalid("Valid requests must contain either launchTemplateId or LaunchTemplateName")
	}
	version := "$Default"
	if t.Version != nil {
		switch version = *t.Version; {
		case version == "":
			return invalid("1 validation error detected: Value '' at 'launchTemplate.version' failed to satisfy constraint: Member must have length greater than or equal to 1")
		case !versionName.MatchString(version):
			return invalid("Invalid launch template version: either '$Default', '$Latest', or a numeric version are allowed.")
		}
	}
	in := map[string]any{}
	if t.LaunchTemplateId != "" {
		in["LaunchTemplateIds"] = []string{t.LaunchTemplateId}
	} else {
		in["LaunchTemplateNames"] = []string{t.LaunchTemplateName}
	}
	var found struct {
		LaunchTemplates []struct{ LaunchTemplateId, LaunchTemplateName string }
	}
	err := s.ec2(c, "DescribeLaunchTemplates", in, &found)
	switch {
	case noEC2(err):
		return nil
	case err != nil || len(found.LaunchTemplates) == 0:
		switch {
		case t.LaunchTemplateId == "":
			return invalid("The specified launch template, with template name %s, does not exist.", t.LaunchTemplateName)
		case ltIDForm.MatchString(t.LaunchTemplateId):
			return invalid("Malformed launch template Id: %s", t.LaunchTemplateId)
		}
		return invalid("The specified launch template, with template ID %s, does not exist.", t.LaunchTemplateId)
	}
	t.LaunchTemplateId, t.LaunchTemplateName = found.LaunchTemplates[0].LaunchTemplateId, found.LaunchTemplates[0].LaunchTemplateName
	var vers struct {
		Versions []struct{ LaunchTemplateData map[string]string }
	}
	if err := s.ec2(c, "DescribeLaunchTemplateVersions", map[string]any{"LaunchTemplateId": t.LaunchTemplateId, "Versions": []string{version}}, &vers); err != nil || len(vers.Versions) == 0 {
		return invalid("Could not find the specified version %s for the launch template with ID %s.", version, t.LaunchTemplateId)
	}
	return s.templateData(c, vers.Versions[0].LaunchTemplateData, mixed, vpcs)
}

// templateData checks what a launch template version holds. The data is flat Query keys (NetworkInterface.1.DeviceIndex).
func (s *Service) templateData(c *core.Ctx, d map[string]string, mixed bool, vpcs []string) error {
	if k := d["KeyName"]; k != "" {
		if err := s.ec2(c, "DescribeKeyPairs", map[string]any{"KeyNames": []string{k}}, nil); err != nil {
			return invalid(ltBad+"The key pair '%s' does not exist", k)
		}
	}
	nics, public := map[string]bool{}, false
	for k := range d {
		if p := strings.Split(k, "."); len(p) > 2 && p[0] == "NetworkInterface" {
			nics[p[1]] = true
			public = public || p[2] == "AssociatePublicIpAddress" && d[k] == "true"
		}
	}
	if len(nics) > 1 && public {
		return invalid(ltBad + "The associatePublicIPAddress parameter cannot be specified when launching with multiple network interfaces.")
	}
	if len(nics) > 0 {
		grouped := false
		for k := range d {
			if p := strings.Split(k, "."); len(p) > 3 && p[0] == "NetworkInterface" && p[2] == "SecurityGroupId" {
				grouped = true
			}
		}
		if !grouped && (d["SecurityGroupId.1"] != "" || d["SecurityGroup.1"] != "") {
			return core.Errorf(400, "InvalidQueryParameter", "Invalid launch template: When a network interface is provided, the security groups must be a part of it.")
		}
	}
	if p := d["IamInstanceProfile.Name"]; p != "" {
		if err := s.hub.Call(c.Account, c.Region, "AWSIdentityManagementV20100508", "GetInstanceProfile", map[string]any{"InstanceProfileName": p}, nil); err != nil && core.AsError(err).Code != "ServiceNotEnabled" {
			return invalid(ltBad+"Value (%s) for parameter iamInstanceProfile.name is invalid. Invalid IAM Instance Profile name", p)
		}
	}
	it := d["InstanceType"]
	if it == "" {
		if mixed {
			return nil
		}
		return core.Errorf(400, "InvalidQueryParameter", "An instance type does not exist in the specified launch template. An instance type must be defined in the launch template while the Auto Scaling group is not configured as a mixed instances group. Use a different launch template that contains the InstanceType parameter, and try again.")
	}
	var types struct {
		InstanceTypes []struct {
			ProcessorInfo struct{ SupportedArchitectures []string }
		}
	}
	if err := s.ec2(c, "DescribeInstanceTypes", map[string]any{"InstanceTypes": []string{it}}, &types); err != nil {
		return invalid(ltBad+"Invalid value '%s' for InstanceType.", it)
	}
	if img := d["ImageId"]; strings.HasPrefix(img, "ami-") && len(types.InstanceTypes) > 0 {
		var images struct {
			Images []struct{ Architecture string }
		}
		if err := s.ec2(c, "DescribeImages", map[string]any{"ImageIds": []string{img}}, &images); err == nil && len(images.Images) > 0 {
			want, have := images.Images[0].Architecture, types.InstanceTypes[0].ProcessorInfo.SupportedArchitectures
			if want != "" && len(have) > 0 && !slices.Contains(have, want) {
				return invalid(ltBad+"The architecture '%s' of the specified instance type does not match the architecture '%s' of the specified AMI. "+
					"Specify an instance type and an AMI that have matching architectures, and try again. You can use 'describe-instance-types' or 'describe-images' to discover the architecture of the instance type or AMI.", have[0], want)
			}
		}
	}
	if sgs := collect(d, "SecurityGroupId."); len(sgs) > 0 && len(vpcs) > 0 {
		var out struct{ SecurityGroups []struct{ VpcId string } }
		if err := s.ec2(c, "DescribeSecurityGroups", map[string]any{"GroupIds": sgs}, &out); err == nil {
			for _, g := range out.SecurityGroups {
				if !slices.Contains(vpcs, g.VpcId) {
					return invalid("One or more security groups in the launch template are not linked to the VPCs configured in the Auto Scaling group")
				}
			}
		}
	}
	return nil
}

// collect lists the values of the keys that start with prefix (SecurityGroupId.1, SecurityGroupId.2...).
func collect(d map[string]string, prefix string) []string {
	var out []string
	for i := 1; ; i++ {
		v, ok := d[prefix+strconv.Itoa(i)]
		if !ok {
			return out
		}
		out = append(out, v)
	}
}

// checkMixed checks a mixed instances policy and the launch template it names.
func (s *Service) checkMixed(c *core.Ctx, m *MixedPolicy, vpcs []string) error {
	if m.LaunchTemplate == nil {
		return invalid("A launch template is required when configuring an Auto Scaling group with a mixed instances policy. Add a launch template to the mixed instances policy and try again.")
	}
	spec := m.LaunchTemplate.LaunchTemplateSpecification
	if spec == nil {
		spec = &TemplateSpec{}
	}
	for i, o := range m.LaunchTemplate.Overrides {
		if r := o.InstanceRequirements; r != nil {
			switch {
			case o.InstanceType != "":
				return invalid("The parameter InstanceType cannot be used in a launch template override using instance requirements.")
			case r.VCpuCount == nil:
				return invalid("1 validation error detected: Value null at 'mixedInstancesPolicy.launchTemplate.overrides.%d.member.instanceRequirements.vCpuCount' failed to satisfy constraint: Member must not be null", i+1)
			case r.MemoryMiB == nil:
				return invalid("1 validation error detected: Value null at 'mixedInstancesPolicy.launchTemplate.overrides.%d.member.instanceRequirements.memoryMiB' failed to satisfy constraint: Member must not be null", i+1)
			}
		}
	}
	if d := m.InstancesDistribution; d != nil {
		switch {
		case d.OnDemandAllocationStrategy != "" && !slices.Contains([]string{"prioritized", "lowest-price"}, d.OnDemandAllocationStrategy):
			return invalid("OnDemandAllocationStrategy is not valid. Valid options are: [prioritized, lowest-price].")
		case d.SpotAllocationStrategy != "" && !slices.Contains([]string{"lowest-price", "capacity-optimized", "capacity-optimized-prioritized", "price-capacity-optimized"}, d.SpotAllocationStrategy):
			return invalid("SpotAllocationStrategy is not valid. Valid options are: [lowest-price, capacity-optimized, capacity-optimized-prioritized, price-capacity-optimized].")
		case d.OnDemandPercentageAboveBaseCapacity != nil && *d.OnDemandPercentageAboveBaseCapacity > 100:
			return invalid("1 validation error detected: Value '%d' at 'mixedInstancesPolicy.launchStrategy.onDemandCapacityOverBasePercentage' failed to satisfy constraint: Member must have value less than or equal to 100", *d.OnDemandPercentageAboveBaseCapacity)
		}
	}
	for _, o := range m.LaunchTemplate.Overrides {
		if o.InstanceType == "" {
			continue
		}
		if err := s.ec2(c, "DescribeInstanceTypes", map[string]any{"InstanceTypes": []string{o.InstanceType}}, nil); err != nil && !noEC2(err) {
			return invalid("The specified instance type %s is not valid", o.InstanceType)
		}
	}
	lt := *spec
	if err := s.template(c, &lt, len(m.LaunchTemplate.Overrides) > 0, vpcs); err != nil {
		return err
	}
	m.LaunchTemplate.LaunchTemplateSpecification = &lt
	// AWS fills in the distribution it was not given.
	if m.InstancesDistribution == nil {
		m.InstancesDistribution = &struct {
			OnDemandAllocationStrategy, SpotAllocationStrategy, SpotMaxPrice             string
			OnDemandBaseCapacity, OnDemandPercentageAboveBaseCapacity, SpotInstancePools *int
		}{}
	}
	d := m.InstancesDistribution
	zero, hundred, two := 0, 100, 2
	d.OnDemandAllocationStrategy = cmp.Or(d.OnDemandAllocationStrategy, "prioritized")
	d.SpotAllocationStrategy = cmp.Or(d.SpotAllocationStrategy, "lowest-price")
	d.OnDemandBaseCapacity = cmp.Or(d.OnDemandBaseCapacity, &zero)
	d.OnDemandPercentageAboveBaseCapacity = cmp.Or(d.OnDemandPercentageAboveBaseCapacity, &hundred)
	if d.SpotAllocationStrategy == "lowest-price" {
		d.SpotInstancePools = cmp.Or(d.SpotInstancePools, &two)
	}
	return nil
}

// hasRequirements is true when a mixed instances policy picks instances by their attributes.
func (m *MixedPolicy) hasRequirements() bool {
	return m != nil && m.LaunchTemplate != nil && slices.ContainsFunc(m.LaunchTemplate.Overrides, func(o Override) bool { return o.InstanceRequirements != nil })
}

// weighted is true when a mixed instances policy gives weights or asks for Spot capacity (no warm pool then).
func (m *MixedPolicy) weighted() bool {
	if m == nil {
		return false
	}
	if d := m.InstancesDistribution; d != nil && d.OnDemandPercentageAboveBaseCapacity != nil && *d.OnDemandPercentageAboveBaseCapacity < 100 {
		return true
	}
	return m.LaunchTemplate != nil && slices.ContainsFunc(m.LaunchTemplate.Overrides, func(o Override) bool { return o.WeightedCapacity != "" })
}

// checkGroupFields checks the plain fields of a group that is created.
func checkGroupFields(g *Group) error {
	if t := g.DesiredCapacityType; t != "" && t != "units" && !g.MixedInstancesPolicy.hasRequirements() {
		return invalid("The DesiredCapacityType %s is only allowed in mixed instances groups containing InstanceRequirements. Please include a MixedInstancesPolicy with InstanceRequirements for your group and try again.", t)
	}
	if err := checkTags(len(g.Tags), g.Tags); err != nil {
		return err
	}
	if g.DeletionProtection == "none" {
		g.DeletionProtection = ""
	}
	return nil
}

// checkTags checks tags that are added to a group: no aws: keys, and at most 50 on a group.
func checkTags(total int, tags []Tag) error {
	for _, t := range tags {
		if strings.HasPrefix(t.Key, "aws:") {
			return invalid("Your account is not allowed to create tag %s", t.Key)
		}
	}
	if total > 50 {
		return core.Errorf(400, "LimitExceeded", "You tried to create more tags than allowed")
	}
	return nil
}

// zoneIDs maps zone names to zone ids through EC2 (empty when EC2 is not enabled).
func (s *Service) zoneIDs(account, region string) map[string]string {
	var zones struct {
		Zones []struct{ ZoneName, ZoneId string }
	}
	out := map[string]string{}
	if s.hub.Call(account, region, "AmazonEC2", "DescribeAvailabilityZones", map[string]any{}, &zones) == nil {
		for _, z := range zones.Zones {
			out[z.ZoneName] = z.ZoneId
		}
	}
	return out
}

// pinned is a launch template reference with its version as a number: what an instance records, even when the group
// follows $Latest.
func (s *Service) pinned(account, region string, t *TemplateSpec) *TemplateSpec {
	if t == nil {
		return nil
	}
	version := "$Default"
	if t.Version != nil {
		version = *t.Version
	}
	var out struct{ Versions []struct{ VersionNumber int } }
	in := map[string]any{"LaunchTemplateId": t.LaunchTemplateId, "LaunchTemplateName": t.LaunchTemplateName, "Versions": []string{version}}
	if t.LaunchTemplateId != "" {
		delete(in, "LaunchTemplateName")
	}
	if s.hub.Call(account, region, "AmazonEC2", "DescribeLaunchTemplateVersions", in, &out) != nil || len(out.Versions) == 0 {
		return t
	}
	v := strconv.Itoa(out.Versions[0].VersionNumber)
	p := *t
	p.Version = &v
	return &p
}
