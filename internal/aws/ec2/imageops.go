package ec2

// RegisterImage and the AMI settings: launch permissions, enabled or disabled, deprecation and
// deregistration protection. An image registered from snapshots keeps no data (see snapshots.go);
// instances launched from it run the default image.

import (
	"cmp"
	"slices"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

func (s *Service) imageOps() map[string]core.Handler {
	return map[string]core.Handler{
		"RegisterImage":                        core.H(s.registerImage),
		"ModifyImageAttribute":                 core.H(s.modifyImageAttribute),
		"DescribeImageAttribute":               core.H(s.describeImageAttribute),
		"ResetImageAttribute":                  core.H(s.resetImageAttribute),
		"CancelImageLaunchPermission":          core.H(s.cancelLaunchPermission),
		"EnableImage":                          s.setImageState("available"),
		"DisableImage":                         s.setImageState("disabled"),
		"EnableImageDeprecation":               core.H(s.enableDeprecation),
		"DisableImageDeprecation":              core.H(s.disableDeprecation),
		"EnableImageDeregistrationProtection":  s.deregistrationProtection(true),
		"DisableImageDeregistrationProtection": s.deregistrationProtection(false),
	}
}

func (s *Service) registerImage(c *core.Ctx, in *struct {
	Name, Description, Architecture, RootDeviceName, ImageLocation, VirtualizationType string
	EnaSupport                                                                         bool
	BlockDeviceMappings                                                                []blockDevice `query:"BlockDeviceMapping"`
	TagSpecifications                                                                  []tagSpec     `query:"TagSpecification"`
}) (any, error) {
	if n := len(in.Name); n < 3 || n > 128 {
		return nil, core.Errorf(400, "InvalidAMIName.Malformed", "AMI names must be between 3 and 128 characters long.")
	}
	if in.ImageLocation == "" && in.RootDeviceName == "" {
		return nil, core.Errorf(400, "InvalidParameterCombination", "Either imageLocation or rootDeviceName must be set.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	img := &Image{ImageId: newID("ami"), ImageLocation: cmp.Or(in.ImageLocation, r.Account+"/"+in.Name), ImageState: "available", ImageOwnerId: r.Account,
		CreationDate: time.Now().UTC().Format(core.ISO), Architecture: cmp.Or(in.Architecture, "x86_64"), ImageType: "machine", Name: in.Name,
		Description: in.Description, RootDeviceType: "ebs", RootDeviceName: in.RootDeviceName, VirtualizationType: cmp.Or(in.VirtualizationType, "hvm"),
		Hypervisor: "xen", EnaSupport: in.EnaSupport, PlatformDetails: "Linux/UNIX", UsageOperation: "RunInstances",
		Docker: images[defaultAMI].Docker, Keyword: "none-registered"}
	for _, b := range in.BlockDeviceMappings {
		if b.Ebs == nil {
			continue
		}
		d := ImageDevice{DeviceName: b.DeviceName}
		d.Ebs.DeleteOnTermination, d.Ebs.VolumeSize, d.Ebs.VolumeType = true, b.Ebs.VolumeSize, cmp.Or(b.Ebs.VolumeType, "gp2")
		if b.Ebs.SnapshotId != "" {
			sn := r.x().Snapshots[b.Ebs.SnapshotId]
			if sn == nil {
				return nil, core.Errorf(400, "InvalidSnapshotID.NotFound", "The snapshot ID '%s' does not exist", b.Ebs.SnapshotId)
			}
			d.Ebs.SnapshotId, d.Ebs.VolumeSize, d.Ebs.Encrypted = sn.SnapshotId, cmp.Or(b.Ebs.VolumeSize, sn.VolumeSize), sn.Encrypted
		}
		img.BlockDeviceMappings = append(img.BlockDeviceMappings, d)
	}
	for _, o := range r.allImages() {
		if o.ImageOwnerId == r.Account && o.Name == in.Name {
			return nil, core.Errorf(400, "InvalidAMIName.Duplicate", "AMI name %s is already in use by AMI %s", in.Name, o.ImageId)
		}
	}
	r.x().Images[img.ImageId] = img
	r.tag(img.ImageId, typed(in.TagSpecifications, "image"))
	return &struct {
		Header
		ImageId string `xml:"imageId"`
	}{ImageId: img.ImageId}, nil
}

// ownImage finds an image the account made; lock held. what says how NotFound reads.
func (r *region) ownImage(id string, wording func(string) string) (*Image, error) {
	if img := r.x().Images[id]; img != nil {
		return img, nil
	}
	return nil, core.Errorf(400, "InvalidAMIID.NotFound", "%s", wording(id))
}

func bracketed(id string) string    { return "The image id '[" + id + "]' does not exist" }
func invalidImage(id string) string { return "Invalid ImageId: " + id }

func (s *Service) modifyImageAttribute(c *core.Ctx, in *struct {
	ImageId, Attribute, OperationType string
	UserIds                           []string `query:"UserId"`
	UserGroups                        []string `query:"UserGroup"`
	Description                       *struct{ Value string }
	LaunchPermission                  *struct {
		Add, Remove []createPermission `query:"Item"`
	}
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	img, err := r.ownImage(in.ImageId, bracketed)
	if err != nil {
		return nil, err
	}
	if in.Description != nil {
		img.Description = in.Description.Value
		return ok(), nil
	}
	var perms []createPermission
	for _, u := range in.UserIds {
		perms = append(perms, createPermission{UserId: u})
	}
	for _, g := range in.UserGroups {
		perms = append(perms, createPermission{Group: g})
	}
	add, remove := perms, perms
	switch in.OperationType {
	case "add":
		remove = nil
	case "remove":
		add = nil
	default:
		add, remove = nil, nil
	}
	if p := in.LaunchPermission; p != nil {
		add, remove = append(add, p.Add...), append(remove, p.Remove...)
	}
	for _, p := range remove {
		img.LaunchPermissions = slices.DeleteFunc(img.LaunchPermissions, func(x createPermission) bool { return x == p })
	}
	for _, p := range add {
		if !slices.Contains(img.LaunchPermissions, p) {
			img.LaunchPermissions = append(img.LaunchPermissions, p)
		}
	}
	img.IsPublic = slices.ContainsFunc(img.LaunchPermissions, func(p createPermission) bool { return p.Group == "all" })
	return ok(), nil
}

func (s *Service) describeImageAttribute(c *core.Ctx, in *struct{ ImageId, Attribute string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	img := r.allImages()[in.ImageId]
	if img == nil {
		return nil, core.Errorf(400, "InvalidAMIID.NotFound", "%s", bracketed(in.ImageId))
	}
	out := &struct {
		Header
		ImageId     string `xml:"imageId"`
		Description *struct {
			Value string `xml:"value"`
		} `xml:"description"`
		LaunchPermissions []createPermission `xml:"launchPermission>item"`
		ProductCodes      []struct{}         `xml:"productCodes>item"`
	}{ImageId: img.ImageId}
	switch in.Attribute {
	case "description":
		out.Description = &struct {
			Value string `xml:"value"`
		}{img.Description}
	case "launchPermission":
		out.LaunchPermissions = slices.Clone(img.LaunchPermissions)
	case "productCodes", "kernel", "ramdisk", "blockDeviceMapping", "bootMode", "tpmSupport", "uefiData", "lastLaunchedTime", "imdsSupport":
	default:
		return nil, core.Errorf(400, "InvalidParameterValue", "Value (%s) for parameter attribute is invalid. Unknown attribute.", in.Attribute)
	}
	return out, nil
}

func (s *Service) resetImageAttribute(c *core.Ctx, in *struct{ ImageId, Attribute string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	img, err := s.reg(c).ownImage(in.ImageId, bracketed)
	if err != nil {
		return nil, err
	}
	if in.Attribute != "launchPermission" {
		return nil, core.Errorf(400, "InvalidParameterValue", "Value (%s) for parameter attribute is invalid. Unknown attribute.", in.Attribute)
	}
	img.LaunchPermissions, img.IsPublic = nil, false
	return ok(), nil
}

func (s *Service) cancelLaunchPermission(c *core.Ctx, in *struct{ ImageId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	img := r.x().Images[in.ImageId]
	if img == nil {
		if r.allImages()[in.ImageId] == nil {
			return nil, core.Errorf(400, "InvalidAMIID.NotFound", "%s", bracketed(in.ImageId))
		}
		return nil, core.Errorf(400, "InvalidAMIID.NotFound", "The image id \"%s\" belongs to an AMI which does not exist or is not shared directly with your account.", in.ImageId)
	}
	img.LaunchPermissions = slices.DeleteFunc(img.LaunchPermissions, func(p createPermission) bool { return p.UserId == r.Account })
	return ok(), nil
}

func (s *Service) setImageState(state string) core.Handler {
	return core.H(func(c *core.Ctx, in *struct{ ImageId string }) (any, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		img, err := s.reg(c).ownImage(in.ImageId, invalidImage)
		if err != nil {
			return nil, err
		}
		img.ImageState = state
		return ok(), nil
	})
}

func (s *Service) enableDeprecation(c *core.Ctx, in *struct{ ImageId, DeprecateAt string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	img, err := s.reg(c).ownImage(in.ImageId, invalidImage)
	if err != nil {
		return nil, err
	}
	t, perr := time.Parse(time.RFC3339, in.DeprecateAt)
	switch {
	case perr != nil:
		return nil, core.Errorf(400, "InvalidParameterValue", "Value (%s) for parameter deprecateAt is invalid.", in.DeprecateAt)
	case t.Before(time.Now()):
		return nil, core.Errorf(400, "InvalidParameterValue", "EnableImageDeprecation failed. Caused by specified deprecation time in the past")
	}
	img.DeprecationTime = t.UTC().Format(core.ISO)
	return ok(), nil
}

func (s *Service) disableDeprecation(c *core.Ctx, in *struct{ ImageId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	img, err := s.reg(c).ownImage(in.ImageId, invalidImage)
	if err != nil {
		return nil, err
	}
	img.DeprecationTime = ""
	return ok(), nil
}

func (s *Service) deregistrationProtection(on bool) core.Handler {
	return core.H(func(c *core.Ctx, in *struct {
		ImageId      string
		WithCooldown bool
	}) (any, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		img, err := s.reg(c).ownImage(in.ImageId, invalidImage)
		if err != nil {
			return nil, err
		}
		state := "disabled"
		if on {
			state = "enabled-without-cooldown"
			if in.WithCooldown {
				state = "enabled-with-cooldown"
			}
		}
		img.DeregistrationProtection = state
		if !on {
			img.DeregistrationProtection = ""
		}
		return &struct {
			Header
			Return string `xml:"return"`
		}{Return: state}, nil
	})
}
