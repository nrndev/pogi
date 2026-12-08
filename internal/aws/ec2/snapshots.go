package ec2

// EBS snapshots: made from a volume (or all of an instance's volumes), copied across regions, shared
// with createVolumePermission, locked and deleted. A snapshot holds no data: pogi's volumes have none,
// so it keeps size, encryption and tags, which is what CreateVolume takes from it. It is "completed" at once.

import (
	"cmp"
	"slices"
	"strconv"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// Snapshot is an EBS snapshot in its wire shape.
type Snapshot struct {
	SnapshotId  string `xml:"snapshotId"`
	VolumeId    string `xml:"volumeId"`
	Status      string `xml:"status"`
	StartTime   string `xml:"startTime"`
	Progress    string `xml:"progress"`
	OwnerId     string `xml:"ownerId"`
	Description string `xml:"description"`
	VolumeSize  int    `xml:"volumeSize"`
	Encrypted   bool   `xml:"encrypted"`
	KmsKeyId    string `xml:"kmsKeyId,omitempty"`
	StorageTier string `xml:"storageTier"`
	TagSet      []Tag  `xml:"tagSet>item" json:"-"`

	CreateVolumePermissions []createPermission `xml:"-" json:"createVolumePermissions"`
	Lock                    *snapshotLock      `xml:"-" json:"lock"`
}

type createPermission struct {
	UserId string `xml:"userId,omitempty" json:"userId"`
	Group  string `xml:"group,omitempty" json:"group"`
}

type snapshotLock struct {
	Mode      string `json:"mode"`
	CreatedOn string `json:"createdOn"`
	Duration  int    `json:"duration"`
	Expires   string `json:"expires"`
}

// lockSet is one entry of CreateSnapshots' answer, which names the state "state", not "status".
type snapInfo struct {
	SnapshotId  string `xml:"snapshotId"`
	VolumeId    string `xml:"volumeId"`
	State       string `xml:"state"`
	StartTime   string `xml:"startTime"`
	Progress    string `xml:"progress"`
	OwnerId     string `xml:"ownerId"`
	Description string `xml:"description"`
	VolumeSize  int    `xml:"volumeSize"`
	Encrypted   bool   `xml:"encrypted"`
	TagSet      []Tag  `xml:"tagSet>item"`
}

func (sn *Snapshot) view() (string, *[]Tag, map[string][]string) {
	return sn.SnapshotId, &sn.TagSet, map[string][]string{"snapshot-id": {sn.SnapshotId}, "volume-id": {sn.VolumeId}, "status": {sn.Status},
		"owner-id": {sn.OwnerId}, "volume-size": {strconv.Itoa(sn.VolumeSize)}, "description": {sn.Description}, "encrypted": {strconv.FormatBool(sn.Encrypted)},
		"progress": {sn.Progress}, "start-time": {sn.StartTime}, "storage-tier": {sn.StorageTier}}
}

func (s *Service) snapshotOps() map[string]core.Handler {
	return map[string]core.Handler{
		"CreateSnapshot":            core.H(s.createSnapshot),
		"CreateSnapshots":           core.H(s.createSnapshots),
		"DescribeSnapshots":         core.H(s.describeSnapshots),
		"DeleteSnapshot":            core.H(s.deleteSnapshot),
		"CopySnapshot":              core.H(s.copySnapshot),
		"ModifySnapshotAttribute":   core.H(s.modifySnapshotAttribute),
		"DescribeSnapshotAttribute": core.H(s.describeSnapshotAttribute),
		"ResetSnapshotAttribute":    core.H(s.resetSnapshotAttribute),
		"LockSnapshot":              core.H(s.lockSnapshot),
		"UnlockSnapshot":            core.H(s.unlockSnapshot),
		"DescribeLockedSnapshots":   core.H(s.describeLocked),
	}
}

func (r *region) snapshot(id string) (*Snapshot, error) {
	if sn := r.x().Snapshots[id]; sn != nil {
		return sn, nil
	}
	return nil, core.Errorf(400, "InvalidSnapshot.NotFound", "The snapshot '%s' does not exist.", id)
}

// snapshotOf makes a snapshot of a volume; lock held.
func (r *region) snapshotOf(v *Volume, desc string, specs []tagSpec) *Snapshot {
	sn := &Snapshot{SnapshotId: newID("snap"), VolumeId: v.VolumeId, Status: "completed", StartTime: time.Now().UTC().Format(core.ISO), Progress: "100%",
		OwnerId: r.Account, Description: desc, VolumeSize: v.Size, Encrypted: v.Encrypted, KmsKeyId: v.KmsKeyId, StorageTier: "standard"}
	r.x().Snapshots[sn.SnapshotId] = sn
	r.tag(sn.SnapshotId, typed(specs, "snapshot"))
	return sn
}

func (s *Service) createSnapshot(c *core.Ctx, in *struct {
	VolumeId, Description string
	TagSpecifications     []tagSpec `query:"TagSpecification"`
}) (any, error) {
	if in.VolumeId == "" {
		return nil, core.Errorf(400, "MissingParameter", "The request must contain the parameter VolumeId")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	v, err := r.volume(in.VolumeId)
	if err != nil {
		return nil, err
	}
	sn := r.snapshotOf(v, in.Description, in.TagSpecifications)
	return &struct {
		Header
		Snapshot
	}{Snapshot: withTags(r, sn, (*Snapshot).view)}, nil
}

func (s *Service) createSnapshots(c *core.Ctx, in *struct {
	InstanceSpecification *struct {
		InstanceId           string
		ExcludeBootVolume    bool
		ExcludeDataVolumeIds []string
	}
	Description       string
	TagSpecifications []tagSpec `query:"TagSpecification"`
}) (any, error) {
	if in.InstanceSpecification == nil || in.InstanceSpecification.InstanceId == "" {
		return nil, core.Errorf(400, "MissingParameter", "The request must contain the parameter InstanceSpecification")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	spec := in.InstanceSpecification
	i := r.Instances[spec.InstanceId]
	if i == nil || i.State.Name == "terminated" {
		return nil, core.Errorf(400, "InvalidInstanceID.NotFound", "The instance ID '%s' does not exist", spec.InstanceId)
	}
	var out []snapInfo
	for _, b := range i.BlockDeviceMappings {
		v := r.Volumes[b.Ebs.VolumeId]
		if v == nil || spec.ExcludeBootVolume && b.DeviceName == i.RootDeviceName || slices.Contains(spec.ExcludeDataVolumeIds, v.VolumeId) {
			continue
		}
		sn := withTags(r, r.snapshotOf(v, in.Description, in.TagSpecifications), (*Snapshot).view)
		out = append(out, snapInfo{sn.SnapshotId, sn.VolumeId, "pending", sn.StartTime, "0%", sn.OwnerId, sn.Description, sn.VolumeSize, sn.Encrypted, sn.TagSet})
	}
	return &struct {
		Header
		Snapshots []snapInfo `xml:"snapshotSet>item"`
	}{Snapshots: out}, nil
}

func (s *Service) describeSnapshots(c *core.Ctx, in *struct {
	SnapshotIds         []string `query:"SnapshotId"`
	OwnerIds            []string `query:"Owner"`
	RestorableByUserIds []string `query:"RestorableBy"`
	Filters             []filter `query:"Filter"`
	MaxResults          *int
}) (any, error) {
	if len(in.SnapshotIds) > 0 && in.MaxResults != nil {
		return nil, core.Errorf(400, "InvalidParameterCombination", "The parameter snapshotSet cannot be used with the parameter maxResults")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	served := map[string][]string{}
	_, _, served = (&Snapshot{}).view()
	if err := checkFilters(in.Filters, served); err != nil {
		return nil, err
	}
	for _, id := range in.SnapshotIds {
		if _, err := r.snapshot(id); err != nil {
			return nil, err
		}
	}
	list, err := describe(r, r.x().Snapshots, in.SnapshotIds, in.Filters, "InvalidSnapshot.NotFound", "snapshot", (*Snapshot).view)
	if err != nil {
		return nil, err
	}
	list = slices.DeleteFunc(list, func(sn Snapshot) bool {
		if len(in.OwnerIds) > 0 && !slices.ContainsFunc(in.OwnerIds, func(o string) bool { return o == sn.OwnerId || o == "self" && sn.OwnerId == c.Account }) {
			return true
		}
		return len(in.RestorableByUserIds) > 0 && !slices.ContainsFunc(sn.CreateVolumePermissions, func(p createPermission) bool {
			return slices.Contains(in.RestorableByUserIds, p.UserId) || p.Group == "all" && slices.Contains(in.RestorableByUserIds, "all")
		})
	})
	return &struct {
		Header
		Snapshots []Snapshot `xml:"snapshotSet>item"`
	}{Snapshots: list}, nil
}

func (s *Service) deleteSnapshot(c *core.Ctx, in *struct{ SnapshotId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	sn, err := r.snapshot(in.SnapshotId)
	if err != nil {
		return nil, err
	}
	for _, img := range r.allImages() {
		if slices.ContainsFunc(img.BlockDeviceMappings, func(d ImageDevice) bool { return d.Ebs.SnapshotId == sn.SnapshotId }) {
			return nil, core.Errorf(400, "InvalidSnapshot.InUse", "The snapshot %s is currently in use by %s", sn.SnapshotId, img.ImageId)
		}
	}
	if sn.Lock != nil {
		return nil, core.Errorf(400, "SnapshotLocked", "The snapshot '%s' is locked.", sn.SnapshotId)
	}
	delete(r.x().Snapshots, sn.SnapshotId)
	delete(r.Tags, sn.SnapshotId)
	return ok(), nil
}

func (s *Service) copySnapshot(c *core.Ctx, in *struct {
	SourceSnapshotId, SourceRegion, Description, KmsKeyId string
	Encrypted                                             bool
	TagSpecifications                                     []tagSpec `query:"TagSpecification"`
}) (any, error) {
	if in.SourceSnapshotId == "" || in.SourceRegion == "" {
		return nil, core.Errorf(400, "MissingParameter", "The request must contain the parameter %s", map[bool]string{true: "SourceSnapshotId", false: "SourceRegion"}[in.SourceSnapshotId == ""])
	}
	if !slices.Contains(regions, in.SourceRegion) {
		return nil, core.Errorf(400, "InvalidParameterValue", "Invalid region %s", in.SourceRegion)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	src := s.st.Regions[c.Account+"/"+in.SourceRegion]
	if src == nil {
		return nil, core.Errorf(400, "InvalidSnapshot.NotFound", "The snapshot '%s' does not exist.", in.SourceSnapshotId)
	}
	from, err := src.snapshot(in.SourceSnapshotId)
	if err != nil {
		return nil, err
	}
	sn := *from
	sn.SnapshotId, sn.StartTime, sn.OwnerId = newID("snap"), time.Now().UTC().Format(core.ISO), r.Account
	sn.Description = cmp.Or(in.Description, "Copied for DestinationAmi from "+from.SnapshotId+" from "+in.SourceRegion)
	sn.CreateVolumePermissions, sn.Lock, sn.TagSet = nil, nil, nil
	if in.Encrypted || in.KmsKeyId != "" {
		sn.Encrypted, sn.KmsKeyId = true, cmp.Or(in.KmsKeyId, r.x().ebsKeyID())
	}
	r.x().Snapshots[sn.SnapshotId] = &sn
	r.tag(sn.SnapshotId, typed(in.TagSpecifications, "snapshot"))
	return &struct {
		Header
		SnapshotId string `xml:"snapshotId"`
	}{SnapshotId: sn.SnapshotId}, nil
}

func (s *Service) modifySnapshotAttribute(c *core.Ctx, in *struct {
	SnapshotId, Attribute, OperationType string
	UserIds                              []string `query:"UserId"`
	GroupNames                           []string `query:"UserGroup"`
	CreateVolumePermission               *struct {
		Add, Remove []createPermission `query:"Item"`
	}
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	sn, err := r.snapshot(in.SnapshotId)
	if err != nil {
		return nil, err
	}
	if in.Attribute != "" && in.Attribute != "createVolumePermission" {
		return nil, core.Errorf(400, "InvalidParameterValue", "Unrecognized attribute.")
	}
	var add, remove []createPermission
	for _, u := range in.UserIds {
		add, remove = append(add, createPermission{UserId: u}), append(remove, createPermission{UserId: u})
	}
	for _, g := range in.GroupNames {
		if g != "all" {
			return nil, core.Errorf(400, "InvalidParameterValue", "Value (%s) for parameter userGroup is invalid. Unknown group.", g)
		}
		add, remove = append(add, createPermission{Group: g}), append(remove, createPermission{Group: g})
	}
	switch in.OperationType {
	case "add":
		remove = nil
	case "remove":
		add = nil
	case "":
		add, remove = nil, nil
	default:
		return nil, core.Errorf(400, "InvalidParameterValue", "Value (%s) for parameter operationType is invalid.", in.OperationType)
	}
	if p := in.CreateVolumePermission; p != nil {
		add, remove = append(add, p.Add...), append(remove, p.Remove...)
	}
	for _, p := range remove {
		sn.CreateVolumePermissions = slices.DeleteFunc(sn.CreateVolumePermissions, func(x createPermission) bool { return x == p })
	}
	for _, p := range add {
		if !slices.Contains(sn.CreateVolumePermissions, p) {
			sn.CreateVolumePermissions = append(sn.CreateVolumePermissions, p)
		}
	}
	return ok(), nil
}

func (s *Service) describeSnapshotAttribute(c *core.Ctx, in *struct{ SnapshotId, Attribute string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sn, err := s.reg(c).snapshot(in.SnapshotId)
	if err != nil {
		return nil, err
	}
	if in.Attribute != "createVolumePermission" && in.Attribute != "productCodes" {
		return nil, core.Errorf(400, "InvalidParameterValue", "Value (%s) for parameter attribute is invalid. Unknown attribute.", in.Attribute)
	}
	out := &struct {
		Header
		SnapshotId   string             `xml:"snapshotId"`
		Permissions  []createPermission `xml:"createVolumePermission>item"`
		ProductCodes []struct{}         `xml:"productCodes>item"`
	}{SnapshotId: sn.SnapshotId}
	if in.Attribute == "createVolumePermission" {
		out.Permissions = slices.Clone(sn.CreateVolumePermissions)
	}
	return out, nil
}

func (s *Service) resetSnapshotAttribute(c *core.Ctx, in *struct{ SnapshotId, Attribute string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sn, err := s.reg(c).snapshot(in.SnapshotId)
	if err != nil {
		return nil, err
	}
	if in.Attribute != "createVolumePermission" {
		return nil, core.Errorf(400, "InvalidParameterValue", "Value (%s) for parameter attribute is invalid. Unknown attribute.", in.Attribute)
	}
	sn.CreateVolumePermissions = nil
	return ok(), nil
}

func (s *Service) lockSnapshot(c *core.Ctx, in *struct {
	SnapshotId, LockMode, ExpirationDate string
	LockDuration, CoolOffPeriod          *int
}) (any, error) {
	if in.LockDuration != nil && in.ExpirationDate != "" {
		return nil, core.Errorf(400, "InvalidRequest", "You must specify either ExpirationDate or LockDuration in the request, but not both.")
	}
	if in.LockDuration != nil && *in.LockDuration > 36500 {
		return nil, core.Errorf(400, "InvalidRequest", "1 validation error detected: Value '%d' at 'lockDuration' failed to satisfy constraint: Member must have value less than or equal to 36500", *in.LockDuration)
	}
	if in.LockMode != "governance" && in.LockMode != "compliance" {
		return nil, core.Errorf(400, "InvalidParameterValue", "Value (%s) for parameter lockMode is invalid.", in.LockMode)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sn, err := s.reg(c).snapshot(in.SnapshotId)
	if err != nil {
		return nil, err
	}
	if sn.Lock != nil {
		return nil, core.Errorf(400, "InvalidParameterValue", "The snapshot '%s' is already locked.", sn.SnapshotId)
	}
	now := time.Now().UTC()
	sn.Lock = &snapshotLock{Mode: in.LockMode, CreatedOn: now.Format(core.ISO)}
	if in.LockDuration != nil {
		sn.Lock.Duration = *in.LockDuration
		sn.Lock.Expires = now.AddDate(0, 0, *in.LockDuration).Format(core.ISO)
	} else {
		sn.Lock.Expires = in.ExpirationDate
	}
	return &struct {
		Header
		SnapshotId   string `xml:"snapshotId"`
		LockState    string `xml:"lockState"`
		LockDuration int    `xml:"lockDuration,omitempty"`
		CreatedOn    string `xml:"lockCreatedOn"`
		ExpiresOn    string `xml:"lockExpiresOn,omitempty"`
	}{SnapshotId: sn.SnapshotId, LockState: sn.Lock.Mode, LockDuration: sn.Lock.Duration, CreatedOn: sn.Lock.CreatedOn, ExpiresOn: sn.Lock.Expires}, nil
}

func (s *Service) unlockSnapshot(c *core.Ctx, in *struct{ SnapshotId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sn, err := s.reg(c).snapshot(in.SnapshotId)
	if err != nil {
		return nil, err
	}
	if sn.Lock == nil {
		return nil, core.Errorf(400, "SnapshotLockNotFound", "The specified snapshot '%s' is not locked.", sn.SnapshotId)
	}
	if sn.Lock.Mode == "compliance" {
		return nil, core.Errorf(400, "OperationNotPermitted", "The snapshot '%s' is locked in compliance mode and cannot be unlocked.", sn.SnapshotId)
	}
	sn.Lock = nil
	return &struct {
		Header
		SnapshotId string `xml:"snapshotId"`
	}{SnapshotId: sn.SnapshotId}, nil
}

func (s *Service) describeLocked(c *core.Ctx, in *struct {
	SnapshotIds []string `query:"SnapshotId"`
	Filters     []filter `query:"Filter"`
	MaxResults  *int
}) (any, error) {
	for _, f := range in.Filters {
		if f.Name != "lock-state" {
			return nil, core.Errorf(400, "InvalidFilter", "'%s' for filter is not valid.", f.Name)
		}
	}
	type row struct {
		SnapshotId string `xml:"snapshotId"`
		OwnerId    string `xml:"ownerId"`
		LockState  string `xml:"lockState"`
		CreatedOn  string `xml:"lockCreatedOn"`
		ExpiresOn  string `xml:"lockExpiresOn,omitempty"`
		Duration   int    `xml:"lockDuration,omitempty"`
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	rows := []row{}
	for _, id := range core.SortedKeys(r.x().Snapshots) {
		sn := r.x().Snapshots[id]
		if sn.Lock == nil || len(in.SnapshotIds) > 0 && !slices.Contains(in.SnapshotIds, id) {
			continue
		}
		if !match(in.Filters, map[string][]string{"lock-state": {sn.Lock.Mode}}, nil) {
			continue
		}
		rows = append(rows, row{id, sn.OwnerId, sn.Lock.Mode, sn.Lock.CreatedOn, sn.Lock.Expires, sn.Lock.Duration})
	}
	return &struct {
		Header
		Snapshots []row `xml:"snapshotSet>item"`
	}{Snapshots: rows}, nil
}
