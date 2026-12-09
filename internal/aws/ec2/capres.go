package ec2

// Capacity Reservations: reservations, splitting, usage, cancellation quotes, billing
// owners, interruptible allocations, Capacity Reservation Fleets, and the Capacity Block
// reads (no block is ever for sale here, so the offering lists are empty). A reservation
// is "active" at once, or "scheduled" when its start date is in the future.

import (
	"encoding/xml"
	"math"
	"regexp"
	"slices"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

type crAlloc struct {
	InterruptibleCapacityReservationId string `xml:"interruptibleCapacityReservationId,omitempty"`
	TargetInstanceCount                int    `xml:"targetInstanceCount"`
	Status                             string `xml:"status"`
	InterruptionType                   string `xml:"interruptionType"`
}

type crCommit struct {
	CommittedInstanceCount int    `xml:"committedInstanceCount"`
	CommitmentEndDate      string `xml:"commitmentEndDate"`
}

type CapRes struct {
	CapacityReservationId      string    `xml:"capacityReservationId"`
	OwnerId                    string    `xml:"ownerId"`
	CapacityReservationArn     string    `xml:"capacityReservationArn"`
	AvailabilityZoneId         string    `xml:"availabilityZoneId"`
	InstanceType               string    `xml:"instanceType"`
	InstancePlatform           string    `xml:"instancePlatform"`
	AvailabilityZone           string    `xml:"availabilityZone"`
	Tenancy                    string    `xml:"tenancy"`
	TotalInstanceCount         int       `xml:"totalInstanceCount"`
	AvailableInstanceCount     int       `xml:"availableInstanceCount"`
	EbsOptimized               bool      `xml:"ebsOptimized"`
	EphemeralStorage           bool      `xml:"ephemeralStorage"`
	State                      string    `xml:"state"`
	StartDate                  string    `xml:"startDate,omitempty"`
	EndDate                    string    `xml:"endDate,omitempty"`
	EndDateType                string    `xml:"endDateType"`
	InstanceMatchCriteria      string    `xml:"instanceMatchCriteria"`
	CreateDate                 string    `xml:"createDate"`
	TagSet                     []Tag     `xml:"tagSet>item" json:"-"`
	CapacityReservationFleetId string    `xml:"capacityReservationFleetId,omitempty"`
	ReservationType            string    `xml:"reservationType"`
	CommitmentInfo             *crCommit `xml:"commitmentInfo"`
	Interruptible              *crAlloc  `xml:"interruptibleCapacityAllocation"`
	CapacityAllocationSet      struct{}  `xml:"capacityAllocationSet"`
	IsInterruptible            bool      `xml:"interruptible"`
	UnusedBillingOwnerId       string    `xml:"unusedReservationBillingOwnerId"`

	Used         int    `xml:"-"` // instances launched into it
	BillingOwner string `xml:"-"`
	Delivery     string `xml:"-"`
}

func (c *CapRes) view() (string, *[]Tag, map[string][]string) {
	return c.CapacityReservationId, &c.TagSet, map[string][]string{"capacity-reservation-id": {c.CapacityReservationId}, "instance-type": {c.InstanceType},
		"owner-id": {c.OwnerId}, "availability-zone-id": {c.AvailabilityZoneId}, "instance-platform": {c.InstancePlatform}, "availability-zone": {c.AvailabilityZone},
		"tenancy": {c.Tenancy}, "state": {c.State}, "start-date": {c.StartDate}, "end-date": {c.EndDate}, "end-date-type": {c.EndDateType},
		"instance-match-criteria": {c.InstanceMatchCriteria}, "reservation-type": {c.ReservationType}, "capacity-reservation-fleet-id": {c.CapacityReservationFleetId}}
}

// free is what a reservation still has to give.
func (c *CapRes) free() int {
	n := c.TotalInstanceCount - c.Used
	if c.Interruptible != nil {
		n -= c.Interruptible.TargetInstanceCount
	}
	return max(n, 0)
}

type CRQuote struct {
	CapacityReservationCancellationQuoteId string  `xml:"capacityReservationCancellationQuoteId"`
	CapacityReservationId                  string  `xml:"capacityReservationId"`
	QuoteState                             string  `xml:"quoteState"`
	CreateTime                             string  `xml:"createTime"`
	CurrentConfiguration                   *CapRes `xml:"currentConfiguration"`
}

type crSpec struct {
	InstanceType     string  `xml:"instanceType" query:"InstanceType"`
	InstancePlatform string  `xml:"instancePlatform" query:"InstancePlatform"`
	Weight           float64 `xml:"weight" query:"Weight"`
	AvailabilityZone string  `xml:"availabilityZone" query:"AvailabilityZone"`
	EbsOptimized     bool    `xml:"ebsOptimized" query:"EbsOptimized"`
	Priority         int     `xml:"priority,omitempty" query:"Priority"`
}

type crFleetCR struct {
	CapacityReservationId string  `xml:"capacityReservationId"`
	AvailabilityZone      string  `xml:"availabilityZone"`
	InstanceType          string  `xml:"instanceType"`
	InstancePlatform      string  `xml:"instancePlatform"`
	TotalInstanceCount    int     `xml:"totalInstanceCount"`
	FulfilledCapacity     float64 `xml:"fulfilledCapacity"`
	EbsOptimized          bool    `xml:"ebsOptimized"`
	CreateDate            string  `xml:"createDate"`
	Weight                float64 `xml:"weight"`
	Priority              int     `xml:"priority,omitempty"`
}

type CRFleet struct {
	CapacityReservationFleetId  string      `xml:"capacityReservationFleetId"`
	CapacityReservationFleetArn string      `xml:"capacityReservationFleetArn"`
	State                       string      `xml:"state"`
	TotalTargetCapacity         int         `xml:"totalTargetCapacity"`
	TotalFulfilledCapacity      float64     `xml:"totalFulfilledCapacity"`
	Tenancy                     string      `xml:"tenancy"`
	EndDate                     string      `xml:"endDate,omitempty"`
	CreateTime                  string      `xml:"createTime"`
	InstanceMatchCriteria       string      `xml:"instanceMatchCriteria"`
	AllocationStrategy          string      `xml:"allocationStrategy"`
	InstanceTypeSpecifications  []crFleetCR `xml:"instanceTypeSpecificationSet>item"`
	TagSet                      []Tag       `xml:"tagSet>item" json:"-"`
}

func (f *CRFleet) view() (string, *[]Tag, map[string][]string) {
	return f.CapacityReservationFleetId, &f.TagSet, map[string][]string{"state": {f.State}, "instance-match-criteria": {f.InstanceMatchCriteria},
		"tenancy": {f.Tenancy}, "allocation-strategy": {f.AllocationStrategy}}
}

type crBilling struct {
	CapacityReservationId string `xml:"capacityReservationId"`
	Requester             string `xml:"requestedBy"`
	UnusedBillingOwner    string `xml:"unusedReservationBillingOwnerId"`
	Status                string `xml:"status"`
}

type crState struct {
	Res     map[string]*CapRes  `json:"res"`
	Fleets  map[string]*CRFleet `json:"fleets"`
	Quotes  map[string]*CRQuote `json:"quotes"`
	Billing []crBilling         `json:"billing"`
}

func (e *extras) capres() *crState {
	if e.Capres == nil {
		e.Capres = &crState{}
	}
	fill(&e.Capres.Res)
	fill(&e.Capres.Fleets)
	fill(&e.Capres.Quotes)
	return e.Capres
}

var crPlatforms = []string{"Linux/UNIX", "Red Hat Enterprise Linux", "SUSE Linux", "Windows", "Windows with SQL Server", "Windows with SQL Server Enterprise",
	"Windows with SQL Server Standard", "Windows with SQL Server Web", "Linux with SQL Server Standard", "Linux with SQL Server Web", "Linux with SQL Server Enterprise",
	"RHEL with SQL Server Standard", "RHEL with SQL Server Enterprise", "RHEL with SQL Server Web", "RHEL with HA", "RHEL with HA and SQL Server Standard",
	"RHEL with HA and SQL Server Enterprise"}

var crID = regexp.MustCompile(`^cr-[0-9a-f]{17}$`)

// Not-found answers differ by call: some say the id is malformed, some that it does not exist.
func crMalformed(id string) error {
	return core.Errorf(400, "InvalidCapacityReservationId.Malformed", "Capacity Reservation ID '%s' is malformed", id)
}

func crGone(id string) error {
	return core.Errorf(400, "InvalidCapacityReservationId.NotFound", "The capacity-reservation ID '%s' does not exist", id)
}

// res finds a reservation; malformed says how an unknown id is reported.
func (m *crState) res(id string, malformed bool) (*CapRes, error) {
	if c := m.Res[id]; c != nil {
		return c, nil
	}
	if malformed || !crID.MatchString(id) {
		return nil, crMalformed(id)
	}
	return nil, crGone(id)
}

func (r *region) crAZ(az, azID string) (string, string, error) {
	if az == "" && azID == "" {
		return "", "", core.Errorf(400, "MissingParameter", "The request must contain the parameter AvailabilityZone or AvailabilityZoneId")
	}
	for _, z := range zones(r.Name) {
		if z == az || (azID != "" && zoneID(z) == azID) {
			return z, zoneID(z), nil
		}
	}
	return "", "", invalid("Invalid availability zone: [%s]", cmpOr(az, azID))
}

func parseDate(s string) (time.Time, error) { return time.Parse(time.RFC3339, s) }

func (s *Service) newCR(r *region, c *core.Ctx, in *crCreate) (*CapRes, error) {
	if !slices.Contains(crPlatforms, in.InstancePlatform) {
		return nil, invalid("Value (%s) for parameter instancePlatform is invalid. Unknown platform.", in.InstancePlatform)
	}
	if in.InstanceType == "" {
		return nil, core.Errorf(400, "MissingParameter", "The request must contain the parameter InstanceType")
	}
	if in.InstanceCount < 1 {
		return nil, invalid("Value (%d) for parameter instanceCount is invalid. The instance count must be at least 1.", in.InstanceCount)
	}
	az, azID, err := r.crAZ(in.AvailabilityZone, in.AvailabilityZoneId)
	if err != nil {
		return nil, err
	}
	endType := cmpOr(in.EndDateType, "unlimited")
	switch {
	case endType != "unlimited" && endType != "limited":
		return nil, invalid("Value (%s) for parameter endDateType is invalid.", endType)
	case endType == "limited" && in.EndDate == "":
		return nil, core.Errorf(400, "InvalidParameterCombination", "The request must contain EndDate when EndDateType is limited.")
	case endType == "unlimited" && in.EndDate != "":
		return nil, core.Errorf(400, "InvalidParameterCombination", "EndDate cannot be specified when EndDateType is unlimited.")
	}
	match := cmpOr(in.InstanceMatchCriteria, "open")
	if match != "open" && match != "targeted" {
		return nil, invalid("Value (%s) for parameter instanceMatchCriteria is invalid.", match)
	}
	tenancy := cmpOr(in.Tenancy, "default")
	if tenancy != "default" && tenancy != "dedicated" {
		return nil, invalid("Value (%s) for parameter tenancy is invalid.", tenancy)
	}
	cr := &CapRes{CapacityReservationId: newID("cr"), OwnerId: r.Account, AvailabilityZone: az, AvailabilityZoneId: azID, InstanceType: in.InstanceType,
		InstancePlatform: in.InstancePlatform, Tenancy: tenancy, TotalInstanceCount: in.InstanceCount, AvailableInstanceCount: in.InstanceCount,
		EbsOptimized: in.EbsOptimized, State: "active", EndDate: in.EndDate, EndDateType: endType, InstanceMatchCriteria: match, CreateDate: now(), StartDate: now(), UnusedBillingOwnerId: r.Account,
		ReservationType: "default", Delivery: in.DeliveryPreference}
	cr.CapacityReservationArn = core.ARN("ec2", r.Name, r.Account, "capacity-reservation/"+cr.CapacityReservationId)
	if in.StartDate != "" {
		start, err := parseDate(in.StartDate)
		if err != nil {
			return nil, invalid("Value (%s) for parameter startDate is invalid.", in.StartDate)
		}
		cr.StartDate = in.StartDate
		if start.After(time.Now()) {
			cr.State = "scheduled"
			if in.CommitmentDuration > 0 {
				if in.CommitmentDuration < 14*24*3600 {
					return nil, invalid("The commitment duration must be at least 1209600 seconds.")
				}
				cr.CommitmentInfo = &crCommit{CommittedInstanceCount: in.InstanceCount, CommitmentEndDate: start.Add(time.Duration(in.CommitmentDuration) * time.Second).UTC().Format(core.ISO)}
			}
		}
	}
	return cr, nil
}

type crCreate struct {
	InstanceType, InstancePlatform, AvailabilityZone, AvailabilityZoneId, Tenancy, EndDateType, EndDate, InstanceMatchCriteria, StartDate, DeliveryPreference string
	InstanceCount                                                                                                                                             int
	EbsOptimized, EphemeralStorage                                                                                                                            bool
	CommitmentDuration                                                                                                                                        int64
	TagSpecifications                                                                                                                                         []tagSpec `query:"TagSpecification"`
}

func (s *Service) createCapacityReservation(c *core.Ctx, in *crCreate) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	cr, err := s.newCR(r, c, in)
	if err != nil {
		return nil, err
	}
	m := r.x().capres()
	m.Res[cr.CapacityReservationId] = cr
	r.tag(cr.CapacityReservationId, typed(in.TagSpecifications, "capacity-reservation"))
	return &struct {
		Header
		CR CapRes `xml:"capacityReservation"`
	}{CR: withTags(r, cr, (*CapRes).view)}, nil
}

// out returns a reservation as it is shown: counts settled, tags filled.
func (r *region) crOut(cr *CapRes) CapRes {
	cr.AvailableInstanceCount = cr.free()
	return withTags(r, cr, (*CapRes).view)
}

func (s *Service) describeCapacityReservations(c *core.Ctx, in *struct {
	Ids     []string `query:"CapacityReservationId"`
	Filters []filter `query:"Filter"`
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	m := r.x().capres()
	_, _, served := (&CapRes{}).view()
	if err := checkFilters(in.Filters, served); err != nil {
		return nil, err
	}
	for _, id := range in.Ids {
		if _, err := m.res(id, true); err != nil {
			return nil, err
		}
	}
	out := &struct {
		Header
		List []CapRes `xml:"capacityReservationSet>item"`
	}{}
	ids := in.Ids
	if len(ids) == 0 {
		ids = core.SortedKeys(m.Res)
	}
	for _, id := range ids {
		cp := r.crOut(m.Res[id])
		if matchCR(in.Filters, &cp, r.Tags[id]) {
			out.List = append(out.List, cp)
		}
	}
	return out, nil
}

func matchCR(fs []filter, c *CapRes, tags map[string]string) bool {
	_, _, attrs := c.view()
	return match(fs, attrs, tags)
}

func (s *Service) cancelCapacityReservation(c *core.Ctx, in *struct {
	CapacityReservationId, QuoteId, ApplyCancellationCharges string
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.reg(c).x().capres()
	cr, err := m.res(in.CapacityReservationId, false)
	if err != nil {
		return nil, err
	}
	if cr.State == "cancelled" || cr.State == "expired" {
		return nil, core.Errorf(400, "IncorrectState", "The Capacity Reservation %s is already %s.", cr.CapacityReservationId, cr.State)
	}
	if in.QuoteId != "" && m.Quotes[in.QuoteId] == nil {
		return nil, core.Errorf(400, "InvalidCapacityReservationCancellationQuoteId.NotFound", "Cancellation Quote Id '%s' does not exist.", in.QuoteId)
	}
	cr.State, cr.Interruptible = "cancelled", nil
	return &struct {
		Header
		Return bool `xml:"return"`
	}{Return: true}, nil
}

func (s *Service) modifyCapacityReservation(c *core.Ctx, in *struct {
	CapacityReservationId, EndDate, EndDateType, InstanceMatchCriteria, AdditionalInfo string
	InstanceCount                                                                      *int
	Accept                                                                             bool
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.reg(c).x().capres()
	cr, err := m.res(in.CapacityReservationId, false)
	if err != nil {
		return nil, err
	}
	if cr.State == "cancelled" || cr.State == "expired" {
		return nil, core.Errorf(400, "InvalidStateTransition", "Capacity Reservation cannot be modified as it's already cancelled or expired.")
	}
	if in.EndDateType != "" && in.EndDateType != "unlimited" && in.EndDateType != "limited" {
		return nil, invalid("Value (%s) for parameter endDateType is invalid.", in.EndDateType)
	}
	if in.InstanceCount != nil {
		if *in.InstanceCount < cr.Used {
			return nil, invalid("The new instance count %d is lower than the %d instances running in the reservation.", *in.InstanceCount, cr.Used)
		}
		cr.TotalInstanceCount = *in.InstanceCount
	}
	if in.EndDateType != "" {
		cr.EndDateType = in.EndDateType
	}
	if in.EndDate != "" {
		cr.EndDate = in.EndDate
	}
	if in.InstanceMatchCriteria != "" {
		cr.InstanceMatchCriteria = in.InstanceMatchCriteria
	}
	return &struct {
		Header
		Return bool `xml:"return"`
	}{Return: true}, nil
}

func (s *Service) splitCapacityReservation(c *core.Ctx, in *struct {
	SourceCapacityReservationId string
	InstanceCount               int
	TagSpecifications           []tagSpec `query:"TagSpecification"`
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	m := r.x().capres()
	src, err := m.res(in.SourceCapacityReservationId, false)
	if err != nil {
		return nil, err
	}
	if src.State != "active" {
		return nil, core.Errorf(400, "InvalidCapacityReservation.StateTransition", "The Capacity Reservation %s is in state %s and cannot be split.", src.CapacityReservationId, src.State)
	}
	if in.InstanceCount < 1 {
		return nil, invalid("Value (%d) for parameter instanceCount is invalid. The instance count must be at least 1.", in.InstanceCount)
	}
	if left := max(src.free()-1, 0); in.InstanceCount > left { // the source keeps at least one
		return nil, invalid("There isn't enough available capacity in the source Capacity Reservation. The current available instance count is %d. You requested to split %d.", left, in.InstanceCount)
	}
	dst := *src
	dst.CapacityReservationId, dst.CreateDate, dst.TotalInstanceCount, dst.Used, dst.Interruptible, dst.CapacityReservationFleetId = newID("cr"), now(), in.InstanceCount, 0, nil, ""
	dst.CapacityReservationArn = core.ARN("ec2", r.Name, r.Account, "capacity-reservation/"+dst.CapacityReservationId)
	src.TotalInstanceCount -= in.InstanceCount
	m.Res[dst.CapacityReservationId] = &dst
	r.tag(dst.CapacityReservationId, typed(in.TagSpecifications, "capacity-reservation"))
	return &struct {
		Header
		Source CapRes `xml:"sourceCapacityReservation"`
		Dest   CapRes `xml:"destinationCapacityReservation"`
		Count  int    `xml:"instanceCount"`
	}{Source: r.crOut(src), Dest: r.crOut(&dst), Count: in.InstanceCount}, nil
}

func (s *Service) getCapacityReservationUsage(c *core.Ctx, in *struct{ CapacityReservationId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	cr, err := r.x().capres().res(in.CapacityReservationId, true)
	if err != nil {
		return nil, err
	}
	return &struct {
		Header
		Id        string     `xml:"capacityReservationId"`
		Type      string     `xml:"instanceType"`
		Total     int        `xml:"totalInstanceCount"`
		Available int        `xml:"availableInstanceCount"`
		State     string     `xml:"state"`
		Owner     string     `xml:"ownerId"`
		Usage     []struct{} `xml:"instanceUsageSet>item"`
	}{Id: cr.CapacityReservationId, Type: cr.InstanceType, Total: cr.TotalInstanceCount, Available: cr.free(), State: cr.State, Owner: r.Account}, nil
}

func (s *Service) getGroupsForCapacityReservation(c *core.Ctx, in *struct{ CapacityReservationId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.reg(c).x().capres().res(in.CapacityReservationId, true); err != nil {
		return nil, err
	}
	return &struct {
		Header
		Groups []struct{} `xml:"capacityReservationGroupSet>item"`
	}{}, nil
}

func (s *Service) moveCapacityReservationInstances(c *core.Ctx, in *struct {
	SourceCapacityReservationId, DestinationCapacityReservationId string
	InstanceCount                                                 int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	m := r.x().capres()
	// AWS has no separate existence check here: any id it does not know is malformed
	src, err := m.res(in.SourceCapacityReservationId, true)
	if err != nil {
		return nil, err
	}
	dst, err := m.res(in.DestinationCapacityReservationId, true)
	if err != nil {
		return nil, err
	}
	if in.InstanceCount > src.Used {
		return nil, invalid("The source Capacity Reservation %s has %d instances, fewer than the %d to move.", src.CapacityReservationId, src.Used, in.InstanceCount)
	}
	src.Used -= in.InstanceCount
	dst.Used += in.InstanceCount
	return &struct {
		Header
		Source CapRes `xml:"sourceCapacityReservation"`
		Dest   CapRes `xml:"destinationCapacityReservation"`
		Count  int    `xml:"instanceCount"`
	}{Source: r.crOut(src), Dest: r.crOut(dst), Count: in.InstanceCount}, nil
}

// ---- cancellation quotes ----

func (s *Service) createCRCancellationQuote(c *core.Ctx, in *struct{ CapacityReservationId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	m := r.x().capres()
	cr, err := m.res(in.CapacityReservationId, false)
	if err != nil {
		return nil, err
	}
	if cr.CommitmentInfo == nil {
		return nil, core.Errorf(400, "InvalidParameterValue", "The Capacity Reservation %s has no commitment, so no cancellation quote applies.", cr.CapacityReservationId)
	}
	cur := r.crOut(cr)
	q := &CRQuote{CapacityReservationCancellationQuoteId: newID("cr-cq"), CapacityReservationId: cr.CapacityReservationId, QuoteState: "active", CreateTime: now(), CurrentConfiguration: &cur}
	m.Quotes[q.CapacityReservationCancellationQuoteId] = q
	return &struct {
		Header
		Q CRQuote `xml:"capacityReservationCancellationQuote"`
	}{Q: *q}, nil
}

func (s *Service) describeCRCancellationQuotes(c *core.Ctx, in *struct {
	Ids       []string `query:"CapacityReservationCancellationQuoteId"`
	NextToken string
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.reg(c).x().capres()
	out := &struct {
		Header
		List []CRQuote `xml:"capacityReservationCancellationQuoteSet>item"`
	}{}
	for _, id := range in.Ids {
		if m.Quotes[id] == nil {
			return nil, core.Errorf(400, "InvalidCapacityReservationCancellationQuoteId.Malformed", "Cancellation Quote Id '%s' is malformed.", id)
		}
	}
	for _, id := range core.SortedKeys(m.Quotes) {
		if len(in.Ids) == 0 || slices.Contains(in.Ids, id) {
			out.List = append(out.List, *m.Quotes[id])
		}
	}
	return out, nil
}

// ---- billing owners ----

func (s *Service) crBillingAssociate(c *core.Ctx, in *struct{ CapacityReservationId, UnusedReservationBillingOwnerId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	m := r.x().capres()
	cr, err := m.res(in.CapacityReservationId, true)
	if err != nil {
		return nil, err
	}
	m.Billing = append(m.Billing, crBilling{cr.CapacityReservationId, r.Account, in.UnusedReservationBillingOwnerId, "pending"})
	return &struct {
		Header
		Return bool `xml:"return"`
	}{Return: true}, nil
}

func (s *Service) crBillingDisassociate(c *core.Ctx, in *struct{ CapacityReservationId, UnusedReservationBillingOwnerId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.reg(c).x().capres()
	cr := m.Res[in.CapacityReservationId]
	if cr == nil {
		return nil, core.Errorf(400, "InvalidCapacityReservationId.NotFound", "Capacity Reservation ID '%s' could not be found", in.CapacityReservationId)
	}
	m.Billing = slices.DeleteFunc(m.Billing, func(b crBilling) bool {
		return b.CapacityReservationId == cr.CapacityReservationId && b.UnusedBillingOwner == in.UnusedReservationBillingOwnerId
	})
	return &struct {
		Header
		Return bool `xml:"return"`
	}{Return: true}, nil
}

// crBillingAnswer answers Accept and Reject: there is never a request addressed to this account.
func (s *Service) crBillingAnswer(accept bool) func(*core.Ctx, *struct{ CapacityReservationId string }) (any, error) {
	return func(c *core.Ctx, in *struct{ CapacityReservationId string }) (any, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		cr, err := s.reg(c).x().capres().res(in.CapacityReservationId, true)
		if err != nil {
			return nil, err
		}
		if accept && cr.State != "active" {
			return nil, core.Errorf(400, "InvalidState", "You can't assign billing of a Capacity Reservation that is in the %s state. Wait for the Capacity Reservation to reach the active state and then try again.", cr.State)
		}
		return nil, core.Errorf(400, "InvalidRequest", "You do not have any pending billing assignment requests for Capacity Reservation %s.", cr.CapacityReservationId)
	}
}

func (s *Service) describeCRBillingRequests(c *core.Ctx, in *struct {
	Role string
	Ids  []string `query:"CapacityReservationId"`
}) (any, error) {
	if in.Role != "odcr-owner" && in.Role != "unused-reservation-billing-owner" {
		return nil, invalid("%s is not a valid value for RoleType. Specify either odcr-owner or unused-reservation-billing-owner.", in.Role)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.reg(c).x().capres()
	out := &struct {
		Header
		List []crBilling `xml:"capacityReservationBillingRequestSet>item"`
	}{}
	for _, b := range m.Billing {
		if len(in.Ids) == 0 || slices.Contains(in.Ids, b.CapacityReservationId) {
			out.List = append(out.List, b)
		}
	}
	return out, nil
}

// ---- interruptible allocations ----

func (s *Service) createInterruptibleAllocation(c *core.Ctx, in *struct {
	CapacityReservationId string
	InstanceCount         int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.reg(c).x().capres()
	cr, err := m.res(in.CapacityReservationId, false)
	if err != nil {
		return nil, err
	}
	if cr.State != "active" {
		return nil, core.Errorf(400, "IncorrectState", "The Capacity Reservation %s is in state %s.", cr.CapacityReservationId, cr.State)
	}
	if cr.Interruptible != nil {
		return nil, core.Errorf(400, "InvalidParameterCombination", "The Capacity Reservation %s already has an interruptible allocation.", cr.CapacityReservationId)
	}
	if in.InstanceCount < 1 || in.InstanceCount > cr.free() {
		return nil, invalid("The requested instance count %d is not between 1 and the %d instances available.", in.InstanceCount, cr.free())
	}
	cr.Interruptible = &crAlloc{TargetInstanceCount: in.InstanceCount, Status: "active", InterruptionType: "adhoc"}
	return crAllocOut(cr), nil
}

func crAllocOut(cr *CapRes) any {
	a := cr.Interruptible
	return &struct {
		Header
		Source string `xml:"sourceCapacityReservationId"`
		Target int    `xml:"targetInstanceCount"`
		Status string `xml:"status"`
		Type   string `xml:"interruptionType"`
	}{Source: cr.CapacityReservationId, Target: a.TargetInstanceCount, Status: a.Status, Type: a.InterruptionType}
}

func (s *Service) updateInterruptibleAllocation(c *core.Ctx, in *struct {
	CapacityReservationId string
	TargetInstanceCount   int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.reg(c).x().capres()
	cr, err := m.res(in.CapacityReservationId, false)
	if err != nil {
		return nil, err
	}
	if cr.Interruptible == nil {
		return nil, core.Errorf(400, "InvalidParameterValue", "The Capacity Reservation %s has no interruptible allocation.", cr.CapacityReservationId)
	}
	if in.TargetInstanceCount < 0 || in.TargetInstanceCount > cr.TotalInstanceCount-cr.Used {
		return nil, invalid("The target instance count %d is out of range.", in.TargetInstanceCount)
	}
	cr.Interruptible.TargetInstanceCount = in.TargetInstanceCount
	out := crAllocOut(cr)
	if in.TargetInstanceCount == 0 {
		cr.Interruptible = nil // nothing is lent any more
	}
	return out, nil
}

// ---- fleets ----

func (s *Service) createCRFleet(c *core.Ctx, in *struct {
	Specs                 []crSpec `query:"InstanceTypeSpecification"`
	TotalTargetCapacity   int
	AllocationStrategy    string
	InstanceMatchCriteria string
	Tenancy, EndDate      string
	TagSpecifications     []tagSpec `query:"TagSpecification"`
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	m := r.x().capres()
	switch {
	case len(in.Specs) == 0:
		return nil, core.Errorf(400, "MissingParameter", "The request must contain the parameter InstanceTypeSpecification")
	case in.TotalTargetCapacity < 1:
		return nil, core.Errorf(400, "MissingParameter", "The request must contain the parameter TotalTargetCapacity")
	case in.AllocationStrategy != "" && in.AllocationStrategy != "prioritized":
		return nil, invalid("%s is not a valid value for the 'allocationStrategy' parameter. Valid values include: prioritized.", in.AllocationStrategy)
	case in.InstanceMatchCriteria != "" && in.InstanceMatchCriteria != "open":
		return nil, invalid("%s is not a valid value for the 'instanceMatchCriteria' parameter. Valid values include: open.", in.InstanceMatchCriteria)
	}
	f := &CRFleet{CapacityReservationFleetId: newID("crf"), State: "active", TotalTargetCapacity: in.TotalTargetCapacity, Tenancy: cmpOr(in.Tenancy, "default"),
		EndDate: in.EndDate, CreateTime: now(), InstanceMatchCriteria: "open", AllocationStrategy: "prioritized"}
	f.CapacityReservationFleetArn = core.ARN("ec2", r.Name, r.Account, "capacity-reservation-fleet/"+f.CapacityReservationFleetId)
	left := float64(in.TotalTargetCapacity)
	var made []*CapRes
	for _, sp := range in.Specs {
		if !slices.Contains(crPlatforms, sp.InstancePlatform) {
			return nil, invalid("Value (%s) for parameter instancePlatform is invalid. Unknown platform.", sp.InstancePlatform)
		}
		if sp.Weight <= 0 {
			return nil, invalid("The weight of %s must be greater than zero.", sp.InstanceType)
		}
		az, azID, err := r.crAZ(sp.AvailabilityZone, "")
		if err != nil {
			return nil, err
		}
		n := int(math.Ceil(left / sp.Weight))
		if n < 1 {
			continue
		}
		cr := &CapRes{CapacityReservationId: newID("cr"), OwnerId: r.Account, AvailabilityZone: az, AvailabilityZoneId: azID, InstanceType: sp.InstanceType,
			InstancePlatform: sp.InstancePlatform, Tenancy: f.Tenancy, TotalInstanceCount: n, State: "active", EndDate: in.EndDate, EndDateType: "unlimited",
			InstanceMatchCriteria: "open", CreateDate: now(), StartDate: now(), UnusedBillingOwnerId: r.Account, ReservationType: "default", CapacityReservationFleetId: f.CapacityReservationFleetId, EbsOptimized: sp.EbsOptimized}
		if in.EndDate != "" {
			cr.EndDateType = "limited"
		}
		cr.CapacityReservationArn = core.ARN("ec2", r.Name, r.Account, "capacity-reservation/"+cr.CapacityReservationId)
		made = append(made, cr)
		f.InstanceTypeSpecifications = append(f.InstanceTypeSpecifications, crFleetCR{cr.CapacityReservationId, az, sp.InstanceType, sp.InstancePlatform, n,
			float64(n) * sp.Weight, sp.EbsOptimized, cr.CreateDate, sp.Weight, sp.Priority})
		f.TotalFulfilledCapacity += float64(n) * sp.Weight
		left -= float64(n) * sp.Weight
		if left <= 0 {
			break
		}
	}
	for _, cr := range made {
		m.Res[cr.CapacityReservationId] = cr
	}
	m.Fleets[f.CapacityReservationFleetId] = f
	r.tag(f.CapacityReservationFleetId, typed(in.TagSpecifications, "capacity-reservation-fleet"))
	out := withTags(r, f, (*CRFleet).view)
	return &struct {
		Header
		Id        string      `xml:"capacityReservationFleetId"`
		State     string      `xml:"state"`
		Target    int         `xml:"totalTargetCapacity"`
		Fulfilled float64     `xml:"totalFulfilledCapacity"`
		Match     string      `xml:"instanceMatchCriteria"`
		Strategy  string      `xml:"allocationStrategy"`
		Created   string      `xml:"createTime"`
		EndDate   string      `xml:"endDate,omitempty"`
		Tenancy   string      `xml:"tenancy"`
		CRs       []crFleetCR `xml:"fleetCapacityReservationSet>item"`
		Tags      []Tag       `xml:"tagSet>item"`
	}{Id: f.CapacityReservationFleetId, State: f.State, Target: f.TotalTargetCapacity, Fulfilled: f.TotalFulfilledCapacity, Match: f.InstanceMatchCriteria,
		Strategy: f.AllocationStrategy, Created: f.CreateTime, EndDate: f.EndDate, Tenancy: f.Tenancy, CRs: f.InstanceTypeSpecifications, Tags: out.TagSet}, nil
}

func crFleetMalformed(id string) error {
	return core.Errorf(400, "InvalidCapacityReservationFleetId.Malformed", "Capacity Reservation Fleet ID '%s' is malformed", id)
}

func (s *Service) describeCRFleets(c *core.Ctx, in *struct {
	Ids     []string `query:"CapacityReservationFleetId"`
	Filters []filter `query:"Filter"`
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	m := r.x().capres()
	_, _, served := (&CRFleet{}).view()
	if err := checkFilters(in.Filters, served); err != nil {
		return nil, err
	}
	for _, id := range in.Ids {
		if m.Fleets[id] == nil {
			return nil, crFleetMalformed(id)
		}
	}
	list, _ := describe(r, m.Fleets, in.Ids, in.Filters, "", "", (*CRFleet).view)
	return &struct {
		Header
		List []CRFleet `xml:"capacityReservationFleetSet>item"`
	}{List: list}, nil
}

func (s *Service) cancelCRFleets(c *core.Ctx, in *struct {
	Ids []string `query:"CapacityReservationFleetId"`
}) (any, error) {
	if len(in.Ids) == 0 {
		return nil, core.Errorf(400, "MissingParameter", "The request must contain the parameter CapacityReservationFleetId")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.reg(c).x().capres()
	type ok struct {
		Id       string `xml:"capacityReservationFleetId"`
		Current  string `xml:"currentFleetState"`
		Previous string `xml:"previousFleetState"`
	}
	type bad struct {
		Id  string `xml:"capacityReservationFleetId"`
		Err struct {
			Code    string `xml:"code"`
			Message string `xml:"message"`
		} `xml:"cancelCapacityReservationFleetError"`
	}
	out := &struct {
		Header
		Done   []ok  `xml:"successfulFleetCancellationSet>item"`
		Failed []bad `xml:"failedFleetCancellationSet>item"`
	}{}
	for _, id := range in.Ids {
		f := m.Fleets[id]
		if f == nil {
			return nil, crFleetMalformed(id)
		}
		if f.State == "cancelled" {
			b := bad{Id: id}
			b.Err.Code, b.Err.Message = "InvalidCapacityReservationFleetStateTransition", "Capacity Reservation Fleet is already cancelled."
			out.Failed = append(out.Failed, b)
			continue
		}
		out.Done = append(out.Done, ok{id, "cancelled", f.State})
		f.State = "cancelled"
		for _, sp := range f.InstanceTypeSpecifications {
			if cr := m.Res[sp.CapacityReservationId]; cr != nil {
				cr.State = "cancelled"
			}
		}
	}
	return out, nil
}

func (s *Service) modifyCRFleet(c *core.Ctx, in *struct {
	CapacityReservationFleetId, EndDate string
	TotalTargetCapacity                 *int
	RemoveEndDate                       bool
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.reg(c).x().capres()
	f := m.Fleets[in.CapacityReservationFleetId]
	if f == nil {
		return nil, crFleetMalformed(in.CapacityReservationFleetId)
	}
	if f.State == "cancelled" || f.State == "expired" {
		return nil, core.Errorf(400, "InvalidCapacityReservationFleetStateTransition", "Capacity Reservation Fleet cannot be modified as it has already cancelled or expired.")
	}
	if in.TotalTargetCapacity != nil {
		f.TotalTargetCapacity = *in.TotalTargetCapacity
	}
	if in.EndDate != "" {
		f.EndDate = in.EndDate
	}
	if in.RemoveEndDate {
		f.EndDate = ""
	}
	return &struct {
		Header
		Return bool `xml:"return"`
	}{Return: true}, nil
}

// CRSpec is an instance's capacity reservation setting.
type CRSpec struct {
	Preference string `xml:"capacityReservationPreference,omitempty"`
	Target     *struct {
		CapacityReservationId string `xml:"capacityReservationId,omitempty"`
	} `xml:"capacityReservationTarget"`
}

func (s *Service) modifyInstanceCRAttributes(c *core.Ctx, in *struct {
	InstanceId string
	Spec       struct {
		Preference string                                                                       `query:"CapacityReservationPreference"`
		Target     *struct{ CapacityReservationId, CapacityReservationResourceGroupArn string } `query:"CapacityReservationTarget"`
	} `query:"CapacityReservationSpecification"`
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	i := r.Instances[in.InstanceId]
	if i == nil {
		return nil, core.Errorf(400, "InvalidInstanceID.NotFound", "The instance ID '%s' does not exist", in.InstanceId)
	}
	if i.State.Name != "stopped" {
		return nil, core.Errorf(400, "IncorrectInstanceState", "The instance '%s' is not in the 'stopped' state.", i.InstanceId)
	}
	spec := &CRSpec{Preference: in.Spec.Preference}
	if t := in.Spec.Target; t != nil && t.CapacityReservationId != "" {
		if _, err := r.x().capres().res(t.CapacityReservationId, false); err != nil {
			return nil, err
		}
		spec.Preference = ""
		spec.Target = &struct {
			CapacityReservationId string `xml:"capacityReservationId,omitempty"`
		}{t.CapacityReservationId}
	}
	i.CapacityReservation = spec
	return ok(), nil
}

// ---- capacity blocks and topology: none exist, so the lists are empty ----

func crNoToken(token string) error {
	if token != "" {
		return core.Errorf(400, "InvalidPaginationToken", "The passed pagination token is invalid")
	}
	return nil
}

func (s *Service) describeCapacityBlockOfferings(c *core.Ctx, in *struct {
	CapacityDurationHours, InstanceCount, UltraserverCount int
	InstanceType, UltraserverType                          string
}) (any, error) {
	byInstance := in.InstanceType != "" || in.InstanceCount != 0
	byServer := in.UltraserverType != "" || in.UltraserverCount != 0
	if byInstance == byServer {
		return nil, invalid("Invalid inputs, either ultraserver-type and ultraserver-count, or instance-type and instance-count needs to be set, not both")
	}
	return emptyListOf("capacityBlockOfferingSet"), nil
}

func (s *Service) purchaseCapacityBlock(c *core.Ctx, in *struct{ CapacityBlockOfferingId, InstancePlatform string }) (any, error) {
	return nil, core.Errorf(400, "InvalidCapacityBlockOfferingIdMalformed", "Capacity Block Offering Id '%s' is malformed.", in.CapacityBlockOfferingId)
}

func (s *Service) purchaseCapacityBlockExtension(c *core.Ctx, in *struct{ CapacityBlockExtensionOfferingId, CapacityReservationId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.reg(c).x().capres().res(in.CapacityReservationId, false); err != nil {
		return nil, err
	}
	return nil, core.Errorf(400, "InvalidCapacityBlockExtensionOfferingId.Malformed", "Capacity Block Extension Offering Id '%s' is malformed.", in.CapacityBlockExtensionOfferingId)
}

func (s *Service) describeCapacityBlockExtensionOfferings(c *core.Ctx, in *struct {
	CapacityReservationId               string
	CapacityBlockExtensionDurationHours int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.reg(c).x().capres().res(in.CapacityReservationId, false); err != nil {
		return nil, err
	}
	return emptyListOf("capacityBlockExtensionOfferingSet"), nil
}

// emptyList answers a Describe call that has nothing to list: an empty set under the call's own name.
type emptyList struct {
	Header
	field string
}

func (e *emptyList) MarshalXML(enc *xml.Encoder, start xml.StartElement) error {
	if err := enc.EncodeToken(start); err != nil {
		return err
	}
	if err := enc.EncodeElement(e.RequestID, xml.StartElement{Name: xml.Name{Local: "requestId"}}); err != nil {
		return err
	}
	set := xml.StartElement{Name: xml.Name{Local: e.field}}
	if err := enc.EncodeToken(set); err != nil {
		return err
	}
	if err := enc.EncodeToken(set.End()); err != nil {
		return err
	}
	return enc.EncodeToken(start.End())
}

func emptyListOf(field string) any { return &emptyList{field: field} }

func crOps(s *Service) map[string]core.Handler {
	listOf := func(field string) core.Handler {
		return core.H(func(c *core.Ctx, in *struct{ NextToken string }) (any, error) {
			if err := crNoToken(in.NextToken); err != nil {
				return nil, err
			}
			return emptyListOf(field), nil
		})
	}
	return map[string]core.Handler{
		"CreateCapacityReservation": core.H(s.createCapacityReservation), "DescribeCapacityReservations": core.H(s.describeCapacityReservations),
		"CancelCapacityReservation": core.H(s.cancelCapacityReservation), "ModifyCapacityReservation": core.H(s.modifyCapacityReservation),
		"CreateCapacityReservationBySplitting": core.H(s.splitCapacityReservation), "GetCapacityReservationUsage": core.H(s.getCapacityReservationUsage),
		"GetGroupsForCapacityReservation": core.H(s.getGroupsForCapacityReservation), "MoveCapacityReservationInstances": core.H(s.moveCapacityReservationInstances),
		"CreateCapacityReservationCancellationQuote": core.H(s.createCRCancellationQuote), "DescribeCapacityReservationCancellationQuotes": core.H(s.describeCRCancellationQuotes),
		"AssociateCapacityReservationBillingOwner": core.H(s.crBillingAssociate), "DisassociateCapacityReservationBillingOwner": core.H(s.crBillingDisassociate),
		"AcceptCapacityReservationBillingOwnership": core.H(s.crBillingAnswer(true)), "RejectCapacityReservationBillingOwnership": core.H(s.crBillingAnswer(false)),
		"DescribeCapacityReservationBillingRequests":       core.H(s.describeCRBillingRequests),
		"CreateInterruptibleCapacityReservationAllocation": core.H(s.createInterruptibleAllocation),
		"UpdateInterruptibleCapacityReservationAllocation": core.H(s.updateInterruptibleAllocation),
		"CreateCapacityReservationFleet":                   core.H(s.createCRFleet), "DescribeCapacityReservationFleets": core.H(s.describeCRFleets),
		"CancelCapacityReservationFleets": core.H(s.cancelCRFleets), "ModifyCapacityReservationFleet": core.H(s.modifyCRFleet),
		"DescribeCapacityBlockOfferings": core.H(s.describeCapacityBlockOfferings), "PurchaseCapacityBlock": core.H(s.purchaseCapacityBlock),
		"PurchaseCapacityBlockExtension": core.H(s.purchaseCapacityBlockExtension), "DescribeCapacityBlockExtensionOfferings": core.H(s.describeCapacityBlockExtensionOfferings),
		"ModifyInstanceCapacityReservationAttributes": core.H(s.modifyInstanceCRAttributes), "DescribeCapacityBlocks": listOf("capacityBlockSet"), "DescribeCapacityBlockStatus": listOf("capacityBlockStatusSet"),
		"DescribeCapacityBlockExtensionHistory": listOf("capacityBlockExtensionSet"), "DescribeCapacityReservationTopology": listOf("capacityReservationSet"),
	}
}
