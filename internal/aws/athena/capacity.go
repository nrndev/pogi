package athena

import (
	"slices"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// Capacity reservations. AWS takes minutes to provision DPUs; pogi has nothing to provision, so a
// reservation moves PENDING -> ACTIVE, UPDATE_PENDING -> ACTIVE and CANCELLING -> CANCELLED after capDelay.
// The state is settled when it is read, so there is no timer to stop.
const (
	capDelay = 2 * time.Second
	// capLimit is the most DPUs an account can hold in reservations (a fixed quota in AWS).
	capLimit = 1000
)

type capRes struct {
	Name      string     `json:"name"`
	Status    string     `json:"status"`
	Target    int        `json:"target"`
	Allocated int        `json:"allocated"`
	Created   core.Time  `json:"created"`
	Requested core.Time  `json:"requested"`
	Completed *core.Time `json:"completed,omitempty"`
	LastOK    *core.Time `json:"lastOk,omitempty"`
	Done      time.Time  `json:"done"` // when the pending state ends
	Groups    [][]string `json:"groups,omitempty"`
}

// capErr is an InvalidRequestException of a capacity call: it names INVALID_INPUT in AthenaErrorCode only.
func capErr(f string, a ...any) error {
	return &core.ErrorWith{E: core.Errorf(400, "InvalidRequestException", f, a...), Extra: obj{"AthenaErrorCode": "INVALID_INPUT"}}
}

// settle moves a reservation whose pending state has ended on to the next one. Lock held.
func (r *capRes) settle() {
	if time.Now().Before(r.Done) {
		return
	}
	t := now()
	switch r.Status {
	case "PENDING", "UPDATE_PENDING":
		r.Status, r.Allocated, r.Completed, r.LastOK = "ACTIVE", r.Target, &t, &t
	case "CANCELLING":
		r.Status, r.Allocated, r.Target, r.Completed = "CANCELLED", 0, 0, &t
	}
}

func (r *capRes) view() obj {
	la := obj{"Status": "SUCCEEDED", "RequestTime": r.Requested}
	if r.Completed != nil {
		la["RequestCompletionTime"] = *r.Completed
	}
	switch r.Status {
	case "PENDING", "UPDATE_PENDING":
		la = obj{"Status": "PENDING", "RequestTime": r.Requested}
	case "CANCELLING", "CANCELLED":
		la["StatusMessage"] = "Capacity reservation was cancelled."
	}
	// Athena repeats the allocation under older names (LastCapacityAllocation, SubmissionTime, LastAllocationStatus).
	la["SubmissionTime"], la["LastAllocationStatus"] = la["RequestTime"], la["Status"]
	o := obj{"Name": r.Name, "Status": r.Status, "TargetDpus": r.Target, "AllocatedDpus": r.Allocated, "LastAllocation": la, "CreationTime": r.Created, "LastCapacityAllocation": la}
	if r.LastOK != nil {
		o["LastSuccessfulAllocationTime"] = *r.LastOK
		o["CapacityLockTime"] = core.Time(time.Time(*r.LastOK).Add(time.Minute))
	}
	return o
}

// reservation returns a settled reservation. Lock held.
func (s *Service) reservation(c *core.Ctx, name string) (*capRes, error) {
	r := s.st.Capacity[key(c, name)]
	if r == nil {
		return nil, capErr("Reservation with name %s not found.", name)
	}
	r.settle()
	return r, nil
}

func validDpus(n int) error {
	if n < 1 {
		return invalid("1 validation error detected: Value at 'targetDpus' failed to satisfy constraint: Member must have value greater than or equal to 1")
	}
	if n%4 != 0 {
		return capErr("Capacity must be requested in increments of 4.")
	}
	return nil
}

// reserved is the DPUs the account's live reservations hold. Lock held.
func (s *Service) reserved(c *core.Ctx, except string) int {
	n := 0
	for k, r := range s.st.Capacity {
		if strings.HasPrefix(k, key(c, "")) && r.Name != except && r.Status != "CANCELLED" && r.Status != "CANCELLING" {
			n += r.Target
		}
	}
	return n
}

func overLimit() error {
	return capErr("Exceeded the maximum number of active Data Processing Units (DPUs) allowed. If you require more DPUs for your use case, please reach out to athena-feedback@amazon.com.")
}

func (s *Service) createCapacity(c *core.Ctx, in *struct {
	Name       string
	TargetDpus int
	Tags       []tag
}) (any, error) {
	if err := validDpus(in.TargetDpus); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.st.Capacity[key(c, in.Name)] != nil {
		return nil, capErr("Reservation with name %s already exists.", in.Name)
	}
	if s.reserved(c, "")+in.TargetDpus > capLimit {
		return nil, overLimit()
	}
	t := now()
	s.st.Capacity[key(c, in.Name)] = &capRes{Name: in.Name, Status: "PENDING", Target: in.TargetDpus, Created: t, Requested: t, Done: time.Now().Add(capDelay)}
	s.addTags(key(c, "capacity-reservation", in.Name), in.Tags)
	return obj{}, nil
}

func (s *Service) getCapacity(c *core.Ctx, in *struct{ Name string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err := s.reservation(c, in.Name)
	if err != nil {
		return nil, err
	}
	return obj{"CapacityReservation": r.view()}, nil
}

func (s *Service) listCapacity(c *core.Ctx, in *pageInput) (any, error) {
	if badToken(in.NextToken) != nil {
		return nil, capErr("Invalid next token provided")
	}
	s.mu.Lock()
	out := []obj{}
	for _, k := range core.SortedKeys(s.st.Capacity) {
		if strings.HasPrefix(k, key(c, "")) {
			s.st.Capacity[k].settle()
			out = append(out, s.st.Capacity[k].view())
		}
	}
	s.mu.Unlock()
	items, next := page(out, in.NextToken, in.MaxResults, 50)
	return listOut("CapacityReservations", items, next), nil
}

func (s *Service) updateCapacity(c *core.Ctx, in *struct {
	Name       string
	TargetDpus int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err := s.reservation(c, in.Name)
	if err != nil {
		return nil, err
	}
	if r.Status != "ACTIVE" {
		return nil, capErr("Reservation cannot be modified when state is %s", r.Status)
	}
	if err := validDpus(in.TargetDpus); err != nil {
		return nil, err
	}
	if s.reserved(c, in.Name)+in.TargetDpus > capLimit {
		return nil, overLimit()
	}
	r.Status, r.Target, r.Requested, r.Completed, r.Done = "UPDATE_PENDING", in.TargetDpus, now(), nil, time.Now().Add(capDelay)
	return obj{}, nil
}

func (s *Service) cancelCapacity(c *core.Ctx, in *struct{ Name string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err := s.reservation(c, in.Name)
	if err != nil {
		return nil, err
	}
	if r.Status != "ACTIVE" {
		return nil, capErr("Reservation cannot be modified when state is %s", r.Status)
	}
	r.Status, r.Requested, r.Completed, r.Done = "CANCELLING", now(), nil, time.Now().Add(capDelay)
	return obj{}, nil
}

func (s *Service) deleteCapacity(c *core.Ctx, in *struct{ Name string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err := s.reservation(c, in.Name)
	if err != nil {
		return nil, err
	}
	if r.Status != "CANCELLED" {
		return nil, capErr("Reservation state is %s. Reservation can only be deleted when state is CANCELLED", r.Status)
	}
	delete(s.st.Capacity, key(c, in.Name))
	delete(s.st.Tags, key(c, "capacity-reservation", in.Name))
	return obj{}, nil
}

type capAssignment struct{ WorkGroupNames []string }

// putCapacityAssignments replaces the workgroups bound to a reservation as one write: the last
// writer wins and a reader never sees a mix of two.
func (s *Service) putCapacityAssignments(c *core.Ctx, in *struct {
	CapacityReservationName string
	CapacityAssignments     []capAssignment
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var groups [][]string
	for _, a := range in.CapacityAssignments {
		for _, wg := range a.WorkGroupNames {
			if _, err := s.workgroup(c, wg); err != nil {
				return nil, capErr("One or more WorkGroups are not found.")
			}
		}
		groups = append(groups, slices.Clone(a.WorkGroupNames))
	}
	r, err := s.reservation(c, in.CapacityReservationName)
	if err != nil {
		return nil, err
	}
	r.Groups = groups
	return obj{}, nil
}

func (s *Service) getCapacityAssignments(c *core.Ctx, in *struct{ CapacityReservationName string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err := s.reservation(c, in.CapacityReservationName)
	if err != nil {
		return nil, err
	}
	as := []capAssignment{}
	for _, g := range r.Groups {
		as = append(as, capAssignment{g})
	}
	return obj{"CapacityAssignmentConfiguration": obj{"CapacityReservationName": r.Name, "CapacityAssignments": as}}, nil
}
