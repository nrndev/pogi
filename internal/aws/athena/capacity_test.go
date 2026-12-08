package athena_test

import (
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/athena"
	"github.com/aws/aws-sdk-go-v2/service/athena/types"
)

func TestCapacityReservationLifecycle(t *testing.T) {
	a := setup(t, false).a
	name := aws.String("cr")
	_, err := a.CreateCapacityReservation(ctx, &athena.CreateCapacityReservationInput{Name: name, TargetDpus: aws.Int32(6)})
	if e := isErr[*types.InvalidRequestException](t, err); !strings.Contains(e.ErrorMessage(), "increments of 4") {
		t.Fatalf("size: %v", err)
	}
	must(a.CreateCapacityReservation(ctx, &athena.CreateCapacityReservationInput{Name: name, TargetDpus: aws.Int32(4)}))
	if r := must(a.GetCapacityReservation(ctx, &athena.GetCapacityReservationInput{Name: name})).CapacityReservation; r.Status != types.CapacityReservationStatusPending || *r.AllocatedDpus != 0 {
		t.Fatalf("new reservation %+v", r)
	}
	// Not changeable or deletable while PENDING.
	_, err = a.UpdateCapacityReservation(ctx, &athena.UpdateCapacityReservationInput{Name: name, TargetDpus: aws.Int32(8)})
	if e := isErr[*types.InvalidRequestException](t, err); e.ErrorMessage() != "Reservation cannot be modified when state is PENDING" {
		t.Fatalf("update while pending: %v", err)
	}
	_, err = a.DeleteCapacityReservation(ctx, &athena.DeleteCapacityReservationInput{Name: name})
	isErr[*types.InvalidRequestException](t, err)

	settle := func(want types.CapacityReservationStatus) *types.CapacityReservation {
		t.Helper()
		for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
			if r := must(a.GetCapacityReservation(ctx, &athena.GetCapacityReservationInput{Name: name})).CapacityReservation; r.Status == want {
				return r
			}
		}
		t.Fatalf("never %s", want)
		return nil
	}
	settle(types.CapacityReservationStatusActive)
	must(a.UpdateCapacityReservation(ctx, &athena.UpdateCapacityReservationInput{Name: name, TargetDpus: aws.Int32(8)}))
	if r := settle(types.CapacityReservationStatusActive); *r.TargetDpus != 8 || *r.AllocatedDpus != 8 {
		t.Fatalf("after update %+v", r)
	}

	// A workgroup that does not exist cannot be assigned; assignments replace each other.
	_, err = a.PutCapacityAssignmentConfiguration(ctx, &athena.PutCapacityAssignmentConfigurationInput{CapacityReservationName: name,
		CapacityAssignments: []types.CapacityAssignment{{WorkGroupNames: []string{"nope"}}}})
	if e := isErr[*types.InvalidRequestException](t, err); e.ErrorMessage() != "One or more WorkGroups are not found." {
		t.Fatalf("assign: %v", err)
	}
	must(a.PutCapacityAssignmentConfiguration(ctx, &athena.PutCapacityAssignmentConfigurationInput{CapacityReservationName: name,
		CapacityAssignments: []types.CapacityAssignment{{WorkGroupNames: []string{"primary"}}}}))
	if c := must(a.GetCapacityAssignmentConfiguration(ctx, &athena.GetCapacityAssignmentConfigurationInput{CapacityReservationName: name})).CapacityAssignmentConfiguration; len(c.CapacityAssignments) != 1 || c.CapacityAssignments[0].WorkGroupNames[0] != "primary" {
		t.Fatalf("assignments %+v", c)
	}

	must(a.CancelCapacityReservation(ctx, &athena.CancelCapacityReservationInput{Name: name}))
	if r := settle(types.CapacityReservationStatusCancelled); *r.TargetDpus != 0 {
		t.Fatalf("cancelled %+v", r)
	}
	_, err = a.CancelCapacityReservation(ctx, &athena.CancelCapacityReservationInput{Name: name})
	if e := isErr[*types.InvalidRequestException](t, err); e.ErrorMessage() != "Reservation cannot be modified when state is CANCELLED" {
		t.Fatalf("cancel twice: %v", err)
	}
	must(a.DeleteCapacityReservation(ctx, &athena.DeleteCapacityReservationInput{Name: name}))
	_, err = a.GetCapacityReservation(ctx, &athena.GetCapacityReservationInput{Name: name})
	if e := isErr[*types.InvalidRequestException](t, err); e.ErrorMessage() != "Reservation with name cr not found." {
		t.Fatalf("after delete: %v", err)
	}
}

func TestCapacityReservationAccountLimit(t *testing.T) {
	a := setup(t, false).a
	_, err := a.CreateCapacityReservation(ctx, &athena.CreateCapacityReservationInput{Name: aws.String("big"), TargetDpus: aws.Int32(1_000_000)})
	if e := isErr[*types.InvalidRequestException](t, err); !strings.Contains(e.ErrorMessage(), "Exceeded the maximum number of active Data Processing Units") {
		t.Fatalf("limit: %v", err)
	}
	if got := must(a.ListCapacityReservations(ctx, &athena.ListCapacityReservationsInput{})).CapacityReservations; len(got) != 0 {
		t.Fatalf("a refused create left %v", got)
	}
}
