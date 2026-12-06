package generic_test

import (
	"slices"
	"testing"

	"github.com/nrndev/pogi"
	"github.com/nrndev/pogi/internal/azure/generic"
)

// Types lists what the engine serves, so the CLI coverage report can tell a Thin type from a hand-written one.
func TestTypes(t *testing.T) {
	s := pogi.Start(t)
	g, ok := s.Hub.Service("azsynapse").(*generic.Service)
	if !ok {
		t.Fatal("azsynapse is not a generic service")
	}
	if types := g.Types(); !slices.Contains(types, "microsoft.synapse/workspaces") {
		t.Fatalf("types = %v", types)
	}
}
