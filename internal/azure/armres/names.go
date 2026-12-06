package armres

import (
	"fmt"
	"strings"
	"sync"

	"github.com/nrndev/pogi/internal/azure/arm"
	"github.com/nrndev/pogi/internal/core"
)

// Held reports whether a resource of type typ with id's name is stored under another ID, in any subscription.
// A name that is a DNS name (a storage account, a Key Vault, an Event Hubs namespace) is held once across Azure.
func (s Store) Held(typ string, id arm.ID) bool {
	for k := range s {
		other, ok := arm.ParseID(k)
		if ok && strings.EqualFold(other.Type(), typ) && strings.EqualFold(other.Name(), id.Name()) && k != key(id) {
			return true
		}
	}
	return false
}

// CheckName is the checkNameAvailability action for a global name: "unavailable" with reason and msg (which
// holds one %s for the name) when a resource of type typ has it, in any subscription.
func CheckName(mu sync.Locker, st *Store, typ, reason, msg string) func(*core.Ctx, arm.ID, map[string]any) (any, error) {
	return func(_ *core.Ctx, _ arm.ID, body map[string]any) (any, error) {
		name := Str(body, "name")
		mu.Lock()
		defer mu.Unlock()
		for k := range *st {
			if other, ok := arm.ParseID(k); ok && strings.EqualFold(other.Type(), typ) && strings.EqualFold(other.Name(), name) {
				return map[string]any{"nameAvailable": false, "reason": reason, "message": fmt.Sprintf(msg, name)}, nil
			}
		}
		return map[string]any{"nameAvailable": true}, nil
	}
}
