package kinesis

import (
	"testing"
	"time"
)

// FreezeQuotas stops the shard quotas from refilling until the test ends.
func FreezeQuotas(t *testing.T) {
	at := time.Now()
	frozen.Store(&at)
	t.Cleanup(func() { frozen.Store(nil) })
}
