package kinesis

import (
	"sync/atomic"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// bucket is a token bucket: it holds up to cap tokens and refills at rate a second.
type bucket struct {
	tokens float64
	at     time.Time
}

// frozen, when a test sets it, is the quotas' clock: they stop refilling, so quota tests
// give the same answer on a slow machine as on a fast one.
var frozen atomic.Pointer[time.Time]

func (b *bucket) refill(rate, cap float64) {
	now := time.Now()
	if f := frozen.Load(); f != nil {
		now = *f
	}
	if b.at.IsZero() {
		b.tokens = cap
	} else {
		b.tokens = min(cap, b.tokens+rate*now.Sub(b.at).Seconds())
	}
	b.at = now
}

func (b *bucket) take(n, rate, cap float64) bool {
	b.refill(rate, cap)
	if b.tokens < n {
		return false
	}
	b.tokens -= n
	return true
}

// limits are one shard's AWS quotas: writes 1,000 records and 1 MiB a second,
// GetRecords and GetShardIterator 5 calls a second. Only provisioned streams
// are held to them; an on-demand stream grows its capacity instead.
type limits struct{ recs, bytes, reads, iters bucket }

func (st *Stream) throttled(sh *Shard) error {
	return core.Errorf(400, "ProvisionedThroughputExceededException", "Rate exceeded for shard %s in stream %s under account %s.", sh.ID, st.Name, st.Account)
}

// admitWrite takes the quota for one record, or says it is over the limit.
func (st *Stream) admitWrite(sh *Shard, size int) bool {
	if st.Mode != "PROVISIONED" {
		return true
	}
	capBytes := float64(max(2<<20, st.maxBytes())) // a little burst, so one 1 MiB record does not block the next
	l := &sh.lim
	l.recs.refill(1000, 1000)
	l.bytes.refill(1<<20, capBytes)
	if l.recs.tokens < 1 || l.bytes.tokens < float64(size) { // a refused record costs nothing
		return false
	}
	l.recs.tokens--
	l.bytes.tokens -= float64(size)
	return true
}

// admitRead takes one of the shard's 5 calls a second for GetRecords or GetShardIterator.
func (st *Stream) admitRead(sh *Shard, b *bucket) bool {
	return st.Mode != "PROVISIONED" || b.take(1, 5, 5)
}
