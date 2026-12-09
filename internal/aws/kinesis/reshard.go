package kinesis

import (
	"math/big"
	"regexp"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

var hashKeyPat = regexp.MustCompile(`^(0|[1-9][0-9]{0,38})$`)

// onDemand refuses manual resharding on an on-demand stream, as AWS does.
func (st *Stream) onDemand() error {
	if st.Mode == "ON_DEMAND" {
		return validation("Request is invalid. Stream %s under account %s is in On-Demand mode.", st.Name, st.Account)
	}
	return nil
}

// openShard finds a shard that resharding may still change.
func (st *Stream) openShard(id string) (*Shard, error) {
	sh, err := st.shard(id)
	if err != nil {
		return nil, err
	}
	if sh.EndSeq != "" {
		return nil, invalid("Shard %s in stream %s under account %s has already been merged or split, and thus is not eligible for merging or splitting.", sh.ID, st.Name, st.Account)
	}
	return sh, nil
}

// closeShard ends a shard's life. Its ending sequence number is a number of
// its own, above every record it holds and below the first of its children,
// so reading AT it gives nothing; lock held.
func (s *Service) closeShard(sh *Shard) {
	s.st.Seq++
	sh.EndSeq, sh.Closed = seqNum(s.st.Seq), time.Now().UTC()
}

// newShard opens a child shard over [lo, hi]; lock held.
func (s *Service) newShard(st *Stream, lo, hi *big.Int, parent, adjacent string) {
	st.Shards = append(st.Shards, &Shard{ID: shardName(st.NextShard), Parent: parent, Adjacent: adjacent,
		Start: lo.String(), End: hi.String(), StartSeq: seqNum(s.st.Seq + 1), Created: time.Now().UTC()})
	st.NextShard++
}

func (s *Service) splitShard(c *core.Ctx, in *struct {
	ref
	ShardToSplit       string
	NewStartingHashKey string
}) (any, error) {
	if !hashKeyPat.MatchString(in.NewStartingHashKey) {
		return nil, validation("1 validation error detected: Value '%s' at 'newStartingHashKey' failed to satisfy constraint: Member must satisfy regular expression pattern: 0|([1-9]\\d{0,38})", in.NewStartingHashKey)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st, err := s.stream(c, in.ref)
	if err != nil {
		return nil, err
	}
	if err := st.onDemand(); err != nil {
		return nil, err
	}
	if err := st.ready(); err != nil {
		return nil, err
	}
	sh, err := st.openShard(in.ShardToSplit)
	if err != nil {
		return nil, err
	}
	lo, _ := new(big.Int).SetString(sh.Start, 10)
	hi, _ := new(big.Int).SetString(sh.End, 10)
	mid, _ := new(big.Int).SetString(in.NewStartingHashKey, 10)
	if mid.Cmp(lo) <= 0 || mid.Cmp(hi) > 0 {
		return nil, invalid("NewStartingHashKey %s used in SplitShard() on shard %s in stream %s under account %s is not both greater than one plus the shard's StartingHashKey %s and less than the shard's EndingHashKey %s.", in.NewStartingHashKey, sh.ID, st.Name, st.Account, sh.Start, sh.End)
	}
	if open, _ := s.usage(st.Account, st.Region); open+1 > shardLimit {
		return nil, core.Errorf(400, "LimitExceededException", "This request would exceed the shard limit for the account %s in %s. Limit: %d.", st.Account, st.Region, shardLimit)
	}
	s.closeShard(sh)
	s.newShard(st, lo, new(big.Int).Sub(mid, big.NewInt(1)), sh.ID, "")
	s.newShard(st, mid, hi, sh.ID, "")
	st.busyFor("UPDATING", updateWindow)
	return nil, nil
}

func (s *Service) mergeShards(c *core.Ctx, in *struct {
	ref
	ShardToMerge         string
	AdjacentShardToMerge string
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, err := s.stream(c, in.ref)
	if err != nil {
		return nil, err
	}
	if err := st.onDemand(); err != nil {
		return nil, err
	}
	if err := st.ready(); err != nil {
		return nil, err
	}
	a, err := st.openShard(in.ShardToMerge)
	if err != nil {
		return nil, err
	}
	b, err := st.openShard(in.AdjacentShardToMerge)
	if err != nil {
		return nil, err
	}
	lo, hi := a, b
	if cmpSeq(a.Start, b.Start) > 0 {
		lo, hi = b, a
	}
	next := new(big.Int).Add(mustInt(lo.End), big.NewInt(1))
	if a == b || next.Cmp(mustInt(hi.Start)) != 0 {
		return nil, invalid("Shards %s and %s in stream %s under account %s are not an adjacent pair of shards eligible for merging", in.ShardToMerge, in.AdjacentShardToMerge, st.Name, st.Account)
	}
	s.closeShard(a)
	s.closeShard(b)
	s.newShard(st, mustInt(lo.Start), mustInt(hi.End), a.ID, b.ID)
	st.busyFor("UPDATING", updateWindow)
	return nil, nil
}

func mustInt(d string) *big.Int { n, _ := new(big.Int).SetString(d, 10); return n }
