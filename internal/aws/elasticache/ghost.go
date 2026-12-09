package elasticache

import (
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// deleteWindow is how long a deleted cluster, replication group or serverless cache is still listed as "deleting"
// when pogi runs no containers (with Docker the container's own shutdown takes that time).
const deleteWindow = 2 * time.Second

type ghostRec struct {
	until time.Time
	view  any
}

// ghost remembers the "deleting" view of a resource that was just deleted; lock held.
func (s *Service) ghost(c *core.Ctx, kind, id string, view any) {
	if s.box.Available() || c.Internal { // CloudFormation and other services expect a deleted resource to be gone at once
		return
	}
	if s.ghosts == nil {
		s.ghosts = map[string]ghostRec{}
	}
	s.ghosts[kind+"/"+key(c, strings.ToLower(id))] = ghostRec{time.Now().Add(deleteWindow), view}
}

// ghostOf gives the "deleting" view of a resource deleted a moment ago, or nil; lock held.
func ghostOf[T any](s *Service, c *core.Ctx, kind, id string) *T {
	k := kind + "/" + key(c, strings.ToLower(id))
	g, ok := s.ghosts[k]
	if ok && time.Now().After(g.until) {
		delete(s.ghosts, k)
		return nil
	}
	v, _ := g.view.(*T)
	return v
}

// ghostsOf lists the "deleting" views of one kind in the caller's account and region; lock held.
func ghostsOf[T any](s *Service, c *core.Ctx, kind string) (out []*T) {
	for k, g := range s.ghosts {
		if strings.HasPrefix(k, kind+"/"+c.Account+"/"+c.Region+"/") {
			if time.Now().After(g.until) {
				delete(s.ghosts, k)
			} else if v, ok := g.view.(*T); ok {
				out = append(out, v)
			}
		}
	}
	return out
}
