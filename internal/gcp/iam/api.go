package iam

import (
	"slices"

	"github.com/nrndev/pogi/internal/core"
)

// What the admin API (/_pogi/api/iam) reads from this service: who exists, and what each holds.

// Identity is a service account or a user. A user belongs to no project (Project is "").
type Identity struct{ Project, Kind, Member, Name string }

// Identities are the service accounts, then the users of the directory.
func (s *Service) Identities() []Identity {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Identity
	for _, e := range core.SortedKeys(s.st.Accounts) {
		a := s.st.Accounts[e]
		out = append(out, Identity{a.Project, "serviceAccount", "serviceAccount:" + a.Email, a.Email})
	}
	for _, u := range s.st.Users {
		out = append(out, Identity{"", "user", "user:" + u, u})
	}
	return out
}

// Held is a role binding that names a member.
type Held struct {
	Role, Resource, Condition string
}

// Access are the bindings of a project's policy that name the member. Bindings on single resources
// (a topic, a bucket) are not listed: the simulation reads them, this list does not.
func (s *Service) Access(member, project string) []Held {
	var out []Held
	for _, pa := range s.policiesFor("", "", project) {
		for _, b := range pa.policy.Bindings {
			if slices.Contains(b.Members, member) {
				out = append(out, Held{b.Role, pa.resource, b.GetCondition().GetExpression()})
			}
		}
	}
	return out
}
