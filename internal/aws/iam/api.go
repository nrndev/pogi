package iam

import (
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// What the admin API (/_pogi/api/iam) reads from this service: who exists, and what each holds.

// Identity is one IAM user, role or group.
type Identity struct {
	Account, Kind, Name, ARN string
	Created                  time.Time
}

// Identities are every user, role and group of every account, sorted by account, kind and name.
func (s *Service) Identities() []Identity {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Identity
	for _, id := range core.SortedKeys(s.st.Accounts) {
		a := s.st.Accounts[id]
		for _, k := range core.SortedKeys(a.Groups) {
			out = append(out, Identity{id, "group", a.Groups[k].GroupName, a.Groups[k].Arn, time.Time(a.Groups[k].CreateDate)})
		}
		for _, k := range core.SortedKeys(a.Roles) {
			out = append(out, Identity{id, "role", a.Roles[k].RoleName, a.Roles[k].Arn, time.Time(a.Roles[k].CreateDate)})
		}
		for _, k := range core.SortedKeys(a.Users) {
			out = append(out, Identity{id, "user", a.Users[k].UserName, a.Users[k].Arn, time.Time(a.Users[k].CreateDate)})
		}
	}
	return out
}

// Grant is one policy an identity holds. Kind is managed, inline or boundary; Via names the group a user
// has it through ("" when its own).
type Grant struct {
	Kind, Name, Via string
	Arn             string `json:",omitempty"` // of a managed policy or boundary
}

// Access lists the policies of a user, role or group ARN: attached and inline, those of a user's groups,
// and the permissions boundary. ok is false when the ARN names none.
func (s *Service) Access(arn string) (out []Grant, ok bool) {
	_, _, account, res, valid := core.ParseARN(arn)
	kind, rest, _ := strings.Cut(res, "/")
	name := rest[strings.LastIndex(rest, "/")+1:]
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.st.Accounts[account]
	if !valid || a == nil {
		return nil, false
	}
	add := func(h *perms, via string) {
		for _, n := range core.SortedKeys(h.Inline) {
			out = append(out, Grant{Kind: "inline", Name: n, Via: via})
		}
		for _, p := range h.Attached {
			out = append(out, Grant{Kind: "managed", Name: lastSegment(p), Via: via, Arn: p})
		}
	}
	var b *Boundary
	switch kind {
	case "user":
		u := a.Users[lower(name)]
		if u == nil {
			return nil, false
		}
		add(&u.perms, "")
		for _, g := range u.Groups {
			if g := a.Groups[lower(g)]; g != nil {
				add(&g.perms, g.GroupName)
			}
		}
		b = u.PermissionsBoundary
	case "role":
		r := a.Roles[lower(name)]
		if r == nil {
			return nil, false
		}
		add(&r.perms, "")
		b = r.PermissionsBoundary
	case "group":
		g := a.Groups[lower(name)]
		if g == nil {
			return nil, false
		}
		add(&g.perms, "")
	default:
		return nil, false
	}
	if b != nil {
		out = append(out, Grant{Kind: "boundary", Name: lastSegment(b.PermissionsBoundaryArn), Arn: b.PermissionsBoundaryArn})
	}
	return out, true
}
