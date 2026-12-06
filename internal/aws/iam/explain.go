package iam

import (
	"cmp"
	"strings"

	"github.com/nrndev/pogi/internal/core"
)

// Query is one question for Explain.
type Query struct {
	Principal string            // a user, assumed-role or federated-user ARN, or an account's root ARN
	Action    string            // such as sqs:SendMessage
	Resource  string            // an ARN; "" when it does not matter
	Keys      map[string]string // condition keys, any case; they add to the ones the principal gives
	Session   []string          // session policy documents of the principal's session, if any
}

// Decision is the answer to a Query.
type Decision struct {
	Decision string // allowed, explicitDeny or implicitDeny
	Reason   string // the reason strict mode gives in its AccessDenied message
	// By names the statement and the policy that decided, in plain words: "statement `AllowB` of the queue
	// policy of `orders`", "statement #1 of the trust policy of role `deploy`". It is empty when no statement
	// decided (an implicit deny, or root's right to everything).
	By string
}

// Explain answers what strict mode would say to a principal doing an action on a resource, and which
// statement decided. It is the evaluator that enforcement uses (decideAs), not a copy: identity policies within
// the permissions boundary, session policies, the resource's policy, cross-account rules and SCPs.
// A principal in an account pogi does not know has no policies, so it is implicitly denied.
func (s *Service) Explain(hub *core.Hub, q Query) Decision {
	_, _, account, _, _ := core.ParseARN(q.Principal)
	who := actor{hub: hub, principal: q.Principal, account: account, region: hub.Cfg.Region,
		root: strings.HasSuffix(q.Principal, ":root"), session: q.Session}
	keys := principalKeys(hub, who.region, q.Principal, account, "")
	for k, v := range q.Keys {
		keys[strings.ToLower(k)] = v
	}
	d, r, by := s.decideAs(who, access{q.Action, q.Resource, keys})
	return Decision{d, cmp.Or(r, "the request is allowed"), by}
}
