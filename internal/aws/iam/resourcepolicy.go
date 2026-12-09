package iam

import (
	"slices"
	"strings"

	"github.com/nrndev/pogi/internal/core"
)

// Resource-based policies. AWS folds the policy of the resource into the caller's own rights:
//   - in the resource's account, an Allow that names the caller (or "*") is enough, and an Allow that
//     names only the account hands the decision to the caller's identity policies;
//   - from another account both sides must allow: the resource policy names the caller or its account,
//     and the caller's own policies allow it too (an account's root needs no identity Allow);
//   - an explicit Deny in either wins;
//   - a KMS key policy and a role's trust policy are stricter: they must allow even in their own account.

// policySource is a service that keeps resource policies: the policy of the resource with an ARN.
type policySource interface {
	ResourcePolicy(arn string) (doc string, exists bool)
}

// resourcePolicy is the policy found for a resource.
type resourcePolicy struct {
	doc, owner string // the document and the account that owns the resource
	label      string // "the queue policy of `orders`", for reasons
	mustAllow  bool   // the policy has to allow, whatever the identity policies say
}

// resources say what a policy of each service is called.
var policyNames = map[string]string{"sqs": "the queue policy of", "sns": "the topic policy of", "kms": "the key policy of",
	"lambda": "the function policy of", "secretsmanager": "the resource policy of secret", "dynamodb": "the resource policy of table"}

// resourcePolicyOf finds the policy of the resource an access names. ok is false when the resource has
// no policy kind here, or does not exist (the service answers that itself).
func (s *Service) resourcePolicyOf(hub *core.Hub, a access) (rp resourcePolicy, ok bool) {
	svc, _, account, res, parsed := core.ParseARN(a.resource)
	action := strings.ToLower(a.action)
	if !parsed {
		return rp, false
	}
	name := "`" + res[strings.LastIndexAny(res, "/:")+1:] + "`"
	switch svc {
	case "s3":
		bucket, _, _ := strings.Cut(res, "/")
		bp, isS3 := hub.Service("s3").(bucketPolicies)
		if bucket == "" || !isS3 || !strings.HasPrefix(action, "s3:") {
			return rp, false
		}
		doc, owner, found := bp.BucketPolicy(bucket)
		return resourcePolicy{doc: doc, owner: owner, label: "the bucket policy of `" + bucket + "`"}, found
	case "sqs", "sns", "kms", "lambda", "secretsmanager", "dynamodb":
		src, isSrc := hub.Service(svc).(policySource)
		if !isSrc || !strings.HasPrefix(action, svc+":") {
			return rp, false
		}
		doc, found := src.ResourcePolicy(a.resource)
		return resourcePolicy{doc, account, policyNames[svc] + " " + name, svc == "kms"}, found
	case "iam":
		role, isRole := strings.CutPrefix(res, "role/")
		if !isRole || !(strings.HasPrefix(action, "sts:assumerole") || action == "sts:tagsession" || action == "sts:setsourceidentity") {
			return rp, false
		}
		role = role[strings.LastIndex(role, "/")+1:]
		doc, _, found := s.RoleTrust(account, role)
		return resourcePolicy{doc, account, "the trust policy of role `" + role + "`", true}, found
	}
	return rp, false
}

// withResourcePolicy folds the resource's policy into the identity decision, as AWS does (see above).
func (s *Service) withResourcePolicy(who actor, a access, decision, reason, by string) (string, string, string) {
	rp, ok := s.resourcePolicyOf(who.hub, a)
	if !ok {
		return decision, reason, by
	}
	keys := a.keys
	if strings.HasPrefix(a.resource, "arn:") && strings.Contains(a.resource, ":sns:") {
		keys = map[string]string{"aws:sourceowner": who.account} // what SNS's default topic policy tests
		for k, v := range a.keys {
			keys[k] = v
		}
	}
	cross := rp.owner != who.account
	var direct, viaAccount bool
	var directBy string
	for i, st := range statements(rp.doc) {
		d, v := policyPrincipal(st["Principal"], who, keys)
		deny := st["Effect"] == "Deny"
		if !(d || v) || !applies(st, a.action, a.resource, keys, deny) {
			continue
		}
		if deny {
			return "explicitDeny", "with an explicit deny in a resource-based policy", statementName(st, i) + " of " + rp.label
		}
		if (d || v) && !direct && !viaAccount {
			directBy = statementName(st, i) + " of " + rp.label
		}
		direct, viaAccount = direct || d, viaAccount || v
	}
	kind := "resource-based policy" // a key or trust policy goes by its own name
	if rp.mustAllow {
		kind = strings.SplitN(strings.TrimPrefix(rp.label, "the "), " of ", 2)[0]
	}
	switch {
	case !direct && !viaAccount && (cross || rp.mustAllow) && decision == "allowed":
		// from another account, or for a key or a role, the policy must allow
		return "implicitDeny", "no " + kind + " allows the " + a.action + " action", ""
	case direct && !cross && decision != "explicitDeny":
		return "allowed", "", directBy
	}
	return decision, reason, by
}

// policyPrincipal tells how a statement's Principal covers the caller: direct (it names
// the caller, its role or "*") or viaAccount (it names the caller's account).
func policyPrincipal(p any, who actor, keys map[string]string) (direct, viaAccount bool) {
	if m, ok := p.(map[string]any); ok {
		p = m["AWS"]
	}
	for _, x := range asStrings(p) {
		switch x {
		case "*", who.principal, keys["aws:principalarn"]:
			direct = true
		case who.account, core.GlobalARN("iam", who.region, who.account, "root"):
			viaAccount = true
		}
	}
	return
}

// SessionPolicies checks the session policies of an AssumeRole or GetFederationToken call and returns
// their documents: the inline policy and the default version of each managed policy. STS keeps them with the
// credentials. A malformed or unknown one refuses the call.
func (s *Service) SessionPolicies(inline string, arns []string) ([]string, error) {
	var docs []string
	if inline != "" {
		if err := checkDoc(inline, false, true); err != nil {
			return nil, err
		}
		docs = append(docs, inline)
	}
	if len(arns) > 10 {
		return nil, core.Errorf(400, "ValidationError", "A session can have at most 10 managed policies (PolicyArns).")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, arn := range arns {
		p, err := s.policy(arn)
		if err != nil {
			return nil, core.Errorf(400, "InvalidParameterValue", "Policy %s does not exist or is not attachable.", arn)
		}
		docs = append(docs, p.document())
	}
	return docs, nil
}

// CheckFederated decides AssumeRoleWithWebIdentity and AssumeRoleWithSAML, which carry no AWS signature, against
// the role's trust policy. providers are the names the caller's identity provider goes by (an issuer such as
// token.actions.githubusercontent.com, or a SAML provider ARN); keys are the condition keys its claims give.
// Strict mode refuses; soft mode only marks the request in the log as one strict would refuse.
func (s *Service) CheckFederated(c *core.Ctx, roleArn string, providers []string, keys map[string]string) *core.Error {
	_, _, account, res, _ := core.ParseARN(roleArn)
	c.SetIAMScope(account) // the request names no account: the role's decides
	if mode := c.IAMMode(); mode != "soft" && mode != "strict" {
		return nil
	}
	role := res[strings.LastIndex(res, "/")+1:]
	trust, _, _ := s.RoleTrust(account, role)
	action := actionOf(c.Service, c.Op)
	label := "the trust policy of role `" + role + "`"
	k := principalKeys(c.Hub, c.Region, "", account, "")
	for key, v := range keys {
		k[key] = v
	}
	decision, reason := "implicitDeny", "no trust policy allows the "+action+" action"
	for i, st := range statements(trust) {
		p, _ := st["Principal"].(map[string]any)
		named := false
		for _, x := range asStrings(p["Federated"]) {
			named = named || x == "*" || slices.ContainsFunc(providers, func(pr string) bool {
				return x == pr || strings.HasSuffix(x, ":oidc-provider/"+pr)
			})
		}
		if !named || !applies(st, action, roleArn, k, st["Effect"] == "Deny") {
			continue
		}
		if st["Effect"] == "Deny" {
			decision, reason = "explicitDeny", "with an explicit deny in "+statementName(st, i)+" of "+label
			break
		}
		decision, reason = "allowed", ""
	}
	if decision == "allowed" {
		c.IAM = "allow " + action
		return nil
	}
	c.IAM = "deny " + action + ": " + reason
	if c.IAMMode() != "strict" {
		return nil
	}
	return denied(c, action, roleArn, reason)
}
