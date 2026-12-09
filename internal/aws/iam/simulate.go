package iam

import (
	"encoding/json"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/nrndev/pogi/internal/core"
)

type simContext struct {
	ContextKeyName   string
	ContextKeyType   string // checked by the generic model rules
	ContextKeyValues []string
}

type simInput struct {
	PolicySourceArn                    string
	PolicyInputList                    []string
	PermissionsBoundaryPolicyInputList []string
	ActionNames, ResourceArns          []string
	ResourcePolicy                     string
	ContextEntries                     []simContext
	MaxItems                           *int
	Marker                             string
}

type linePos struct{ Line, Column int }

type matchedStatement struct {
	SourcePolicyId, SourcePolicyType string
	StartPosition, EndPosition       linePos
}

type resourceResult struct {
	EvalResourceName, EvalResourceDecision string
	MatchedStatements                      []matchedStatement
	MissingContextValues                   []string
}

type evalResult struct {
	EvalActionName, EvalResourceName, EvalDecision string
	MatchedStatements                              core.Listed[matchedStatement]
	MissingContextValues                           core.Listed[string]
	OrganizationsDecisionDetail                    *struct{ AllowedByOrganizations bool }
	PermissionsBoundaryDecisionDetail              *struct{ AllowedByPermissionsBoundary bool }
	EvalDecisionDetails                            *core.Listed[string]
	ResourceSpecificResults                        *core.Listed[resourceResult]
}

// entityDocs checks that arn names a user, role or group of the account and gives its policy documents.
func (s *Service) entityDocs(c *core.Ctx, arn string) ([]namedDoc, error) {
	_, _, account, res, ok := core.ParseARN(arn)
	kind, rest, _ := strings.Cut(res, "/")
	if !ok || (kind != "user" && kind != "role" && kind != "group") || rest == "" {
		return nil, core.Errorf(400, "InvalidInput", "Invalid ARN provided in the request: %s", arn)
	}
	name := rest[strings.LastIndex(rest, "/")+1:]
	s.mu.Lock()
	a := s.st.Accounts[account]
	var found bool
	if a != nil {
		switch kind {
		case "user":
			found = a.Users[lower(name)] != nil
		case "role":
			found = a.Roles[lower(name)] != nil
		case "group":
			found = a.Groups[lower(name)] != nil
		}
	}
	s.mu.Unlock()
	if !found {
		return nil, core.Errorf(404, "NoSuchEntity", "Unable to retrieve specified IAM entity.")
	}
	return s.namedPoliciesFor(arn), nil
}

// simulate serves SimulatePrincipalPolicy and SimulateCustomPolicy with the same evaluator that enforcement uses.
func (s *Service) simulate(c *core.Ctx, in *simInput) (any, error) {
	if len(in.ActionNames) == 0 {
		return nil, core.Errorf(400, "ValidationError", "1 validation error detected: Value null at 'actionNames' failed to satisfy constraint: Member must not be null")
	}
	principal := c.Op == "SimulatePrincipalPolicy"
	var docs []namedDoc
	keys := map[string]string{}
	if principal {
		var err error
		if docs, err = s.entityDocs(c, in.PolicySourceArn); err != nil {
			return nil, err
		}
		keys["aws:principalarn"] = in.PolicySourceArn
	}
	for i, d := range in.PolicyInputList {
		if !json.Valid([]byte(d)) {
			return nil, core.Errorf(400, "InvalidInput", "Policy input list item %d has invalid content", i+1)
		}
		docs = append(docs, namedDoc{name: "a policy", body: d, id: "PolicyInputList." + strconv.Itoa(i+1), typ: "IAM Policy"})
	}
	for _, a := range in.ActionNames {
		if a != "*" && !strings.Contains(a, ":") {
			return nil, core.Errorf(400, "InvalidInput", "The action is invalid since it is missing names")
		}
	}
	for _, e := range in.ContextEntries {
		if len(e.ContextKeyValues) > 0 {
			keys[strings.ToLower(e.ContextKeyName)] = e.ContextKeyValues[0]
		}
	}
	for _, r := range in.ResourceArns {
		if _, _, _, _, ok := core.ParseARN(r); !ok && r != "*" {
			return nil, core.Errorf(400, "InvalidInput", "ResourceNames are not in a valid ARN format: %s.", r)
		}
	}
	if in.ResourcePolicy != "" {
		if !json.Valid([]byte(in.ResourcePolicy)) {
			return nil, core.Errorf(400, "InvalidInput", "Invalid Resource Policy.")
		}
		if len(in.ResourceArns) == 0 {
			return nil, core.Errorf(400, "InvalidInput", "Invalid Entity Arn: * does not clearly define entity type and name.")
		}
	}
	start := 0
	if in.Marker != "" {
		var err error
		if start, err = strconv.Atoi(strings.TrimPrefix(in.Marker, "PS:")); err != nil || start < 0 {
			return nil, core.Errorf(400, "ValidationError", "Invalid Marker.")
		}
	}
	n := 100
	if in.MaxItems != nil {
		if err := rangeError("maxItems", *in.MaxItems, 1, 1000); err != nil {
			return nil, err
		}
		n = *in.MaxItems
	}
	var boundary []namedDoc
	if principal {
		if b, ok := s.boundaryFor(in.PolicySourceArn); ok {
			boundary = []namedDoc{{name: "the permissions boundary", body: b}}
		}
	}
	if len(in.PermissionsBoundaryPolicyInputList) > 0 { // a boundary in the call replaces the principal's own
		boundary = nil
		for i, d := range in.PermissionsBoundaryPolicyInputList {
			if !json.Valid([]byte(d)) {
				return nil, core.Errorf(400, "InvalidInput", "Permissions boundary policy input list item %d has invalid content", i+1)
			}
			boundary = append(boundary, namedDoc{name: "the permissions boundary", body: d})
		}
	}
	hasBoundary := len(boundary) > 0
	var rpDoc []namedDoc
	if in.ResourcePolicy != "" {
		rpDoc = []namedDoc{{body: in.ResourcePolicy}}
	}
	withResources := len(in.ResourceArns) > 0
	resources := in.ResourceArns
	var all []evalResult
	for _, action := range in.ActionNames {
		rs := resources
		if len(rs) == 0 {
			rs = []string{defaultSimResource(c, action)}
		}
		for _, r := range rs {
			decision, _, _, at := decideWhere(docs, action, r, keys)
			var pb *struct{ AllowedByPermissionsBoundary bool }
			if hasBoundary {
				d, _, _ := decide(boundary, action, r, keys)
				pb = &struct{ AllowedByPermissionsBoundary bool }{d == "allowed"}
				if decision == "allowed" && d != "allowed" {
					decision, at = "implicitDeny", nil
				}
			}
			if in.ResourcePolicy != "" && decision != "explicitDeny" {
				if d, rat := simResourcePolicy(in.ResourcePolicy, in.PolicySourceArn, action, r, keys); d == "explicitDeny" || (d == "allowed" && decision != "allowed") {
					decision, at = d, rat
				}
			}
			missing := missingKeys(append(docs, rpDoc...), action, r, keys)
			res := evalResult{EvalActionName: action, EvalResourceName: r, EvalDecision: decision, MissingContextValues: core.Listed[string](missing)}
			if missing == nil {
				res.MissingContextValues = core.Listed[string]{}
			}
			if at != nil {
				res.MatchedStatements = core.Listed[matchedStatement]{at.out()}
			} else {
				res.MatchedStatements = core.Listed[matchedStatement]{}
			}
			res.PermissionsBoundaryDecisionDetail = pb
			if principal {
				res.OrganizationsDecisionDetail = &struct{ AllowedByOrganizations bool }{true}
			}
			if withResources {
				res.EvalDecisionDetails = &core.Listed[string]{}
				rr := resourceResult{EvalResourceName: r, EvalResourceDecision: decision, MissingContextValues: missing}
				if at != nil {
					rr.MatchedStatements = []matchedStatement{at.out()}
				}
				res.ResourceSpecificResults = &core.Listed[resourceResult]{rr}
			}
			all = append(all, res)
		}
	}
	if start > len(all) {
		start = len(all)
	}
	end := min(start+n, len(all))
	out := map[string]any{"EvaluationResults": core.Listed[evalResult](all[start:end]), "IsTruncated": end < len(all)}
	if end < len(all) {
		out["Marker"] = "PS:" + strconv.Itoa(end)
	}
	return out, nil
}

// defaultSimResource is the resource AWS evaluates when the caller gives none: "*", except that the
// IAM list calls on users and roles name their collection.
func defaultSimResource(c *core.Ctx, action string) string {
	switch strings.ToLower(action) {
	case "iam:listusers":
		return "arn:aws:iam::" + c.Account + ":user/"
	case "iam:listroles":
		return "arn:aws:iam::" + c.Account + ":role/"
	}
	return "*"
}

// simResourcePolicy applies the statements of a resource policy that name the principal.
func simResourcePolicy(doc, principal, action, resource string, keys map[string]string) (string, *match) {
	d := namedDoc{name: "the resource policy", body: doc, id: "ResourcePolicy", typ: "Resource Policy"}
	var at *match
	for i, st := range statements(doc) {
		if !principalMatches(st["Principal"], principal) || !applies(st, action, resource, keys, st["Effect"] == "Deny") {
			continue
		}
		if st["Effect"] == "Deny" {
			return "explicitDeny", &match{d, i}
		}
		if at == nil && st["Effect"] == "Allow" {
			at = &match{d, i}
		}
	}
	if at != nil {
		return "allowed", at
	}
	return "implicitDeny", nil
}

// out is the statement's place in its document as AWS reports it: columns on line 1, counted from 1.
func (m *match) out() matchedStatement {
	start, end := statementSpan(m.doc.body, m.idx)
	return matchedStatement{SourcePolicyId: m.doc.id, SourcePolicyType: m.doc.typ, StartPosition: linePos{1, start}, EndPosition: linePos{1, end}}
}

// statementSpan finds statement idx in the document text: its first column and the column after its last.
// (Each span after the first starts at the comma before it, as AWS reports.)
func statementSpan(doc string, idx int) (int, int) {
	var d struct{ Statement json.RawMessage }
	if json.Unmarshal([]byte(doc), &d) != nil {
		u, err := url.QueryUnescape(doc)
		if err != nil || json.Unmarshal([]byte(u), &d) != nil {
			return 1, 1
		}
		doc = u
	}
	raws := []json.RawMessage{d.Statement}
	if len(d.Statement) > 0 && d.Statement[0] == '[' {
		_ = json.Unmarshal(d.Statement, &raws)
	}
	cursor := strings.Index(doc, "Statement")
	for i, r := range raws {
		at := strings.Index(doc[max(cursor, 0):], string(r))
		if at < 0 {
			return 1, 1
		}
		at += max(cursor, 0)
		if i == idx {
			if i > 0 { // after the first, a statement's span starts at the comma that follows the one before
				return cursor + 1, at + 1 + len(r)
			}
			return at + 1, at + 1 + len(r)
		}
		cursor = at + len(r)
	}
	return 1, 1
}

// contextKeys answers GetContextKeysForPrincipalPolicy and GetContextKeysForCustomPolicy:
// the condition keys the policies mention.
func (s *Service) contextKeys(c *core.Ctx, in *struct {
	PolicySourceArn string
	PolicyInputList []string
}) (any, error) {
	var bodies []string
	if c.Op == "GetContextKeysForPrincipalPolicy" {
		docs, err := s.entityDocs(c, in.PolicySourceArn)
		if err != nil {
			return nil, err
		}
		for _, d := range docs {
			bodies = append(bodies, d.body)
		}
	}
	bodies = append(bodies, in.PolicyInputList...)
	seen := map[string]bool{}
	names := core.Listed[string]{}
	for _, b := range bodies {
		for _, st := range statements(b) {
			cond, _ := st["Condition"].(map[string]any)
			for _, block := range cond {
				m, _ := block.(map[string]any)
				for k := range m {
					if !seen[strings.ToLower(k)] {
						seen[strings.ToLower(k)] = true
						names = append(names, k)
					}
				}
			}
		}
	}
	slices.Sort(names)
	return map[string]any{"ContextKeyNames": names}, nil
}

// missingKeys lists the condition keys that statements for this action and resource use but the caller gave no value for.
func missingKeys(docs []namedDoc, action, resource string, keys map[string]string) []string {
	var out []string
	for _, d := range docs {
		for _, st := range statements(d.body) {
			cond, _ := st["Condition"].(map[string]any)
			noCond := map[string]any{}
			for k, v := range st {
				if k != "Condition" {
					noCond[k] = v
				}
			}
			if len(cond) == 0 || !applies(noCond, action, resource, keys, st["Effect"] == "Deny") {
				continue
			}
			for _, block := range cond {
				m, _ := block.(map[string]any)
				for k := range m {
					// aws: keys are global ones that a real request always carries, so they are never missing
					if _, ok := keys[strings.ToLower(k)]; !ok && !strings.HasPrefix(strings.ToLower(k), "aws:") && !slices.Contains(out, k) {
						out = append(out, k)
					}
				}
			}
		}
	}
	slices.Sort(out)
	return out
}
