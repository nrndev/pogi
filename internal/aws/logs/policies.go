package logs

import (
	"bytes"
	"encoding/json"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// Policy is a stored policy document: a resource policy, an account policy or a destination's access policy.
type Policy struct {
	Name     string `json:"name"`
	Type     string `json:"type,omitempty"` // account policy type
	Scope    string `json:"scope,omitempty"`
	Arn      string `json:"arn,omitempty"` // a resource policy's resource
	Doc      string `json:"doc"`
	Revision int    `json:"revision,omitempty"`
	Updated  int64  `json:"updated"`
	Selector string `json:"selector,omitempty"`
}

// Dest is a destination: a Kinesis stream or Firehose that other accounts can subscribe to.
type Dest struct {
	Name    string `json:"name"`
	Target  string `json:"target"`
	Role    string `json:"role"`
	Policy  string `json:"policy,omitempty"`
	Created int64  `json:"created"`
}

var jsonWord = regexp.MustCompile(`^[A-Za-z]+`)

// badJSON words a policy that is not JSON the way AWS's parser does.
func badJSON(doc string) error {
	if json.Valid([]byte(doc)) {
		return nil
	}
	tok := jsonWord.FindString(strings.TrimSpace(doc))
	if tok == "" {
		return invalidParam("Invalid policy JSON: could not parse the policy document.")
	}
	return invalidParam("Invalid policy JSON: Unrecognized token '%s': was expecting (JSON String, Number, Array, Object or token 'null', 'true' or 'false')\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 1]", tok)
}

func accessPolicyErr() error {
	return invalidParam("Error occurred while parsing accessPolicy. Please check if the accessPolicy has been constructed correctly using IAM grammar.")
}

// ---- resource policies ----

func (p *Policy) resourceOut() map[string]any {
	o := map[string]any{"policyDocument": p.Doc, "lastUpdatedTime": p.Updated, "policyScope": p.Scope}
	if p.Scope == "RESOURCE" {
		o["resourceArn"], o["revisionId"] = p.Arn, strconv.Itoa(p.Revision)
	} else {
		o["policyName"] = p.Name
	}
	return o
}

func (s *Service) putResourcePolicy(c *core.Ctx, in *struct {
	PolicyName, PolicyDocument, ResourceArn, ExpectedRevisionId string
}) (any, error) {
	if !json.Valid([]byte(in.PolicyDocument)) {
		return nil, accessPolicyErr()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.acct(c)
	p := &Policy{Name: in.PolicyName, Doc: in.PolicyDocument, Scope: "ACCOUNT", Revision: 1, Updated: time.Now().UnixMilli()}
	key := "name/" + in.PolicyName
	if in.ResourceArn != "" {
		var b bytes.Buffer
		if json.Compact(&b, []byte(in.PolicyDocument)) == nil {
			p.Doc = b.String() // AWS stores a resource policy in compact form
		}
		p.Scope, p.Arn, key = "RESOURCE", in.ResourceArn, "arn/"+in.ResourceArn
	} else if in.PolicyName == "" {
		p.Name, key = "CWLogs-Policy", "name/CWLogs-Policy"
	}
	if old := a.ResPolicies[key]; old != nil {
		p.Revision = old.Revision + 1
	}
	a.ResPolicies[key] = p
	return map[string]any{"resourcePolicy": p.resourceOut(), "revisionId": strconv.Itoa(p.Revision)}, nil
}

func (s *Service) describeResourcePolicies(c *core.Ctx, in *struct {
	PolicyScope, ResourceArn, NextToken string
	Limit                               int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	scope := in.PolicyScope
	if scope == "" {
		scope = "ACCOUNT"
	}
	all := []map[string]any{}
	for _, k := range core.SortedKeys(s.acct(c).ResPolicies) {
		if p := s.acct(c).ResPolicies[k]; p.Scope == scope && (in.ResourceArn == "" || p.Arn == in.ResourceArn) {
			all = append(all, p.resourceOut())
		}
	}
	start, end, next, err := page(len(all), in.NextToken, in.Limit, 50)
	if err != nil {
		return nil, err
	}
	res := map[string]any{"resourcePolicies": all[start:end]}
	if next != "" {
		res["nextToken"] = next
	}
	return res, nil
}

func (s *Service) deleteResourcePolicy(c *core.Ctx, in *struct{ PolicyName, ResourceArn, ExpectedRevisionId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.acct(c)
	key := "name/" + in.PolicyName
	if in.ResourceArn != "" {
		key = "arn/" + in.ResourceArn
	}
	p := a.ResPolicies[key]
	switch {
	case p == nil && in.ResourceArn != "":
		return nil, core.Errorf(400, "ResourceNotFoundException", "No policy found for ResourceArn")
	case p == nil:
		return nil, core.Errorf(400, "ResourceNotFoundException", "Policy with name [%s] does not exist.", in.PolicyName)
	}
	// A revision id only guards a policy of one resource.
	if in.ExpectedRevisionId != "" && p.Scope == "RESOURCE" && in.ExpectedRevisionId != strconv.Itoa(p.Revision) {
		return nil, core.Errorf(400, "OperationAbortedException", "A conflicting operation is currently in progress against this resource. Please try again.")
	}
	delete(a.ResPolicies, key)
	return nil, nil
}

// ---- account policies ----

func (s *Service) putAccountPolicy(c *core.Ctx, in *struct {
	PolicyName, PolicyDocument, PolicyType, Scope, SelectionCriteria string
}) (any, error) {
	if err := badJSON(in.PolicyDocument); err != nil {
		return nil, err
	}
	if in.PolicyType == "METRIC_EXTRACTION_POLICY" {
		// AWS extracts metrics from embedded-metric-format events by itself; this policy can only turn that off.
		var doc struct{ EmbeddedMetricFormat struct{ Status string } }
		if json.Unmarshal([]byte(in.PolicyDocument), &doc) != nil || doc.EmbeddedMetricFormat.Status != "Disabled" {
			return nil, invalidParam("Invalid json policy document")
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p := &Policy{Name: in.PolicyName, Type: in.PolicyType, Scope: cmpOr(in.Scope, "ALL"), Doc: in.PolicyDocument, Updated: time.Now().UnixMilli(), Selector: in.SelectionCriteria}
	s.acct(c).AcctPolicies[in.PolicyType+"/"+in.PolicyName] = p
	return map[string]any{"accountPolicy": p.accountOut(c)}, nil
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func (p *Policy) accountOut(c *core.Ctx) map[string]any {
	o := map[string]any{"policyName": p.Name, "policyType": p.Type, "policyDocument": p.Doc, "lastUpdatedTime": p.Updated, "scope": p.Scope, "accountId": c.Account}
	if p.Selector != "" {
		o["selectionCriteria"] = p.Selector
	}
	return o
}

func (s *Service) describeAccountPolicies(c *core.Ctx, in *struct{ PolicyType, PolicyName, NextToken string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	all := []map[string]any{}
	for _, k := range core.SortedKeys(s.acct(c).AcctPolicies) {
		if p := s.acct(c).AcctPolicies[k]; p.Type == in.PolicyType && (in.PolicyName == "" || p.Name == in.PolicyName) {
			all = append(all, p.accountOut(c))
		}
	}
	return map[string]any{"accountPolicies": all}, nil
}

func (s *Service) deleteAccountPolicy(c *core.Ctx, in *struct{ PolicyName, PolicyType string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.acct(c)
	if a.AcctPolicies[in.PolicyType+"/"+in.PolicyName] == nil {
		return nil, core.Errorf(400, "ResourceNotFoundException", "Specified resource does not exists!")
	}
	delete(a.AcctPolicies, in.PolicyType+"/"+in.PolicyName)
	return nil, nil
}

// ---- data protection and index policies of a log group ----

func (s *Service) putDataProtectionPolicy(c *core.Ctx, in *struct{ LogGroupIdentifier, PolicyDocument string }) (any, error) {
	if err := badJSON(in.PolicyDocument); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	g, err := s.group(c, "", in.LogGroupIdentifier)
	if err != nil {
		return nil, err
	}
	g.DataProtection, g.DataProtectionAt = in.PolicyDocument, time.Now().UnixMilli()
	return map[string]any{"logGroupIdentifier": g.Name, "policyDocument": in.PolicyDocument, "lastUpdatedTime": g.DataProtectionAt}, nil
}

func (s *Service) getDataProtectionPolicy(c *core.Ctx, in *struct{ LogGroupIdentifier string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g, err := s.group(c, "", in.LogGroupIdentifier)
	if err != nil {
		return nil, core.Errorf(400, "ResourceNotFoundException", "Log group '%s' for owner '%s' cannot be found", in.LogGroupIdentifier, c.Account)
	}
	if g.DataProtection == "" {
		return map[string]any{}, nil
	}
	return map[string]any{"logGroupIdentifier": g.Name, "policyDocument": g.DataProtection, "lastUpdatedTime": g.DataProtectionAt}, nil
}

func (s *Service) deleteDataProtectionPolicy(c *core.Ctx, in *struct{ LogGroupIdentifier string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g, err := s.group(c, "", in.LogGroupIdentifier)
	if err != nil {
		return nil, core.Errorf(400, "ResourceNotFoundException", "Log group '%s' for owner '%s' cannot be found", in.LogGroupIdentifier, c.Account)
	}
	if g.DataProtection == "" {
		return nil, core.Errorf(400, "ResourceNotFoundException", "In DeleteDataProtectionPolicyInternalImpl request, there is no related DataProtectionPolicy with policyKey %s:%s.", c.Account, g.Name)
	}
	g.DataProtection = ""
	return nil, nil
}

// indexGroup finds the log group of an index policy call.
func (s *Service) indexGroup(c *core.Ctx, ident string) (*Group, error) {
	switch {
	case ident == "":
		return nil, validation("LogGroup cannot be empty.")
	case len(ident) > 512:
		return nil, invalidParam("Invalid LogGroup or LogStream, both must have length less than or equal to 512.")
	}
	g, err := s.group(c, "", ident)
	if err != nil {
		return nil, core.Errorf(400, "ResourceNotFoundException", "Log group cannot be found.")
	}
	return g, nil
}

func (s *Service) putIndexPolicy(c *core.Ctx, in *struct{ LogGroupIdentifier, PolicyDocument string }) (any, error) {
	var doc struct{ Fields []string }
	if json.Unmarshal([]byte(in.PolicyDocument), &doc) != nil {
		return nil, invalidParam("Policy document contains invalid JSON format.")
	}
	if len(doc.Fields) == 0 {
		return nil, invalidParam("Policy document should contain at least 1 field.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	g, err := s.indexGroup(c, in.LogGroupIdentifier)
	if err != nil {
		return nil, err
	}
	g.IndexPolicy, g.IndexPolicyAt = in.PolicyDocument, time.Now().UnixMilli()
	return map[string]any{"indexPolicy": g.indexOut(c)}, nil
}

func (g *Group) indexOut(c *core.Ctx) map[string]any {
	return map[string]any{"logGroupIdentifier": g.arn(), "lastUpdateTime": g.IndexPolicyAt, "policyDocument": g.IndexPolicy, "source": "LOG_GROUP"}
}

func (s *Service) describeIndexPolicies(c *core.Ctx, in *struct {
	LogGroupIdentifiers []string
	NextToken           string
}) (any, error) {
	if len(in.LogGroupIdentifiers) == 0 {
		return nil, validation("LogGroupIdentifier(s) must be provided.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []map[string]any{}
	for _, id := range in.LogGroupIdentifiers {
		g, err := s.indexGroup(c, id)
		if err != nil {
			return nil, err
		}
		if g.IndexPolicy != "" {
			out = append(out, g.indexOut(c))
		}
	}
	return map[string]any{"indexPolicies": out}, nil
}

func (s *Service) deleteIndexPolicy(c *core.Ctx, in *struct{ LogGroupIdentifier string }) (any, error) {
	if in.LogGroupIdentifier == "" {
		return nil, validation("LogGroup cannot be empty.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	g, err := s.indexGroup(c, in.LogGroupIdentifier)
	if err != nil {
		return nil, err
	}
	if g.IndexPolicy == "" {
		return nil, core.Errorf(400, "ResourceNotFoundException", "Specified resource does not exist!")
	}
	g.IndexPolicy = ""
	return map[string]any{}, nil
}

func (s *Service) describeFieldIndexes(c *core.Ctx, in *struct {
	LogGroupIdentifiers []string
	NextToken           string
}) (any, error) {
	if len(in.LogGroupIdentifiers) == 0 {
		return nil, validation("LogGroupIdentifier(s) must be provided.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []map[string]any{}
	for _, id := range in.LogGroupIdentifiers {
		g, err := s.indexGroup(c, id)
		if err != nil {
			return nil, err
		}
		var doc struct{ Fields []string }
		json.Unmarshal([]byte(g.IndexPolicy), &doc)
		for _, f := range doc.Fields {
			out = append(out, map[string]any{"logGroupIdentifier": g.arn(), "fieldIndexName": f, "lastScanTime": g.IndexPolicyAt, "firstEventTime": 0, "lastEventTime": 0, "type": "FIELD_INDEX"})
		}
	}
	return map[string]any{"fieldIndexes": out}, nil
}

// ---- destinations ----

func (d *Dest) out(c *core.Ctx) map[string]any {
	o := map[string]any{"destinationName": d.Name, "targetArn": d.Target, "roleArn": d.Role, "arn": core.ARN("logs", c.Region, c.Account, "destination:"+d.Name), "creationTime": d.Created}
	if d.Policy != "" {
		o["accessPolicy"] = d.Policy
	}
	return o
}

func (s *Service) putDestination(c *core.Ctx, in *struct {
	DestinationName, TargetArn, RoleArn string
	Tags                                map[string]string
}) (any, error) {
	tsvc, _, _, _, tok := core.ParseARN(in.TargetArn)
	_, _, racct, _, rok := core.ParseARN(in.RoleArn)
	switch {
	case !tok || !rok:
		return nil, invalidParam("Error parsing ARN from given role or target")
	case racct != c.Account:
		return nil, invalidParam("Cross-account role passing is not allowed.")
	case tsvc == "logs":
		return nil, invalidParam("Invalid destination. Vendor logs not supported.")
	}
	if s.hub != nil && (tsvc == "kinesis" || tsvc == "firehose") { // AWS sends a test message to the target
		if err := s.hub.Deliver(in.TargetArn, &core.Message{Body: `{"messageType":"CONTROL_MESSAGE","message":"CWL CONTROL MESSAGE: Checking health of destination."}`}); err != nil {
			return nil, invalidParam("Could not deliver test message to specified destination. Check if the destination is valid.")
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.acct(c)
	d := a.Dests[in.DestinationName]
	if d == nil {
		d = &Dest{Name: in.DestinationName, Created: time.Now().UnixMilli()}
		a.Dests[d.Name] = d
	}
	d.Target, d.Role = in.TargetArn, in.RoleArn
	return map[string]any{"destination": d.out(c)}, nil
}

func (s *Service) putDestinationPolicy(c *core.Ctx, in *struct{ DestinationName, AccessPolicy string }) (any, error) {
	if !json.Valid([]byte(in.AccessPolicy)) {
		return nil, accessPolicyErr()
	}
	// A destination policy lets other accounts subscribe: its principals are AWS accounts.
	var doc struct {
		Statement []struct{ Principal map[string]any }
	}
	if json.Unmarshal([]byte(in.AccessPolicy), &doc) != nil || slices.ContainsFunc(doc.Statement, func(st struct{ Principal map[string]any }) bool { _, ok := st.Principal["AWS"]; return !ok }) {
		return nil, accessPolicyErr()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.acct(c).Dests[in.DestinationName]
	if d == nil {
		return nil, invalidParam("Destination with name %s does not exist", in.DestinationName)
	}
	d.Policy = in.AccessPolicy
	return map[string]any{}, nil
}

func (s *Service) describeDestinations(c *core.Ctx, in *struct {
	DestinationNamePrefix, NextToken string
	Limit                            int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	all := []map[string]any{}
	for _, n := range core.SortedKeys(s.acct(c).Dests) {
		if strings.HasPrefix(n, in.DestinationNamePrefix) {
			all = append(all, s.acct(c).Dests[n].out(c))
		}
	}
	start, end, next, err := page(len(all), in.NextToken, in.Limit, 50)
	if err != nil {
		return nil, err
	}
	res := map[string]any{"destinations": all[start:end]}
	if next != "" {
		res["nextToken"] = next
	}
	return res, nil
}

func (s *Service) deleteDestination(c *core.Ctx, in *struct{ DestinationName string }) (any, error) {
	if n := in.DestinationName; strings.ContainsAny(n, ":*") || strings.TrimSpace(n) == "" {
		return nil, invalidParam("1 validation error detected: Value at 'destinationName' failed to satisfy constraint: Member must satisfy regular expression pattern: (?!\\s*$)[^:*]+")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.acct(c)
	if a.Dests[in.DestinationName] == nil {
		return nil, notFound("destination")
	}
	delete(a.Dests, in.DestinationName)
	return map[string]any{}, nil
}

// ---- syslog ----

// pogi has no VPC endpoints for the syslog listener, so a syslog configuration can never be made:
// Put fails AWS's endpoint check, Delete finds nothing to remove and List is empty.

var vpceRe = regexp.MustCompile(`^vpce-[0-9a-f]{1,64}$`)

// syslogCall checks a Put or Delete: the endpoint id and the log group. The shared input check skips the
// endpoint id (see limitSkip) because AWS words a missing one in its own way.
func (s *Service) syslogCall(c *core.Ctx, group, endpoint string) error {
	if endpoint == "" {
		return invalidParam("vpcEndpointId is required")
	}
	if !vpceRe.MatchString(endpoint) {
		return invalidParam("1 validation error detected: Value at 'vpcEndpointId' failed to satisfy constraint: Member must satisfy regular expression pattern: ^vpce-[0-9a-f]{1,64}$")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.group(c, group, "")
	return err
}

func (s *Service) putSyslogConfiguration(c *core.Ctx, in *struct{ LogGroupIdentifier, VpcEndpointId string }) (any, error) {
	if err := s.syslogCall(c, in.LogGroupIdentifier, in.VpcEndpointId); err != nil {
		return nil, err
	}
	return nil, invalidParam("VPC endpoint %s failed validation. Verify the VPC endpoint ID is correct, belongs to your account, and you have the required EC2 permissions.", in.VpcEndpointId)
}

func (s *Service) deleteSyslogConfiguration(c *core.Ctx, in *struct{ LogGroupIdentifier, VpcEndpointId string }) (any, error) {
	if err := s.syslogCall(c, in.LogGroupIdentifier, in.VpcEndpointId); err != nil {
		return nil, err
	}
	return nil, invalidParam("VPC endpoint %s is not associated with log group %s", in.VpcEndpointId, in.LogGroupIdentifier)
}

func (s *Service) listSyslogConfigurations(c *core.Ctx, in *struct {
	LogGroupIdentifier, NextToken string
	MaxResults                    int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.group(c, in.LogGroupIdentifier, ""); err != nil {
		return nil, err
	}
	return map[string]any{"syslogConfigurations": []any{}}, nil
}

// ResourcePolicyDocs are the documents of the account's CloudWatch Logs resource policies, for X-Ray: it
// checks that a policy lets it write to the aws/spans log group before it switches its destination to Logs.
func (s *Service) ResourcePolicyDocs(account, region string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	if a := s.st.Acct[account+"/"+region]; a != nil {
		for _, p := range a.ResPolicies {
			out = append(out, p.Doc)
		}
	}
	return out
}
