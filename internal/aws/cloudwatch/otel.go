package cloudwatch

import (
	"encoding/json"
	"regexp"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// OTel enrichment (one configuration per account) and the account's default dataset.

type otelConfig struct {
	Running          bool
	Include, Exclude []streamFilter
	Created, Updated time.Time
}

type otelFilters struct{ IncludeFilters, ExcludeFilters []streamFilter }

func checkOTelFilters(in otelFilters) error {
	for _, f := range []struct {
		name string
		fs   []streamFilter
	}{{"includeFilters", in.IncludeFilters}, {"excludeFilters", in.ExcludeFilters}} {
		for i, x := range f.fs {
			if x.Namespace == "" || x.Namespace[0] == ':' {
				return validation("1 validation error detected: Value '%s' at '%s.%d.member.namespace' failed to satisfy constraint: Member must satisfy regular expression pattern: [^:].*", x.Namespace, f.name, i+1)
			}
		}
	}
	return nil
}

type otelTimes struct{ CreatedAt, UpdatedAt core.Time }

func (s *Service) startOTelEnrichment(c *core.Ctx, in *otelFilters) (any, error) {
	if err := checkOTelFilters(*in); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cfg := s.st.OTel[c.Account+"/"+c.Region]
	if cfg == nil || !cfg.Running { // starting a running enrichment changes nothing
		now := time.Now().UTC()
		cfg = &otelConfig{Running: true, Include: in.IncludeFilters, Exclude: in.ExcludeFilters, Created: now, Updated: now}
		s.st.OTel[c.Account+"/"+c.Region] = cfg
	}
	return otelTimes{core.Time(cfg.Created), core.Time(cfg.Updated)}, nil
}

func (s *Service) updateOTelEnrichment(c *core.Ctx, in *otelFilters) (any, error) {
	if err := checkOTelFilters(*in); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cfg := s.st.OTel[c.Account+"/"+c.Region]
	if cfg == nil || !cfg.Running {
		return nil, core.Errorf(404, "ResourceNotFoundException", "OTel enrichment is not enabled for this account")
	}
	cfg.Include, cfg.Exclude, cfg.Updated = in.IncludeFilters, in.ExcludeFilters, time.Now().UTC()
	return otelTimes{core.Time(cfg.Created), core.Time(cfg.Updated)}, nil
}

func (s *Service) stopOTelEnrichment(c *core.Ctx, in *struct{}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if cfg := s.st.OTel[c.Account+"/"+c.Region]; cfg != nil {
		cfg.Running = false
	}
	return struct{}{}, nil
}

func (s *Service) getOTelEnrichment(c *core.Ctx, in *struct{}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cfg := s.st.OTel[c.Account+"/"+c.Region]
	if cfg == nil || !cfg.Running {
		return struct{ Status string }{"Stopped"}, nil
	}
	return struct {
		Status                         string
		IncludeFilters, ExcludeFilters []streamFilter `json:",omitempty"`
		CreatedAt, UpdatedAt           core.Time
	}{"Running", cfg.Include, cfg.Exclude, core.Time(cfg.Created), core.Time(cfg.Updated)}, nil
}

// ---- dataset ----

var datasetID = regexp.MustCompile(`^(default|arn:[a-zA-Z0-9-]+:cloudwatch:[a-zA-Z0-9-]*:\d{12}:dataset/default)$`)
var kmsKeyARN = regexp.MustCompile(`^arn:[a-zA-Z0-9-]+:kms:[a-zA-Z0-9-]+:\d{12}:key/[a-f0-9-]+$`)

// keyChecker is what the KMS service offers other services.
type keyChecker interface {
	KeyEnabled(arn string) (exists, enabled bool)
	ResourcePolicy(arn string) (doc string, exists bool)
}

// keyPolicyAllows reports whether the key policy lets the principal (a service name or an ARN) use the
// action: an Allow statement names it and no Deny does. Conditions are not evaluated.
func keyPolicyAllows(doc, action string, isCaller func(p string) bool) (allowed, denied bool) {
	var pol struct {
		Statement json.RawMessage
	}
	if json.Unmarshal([]byte(doc), &pol) != nil {
		return false, false
	}
	var stmts []struct {
		Effect    string
		Principal json.RawMessage
		Action    json.RawMessage
	}
	if json.Unmarshal(pol.Statement, &stmts) != nil {
		var one struct {
			Effect    string
			Principal json.RawMessage
			Action    json.RawMessage
		}
		if json.Unmarshal(pol.Statement, &one) != nil {
			return false, false
		}
		stmts = append(stmts, one)
	}
	strs := func(raw json.RawMessage) []string {
		var l []string
		if json.Unmarshal(raw, &l) == nil {
			return l
		}
		var one string
		if json.Unmarshal(raw, &one) == nil {
			return []string{one}
		}
		return nil
	}
	for _, st := range stmts {
		match := false
		for _, a := range strs(st.Action) {
			if a == "*" || strings.EqualFold(a, action) || strings.HasSuffix(a, "*") && strings.HasPrefix(strings.ToLower(action), strings.ToLower(strings.TrimSuffix(a, "*"))) {
				match = true
			}
		}
		who := false
		var byKind map[string]json.RawMessage
		if json.Unmarshal(st.Principal, &byKind) == nil {
			for _, kind := range byKind {
				for _, p := range strs(kind) {
					who = who || isCaller(p)
				}
			}
		} else {
			for _, p := range strs(st.Principal) {
				who = who || isCaller(p)
			}
		}
		if match && who {
			if st.Effect == "Deny" {
				denied = true
			} else {
				allowed = true
			}
		}
	}
	return allowed && !denied, denied
}

func datasetKey(c *core.Ctx, id string) (string, error) {
	if !datasetID.MatchString(id) {
		return "", validation("1 validation error detected: Value '%s' at 'datasetIdentifier' failed to satisfy constraint: Member must satisfy regular expression pattern: (default|arn:[a-zA-Z0-9-]+:cloudwatch:[a-zA-Z0-9-]*:\\d{12}:dataset/default)", id)
	}
	if id != "default" {
		if _, _, account, _, _ := core.ParseARN(id); account != c.Account {
			return "", core.Errorf(403, "AccessDenied", "Caller account %s is not authorized to access resource in account %s", c.Account, account)
		}
	}
	return c.Account + "/" + c.Region, nil
}

func (s *Service) getDataset(c *core.Ctx, in *struct{ DatasetIdentifier string }) (any, error) {
	k, err := datasetKey(c, in.DatasetIdentifier)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return struct {
		DatasetId, Arn string
		KmsKeyArn      string `json:",omitempty"`
	}{"default", c.ARN("cloudwatch", "dataset/default"), s.st.DatasetKeys[k]}, nil
}

func (s *Service) associateDatasetKmsKey(c *core.Ctx, in *struct{ DatasetIdentifier, KmsKeyArn string }) (any, error) {
	k, err := datasetKey(c, in.DatasetIdentifier)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	seen := s.dsVer[k] // the version this call read; another call that commits first makes it a conflict
	s.mu.Unlock()
	if !kmsKeyARN.MatchString(in.KmsKeyArn) {
		return nil, validation("1 validation error detected: Value '%s' at 'kmsKeyArn' failed to satisfy constraint: Member must satisfy regular expression pattern: arn:[a-zA-Z0-9-]+:kms:[a-zA-Z0-9-]+:\\d{12}:key/[a-f0-9-]+", in.KmsKeyArn)
	}
	if _, _, account, _, _ := core.ParseARN(in.KmsKeyArn); account != c.Account {
		return nil, validation("KMS key account %s does not match caller account %s", account, c.Account)
	}
	if kms, ok := s.hub.Service("kms").(keyChecker); ok {
		exists, enabled := kms.KeyEnabled(in.KmsKeyArn)
		switch {
		case !exists:
			return nil, core.Errorf(403, "AccessDenied", "Unable to validate KMS key %s. Verify the key exists and the key policy grants kms:DescribeKey to the CloudWatch service principal.", in.KmsKeyArn)
		case !enabled:
			return nil, core.Errorf(403, "AccessDenied", "KMS key %s is disabled.", in.KmsKeyArn)
		}
		if doc, _ := kms.ResourcePolicy(in.KmsKeyArn); doc != "" {
			viaService := func(p string) bool { return p == "*" || p == "cloudwatch.amazonaws.com" }
			if ok, _ := keyPolicyAllows(doc, "kms:DescribeKey", viaService); !ok {
				return nil, core.Errorf(403, "AccessDenied", "Unable to validate KMS key %s. Verify the key exists and the key policy grants kms:DescribeKey to the CloudWatch service principal.", in.KmsKeyArn)
			}
			root := "arn:aws:iam::" + c.Account + ":root"
			viaCaller := func(p string) bool { return p == "*" || p == root || c.Principal != "" && p == c.Principal }
			if _, denied := keyPolicyAllows(doc, "kms:Decrypt", viaCaller); denied {
				return nil, core.Errorf(403, "AccessDenied", "Caller lacks kms:Decrypt permission on KMS key %s. Update your IAM policy to include kms:Decrypt on this key. KMS request id: %s.", in.KmsKeyArn, core.RandHex(16))
			}
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dsVer[k] != seen {
		return nil, core.Errorf(400, "ConflictException", "The conditional request failed (Service: DynamoDb, Status Code: 400, Request ID: %s) (SDK Attempt Count: 1)", strings.ToUpper(core.RandHex(13)))
	}
	if s.dsVer == nil {
		s.dsVer = map[string]int{}
	}
	s.dsVer[k]++
	s.st.DatasetKeys[k] = in.KmsKeyArn
	return struct{}{}, nil
}

func (s *Service) disassociateDatasetKmsKey(c *core.Ctx, in *struct{ DatasetIdentifier string }) (any, error) {
	k, err := datasetKey(c, in.DatasetIdentifier)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.st.DatasetKeys[k] == "" {
		return nil, core.Errorf(404, "ResourceNotFoundException", "No CMK association found for dataset default.")
	}
	delete(s.st.DatasetKeys, k)
	return struct{}{}, nil
}
