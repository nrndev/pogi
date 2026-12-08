package cloudwatch

import (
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
	return struct{ DatasetId, Arn, KmsKeyArn string }{"default", c.ARN("cloudwatch", "dataset/default"), s.st.DatasetKeys[k]}, nil
}

func (s *Service) associateDatasetKmsKey(c *core.Ctx, in *struct{ DatasetIdentifier, KmsKeyArn string }) (any, error) {
	k, err := datasetKey(c, in.DatasetIdentifier)
	if err != nil {
		return nil, err
	}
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
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.st.DatasetKeys[k] != "" {
		return nil, core.Errorf(400, "ConflictException", "The conditional request failed (Service: DynamoDb, Status Code: 400, Request ID: %s) (SDK Attempt Count: 1)", strings.ToUpper(core.RandHex(13)))
	}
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
