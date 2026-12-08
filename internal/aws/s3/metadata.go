package s3

import (
	"encoding/json"
	"encoding/xml"
	"net/http"
	"strconv"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// S3 Metadata (bucket metadata tables). The configuration is kept; pogi writes no tables, so a table that
// would be built is reported as ACTIVE (the inventory table first shows CREATING for a few seconds, as S3 does).

const metaKey = "x-metadata" // Bucket.Config key of the JSON document below

type metaConfig struct {
	JournalExpiration string    `json:"journalExpiration"`
	JournalDays       int       `json:"journalDays,omitempty"`
	Inventory         string    `json:"inventory"`
	Annotation        string    `json:"annotation"`
	Role              string    `json:"role,omitempty"`
	Created           time.Time `json:"created"`
}

func errMetaNotFound(bucket string) error {
	return withExtra(core.Errorf(404, "MetadataConfigurationNotFound", "The metadata configuration was not found"), "BucketName", bucket)
}

func errRequestInvalid() error { return invalidReq("Request invalid") }

// checkEncryption checks the <EncryptionConfiguration> of a table: AES256, or aws:kms with a key ARN.
func checkTableEncryption(e *node) error {
	if e == nil {
		return nil
	}
	switch e.val("SseAlgorithm") {
	case "AES256":
	case "aws:kms":
		if e.val("KmsKeyArn") == "" {
			return invalidReq(`When sseAlgorithm is set to "aws:kms", you must specify a value for KmsKeyArn. Either set sseAlgorithm to "AES256", or specify the KmsKeyArn value, and then try again.`)
		}
	default:
		return errRequestInvalid()
	}
	return nil
}

func checkJournal(j *node) (string, int, error) {
	if j == nil {
		return "", 0, errMalformed()
	}
	re := j.kid("RecordExpiration")
	if re == nil {
		return "", 0, errMalformed()
	}
	exp, days := re.val("Expiration"), 0
	if exp != "ENABLED" && exp != "DISABLED" {
		return "", 0, errRequestInvalid()
	}
	if err := checkTableEncryption(j.kid("EncryptionConfiguration")); err != nil {
		return "", 0, err
	}
	if exp == "ENABLED" {
		d, err := strconv.Atoi(re.val("Days"))
		if err != nil || d < 7 {
			return "", 0, invalidReq("When RecordExpiration is set to ENABLED, the Days value must be specified. This value must be a whole number from 7 to 2147483647. Specify a valid Days value, and then try again.")
		}
		days = d
	}
	return exp, days, nil
}

// checkState checks the state and encryption of an inventory or annotation table.
func checkTableState(t *node) (string, error) {
	if t == nil {
		return "DISABLED", nil
	}
	st := t.val("ConfigurationState")
	if st != "ENABLED" && st != "DISABLED" {
		return "", errRequestInvalid()
	}
	return st, checkTableEncryption(t.kid("EncryptionConfiguration"))
}

func (s *Service) createMetadata(w http.ResponseWriter, r *http.Request, c *core.Ctx, bucket, _ string) error {
	body, _, err := readBody(r)
	if err != nil {
		return err
	}
	n, err := parseNode(body)
	if err != nil || n.name != "MetadataConfiguration" {
		return errMalformed()
	}
	var m metaConfig
	if m.JournalExpiration, m.JournalDays, err = checkJournal(n.kid("JournalTableConfiguration")); err != nil {
		return err
	}
	if m.Inventory, err = checkTableState(n.kid("InventoryTableConfiguration")); err != nil {
		return err
	}
	if m.Annotation, err = checkTableState(n.kid("AnnotationTableConfiguration")); err != nil {
		return err
	}
	if a := n.kid("AnnotationTableConfiguration"); a != nil {
		m.Role = a.val("Role")
	}
	if m.Annotation == "ENABLED" && m.Role == "" {
		return invalidReq("When AnnotationTableConfiguration is set to ENABLED, Role must be specified. Specify a valid Role ARN, and then try again.")
	}
	m.Created = time.Now().UTC()
	return s.withBucket(bucket, true, func(b *Bucket) error {
		if b.Config[metaKey] != "" {
			return withExtra(core.Errorf(409, "MetadataConfigurationAlreadyExists", "The metadata configuration already exists"), "BucketName", bucket)
		}
		doc, _ := json.Marshal(m)
		b.Config[metaKey] = string(doc)
		s.journalBucket(b)
		w.WriteHeader(http.StatusOK)
		return nil
	})
}

func (s *Service) deleteMetadata(w http.ResponseWriter, r *http.Request, c *core.Ctx, bucket, _ string) error {
	return s.withBucket(bucket, true, func(b *Bucket) error {
		if b.Config[metaKey] == "" {
			return errMetaNotFound(bucket)
		}
		delete(b.Config, metaKey)
		s.journalBucket(b)
		w.WriteHeader(http.StatusNoContent)
		return nil
	})
}

type tableResult struct {
	ConfigurationState string `xml:"ConfigurationState,omitempty"`
	TableStatus        string `xml:"TableStatus,omitempty"`
	TableName          string `xml:"TableName,omitempty"`
	TableArn           string `xml:"TableArn,omitempty"`
}

func (s *Service) getMetadata(w http.ResponseWriter, r *http.Request, c *core.Ctx, bucket, _ string) error {
	var m metaConfig
	region := c.Region
	err := s.withBucket(bucket, false, func(b *Bucket) error {
		if b.Config[metaKey] == "" {
			return errMetaNotFound(bucket)
		}
		region = b.Region
		return json.Unmarshal([]byte(b.Config[metaKey]), &m)
	})
	if err != nil {
		return err
	}
	arn := func(name string) string {
		return "arn:aws:s3tables:" + region + ":" + c.Account + ":bucket/aws-s3/table/" + name
	}
	journal := struct {
		RecordExpiration struct {
			Expiration string `xml:"Expiration"`
			Days       int    `xml:"Days,omitempty"`
		} `xml:"RecordExpiration"`
		TableStatus string `xml:"TableStatus"`
		TableName   string `xml:"TableName"`
		TableArn    string `xml:"TableArn"`
	}{TableStatus: "ACTIVE", TableName: "journal", TableArn: arn("journal-" + bucket)}
	journal.RecordExpiration.Expiration, journal.RecordExpiration.Days = m.JournalExpiration, m.JournalDays
	table := func(state, name string, young bool) tableResult {
		if state != "ENABLED" {
			return tableResult{ConfigurationState: state}
		}
		if young && time.Since(m.Created) < 3*time.Second {
			return tableResult{ConfigurationState: state, TableStatus: "CREATING", TableName: name}
		}
		return tableResult{state, "ACTIVE", name, arn(name + "-" + bucket)}
	}
	type annotation struct {
		tableResult
		Role string `xml:"Role,omitempty"`
	}
	return writeXML(w, 200, struct {
		XMLName xml.Name `xml:"GetBucketMetadataConfigurationResult"`
		Xmlns   string   `xml:"xmlns,attr"`
		Result  struct {
			Destination struct {
				TableBucketType string `xml:"TableBucketType"`
				TableBucketArn  string `xml:"TableBucketArn"`
				TableNamespace  string `xml:"TableNamespace"`
			} `xml:"DestinationResult"`
			Journal    any         `xml:"JournalTableConfigurationResult"`
			Inventory  tableResult `xml:"InventoryTableConfigurationResult"`
			Annotation annotation  `xml:"AnnotationTableConfigurationResult"`
		} `xml:"MetadataConfigurationResult"`
	}{Xmlns: xmlns, Result: struct {
		Destination struct {
			TableBucketType string `xml:"TableBucketType"`
			TableBucketArn  string `xml:"TableBucketArn"`
			TableNamespace  string `xml:"TableNamespace"`
		} `xml:"DestinationResult"`
		Journal    any         `xml:"JournalTableConfigurationResult"`
		Inventory  tableResult `xml:"InventoryTableConfigurationResult"`
		Annotation annotation  `xml:"AnnotationTableConfigurationResult"`
	}{Destination: struct {
		TableBucketType string `xml:"TableBucketType"`
		TableBucketArn  string `xml:"TableBucketArn"`
		TableNamespace  string `xml:"TableNamespace"`
	}{"aws", "arn:aws:s3tables:" + region + ":" + c.Account + ":bucket/aws-s3", "b_" + bucket}, Journal: journal,
		Inventory: table(m.Inventory, "inventory", true), Annotation: annotation{table(m.Annotation, "annotation", false), m.Role}}})
}

// updateMetadata changes one table of an existing configuration: sub is the query name (metadataJournalTable and so on).
func (s *Service) updateMetadata(sub string) handler {
	return func(w http.ResponseWriter, r *http.Request, c *core.Ctx, bucket, _ string) error {
		body, _, err := readBody(r)
		if err != nil {
			return err
		}
		n, err := parseNode(body)
		if err != nil {
			return errMalformed()
		}
		return s.withBucket(bucket, true, func(b *Bucket) error {
			if b.Config[metaKey] == "" {
				return errMetaNotFound(bucket)
			}
			var m metaConfig
			json.Unmarshal([]byte(b.Config[metaKey]), &m)
			switch sub {
			case "metadataJournalTable":
				if m.JournalExpiration, m.JournalDays, err = checkJournal(n); err != nil {
					return err
				}
			case "metadataInventoryTable":
				if m.Inventory, err = checkTableState(n); err != nil {
					return err
				}
			case "metadataAnnotationTable":
				if m.Annotation, err = checkTableState(n); err != nil {
					return err
				}
				if role := n.val("Role"); role != "" {
					m.Role = role
				}
				if m.Annotation == "ENABLED" && m.Role == "" {
					return invalidReq("When AnnotationTableConfiguration is set to ENABLED, Role must be specified. Specify a valid Role ARN, and then try again.")
				}
			}
			doc, _ := json.Marshal(m)
			b.Config[metaKey] = string(doc)
			s.journalBucket(b)
			w.WriteHeader(http.StatusOK)
			return nil
		})
	}
}
