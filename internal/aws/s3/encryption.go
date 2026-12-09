package s3

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"net/http"
	"strings"
)

// Since January 2023 S3 encrypts every new object with SSE-S3 (AES256) when the request asks for no encryption,
// and GetBucketEncryption always shows the rule with BucketKeyEnabled and BlockedEncryptionTypes filled in.

const (
	sseHeader       = "X-Amz-Server-Side-Encryption"
	sseKeyHeader    = "X-Amz-Server-Side-Encryption-Aws-Kms-Key-Id"
	sseBucketKeyHdr = "X-Amz-Server-Side-Encryption-Bucket-Key-Enabled"
	sseCustomerAlg  = "X-Amz-Server-Side-Encryption-Customer-Algorithm"
	sseCustomerMD5  = "X-Amz-Server-Side-Encryption-Customer-Key-Md5"
)

type blockedTypes struct {
	Types []string `xml:"EncryptionType"`
}

type encryptionRule struct {
	Apply struct {
		Algorithm string `xml:"SSEAlgorithm"`
		KeyID     string `xml:"KMSMasterKeyID,omitempty"`
	} `xml:"ApplyServerSideEncryptionByDefault"`
	BucketKey bool          `xml:"BucketKeyEnabled"`
	Blocked   *blockedTypes `xml:"BlockedEncryptionTypes"`
}

type encryptionConfig struct {
	XMLName xml.Name       `xml:"ServerSideEncryptionConfiguration"`
	Xmlns   string         `xml:"xmlns,attr"`
	Rule    encryptionRule `xml:"Rule"`
}

func parseEncryption(doc string) (encryptionConfig, bool) {
	var cfg encryptionConfig
	return cfg, xml.Unmarshal([]byte(doc), &cfg) == nil && cfg.Rule.Apply.Algorithm != ""
}

// encryptionDoc is what GetBucketEncryption answers for a stored document: the rule with the fields S3 always shows.
// A document pogi cannot read is returned as it is.
func encryptionDoc(stored string) string {
	cfg, ok := parseEncryption(stored)
	if !ok {
		return stored
	}
	cfg.Xmlns = xmlns
	if cfg.Rule.Blocked == nil {
		cfg.Rule.Blocked = &blockedTypes{Types: []string{"SSE-C"}}
	}
	out, err := xml.Marshal(cfg)
	if err != nil {
		return stored
	}
	return string(out)
}

// defaultEncryption gives a new object the bucket's default encryption when its request named none (SSE-S3 when the
// bucket has no rule). An object with SSE-KMS, SSE-S3 or SSE-C of its own is left as it is.
func (b *Bucket) defaultEncryption(o *Object) {
	if o.DeleteMarker || o.Headers[sseCustomerAlg] != "" {
		return
	}
	if strings.HasPrefix(o.Headers[sseHeader], "aws:kms") { // SSE-KMS without a key of its own uses the account's key aws/s3
		if o.Headers[sseKeyHeader] == "" {
			o.Headers[sseKeyHeader] = awsManagedKeyARN(b)
		}
		return
	}
	if o.Headers[sseHeader] != "" {
		return
	}
	alg, key, bucketKey := "AES256", "", false
	if cfg, ok := parseEncryption(b.Config["encryption"]); ok {
		alg, key, bucketKey = cfg.Rule.Apply.Algorithm, cfg.Rule.Apply.KeyID, cfg.Rule.BucketKey
	}
	if o.Headers == nil {
		o.Headers = map[string]string{}
	}
	o.Headers[sseHeader] = alg
	if key != "" {
		o.Headers[sseKeyHeader] = key
	} else if strings.HasPrefix(alg, "aws:kms") {
		o.Headers[sseKeyHeader] = awsManagedKeyARN(b)
	}
	if bucketKey && strings.HasPrefix(alg, "aws:kms") {
		o.Headers[sseBucketKeyHdr] = "true"
	}
}

// encryptionHeaders puts an object's encryption on a response, as S3 does for Put, Get, Head, copy and multipart calls.
func encryptionHeaders(w http.ResponseWriter, headers map[string]string) {
	for _, name := range []string{sseHeader, sseKeyHeader, sseBucketKeyHdr, sseCustomerAlg, sseCustomerMD5} {
		if v := headers[name]; v != "" {
			w.Header().Set(name, v)
		}
	}
}

// awsManagedKeyARN is the ARN S3 reports for the AWS managed key (alias aws/s3) of the bucket's account and region:
// a stable id made from them.
func awsManagedKeyARN(b *Bucket) string {
	h := sha256.Sum256([]byte("pogi:aws/s3:" + b.Account + ":" + b.Region))
	id := hex.EncodeToString(h[:16])
	return "arn:aws:kms:" + b.Region + ":" + b.Account + ":key/" + id[:8] + "-" + id[8:12] + "-" + id[12:16] + "-" + id[16:20] + "-" + id[20:]
}
