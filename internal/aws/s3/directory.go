package s3

import (
	"encoding/base64"
	"encoding/xml"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// S3 Express One Zone directory buckets: their names carry a zone ID (<base>--<zone>--x-s3), CreateSession hands out
// session credentials for them, and ListDirectoryBuckets lists them apart from general purpose buckets.
// The objects work like those of any bucket; there is no real zone.

var directoryName = regexp.MustCompile(`^([a-z0-9][a-z0-9-]*[a-z0-9])--([a-z0-9]+-az[0-9]+)--x-s3$`)

// zoneOfRegion maps the prefix of a zone ID to nothing: any zone ID of the right shape is taken (the list of zones changes).
var zoneID = regexp.MustCompile(`^[a-z]+[0-9]+-az[0-9]+$`)

func isDirectoryName(name string) bool { return strings.HasSuffix(name, "--x-s3") }

type createConfig struct {
	LocationConstraint string `xml:"LocationConstraint"`
	Location           *struct {
		Type string `xml:"Type"`
		Name string `xml:"Name"`
	} `xml:"Location"`
	Bucket *struct {
		DataRedundancy string `xml:"DataRedundancy"`
		Type           string `xml:"Type"`
	} `xml:"Bucket"`
}

// checkDirectory checks a directory bucket create request and returns the zone.
func checkDirectory(name string, cfg createConfig) (string, error) {
	m := directoryName.FindStringSubmatch(name)
	if m == nil || strings.Contains(m[1], "..") || len(name) > 63 {
		return "", withExtra(core.Errorf(400, "InvalidBucketName", "The specified bucket is not valid."), "BucketName", name)
	}
	if cfg.Location == nil || cfg.Location.Name == "" || cfg.Bucket == nil || cfg.Bucket.Type != "Directory" {
		return "", core.Errorf(400, "MalformedXML", "The XML you provided was not well-formed or did not validate against our published schema")
	}
	if cfg.Location.Type != "AvailabilityZone" && cfg.Location.Type != "LocalZone" {
		return "", core.Errorf(400, "MalformedXML", "The XML you provided was not well-formed or did not validate against our published schema")
	}
	if !zoneID.MatchString(cfg.Location.Name) || cfg.Location.Name != m[2] {
		return "", invalidReq("Invalid Name value for Location configuration.")
	}
	return m[2], nil
}

func (s *Service) createSession(w http.ResponseWriter, r *http.Request, c *core.Ctx, bucket, _ string) error {
	mode := r.Header.Get("x-amz-create-session-mode")
	if mode != "" && mode != "ReadOnly" && mode != "ReadWrite" {
		return invalidReq("Invalid header: x-amz-create-session-mode")
	}
	if err := s.withBucket(bucket, false, func(*Bucket) error { return nil }); err != nil {
		return err
	}
	exp := time.Now().UTC().Add(5 * time.Minute).Truncate(time.Millisecond) // as the answer shows it
	akid, secret := "ASIA"+core.RandString(16, core.UpperNum), core.RandString(40, core.AlphaNum)
	// The keys act as the caller (same account and principal) so IAM and signature checks accept them.
	caller, _ := s.hub.Identity(c.AccessKey)
	if caller.ARN == "" {
		caller.ARN = c.Principal
	}
	s.hub.AddIdentity(akid, core.Identity{Account: c.Account, ARN: caller.ARN, UserID: caller.UserID, Secret: secret, Session: caller.Session, Parent: caller.Parent, Expires: exp})
	s.mu.Lock()
	if s.sess == nil {
		s.sess = map[string]session{}
	}
	for k, v := range s.sess { // forget expired keys
		if time.Now().After(v.expires) {
			delete(s.sess, k)
			s.hub.RemoveIdentity(k) // or checkSession would no longer limit it
		}
	}
	s.sess[akid] = session{bucket: bucket, readOnly: mode == "ReadOnly", expires: exp}
	s.mu.Unlock()
	w.Header().Set("x-amz-server-side-encryption", "AES256")
	return writeXML(w, 200, struct {
		XMLName     xml.Name `xml:"CreateSessionResult"`
		Xmlns       string   `xml:"xmlns,attr"`
		Credentials struct {
			SessionToken    string `xml:"SessionToken"`
			SecretAccessKey string `xml:"SecretAccessKey"`
			AccessKeyId     string `xml:"AccessKeyId"`
			Expiration      string `xml:"Expiration"`
		} `xml:"Credentials"`
	}{Xmlns: xmlns, Credentials: struct {
		SessionToken    string `xml:"SessionToken"`
		SecretAccessKey string `xml:"SecretAccessKey"`
		AccessKeyId     string `xml:"AccessKeyId"`
		Expiration      string `xml:"Expiration"`
	}{base64.StdEncoding.EncodeToString([]byte(core.RandHex(48))), secret, akid, exp.Format(core.ISO)}})
}

func (s *Service) listDirectoryBuckets(w http.ResponseWriter, r *http.Request, c *core.Ctx, _, _ string) error {
	q := r.URL.Query()
	max := 1000
	if v := q.Get("max-directory-buckets"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 || n > 1000 {
			return invalidReq("Request invalid")
		}
		max = n
	}
	after := ""
	if tok := q.Get("continuation-token"); tok != "" {
		raw, err := base64.RawURLEncoding.DecodeString(tok)
		if err != nil || !strings.HasPrefix(string(raw), tokenPrefix) {
			return invalidReq("Invalid Token")
		}
		after = strings.TrimPrefix(string(raw), tokenPrefix)
	}
	type bucketXML struct {
		Name         string `xml:"Name"`
		CreationDate string `xml:"CreationDate"`
		BucketRegion string `xml:"BucketRegion"`
	}
	out := struct {
		XMLName           xml.Name    `xml:"ListAllMyDirectoryBucketsResult"`
		Xmlns             string      `xml:"xmlns,attr"`
		Buckets           []bucketXML `xml:"Buckets>Bucket"`
		ContinuationToken string      `xml:"ContinuationToken,omitempty"`
	}{Xmlns: xmlns}
	s.mu.RLock()
	for _, name := range core.SortedKeys(s.st.Buckets) {
		b := s.st.Buckets[name]
		if b.Account != c.Account || !isDirectoryName(name) || name <= after {
			continue
		}
		if len(out.Buckets) == max {
			out.ContinuationToken = base64.RawURLEncoding.EncodeToString([]byte(tokenPrefix + out.Buckets[len(out.Buckets)-1].Name))
			break
		}
		out.Buckets = append(out.Buckets, bucketXML{name, b.Created.Truncate(time.Second).Format(core.ISO), b.Region})
	}
	s.mu.RUnlock()
	return writeXML(w, 200, out)
}

// checkSession refuses what a CreateSession key may not do: another bucket, a write on a read-only
// session, or any call after it expired. Other keys pass.
func (s *Service) checkSession(r *http.Request, c *core.Ctx, bucket string) error {
	s.mu.RLock()
	ss, ok := s.sess[c.AccessKey]
	s.mu.RUnlock()
	if !ok {
		return nil
	}
	write := r.Method != http.MethodGet && r.Method != http.MethodHead
	if time.Now().After(ss.expires) || bucket != ss.bucket || ss.readOnly && write {
		return core.Errorf(403, "AccessDenied", "Access Denied")
	}
	return nil
}
