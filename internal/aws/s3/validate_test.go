package s3

import "testing"

// Each document validator accepts one good document and refuses one bad one.
func TestValidators(t *testing.T) {
	const x = `<?xml version="1.0"?>`
	tests := []struct {
		name string
		f    func([]byte) error
		good string
		bad  string
	}{
		{"lifecycle", validateLifecycle,
			`<LifecycleConfiguration><Rule><ID>a</ID><Status>Enabled</Status><Filter><Prefix>p/</Prefix></Filter><Expiration><Days>3</Days></Expiration></Rule></LifecycleConfiguration>`,
			`<LifecycleConfiguration><Rule><ID>a</ID><Status>Maybe</Status><Filter/></Rule></LifecycleConfiguration>`},
		{"website", validateWebsite,
			`<WebsiteConfiguration><IndexDocument><Suffix>index.html</Suffix></IndexDocument></WebsiteConfiguration>`,
			`<WebsiteConfiguration><RedirectAllRequestsTo><HostName>h</HostName></RedirectAllRequestsTo><IndexDocument><Suffix>i</Suffix></IndexDocument></WebsiteConfiguration>`},
		{"policy", validatePolicy,
			`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::b/*"}]}`,
			`not json`},
		{"replication", validateReplication,
			`<ReplicationConfiguration><Role>arn:aws:iam::000000000000:role/r</Role><Rule><ID>1</ID><Status>Enabled</Status><Prefix></Prefix><Destination><Bucket>arn:aws:s3:::d</Bucket></Destination></Rule></ReplicationConfiguration>`,
			`<ReplicationConfiguration><Role>r</Role><Rule><Status>Enabled</Status><Prefix></Prefix></Rule></ReplicationConfiguration>`},
		{"cors", validateCORS,
			`<CORSConfiguration><CORSRule><AllowedMethod>GET</AllowedMethod><AllowedOrigin>*</AllowedOrigin></CORSRule></CORSConfiguration>`,
			`<CORSConfiguration><CORSRule><AllowedMethod>FETCH</AllowedMethod><AllowedOrigin>*</AllowedOrigin></CORSRule></CORSConfiguration>`},
		{"notification", checkNotification,
			`<NotificationConfiguration/>`,
			`<NotificationConfiguration><QueueConfiguration><Queue>arn:aws:sqs:us-east-1:000000000000:q</Queue><Event>s3:Nope</Event></QueueConfiguration></NotificationConfiguration>`},
		{"tagging", func(b []byte) error { return validateTagging(b, 10) },
			`<Tagging><TagSet><Tag><Key>a</Key><Value>1</Value></Tag></TagSet></Tagging>`,
			`<Tagging><TagSet><Tag><Key>a</Key><Value>1</Value></Tag><Tag><Key>a</Key><Value>2</Value></Tag></TagSet></Tagging>`},
	}
	for _, tc := range tests {
		doc := func(s string) []byte {
			if tc.name == "policy" {
				return []byte(s)
			}
			return []byte(x + s)
		}
		if err := tc.f(doc(tc.good)); err != nil {
			t.Errorf("%s: good document refused: %v", tc.name, err)
		}
		if err := tc.f(doc(tc.bad)); err == nil {
			t.Errorf("%s: bad document accepted", tc.name)
		}
	}
}

func TestCheckDirectory(t *testing.T) {
	cfg := func(zone string) createConfig {
		var c createConfig
		c.Location = &struct {
			Type string `xml:"Type"`
			Name string `xml:"Name"`
		}{"AvailabilityZone", zone}
		c.Bucket = &struct {
			DataRedundancy string `xml:"DataRedundancy"`
			Type           string `xml:"Type"`
		}{"SingleAvailabilityZone", "Directory"}
		return c
	}
	if z, err := checkDirectory("bkt--use1-az4--x-s3", cfg("use1-az4")); err != nil || z != "use1-az4" {
		t.Errorf("good name: %q %v", z, err)
	}
	for name, c := range map[string]createConfig{
		"plain":                cfg("use1-az4"), // not a directory name
		"bkt--use1-az4--x-s3":  cfg("use1-az5"), // zone does not match the name
		"bkt--use1-az4--x-s3 ": cfg("use1-az4"), // trailing space
		"bkt--use1-az4--x-s3/": {},              // no configuration
	} {
		if _, err := checkDirectory(name, c); err == nil {
			t.Errorf("%q accepted", name)
		}
	}
}

// Logging with no TargetGrants, or a Grant with no Grantee, is valid XML to walk: it must not panic
// (a nil element used to crash PutBucketLogging with InternalFailure).
func TestValidateLoggingAbsentElements(t *testing.T) {
	for _, body := range []string{
		`<BucketLoggingStatus><LoggingEnabled><TargetBucket>logs</TargetBucket><TargetPrefix>p/</TargetPrefix></LoggingEnabled></BucketLoggingStatus>`,
		`<BucketLoggingStatus><LoggingEnabled><TargetBucket>logs</TargetBucket><TargetGrants><Grant><Permission>READ</Permission></Grant></TargetGrants></LoggingEnabled></BucketLoggingStatus>`,
		`<BucketLoggingStatus/>`,
	} {
		_ = validateLogging([]byte(body)) // an error is fine; a panic is not
	}
}
