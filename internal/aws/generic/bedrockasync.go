package generic

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// Bedrock Runtime async invokes (video models). A job is accepted, then Completed (or Failed when the
// model input has no prompt) a moment later. Its manifest, and for a good job a small output file, are
// written to the caller's bucket through the hub's S3.
//
// ponytail: jobs live in memory, so a restart forgets them. Keep them in the engine's store if that matters.

const asyncRun = 1500 * time.Millisecond // how long a job stays InProgress

type asyncJob struct {
	id, account, region, token string
	model, uri                 string
	input                      any
	submit                     time.Time
	failure                    string
	tags                       any
}

var (
	asyncMu   sync.Mutex
	asyncJobs []*asyncJob
)

// asyncModels are the models that take async work, with the model input keys each one knows.
var asyncModels = map[string][]string{
	"luma.ray-v2:0":         {"prompt", "aspect_ratio", "loop", "duration", "resolution", "keyframes", "concepts"},
	"amazon.nova-reel-v1:0": {"taskType", "textToVideoParams", "videoGenerationConfig"},
	"amazon.nova-reel-v1:1": {"taskType", "textToVideoParams", "multiShotAutomatedParams", "multiShotManualParams", "videoGenerationConfig"},
}

var (
	asyncS3URI = regexp.MustCompile(`^s3://[a-z0-9][.\-a-z0-9]{1,61}[a-z0-9](/.*)?$`)
	asyncARN   = regexp.MustCompile(`^arn:aws(-[^:]+)?:bedrock:([a-z0-9-]{1,20}):([0-9]{12}):async-invoke/([a-z0-9]{12})$`)
)

func (j *asyncJob) end() time.Time { return j.submit.Add(asyncRun) }

func (j *asyncJob) status(now time.Time) string {
	switch {
	case now.Before(j.end()):
		return "InProgress"
	case j.failure != "":
		return "Failed"
	}
	return "Completed"
}

func (j *asyncJob) out(c *Call, now time.Time) map[string]any {
	st := j.status(now)
	o := map[string]any{
		"invocationArn":      core.ARN("bedrock", j.region, j.account, "async-invoke/"+j.id),
		"modelArn":           core.ARN("bedrock", j.region, "", "foundation-model/"+j.model),
		"clientRequestToken": j.token,
		"status":             st,
		"submitTime":         j.submit.Format("2006-01-02T15:04:05.000Z"),
		"lastModifiedTime":   j.submit.Format("2006-01-02T15:04:05.000Z"),
		"outputDataConfig":   map[string]any{"s3OutputDataConfig": map[string]any{"s3Uri": j.uri}},
	}
	if st != "InProgress" {
		e := j.end().Format("2006-01-02T15:04:05.000Z")
		o["endTime"], o["lastModifiedTime"] = e, e
	}
	if st == "Failed" {
		o["failureMessage"] = j.failure
	}
	return o
}

// asyncVideo is a small MP4 container (an ftyp box, then zeros), big enough to look like a short clip.
var asyncVideo = append([]byte("\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00mp42isom"), make([]byte, 16<<10)...)

func asyncUUID() string {
	h := randHex(32)
	return h[:8] + "-" + h[8:12] + "-4" + h[13:16] + "-8" + h[17:20] + "-" + h[20:]
}

func init() {
	Override("bedrock-runtime", "StartAsyncInvoke", func(c *Call) (map[string]any, error) {
		model := modelKey(str(c.In["modelId"]))
		if err := checkModelID(c, str(c.In["modelId"])); err != nil {
			return nil, err
		}
		keys, ok := asyncModels[model]
		if !ok && !knownModel(model) {
			return nil, c.Invalid("The provided model identifier is invalid.")
		}
		if !ok {
			return nil, c.Invalid("The provided model doesn't support async inference.")
		}
		cfg := aiAmap(aiAmap(c.In["outputDataConfig"])["s3OutputDataConfig"])
		uri := str(cfg["s3Uri"])
		if !asyncS3URI.MatchString(uri) {
			return nil, c.Invalid("1 validation error detected: Value '%s' at 'outputDataConfig.s3OutputDataConfig.s3Uri' failed to satisfy constraint: Member must satisfy regular expression pattern: s3://[a-z0-9][\\.\\-a-z0-9]{1,61}[a-z0-9](/.*)?", uri)
		}
		bucket, prefix, _ := strings.Cut(strings.TrimPrefix(uri, "s3://"), "/")
		if !agentBucketExists(c, bucket) {
			return nil, c.Invalid("Invalid S3 credentials")
		}
		prefix = strings.TrimSuffix(prefix, "/")
		if prefix != "" {
			prefix += "/"
		}
		tok := str(c.In["clientRequestToken"])
		if tok == "" {
			tok = asyncUUID()
		}

		asyncMu.Lock()
		for _, j := range asyncJobs {
			if j.account == c.Account && j.region == c.Region && j.token == tok {
				same := j.model == model && strings.HasPrefix(j.uri, "s3://"+bucket+"/"+prefix)
				now := time.Now()
				asyncMu.Unlock()
				if !same {
					return nil, c.Err("ConflictException", "Received a request with a client request token that has been used for a different input.")
				}
				return map[string]any{"invocationArn": core.ARN("bedrock", j.region, j.account, "async-invoke/"+j.id), "status": j.status(now)}, nil
			}
		}
		asyncMu.Unlock()

		id := strings.ToLower(randHex(12))
		j := &asyncJob{id: id, account: c.Account, region: c.Region, token: tok, model: model,
			uri: "s3://" + bucket + "/" + prefix + id, input: c.In["modelInput"], submit: time.Now().UTC(), tags: c.In["tags"]}
		in := aiAmap(c.In["modelInput"])
		manifest, _ := json.Marshal(map[string]any{"requestId": asyncUUID()})
		aiS3Put(c, bucket, prefix+id+"/manifest.json", manifest, "application/json")
		for k := range in {
			if !asyncKnown(keys, k) {
				return nil, c.Invalid("Invalid JSON: : property '%s' is not defined in the schema and the schema does not allow additional properties ", k)
			}
		}
		if in["prompt"] == nil && in["textToVideoParams"] == nil && in["multiShotAutomatedParams"] == nil && in["multiShotManualParams"] == nil {
			j.failure = "prompt is required"
		} else {
			aiS3Put(c, bucket, prefix+id+"/output.mp4", asyncVideo, "video/mp4")
		}
		asyncMu.Lock()
		asyncJobs = append(asyncJobs, j)
		asyncMu.Unlock()
		return map[string]any{"invocationArn": core.ARN("bedrock", c.Region, c.Account, "async-invoke/"+id)}, nil
	})

	Override("bedrock-runtime", "GetAsyncInvoke", func(c *Call) (map[string]any, error) {
		arn := str(c.In["invocationArn"])
		m := asyncARN.FindStringSubmatch(arn)
		if m == nil {
			return nil, c.Invalid("The provided Async Invoke arn is not valid")
		}
		if m[2] != c.Region {
			return nil, c.Invalid("The provided ARN is invalid for the service region")
		}
		if m[3] != c.Account {
			return nil, core.Errorf(http.StatusForbidden, "AccessDeniedException", "The provided resource ARN is from a different account.")
		}
		asyncMu.Lock()
		defer asyncMu.Unlock()
		for _, j := range asyncJobs {
			if j.id == m[4] && j.account == c.Account && j.region == c.Region {
				return j.out(c, time.Now()), nil
			}
		}
		return nil, c.Invalid("jobArn: {} is not found.")
	})

	Override("bedrock-runtime", "ListAsyncInvokes", func(c *Call) (map[string]any, error) {
		max := 10
		if v, ok := c.In["maxResults"].(float64); ok {
			switch {
			case v < 1:
				return nil, c.Invalid("1 validation error detected: Value '%d' at 'maxResults' failed to satisfy constraint: Member must have value greater than or equal to 1", int(v))
			case v > 1000:
				return nil, c.Invalid("1 validation error detected: Value '%d' at 'maxResults' failed to satisfy constraint: Member must have value less than or equal to 1000", int(v))
			}
			max = int(v)
		}
		start := 0
		if t := str(c.In["nextToken"]); t != "" {
			b, err := base64.RawURLEncoding.DecodeString(t)
			n, err2 := strconv.Atoi(string(b))
			if err != nil || err2 != nil || n < 0 {
				return nil, c.Invalid("Invalid pagination token was passed")
			}
			start = n
		}
		after, hasAfter := costParseTime(c.In["submitTimeAfter"])
		before, hasBefore := costParseTime(c.In["submitTimeBefore"])
		now := time.Now()
		var mine []*asyncJob
		asyncMu.Lock()
		for _, j := range asyncJobs {
			switch {
			case j.account != c.Account || j.region != c.Region,
				hasAfter && j.submit.Before(after),
				hasBefore && !j.submit.Before(before),
				str(c.In["statusEquals"]) != "" && j.status(now) != str(c.In["statusEquals"]):
				continue
			}
			mine = append(mine, j)
		}
		asyncMu.Unlock()
		asc := str(c.In["sortOrder"]) == "Ascending"
		sort.SliceStable(mine, func(a, b int) bool {
			if asc {
				return mine[a].submit.Before(mine[b].submit)
			}
			return mine[a].submit.After(mine[b].submit)
		})
		if start > len(mine) {
			start = len(mine)
		}
		end := start + max
		out := map[string]any{}
		if end < len(mine) {
			out["nextToken"] = base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprint(end)))
		} else {
			end = len(mine)
		}
		sums := []any{}
		for _, j := range mine[start:end] {
			sums = append(sums, j.out(c, now))
		}
		out["asyncInvokeSummaries"] = sums
		return out, nil
	})
}

func asyncKnown(keys []string, k string) bool {
	for _, x := range keys {
		if x == k {
			return true
		}
	}
	return false
}

// knownModel says whether the foundation model catalog lists the id.
func knownModel(id string) bool {
	for _, l := range foundationModels {
		if strings.HasPrefix(l, id+"|") {
			return true
		}
	}
	return false
}
