package generic

import (
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// EMR notebook executions, interactive sessions, persistent app UIs, and the release catalog. Nothing
// runs: a notebook execution and a session only walk through their states.

var emrNotebookStates = strings.Fields("START_PENDING STARTING RUNNING FINISHING FINISHED FAILING FAILED STOP_PENDING STOPPING STOPPED")

func emrNotebookState(r *Resource) string {
	if r.Data["_stop"] != nil {
		return Step(r, "stop", "STOP_PENDING", "STOPPING", "STOPPED")
	}
	return Step(r, "nb", "START_PENDING", "STARTING", "RUNNING", "FINISHING", "FINISHED")
}

func emrNotebookOut(r *Resource, summary bool) map[string]any {
	st := emrNotebookState(r)
	out := map[string]any{"NotebookExecutionId": r.ID, "Status": st, "StartTime": r.Created.Format(timeFmt)}
	if st == "FINISHED" || st == "STOPPED" {
		out["EndTime"] = r.Updated.Format(timeFmt)
	}
	for _, k := range []string{"EditorId", "NotebookExecutionName", "NotebookS3Location"} {
		if v := r.Data[k]; v != nil {
			out[k] = v
		}
	}
	eng := mapOf(r.Data["ExecutionEngine"])
	if summary {
		out["ExecutionEngineId"] = eng["Id"]
		return out
	}
	out["Arn"] = r.ARN
	out["ExecutionEngine"] = eng
	out["LastStateChangeReason"] = ""
	out["Tags"] = []any{}
	for _, k := range []string{"NotebookParams", "OutputNotebookS3Location", "OutputNotebookFormat", "EnvironmentVariables", "NotebookInstanceSecurityGroupId"} {
		if v := r.Data[k]; v != nil {
			out[k] = v
		}
	}
	if len(r.Tags) > 0 {
		var ts []any
		for _, k := range core.SortedKeys(r.Tags) {
			ts = append(ts, map[string]any{"Key": k, "Value": r.Tags[k]})
		}
		out["Tags"] = ts
	}
	return out
}

func emrFindNotebook(c *Call, id string) (*Resource, error) {
	if r := c.Get("NotebookExecution", id); r != nil {
		return r, nil
	}
	return nil, emrEditorsf(emrEditors, "Execution does not exist")
}

// emrSessionID is the id a session answers to in errors: "<cluster>/session/<id>".
func emrFindSession(c *Call) (*Resource, error) {
	cid, sid := str(c.In["ClusterId"]), str(c.In["SessionId"])
	if r := c.Get("Session", cid+"/"+sid); r != nil {
		return r, nil
	}
	return nil, emrVal("sessionId '%s/session/%s' is not valid.", cid, sid)
}

func emrSessionState(r *Resource) string {
	if r.Data["_term"] != nil {
		return Step(r, "term", "TERMINATING", "TERMINATED")
	}
	return Step(r, "s", "STARTING", "IDLE")
}

func emrSessionOut(r *Resource) map[string]any {
	st := emrSessionState(r)
	out := map[string]any{"Id": r.ID, "ClusterId": r.Data["ClusterId"], "Arn": r.ARN, "AccountId": r.Account, "State": st,
		"CreatedAt": r.Created.Format(timeFmt), "UpdatedAt": r.Updated.Format(timeFmt), "Tags": []any{}}
	for _, k := range []string{"Name", "ExecutionRoleArn", "EngineConfigurations", "MonitoringConfiguration", "SessionIdleTimeoutInMinutes"} {
		if v := r.Data[k]; v != nil {
			out[k] = v
		}
	}
	if st != "STARTING" {
		out["StartedAt"] = r.Created.Format(timeFmt)
	}
	return out
}

// emrSizeVCPU is the vCPU count of each EC2 size.
var emrSizeVCPU = map[string]float64{"large": 2, "xlarge": 4, "2xlarge": 8, "4xlarge": 16, "8xlarge": 32, "12xlarge": 48, "16xlarge": 64, "24xlarge": 96}

// emrFamilies are the instance families EMR offers: class, architecture, GiB per vCPU, and whether the
// family has instance-store disks (the rest are EBS-only). ponytail: a short list, not EMR's full catalog.
var emrFamilies = []struct {
	name, class, arch string
	gibPerVCPU        float64
	disks             bool
	sizes             string
}{
	{"m5", "GENERAL_CURRENT_GEN", "X86_64", 4, false, "xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge"},
	{"m5d", "GENERAL_CURRENT_GEN", "X86_64", 4, true, "xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge"},
	{"m6i", "GENERAL_CURRENT_GEN", "X86_64", 4, false, "xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge"},
	{"m6g", "GENERAL_CURRENT_GEN", "AARCH64", 4, false, "xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge"},
	{"m7g", "GENERAL_CURRENT_GEN", "AARCH64", 4, false, "xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge"},
	{"m8g", "GENERAL_CURRENT_GEN", "AARCH64", 4, false, "xlarge 2xlarge 4xlarge 8xlarge"},
	{"m4", "GENERAL_PREVIOUS_GEN", "X86_64", 4, false, "xlarge 2xlarge 4xlarge"},
	{"c5", "COMPUTE_CURRENT_GEN", "X86_64", 2, false, "xlarge 2xlarge 4xlarge 9xlarge 12xlarge 18xlarge 24xlarge"},
	{"c6g", "COMPUTE_CURRENT_GEN", "AARCH64", 2, false, "xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge"},
	{"c4", "COMPUTE_PREVIOUS_GEN", "X86_64", 1.9, false, "xlarge 2xlarge 4xlarge"},
	{"r5", "HI_MEM_CURRENT_GEN", "X86_64", 8, false, "xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge 24xlarge"},
	{"r6g", "HI_MEM_CURRENT_GEN", "AARCH64", 8, false, "xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge"},
	{"r4", "HI_MEM_PREVIOUS_GEN", "X86_64", 7.6, false, "xlarge 2xlarge 4xlarge"},
	{"i3", "STORAGE_CURRENT_GEN", "X86_64", 7.6, true, "xlarge 2xlarge 4xlarge 8xlarge 16xlarge"},
	{"d2", "STORAGE_PREVIOUS_GEN", "X86_64", 7.6, true, "xlarge 2xlarge 4xlarge 8xlarge"},
	{"g4dn", "GPU_CURRENT_GEN", "X86_64", 4, true, "xlarge 2xlarge 4xlarge 8xlarge 12xlarge 16xlarge"},
	{"g3", "GPU_PREVIOUS_GEN", "X86_64", 7.6, false, "4xlarge 8xlarge 16xlarge"},
}

func emrSupported(label string) []any {
	var out []any
	for _, f := range emrFamilies {
		if strings.HasPrefix(f.name, "m8g") && emrReleaseLess(label, "emr-7.0.0") {
			continue
		}
		for _, sz := range strings.Fields(f.sizes) {
			t := f.name + "." + sz
			if !emrSupportsType(label, t) {
				continue
			}
			v, ok := emrSizeVCPU[sz]
			if !ok { // 9xlarge, 18xlarge: the number times four
				n, _ := strconv.Atoi(strings.TrimSuffix(sz, "xlarge"))
				v = float64(n) * 4
			}
			disks := 0.0
			if f.disks {
				disks = 1
			}
			out = append(out, map[string]any{"Type": t, "MemoryGB": v * f.gibPerVCPU, "StorageGB": disks * 100 * v / 4, "VCPU": v, "Is64BitsOnly": true, "InstanceFamilyId": f.class,
				"EbsOptimizedAvailable": true, "EbsOptimizedByDefault": true, "NumberOfDisks": disks, "EbsStorageOnly": !f.disks, "Architecture": f.arch})
		}
	}
	return out
}

func init() {
	Override("emr", "StartNotebookExecution", func(c *Call) (map[string]any, error) {
		eng := mapOf(c.In["ExecutionEngine"])
		if t := str(eng["Type"]); t == "" || t == "EMR" {
			r := c.Get("Cluster", str(eng["Id"]))
			if r == nil || emrTerminated(r) {
				return nil, emrVal("The EMR cluster Id null is not available")
			}
		}
		id := "ex-" + core.RandString(25, core.UpperNum)
		now := c.now()
		data := map[string]any{}
		for k, v := range c.In {
			if k != "Tags" {
				data[k] = v
			}
		}
		r := &Resource{Type: "NotebookExecution", Key: id, ID: id, ARN: c.arnOf("notebook-execution/"+id, nil), Account: c.Account, Region: c.Region, Data: data, Tags: tagMap(c.In["Tags"]), Created: now, Updated: now}
		if len(r.Tags) == 0 {
			r.Tags = nil
		}
		c.Put(r)
		return map[string]any{"NotebookExecutionId": id}, nil
	})
	Override("emr", "DescribeNotebookExecution", func(c *Call) (map[string]any, error) {
		r, err := emrFindNotebook(c, str(c.In["NotebookExecutionId"]))
		if err != nil {
			return nil, err
		}
		return map[string]any{"NotebookExecution": emrNotebookOut(r, false)}, nil
	})
	Override("emr", "StopNotebookExecution", func(c *Call) (map[string]any, error) {
		r, err := emrFindNotebook(c, str(c.In["NotebookExecutionId"]))
		if err != nil {
			return nil, err
		}
		if st := emrNotebookState(r); st != "START_PENDING" && st != "STARTING" && st != "RUNNING" {
			return nil, emrEditorsf(emrEditors, "Unable to stop Execution because it is in %s state", st)
		}
		Begin(r, "stop")
		r.Data["_stop"] = true
		r.Updated = c.now()
		c.Put(r)
		return map[string]any{}, nil
	})
	Override("emr", "ListNotebookExecutions", func(c *Call) (map[string]any, error) {
		if s := str(c.In["Status"]); s != "" && !slices.Contains(emrNotebookStates, s) {
			return nil, emrEditorsf(emrEditors, "Invalid Execution Status: %s", s)
		}
		rs := c.List("NotebookExecution")
		sort.SliceStable(rs, func(i, j int) bool { return rs[i].Created.After(rs[j].Created) }) // newest first
		from, hasFrom := emrTime(c.In["From"])
		to, hasTo := emrTime(c.In["To"])
		var out []any
		for _, r := range rs {
			o := emrNotebookOut(r, true)
			if s := str(c.In["Status"]); s != "" && o["Status"] != s || str(c.In["EditorId"]) != "" && o["EditorId"] != c.In["EditorId"] ||
				str(c.In["ExecutionEngineId"]) != "" && o["ExecutionEngineId"] != c.In["ExecutionEngineId"] || hasFrom && r.Created.Before(from) || hasTo && r.Created.After(to) {
				continue
			}
			out = append(out, o)
		}
		page, next, ok := emrPage(c.Op, out, str(c.In["Marker"]), 50)
		if !ok {
			return nil, emrVal("Marker '%s' is not valid.", str(c.In["Marker"]))
		}
		res := map[string]any{"NotebookExecutions": orEmpty(page)}
		if next != "" {
			res["Marker"] = next
		}
		return res, nil
	})

	// ---- interactive sessions
	Override("emr", "StartSession", func(c *Call) (map[string]any, error) {
		cl, err := emrFind(c, str(c.In["ClusterId"]))
		if err != nil {
			return nil, err
		}
		if emrTerminated(cl) {
			return nil, emrReq("InvalidClusterState", "Cluster %s is not in a state that accepts sessions.", cl.ID)
		}
		id := "e-" + core.RandString(13, core.UpperNum)
		now := c.now()
		data := map[string]any{"ClusterId": cl.ID}
		for k, v := range c.In {
			if k != "Tags" && k != "ClusterId" && k != "ClientRequestToken" {
				data[k] = v
			}
		}
		r := &Resource{Type: "Session", Key: cl.ID + "/" + id, ID: id, ARN: c.arnOf("cluster/"+cl.ID+"/session/"+id, nil), Account: c.Account, Region: c.Region, Data: data, Tags: tagMap(c.In["Tags"]), Created: now, Updated: now}
		c.Put(r)
		return map[string]any{"Id": id, "ClusterId": cl.ID, "Arn": r.ARN, "AccountId": c.Account, "State": "STARTING"}, nil
	})
	Override("emr", "ListSessions", func(c *Call) (map[string]any, error) {
		cl, err := emrFind(c, str(c.In["ClusterId"]))
		if err != nil {
			return nil, err
		}
		states := asList(c.In["SessionStates"])
		var out []any
		for _, r := range c.List("Session") {
			if r.Data["ClusterId"] != cl.ID {
				continue
			}
			if o := emrSessionOut(r); len(states) == 0 || slices.Contains(states, o["State"]) {
				out = append(out, o)
			}
		}
		return map[string]any{"Sessions": orEmpty(out)}, nil
	})
	Override("emr", "GetSession", func(c *Call) (map[string]any, error) {
		r, err := emrFindSession(c)
		if err != nil {
			return nil, err
		}
		return map[string]any{"Session": emrSessionOut(r)}, nil
	})
	Override("emr", "GetSessionEndpoint", func(c *Call) (map[string]any, error) {
		r, err := emrFindSession(c)
		if err != nil {
			return nil, err
		}
		if st := emrSessionState(r); st == "TERMINATING" || st == "TERMINATED" || st == "FAILED" {
			return nil, emrReq("InvalidSessionState", "Session %s is in %s state and has no endpoint.", r.ID, st)
		}
		return map[string]any{"Endpoint": "https://" + strings.ToLower(r.ID) + ".sessions." + c.Region + ".compute.localhost", "AuthToken": core.RandHex(16),
			"AuthTokenExpirationTime": c.now().Add(time.Hour).Format(timeFmt)}, nil
	})
	Override("emr", "TerminateSession", func(c *Call) (map[string]any, error) {
		r, err := emrFindSession(c)
		if err != nil {
			return nil, err
		}
		if r.Data["_term"] == nil {
			Begin(r, "term")
			r.Data["_term"] = true
			r.Updated = c.now()
			c.Put(r)
		}
		return map[string]any{"ClusterId": r.Data["ClusterId"], "SessionId": r.ID, "State": "TERMINATING"}, nil
	})
	Override("emr", "GetClusterSessionCredentials", func(c *Call) (map[string]any, error) {
		cl := c.Get("Cluster", str(c.In["ClusterId"]))
		if cl == nil {
			return nil, emrReq("InvalidClusterId", "Cluster id is not valid.")
		}
		return map[string]any{"Credentials": map[string]any{"UsernamePassword": map[string]any{"Username": "emr-" + strings.ToLower(cl.ID[2:8]), "Password": core.RandHex(12)}},
			"ExpiresAt": c.now().Add(time.Hour).Format(timeFmt)}, nil
	})

	// ---- persistent application UIs
	Override("emr", "CreatePersistentAppUI", func(c *Call) (map[string]any, error) {
		arn := str(c.In["TargetResourceArn"])
		id := arn[strings.LastIndex(arn, "/")+1:]
		if _, _, _, res, ok := core.ParseARN(arn); !ok || !strings.HasPrefix(res, "cluster/") {
			return nil, emrVal("'%s' is not valid.", arn)
		}
		if c.Get("Cluster", id) == nil {
			return nil, emrVal("Cluster id is not valid.")
		}
		pid := "pau-" + core.RandHex(8)
		now := c.now()
		c.Put(&Resource{Type: "PersistentAppUI", Key: pid, ID: pid, Account: c.Account, Region: c.Region, Created: now, Updated: now, Tags: tagMap(c.In["Tags"]),
			Data: map[string]any{"TargetResourceArn": arn}})
		return map[string]any{"PersistentAppUIId": pid, "RuntimeRoleEnabledCluster": false}, nil
	})
	Override("emr", "DescribePersistentAppUI", func(c *Call) (map[string]any, error) {
		id := str(c.In["PersistentAppUIId"])
		r := c.Get("PersistentAppUI", id)
		if r == nil {
			return nil, emrEditorsf("EMRProfilers", "PersistentAppUI with ID '%s' does not exist", id)
		}
		return map[string]any{"PersistentAppUI": map[string]any{"PersistentAppUIId": id, "PersistentAppUITypeList": []any{"SHS"}, "PersistentAppUIStatus": "ATTACHED",
			"AuthorId": "arn:aws:iam::" + c.Account + ":root", "CreationTime": r.Created.Format(timeFmt), "LastModifiedTime": r.Updated.Format(timeFmt), "Tags": []any{}}}, nil
	})
	Override("emr", "GetPersistentAppUIPresignedURL", func(c *Call) (map[string]any, error) {
		if t := str(c.In["PersistentAppUIType"]); t != "SHS" && t != "TEZ" && t != "YTS" {
			return nil, emrVal("PersistentAppUIType is not valid.")
		}
		id := str(c.In["PersistentAppUIId"])
		pr := c.Get("PersistentAppUI", id)
		if pr == nil {
			return nil, emrVal("ProfilerId is not valid.")
		}
		// The URL is not ready for the first moments after create.
		if c.now().Sub(pr.Created) <= 3*time.Second {
			return map[string]any{"PresignedURLReady": false}, nil
		}
		return map[string]any{"PresignedURLReady": true, "PresignedURL": "https://" + id + ".persistent-ui." + c.Region + ".localhost/shs?token=" + core.RandHex(12) + emrExpiry(c)}, nil
	})
	Override("emr", "GetOnClusterAppUIPresignedURL", func(c *Call) (map[string]any, error) {
		id := str(c.In["ClusterId"])
		cl := c.Get("Cluster", id)
		if cl == nil {
			return nil, emrVal("Cluster id '%s' is not valid.", id)
		}
		if emrTerminated(cl) {
			return nil, emrVal("A presigned URL can only be created for an active cluster.")
		}
		return map[string]any{"PresignedURLReady": true, "PresignedURL": "https://" + strings.ToLower(id) + ".on-cluster-ui." + c.Region + ".localhost/?token=" + core.RandHex(12) + emrExpiry(c)}, nil
	})

	// ---- release catalog
	Override("emr", "ListReleaseLabels", func(c *Call) (map[string]any, error) {
		f := mapOf(c.In["Filters"])
		prefix := str(f["Prefix"])
		var out []any
		for _, l := range emrReleaseLabels {
			if strings.HasPrefix(l, prefix) {
				out = append(out, l)
			}
		}
		size := 100
		if n, ok := intOf(c.In["MaxResults"]); ok && n > 0 {
			size = min(n, 100)
		}
		page, next, ok := emrPage(c.Op, out, str(c.In["NextToken"]), size)
		if !ok {
			return nil, emrReq("InvalidInputParameter", "The next token isn't valid.")
		}
		res := map[string]any{"ReleaseLabels": orEmpty(page)}
		if next != "" {
			res["NextToken"] = next
		}
		return res, nil
	})
	Override("emr", "DescribeReleaseLabel", func(c *Call) (map[string]any, error) {
		l := str(c.In["ReleaseLabel"])
		if l == "" {
			return nil, emrReq("InvalidInputParameter", "The release label can't be empty.")
		}
		if !slices.Contains(emrReleaseLabels, l) {
			return nil, emrReq("InvalidInputParameter", "The release label isn't valid.")
		}
		var apps []any
		for _, n := range core.SortedKeys(emrVersionsOf(l)) {
			apps = append(apps, map[string]any{"Name": n, "Version": emrVersionsOf(l)[n]})
		}
		res := map[string]any{"ReleaseLabel": l, "Applications": orEmpty(apps)}
		if os := emrOSReleases[l]; os != nil {
			var rel []any
			for _, o := range os {
				rel = append(rel, map[string]any{"Label": o})
			}
			res["AvailableOSReleases"] = rel
		}
		return res, nil
	})
	Override("emr", "ListSupportedInstanceTypes", func(c *Call) (map[string]any, error) {
		l := str(c.In["ReleaseLabel"])
		if !slices.Contains(emrReleaseLabels, l) {
			if l == "" {
				l = "null"
			}
			return nil, emrReq("INVALID_RELEASE_LABEL", "The supplied release label is invalid: %s.", l)
		}
		page, next, ok := emrPage(c.Op, emrSupported(l), str(c.In["Marker"]), 50)
		if !ok {
			return nil, emrReq("MalformedMarker", "Marker '%s' is not valid.", str(c.In["Marker"]))
		}
		res := map[string]any{"SupportedInstanceTypes": orEmpty(page)}
		if next != "" {
			res["Marker"] = next
		}
		return res, nil
	})
}

// emrExpiry is the signing time and lifetime (one hour) of a presigned UI link.
func emrExpiry(c *Call) string {
	return "&X-Amz-Date=" + c.now().Format("20060102T150405Z") + "&X-Amz-Expires=3600"
}
