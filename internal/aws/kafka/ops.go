package kafka

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/nrndev/pogi/internal/core"
)

// ---- paging ----

// paged answers a list call: maxResults is 1 to 100 and nextToken one this
// service handed out (the offset, encoded), as MSK checks them.
func paged(r *http.Request, key string, items []any) (doc, error) {
	q, start, size := r.URL.Query(), 0, 100
	if v := q.Get("maxResults"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 100 {
			return nil, badParam("maxResults")
		}
		size = n
	}
	if v := q.Get("nextToken"); v != "" {
		b, err := base64.RawURLEncoding.DecodeString(v)
		n, err2 := strconv.Atoi(strings.TrimPrefix(string(b), "pogi:"))
		if err != nil || err2 != nil || !strings.HasPrefix(string(b), "pogi:") || n < 0 {
			return nil, badParam("nextToken")
		}
		start = n
	}
	start = min(start, len(items))
	end := min(start+size, len(items))
	out := doc{key: append([]any{}, items[start:end]...)}
	if end < len(items) {
		out["nextToken"] = base64.RawURLEncoding.EncodeToString([]byte("pogi:" + strconv.Itoa(end)))
	}
	return out, nil
}

// ---- versions ----

// catalog is MSK's list of Kafka versions, as AWS answers ListKafkaVersions.
var catalog = [][2]string{{"1.1.1", "DEPRECATED"}, {"2.1.0", "DEPRECATED"}, {"2.2.1", "DEPRECATED"}, {"2.3.1", "DEPRECATED"}, {"2.4.1", "DEPRECATED"},
	{"2.4.1.1", "DEPRECATED"}, {"2.5.1", "DEPRECATED"}, {"2.6.0", "DEPRECATED"}, {"2.6.1", "DEPRECATED"}, {"2.6.2", "DEPRECATED"}, {"2.6.3", "DEPRECATED"},
	{"2.7.0", "DEPRECATED"}, {"2.7.1", "DEPRECATED"}, {"2.7.2", "DEPRECATED"}, {"2.8.0", "DEPRECATED"}, {"2.8.1", "DEPRECATED"}, {"2.8.2.tiered", "DEPRECATED"},
	{"3.1.1", "DEPRECATED"}, {"3.2.0", "DEPRECATED"}, {"3.3.1", "DEPRECATED"}, {"3.3.2", "DEPRECATED"}, {"3.4.0", "DEPRECATED"}, {"3.5.1", "DEPRECATED"},
	{"3.6.0", "ACTIVE"}, {"3.6.0.1", "DEPRECATED"}, {"3.7.x", "ACTIVE"}, {"3.7.x.kraft", "ACTIVE"}, {"3.8.x", "ACTIVE"}, {"3.8.x.kraft", "ACTIVE"},
	{"3.8.link", "DEPRECATED"}, {"3.9.x", "DEPRECATED"}, {"3.9.x", "ACTIVE"}, {"3.9.x.kraft", "ACTIVE"}, {"4.0.x.kraft", "ACTIVE"}, {"4.1.x.kraft", "ACTIVE"}, {"4.2.x.kraft", "DEPRECATED"}, {"4.2.x.kraft", "ACTIVE"}}

// creatable are the versions a new Standard cluster may name.
const creatable = "3.8.x, 3.8.x.kraft, 3.9.x, 3.9.x.kraft, 4.0.x.kraft, 4.1.x.kraft"

// upgrades are the versions MSK lets each version move to, as AWS lists them (a version may be listed twice).
var upgrades = []struct {
	source  string
	targets []string
}{
	{"3.9.x", []string{"3.9.x.kraft"}},
	{"3.9.x.kraft", []string{"4.1.x.kraft", "4.0.x.kraft"}},
	{"3.8.x", []string{"3.9.x"}},
	{"3.8.link", []string{}},
	{"3.7.x.kraft", []string{"4.1.x.kraft", "3.8.x.kraft", "3.9.x.kraft", "4.0.x.kraft"}},
	{"2.4.1.1", []string{"3.6.0", "3.7.x", "3.8.x", "3.9.x"}},
	{"3.3.2", []string{"3.6.0", "3.7.x", "3.8.x", "3.9.x"}},
	{"3.5.1", []string{"3.6.0", "3.7.x", "3.8.x", "3.9.x"}},
	{"3.6.0", []string{"3.7.x", "3.8.x", "3.9.x"}},
	{"3.1.1", []string{"3.6.0", "3.7.x", "3.8.x", "3.9.x"}},
	{"3.2.0", []string{"3.6.0", "3.7.x", "3.8.x", "3.9.x"}},
	{"4.2.x.kraft", []string{}},
	{"3.3.1", []string{"3.6.0", "3.7.x", "3.8.x", "3.9.x"}},
	{"3.4.0", []string{"3.6.0", "3.7.x", "3.8.x", "3.9.x"}},
	{"2.1.0", []string{"3.6.0", "3.7.x", "3.8.x", "3.9.x"}},
	{"2.8.2.tiered", []string{"3.6.0", "3.7.x", "3.8.x", "3.9.x"}},
	{"3.9.x.kraft", []string{"4.2.x.kraft"}},
	{"2.6.2", []string{"3.6.0", "3.7.x", "3.8.x", "3.9.x"}},
	{"2.7.1", []string{"3.6.0", "3.7.x", "3.8.x", "3.9.x"}},
	{"2.8.0", []string{"3.6.0", "3.7.x", "3.8.x", "3.9.x"}},
	{"2.6.3", []string{"3.6.0", "3.7.x", "3.8.x", "3.9.x"}},
	{"2.7.2", []string{"3.6.0", "3.7.x", "3.8.x", "3.9.x"}},
	{"2.8.1", []string{"3.6.0", "3.7.x", "3.8.x", "3.9.x"}},
	{"2.5.1", []string{"3.6.0", "3.7.x", "3.8.x", "3.9.x"}},
	{"2.6.0", []string{"3.6.0", "3.7.x", "3.8.x", "3.9.x"}},
	{"2.6.1", []string{"3.6.0", "3.7.x", "3.8.x", "3.9.x"}},
	{"2.7.0", []string{"3.6.0", "3.7.x", "3.8.x", "3.9.x"}},
	{"3.6.0", []string{"3.9.x", "3.8.x"}},
	{"2.3.1", []string{"3.6.0", "3.7.x", "3.8.x", "3.9.x"}},
	{"2.4.1", []string{"3.6.0", "3.7.x", "3.8.x", "3.9.x"}},
	{"4.2.x.kraft", []string{}},
	{"2.2.1", []string{"3.6.0", "3.7.x", "3.8.x", "3.9.x"}},
	{"4.0.x.kraft", []string{"4.1.x.kraft"}},
	{"4.1.x.kraft", []string{}},
	{"3.8.x.kraft", []string{"4.1.x.kraft", "3.9.x.kraft", "4.0.x.kraft"}},
	{"3.7.x", []string{"3.8.x", "3.9.x"}},
	{"3.8.x", []string{"3.9.x"}},
	{"3.9.x", []string{"3.9.x.kraft"}},
	{"1.1.1", []string{}},
}

func listVersions(_ *core.Ctx, r *http.Request, _ *cluster, _ doc) (any, error) {
	out := []any{}
	for _, v := range catalog {
		out = append(out, doc{"version": v[0], "status": v[1]})
	}
	return paged(r, "kafkaVersions", out)
}

// compatibleVersions offers each version's upgrades (those of the cluster's
// version for a cluster).
func (s *Service) compatibleVersions(c *core.Ctx, r *http.Request, _ *cluster, _ doc) (any, error) {
	only := ""
	if arn := r.URL.Query().Get("clusterArn"); arn != "" {
		cl, err := s.clusterOf(c, r, arn)
		if err != nil {
			return nil, err
		}
		only = str(object(cl.Doc["currentBrokerSoftwareInfo"])["kafkaVersion"])
	}
	out, targets := []any{}, []string{}
	for _, u := range upgrades {
		switch {
		case only == "":
			out = append(out, doc{"sourceVersion": u.source, "targetVersions": u.targets})
		case u.source == only:
			targets = append(targets, u.targets...)
		}
	}
	if only != "" {
		slices.Sort(targets)
		out = append(out, doc{"sourceVersion": only, "targetVersions": slices.Compact(targets)})
	}
	return doc{"compatibleKafkaVersions": out}, nil
}

// ---- cluster policy ----

func (s *Service) putClusterPolicy(_ *core.Ctx, _ *http.Request, cl *cluster, in doc) (any, error) {
	text := str(in["policy"])
	var p struct{ Statement []doc }
	if text == "" || json.Unmarshal([]byte(text), &p) != nil || len(p.Statement) == 0 {
		return nil, invalid("The cluster policy is not valid. Malformed policy document")
	}
	for _, st := range p.Statement {
		for _, k := range []string{"Effect", "Principal", "Action", "Resource"} {
			if st[k] == nil {
				return nil, invalid("The cluster policy is not valid. Missing required field %s", k)
			}
		}
	}
	if v, has := in["currentVersion"]; cl.Policy != "" {
		switch {
		case !has:
			return nil, invalid("Current cluster policy version needed for Update")
		case v != cl.PolicyVersion && !versionRe.MatchString(str(v)):
			return nil, badParam("currentVersion")
		case v != cl.PolicyVersion:
			return nil, invalid("The version of the cluster policy isn\u2019t current. Check the current version and try again.")
		}
	}
	var compact bytes.Buffer // MSK keeps the document as compact JSON, key order kept
	json.Compact(&compact, []byte(text))
	cl.Policy, cl.PolicyVersion = compact.String(), version()
	return doc{"currentVersion": cl.PolicyVersion}, nil
}

func getClusterPolicy(_ *core.Ctx, _ *http.Request, cl *cluster, _ doc) (any, error) {
	if cl.Policy == "" {
		return nil, missing("clusterArn")
	}
	return doc{"currentVersion": cl.PolicyVersion, "policy": cl.Policy}, nil
}

func deleteClusterPolicy(_ *core.Ctx, _ *http.Request, cl *cluster, _ doc) (any, error) {
	if cl.Policy == "" {
		return nil, missing("clusterArn")
	}
	cl.Policy, cl.PolicyVersion = "", ""
	return doc{}, nil
}

// ---- more updates: metadata at once, like the others ----

// updated runs an update that sets members of the cluster: its operation
// shows the old values as source and the new as target (the keys of set).
func updated(cl *cluster, in doc, typ string, set map[string]any, move func(source, target doc)) (any, error) {
	source, target := doc{}, doc{}
	move(source, target)
	out, err := changed(cl, in, typ, source, target)
	if err == nil {
		maps.Copy(cl.Doc, set)
	}
	return out, err
}

func updateConnectivity(_ *core.Ctx, _ *http.Request, cl *cluster, in doc) (any, error) {
	ci := object(in["connectivityInfo"])
	if ci == nil {
		return nil, invalid("connectivityInfo is required.")
	}
	bn := object(cl.Doc["brokerNodeGroupInfo"])
	out, err := changed(cl, in, "UPDATE_CONNECTIVITY", doc{"connectivityInfo": bn["connectivityInfo"]}, doc{"connectivityInfo": ci})
	if err == nil {
		bn["connectivityInfo"] = ci
	}
	return out, err
}

func updateMonitoring(_ *core.Ctx, _ *http.Request, cl *cluster, in doc) (any, error) {
	d, source, target, set := cl.Doc, doc{}, doc{}, doc{}
	for _, k := range []string{"enhancedMonitoring", "openMonitoring", "loggingInfo"} {
		if v, ok := in[k]; ok {
			source[k], target[k], set[k] = d[k], v, v
		}
	}
	out, err := changed(cl, in, "UPDATE_MONITORING", source, target)
	if err == nil {
		maps.Copy(d, set)
	}
	return out, err
}

func updateSecurity(_ *core.Ctx, _ *http.Request, cl *cluster, in doc) (any, error) {
	d, source, target, set := cl.Doc, doc{}, doc{}, doc{}
	for _, k := range []string{"clientAuthentication", "encryptionInfo"} {
		if v, ok := in[k]; ok {
			source[k], target[k], set[k] = d[k], v, v
		}
	}
	out, err := changed(cl, in, "UPDATE_SECURITY", source, target)
	if err == nil {
		for k, v := range set { // merged: an update names only what changes
			if old, ok := d[k].(doc); ok {
				mergeInto(old, v.(doc))
			} else {
				d[k] = v
			}
		}
	}
	return out, err
}

// mergeInto sets the members of src in dst, deeply.
func mergeInto(dst, src doc) {
	for k, v := range src {
		if a, ok := dst[k].(doc); ok {
			if b, ok := v.(doc); ok {
				mergeInto(a, b)
				continue
			}
		}
		dst[k] = v
	}
}

func updateStorage(_ *core.Ctx, _ *http.Request, cl *cluster, in doc) (any, error) {
	d := cl.Doc
	ebs := child(child(object(d["brokerNodeGroupInfo"]), "storageInfo"), "ebsStorageInfo")
	source := doc{"storageMode": d["storageMode"], "volumeSizeGB": ebs["volumeSize"], "provisionedThroughput": ebs["provisionedThroughput"]}
	target := doc{}
	for _, k := range []string{"storageMode", "volumeSizeGB", "provisionedThroughput"} {
		if v, ok := in[k]; ok {
			target[k] = v
		}
	}
	out, err := changed(cl, in, "UPDATE_STORAGE", source, target)
	if err == nil {
		if v, ok := in["storageMode"]; ok {
			d["storageMode"] = v
		}
		if v, ok := in["volumeSizeGB"]; ok {
			ebs["volumeSize"] = v
		}
		if v, ok := in["provisionedThroughput"]; ok {
			ebs["provisionedThroughput"] = v
		}
	}
	return out, err
}

func updateRebalancing(_ *core.Ctx, _ *http.Request, cl *cluster, in doc) (any, error) {
	rb := object(in["rebalancing"])
	if rb == nil {
		return nil, invalid("rebalancing is required.")
	}
	out, err := changed(cl, in, "UPDATE_REBALANCING", doc{"rebalancing": cl.Doc["rebalancing"]}, doc{"rebalancing": rb})
	if err == nil {
		cl.Doc["rebalancing"] = rb
	}
	return out, err
}

// ponytail: the broker is not restarted; the operation completes at once.
func rebootBroker(_ *core.Ctx, _ *http.Request, cl *cluster, in doc) (any, error) {
	ids := list(in["brokerIds"])
	if cl.Doc["state"] != "ACTIVE" {
		return nil, invalid(activeOnly)
	}
	if len(ids) != 1 {
		return nil, invalid("Specify exactly one broker ID to reboot.")
	}
	if n, err := strconv.Atoi(str(ids[0])); err != nil || n < 1 || n > num(cl.Doc["numberOfBrokerNodes"]) {
		return nil, invalid("The broker ID %v does not exist in the cluster.", ids[0])
	}
	d := cl.Doc
	at := now()
	op := doc{"clusterArn": d["clusterArn"], "operationArn": arnOf(d, "cluster-operation") + "/" + core.UUID(), "operationType": "REBOOT_NODE",
		"operationState": "REBOOT_COMPLETE", "creationTime": at, "endTime": at, "sourceClusterInfo": doc{}, "targetClusterInfo": doc{}}
	cl.Ops = append(cl.Ops, op)
	return doc{"clusterArn": d["clusterArn"], "clusterOperationArn": op["operationArn"]}, nil
}

// ---- client VPC connections of a cluster ----

func (s *Service) listClientVpcConnections(_ *core.Ctx, r *http.Request, cl *cluster, _ doc) (any, error) {
	out := []any{}
	for _, arn := range core.SortedKeys(s.st.VPCs) {
		if v := s.st.VPCs[arn]; v["targetClusterArn"] == cl.Doc["clusterArn"] {
			out = append(out, doc{"vpcConnectionArn": arn, "authentication": v["authentication"], "creationTime": v["creationTime"], "state": v["state"], "owner": v["owner"]})
		}
	}
	return paged(r, "clientVpcConnections", out)
}

func (s *Service) rejectClientVpcConnection(_ *core.Ctx, _ *http.Request, cl *cluster, in doc) (any, error) {
	arn := str(in["vpcConnectionArn"])
	if v := s.st.VPCs[arn]; v == nil || v["targetClusterArn"] != cl.Doc["clusterArn"] {
		return nil, missing("vpcConnectionArn")
	} else {
		v["state"] = "REJECTED"
	}
	return doc{}, nil
}

// ---- replicators ----

var (
	vpcArnRe   = regexp.MustCompile(`^arn:aws[a-z-]*:kafka:[a-z0-9-]+:\d{12}:vpc-connection/\d{12}/[^/]+/[^/]+$`)
	roleArnRe  = regexp.MustCompile(`^arn:aws[a-z-]*:iam::(\d{12}):role/.+$`)
	replArnRe  = regexp.MustCompile(`^arn:aws[a-z-]*:kafka:[a-z0-9-]+:(\d{12}):replicator/[^/]+/[^/]+$`)
	uuidSuffix = regexp.MustCompile(`(^[0-9a-f-]{36})-\d+$`)
	nameChars  = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z-]*$`)
	versionRe  = regexp.MustCompile(`^K[0-9A-Z]{13}$`)
)

// alias is the name MSK gives a cluster inside a replicator: the start of its
// name and the end of its id.
func alias(arn string) string {
	p := strings.Split(arn, "/")
	if len(p) < 3 {
		return arn
	}
	id := uuidSuffix.ReplaceAllString(p[2], "$1") // the region's number after the id is not part of it
	return p[1][:min(len(p[1]), 28)] + "-" + id[max(0, len(id)-12):]
}

// replicatorOf finds the replicator the path names: 400 for a malformed ARN, 404 for one that is not there.
func (s *Service) replicatorOf(c *core.Ctx, arn string) (doc, error) {
	m := replArnRe.FindStringSubmatch(arn)
	if m == nil {
		return nil, bad(400, "BadRequestException", "replicatorArn", "The provided value is not valid.")
	}
	if d := s.st.Replicators[arn]; d != nil && m[1] == c.Account {
		return d, nil
	}
	msg := missingMsg
	if m[1] == c.Account {
		msg = "Invalid parameter replicatorArn: " + missingMsg
	}
	return nil, bad(404, "NotFoundException", "replicatorArn", msg)
}

func badRegex(param string, in any) error {
	for _, x := range list(in) {
		if _, err := regexp.Compile(str(x)); err != nil {
			return bad(400, "BadRequestException", param, "The regex \""+str(x)+"\" is invalid.")
		}
	}
	return nil
}

func (s *Service) createReplicator(c *core.Ctx, _ *http.Request, _ *cluster, in doc) (any, error) {
	name := str(in["replicatorName"])
	clusters := list(in["kafkaClusters"])
	switch {
	case !nameChars.MatchString(name) || len(name) > 128:
		return nil, bad(400, "BadRequestException", "replicatorName", "The resource name contains too many or too few characters")
	case len(clusters) != 2:
		return nil, bad(400, "BadRequestException", "kafkaClusters", "Too many or too few kafka clusters specified.")
	}
	if m := roleArnRe.FindStringSubmatch(str(in["serviceExecutionRoleArn"])); m == nil || m[1] != c.Account {
		return nil, core.Errorf(403, "AccessDeniedException", "Cross-account pass role is not allowed.")
	}
	arns := []string{}
	for _, k := range clusters {
		kc := object(k)
		if n := len(list(object(kc["vpcConfig"])["subnetIds"])); n < 2 || n > 3 {
			return nil, bad(400, "BadRequestException", "subnetIds", "Too many or too few subnet ids specified.")
		}
		arns = append(arns, str(object(kc["amazonMskCluster"])["mskClusterArn"]))
	}
	if arns[0] == arns[1] {
		return nil, bad(400, "BadRequestException", "kafkaClusters", "Kafka cluster list contains duplicate cluster ARNs. Please ensure all the cluster ARNs are unique.")
	}
	for _, i := range list(in["replicationInfoList"]) {
		info := object(i)
		for param, v := range map[string]any{"topicsToReplicate": object(info["topicReplication"])["topicsToReplicate"], "topicsToExclude": object(info["topicReplication"])["topicsToExclude"],
			"consumerGroupsToReplicate": object(info["consumerGroupReplication"])["consumerGroupsToReplicate"], "consumerGroupsToExclude": object(info["consumerGroupReplication"])["consumerGroupsToExclude"]} {
			if err := badRegex(param, v); err != nil {
				return nil, err
			}
		}
	}
	for _, d := range s.st.Replicators {
		if d["replicatorName"] == name && strings.HasPrefix(str(d["replicatorArn"]), c.ARN("kafka", "replicator/")) {
			return nil, bad(409, "ConflictException", "replicatorName", "A resource with this name already exists.")
		}
	}
	if err := checkTags(in["tags"]); err != nil {
		return nil, err
	}

	aliases := map[string]string{}
	for i, k := range clusters {
		kc := object(k)
		aliases[arns[i]] = alias(arns[i])
		kc["kafkaClusterAlias"] = aliases[arns[i]]
		def(object(kc["vpcConfig"]), "securityGroupIds", []any{})
	}
	infos := []any{}
	for _, i := range list(in["replicationInfoList"]) {
		info := object(i)
		info["sourceKafkaClusterAlias"], info["targetKafkaClusterAlias"] = aliases[str(info["sourceKafkaClusterArn"])], aliases[str(info["targetKafkaClusterArn"])]
		delete(info, "sourceKafkaClusterArn")
		delete(info, "targetKafkaClusterArn")
		fillInfo(info)
		infos = append(infos, info)
	}
	arn := c.ARN("kafka", "replicator/"+name+"/"+core.UUID()+"-2")
	d := doc{"replicatorArn": arn, "replicatorName": name, "creationTime": now(), "replicatorState": "RUNNING", "currentVersion": version(),
		"kafkaClusters": clusters, "serviceExecutionRoleArn": in["serviceExecutionRoleArn"], "replicationInfoList": infos, "tags": maps.Clone(object(in["tags"])), "isReplicatorReference": false}
	if in["description"] != nil {
		d["replicatorDescription"] = in["description"]
	}
	if in["logDelivery"] != nil {
		d["logDelivery"] = in["logDelivery"]
	}
	if d["tags"].(doc) == nil {
		d["tags"] = doc{}
	}
	for _, a := range arns { // a cluster pogi does not have: the replicator fails, as MSK's does
		if s.st.Clusters[a] == nil {
			d["replicatorState"] = "FAILED"
			d["stateInfo"] = doc{"code": "InvalidInput.InvalidKafkaCluster", "message": "The specified Amazon MSK Cluster does not exist. Cluster ARN: " + a}
			break
		}
	}
	if iam, ok := s.hub.Service("iam").(interface {
		RoleExists(account, name string) bool
	}); ok && d["replicatorState"] == "RUNNING" {
		role := str(in["serviceExecutionRoleArn"])
		if !iam.RoleExists(c.Account, role[strings.LastIndexByte(role, '/')+1:]) {
			d["replicatorState"] = "FAILED"
			d["stateInfo"] = doc{"code": "InvalidInput.InvalidServiceExecutionRole", "message": "The service execution role cannot be assumed by the replicator: " + role}
		}
	}
	s.st.Replicators[arn] = d
	return doc{"replicatorArn": arn, "replicatorName": name, "replicatorState": "CREATING"}, nil
}

// fillInfo sets the defaults MSK shows for the parts of a replication info.
func fillInfo(info doc) {
	def(info, "targetCompressionType", "NONE")
	t := child(info, "topicReplication")
	def(t, "topicsToExclude", []any{})
	def(t, "copyTopicConfigurations", true)
	def(t, "copyAccessControlListsForTopics", true)
	def(t, "detectAndCopyNewTopics", true)
	def(t, "startingPosition", doc{"type": "LATEST"})
	def(t, "topicNameConfiguration", doc{"type": "PREFIXED_WITH_SOURCE_CLUSTER_ALIAS"})
	g := child(info, "consumerGroupReplication")
	def(g, "consumerGroupsToExclude", []any{})
	def(g, "detectAndCopyNewConsumerGroups", true)
	def(g, "synchroniseConsumerGroupOffsets", true)
	def(g, "consumerGroupOffsetSyncMode", "LEGACY")
}

func (s *Service) describeReplicator(c *core.Ctx, r *http.Request, _ *cluster, _ doc) (any, error) {
	return s.replicatorOf(c, r.PathValue("arn"))
}

func (s *Service) deleteReplicator(c *core.Ctx, r *http.Request, _ *cluster, _ doc) (any, error) {
	d, err := s.replicatorOf(c, r.PathValue("arn"))
	if err != nil {
		return nil, err
	}
	if v := r.URL.Query().Get("currentVersion"); v != "" && v != d["currentVersion"] {
		return nil, invalid("The version of the replicator isn’t current. Check the current version and try again.")
	}
	delete(s.st.Replicators, str(d["replicatorArn"]))
	return doc{"replicatorArn": d["replicatorArn"], "replicatorState": "DELETING"}, nil
}

func (s *Service) listReplicators(c *core.Ctx, r *http.Request, _ *cluster, _ doc) (any, error) {
	out := []any{}
	for _, arn := range core.SortedKeys(s.st.Replicators) {
		d := s.st.Replicators[arn]
		if !strings.HasPrefix(arn, c.ARN("kafka", "replicator/"+r.URL.Query().Get("replicatorNameFilter"))) {
			continue
		}
		sum := doc{}
		for _, k := range []string{"creationTime", "currentVersion", "isReplicatorReference", "replicatorArn", "replicatorName", "replicatorState", "tags"} {
			sum[k] = d[k]
		}
		clusters, infos := []any{}, []any{}
		for _, k := range list(d["kafkaClusters"]) {
			kc := object(k)
			clusters = append(clusters, doc{"amazonMskCluster": kc["amazonMskCluster"], "kafkaClusterAlias": kc["kafkaClusterAlias"]})
		}
		for _, i := range list(d["replicationInfoList"]) {
			info := object(i)
			infos = append(infos, doc{"sourceKafkaClusterAlias": info["sourceKafkaClusterAlias"], "targetKafkaClusterAlias": info["targetKafkaClusterAlias"]})
		}
		sum["kafkaClustersSummary"], sum["replicationInfoSummaryList"] = clusters, infos
		out = append(out, sum)
	}
	return paged(r, "replicators", out)
}

func (s *Service) updateReplicationInfo(c *core.Ctx, r *http.Request, _ *cluster, in doc) (any, error) {
	arn := r.PathValue("arn")
	if !replArnRe.MatchString(arn) {
		return nil, bad(400, "BadRequestException", "replicatorArn", "The provided value is not valid.")
	}
	for _, k := range []string{"source", "target"} {
		if in[k+"KafkaClusterArn"] == nil && in[k+"KafkaClusterId"] == nil {
			return nil, bad(400, "BadRequestException", k+"KafkaClusterArn", "Must specify either "+k+"KafkaClusterArn or "+k+"KafkaClusterId for the "+k+" cluster.")
		}
	}
	if !versionRe.MatchString(str(in["currentVersion"])) {
		return nil, invalid("Invalid parameter currentVersion.")
	}
	d, err := s.replicatorOf(c, arn)
	if err != nil {
		return nil, err
	}
	if d["replicatorState"] != "RUNNING" {
		return nil, invalid("Invalid parameter replicatorArn: This operation is only valid for resources that are in one of the following states: [RUNNING]")
	}
	if in["currentVersion"] != d["currentVersion"] {
		return nil, invalid("Invalid parameter currentVersion: The version of the connector isn\u2019t current. Check the current version and try again.")
	}
	src, tgt := alias(str(in["sourceKafkaClusterArn"])), alias(str(in["targetKafkaClusterArn"]))
	for _, i := range list(d["replicationInfoList"]) {
		info := object(i)
		if info["sourceKafkaClusterAlias"] == src && info["targetKafkaClusterAlias"] == tgt {
			for _, k := range []string{"topicReplication", "consumerGroupReplication"} {
				if v := object(in[k]); v != nil {
					mergeInto(child(info, k), v)
				}
			}
		}
	}
	d["currentVersion"] = version()
	return doc{"replicatorArn": arn, "replicatorState": "RUNNING"}, nil
}

// ---- tags ----

// checkTags refuses a tag key MSK reserves.
func checkTags(v any) error {
	for k := range object(v) {
		if strings.HasPrefix(strings.ToLower(k), "aws:") {
			return invalid("Invalid tag key. Customers cannot set tag keys starting with aws: (case insensitive)")
		}
	}
	return nil
}

// tags finds the tags of a cluster, VPC connection or replicator by ARN; lock held.
func (s *Service) tags(arn string) (doc, error) {
	if !strings.HasPrefix(arn, "arn:") {
		return nil, invalid("Invalid input resource arn: bad syntax")
	}
	if cl := s.st.Clusters[arn]; cl != nil {
		return child(cl.Doc, "tags"), nil
	}
	if v := s.st.VPCs[arn]; v != nil {
		return child(v, "tags"), nil
	}
	if d := s.st.Replicators[arn]; d != nil {
		return child(d, "tags"), nil
	}
	if s.st.Configs[arn] != nil {
		return nil, invalid("Invalid input resource arn")
	}
	return nil, notFound("Resource was not found")
}

func (s *Service) tagResource(_ *core.Ctx, r *http.Request, _ *cluster, in doc) (any, error) {
	t, err := s.tags(r.PathValue("arn"))
	if err != nil {
		return nil, err
	}
	if err := checkTags(in["tags"]); err != nil {
		return nil, err
	}
	maps.Copy(t, object(in["tags"]))
	return nil, nil
}

func (s *Service) untagResource(_ *core.Ctx, r *http.Request, _ *cluster, _ doc) (any, error) {
	t, err := s.tags(r.PathValue("arn"))
	if err != nil {
		return nil, err
	}
	for _, k := range r.URL.Query()["tagKeys"] {
		delete(t, k)
	}
	return nil, nil
}

func (s *Service) listTags(_ *core.Ctx, r *http.Request, _ *cluster, _ doc) (any, error) {
	t, err := s.tags(r.PathValue("arn"))
	if err != nil {
		return nil, err
	}
	return doc{"tags": t}, nil
}

// ---- operations MSK has that pogi has no broker for ----

// notBuilt answers an operation of a cluster that exists but whose work needs a broker pogi does not run
// here (topics and channels). A ghost or foreign cluster is answered before this is reached.
func notBuilt(c *core.Ctx, _ *http.Request, _ *cluster, _ doc) (any, error) {
	return nil, core.Errorf(501, "NotImplemented", "pogi does not implement MSK %s", c.Op)
}

const brokerMultiple = "The target number of broker nodes must be a multiple of the number of Availability Zones in the Client subnets parameter. For example, for a cluster with subnets in 2 Availability Zones, the target number of brokers must be a multiple of 2."

// creatableVersions are the versions a new cluster may name: those MSK lists as ACTIVE, but for 4.2.
var creatableVersions = []string{"3.6.0", "3.7.x", "3.7.x.kraft", "3.8.x", "3.8.x.kraft", "3.9.x", "3.9.x.kraft", "4.0.x.kraft", "4.1.x.kraft"}

var instanceTypes = []string{"express.m7g.12xlarge", "express.m7g.16xlarge", "express.m7g.2xlarge", "express.m7g.4xlarge", "express.m7g.8xlarge", "express.m7g.large",
	"express.m7g.xlarge", "kafka.m5.12xlarge", "kafka.m5.16xlarge", "kafka.m5.24xlarge", "kafka.m5.2xlarge", "kafka.m5.4xlarge", "kafka.m5.8xlarge", "kafka.m5.large",
	"kafka.m5.xlarge", "kafka.m7g.12xlarge", "kafka.m7g.16xlarge", "kafka.m7g.2xlarge", "kafka.m7g.4xlarge", "kafka.m7g.8xlarge", "kafka.m7g.large", "kafka.m7g.xlarge",
	"kafka.t3.small"}

// subnetsExist says whether EC2 has every subnet; with no EC2 there is nothing to check against.
func (s *Service) subnetsExist(c *core.Ctx, ids []any) bool {
	ec2, ok := s.hub.Service("ec2").(interface {
		VPCOfSubnet(account, region, subnet string) string
	})
	if !ok {
		return true
	}
	for _, id := range ids {
		if ec2.VPCOfSubnet(c.Account, c.Region, str(id)) == "" {
			return false
		}
	}
	return true
}

// keyChecked are the versions MSK names when it refuses a server-properties key.
const keyChecked = "3.7.x.kraft, 4.1.x.kraft, 3.9.x, 3.6.0, 3.8.x.kraft, 3.9.x.kraft, 3.7.x, 3.8.x, 4.2.x, 3.8.x, 3.9.x, 4.0.x.kraft"

// reserved are the properties MSK sets itself.
var reserved = []string{"broker.id", "zookeeper.connect", "listeners", "advertised.listeners", "log.dirs", "inter.broker.listener.name",
	"listener.security.protocol.map", "process.roles", "node.id", "controller.quorum.voters"}

// checkProperties refuses server properties MSK does not take: a line that is no key=value pair, or a
// property MSK sets itself. The refusal is a JSON array with an entry for each, as MSK's is.
// ponytail: an unknown key is accepted; pogi has no list of Kafka's properties.
func checkProperties(b64 any) error {
	raw, err := base64.StdEncoding.DecodeString(str(b64))
	if err != nil {
		return invalid("serverProperties is not valid base64.")
	}
	bad := []string{}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			key, value, _ = strings.Cut(line, " ")
		}
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		if ok && !slices.Contains(reserved, key) {
			continue
		}
		reason := "Key '" + key + "' is not supported by at least one Apache Kafka version. Key checked against versions: [" + keyChecked + "]"
		bad = append(bad, "{\n  \"name\" : \""+key+"\",\n  \"value\" : \""+value+"\",\n  \"errorMessages\" : [ \""+reason+"\" ]\n}")
	}
	if len(bad) == 0 {
		return nil
	}
	return invalid("%s", "[ "+strings.Join(bad, ", ")+" ]")
}
