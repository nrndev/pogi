// Package kafka emulates Amazon MSK (REST-JSON). With a container engine
// every cluster, provisioned or serverless, is a real Kafka API: one Redpanda
// broker in a container, published on 127.0.0.1. Without one the API still
// answers, as metadata. Configurations, cluster operations, VPC connections
// and SCRAM secret associations are metadata.
package kafka

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nrndev/pogi/internal/core"
	"github.com/nrndev/pogi/internal/docker"
)

// creatingFor is how long a cluster without a broker stays CREATING, so that callers meet the state they will meet on AWS.
const creatingFor = 2 * time.Second

// deletingFor is how long a deleted configuration shows as DELETING.
const deletingFor = 2 * time.Second

// noDocker is the note of a cluster created while Docker was not available.
const noDocker = "Docker is not available: the API works, but no Kafka broker runs behind the bootstrap brokers"

// doc is an API shape as JSON decodes it; resources are kept in this form,
// member names and all, and returned as they are.
type doc = map[string]any

// Service is the MSK emulator.
type Service struct {
	hub  *core.Hub
	mux  *http.ServeMux
	ctx  context.Context // broker starts; ends at Close
	stop context.CancelFunc
	mu   sync.Mutex
	st   state
}

type state struct {
	Clusters    map[string]*cluster `json:"clusters"`       // ARN
	Configs     map[string]*config  `json:"configurations"` // ARN
	VPCs        map[string]doc      `json:"vpcConnections"` // ARN → DescribeVpcConnection's shape
	Replicators map[string]doc      `json:"replicators"`    // ARN → DescribeReplicator's shape
}

func newState() state {
	return state{Clusters: map[string]*cluster{}, Configs: map[string]*config{}, VPCs: map[string]doc{}, Replicators: map[string]doc{}}
}

// cluster is a cluster as DescribeCluster shows it, plus its clusterType (and
// for a serverless one the members of Serverless instead), its operations and
// pogi's side.
type cluster struct {
	Doc           doc                `json:"doc"`
	Ops           []doc              `json:"operations,omitempty"` // ClusterOperationInfo, oldest first
	Secrets       []string           `json:"scramSecrets,omitempty"`
	Policy        string             `json:"policy,omitempty"` // the cluster policy document
	PolicyVersion string             `json:"policyVersion,omitempty"`
	Container     string             `json:"container,omitempty"` // Redpanda; empty: metadata only
	Bootstrap     string             `json:"bootstrap,omitempty"` // 127.0.0.1:<port> of its Kafka API
	Note          string             `json:"pogiNote,omitempty"`
	cancel        context.CancelFunc // stops its broker start
	activeAt      time.Time          // metadata only: when a CREATING cluster turns ACTIVE
}

// config is a configuration as DescribeConfiguration shows it, but for
// latestRevision, and its revisions (DescribeConfigurationRevision's shape
// without arn), oldest first.
type config struct {
	Doc       doc       `json:"doc"`
	Revisions []doc     `json:"revisions"`
	goneAt    time.Time // a DELETING configuration is gone after this
}

// New creates the MSK service.
func New(hub *core.Hub) *Service {
	s := &Service{hub: hub, mux: http.NewServeMux(), st: newState()}
	s.ctx, s.stop = context.WithCancel(context.Background())
	s.routes()
	return s
}

func (s *Service) Info() core.Info {
	return core.Info{Name: "kafka", Cloud: core.AWS, Title: "MSK", Signing: []string{"kafka"}, Protocol: "rest-json"}
}

func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) { s.mux.ServeHTTP(w, r) }

// handler serves one operation with the lock held: cl is the cluster the path
// names (nil when it names none) and in the JSON body. A nil result is 204.
type handler func(c *core.Ctx, r *http.Request, cl *cluster, in doc) (any, error)

func (s *Service) route(pattern, op string, h handler) {
	s.mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		c := core.C(r)
		c.Op = op
		out, err := s.serve(c, r, h)
		switch {
		case err != nil:
			writeError(w, c, err)
		case out == nil:
			core.RESTJSON(w, c, http.StatusNoContent, nil)
		default:
			core.RESTJSON(w, c, http.StatusOK, json.RawMessage(out))
		}
	})
}

func (s *Service) serve(c *core.Ctx, r *http.Request, h handler) ([]byte, error) {
	if err := c.Intercept(); err != nil {
		return nil, err
	}
	in := doc{}
	if b := core.Body(r); len(b) > 0 && (json.Unmarshal(b, &in) != nil || in == nil) {
		return nil, invalid("The request body is not a JSON object")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for arn, cf := range s.st.Configs { // a deleted configuration shows as DELETING for a moment
		if !cf.goneAt.IsZero() && time.Now().After(cf.goneAt) {
			delete(s.st.Configs, arn)
		}
	}
	for _, x := range s.st.Clusters { // metadata clusters finish creating
		if !x.activeAt.IsZero() && time.Now().After(x.activeAt) {
			x.Doc["state"], x.activeAt = "ACTIVE", time.Time{}
		}
	}
	var cl *cluster
	if arn := r.PathValue("cluster"); arn != "" {
		var err error
		if cl, err = s.clusterOf(c, r, arn); err != nil {
			return nil, err
		}
	}
	out, err := h(c, r, cl, in)
	if err != nil || out == nil {
		return nil, err
	}
	return json.Marshal(out) // under the lock: out shares the state's maps
}

func (s *Service) routes() {
	const cl = "/v1/clusters/{cluster}"
	s.route("POST /v1/clusters", "CreateCluster", s.createCluster)
	s.route("POST /api/v2/clusters", "CreateClusterV2", s.createCluster)
	s.route("GET /v1/clusters", "ListClusters", s.listClusters)
	s.route("GET /api/v2/clusters", "ListClustersV2", s.listClusters)
	s.route("GET "+cl, "DescribeCluster", provisioned(describeCluster))
	s.route("GET /api/v2/clusters/{cluster}", "DescribeClusterV2", describeClusterV2)
	s.route("DELETE "+cl, "DeleteCluster", s.deleteCluster)
	s.route("GET "+cl+"/bootstrap-brokers", "GetBootstrapBrokers", bootstrapBrokers)
	s.route("GET "+cl+"/nodes", "ListNodes", provisioned(listNodes))
	s.route("PUT "+cl+"/nodes/count", "UpdateBrokerCount", provisioned(updateBrokerCount))
	s.route("PUT "+cl+"/nodes/storage", "UpdateBrokerStorage", provisioned(updateBrokerStorage))
	s.route("PUT "+cl+"/nodes/type", "UpdateBrokerType", provisioned(updateBrokerType))
	s.route("PUT "+cl+"/configuration", "UpdateClusterConfiguration", provisioned(s.updateClusterConfiguration))
	s.route("PUT "+cl+"/version", "UpdateClusterKafkaVersion", provisioned(s.updateClusterKafkaVersion))
	s.route("GET "+cl+"/operations", "ListClusterOperations", listOperations)
	s.route("GET /v1/operations/{op}", "DescribeClusterOperation", s.describeOperation)
	s.route("GET /api/v2/operations/{op}", "DescribeClusterOperationV2", s.describeOperation)
	s.route("GET /api/v2/clusters/{cluster}/operations", "ListClusterOperationsV2", listOperationsV2)
	s.route("POST "+cl+"/scram-secrets", "BatchAssociateScramSecret", scramSecrets(true))
	s.route("PATCH "+cl+"/scram-secrets", "BatchDisassociateScramSecret", scramSecrets(false))
	s.route("GET "+cl+"/scram-secrets", "ListScramSecrets", listScramSecrets)
	s.route("POST /v1/configurations", "CreateConfiguration", s.createConfiguration)
	s.route("GET /v1/configurations", "ListConfigurations", s.listConfigurations)
	s.route("GET /v1/configurations/{arn}", "DescribeConfiguration", s.describeConfiguration)
	s.route("PUT /v1/configurations/{arn}", "UpdateConfiguration", s.updateConfiguration)
	s.route("DELETE /v1/configurations/{arn}", "DeleteConfiguration", s.deleteConfiguration)
	s.route("GET /v1/configurations/{arn}/revisions", "ListConfigurationRevisions", s.listRevisions)
	s.route("GET /v1/configurations/{arn}/revisions/{rev}", "DescribeConfigurationRevision", s.describeRevision)
	s.route("POST /v1/vpc-connection", "CreateVpcConnection", s.createVpcConnection)
	s.route("GET /v1/vpc-connection/{arn}", "DescribeVpcConnection", s.describeVpcConnection)
	s.route("DELETE /v1/vpc-connection/{arn}", "DeleteVpcConnection", s.deleteVpcConnection)
	s.route("GET /v1/vpc-connections", "ListVpcConnections", s.listVpcConnections)
	s.route("GET /v1/kafka-versions", "ListKafkaVersions", listVersions)
	s.route("GET /v1/compatible-kafka-versions", "GetCompatibleKafkaVersions", s.compatibleVersions)
	s.route("GET "+cl+"/policy", "GetClusterPolicy", getClusterPolicy)
	s.route("PUT "+cl+"/policy", "PutClusterPolicy", s.putClusterPolicy)
	s.route("DELETE "+cl+"/policy", "DeleteClusterPolicy", deleteClusterPolicy)
	s.route("PUT "+cl+"/connectivity", "UpdateConnectivity", provisioned(updateConnectivity))
	s.route("PUT "+cl+"/monitoring", "UpdateMonitoring", provisioned(updateMonitoring))
	s.route("PATCH "+cl+"/security", "UpdateSecurity", provisioned(updateSecurity))
	s.route("PUT "+cl+"/storage", "UpdateStorage", provisioned(updateStorage))
	s.route("PUT "+cl+"/rebalancing", "UpdateRebalancing", provisioned(updateRebalancing))
	s.route("PUT "+cl+"/reboot-broker", "RebootBroker", provisioned(rebootBroker))
	s.route("GET "+cl+"/client-vpc-connections", "ListClientVpcConnections", s.listClientVpcConnections)
	s.route("PUT "+cl+"/client-vpc-connection", "RejectClientVpcConnection", s.rejectClientVpcConnection)
	s.route("POST "+cl+"/channels", "CreateChannel", notBuilt)
	s.route("GET "+cl+"/channels", "ListChannels", notBuilt)
	s.route("GET "+cl+"/channels/{channel}", "DescribeChannel", notBuilt)
	s.route("PUT "+cl+"/channels/{channel}", "UpdateChannel", notBuilt)
	s.route("DELETE "+cl+"/channels/{channel}", "DeleteChannel", notBuilt)
	s.route("POST "+cl+"/topics", "CreateTopic", notBuilt)
	s.route("GET "+cl+"/topics", "ListTopics", notBuilt)
	s.route("GET "+cl+"/topics/{topic}", "DescribeTopic", notBuilt)
	s.route("PUT "+cl+"/topics/{topic}", "UpdateTopic", notBuilt)
	s.route("DELETE "+cl+"/topics/{topic}", "DeleteTopic", notBuilt)
	s.route("GET "+cl+"/topics/{topic}/partitions", "DescribeTopicPartitions", notBuilt)
	s.route("POST /replication/v1/replicators", "CreateReplicator", s.createReplicator)
	s.route("GET /replication/v1/replicators", "ListReplicators", s.listReplicators)
	s.route("GET /replication/v1/replicators/{arn}", "DescribeReplicator", s.describeReplicator)
	s.route("DELETE /replication/v1/replicators/{arn}", "DeleteReplicator", s.deleteReplicator)
	s.route("PUT /replication/v1/replicators/{arn}/replication-info", "UpdateReplicationInfo", s.updateReplicationInfo)
	s.route("GET /v1/tags/{arn}", "ListTagsForResource", s.listTags)
	s.route("POST /v1/tags/{arn}", "TagResource", s.tagResource)
	s.route("DELETE /v1/tags/{arn}", "UntagResource", s.untagResource)
	s.route("/", "Unknown", func(_ *core.Ctx, r *http.Request, _ *cluster, _ doc) (any, error) {
		return nil, core.Errorf(501, "NotImplemented", "pogi does not implement MSK %s %s", r.Method, r.URL.Path)
	})
}

// ---- clusters ----

var nameRe = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z-]{0,63}$`)

// createCluster serves CreateCluster, whose body holds the members of a
// provisioned cluster, and CreateClusterV2, which nests them under
// provisioned or serverless.
func (s *Service) createCluster(c *core.Ctx, r *http.Request, _ *cluster, in doc) (any, error) {
	name, typ, d, v2 := str(in["clusterName"]), "PROVISIONED", in, strings.HasPrefix(r.URL.Path, "/api/v2/")
	if v2 {
		switch d = object(in["provisioned"]); {
		case d != nil && in["serverless"] != nil:
			return nil, bad(400, "BadRequestException", "clusterType", "You can specify only one cluster type, either provisioned or serverless.")
		case in["serverless"] != nil:
			typ, d = "SERVERLESS", object(in["serverless"])
		case d == nil:
			return nil, bad(400, "BadRequestException", "clusterType", "You must specify a cluster type, either provisioned or serverless.")
		}
	}
	bn := object(d["brokerNodeGroupInfo"])
	subnets := len(list(bn["clientSubnets"]))
	switch {
	case !nameRe.MatchString(name):
		return nil, bad(400, "BadRequestException", "clusterName", "The cluster name must be 1 to 64 letters, digits and hyphens, starting with a letter or digit.")
	case typ == "SERVERLESS":
		if len(list(d["vpcConfigs"])) == 0 {
			return nil, bad(400, "BadRequestException", "vpcConfigs", "A serverless cluster needs vpcConfigs.")
		}
	case str(d["kafkaVersion"]) == "" || str(bn["instanceType"]) == "" || subnets == 0:
		return nil, invalid("kafkaVersion and brokerNodeGroupInfo with instanceType and clientSubnets are required.")
	case !slices.Contains(creatableVersions, str(d["kafkaVersion"])):
		return nil, bad(400, "BadRequestException", "kafkaVersion", "Standard instance types are not supported for Kafka version "+str(d["kafkaVersion"])+". Valid values: ["+creatable+"]")
	case !slices.Contains(instanceTypes, str(bn["instanceType"])):
		return nil, bad(400, "BadRequestException", "brokerNodeGroupInfo", "Unsupported InstanceType specified. Valid values: ["+strings.Join(instanceTypes, ", ")+"]")
	case !s.subnetsExist(c, list(bn["clientSubnets"])):
		return nil, bad(400, "BadRequestException", "brokerNodeGroupInfo", "One or more of the specified client subnets don\u2019t exist.")
	case num(d["numberOfBrokerNodes"]) < 1 || num(d["numberOfBrokerNodes"])%subnets != 0:
		return nil, bad(400, "BadRequestException", "numberOfBrokerNodes", brokerMultiple)
	}
	if typ == "SERVERLESS" {
		for _, v := range list(d["vpcConfigs"]) {
			if !s.subnetsExist(c, list(object(v)["subnetIds"])) {
				return nil, bad(400, "BadRequestException", "vpcConfigs", "One or more of the specified client subnets don\u2019t exist.")
			}
		}
	}
	if err := checkTags(in["tags"]); err != nil {
		return nil, err
	}
	ci := object(d["configurationInfo"])
	if ci != nil {
		if err := s.revision(ci); err != nil {
			return nil, err
		}
	}
	prefix := c.ARN("kafka", "cluster/"+name+"/")
	for arn := range s.st.Clusters {
		if strings.HasPrefix(arn, prefix) {
			return nil, bad(409, "ConflictException", "clusterName", "A resource with this name already exists.")
		}
	}
	id, suffix := core.UUID(), "-2"
	if typ == "SERVERLESS" {
		suffix = "-s1"
	}
	arn := prefix + id + suffix
	d["clusterArn"], d["clusterName"], d["clusterType"], d["creationTime"], d["currentVersion"], d["tags"] = arn, name, typ, now(), version(), in["tags"]
	child(d, "tags")
	if typ == "PROVISIONED" {
		v := str(d["kafkaVersion"])
		sw := doc{"kafkaVersion": v}
		if ci != nil {
			sw["configurationArn"], sw["configurationRevision"] = ci["arn"], ci["revision"]
		}
		d["currentBrokerSoftwareInfo"] = sw
		delete(d, "kafkaVersion")
		delete(d, "configurationInfo")
		def(bn, "brokerAZDistribution", "DEFAULT")
		def(bn, "storageInfo", doc{"ebsStorageInfo": doc{"volumeSize": 1000}})
		enc := child(d, "encryptionInfo")
		def(child(enc, "encryptionAtRest"), "dataVolumeKMSKeyId", c.ARN("kms", "key/"+core.UUID()))
		def(child(enc, "encryptionInTransit"), "clientBroker", "TLS")
		def(child(enc, "encryptionInTransit"), "inCluster", true)
		def(d, "enhancedMonitoring", "DEFAULT")
		def(d, "storageMode", "LOCAL")
		def(d, "customerActionStatus", "NONE")
		if !strings.HasSuffix(v, ".kraft") {
			// ponytail: Redpanda has no ZooKeeper; these name a port where nothing listens
			d["zookeeperConnectString"], d["zookeeperConnectStringTls"] = "127.0.0.1:2181", "127.0.0.1:2182"
		}
	} else {
		def(d, "clientAuthentication", doc{"sasl": doc{"iam": doc{"enabled": true}}})
		def(d, "connectivityInfo", doc{"networkType": "IPV4"})
		for _, v := range list(d["vpcConfigs"]) { // ponytail: a made-up group; EC2's default group of the VPC when someone needs it
			def(object(v), "securityGroupIds", []any{"sg-" + core.RandHex(9)[:17]})
		}
	}
	cl := &cluster{Doc: d}
	s.st.Clusters[arn] = cl
	if s.hub.Docker().Available() {
		cl.Container = docker.Name("kafka", name[:min(len(name), 40)]+"-"+id[:8]) // unique, and short enough for a DNS name
		s.boot(cl)
	} else {
		d["state"], cl.activeAt, cl.Bootstrap, cl.Note = "CREATING", time.Now().Add(creatingFor), "127.0.0.1:"+strconv.Itoa(freePort(0)), noDocker
		s.hub.Log.Warn(noDocker, "service", "kafka", "cluster", name)
	}
	out := doc{"clusterArn": arn, "clusterName": name, "state": "CREATING"}
	if v2 {
		out["clusterType"] = typ
	}
	return out, nil
}

// boot starts the broker of a cluster in the background, the container it
// has or a fresh one, and makes the cluster ACTIVE once the broker answers.
// Lock held.
func (s *Service) boot(cl *cluster) {
	ctx, cancel := context.WithCancel(s.ctx)
	cl.cancel = cancel
	cl.Doc["state"] = "CREATING"
	arn := str(cl.Doc["clusterArn"])
	port, _ := strconv.Atoi(cl.Bootstrap[strings.LastIndexByte(cl.Bootstrap, ':')+1:]) // kept when the container must be made again
	rp := &Redpanda{Name: cl.Container, Service: "kafka", Resource: str(cl.Doc["clusterName"]), Port: port}
	core.Go("kafka.boot", func() {
		defer cancel()
		addr, err := rp.Run(ctx, s.hub.Docker())
		s.mu.Lock()
		defer s.mu.Unlock()
		switch {
		case s.st.Clusters[arn] != cl: // deleted meanwhile
			s.drop(cl)
		case err != nil:
			cl.Doc["state"], cl.Doc["stateInfo"], cl.Note = "FAILED", doc{"code": "InternalFailure", "message": err.Error()}, docker.Plain(err)
			s.hub.Log.Warn("kafka cluster failed", "cluster", arn, "err", err)
		default:
			cl.Doc["state"], cl.Bootstrap, cl.Note = "ACTIVE", addr, ""
			delete(cl.Doc, "stateInfo")
			s.hub.SetEndpoint("kafka:"+arn, rp.Name+":9092") // for containers on pogi's network
			s.hub.SetEndpoint("kafka-host:"+arn, addr)       // for pogi itself (Lambda event source mappings)
		}
	})
}

// drop stops the broker start of a cluster that is gone and removes its
// container, unless a current cluster runs in it (the same state, loaded
// again). Lock held.
func (s *Service) drop(cl *cluster) {
	if cl.cancel != nil {
		cl.cancel()
	}
	for _, x := range s.st.Clusters {
		if x.Container == cl.Container {
			return
		}
	}
	if cl.Container != "" {
		s.hub.SetEndpoint("kafka:"+str(cl.Doc["clusterArn"]), "")
		s.hub.SetEndpoint("kafka-host:"+str(cl.Doc["clusterArn"]), "")
		go s.hub.Docker().Remove(context.Background(), cl.Container)
	}
}

// provisioned refuses serverless clusters, as the operations of MSK's first API do.
func provisioned(h handler) handler {
	return func(c *core.Ctx, r *http.Request, cl *cluster, in doc) (any, error) {
		if cl.Doc["clusterType"] == "SERVERLESS" {
			return nil, invalid("This operation cannot be performed on serverless clusters.")
		}
		return h(c, r, cl, in)
	}
}

func describeCluster(_ *core.Ctx, _ *http.Request, cl *cluster, _ doc) (any, error) {
	return doc{"clusterInfo": cl.Doc}, nil
}

func describeClusterV2(_ *core.Ctx, _ *http.Request, cl *cluster, _ doc) (any, error) {
	return doc{"clusterInfo": v2(cl.Doc)}, nil
}

// common are the members a v2 cluster has outside provisioned or serverless.
var common = []string{"activeOperationArn", "clusterArn", "clusterName", "clusterType", "creationTime", "currentVersion", "state", "stateInfo", "tags"}

// v2 is a cluster as the v2 API shows it: the members of its type under
// provisioned or serverless.
func v2(d doc) doc {
	out, typed := doc{}, doc{}
	for k, v := range d {
		if slices.Contains(common, k) {
			out[k] = v
		} else {
			typed[k] = v
		}
	}
	out[strings.ToLower(str(d["clusterType"]))] = typed
	return out
}

// ponytail: lists return everything in one page; add nextToken when someone has thousands.
func (s *Service) listClusters(c *core.Ctx, r *http.Request, _ *cluster, _ doc) (any, error) {
	q, isV2 := r.URL.Query(), strings.HasPrefix(r.URL.Path, "/api/v2/")
	out := []any{}
	for _, arn := range core.SortedKeys(s.st.Clusters) {
		d := s.st.Clusters[arn].Doc
		switch typ := str(d["clusterType"]); {
		case !strings.HasPrefix(arn, c.ARN("kafka", "cluster/"+q.Get("clusterNameFilter"))):
		case isV2 && (q.Get("clusterTypeFilter") == "" || q.Get("clusterTypeFilter") == typ):
			out = append(out, v2(d))
		case !isV2 && typ == "PROVISIONED":
			out = append(out, d)
		}
	}
	return paged(r, "clusterInfoList", out)
}

func (s *Service) deleteCluster(_ *core.Ctx, r *http.Request, cl *cluster, _ doc) (any, error) {
	if cl.Doc["state"] == "CREATING" {
		return nil, invalid("You can't delete cluster in CREATING state.")
	}
	if v := r.URL.Query().Get("currentVersion"); v != "" && v != cl.Doc["currentVersion"] {
		return nil, staleVersion(v, "cluster")
	}
	arn := str(cl.Doc["clusterArn"])
	delete(s.st.Clusters, arn)
	s.drop(cl)
	return doc{"clusterArn": arn, "state": "DELETING"}, nil
}

// ponytail: the broker has one plaintext listener; the TLS, SASL/SCRAM and IAM
// strings name it too, so clients must connect without TLS or SASL. Which strings
// there are follows the cluster's security, as MSK's do.
func bootstrapBrokers(_ *core.Ctx, _ *http.Request, cl *cluster, _ doc) (any, error) {
	if cl.Doc["state"] == "CREATING" {
		return nil, invalid("You can't get bootstrap broker nodes for a cluster in CREATING state.")
	}
	out, d := doc{}, cl.Doc
	if cl.Bootstrap == "" {
		return out, nil
	}
	auth := object(d["clientAuthentication"])
	sasl := object(auth["sasl"])
	cb := str(object(object(d["encryptionInfo"])["encryptionInTransit"])["clientBroker"])
	unauth := auth == nil || object(auth["unauthenticated"])["enabled"] == true // a cluster with no authentication named takes any client
	for k, on := range map[string]bool{
		"bootstrapBrokerString":          (cb == "PLAINTEXT" || cb == "TLS_PLAINTEXT") && unauth,
		"bootstrapBrokerStringTls":       (cb == "TLS" || cb == "TLS_PLAINTEXT" || cb == "") && (unauth || object(auth["tls"])["enabled"] == true),
		"bootstrapBrokerStringSaslScram": object(sasl["scram"])["enabled"] == true,
		"bootstrapBrokerStringSaslIam":   object(sasl["iam"])["enabled"] == true,
	} {
		if on {
			out[k] = cl.Bootstrap
		}
	}
	return out, nil
}

// ponytail: every node is the cluster's one broker.
func listNodes(_ *core.Ctx, r *http.Request, cl *cluster, _ doc) (any, error) {
	if cl.Doc["state"] == "CREATING" {
		return nil, invalid("You can't list the nodes for a cluster that is in the CREATING state.")
	}
	d, nodes := cl.Doc, []any{}
	bn := object(d["brokerNodeGroupInfo"])
	subnets := list(bn["clientSubnets"])
	for i := 1; i <= num(d["numberOfBrokerNodes"]) && len(subnets) > 0; i++ {
		nodes = append(nodes, doc{"nodeType": "BROKER", "nodeARN": arnOf(d, "broker") + "/" + strconv.Itoa(i), "instanceType": bn["instanceType"],
			"addedToClusterTime": d["creationTime"], "brokerNodeInfo": doc{"brokerId": i, "clientSubnet": subnets[(i-1)%len(subnets)],
				"clientVpcIpAddress": "127.0.0.1", "currentBrokerSoftwareInfo": d["currentBrokerSoftwareInfo"], "endpoints": []string{"127.0.0.1"}}})
	}
	return paged(r, "nodeInfoList", nodes)
}

// arnOf is the ARN of a kind of part of the cluster d: arn:…:<kind>/<name>/<uuid>.
func arnOf(d doc, kind string) string {
	return strings.Replace(str(d["clusterArn"]), ":cluster/", ":"+kind+"/", 1)
}

// ---- updates: metadata at once; the broker keeps running as it is ----

// activeOnly is MSK's refusal of an update in any other state.
const activeOnly = "This operation is only valid for resources that are in one of the following states :[ACTIVE]"

// staleVersion is the refusal of a currentVersion that is not the current one: a malformed one is
// not valid, a well-formed old one is out of date.
func staleVersion(v any, what string) error {
	if !versionRe.MatchString(str(v)) {
		return badParam("currentVersion")
	}
	return invalid("The version of the %s isn\u2019t current. Check the current version and try again.", what)
}

// changed checks that a cluster can take an update and records it as a
// completed operation, from source to target (MutableClusterInfo); the
// caller applies it on success. Lock held.
func changed(cl *cluster, in doc, typ string, source, target doc) (doc, error) {
	d := cl.Doc
	switch {
	case !versionRe.MatchString(str(in["currentVersion"])):
		return nil, badParam("currentVersion")
	case d["state"] != "ACTIVE":
		return nil, invalid(activeOnly)
	case in["currentVersion"] != d["currentVersion"]:
		return nil, staleVersion(in["currentVersion"], "cluster")
	}
	at := now()
	op := doc{"clusterArn": d["clusterArn"], "operationArn": arnOf(d, "cluster-operation") + "/" + core.UUID(), "operationType": typ,
		"operationState": "UPDATE_COMPLETE", "creationTime": at, "endTime": at, "sourceClusterInfo": source, "targetClusterInfo": target}
	cl.Ops = append(cl.Ops, op)
	d["currentVersion"] = version()
	return doc{"clusterArn": d["clusterArn"], "clusterOperationArn": op["operationArn"]}, nil
}

func updateBrokerCount(_ *core.Ctx, _ *http.Request, cl *cluster, in doc) (any, error) {
	n := in["targetNumberOfBrokerNodes"]
	if subnets := len(list(object(cl.Doc["brokerNodeGroupInfo"])["clientSubnets"])); num(n) < 1 || num(n) > 15 || subnets > 0 && num(n)%subnets != 0 {
		return nil, bad(400, "BadRequestException", "targetNumberOfBrokerNodes", brokerMultiple)
	}
	if num(n) < num(cl.Doc["numberOfBrokerNodes"]) {
		return nil, invalid("Amazon MSK cannot proceed with decreasing the cluster's broker count. Make sure that at least one broker in each Availability Zone has no user partitions and try again. Allow five minutes after partition reassignments.")
	}
	out, err := changed(cl, in, "UPDATE_BROKER_COUNT", doc{"numberOfBrokerNodes": cl.Doc["numberOfBrokerNodes"]}, doc{"numberOfBrokerNodes": n})
	if err == nil {
		cl.Doc["numberOfBrokerNodes"] = n
	}
	return out, err
}

// ponytail: one volume size for every broker, whatever kafkaBrokerNodeId says.
func updateBrokerStorage(_ *core.Ctx, _ *http.Request, cl *cluster, in doc) (any, error) {
	vols := list(in["targetBrokerEBSVolumeInfo"])
	if len(vols) == 0 {
		return nil, invalid("targetBrokerEBSVolumeInfo is required.")
	}
	ebs := child(child(object(cl.Doc["brokerNodeGroupInfo"]), "storageInfo"), "ebsStorageInfo")
	out, err := changed(cl, in, "UPDATE_BROKER_STORAGE",
		doc{"brokerEBSVolumeInfo": []any{doc{"kafkaBrokerNodeId": "All", "volumeSizeGB": ebs["volumeSize"]}}}, doc{"brokerEBSVolumeInfo": vols})
	if err == nil {
		v := object(vols[0])
		ebs["volumeSize"] = v["volumeSizeGB"]
		if pt := v["provisionedThroughput"]; pt != nil {
			ebs["provisionedThroughput"] = pt
		}
	}
	return out, err
}

func updateBrokerType(_ *core.Ctx, _ *http.Request, cl *cluster, in doc) (any, error) {
	bn := object(cl.Doc["brokerNodeGroupInfo"])
	out, err := changed(cl, in, "UPDATE_BROKER_TYPE", doc{"instanceType": bn["instanceType"]}, doc{"instanceType": in["targetInstanceType"]})
	if err == nil {
		bn["instanceType"] = in["targetInstanceType"]
	}
	return out, err
}

// ponytail: the broker does not read the configuration's server properties.
func (s *Service) updateClusterConfiguration(_ *core.Ctx, _ *http.Request, cl *cluster, in doc) (any, error) {
	ci := object(in["configurationInfo"])
	if err := s.revision(ci); err != nil {
		return nil, err
	}
	sw := object(cl.Doc["currentBrokerSoftwareInfo"])
	out, err := changed(cl, in, "UPDATE_CLUSTER_CONFIGURATION",
		doc{"configurationInfo": doc{"arn": sw["configurationArn"], "revision": sw["configurationRevision"]}}, doc{"configurationInfo": ci})
	if err == nil {
		sw["configurationArn"], sw["configurationRevision"] = ci["arn"], ci["revision"]
	}
	return out, err
}

// ponytail: Redpanda speaks the Kafka API of every version; the version is metadata.
func (s *Service) updateClusterKafkaVersion(_ *core.Ctx, _ *http.Request, cl *cluster, in doc) (any, error) {
	v, ci := str(in["targetKafkaVersion"]), object(in["configurationInfo"])
	if v == "" {
		return nil, invalid("targetKafkaVersion is required.")
	}
	target := doc{"kafkaVersion": v}
	if ci != nil {
		if err := s.revision(ci); err != nil {
			return nil, err
		}
		target["configurationInfo"] = ci
	}
	sw := object(cl.Doc["currentBrokerSoftwareInfo"])
	out, err := changed(cl, in, "UPDATE_CLUSTER_KAFKA_VERSION", doc{"kafkaVersion": sw["kafkaVersion"]}, target)
	if err == nil {
		sw["kafkaVersion"] = v
		if ci != nil {
			sw["configurationArn"], sw["configurationRevision"] = ci["arn"], ci["revision"]
		}
	}
	return out, err
}

func listOperations(_ *core.Ctx, r *http.Request, cl *cluster, _ doc) (any, error) {
	ops := []any{}
	for _, op := range slices.Backward(cl.Ops) {
		ops = append(ops, op)
	}
	return paged(r, "clusterOperationInfoList", ops)
}

var opArnRe = regexp.MustCompile(`^arn:aws[a-z-]*:kafka:[a-z0-9-]+:(\d{12}):cluster-operation/[^/]+/[^/]+/[^/]+$`)

func (s *Service) describeOperation(c *core.Ctx, r *http.Request, _ *cluster, _ doc) (any, error) {
	arn := r.PathValue("op")
	m := opArnRe.FindStringSubmatch(arn)
	switch {
	case m == nil:
		return nil, badParam("clusterOperationArn")
	case m[1] != c.Account:
		return nil, missing("clusterArn")
	}
	for _, cl := range s.st.Clusters {
		for _, op := range cl.Ops {
			if op["operationArn"] == arn {
				if c.Op == "DescribeClusterOperationV2" {
					return doc{"clusterOperationInfo": opV2(cl, op)}, nil
				}
				return doc{"clusterOperationInfo": op}, nil
			}
		}
	}
	return nil, missing("clusterOperationArn")
}

// opV2 is an operation as the v2 API shows it: the cluster's type and the
// provisioned members under provisioned.
func opV2(cl *cluster, op doc) doc {
	out := doc{"clusterArn": op["clusterArn"], "clusterType": cl.Doc["clusterType"], "operationArn": op["operationArn"], "operationState": op["operationState"],
		"operationType": op["operationType"], "startTime": op["creationTime"]}
	if op["endTime"] != nil {
		out["endTime"] = op["endTime"]
	}
	if op["errorInfo"] != nil {
		out["errorInfo"] = op["errorInfo"]
	}
	out[strings.ToLower(str(cl.Doc["clusterType"]))] = doc{"sourceClusterInfo": op["sourceClusterInfo"], "targetClusterInfo": op["targetClusterInfo"], "vpcConnectionInfo": op["vpcConnectionInfo"]}
	return out
}

func listOperationsV2(_ *core.Ctx, _ *http.Request, cl *cluster, _ doc) (any, error) {
	ops := []any{}
	for _, op := range slices.Backward(cl.Ops) {
		ops = append(ops, opV2(cl, op))
	}
	return doc{"clusterOperationInfoList": ops}, nil
}

// ---- SCRAM secrets ----

const scramState = "Invalid cluster state. Cluster must be in the ACTIVE, UPDATING, MAINTENANCE, HEALING, or REBOOTING_BROKER state to %s secrets."

var secretArnRe = regexp.MustCompile(`^arn:aws[a-z-]*:secretsmanager:[a-z0-9-]+:\d{12}:secret:.+$`)

func scramSecrets(associate bool) handler {
	return func(_ *core.Ctx, _ *http.Request, cl *cluster, in doc) (any, error) {
		secrets := list(in["secretArnList"])
		if len(secrets) == 0 {
			return nil, invalid("secretArnList is required.")
		}
		for _, a := range secrets {
			if !secretArnRe.MatchString(str(a)) {
				return nil, bad(400, "BadRequestException", "secretArnList", "The provided secret ARN is invalid.")
			}
		}
		scramOff := object(object(object(cl.Doc["clientAuthentication"])["sasl"])["scram"])["enabled"] != true
		verb := map[bool]string{true: "associate", false: "disassociate"}[associate]
		if !associate && scramOff { // disassociate checks the authentication first
			return nil, invalid("SASL/SCRAM client authentication must be enabled for the cluster.")
		}
		if cl.Doc["state"] != "ACTIVE" {
			return nil, invalid(scramState, verb)
		}
		if scramOff {
			return nil, invalid("SASL/SCRAM client authentication must be enabled for the cluster.")
		}
		unprocessed := []any{}
		for _, a := range secrets {
			switch i := slices.Index(cl.Secrets, str(a)); {
			case associate && i < 0:
				cl.Secrets = append(cl.Secrets, str(a))
			case !associate && i >= 0:
				cl.Secrets = slices.Delete(cl.Secrets, i, i+1)
			case !associate:
				unprocessed = append(unprocessed, doc{"secretArn": a, "errorCode": "InvalidSecretArn", "errorMessage": "The secret is not associated with the cluster."})
			}
		}
		return doc{"clusterArn": cl.Doc["clusterArn"], "unprocessedScramSecrets": unprocessed}, nil
	}
}

func listScramSecrets(_ *core.Ctx, r *http.Request, cl *cluster, _ doc) (any, error) {
	if cl.Doc["state"] == "CREATING" {
		return nil, invalid(scramState, "list")
	}
	return paged(r, "secretArnList", slices.Collect(func(yield func(any) bool) {
		for _, x := range cl.Secrets {
			if !yield(x) {
				return
			}
		}
	}))
}

// ---- configurations ----

func (s *Service) createConfiguration(c *core.Ctx, _ *http.Request, _ *cluster, in doc) (any, error) {
	name := str(in["name"])
	switch {
	case len(name) < 1 || len(name) > 128:
		return nil, bad(400, "BadRequestException", "name", "The resource name contains too many or too few characters")
	case !nameChars.MatchString(name):
		return nil, bad(400, "BadRequestException", "name", "The resource name contains invalid characters")
	case str(in["serverProperties"]) == "":
		return nil, invalid("serverProperties is required.")
	}
	if err := checkProperties(in["serverProperties"]); err != nil {
		return nil, err
	}
	for _, v := range list(in["kafkaVersions"]) {
		if !slices.ContainsFunc(catalog, func(e [2]string) bool { return e[0] == str(v) }) {
			return nil, bad(400, "BadRequestException", "kafkaVersions", "Unsupported KafkaVersion ["+str(v)+"]. Valid values: ["+allVersions()+"]")
		}
	}
	prefix := c.ARN("kafka", "configuration/"+name+"/")
	for arn := range s.st.Configs {
		if strings.HasPrefix(arn, prefix) {
			return nil, bad(409, "ConflictException", "name", "A resource with this name already exists.")
		}
	}
	at, props := now(), in["serverProperties"]
	delete(in, "serverProperties")
	if in["description"] == "" { // an empty description is no description
		delete(in, "description")
	}
	in["arn"], in["creationTime"], in["state"] = prefix+core.UUID(), at, "ACTIVE"
	def(in, "kafkaVersions", []any{})
	rev := doc{"revision": 1, "creationTime": at, "serverProperties": props}
	if in["description"] != nil {
		rev["description"] = in["description"]
	}
	cf := &config{Doc: in, Revisions: []doc{rev}}
	s.st.Configs[str(in["arn"])] = cf
	out := cf.view()
	delete(out, "kafkaVersions")
	delete(out, "description")
	return out, nil
}

// allVersions names every version MSK knows, in the order its refusals list them.
func allVersions() string {
	vs := []string{}
	for _, v := range catalog {
		if !slices.Contains(vs, v[0]) {
			vs = append(vs, v[0])
		}
	}
	return strings.Join(vs, ", ")
}

// config finds a configuration by ARN; lock held.
func (s *Service) config(c *core.Ctx, arn string) (*config, error) {
	m := configArnRe.FindStringSubmatch(arn)
	switch {
	case m == nil:
		return nil, badParam("arn")
	case m[1] != c.Region || m[2] != c.Account:
		return nil, bad(404, "NotFoundException", "arn", missingMsg)
	}
	if cf := s.st.Configs[arn]; cf != nil {
		return cf, nil
	}
	return nil, bad(400, "BadRequestException", "arn", "Configuration ARN does not exist.") // MSK's answer, which Terraform looks for
}

// revision checks that a configurationInfo names a revision that exists; lock held.
func (s *Service) revision(ci doc) error {
	if cf := s.st.Configs[str(ci["arn"])]; cf == nil || num(ci["revision"]) < 1 || num(ci["revision"]) > len(cf.Revisions) {
		return invalid("Configuration %v revision %v does not exist.", ci["arn"], ci["revision"])
	}
	return nil
}

// view is a configuration as DescribeConfiguration shows it.
func (cf *config) view() doc {
	out := maps.Clone(cf.Doc)
	out["latestRevision"] = summary(cf.Revisions[len(cf.Revisions)-1])
	return out
}

// summary is a revision as lists show it, without its server properties.
func summary(rev doc) doc {
	out := maps.Clone(rev)
	delete(out, "serverProperties")
	return out
}

func (s *Service) describeConfiguration(c *core.Ctx, r *http.Request, _ *cluster, _ doc) (any, error) {
	cf, err := s.config(c, r.PathValue("arn"))
	if err != nil {
		return nil, err
	}
	return cf.view(), nil
}

func (s *Service) listConfigurations(c *core.Ctx, r *http.Request, _ *cluster, _ doc) (any, error) {
	out := []any{}
	for _, arn := range core.SortedKeys(s.st.Configs) {
		if strings.HasPrefix(arn, c.ARN("kafka", "configuration/")) {
			out = append(out, s.st.Configs[arn].view())
		}
	}
	return paged(r, "configurations", out)
}

func (s *Service) updateConfiguration(c *core.Ctx, r *http.Request, _ *cluster, in doc) (any, error) {
	cf, err := s.config(c, r.PathValue("arn"))
	if err != nil {
		return nil, err
	}
	if cf.Doc["state"] != "ACTIVE" {
		return nil, invalid(activeOnly)
	}
	if str(in["serverProperties"]) == "" {
		return nil, invalid("serverProperties is required.")
	}
	if err := checkProperties(in["serverProperties"]); err != nil {
		return nil, err
	}
	rev := doc{"revision": len(cf.Revisions) + 1, "creationTime": now(), "serverProperties": in["serverProperties"]}
	if in["description"] != nil && in["description"] != "" {
		rev["description"] = in["description"]
	}
	cf.Revisions = append(cf.Revisions, rev)
	return doc{"arn": cf.Doc["arn"], "latestRevision": summary(rev)}, nil
}

func (s *Service) deleteConfiguration(c *core.Ctx, r *http.Request, _ *cluster, _ doc) (any, error) {
	cf, err := s.config(c, r.PathValue("arn"))
	if err != nil {
		return nil, err
	}
	for _, cl := range s.st.Clusters {
		if object(cl.Doc["currentBrokerSoftwareInfo"])["configurationArn"] == cf.Doc["arn"] {
			return nil, invalid("Configuration is in use by one or more clusters. Dissociate the configuration from the clusters.")
		}
	}
	if cf.goneAt.IsZero() {
		cf.Doc["state"], cf.goneAt = "DELETING", time.Now().Add(deletingFor)
	}
	return doc{"arn": cf.Doc["arn"], "state": "DELETING"}, nil
}

func (s *Service) listRevisions(c *core.Ctx, r *http.Request, _ *cluster, _ doc) (any, error) {
	cf, err := s.config(c, r.PathValue("arn"))
	if err != nil {
		return nil, err
	}
	revs := []any{}
	for _, rev := range cf.Revisions {
		revs = append(revs, summary(rev))
	}
	return paged(r, "revisions", revs)
}

func (s *Service) describeRevision(c *core.Ctx, r *http.Request, _ *cluster, _ doc) (any, error) {
	cf, err := s.config(c, r.PathValue("arn"))
	if err != nil {
		return nil, err
	}
	n, _ := strconv.Atoi(r.PathValue("rev"))
	if n < 1 || n > len(cf.Revisions) {
		return nil, bad(400, "BadRequestException", "arn", "Configuration ARN does not exist.")
	}
	out := maps.Clone(cf.Revisions[n-1])
	out["arn"] = cf.Doc["arn"]
	return out, nil
}

// ---- VPC connections ----

func (s *Service) createVpcConnection(c *core.Ctx, r *http.Request, _ *cluster, in doc) (any, error) {
	target, err := s.clusterOf(c, r, str(in["targetClusterArn"]))
	if err != nil {
		return nil, err
	}
	arn := c.ARN("kafka", "vpc-connection/"+c.Account+"/"+str(target.Doc["clusterName"])+"/"+core.UUID())
	in["vpcConnectionArn"], in["creationTime"], in["state"], in["subnets"] = arn, now(), "AVAILABLE", in["clientSubnets"]
	delete(in, "clientSubnets")
	child(in, "tags")
	s.st.VPCs[arn] = in
	out := maps.Clone(in)
	out["state"], out["clientSubnets"] = "CREATING", in["subnets"]
	return out, nil
}

// vpcConnection finds a VPC connection by ARN; lock held.
func (s *Service) vpcConnection(arn string) (doc, error) {
	if v := s.st.VPCs[arn]; v != nil {
		return v, nil
	}
	if vpcArnRe.MatchString(arn) {
		return nil, missing("vpcConnectionArn")
	}
	return nil, badParam("vpcConnectionArn")
}

func (s *Service) describeVpcConnection(_ *core.Ctx, r *http.Request, _ *cluster, _ doc) (any, error) {
	return s.vpcConnection(r.PathValue("arn"))
}

func (s *Service) deleteVpcConnection(_ *core.Ctx, r *http.Request, _ *cluster, _ doc) (any, error) {
	v, err := s.vpcConnection(r.PathValue("arn"))
	if err != nil {
		return nil, err
	}
	delete(s.st.VPCs, str(v["vpcConnectionArn"]))
	return doc{"vpcConnectionArn": v["vpcConnectionArn"], "state": "DELETING"}, nil
}

func (s *Service) listVpcConnections(c *core.Ctx, r *http.Request, _ *cluster, _ doc) (any, error) {
	out := []any{}
	for _, arn := range core.SortedKeys(s.st.VPCs) {
		if strings.HasPrefix(arn, c.ARN("kafka", "vpc-connection/")) {
			out = append(out, s.st.VPCs[arn])
		}
	}
	return paged(r, "vpcConnections", out)
}

// ---- persistence, console, shutdown ----

func (s *Service) Save() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return json.Marshal(s.st)
}

// Load restores state. Clusters that ran a broker start their containers
// again (persisted state leaves them behind on shutdown), or fresh ones when
// they are gone; without an engine they stay ACTIVE as metadata.
func (s *Service) Load(b []byte) error {
	st := newState()
	if err := json.Unmarshal(b, &st); err != nil {
		return err
	}
	for arn, cf := range st.Configs {
		if cf.Doc["state"] == "DELETING" {
			delete(st.Configs, arn)
		}
	}
	engine := false
	for _, cl := range st.Clusters {
		if cl.Container != "" {
			engine = s.hub.Docker().Available()
			break
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	old := s.st
	s.st = st
	for _, cl := range st.Clusters {
		switch {
		case cl.Container == "":
			if cl.Doc["state"] == "CREATING" {
				cl.Doc["state"] = "ACTIVE"
			}
		case engine:
			s.boot(cl)
		default:
			cl.Doc["state"], cl.Note = "ACTIVE", noDocker
		}
	}
	for _, cl := range old.Clusters {
		s.drop(cl)
	}
	return nil
}

func (s *Service) Reset() { s.Load([]byte("{}")) }

// Close stops broker starts. The hub's container engine client then removes
// the containers, unless state is persisted: the next run starts them again.
func (s *Service) Close() error {
	s.stop()
	return nil
}

// Resources lists clusters and configurations for the console.
func (s *Service) Resources() []core.Table {
	s.mu.Lock()
	defer s.mu.Unlock()
	cls := core.Table{Name: "Clusters", Columns: []string{"Name", "State", "Type", "Kafka version", "Bootstrap brokers", "Region", "Account"}}
	for _, arn := range core.SortedKeys(s.st.Clusters) {
		cl := s.st.Clusters[arn]
		_, region, account, _, _ := core.ParseARN(arn)
		cls.Rows = append(cls.Rows, []string{str(cl.Doc["clusterName"]), str(cl.Doc["state"]), str(cl.Doc["clusterType"]),
			str(object(cl.Doc["currentBrokerSoftwareInfo"])["kafkaVersion"]), cl.Bootstrap, region, account})
	}
	cfs := core.Table{Name: "Configurations", Columns: []string{"Name", "Latest revision", "Region", "Account"}}
	for _, arn := range core.SortedKeys(s.st.Configs) {
		cf := s.st.Configs[arn]
		_, region, account, _, _ := core.ParseARN(arn)
		cfs.Rows = append(cfs.Rows, []string{str(cf.Doc["name"]), strconv.Itoa(len(cf.Revisions)), region, account})
	}
	return []core.Table{cls, cfs}
}

// Inspect returns a cluster with its operations and pogi's side (container,
// bootstrap brokers, pogiNote), or a configuration with its revisions.
func (s *Service) Inspect(table, id string) any {
	s.mu.Lock()
	defer s.mu.Unlock()
	var v doc
	if table == "Configurations" {
		for _, arn := range core.SortedKeys(s.st.Configs) {
			if cf := s.st.Configs[arn]; v == nil && cf.Doc["name"] == id {
				v = doc{"configuration": cf.view(), "revisions": cf.Revisions}
			}
		}
	} else {
		for _, arn := range core.SortedKeys(s.st.Clusters) {
			if cl := s.st.Clusters[arn]; v == nil && cl.Doc["clusterName"] == id {
				v = doc{"cluster": v2(cl.Doc), "operations": cl.Ops, "scramSecrets": cl.Secrets, "container": cl.Container,
					"bootstrapBrokers": cl.Bootstrap, "pogiNote": cl.Note}
			}
		}
	}
	if v == nil {
		return nil
	}
	b, _ := json.Marshal(v) // a copy: the state may change once the lock is released
	return json.RawMessage(b)
}

// ---- helpers ----

func invalid(format string, a ...any) error {
	return core.Errorf(400, "BadRequestException", format, a...)
}

func notFound(format string, a ...any) error {
	return core.Errorf(404, "NotFoundException", format, a...)
}

// Messages of AWS's own wording.
const (
	missingMsg       = "The requested resource doesn\u2019t exist."
	badArnMsg        = "One or more of the parameters are not valid."
	badClusterArnMsg = "The specified cluster ARN isn\u2019t valid. Specify a valid cluster ARN, and try again."
)

// bad is an error whose body names the invalid parameter, as MSK's do.
func bad(status int, code, param, msg string) error {
	return &core.ErrorWith{E: core.Errorf(status, code, "%s", msg), Extra: map[string]any{"invalidParameter": param}}
}

// missing is the 404 for a resource the call names by param.
func missing(param string) error { return bad(404, "NotFoundException", param, missingMsg) }

// badParam is the 400 for a malformed param.
func badParam(param string) error { return bad(400, "BadRequestException", param, badArnMsg) }

// writeError answers with MSK's error body: message, and invalidParameter when there is one.
func writeError(w http.ResponseWriter, c *core.Ctx, err error) {
	e := core.AsError(err)
	body := map[string]any{"message": e.Msg}
	var x *core.ErrorWith
	if errors.As(err, &x) {
		maps.Copy(body, x.Extra)
	}
	c.ErrCode = e.Code
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Amzn-ErrorType", e.Code)
	w.Header().Set("x-amzn-RequestId", c.RequestID)
	w.WriteHeader(e.Status)
	json.NewEncoder(w).Encode(body)
}

var configArnRe = regexp.MustCompile(`^arn:aws[a-z-]*:kafka:([a-z0-9-]+):(\d{12}):configuration/[^/]+/[^/]+$`)

var clusterArnRe = regexp.MustCompile(`^arn:aws[a-z-]*:kafka:[a-z0-9-]+:(\d{12}):[a-z-]+/[^/]+/[^/]+$`)

// denied is the 403 for an ARN of another account: AWS finds no policy that lets the caller in.
func denied(c *core.Ctx, action, arn string) error {
	return core.Errorf(403, "AccessDeniedException", "User: %s is not authorized to perform: %s on resource: %s because no resource-based policy allows the %s action", c.Principal, action, arn, action)
}

// clusterOf finds the cluster a request names: 400 for a malformed ARN, 403 for
// another account's, 404 for one that does not exist. Lock held.
func (s *Service) clusterOf(c *core.Ctx, r *http.Request, arn string) (*cluster, error) {
	m := clusterArnRe.FindStringSubmatch(arn)
	switch {
	case m == nil:
		msg, param := badArnMsg, "clusterArn"
		switch {
		case slices.Contains([]string{"BatchAssociateScramSecret", "BatchDisassociateScramSecret", "ListClientVpcConnections"}, c.Op):
			msg = badClusterArnMsg
		case c.Op == "DeleteCluster" && r.URL.Query().Get("currentVersion") != "":
			param = "currentVersion" // AWS names this one
		}
		return nil, bad(400, "BadRequestException", param, msg)
	case m[1] != c.Account:
		action := "kafka:" + c.Op
		if strings.HasSuffix(r.URL.Path, "/topics") || strings.Contains(r.URL.Path, "/topics/") {
			action = "kafka-cluster:Connect"
		}
		return nil, denied(c, action, arn)
	}
	if cl := s.st.Clusters[arn]; cl != nil {
		return cl, nil
	}
	return nil, missing("clusterArn")
}

func str(v any) string { s, _ := v.(string); return s }
func num(v any) int    { f, _ := v.(float64); return int(f) }
func list(v any) []any { l, _ := v.([]any); return l }
func object(v any) doc { d, _ := v.(doc); return d }
func def(d doc, k string, v any) {
	if _, ok := d[k]; !ok {
		d[k] = v
	}
}

// child returns the object member k of d, adding an empty one when missing.
func child(d doc, k string) doc {
	if c, ok := d[k].(doc); ok {
		return c
	}
	c := doc{}
	d[k] = c
	return c
}

func now() string { return time.Now().UTC().Format(core.ISO) }

// version is a cluster version (currentVersion), which every update changes.
func version() string { return "K" + core.RandString(13, core.UpperNum) }
