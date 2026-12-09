package elasticache

import (
	"bytes"
	"compress/gzip"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
)

// catalog.json.gz holds what AWS answers without any account state: the engine versions, the parameters of the
// default parameter groups, reserved node offerings and service updates. Rebuild it with
// workspace/fidelity/gen_elasticache_catalog.py.
//
//go:embed catalog.json.gz
var catalogGz []byte

type catalogData struct {
	Params         map[string][]Parameter // family → parameters
	NodeParams     map[string][]NodeParameter
	Groups         []string // "name|description" of the default parameter groups
	EngineVersions [][]string
	Offerings      []ReservedCacheNodesOffering
	Updates        []ServiceUpdate
}

var catalog = sync.OnceValue(func() *catalogData {
	zr, err := gzip.NewReader(bytes.NewReader(catalogGz))
	if err != nil {
		panic(err)
	}
	var c catalogData
	if err := json.NewDecoder(zr).Decode(&c); err != nil {
		panic(err)
	}
	return &c
})

// Parameter is a parameter of a cache parameter group.
type Parameter struct {
	ParameterName, Description, Source, DataType, AllowedValues string
	ParameterValue                                              string `query:",empty"`
	IsModifiable                                                bool   `json:",string"`
	MinimumEngineVersion, ChangeType                            string
}

// NodeParameter is a parameter whose value depends on the node type.
type NodeParameter struct {
	ParameterName, Description, Source, DataType, AllowedValues string
	IsModifiable                                                bool `json:",string"`
	MinimumEngineVersion, ChangeType                            string
	CacheNodeTypeSpecificValues                                 []NodeValue
}

// NodeValue is the value of a node-type-specific parameter for a node type.
type NodeValue struct{ CacheNodeType, Value string }

// ReservedCacheNodesOffering is an offering to reserve cache nodes.
type ReservedCacheNodesOffering struct {
	ReservedCacheNodesOfferingId, CacheNodeType, OfferingType, ProductDescription, Duration, FixedPrice, UsagePrice string
	RecurringCharges                                                                                                []RecurringCharge
}

// RecurringCharge is a recurring charge of a reserved cache node.
type RecurringCharge struct{ RecurringChargeAmount, RecurringChargeFrequency string }

// ServiceUpdate is a service update.
type ServiceUpdate struct {
	ServiceUpdateName, ServiceUpdateReleaseDate, ServiceUpdateEndDate, ServiceUpdateSeverity, ServiceUpdateRecommendedApplyByDate  string
	ServiceUpdateStatus, ServiceUpdateDescription, ServiceUpdateType, Engine, EngineVersion, AutoUpdateAfterRecommendedApplyByDate string
	EstimatedUpdateTime                                                                                                            string
}

// paramGroups are the default parameter groups: name → description.
func defaultGroups() map[string]string {
	out := map[string]string{}
	for _, g := range catalog().Groups {
		n, d, _ := strings.Cut(g, "|")
		out[n] = d
	}
	return out
}

// familyOf splits a default group name: default.redis7.cluster.on is family redis7, cluster mode on.
func familyOf(name string) (fam string, clusterOn bool) {
	name = strings.TrimPrefix(name, "default.")
	if f, ok := strings.CutSuffix(name, ".cluster.on"); ok {
		return f, true
	}
	return name, false
}

// paramSort orders parameters the way ElastiCache lists them: by name without hyphens and underscores.
func paramSort(n string) string { return strings.NewReplacer("-", "", "_", "").Replace(n) }

// familyParams are the parameters of an engine family with the user's changes applied
// (values from user), and the node-type-specific ones; ok is false for an unknown family.
func familyParams(fam string, clusterOn bool, user map[string]string) (ps []Parameter, ns []NodeParameter, ok bool) {
	c := catalog()
	base, ok := c.Params[fam]
	if !ok {
		return nil, nil, false
	}
	for _, p := range base {
		if p.ParameterName == "cluster-enabled" && clusterOn {
			p.ParameterValue = "yes"
		}
		if v, set := user[p.ParameterName]; set {
			p.ParameterValue, p.Source = v, "user"
		}
		ps = append(ps, p)
	}
	for _, p := range c.NodeParams[fam] {
		if v, set := user[p.ParameterName]; set {
			p.Source = "user"
			for i := range p.CacheNodeTypeSpecificValues {
				p.CacheNodeTypeSpecificValues[i].Value = v
			}
		}
		ns = append(ns, p)
	}
	return ps, ns, true
}

// pageParams pages parameters and node-type-specific ones as one list sorted by name; the marker is the last name sent.
func pageParams(ps []Parameter, ns []NodeParameter, marker string, max int) ([]Parameter, []NodeParameter, string) {
	type row struct {
		name string
		p    *Parameter
		n    *NodeParameter
	}
	var rows []row
	for i := range ps {
		rows = append(rows, row{ps[i].ParameterName, &ps[i], nil})
	}
	for i := range ns {
		rows = append(rows, row{ns[i].ParameterName, nil, &ns[i]})
	}
	sort.SliceStable(rows, func(i, j int) bool { return paramSort(rows[i].name) < paramSort(rows[j].name) })
	if b, err := base64.StdEncoding.DecodeString(marker); err == nil && marker != "" {
		after := paramSort(string(b))
		rows = slices.DeleteFunc(rows, func(r row) bool { return paramSort(r.name) <= after })
	}
	if max <= 0 || max > 100 {
		max = 100
	}
	next := ""
	if len(rows) > max {
		rows, next = rows[:max], base64.StdEncoding.EncodeToString([]byte(rows[max-1].name))
	}
	var po []Parameter
	var no []NodeParameter
	for _, r := range rows {
		if r.p != nil {
			po = append(po, *r.p)
		} else {
			no = append(no, *r.n)
		}
	}
	return po, no, next
}

var nodeTypeRe = regexp.MustCompile(`^cache\.([a-z][a-z0-9]*)\.(micro|small|medium|large|[0-9]*xlarge)$`)

// nodeTypeFamilies are the instance families of cache nodes, old and new.
var nodeTypeFamilies = map[string]bool{"t1": true, "t2": true, "t3": true, "t4g": true, "m1": true, "m2": true, "m3": true, "m4": true, "m5": true,
	"m6g": true, "m7g": true, "m8g": true, "r3": true, "r4": true, "r5": true, "r6g": true, "r6gd": true, "r7g": true, "r8g": true, "c1": true,
	"c7gn": true, "c8gn": true, "caspianr1g": true}

func validNodeType(t string) bool {
	m := nodeTypeRe.FindStringSubmatch(t)
	return m != nil && nodeTypeFamilies[m[1]]
}

// engineVersionOK reports whether an engine version is one ElastiCache offers: a listed one ("7.1"), its full form
// ("7.1.0"), or just the major number.
func engineVersionOK(engine, v string) bool {
	for _, e := range catalog().EngineVersions {
		if e[0] != engine {
			continue
		}
		if v == e[1] || v == strings.TrimPrefix(e[3], engine+" version ") || strings.HasPrefix(e[1], v+".") {
			return true
		}
	}
	return false
}

// version resolves a requested engine version to the full one a cluster reports: "" is pogi's default, "7.1" and
// "7" the newest match. A version ElastiCache does not list stays as it is (callers check it first).
func version(engine, v string) string {
	if v == "" {
		return engines[engine].versions[0]
	}
	for _, e := range slices.Backward(catalog().EngineVersions) {
		full := strings.TrimPrefix(e[3], engine+" version ")
		if e[0] == engine && (v == e[1] || v == full || strings.HasPrefix(e[1], v+".")) {
			return full
		}
	}
	return v
}

// validFamily reports whether a parameter group family exists.
func validFamily(fam string) bool {
	_, ok := catalog().Params[strings.TrimSuffix(fam, ".cluster.on")]
	return ok
}
