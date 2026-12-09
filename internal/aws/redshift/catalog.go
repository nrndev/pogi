package redshift

// The catalogs a new account reads (node types, versions, tracks, event
// categories, reserved node offerings, account attributes, default
// parameters), and reserved nodes. The data is in catalogdata.go.

import (
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// ReservedNodeOffering is an offer from AWS's price list.
type ReservedNodeOffering struct {
	ReservedNodeOfferingId, NodeType string
	Duration                         int
	FixedPrice, UsagePrice           string
	CurrencyCode, OfferingType       string
	ReservedNodeOfferingType         string
	RecurringAmount                  string `json:"-"`
}

type recurringCharge struct{ RecurringChargeAmount, RecurringChargeFrequency string }

type offeringView struct {
	ReservedNodeOfferingId, NodeType string
	Duration                         int
	FixedPrice, UsagePrice           string
	CurrencyCode, OfferingType       string
	ReservedNodeOfferingType         string
	RecurringCharges                 []recurringCharge
}

func (o ReservedNodeOffering) view() offeringView {
	return offeringView{o.ReservedNodeOfferingId, o.NodeType, o.Duration, o.FixedPrice, o.UsagePrice, o.CurrencyCode, o.OfferingType,
		o.ReservedNodeOfferingType, []recurringCharge{{o.RecurringAmount, "Hourly"}}}
}

// ReservedNode is a purchased offering.
type ReservedNode struct {
	ReservedNodeId, ReservedNodeOfferingId, NodeType string
	StartTime                                        time.Time
	Duration                                         int
	FixedPrice, UsagePrice                           string
	CurrencyCode, State, OfferingType                string
	NodeCount                                        int
	ReservedNodeOfferingType                         string
	RecurringAmount                                  string `json:"-"`
}

// EventInfo is one event of the catalog.
type EventInfo struct{ EventId, Severity, EventDescription, Category string }

type eventSource struct {
	SourceType string
	Events     []EventInfo
}

// orderable is every cluster type and node type a new account can order.
var orderable = []struct{ clusterType, node string }{
	{"multi-node", "ra3.16xlarge"}, {"multi-node", "ra3.4xlarge"}, {"multi-node", "ra3.large"}, {"single-node", "ra3.large"},
	{"multi-node", "ra3.xlplus"}, {"single-node", "ra3.xlplus"}, {"multi-node", "rg.12xlarge"}, {"multi-node", "rg.4xlarge"},
	{"multi-node", "rg.large"}, {"single-node", "rg.large"}, {"multi-node", "rg.xlarge"},
}

func orderableNode(node string) bool {
	return slices.ContainsFunc(orderable, func(o struct{ clusterType, node string }) bool { return o.node == node })
}

type zone struct {
	Name               string
	SupportedPlatforms []struct{ Name string }
}

func zones(region string) []zone {
	var out []zone
	for _, z := range "abcd" {
		out = append(out, zone{region + string(z), []struct{ Name string }{{"VPC"}}})
	}
	return out
}

func (s *Service) describeOrderable(c *core.Ctx, in *struct {
	ClusterVersion, NodeType, Marker string
	MaxRecords                       int
}) (any, error) {
	if in.ClusterVersion != "" && in.ClusterVersion != "1.0" {
		return nil, combo("Cannot find Cluster version %s", in.ClusterVersion)
	}
	type option struct {
		ClusterType       string
		ClusterVersion    string
		NodeType          string
		AvailabilityZones []zone
		Description       string `json:"-"`
	}
	var list []option
	for _, o := range orderable {
		if in.NodeType == "" || in.NodeType == o.node {
			list = append(list, option{ClusterType: o.clusterType, ClusterVersion: "1.0", NodeType: o.node, AvailabilityZones: zones(c.Region)})
		}
	}
	list, marker, err := page(list, func(o option) string { return o.NodeType + "/" + o.ClusterType }, in.Marker, in.MaxRecords)
	if err != nil {
		return nil, err
	}
	return map[string]any{"OrderableClusterOptions": listed(list), "Marker": marker}, nil
}

func (s *Service) describeClusterVersions(c *core.Ctx, in *struct {
	ClusterVersion, ClusterParameterGroupFamily, Marker string
	MaxRecords                                          int
}) (any, error) {
	type version struct{ ClusterVersion, ClusterParameterGroupFamily, Description string }
	var list []version
	if (in.ClusterVersion == "" || in.ClusterVersion == "1.0") && (in.ClusterParameterGroupFamily == "" || in.ClusterParameterGroupFamily == "redshift-1.0") {
		list = append(list, version{"1.0", "redshift-1.0", "PADB 1.0.49795"})
	}
	list, marker, err := page(list, func(v version) string { return v.ClusterVersion }, in.Marker, in.MaxRecords)
	if err != nil {
		return nil, err
	}
	return map[string]any{"ClusterVersions": core.Listed[version](list), "Marker": marker}, nil
}

type track struct {
	MaintenanceTrackName, DatabaseVersion string
	UpdateTargets                         []updateTarget
}
type updateTarget struct {
	MaintenanceTrackName, DatabaseVersion string
	SupportedOperations                   []struct{ OperationName string }
}

var tracks = func() []track {
	ops := []struct{ OperationName string }{{"restore-from-cluster-snapshot"}, {"modify-cluster"}}
	return []track{
		{"current", "1.0.434008", []updateTarget{{"trailing", "1.0.436211", ops}}},
		{"trailing", "1.0.436211", []updateTarget{{"current", "1.0.434008", ops}}},
	}
}()

func validTrack(name string) bool {
	return slices.ContainsFunc(tracks, func(t track) bool { return t.MaintenanceTrackName == name })
}

func (s *Service) describeTracks(c *core.Ctx, in *struct {
	MaintenanceTrackName, Marker string
	MaxRecords                   int
}) (any, error) {
	list := slices.Clone(tracks)
	if in.MaintenanceTrackName != "" {
		if !validTrack(in.MaintenanceTrackName) {
			return nil, fault("InvalidClusterTrack", 400, "Invalid cluster track: %s", in.MaintenanceTrackName)
		}
		list = slices.DeleteFunc(list, func(t track) bool { return t.MaintenanceTrackName != in.MaintenanceTrackName })
	}
	list, marker, err := page(list, func(t track) string { return t.MaintenanceTrackName }, in.Marker, in.MaxRecords)
	if err != nil {
		return nil, err
	}
	return map[string]any{"MaintenanceTracks": core.Listed[track](list), "Marker": marker}, nil
}

var eventSourceTypes = []string{"cluster", "cluster-security-group", "cluster-snapshot", "cluster-parameter-group", "scheduled-action", "reserved-node"}

func (s *Service) describeEventCategories(c *core.Ctx, in *struct{ SourceType string }) (any, error) {
	type info struct {
		Severity, EventId, EventDescription string
		EventCategories                     []string
	}
	type entry struct {
		SourceType string
		Events     []info
	}
	if in.SourceType != "" && !slices.Contains(eventSourceTypes, in.SourceType) {
		return nil, invalid("Invalid event source type. Valid types are '%s'", strings.Join(eventSourceTypes, "', '"))
	}
	var out []entry
	for _, src := range eventCatalog {
		if in.SourceType != "" && in.SourceType != src.SourceType {
			continue
		}
		e := entry{SourceType: src.SourceType}
		for _, ev := range src.Events {
			e.Events = append(e.Events, info{ev.Severity, ev.EventId, ev.EventDescription, []string{ev.Category}})
		}
		out = append(out, e)
	}
	return map[string]any{"EventCategoriesMapList": core.Listed[entry](out)}, nil
}

func (s *Service) describeAccountAttributes(c *core.Ctx, in *struct{ AttributeNames []string }) (any, error) {
	type target struct{ AttributeValue string }
	type attr struct {
		AttributeName   string
		AttributeValues []target
	}
	all := []attr{{"max-defer-maintenance-duration", []target{{"60"}}}}
	var out []attr
	for _, a := range all {
		if len(in.AttributeNames) == 0 || slices.Contains(in.AttributeNames, a.AttributeName) {
			out = append(out, a)
		}
	}
	return map[string]any{"AccountAttributes": core.Listed[attr](out)}, nil
}

func (s *Service) describeDefaultParameters(c *core.Ctx, in *struct {
	ParameterGroupFamily, Marker string
	MaxRecords                   int
}) (any, error) {
	if !validFamily(in.ParameterGroupFamily) {
		return nil, invalid("Could not find parameter group family %s.", in.ParameterGroupFamily)
	}
	list, marker, err := page(defaultsFor(in.ParameterGroupFamily), func(p Parameter) string { return p.ParameterName }, in.Marker, in.MaxRecords)
	if err != nil {
		return nil, err
	}
	type defaults struct {
		ParameterGroupFamily string
		Parameters           core.Listed[Parameter]
		Marker               string
	}
	return map[string]any{"DefaultClusterParameters": defaults{in.ParameterGroupFamily, list, marker}}, nil
}

// defaultsFor is the engine defaults of a family: redshift-1.0 does not require SSL.
func defaultsFor(family string) []Parameter {
	list := slices.Clone(defaultParameters)
	for i := range list {
		if list[i].ParameterName == "require_ssl" && family == "redshift-1.0" {
			list[i].ParameterValue = "false"
		}
	}
	return list
}

func validFamily(f string) bool { return f == "redshift-1.0" || f == "redshift-2.0" }

// ---- reserved nodes ----

func offering(id string) *ReservedNodeOffering {
	for i := range reservedOfferings {
		if reservedOfferings[i].ReservedNodeOfferingId == id {
			return &reservedOfferings[i]
		}
	}
	return nil
}

func (s *Service) describeOfferings(c *core.Ctx, in *struct {
	ReservedNodeOfferingId, Marker string
	MaxRecords                     int
}) (any, error) {
	var list []ReservedNodeOffering
	for _, o := range reservedOfferings {
		if in.ReservedNodeOfferingId == "" || o.ReservedNodeOfferingId == in.ReservedNodeOfferingId {
			list = append(list, o)
		}
	}
	if in.ReservedNodeOfferingId != "" && len(list) == 0 {
		return nil, fault("ReservedNodeOfferingNotFound", 404, "ReservedNodeOfferingId %s not found.", in.ReservedNodeOfferingId)
	}
	list, marker, err := page(list, func(o ReservedNodeOffering) string { return o.ReservedNodeOfferingId }, in.Marker, in.MaxRecords)
	if err != nil {
		return nil, err
	}
	return map[string]any{"ReservedNodeOfferings": listed(each(list, ReservedNodeOffering.view)), "Marker": marker}, nil
}

type reservedView struct {
	ReservedNodeId, ReservedNodeOfferingId, NodeType string
	StartTime                                        time.Time
	Duration                                         int
	FixedPrice, UsagePrice, CurrencyCode             string
	NodeCount                                        int
	State, OfferingType, ReservedNodeOfferingType    string
	RecurringCharges                                 []recurringCharge
}

func (rn *ReservedNode) view() reservedView {
	return reservedView{rn.ReservedNodeId, rn.ReservedNodeOfferingId, rn.NodeType, rn.StartTime, rn.Duration, rn.FixedPrice, rn.UsagePrice, rn.CurrencyCode,
		rn.NodeCount, rn.State, rn.OfferingType, rn.ReservedNodeOfferingType, []recurringCharge{{rn.RecurringAmount, "Hourly"}}}
}

func (s *Service) describeReservedNodes(c *core.Ctx, in *struct {
	ReservedNodeId, Marker string
	MaxRecords             int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var list []*ReservedNode
	for k, rn := range s.st.Reserved {
		if mine(c, k) && (in.ReservedNodeId == "" || rn.ReservedNodeId == in.ReservedNodeId) {
			list = append(list, rn)
		}
	}
	if in.ReservedNodeId != "" && len(list) == 0 {
		return nil, fault("ReservedNodeNotFound", 404, "ReservedNodeId %s not found.", in.ReservedNodeId)
	}
	list, marker, err := page(list, func(rn *ReservedNode) string { return rn.ReservedNodeId }, in.Marker, in.MaxRecords)
	if err != nil {
		return nil, err
	}
	return map[string]any{"ReservedNodes": listed(each(list, (*ReservedNode).view)), "Marker": marker}, nil
}

func (s *Service) purchaseReserved(c *core.Ctx, in *struct {
	ReservedNodeOfferingId string
	NodeCount              int
}) (any, error) {
	o := offering(in.ReservedNodeOfferingId)
	if o == nil {
		return nil, fault("ReservedNodeOfferingNotFound", 404, "ReservedNodeOfferingId %s not found.", in.ReservedNodeOfferingId)
	}
	n := max(in.NodeCount, 1)
	s.mu.Lock()
	defer s.mu.Unlock()
	id := core.UUID()
	rn := &ReservedNode{ReservedNodeId: id, ReservedNodeOfferingId: o.ReservedNodeOfferingId, NodeType: o.NodeType, StartTime: time.Now().UTC(),
		Duration: o.Duration, FixedPrice: o.FixedPrice, UsagePrice: o.UsagePrice, CurrencyCode: o.CurrencyCode, State: "payment-pending",
		OfferingType: o.OfferingType, NodeCount: n, ReservedNodeOfferingType: o.ReservedNodeOfferingType, RecurringAmount: o.RecurringAmount}
	s.st.Reserved[key(c, id)] = rn
	return map[string]any{"ReservedNode": rn.view()}, nil
}

// reservedNode finds a purchased node, or says it is not there with msg.
func (s *Service) reservedNode(c *core.Ctx, id string) (*ReservedNode, error) {
	if !uuidRe.MatchString(id) {
		return nil, invalid("The parameter ReservedNodeId is not a valid identifier. Identifiers must be valid UUID strings of the form 'xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx' where 'x' is an ASCII character a-f or 0-9.")
	}
	if rn := s.st.Reserved[key(c, id)]; rn != nil {
		return rn, nil
	}
	return nil, fault("ReservedNodeNotFound", 404, "Reserved Node %s not found.", id)
}

func (s *Service) exchangeOfferings(c *core.Ctx, in *struct {
	ReservedNodeId, Marker string
	MaxRecords             int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.reservedNode(c, in.ReservedNodeId); err != nil {
		return nil, err
	}
	return map[string]any{"ReservedNodeOfferings": listed[struct{}](nil)}, nil
}

func (s *Service) acceptExchange(c *core.Ctx, in *struct{ ReservedNodeId, TargetReservedNodeOfferingId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.reservedNode(c, in.ReservedNodeId); err != nil {
		return nil, err
	}
	if offering(in.TargetReservedNodeOfferingId) == nil {
		return nil, fault("ReservedNodeOfferingNotFound", 404, "ReservedNodeOfferingId %s not found.", in.TargetReservedNodeOfferingId)
	}
	return nil, fault("InvalidReservedNodeState", 400, "Reserved node %s is not active.", in.ReservedNodeId)
}

func (s *Service) exchangeStatus(c *core.Ctx, in *struct {
	ReservedNodeId, ReservedNodeExchangeRequestId, Marker string
	MaxRecords                                            int
}) (any, error) {
	if in.ReservedNodeId == "" && in.ReservedNodeExchangeRequestId == "" {
		return nil, combo("You must supply one or both of the optional ReservedNodeId and ReservedNodeExchangeRequestId parameters.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if in.ReservedNodeId != "" {
		if _, err := s.reservedNode(c, in.ReservedNodeId); err != nil {
			if e, ok := err.(*core.Error); ok && e.Code == "ReservedNodeNotFound" {
				return nil, fault("ReservedNodeNotFound", 404, "ReservedNodeId %s not found.", in.ReservedNodeId)
			}
			return nil, err
		}
	} else {
		return nil, fault("ReservedNodeExchangeNotFond", 404, "Reserved node exchange %s not found.", in.ReservedNodeExchangeRequestId)
	}
	return map[string]any{"ReservedNodeExchangeStatusDetails": listed[struct{}](nil)}, nil
}

func (s *Service) describeTableRestore(c *core.Ctx, in *struct {
	ClusterIdentifier, TableRestoreRequestId, Marker string
	MaxRecords                                       int
}) (any, error) {
	if in.ClusterIdentifier == "" && in.TableRestoreRequestId == "" {
		return nil, combo("You must supply one or both of the ClusterIdentifier and TableRestoreRequestId parameters.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if in.ClusterIdentifier != "" {
		if _, err := s.cluster(c, in.ClusterIdentifier); err != nil {
			return nil, err
		}
	} else {
		return nil, fault("TableRestoreNotFoundFault", 400, "Table restore request %s not found.", in.TableRestoreRequestId)
	}
	return map[string]any{"TableRestoreStatusDetails": listed[struct{}](nil)}, nil
}

var uuidRe = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
