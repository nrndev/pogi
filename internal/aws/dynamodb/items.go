package dynamodb

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// writeInput is the input of PutItem, UpdateItem and DeleteItem, and of each
// TransactWriteItems action.
type writeInput struct {
	TableName                           string
	Key                                 Item
	Item                                Item
	ConditionExpression                 string
	UpdateExpression                    string
	ExpressionAttributeNames            map[string]string
	ExpressionAttributeValues           map[string]*Value
	ReturnValues                        string
	ReturnValuesOnConditionCheckFailure string
	ReturnConsumedCapacity              string
	ReturnItemCollectionMetrics         string
	Expected                            map[string]expected   // legacy
	AttributeUpdates                    map[string]attrUpdate // legacy
	ConditionalOperator                 string                // legacy

	// Set by PartiQL statements, which parse their own conditions and updates.
	cond   *node
	acts   []action
	insert bool // a duplicate key is DuplicateItemException, not a failed condition
}

// collectionMetrics is the ItemCollectionMetrics entry for a write: only tables with a local secondary
// index have item collections. The size is the widest range DynamoDB reports.
func collectionMetrics(ch *change) map[string]any {
	if len(ch.t.LSIs) == 0 {
		return nil
	}
	it, hash := ch.new, keyNames(ch.t.Keys)[0]
	if it == nil {
		it = ch.old
	}
	if it[hash] == nil { // deleting an item that was never there
		return nil
	}
	return map[string]any{"ItemCollectionKey": Item{hash: it[hash]}, "SizeEstimateRangeGB": []float64{0, 1}}
}

// change is a planned write: the item before and after (nil when absent).
type change struct {
	t        *Table
	k        string
	old, new Item
	paths    []path // UpdateItem targets, for UPDATED_* return values
	fail     error  // errCondFailed, or an error found while applying the update
	dup      bool   // the failed condition was a PartiQL INSERT finding its key
	check    bool   // a ConditionCheck: it writes nothing
}

var errCondFailed = errors.New("conditional check failed")

// itemFault is a problem with one item's key or index values. A transaction reports it as a
// ValidationError cancellation reason; every other call answers it as a plain error.
type itemFault struct{ error }

func (e itemFault) Unwrap() error { return e.error }

// fault marks err as an itemFault, except the errors DynamoDB answers for the whole request.
func fault(err error) error {
	if err == nil {
		return nil
	}
	m := core.AsError(err).Msg
	if strings.Contains(m, "cannot contain an empty") || strings.HasPrefix(m, "Attribute name is too large") || strings.Contains(m, "Supplied AttributeValue") || strings.HasPrefix(m, "Item size") || strings.Contains(m, "contains duplicates") || isNumErr(err) {
		return err
	}
	return itemFault{err}
}

// plan works out one write without applying it; lock held. op is Put,
// Update, Delete or ConditionCheck. Request errors are returned; a failed
// condition or update is left in change.fail for the caller to report.
func (s *Service) plan(c *core.Ctx, op string, in *writeInput) (*change, error) {
	t, err := s.table(c, in.TableName)
	if err != nil {
		return nil, err
	}
	x, err := newExprs(in.ExpressionAttributeNames, in.ExpressionAttributeValues)
	if err != nil {
		return nil, err
	}
	key := in.Key
	if op == "Put" {
		if err := checkItem(in.Item); err != nil {
			return nil, err
		}
		if err := t.fits(in.Item); err != nil {
			return nil, fault(err)
		}
		key = pick(in.Item, keyNames(t.Keys)...)
	} else if err := t.checkKey(key); err != nil {
		return nil, fault(err)
	}
	cond := in.cond
	if cond == nil {
		if cond, err = x.cond(in.ConditionExpression, "ConditionExpression"); err != nil {
			return nil, err
		}
		if cond == nil {
			if cond, err = expectedCond(in.Expected, in.ConditionalOperator); err != nil {
				return nil, err
			}
		}
	}
	acts := in.acts
	if op == "Update" {
		if acts == nil {
			if acts, err = x.update(in.UpdateExpression); err != nil {
				return nil, err
			}
		}
		if acts == nil {
			if acts, err = legacyUpdates(in.AttributeUpdates); err != nil {
				return nil, err
			}
		}
		for _, a := range acts {
			if slices.Contains(keyNames(t.Keys), a.path[0].(string)) {
				return nil, errVal("One or more parameter values were invalid: Cannot update attribute %s. This attribute is part of the key", a.path[0])
			}
		}
	}
	if err := x.unused(); err != nil {
		return nil, err
	}
	ch := &change{t: t, k: t.key(key), dup: in.insert}
	ch.old = t.Items[ch.k]
	if cond != nil && !cond.test(ch.old) {
		ch.fail = errCondFailed
		return ch, nil
	}
	switch op {
	case "Put":
		ch.new = in.Item
	case "Update":
		base := ch.old
		if base == nil {
			base = key
		}
		if ch.new, ch.fail = apply(base, acts); ch.fail == nil {
			if ch.fail = t.fits(ch.new); ch.fail != nil && strings.HasPrefix(core.AsError(ch.fail).Msg, "Item size") {
				ch.fail = errVal("Item size to update has exceeded the maximum allowed size") // a transaction cancels with it
			}
		}
		for _, a := range acts {
			ch.paths = append(ch.paths, a.path)
		}
	case "ConditionCheck":
		ch.new, ch.check = ch.old, true
	}
	return ch, nil
}

// failure renders change.fail for a single-item write.
func (ch *change) failure(returnValues string) error {
	if ch.fail != errCondFailed {
		return ch.fail
	}
	if ch.dup {
		return core.Errorf(400, "DuplicateItemException", "Duplicate primary key exists in table")
	}
	e := &apiError{err: core.Errorf(400, "ConditionalCheckFailedException", "The conditional request failed")}
	if returnValues == "ALL_OLD" && ch.old != nil {
		e.extra = map[string]any{"Item": ch.old}
	}
	return e
}

// commit applies a planned change and records it in the stream; lock held.
func (s *Service) commit(ch *change) {
	if ch.new == nil {
		delete(ch.t.Items, ch.k)
		s.j.Delete(ikey(ch.t, ch.k))
	} else {
		ch.t.Items[ch.k] = ch.new
		s.j.Put(ikey(ch.t, ch.k), ch.new)
	}
	s.record(ch.t, ch.old, ch.new, nil)
	s.replicate(ch.t, ch.k, ch.old, ch.new)
}

func consumed(mode, table string, units float64) map[string]any {
	return consumedIdx(mode, table, units, nil, nil, "")
}

// consumedIdx is consumed for a write that also costs units in the indexes that hold the item. The
// total counts them all; kind (WriteCapacityUnits for a transaction) is repeated at every level.
func consumedIdx(mode, table string, units float64, gsi, lsi map[string]float64, kind string) map[string]any {
	total := units
	for _, m := range []map[string]float64{gsi, lsi} {
		for _, u := range m {
			total += u
		}
	}
	level := func(u float64) map[string]any {
		out := map[string]any{"CapacityUnits": u}
		if kind != "" {
			out[kind] = u
		}
		return out
	}
	switch mode {
	case "TOTAL":
		out := level(total)
		out["TableName"] = table
		return out
	case "INDEXES":
		out := level(total)
		out["TableName"], out["Table"] = table, level(units)
		for key, m := range map[string]map[string]float64{"GlobalSecondaryIndexes": gsi, "LocalSecondaryIndexes": lsi} {
			if len(m) > 0 {
				idx := map[string]any{}
				for name, u := range m {
					idx[name] = level(u)
				}
				out[key] = idx
			}
		}
		return out
	}
	return nil
}

// indexWrites is what a write costs in each index that holds the item before or after it: one unit per
// KB of the index entry.
func indexWrites(ch *change) (gsi, lsi map[string]float64) {
	if ch.check {
		return nil, nil
	}
	gsi, lsi = map[string]float64{}, map[string]float64{}
	for _, ix := range slices.Concat(ch.t.GSIs, ch.t.LSIs) {
		size := 0
		for _, it := range []Item{ch.old, ch.new} {
			if it != nil && inIndex(ix, it) {
				size = max(size, itemSize(ch.t.indexView(ix, it)), 1)
			}
		}
		if size == 0 {
			continue
		}
		u := math.Ceil(float64(size) / 1024)
		if _, global := ch.t.index(ix.IndexName); global {
			gsi[ix.IndexName] = u
		} else {
			lsi[ix.IndexName] = u
		}
	}
	return gsi, lsi
}

// addUnits adds one write's index units to the running total of its table.
func addUnits(to map[string]map[string]float64, table string, from map[string]float64) {
	if to[table] == nil {
		to[table] = map[string]float64{}
	}
	for name, u := range from {
		to[table][name] += u
	}
}

// writeCapacity is the ConsumedCapacity of a single-item write (nil when not asked for).
func writeCapacity(mode string, ch *change) map[string]any {
	gsi, lsi := indexWrites(ch)
	return consumedIdx(mode, ch.t.Name, writeUnits(ch), gsi, lsi, "")
}

// capacities renders per-table units as a ConsumedCapacity list (nil when not asked for).
func capacities(mode string, units map[string]float64) []map[string]any {
	var out []map[string]any
	for _, name := range core.SortedKeys(units) {
		if cc := consumed(mode, name, units[name]); cc != nil {
			out = append(out, cc)
		}
	}
	return out
}

// txCapacities is capacities for a transaction, which also names the kind of units
// (ReadCapacityUnits or WriteCapacityUnits).
func txCapacities(mode string, units map[string]float64, kind string) []map[string]any {
	caps := capacities(mode, units)
	for _, cc := range caps {
		cc[kind] = cc["CapacityUnits"]
	}
	return caps
}

func writeUnits(ch *change) float64 {
	return math.Ceil(float64(max(itemSize(ch.old), itemSize(ch.new), 1)) / 1024)
}

func readUnits(size int, consistent bool) float64 {
	u := math.Ceil(float64(max(size, 1)) / 4096)
	if !consistent {
		u /= 2
	}
	return u
}

func (s *Service) putItem(c *core.Ctx, in *writeInput) (any, error) {
	return s.write(c, "Put", in, "NONE", "ALL_OLD")
}

func (s *Service) updateItem(c *core.Ctx, in *writeInput) (any, error) {
	return s.write(c, "Update", in, "NONE", "ALL_OLD", "UPDATED_OLD", "ALL_NEW", "UPDATED_NEW")
}

func (s *Service) deleteItem(c *core.Ctx, in *writeInput) (any, error) {
	return s.write(c, "Delete", in, "NONE", "ALL_OLD")
}

func (s *Service) write(c *core.Ctx, op string, in *writeInput, returns ...string) (any, error) {
	if in.ReturnValues != "" && !slices.Contains(returns, in.ReturnValues) {
		return nil, errVal("Return values set to invalid value")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	ch, err := s.plan(c, op, in)
	if err != nil {
		return nil, err
	}
	if ch.fail != nil {
		return nil, ch.failure(in.ReturnValuesOnConditionCheckFailure)
	}
	s.commit(ch)
	var attrs Item
	switch in.ReturnValues {
	case "ALL_OLD":
		attrs = ch.old
	case "ALL_NEW":
		attrs = ch.new
	case "UPDATED_OLD":
		attrs = project(ch.old, ch.paths)
	case "UPDATED_NEW":
		attrs = project(ch.new, ch.paths)
	}
	out := map[string]any{}
	if len(attrs) > 0 {
		out["Attributes"] = attrs
	}
	if cc := writeCapacity(in.ReturnConsumedCapacity, ch); cc != nil {
		out["ConsumedCapacity"] = cc
	}
	if m := collectionMetrics(ch); m != nil && in.ReturnItemCollectionMetrics == "SIZE" {
		out["ItemCollectionMetrics"] = m
	}
	return out, nil
}

// readInput is the input of GetItem, Query and Scan (and their batch and
// transaction forms).
type readInput struct {
	TableName                 string
	IndexName                 string
	Key                       Item
	Keys                      []Item // BatchGetItem
	Select                    string
	Limit                     int
	ConsistentRead            bool
	ScanIndexForward          *bool
	KeyConditionExpression    string
	FilterExpression          string
	ProjectionExpression      string
	ExpressionAttributeNames  map[string]string
	ExpressionAttributeValues map[string]*Value
	ExclusiveStartKey         Item
	Segment                   *int
	TotalSegments             *int
	ReturnConsumedCapacity    string
	AttributesToGet           []string             // legacy
	KeyConditions             map[string]condition // legacy
	QueryFilter               map[string]condition // legacy
	ScanFilter                map[string]condition // legacy
	ConditionalOperator       string               // legacy

	// Set by PartiQL SELECT: the whole WHERE (also used to find the
	// partitions to read), the projected paths and ORDER BY.
	where   *node
	partiql bool // set by ExecuteStatement: capacity is billed on the total read
	proj    []path
	orderBy string
	desc    bool
}

func (s *Service) getItem(c *core.Ctx, in *readInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.get(c, in)
}

// get serves GetItem; lock held.
func (s *Service) get(c *core.Ctx, in *readInput) (map[string]any, error) {
	// DynamoDB checks the expressions before it looks for the table.
	if err := in.mixedParams(); err != nil {
		return nil, err
	}
	x, err := newExprs(in.ExpressionAttributeNames, in.ExpressionAttributeValues)
	if err != nil {
		return nil, err
	}
	paths, err := x.projection(in.ProjectionExpression)
	if err != nil {
		return nil, err
	}
	if paths, err = attrPaths(paths, in.AttributesToGet); err != nil {
		return nil, err
	}
	if err := x.unused(); err != nil {
		return nil, err
	}
	t, err := s.table(c, in.TableName)
	if err != nil {
		return nil, err
	}
	if err := t.scalarKeys(paths); err != nil {
		return nil, err
	}
	if err := t.checkKey(in.Key); err != nil {
		return nil, fault(err)
	}
	out := map[string]any{}
	it := t.Items[t.key(in.Key)]
	size := itemSize(it) // the whole item is read, whatever the projection returns
	if it != nil {
		if paths != nil {
			it = project(it, paths)
		}
		out["Item"] = it
	}
	if cc := consumed(in.ReturnConsumedCapacity, t.Name, readUnits(size, in.ConsistentRead)); cc != nil {
		out["ConsumedCapacity"] = cc
	}
	return out, nil
}

// mixedParams refuses a request that uses both legacy and expression parameters.
func (in *readInput) mixedParams() error {
	var legacy, expr []string
	for _, p := range []struct {
		name string
		set  bool
	}{{"AttributesToGet", in.AttributesToGet != nil}, {"KeyConditions", in.KeyConditions != nil && in.KeyConditionExpression != ""},
		{"QueryFilter", in.QueryFilter != nil}, {"ScanFilter", in.ScanFilter != nil}, {"ConditionalOperator", in.ConditionalOperator != ""}} {
		if p.set {
			legacy = append(legacy, p.name)
		}
	}
	for _, p := range []struct {
		name string
		set  bool
	}{{"ProjectionExpression", in.ProjectionExpression != ""}, {"FilterExpression", in.FilterExpression != ""}, {"KeyConditionExpression", in.KeyConditionExpression != ""}} {
		if p.set {
			expr = append(expr, p.name)
		}
	}
	if len(legacy) == 0 || len(expr) == 0 {
		return nil
	}
	return errVal("Can not use both expression and non-expression parameters in the same request: Non-expression parameters: {%s} Expression parameters: {%s}",
		strings.Join(legacy, ", "), strings.Join(expr, ", "))
}

// attrPaths turns the legacy AttributesToGet into projection paths.
func attrPaths(paths []path, attrs []string) ([]path, error) {
	if paths != nil {
		return paths, nil
	}
	seen := map[string]bool{}
	for _, a := range attrs {
		if seen[a] {
			return nil, errVal("One or more parameter values were invalid: Duplicate value in attribute name: %s", a)
		}
		seen[a] = true
		paths = append(paths, path{a})
	}
	return paths, nil
}

func (s *Service) query(c *core.Ctx, in *readInput) (any, error) { return s.read(c, in, true) }
func (s *Service) scan(c *core.Ctx, in *readInput) (any, error)  { return s.read(c, in, false) }

// checkSelect words the Select rules of Query and Scan. They come after the model checks and before any table lookup.
func (in *readInput) checkSelect() error {
	const lead = "1 validation error detected: "
	var what string
	switch in.Select {
	case "":
		return nil
	case "COUNT":
		what = "only the Count"
	case "ALL_ATTRIBUTES", "ALL_PROJECTED_ATTRIBUTES":
		what = in.Select
	case "SPECIFIC_ATTRIBUTES":
		if in.AttributesToGet == nil && in.ProjectionExpression == "" {
			return errVal(lead + "Must specify the AttributesToGet or ProjectionExpression when choosing to get SPECIFIC_ATTRIBUTES")
		}
		return nil
	default:
		return errVal(lead+"Value '%s' at 'select' failed to satisfy constraint: Member must satisfy enum value set: [SPECIFIC_ATTRIBUTES, COUNT, ALL_ATTRIBUTES, ALL_PROJECTED_ATTRIBUTES]", in.Select)
	}
	if in.ProjectionExpression != "" {
		return errVal(lead+"Cannot specify the ProjectionExpression when choosing to get %s", what)
	}
	if in.AttributesToGet != nil {
		return errVal(lead+"Cannot specify the AttributesToGet when choosing to get %s", what)
	}
	if in.Select == "ALL_PROJECTED_ATTRIBUTES" && in.IndexName == "" {
		return errVal(lead + "ALL_PROJECTED_ATTRIBUTES can be used only when Querying using an IndexName")
	}
	return nil
}

// read serves Query and Scan.
func (s *Service) read(c *core.Ctx, in *readInput, query bool) (any, error) {
	if !strings.HasPrefix(in.TableName, "arn:") {
		if err := checkTableName(in.TableName); err != nil {
			return nil, err
		}
	}
	if err := in.checkSelect(); err != nil {
		return nil, err
	}
	switch {
	case in.Segment != nil && in.TotalSegments == nil:
		return nil, errVal("The TotalSegments parameter is required but was not present in the request when Segment parameter is present")
	case in.Segment == nil && in.TotalSegments != nil:
		return nil, errVal("The Segment parameter is required but was not present in the request when parameter TotalSegments is present")
	case in.Segment != nil && *in.Segment >= *in.TotalSegments:
		return nil, errVal("The Segment parameter is zero-based and must be less than parameter TotalSegments")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out, err := s.search(c, in, query)
	if err != nil {
		return nil, err
	}
	return out, nil
}

// search does the work of Query and Scan; lock held.
func (s *Service) search(c *core.Ctx, in *readInput, query bool) (map[string]any, error) {
	// DynamoDB checks the request itself (expression syntax, values) before it looks for the table.
	if err := in.mixedParams(); err != nil {
		return nil, err
	}
	x, err := newExprs(in.ExpressionAttributeNames, in.ExpressionAttributeValues)
	if err != nil {
		return nil, err
	}
	var kc *node
	if query {
		kc, err = x.cond(in.KeyConditionExpression, "KeyConditionExpression")
		if err == nil && kc == nil && in.KeyConditions != nil && len(in.KeyConditions) == 0 {
			err = errVal("Conditions must be at least length 1")
		}
		if err == nil && kc == nil {
			kc, err = legacyConds(in.KeyConditions, "")
			for _, name := range core.SortedKeys(in.KeyConditions) {
				if op := in.KeyConditions[name].ComparisonOperator; err == nil && !slices.Contains([]string{"EQ", "LE", "LT", "GE", "GT", "BEGINS_WITH", "BETWEEN"}, op) {
					err = errVal("One or more parameter values were invalid: Attempted conditional constraint is not an indexable operation")
				}
			}
		}
		if err != nil {
			return nil, err
		}
		if kc == nil {
			return nil, errVal("Either the KeyConditions or KeyConditionExpression parameter must be specified in the request.")
		}
	}
	filter, err := x.cond(in.FilterExpression, "FilterExpression")
	if legacy := in.ScanFilter; err == nil && filter == nil {
		if query {
			legacy = in.QueryFilter
		}
		if in.ConditionalOperator != "" && len(legacy) < 2 {
			return nil, errVal("ConditionalOperator can only be used when Filter or Expected has two or more elements")
		}
		filter, err = legacyConds(legacy, in.ConditionalOperator)
	}
	if err != nil {
		return nil, err
	}
	paths, err := x.projection(in.ProjectionExpression)
	if err != nil {
		return nil, err
	}
	if paths, err = attrPaths(paths, in.AttributesToGet); err != nil {
		return nil, err
	}
	if err := x.unused(); err != nil {
		return nil, err
	}
	t, err := s.table(c, in.TableName)
	if err != nil {
		return nil, err
	}
	keys, global := t.Keys, false
	var ix *index
	if in.IndexName != "" {
		if ix, global = t.index(in.IndexName); ix == nil {
			return nil, errVal("The table does not have the specified index: %s", in.IndexName)
		}
		if keys = ix.KeySchema; global && in.ConsistentRead {
			return nil, errVal("Consistent reads are not supported on global secondary indexes")
		}
	}
	nh := hashCount(keys)
	hashes := keyNames(keys)[:nh]
	var pin func(Item) bool
	if in.where != nil || in.orderBy != "" {
		if pin, err = in.pin(keys); err != nil {
			return nil, err
		}
	}
	var pks []*Value
	var sks []*node
	if query {
		if pks, sks, err = keyCond(kc, keys, t); err != nil {
			return nil, err
		}
	}
	if in.where != nil {
		filter = in.where
	}
	if k := keyNames(keys); query {
		for _, n := range core.SortedKeys(in.QueryFilter) {
			if slices.Contains(k, n) {
				return nil, errVal("QueryFilter can only contain non-primary key attributes: Primary key attribute: %s", n)
			}
		}
	}
	if query && in.FilterExpression != "" {
		for _, k := range keyNames(keys) {
			if filter.uses(k) {
				return nil, errVal("Filter Expression can only contain non-primary key attributes: Primary key attribute: %s", k)
			}
		}
	}
	if err := t.scalarKeys(slices.Concat(filter.paths(), paths), keys...); err != nil {
		return nil, err
	}
	if in.proj != nil {
		paths = in.proj
	}
	sel := in.Select
	switch {
	case sel == "" && paths != nil:
		sel = "SPECIFIC_ATTRIBUTES"
	case sel == "" && ix != nil:
		sel = "ALL_PROJECTED_ATTRIBUTES"
	case sel == "":
		sel = "ALL_ATTRIBUTES"
	case sel == "ALL_ATTRIBUTES" && global && ix.Projection.ProjectionType != "ALL":
		return nil, errVal("One or more parameter values were invalid: Select type ALL_ATTRIBUTES is not supported for global secondary index %s because its projection type is not ALL", ix.IndexName)
	}

	// Items come in key order: the index key, then the table key to break ties.
	order := keyNames(t.Keys)
	if ix != nil {
		order = uniq(slices.Concat(keyNames(ix.KeySchema), order))
	}
	lastKey := order
	if query {
		order = order[nh:] // one partition
	}
	byOrder := byKeys(order, query && in.ScanIndexForward != nil && !*in.ScanIndexForward || in.desc)
	var items []Item
	for _, it := range t.Items {
		switch {
		case ix != nil && !inIndex(ix, it):
		case query && !inPartition(it, hashes, pks, sks):
		case pin != nil && !pin(it):
		case in.TotalSegments != nil && segment(it[hashes[0]], *in.TotalSegments) != *in.Segment:
		default:
			items = append(items, it)
		}
	}
	slices.SortFunc(items, byOrder)
	if start := in.ExclusiveStartKey; start != nil {
		const invalid = "The provided starting key is invalid"
		if err := checkItem(start); err != nil {
			switch m := core.AsError(err).Msg; {
			case strings.Contains(m, "Supplied AttributeValue"):
				return nil, errVal("%s: %s", invalid, m)
			case isNumErr(err):
				return nil, err
			}
			return nil, errVal(invalid)
		}
		if ix != nil && !query { // a Scan cursor with a key of the wrong type names the index
			for _, n := range lastKey {
				if v := start[n]; v != nil && v.kind() != t.attrType(n) {
					return nil, errVal("One or more parameter values were invalid: Type mismatch for Index Key %s Expected: %s Actual: %s IndexName: %s", n, t.attrType(n), v.kind(), ix.IndexName)
				}
			}
		}
		bad, partial := len(start) != len(lastKey), len(start) < len(lastKey)
		for _, n := range lastKey {
			if start[n] == nil || start[n].kind() != t.attrType(n) {
				bad = true
			}
		}
		for n := range start {
			partial = partial && slices.Contains(lastKey, n)
		}
		if bad {
			if partial && !query && ix == nil && len(start) > 0 { // a base-table scan cursor with some key parts missing
				return nil, errVal("%s: The provided key element does not match the schema", invalid)
			}
			return nil, errVal(invalid)
		}
		for i, n := range lastKey {
			if err := keyValue(start[n], n, i < nh); err != nil {
				if ix != nil && slices.Contains(keyNames(ix.KeySchema), n) && strings.Contains(err.Error(), "cannot contain an empty") {
					return nil, errVal("One or more parameter values are not valid. A value specified for a secondary index key is not supported. The AttributeValue for a key attribute cannot contain an empty %s value. IndexName: %s, IndexKey: %s",
						map[string]string{"S": "string", "B": "binary"}[start[n].kind()], ix.IndexName, n)
				}
				return nil, err
			}
		}
		if query {
			hashDiffers := false
			for i, h := range hashes {
				hashDiffers = hashDiffers || !equal(start[h], pks[i])
			}
			rngFail := false
			for _, c := range sks {
				rngFail = rngFail || !c.test(pick(start, c.args[0].path[0].(string)))
			}
			switch {
			case rngFail:
				return nil, errVal("The provided starting key does not match the range key predicate")
			case hashDiffers && len(sks) > 0:
				return nil, errVal("The query can return at most one row and cannot be restarted")
			case hashDiffers:
				return nil, errVal("The provided starting key is outside query boundaries based on provided conditions")
			case ix == nil && len(sks) == 1 && sks[0].op == "=":
				return nil, errVal("The provided exclusive start key is invalid")
			}
		}
		for len(items) > 0 && byOrder(items[0], start) <= 0 {
			items = items[1:]
		}
	}

	found, scanned, size := []Item{}, 0, 0
	scanUnits := 0.0 // a Scan charges each item it reads on its own
	out := map[string]any{}
	for _, it := range items {
		if in.Limit > 0 && scanned == in.Limit || size > 1<<20 {
			break
		}
		scanned++
		size += itemSize(it)
		scanUnits += readUnits(itemSize(it), in.ConsistentRead || ix != nil)
		if in.Limit > 0 && scanned == in.Limit || size > 1<<20 {
			out["LastEvaluatedKey"] = pick(it, lastKey...)
		}
		view := it
		if global { // a GSI holds only its projection; an LSI can fetch from the table
			view = t.indexView(ix, it)
		}
		if filter != nil && !filter.test(view) {
			continue
		}
		switch sel {
		case "SPECIFIC_ATTRIBUTES":
			view = project(view, paths)
		case "ALL_PROJECTED_ATTRIBUTES":
			view = t.indexView(ix, it)
		}
		found = append(found, view)
	}
	out["Count"], out["ScannedCount"] = len(found), scanned
	if sel != "COUNT" {
		out["Items"] = found
	}
	units := readUnits(size, in.ConsistentRead)
	if !query && (!in.partiql || pin == nil) { // a PartiQL SELECT that pins the partition key bills like a Query
		units = scanUnits
	}
	if cc := consumed(in.ReturnConsumedCapacity, t.Name, units); cc != nil {
		if ix != nil && in.ReturnConsumedCapacity == "INDEXES" {
			kind := map[bool]string{true: "GlobalSecondaryIndexes", false: "LocalSecondaryIndexes"}[global]
			cc[kind] = map[string]any{ix.IndexName: map[string]any{"CapacityUnits": units}}
			cc["Table"] = map[string]any{"CapacityUnits": 0.0}
		}
		out["ConsumedCapacity"] = cc
	}
	return out, nil
}

func uniq(xs []string) []string {
	var out []string
	for _, x := range xs {
		if !slices.Contains(out, x) {
			out = append(out, x)
		}
	}
	return out
}

// segment assigns a partition key to one of n parallel scan segments.
func segment(pk *Value, n int) int {
	h := fnv.New32a()
	h.Write([]byte(keyOf(Item{"k": pk}, "k")))
	return int(h.Sum32() % uint32(n))
}

// hashCount is the number of partition key attributes of a key schema:
// one, except in a global secondary index with multi-attribute keys.
func hashCount(ks []keyElem) int {
	n := 0
	for _, k := range ks {
		if k.KeyType == "HASH" {
			n++
		}
	}
	return n
}

// inPartition reports whether an item has the queried partition key values
// and meets every sort key condition.
func inPartition(it Item, hashes []string, pks []*Value, sks []*node) bool {
	for i, h := range hashes {
		if !equal(it[h], pks[i]) {
			return false
		}
	}
	for _, sk := range sks {
		if !sk.test(it) {
			return false
		}
	}
	return true
}

// keyCond splits a key condition into the partition key values (one per
// HASH attribute) and the sort key conditions. Sort key conditions go left
// to right without gaps and only the last one may be a range, as in AWS.
func keyCond(n *node, keys []keyElem, t *Table) (pks []*Value, sks []*node, err error) {
	names := keyNames(keys)
	nh := hashCount(keys)
	var conds []*node
	var walk func(n *node)
	walk = func(n *node) {
		if n.op == "and" {
			walk(n.args[0])
			walk(n.args[1])
		} else {
			conds = append(conds, n)
		}
	}
	walk(n)
	unsupported := errVal("Query key condition not supported")
	pks = make([]*Value, nh)
	rngs := make([]*node, len(names)-nh)
	foreign := false // a condition on an attribute that is not in the key
	for _, c := range conds {
		if !slices.Contains([]string{"=", "<", "<=", ">", ">=", "between", "begins_with"}, c.op) {
			return nil, nil, unsupported
		}
		if paths := slices.IndexFunc(c.args[1:], func(a *node) bool { return a.op == "path" }); c.args[0].op == "path" && paths >= 0 {
			return nil, nil, errVal("Invalid KeyConditionExpression: Invalid condition in KeyConditionExpression: Multiple attribute names used in one condition")
		}
		if c.args[0].op != "path" || len(c.args[0].path) != 1 || slices.ContainsFunc(c.args[1:], func(a *node) bool { return a.op != "value" }) {
			return nil, nil, unsupported
		}
		name := c.args[0].path[0].(string)
		i := slices.Index(names, name)
		switch {
		case i < 0:
			foreign = true
			continue
		case i < nh && c.op != "=":
			return nil, nil, unsupported
		case i < nh && pks[i] != nil || i >= nh && rngs[i-nh] != nil:
			return nil, nil, errVal("Invalid KeyConditionExpression: KeyConditionExpressions must only contain one condition per key")
		}
		for _, a := range c.args[1:] {
			if a.val.kind() != t.attrType(name) {
				return nil, nil, errVal("One or more parameter values were invalid: Condition parameter type does not match schema type")
			}
			if err := keyValue(a.val, name, i < nh); err != nil {
				return nil, nil, err
			}
		}
		if i < nh {
			pks[i] = c.args[1].val
		} else {
			rngs[i-nh] = c
		}
	}
	if len(conds) > len(names) {
		return nil, nil, errVal("The number of query conditions (%d) exceeds the number of key attributes defined in the schema (%d)", len(conds), len(names))
	}
	for i, pk := range pks {
		if pk == nil {
			return nil, nil, errVal("Query condition missed key schema element: %s", names[i])
		}
	}
	for i, c := range rngs {
		switch {
		case c == nil && foreign:
			return nil, nil, errVal("Query condition missed key schema element: %s", names[nh+i])
		case c == nil:
			if slices.ContainsFunc(rngs[i:], func(c *node) bool { return c != nil }) {
				return nil, nil, errVal("Query condition missed key schema element: %s", names[nh+i])
			}
		case c.op != "=" && slices.ContainsFunc(rngs[i+1:], func(c *node) bool { return c != nil }):
			return nil, nil, errVal("Query key condition not supported: only the last sort key attribute can use a range condition")
		default:
			sks = append(sks, c)
		}
	}
	return pks, sks, nil
}

func (s *Service) batchGet(c *core.Ctx, in *struct {
	RequestItems           map[string]*readInput
	ReturnConsumedCapacity string
}) (any, error) {
	n := 0
	for _, r := range in.RequestItems {
		n += len(r.Keys)
	}
	switch {
	case n == 0:
		return nil, errVal("1 validation error detected: Value at 'requestItems' failed to satisfy constraint: Member must have length greater than or equal to 1")
	case n > 100:
		return nil, errVal("Too many items requested for the BatchGetItem call")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	resp, units := map[string][]Item{}, map[string]float64{}
	for name, r := range in.RequestItems {
		t, err := s.table(c, name)
		if err != nil {
			return nil, err
		}
		resp[name] = []Item{}
		seen, size := map[string]bool{}, 0
		for _, k := range r.Keys {
			got, err := s.get(c, &readInput{TableName: name, Key: k, ProjectionExpression: r.ProjectionExpression,
				ExpressionAttributeNames: r.ExpressionAttributeNames, AttributesToGet: r.AttributesToGet})
			if err != nil {
				return nil, err
			}
			if seen[t.key(k)] {
				return nil, errVal("Provided list of item keys contains duplicates")
			}
			seen[t.key(k)] = true
			if it, ok := got["Item"].(Item); ok {
				resp[name] = append(resp[name], it)
				size += itemSize(it)
			}
		}
		units[name] = readUnits(size, r.ConsistentRead)
	}
	out := map[string]any{"Responses": resp, "UnprocessedKeys": map[string]any{}}
	if caps := capacities(in.ReturnConsumedCapacity, units); caps != nil {
		out["ConsumedCapacity"] = caps
	}
	return out, nil
}

func (s *Service) batchWrite(c *core.Ctx, in *struct {
	RequestItems map[string][]struct {
		PutRequest    *writeInput
		DeleteRequest *writeInput
	}
	ReturnConsumedCapacity      string
	ReturnItemCollectionMetrics string
}) (any, error) {
	n := 0
	for _, reqs := range in.RequestItems {
		n += len(reqs)
	}
	switch {
	case n == 0:
		return nil, errVal("1 validation error detected: Value at 'requestItems' failed to satisfy constraint: Member must have length greater than or equal to 1")
	case n > 25:
		return nil, errVal("Too many items requested for the BatchWriteItem call")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var chs []*change
	seen := map[*Table]map[string]bool{}
	for name, reqs := range in.RequestItems {
		for _, r := range reqs {
			op, w := "Put", r.PutRequest
			if w == nil {
				op, w = "Delete", r.DeleteRequest
			}
			if w == nil || r.PutRequest != nil && r.DeleteRequest != nil {
				return nil, errVal("1 validation error detected: a WriteRequest must contain exactly one of PutRequest or DeleteRequest")
			}
			ch, err := s.plan(c, op, &writeInput{TableName: name, Item: w.Item, Key: w.Key})
			if err != nil {
				return nil, err
			}
			if seen[ch.t] == nil {
				seen[ch.t] = map[string]bool{}
			}
			if seen[ch.t][ch.k] {
				return nil, errVal("Provided list of item keys contains duplicates")
			}
			seen[ch.t][ch.k] = true
			chs = append(chs, ch)
		}
	}
	units, metrics := map[string]float64{}, map[string][]map[string]any{}
	for _, ch := range chs {
		s.commit(ch)
		units[ch.t.Name] += writeUnits(ch)
		if m := collectionMetrics(ch); m != nil {
			metrics[ch.t.Name] = append(metrics[ch.t.Name], m)
		}
	}
	out := map[string]any{"UnprocessedItems": map[string]any{}}
	if caps := capacities(in.ReturnConsumedCapacity, units); caps != nil {
		out["ConsumedCapacity"] = caps
	}
	if in.ReturnItemCollectionMetrics == "SIZE" && len(metrics) > 0 {
		out["ItemCollectionMetrics"] = metrics
	}
	return out, nil
}

func (s *Service) transactWrite(c *core.Ctx, in *struct {
	TransactItems []struct {
		ConditionCheck, Put, Delete, Update *writeInput
	}
	ClientRequestToken          string
	ReturnConsumedCapacity      string
	ReturnItemCollectionMetrics string
}) (any, error) {
	if n := len(in.TransactItems); n == 0 || n > 100 {
		return nil, errVal("1 validation error detected: Value at 'transactItems' failed to satisfy constraint: Member must have length less than or equal to 100 and greater than or equal to 1")
	}
	ops := make([]txOp, len(in.TransactItems))
	for i, ti := range in.TransactItems {
		var op, member string
		var w *writeInput
		set := 0
		for _, m := range []struct {
			op, member string
			w          *writeInput
		}{{"ConditionCheck", "conditionCheck", ti.ConditionCheck}, {"Put", "put", ti.Put}, {"Delete", "delete", ti.Delete}, {"Update", "update", ti.Update}} {
			if m.w != nil {
				op, member, w = m.op, m.member, m.w
				set++
			}
		}
		switch {
		case set == 0:
			return nil, errVal("1 validation error detected: Value '' at 'transactItems' failed to satisfy constraint: TransactWriteRequest should contain Delete or Put or Update or ConditionCheck")
		case set > 1:
			return nil, errVal("TransactItems can only contain one of Check, Put, Update or Delete")
		}
		if err := checkTransactTable(w.TableName, i+1, member); err != nil {
			return nil, err
		}
		ops[i] = txOp{op, w}
	}
	b, _ := json.Marshal(in.TransactItems)
	return s.transact(c, ops, in.ClientRequestToken, b, in.ReturnConsumedCapacity, in.ReturnItemCollectionMetrics == "SIZE")
}

// checkTransactTable checks the table name of item n (from 1) of a transaction, which a name or a table ARN.
func checkTransactTable(name string, n int, member string) error {
	at := fmt.Sprintf("transactItems.%d.member.%s.tableName", n, member)
	if strings.HasPrefix(name, "arn:") {
		if _, _, _, res, ok := core.ParseARN(name); ok && strings.Contains(res, "/index/") {
			return errVal("1 validation error detected: Value '%s' at '%s' failed to satisfy constraint: Valid ARN format is 'arn:<awsPartition>:<vendor>:<region>:<subscriber>:resourceType/resourceName', where Resource name must have length less than or equal to 255, Resource name must have length greater than or equal to 3, Resource name must satisfy regular expression pattern: [a-zA-Z0-9_.-]+", name, at)
		}
		return nil
	}
	return checkTableNameAt(name, at)
}

// txOp is one write of a transaction: op is Put, Update, Delete or ConditionCheck.
type txOp struct {
	op string
	w  *writeInput
}

// transact runs a transaction of writes all or nothing. request is the
// request's content, which tells a retry from a different request with the
// same token.
func (s *Service) transact(c *core.Ctx, ops []txOp, tok string, request []byte, returnCapacity string, wantMetrics bool) (any, error) {
	sum := sha256.Sum256(request)
	hash, tk := hex.EncodeToString(sum[:]), c.Account+"/"+tok
	s.mu.Lock()
	defer s.mu.Unlock()
	if old, ok := s.st.Tokens[tk]; ok && tok != "" && time.Since(old.At) < 10*time.Minute {
		if old.Hash != hash {
			return nil, core.Errorf(400, "IdempotentParameterMismatchException", "Request with the same client token was made with different parameters")
		}
		return nil, nil // a retry of a transaction that already succeeded
	}
	chs := make([]*change, len(ops))
	reasons := make([]map[string]any, len(ops))
	var codes []string
	seen := map[string]bool{}
	failed := false
	for i, o := range ops {
		op, w := o.op, o.w
		ch, err := s.plan(c, op, w)
		var f itemFault
		if errors.As(err, &f) {
			reasons[i] = map[string]any{"Code": "ValidationError", "Message": core.AsError(f.error).Msg}
			codes, failed = append(codes, "ValidationError"), true
			continue
		}
		if err != nil {
			return nil, err
		}
		id := ch.t.arn() + "\x00" + ch.k
		if seen[id] {
			return nil, errVal("Transaction request cannot include multiple operations on one item")
		}
		seen[id] = true
		chs[i], reasons[i] = ch, map[string]any{"Code": "None"}
		switch {
		case ch.fail == errCondFailed && ch.dup:
			reasons[i] = map[string]any{"Code": "DuplicateItem", "Message": "Duplicate primary key exists in table"}
		case ch.fail == errCondFailed:
			reasons[i] = map[string]any{"Code": "ConditionalCheckFailed", "Message": "The conditional request failed"}
			if w.ReturnValuesOnConditionCheckFailure == "ALL_OLD" && ch.old != nil {
				reasons[i]["Item"] = ch.old
			}
		case ch.fail != nil:
			reasons[i] = map[string]any{"Code": "ValidationError", "Message": core.AsError(ch.fail).Msg}
		}
		failed = failed || ch.fail != nil
		codes = append(codes, reasons[i]["Code"].(string))
	}
	if failed {
		msg := "Transaction cancelled, please refer cancellation reasons for specific reasons [" + strings.Join(codes, ", ") + "]"
		return nil, &apiError{core.Errorf(400, "TransactionCanceledException", "%s", msg), map[string]any{"CancellationReasons": reasons, "Message": msg}}
	}
	units, metrics := map[string]float64{}, map[string][]map[string]any{}
	gsiUnits, lsiUnits := map[string]map[string]float64{}, map[string]map[string]float64{}
	for i, ch := range chs {
		gsi, lsi := indexWrites(ch)
		addUnits(gsiUnits, ch.t.Name, gsi)
		addUnits(lsiUnits, ch.t.Name, lsi)
		if ops[i].op != "ConditionCheck" {
			s.commit(ch)
			if m := collectionMetrics(ch); m != nil && wantMetrics {
				metrics[ch.t.Name] = append(metrics[ch.t.Name], m)
			}
		}
		units[ch.t.Name] += 2 * writeUnits(ch) // transactions cost double
	}
	if tok != "" {
		for k, v := range s.st.Tokens {
			if time.Since(v.At) > 10*time.Minute {
				delete(s.st.Tokens, k)
				s.j.Delete("x/" + k)
			}
		}
		s.st.Tokens[tk] = token{hash, time.Now()}
		s.j.Put("x/"+tk, s.st.Tokens[tk])
	}
	out := map[string]any{}
	var caps []map[string]any
	for _, name := range core.SortedKeys(units) {
		if cc := consumedIdx(returnCapacity, name, units[name], gsiUnits[name], lsiUnits[name], "WriteCapacityUnits"); cc != nil {
			caps = append(caps, cc)
		}
	}
	if caps != nil {
		out["ConsumedCapacity"] = caps
	}
	if len(metrics) > 0 {
		out["ItemCollectionMetrics"] = metrics
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

func (s *Service) transactGet(c *core.Ctx, in *struct {
	TransactItems          []struct{ Get readInput }
	ReturnConsumedCapacity string
}) (any, error) {
	if n := len(in.TransactItems); n == 0 || n > 100 {
		return nil, errVal("1 validation error detected: Value at 'transactItems' failed to satisfy constraint: Member must have length less than or equal to 100 and greater than or equal to 1")
	}
	for i, ti := range in.TransactItems {
		if err := checkTransactTable(ti.Get.TableName, i+1, "get"); err != nil {
			return nil, err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	resp, units := make([]map[string]any, len(in.TransactItems)), map[string]float64{}
	reasons, codes, failed, seen := make([]map[string]any, len(resp)), make([]string, len(resp)), false, map[string]bool{}
	for i, ti := range in.TransactItems {
		kb, _ := json.Marshal(ti.Get.Key)
		if id := ti.Get.TableName + "\x00" + string(kb); seen[id] {
			return nil, errVal("Transaction request cannot include multiple operations on one item")
		} else {
			seen[id] = true
		}
		var err error
		reasons[i], codes[i] = map[string]any{"Code": "None"}, "None"
		var f itemFault
		if resp[i], err = s.get(c, &ti.Get); errors.As(err, &f) {
			reasons[i], codes[i], failed = map[string]any{"Code": "ValidationError", "Message": core.AsError(f.error).Msg}, "ValidationError", true
			continue
		} else if err != nil {
			return nil, err
		}
		it, _ := resp[i]["Item"].(Item)
		if len(it) == 0 { // a projection that matches nothing leaves the entry empty
			delete(resp[i], "Item")
		}
		units[ti.Get.TableName] += 2 * readUnits(itemSize(it), true) // transactions cost double
	}
	if failed {
		msg := "Transaction cancelled, please refer cancellation reasons for specific reasons [" + strings.Join(codes, ", ") + "]"
		return nil, &apiError{core.Errorf(400, "TransactionCanceledException", "%s", msg), map[string]any{"CancellationReasons": reasons, "Message": msg}}
	}
	out := map[string]any{"Responses": resp}
	if caps := txCapacities(in.ReturnConsumedCapacity, units, "ReadCapacityUnits"); caps != nil {
		out["ConsumedCapacity"] = caps
	}
	return out, nil
}

// ---- legacy (pre-expression) parameters, translated to expression trees ----

type condition struct {
	ComparisonOperator string
	AttributeValueList []*Value
}

type expected struct {
	Value              *Value
	Exists             *bool
	ComparisonOperator string
	AttributeValueList []*Value
}

type attrUpdate struct {
	Action string // PUT, ADD, DELETE
	Value  *Value
}

var legacyOps = map[string]string{"EQ": "=", "NE": "<>", "LE": "<=", "LT": "<", "GE": ">=", "GT": ">", "NOT_NULL": "attribute_exists",
	"NULL": "attribute_not_exists", "CONTAINS": "contains", "NOT_CONTAINS": "contains", "BEGINS_WITH": "begins_with", "BETWEEN": "between", "IN": "in"}

// legacyKinds are the value types each legacy comparison operator accepts (the others take any).
var legacyKinds = map[string][]string{"LE": {"S", "N", "B"}, "LT": {"S", "N", "B"}, "GE": {"S", "N", "B"}, "GT": {"S", "N", "B"},
	"BETWEEN": {"S", "N", "B"}, "BEGINS_WITH": {"S", "B"}, "CONTAINS": {"S", "N", "B"}, "NOT_CONTAINS": {"S", "N", "B"}, "IN": {"S", "N", "B"}}

var legacyArgs = map[string]int{"NOT_NULL": 0, "NULL": 0, "BETWEEN": 2, "IN": -1}

func legacyNode(name string, c condition) (*node, error) {
	op, ok := legacyOps[c.ComparisonOperator]
	want, fixed := legacyArgs[c.ComparisonOperator]
	if !fixed {
		want = 1
	}
	if !ok || want >= 0 && len(c.AttributeValueList) != want || want < 0 && len(c.AttributeValueList) == 0 {
		return nil, errVal("One or more parameter values were invalid: Invalid number of argument(s) for the %s ComparisonOperator", c.ComparisonOperator)
	}
	n := &node{op: op, args: []*node{{op: "path", path: path{name}}}}
	for _, v := range c.AttributeValueList {
		if err := v.check(); err != nil {
			return nil, err
		}
	}
	if c.ComparisonOperator == "IN" || c.ComparisonOperator == "BETWEEN" {
		for _, v := range c.AttributeValueList {
			if v.kind() != c.AttributeValueList[0].kind() {
				return nil, errVal("One or more parameter values were invalid: AttributeValues inside AttributeValueList must be of same type")
			}
		}
	}
	for _, v := range c.AttributeValueList {
		if err := v.check(); err != nil {
			return nil, err
		}
		if ok, limited := legacyKinds[c.ComparisonOperator]; limited && !slices.Contains(ok, v.kind()) {
			return nil, errVal("One or more parameter values were invalid: ComparisonOperator %s is not valid for %s AttributeValue type", c.ComparisonOperator, v.kind())
		}
		n.args = append(n.args, &node{op: "value", val: v})
	}
	if c.ComparisonOperator == "BETWEEN" {
		if o, ok := compare(c.AttributeValueList[0], c.AttributeValueList[1]); ok && o > 0 {
			return nil, errVal("One or more parameter values were invalid: The BETWEEN condition was provided a range where the lower bound is greater than the upper bound")
		}
	}
	if c.ComparisonOperator == "NOT_CONTAINS" {
		// a missing attribute does not match: NOT_CONTAINS is "exists and does not contain"
		n = &node{op: "and", args: []*node{{op: "attribute_exists", args: []*node{n.args[0]}}, {op: "not", args: []*node{n}}}}
	}
	return n, nil
}

// legacyConds joins KeyConditions, QueryFilter or ScanFilter with AND (or OR).
func legacyConds(conds map[string]condition, operator string) (*node, error) {
	var out *node
	for _, name := range core.SortedKeys(conds) {
		n, err := legacyNode(name, conds[name])
		if err != nil {
			return nil, err
		}
		out = join(out, n, operator)
	}
	return out, nil
}

func join(a, b *node, operator string) *node {
	if a == nil {
		return b
	}
	op := "and"
	if operator == "OR" {
		op = "or"
	}
	return &node{op: op, args: []*node{a, b}}
}

// expectedCond translates Expected: {Value}, {Exists: false} or a comparison.
func expectedCond(exp map[string]expected, operator string) (*node, error) {
	var out *node
	for _, name := range core.SortedKeys(exp) {
		e := exp[name]
		c := condition{e.ComparisonOperator, e.AttributeValueList}
		switch {
		case c.ComparisonOperator != "":
		case e.Exists != nil && !*e.Exists:
			c.ComparisonOperator = "NULL"
		case e.Value != nil:
			c = condition{"EQ", []*Value{e.Value}}
		default:
			return nil, errVal("One or more parameter values were invalid: Value must be provided when Exists is true for Attribute: %s", name)
		}
		n, err := legacyNode(name, c)
		if err != nil {
			return nil, err
		}
		out = join(out, n, operator)
	}
	return out, nil
}

// legacyUpdates translates AttributeUpdates into update actions.
func legacyUpdates(updates map[string]attrUpdate) ([]action, error) {
	var acts []action
	for _, name := range core.SortedKeys(updates) {
		u := updates[name]
		a := action{op: map[string]string{"": "SET", "PUT": "SET", "ADD": "ADD", "DELETE": "DELETE"}[u.Action], path: path{name}}
		if u.Value != nil {
			if err := u.Value.check(); err != nil {
				return nil, err
			}
			a.val = &node{op: "value", val: u.Value}
		}
		switch {
		case a.op == "":
			return nil, errVal("1 validation error detected: Value '%s' at 'attributeUpdates.%s.member.action' failed to satisfy constraint: Member must satisfy enum value set: [ADD, PUT, DELETE]", u.Action, name)
		case a.op == "DELETE" && u.Value == nil:
			a.op = "REMOVE"
		case u.Value == nil:
			return nil, errVal("One or more parameter values were invalid: Only DELETE action is allowed when no attribute value is specified")
		}
		acts = append(acts, a)
	}
	return acts, nil
}
