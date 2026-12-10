package ssm

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// OpsCenter: OpsItems with their related items, and OpsMetadata.

// OpsItem is an OpsCenter work item.
type OpsItem struct {
	Deleting    bool                `json:"deleting,omitempty"` // DeleteOpsItem was called: reads still work for a moment, writes are refused
	DeletedAt   time.Time           `json:"deletedAt,omitempty"`
	ID          string              `json:"id"`
	Account     string              `json:"account"`
	Region      string              `json:"region"`
	Title       string              `json:"title"`
	Source      string              `json:"source"`
	Description string              `json:"description,omitempty"`
	Status      string              `json:"status"`
	Category    string              `json:"category,omitempty"`
	Severity    string              `json:"severity,omitempty"`
	Priority    *int                `json:"priority,omitempty"`
	Type        string              `json:"type"`
	Data        map[string]opsDatum `json:"data,omitempty"`
	Notify      []map[string]string `json:"notify,omitempty"`
	Related     []map[string]string `json:"related,omitempty"`
	Extra       map[string]any      `json:"extra,omitempty"` // planned and actual times, as sent
	Items       []*RelatedItem      `json:"items,omitempty"`
	Tags        map[string]string   `json:"tags,omitempty"`
	CreatedBy   string              `json:"createdBy"`
	ModifiedBy  string              `json:"modifiedBy"`
	Created     time.Time           `json:"created"`
	Modified    time.Time           `json:"modified"`
}

type opsDatum struct{ Value, Type string }

// RelatedItem ties an OpsItem to another resource.
type RelatedItem struct {
	ID, Type, ResourceType, ResourceURI, By string
	Created                                 time.Time
}

func errNoOpsItem(c *core.Ctx) error {
	return core.Errorf(400, "OpsItemNotFoundException", "OpsItem not found. %s", javaTail(c, "OpsItemNotFoundException"))
}

// javaTail is the Java SDK's suffix that AWS puts on some messages.
func javaTail(c *core.Ctx, code string) string {
	return "(Service: AmazonSSM; Status Code: 400; Error Code: " + code + "; Request ID: " + c.RequestID + "; Proxy: null)"
}

func caller(c *core.Ctx) string {
	if c.Principal != "" {
		return c.Principal
	}
	return c.GlobalARN("iam", "root")
}

// reapOps drops the items whose deletion has run for 10 seconds: AWS shows a deleted item for a short time, then it is gone.
func (s *Service) reapOps() {
	for k, o := range s.st.OpsItems {
		if o.Deleting && time.Since(o.DeletedAt) > 10*time.Second {
			delete(s.st.OpsItems, k)
		}
	}
}

func (s *Service) opsItem(c *core.Ctx, id, arn string) (*OpsItem, error) {
	s.reapOps()
	if arn != "" {
		id = arn[strings.LastIndex(arn, "/")+1:]
	}
	if o := s.st.OpsItems[key(c.Account, c.Region, id)]; o != nil {
		return o, nil
	}
	return nil, errNoOpsItem(c)
}

func (o *OpsItem) arn() string {
	return core.ARN("ssm", o.Region, o.Account, "opsitem/"+o.ID)
}

func (o *OpsItem) version() string { return strconv.FormatInt(o.Modified.UnixMilli(), 10) }

func (o *OpsItem) data() map[string]any {
	m := map[string]any{}
	for k, v := range o.Data {
		m[k] = map[string]any{"Value": v.Value, "Type": orDefault(v.Type, "SearchableString")}
	}
	return m
}

// summary is the members DescribeOpsItems shows.
func (o *OpsItem) summary() map[string]any {
	m := map[string]any{"OpsItemId": o.ID, "OpsItemArn": o.arn(), "OpsItemType": o.Type, "Title": o.Title, "Source": o.Source, "Status": o.Status,
		"CreatedBy": o.CreatedBy, "CreatedTime": core.Time(o.Created), "LastModifiedBy": o.ModifiedBy, "LastModifiedTime": core.Time(o.Modified)}
	for k, v := range map[string]string{"Category": o.Category, "Severity": o.Severity} {
		if v != "" {
			m[k] = v
		}
	}
	if o.Priority != nil {
		m["Priority"] = *o.Priority
	}
	if len(o.Data) > 0 {
		m["OperationalData"] = o.data()
	}
	return m
}

func (o *OpsItem) out() map[string]any {
	m := o.summary()
	m["Version"] = o.version()
	m["Description"] = o.Description
	if o.Description == "" {
		delete(m, "Description")
	}
	m["OperationalData"] = o.data()
	m["Notifications"] = orEmpty(o.Notify)
	m["RelatedOpsItems"] = orEmpty(o.Related)
	for k, v := range o.Extra {
		m[k] = v
	}
	return m
}

// checkOpsData refuses an OperationalData key that begins with a name AWS keeps for itself.
func checkOpsData(c *core.Ctx, data map[string]opsDatum) error {
	for k := range data {
		l := strings.TrimPrefix(strings.ToLower(k), "/")
		for _, p := range []string{"amazon", "aws", "amzn", "ssm"} {
			if strings.HasPrefix(l, p) {
				return core.Errorf(400, "OpsItemInvalidParameterException", "One or more Operational data keys includes the following forbidden strings: '/amazon', '/aws', '/amzn', '/ssm', 'amazon', 'aws', 'ssm', or 'amzn'. %s", javaTail(c, "OpsItemInvalidParameterException"))
			}
		}
	}
	return nil
}

func (s *Service) createOpsItem(c *core.Ctx, in *struct {
	Title, Source, Description, Category, Severity, OpsItemType, AccountId string
	Priority                                                               *int
	OperationalData                                                        map[string]opsDatum
	Notifications, RelatedOpsItems                                         []map[string]string
	Tags                                                                   []tag
	ActualStartTime, ActualEndTime, PlannedStartTime, PlannedEndTime       any
}) (any, error) {
	if err := checkOpsData(c, in.OperationalData); err != nil {
		return nil, err
	}
	if in.OpsItemType == "" || in.OpsItemType == "/aws/issue" {
		if in.ActualStartTime != nil || in.ActualEndTime != nil || in.PlannedStartTime != nil || in.PlannedEndTime != nil {
			return nil, core.Errorf(400, "OpsItemInvalidParameterException", "Request contains invalid attributes related to planned or actual time %s", javaTail(c, "OpsItemInvalidParameterException"))
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now, who := time.Now().UTC(), caller(c)
	o := &OpsItem{ID: "oi-" + core.RandHex(6), Account: c.Account, Region: c.Region, Title: in.Title, Source: in.Source, Description: in.Description,
		Status: "Open", Category: in.Category, Severity: in.Severity, Priority: in.Priority, Type: orDefault(in.OpsItemType, "/aws/issue"),
		Data: in.OperationalData, Notify: in.Notifications, Related: in.RelatedOpsItems, Tags: tagMap(in.Tags), CreatedBy: who, ModifiedBy: who, Created: now, Modified: now,
		Extra: timesOf(map[string]any{"ActualStartTime": in.ActualStartTime, "ActualEndTime": in.ActualEndTime, "PlannedStartTime": in.PlannedStartTime, "PlannedEndTime": in.PlannedEndTime})}
	s.st.OpsItems[key(c.Account, c.Region, o.ID)] = o
	return map[string]any{"OpsItemId": o.ID, "OpsItemArn": o.arn()}, nil
}

// timesOf keeps the members that were sent.
func timesOf(m map[string]any) map[string]any {
	for k, v := range m {
		if v == nil {
			delete(m, k)
		}
	}
	return m
}

func (s *Service) getOpsItem(c *core.Ctx, in *struct{ OpsItemId, OpsItemArn string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	o, err := s.opsItem(c, in.OpsItemId, in.OpsItemArn)
	if err != nil {
		return nil, err
	}
	return map[string]any{"OpsItem": o.out()}, nil
}

func (s *Service) updateOpsItem(c *core.Ctx, in *struct {
	OpsItemId, OpsItemArn                                            string
	Title, Description, Status, Category, Severity                   *string
	Priority                                                         *int
	OperationalData                                                  map[string]opsDatum
	OperationalDataToDelete                                          []string
	Notifications, RelatedOpsItems                                   []map[string]string
	ActualStartTime, ActualEndTime, PlannedStartTime, PlannedEndTime any
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	o, err := s.opsItem(c, in.OpsItemId, in.OpsItemArn)
	if err == nil && o.Deleting {
		err = core.Errorf(409, "OpsItemConflictException", "Deletion of the provided OpsItem is already in progress (Service: AmazonSSM; Status Code: 409; Error Code: OpsItemConflictException; Request ID: %s; Proxy: null)", c.RequestID)
	}
	if err != nil {
		return nil, err
	}
	for p, v := range map[*string]*string{&o.Title: in.Title, &o.Description: in.Description, &o.Status: in.Status, &o.Category: in.Category, &o.Severity: in.Severity} {
		if v != nil {
			*p = *v
		}
	}
	if in.Priority != nil {
		o.Priority = in.Priority
	}
	if o.Data == nil {
		o.Data = map[string]opsDatum{}
	}
	for k, v := range in.OperationalData {
		o.Data[k] = v
	}
	for _, k := range in.OperationalDataToDelete {
		delete(o.Data, k)
	}
	if in.Notifications != nil {
		o.Notify = in.Notifications
	}
	if in.RelatedOpsItems != nil {
		o.Related = in.RelatedOpsItems
	}
	if o.Extra == nil {
		o.Extra = map[string]any{}
	}
	for k, v := range timesOf(map[string]any{"ActualStartTime": in.ActualStartTime, "ActualEndTime": in.ActualEndTime, "PlannedStartTime": in.PlannedStartTime, "PlannedEndTime": in.PlannedEndTime}) {
		o.Extra[k] = v
	}
	o.ModifiedBy = caller(c)
	if now := time.Now().UTC(); now.UnixMilli() > o.Modified.UnixMilli() {
		o.Modified = now
	} else {
		o.Modified = o.Modified.Add(time.Millisecond) // a new version always has a new number
	}
	return map[string]any{}, nil
}

func (s *Service) deleteOpsItem(c *core.Ctx, in *struct{ OpsItemId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if o, err := s.opsItem(c, in.OpsItemId, ""); err == nil { // AWS keeps showing the item, and does not mind a missing id
		o.Deleting, o.DeletedAt = true, time.Now()
	}
	return map[string]any{}, nil
}

type opsFilter struct {
	Key, Operator string
	Values        []string
}

// opsField is the value of a filter key on an OpsItem ("" when it has none).
func (o *OpsItem) field(k string) string {
	switch k {
	case "OpsItemId":
		return o.ID
	case "Status":
		return o.Status
	case "Source":
		return o.Source
	case "Title":
		return o.Title
	case "Category":
		return o.Category
	case "Severity":
		return o.Severity
	case "OpsItemType":
		return o.Type
	case "Priority":
		if o.Priority != nil {
			return strconv.Itoa(*o.Priority)
		}
	case "CreatedBy":
		return o.CreatedBy
	case "LastModifiedBy":
		return o.ModifiedBy
	case "CreatedTime":
		return o.Created.Format(time.RFC3339)
	case "LastModifiedTime":
		return o.Modified.Format(time.RFC3339)
	}
	return ""
}

func (o *OpsItem) matches(fs []opsFilter) bool {
	for _, f := range fs {
		have := o.field(f.Key)
		if !slices.ContainsFunc(f.Values, func(v string) bool {
			switch f.Operator {
			case "Contains":
				return strings.Contains(have, v)
			case "GreaterThan", "LessThan":
				a, e1 := strconv.Atoi(have)
				b, e2 := strconv.Atoi(v)
				if e1 != nil || e2 != nil { // times and other text compare as text (RFC 3339 sorts in time order)
					return have != "" && (f.Operator == "GreaterThan") == (have > v)
				}
				return (f.Operator == "GreaterThan") == (a > b)
			}
			return have == v
		}) {
			return false
		}
	}
	return true
}

func (s *Service) describeOpsItems(c *core.Ctx, in *struct {
	OpsItemFilters []opsFilter
	MaxResults     int
	NextToken      string
}) (any, error) {
	for _, f := range in.OpsItemFilters { // these keys take Equal only
		if f.Operator != "Equal" && slices.Contains([]string{"OpsItemId", "Status", "Priority", "Severity", "Category"}, f.Key) {
			return nil, core.Errorf(400, "OpsCenterInvalidArgumentException", "InvalidFilter")
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reapOps()
	var all []*OpsItem
	for _, o := range s.st.OpsItems {
		if o.Account == c.Account && o.Region == c.Region && o.matches(in.OpsItemFilters) {
			all = append(all, o)
		}
	}
	slices.SortFunc(all, func(a, b *OpsItem) int { return strings.Compare(a.ID, b.ID) })
	a, b, next, err := page(len(all), in.NextToken, in.MaxResults, 10)
	if err != nil {
		return nil, err
	}
	out := make([]map[string]any, 0, b-a)
	for _, o := range all[a:b] {
		out = append(out, o.summary())
	}
	res := map[string]any{"OpsItemSummaries": out}
	if next != "" {
		res["NextToken"] = next
	}
	return res, nil
}

// OpsItem events are not recorded: the list is always empty.
func (s *Service) listOpsItemEvents(c *core.Ctx, in *struct{ NextToken string }) (any, error) {
	return map[string]any{"Summaries": []any{}}, nil
}

// ---- related items ----

var resourceTypeRe = regexp.MustCompile(`^AWS::[A-Za-z0-9]+::[A-Za-z0-9]+$`)

func (r *RelatedItem) out() map[string]any {
	who := map[string]any{"Arn": r.By}
	return map[string]any{"OpsItemId": "", "AssociationId": r.ID, "AssociationType": r.Type, "ResourceType": r.ResourceType, "ResourceUri": r.ResourceURI,
		"CreatedBy": who, "CreatedTime": core.Time(r.Created), "LastModifiedBy": who, "LastModifiedTime": core.Time(r.Created)}
}

func (s *Service) associateOpsItemRelatedItem(c *core.Ctx, in *struct{ OpsItemId, AssociationType, ResourceType, ResourceUri string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	o, err := s.opsItem(c, in.OpsItemId, "")
	if err != nil {
		return nil, err
	}
	if !resourceTypeRe.MatchString(in.ResourceType) {
		return nil, &core.ErrorWith{E: core.Errorf(400, "OpsItemInvalidParameterException", "The resourceType entered is not valid. %s", javaTail(c, "OpsItemInvalidParameterException")),
			Extra: map[string]any{"ParameterNames": []string{"AssociatedResourceType"}}}
	}
	for _, r := range o.Items {
		if r.ResourceURI == in.ResourceUri && r.ResourceType == in.ResourceType {
			return nil, core.Errorf(400, "OpsItemRelatedItemAlreadyExistsException", "ResourceUri %s", javaTail(c, "OpsItemRelatedItemAlreadyExistsException"))
		}
	}
	r := &RelatedItem{ID: core.UUID(), Type: in.AssociationType, ResourceType: in.ResourceType, ResourceURI: in.ResourceUri, By: caller(c), Created: time.Now().UTC()}
	o.Items = append(o.Items, r)
	return map[string]any{"AssociationId": r.ID}, nil
}

func (s *Service) disassociateOpsItemRelatedItem(c *core.Ctx, in *struct{ OpsItemId, AssociationId string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	o, err := s.opsItem(c, in.OpsItemId, "")
	if err != nil {
		return nil, err
	}
	n := len(o.Items)
	o.Items = slices.DeleteFunc(o.Items, func(r *RelatedItem) bool { return r.ID == in.AssociationId })
	if len(o.Items) == n {
		return nil, core.Errorf(400, "OpsItemRelatedItemAssociationNotFoundException", "Related Item to be disassociated not found. %s", javaTail(c, "OpsItemRelatedItemAssociationNotFoundException"))
	}
	return map[string]any{}, nil
}

func (s *Service) listOpsItemRelatedItems(c *core.Ctx, in *struct {
	OpsItemId, NextToken string
	Filters              []opsFilter
	MaxResults           int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []map[string]any
	for _, o := range s.st.OpsItems {
		if o.Account != c.Account || o.Region != c.Region || in.OpsItemId != "" && o.ID != in.OpsItemId {
			continue
		}
		for _, r := range o.Items {
			ok := true
			for _, f := range in.Filters {
				have := map[string]string{"ResourceType": r.ResourceType, "AssociationId": r.ID, "ResourceUri": r.ResourceURI}[f.Key]
				ok = ok && slices.Contains(f.Values, have)
			}
			if ok {
				m := r.out()
				m["OpsItemId"] = o.ID
				out = append(out, m)
			}
		}
	}
	a, b, next, err := page(len(out), in.NextToken, in.MaxResults, 10)
	if err != nil {
		return nil, err
	}
	res := map[string]any{"Summaries": orEmpty(out[a:b])}
	if next != "" {
		res["NextToken"] = next
	}
	return res, nil
}

// ---- OpsMetadata ----

// OpsMeta is the metadata of one resource.
type OpsMeta struct {
	ResourceID string                       `json:"resourceId"`
	Account    string                       `json:"account"`
	Region     string                       `json:"region"`
	Data       map[string]map[string]string `json:"data,omitempty"`
	Tags       map[string]string            `json:"tags,omitempty"`
	Created    time.Time                    `json:"created"`
	Modified   time.Time                    `json:"modified"`
	By         string                       `json:"by"`
}

func errNoOpsMeta() error {
	return core.Errorf(400, "OpsMetadataNotFoundException", "OpsMetadata object not found. Verify the Amazon Resource Name (ARN) and try again.")
}

func (m *OpsMeta) arn() string {
	return core.ARN("ssm", m.Region, m.Account, "opsmetadata/"+m.ResourceID)
}

// opsMeta finds the metadata an ARN names. The ARN must carry the request's region and account.
func (s *Service) opsMeta(c *core.Ctx, arn string) (*OpsMeta, error) {
	parts := strings.SplitN(arn, ":", 6)
	if len(parts) < 6 || parts[3] != c.Region {
		return nil, core.Errorf(400, "OpsMetadataInvalidArgumentException", "Invalid OpsMetadataArn. You must specify correct Region in the Amazon Resource Name (ARN).")
	}
	if parts[4] != c.Account {
		return nil, core.Errorf(400, "OpsMetadataInvalidArgumentException", "Invalid OpsMetadataArn. You must specify correct account in the Amazon Resource Name (ARN).")
	}
	if m := s.st.OpsMeta[key(c.Account, c.Region, strings.TrimPrefix(parts[5], "opsmetadata/"))]; m != nil {
		return m, nil
	}
	return nil, errNoOpsMeta()
}

func (s *Service) createOpsMetadata(c *core.Ctx, in *struct {
	ResourceId string
	Metadata   map[string]map[string]string
	Tags       []tag
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := key(c.Account, c.Region, in.ResourceId)
	if s.st.OpsMeta[k] != nil {
		return nil, core.Errorf(400, "OpsMetadataAlreadyExistsException", "OpsMetadata object already exists for resource %s.", in.ResourceId)
	}
	now := time.Now().UTC()
	m := &OpsMeta{ResourceID: in.ResourceId, Account: c.Account, Region: c.Region, Data: in.Metadata, Tags: tagMap(in.Tags), Created: now, Modified: now, By: caller(c)}
	s.st.OpsMeta[k] = m
	return map[string]any{"OpsMetadataArn": m.arn()}, nil
}

func (s *Service) getOpsMetadata(c *core.Ctx, in *struct{ OpsMetadataArn string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, err := s.opsMeta(c, in.OpsMetadataArn)
	if err != nil {
		return nil, err
	}
	return map[string]any{"ResourceId": m.ResourceID, "OpsMetadataArn": m.arn(), "Metadata": m.Data}, nil
}

func (s *Service) updateOpsMetadata(c *core.Ctx, in *struct {
	OpsMetadataArn   string
	MetadataToUpdate map[string]map[string]string
	KeysToDelete     []string
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, err := s.opsMeta(c, in.OpsMetadataArn)
	if err != nil {
		return nil, err
	}
	if m.Data == nil {
		m.Data = map[string]map[string]string{}
	}
	for k, v := range in.MetadataToUpdate {
		m.Data[k] = v
	}
	for _, k := range in.KeysToDelete {
		delete(m.Data, k)
	}
	m.Modified, m.By = time.Now().UTC(), caller(c)
	return map[string]any{"OpsMetadataArn": m.arn(), "ResourceId": m.ResourceID}, nil
}

func (s *Service) deleteOpsMetadata(c *core.Ctx, in *struct{ OpsMetadataArn string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, err := s.opsMeta(c, in.OpsMetadataArn)
	if err != nil {
		return nil, err
	}
	delete(s.st.OpsMeta, key(c.Account, c.Region, m.ResourceID))
	return map[string]any{}, nil
}

func (s *Service) listOpsMetadata(c *core.Ctx, in *struct {
	Filters    []stringFilter
	MaxResults int
	NextToken  string
}) (any, error) {
	for _, f := range in.Filters {
		if !slices.Contains([]string{"ResourceId", "provisioned-by", "application-type"}, f.Key) {
			return nil, core.Errorf(400, "OpsMetadataInvalidArgumentException", "The following OpsMetadataFilter key is not valid: %s. Valid filter keys include: [ResourceId, provisioned-by, application-type].", f.Key)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var all []*OpsMeta
	for _, m := range s.st.OpsMeta {
		if m.Account != c.Account || m.Region != c.Region {
			continue
		}
		ok := true
		for _, f := range in.Filters {
			ok = ok && f.Key == "OpsMetadataResourceId" && slices.Contains(f.Values, m.ResourceID) || f.Key == "ResourceId" && slices.Contains(f.Values, m.ResourceID)
		}
		if ok {
			all = append(all, m)
		}
	}
	slices.SortFunc(all, func(a, b *OpsMeta) int { return strings.Compare(a.ResourceID, b.ResourceID) })
	a, b, next, err := page(len(all), in.NextToken, in.MaxResults, 50)
	if err != nil {
		return nil, err
	}
	out := make([]map[string]any, 0, b-a)
	for _, m := range all[a:b] {
		out = append(out, map[string]any{"ResourceId": m.ResourceID, "OpsMetadataArn": m.arn(), "CreationDate": core.Time(m.Created),
			"LastModifiedDate": core.Time(m.Modified), "LastModifiedUser": m.By})
	}
	res := map[string]any{"OpsMetadataList": out}
	if next != "" {
		res["NextToken"] = next
	}
	return res, nil
}
