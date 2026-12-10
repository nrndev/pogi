package ssm

// DescribeInstanceInformation: the EC2 instances Systems Manager manages. pogi counts an instance as
// managed when it is running as a container (Run Command can reach it) and has an IAM instance profile,
// which is what the real agent needs to register. Stopped and ended instances are not listed.

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

type infoFilter struct {
	Key    string
	Values []string
}

// rawFilter is a filter as sent: Key and Values may be absent, which AWS tells apart from empty.
type rawFilter struct {
	Key      *string
	Values   []string
	Operator string
}

// filterReq is what DescribeInstanceInformation and DescribeInstanceProperties check the same way.
type filterReq struct {
	Legacy              []legacyFilter
	New                 []rawFilter
	MaxResults          int
	MaxMin, MaxMax      int
	NextToken           string
	LegacyName, NewName string // the member names AWS shows in messages
	BadValue            string // error code for a value outside a key's allowed set
	Dot                 string // AWS ends the "both filters" message with a period in one operation only
	Inventory           bool   // the operation also takes AWS:... inventory filters
}

var infoValues = map[string][]string{"PlatformTypes": {"Windows", "Linux", "MacOS"}, "PingStatus": {"Online", "ConnectionLost", "Inactive"},
	"ResourceType": {"EC2Instance", "ManagedInstance"}, "AssociationStatus": {"Pending", "Success", "Failed"}}

var instIDRe = regexp.MustCompile(`^(i-\w{8}|i-\w{17}|mi-\w{17})$`)

// checkInfoFilters runs the checks in AWS's order and returns the filters to apply.
func (s *Service) checkInfoFilters(c *core.Ctx, r filterReq) ([]infoFilter, error) {
	if r.MaxResults != 0 && (r.MaxResults < r.MaxMin || r.MaxResults > r.MaxMax) {
		return nil, validation("1 validation error detected: Value at 'maxResults' failed to satisfy constraint: Member must have value %s", map[bool]string{
			true: fmt.Sprintf("greater than or equal to %d", r.MaxMin), false: fmt.Sprintf("less than or equal to %d", r.MaxMax)}[r.MaxResults < r.MaxMin])
	}
	if r.NextToken != "" {
		if n, err := strconv.Atoi(r.NextToken); err != nil || n < 0 {
			return nil, core.Errorf(400, "InvalidNextToken", "")
		}
	}
	if len(r.Legacy) > 0 && len(r.New) > 0 {
		return nil, validation("Cannot use both legacy and new filter simultaneously%s", r.Dot)
	}
	var fs []infoFilter
	for i, f := range r.New {
		const at = "1 validation error detected: Value at '%s.%d.member.%s' failed to satisfy constraint: Member must "
		switch {
		case f.Key == nil:
			return nil, validation(at+"not be null", r.NewName, i+1, "key")
		case *f.Key == "":
			return nil, validation(at+"have length greater than or equal to 1", r.NewName, i+1, "key")
		case f.Values == nil:
			return nil, validation(at+"not be null", r.NewName, i+1, "values")
		case len(f.Values) == 0:
			return nil, validation(at+"have length greater than or equal to 1", r.NewName, i+1, "values")
		case len(f.Values) > 100:
			return nil, validation(at+"have length less than or equal to 100", r.NewName, i+1, "values")
		}
		fs = append(fs, infoFilter{*f.Key, f.Values})
	}
	for i, f := range r.Legacy {
		if len(f.ValueSet) > 100 {
			return nil, validation("1 validation error detected: Value at '%s.%d.member.valueSet' failed to satisfy constraint: Member must have length less than or equal to 100", r.LegacyName, i+1)
		}
		if slices.Contains(f.ValueSet, "") || slices.ContainsFunc(f.ValueSet, func(v string) bool { return len(v) > 100000 }) {
			return nil, validation("1 validation error detected: Value at '%s.%d.member.valueSet' failed to satisfy constraint: Member must satisfy constraint: [Member must have length less than or equal to 100000, Member must have length greater than or equal to 1, Member must satisfy regular expression pattern: ^.{1,100000}$]", r.LegacyName, i+1)
		}
		fs = append(fs, infoFilter{f.Key, f.ValueSet})
	}
	// Tag filters (and inventory filters, where taken) may be stacked, up to 5, but not mixed with other filters.
	tagLike := func(k string) bool {
		return strings.HasPrefix(k, "tag:") || k == "tag-key" || r.Inventory && strings.HasPrefix(k, "AWS:")
	}
	tags := 0
	for _, f := range fs {
		if tagLike(f.Key) {
			tags++
		}
	}
	if tags > 5 {
		return nil, validation("The number of tag keys was %d. Max: 5.", tags)
	}
	if tags > 0 && tags < len(fs) {
		return nil, validation("Cannot mix tag or inventory filter with any other filter.")
	}
	seen := map[string]bool{}
	for _, f := range fs {
		if seen[f.Key] {
			return nil, validation("Cannot specify duplicate filter %s", f.Key)
		}
		seen[f.Key] = true
	}
	for _, f := range fs {
		if !slices.Contains(infoKeys, f.Key) && !tagLike(f.Key) {
			return nil, validation("%s filter Key is invalid.", f.Key)
		}
		if f.Key == "AgentVersion" && len(f.Values) > 1 {
			return nil, core.Errorf(400, r.BadValue, "AgentVersion filter may contain only one value.")
		}
		if ok := infoValues[f.Key]; ok != nil {
			for _, v := range f.Values {
				if !slices.Contains(ok, v) {
					return nil, core.Errorf(400, r.BadValue, "%s filter is invalid, valid values are %s", f.Key, strings.Join(ok, ", "))
				}
			}
		}
		for _, v := range f.Values {
			switch f.Key {
			case "InstanceIds":
				if !instIDRe.MatchString(v) {
					return nil, core.Errorf(400, "InvalidInstanceId", `Value at 'instanceId' failed to satisfy constraint: Member must satisfy regular expression pattern: (^i-(\w{8}|\w{17})$)|(^mi-\w{17}$)`)
				}
			case "ActivationIds":
				if s.st.Activations[key(c.Account, c.Region, v)] == nil {
					return nil, core.Errorf(400, "InvalidActivationId", "Invalid Activation Ids %s", v)
				}
			}
		}
	}
	return fs, nil
}

type legacyFilter struct {
	Key      string   `json:"key"`
	ValueSet []string `json:"valueSet"`
}

var infoKeys = []string{"InstanceIds", "AgentVersion", "PingStatus", "PlatformTypes", "ActivationIds", "IamRole", "ResourceType", "AssociationStatus", "SourceTypes", "tag-key"}

func (s *Service) describeInstanceInformation(c *core.Ctx, in *struct {
	Filters                       []rawFilter
	InstanceInformationFilterList []legacyFilter
	MaxResults                    int
	NextToken                     string
}) (any, error) {
	fs, err := s.checkInfoFilters(c, filterReq{
		Legacy: in.InstanceInformationFilterList, New: in.Filters, MaxResults: in.MaxResults, MaxMin: 5, MaxMax: 50, NextToken: in.NextToken,
		LegacyName: "instanceInformationFilterList", NewName: "filters", BadValue: "InvalidInstanceInformationFilterValue", Dot: "."})
	if err != nil {
		return nil, err
	}
	// EC2 answers the instance-level filters (ids and tags); the rest are decided here.
	var ec2f []map[string]any
	for _, f := range fs {
		switch {
		case f.Key == "InstanceIds":
			ec2f = append(ec2f, map[string]any{"Name": "instance-id", "Values": f.Values})
		case strings.HasPrefix(f.Key, "tag:"):
			ec2f = append(ec2f, map[string]any{"Name": f.Key, "Values": f.Values})
		}
	}
	var out struct {
		Reservations []struct {
			Instances []struct {
				InstanceId, PrivateIpAddress, PrivateDnsName, PlatformDetails string
				State                                                         struct{ Name string }
				IamInstanceProfile                                            *struct{ Arn string }
			}
		}
	}
	if err := s.hub.Call(c.Account, c.Region, "AmazonEC2", "DescribeInstances", map[string]any{"Filters": ec2f}, &out); err != nil && core.AsError(err).Code != "ServiceNotEnabled" {
		return nil, err
	}
	var list []map[string]any
	for _, r := range out.Reservations {
		for _, i := range r.Instances {
			if i.State.Name != "running" || i.IamInstanceProfile == nil || !s.running(i.InstanceId) {
				continue
			}
			platform := "Linux"
			if strings.Contains(i.PlatformDetails, "Windows") {
				platform = "Windows"
			}
			role := i.IamInstanceProfile.Arn[strings.LastIndex(i.IamInstanceProfile.Arn, "/")+1:]
			m := map[string]any{"InstanceId": i.InstanceId, "PingStatus": "Online", "LastPingDateTime": core.Time(time.Now().UTC()), "AgentVersion": "3.3.1611.0",
				"IsLatestVersion": true, "PlatformType": platform, "PlatformName": map[string]string{"Linux": "Amazon Linux", "Windows": "Microsoft Windows Server 2022 Datacenter"}[platform],
				"PlatformVersion": map[string]string{"Linux": "2023", "Windows": "10.0.20348"}[platform], "ResourceType": "EC2Instance", "IPAddress": i.PrivateIpAddress,
				"ComputerName": i.PrivateDnsName, "AssociationStatus": "Success", "IamRole": role}
			if info(m, fs) {
				list = append(list, m)
			}
		}
	}
	slices.SortFunc(list, func(a, b map[string]any) int {
		return strings.Compare(a["InstanceId"].(string), b["InstanceId"].(string))
	})
	start, end, next, err := page(len(list), in.NextToken, in.MaxResults, 10)
	if err != nil {
		return nil, err
	}
	return map[string]any{"InstanceInformationList": append([]map[string]any{}, list[start:end]...), "NextToken": next}, nil
}

// info says whether a managed instance passes the filters that EC2 did not already apply.
func info(m map[string]any, fs []infoFilter) bool {
	field := map[string]string{"PingStatus": "PingStatus", "PlatformTypes": "PlatformType", "IamRole": "IamRole", "ResourceType": "ResourceType",
		"AgentVersion": "AgentVersion", "AssociationStatus": "AssociationStatus", "ActivationIds": "ActivationId"}
	for _, f := range fs {
		if k, ok := field[f.Key]; ok {
			v, _ := m[k].(string)
			if !slices.Contains(f.Values, v) {
				return false
			}
		}
	}
	return true
}

var propKeys = []string{"ActivationIds", "InstanceIds", "PingStatus", "DocumentName", "PlatformTypes", "ResourceType", "IamRole", "AssociationStatus", "AgentVersion"}

// describeInstanceProperties lists the managed nodes with richer filters. pogi has no node a Run Command
// agent registered, so after the checks the answer is an empty list.
func (s *Service) describeInstanceProperties(c *core.Ctx, in *struct {
	InstancePropertyFilterList []legacyFilter
	FiltersWithOperator        []rawFilter
	MaxResults                 int
	NextToken                  string
}) (any, error) {
	const lst = "1 validation error detected: Value at 'instancePropertyFilterList' failed to satisfy constraint: Member must have length "
	if l := in.InstancePropertyFilterList; l != nil && len(l) == 0 {
		return nil, validation(lst + "greater than or equal to 1")
	} else if len(l) > 40 {
		return nil, validation(lst + "less than or equal to 40")
	}
	for i, f := range in.FiltersWithOperator {
		if f.Operator != "" && !slices.Contains([]string{"NotEqual", "BeginWith", "Equal", "LessThan", "GreaterThan"}, f.Operator) {
			return nil, validation("1 validation error detected: Value at 'filtersWithOperator.%d.member.operator' failed to satisfy constraint: Member must satisfy enum value set: [NotEqual, BeginWith, Equal, LessThan, GreaterThan]", i+1)
		}
	}
	for i, f := range in.InstancePropertyFilterList {
		if !slices.Contains(propKeys, f.Key) {
			return nil, validation("1 validation error detected: Value at 'instancePropertyFilterList.%d.member.key' failed to satisfy constraint: Member must satisfy enum value set: [%s]", i+1, strings.Join(propKeys, ", "))
		}
		if len(f.ValueSet) > 100 {
			return nil, validation("1 validation error detected: Value at 'instancePropertyFilterList.%d.member.valueSet' failed to satisfy constraint: Member must have length less than or equal to 100", i+1)
		}
	}
	if _, err := s.checkInfoFilters(c, filterReq{Legacy: in.InstancePropertyFilterList, New: in.FiltersWithOperator, MaxResults: in.MaxResults, MaxMax: 1000,
		NextToken: in.NextToken, LegacyName: "instancePropertyFilterList", NewName: "filtersWithOperator", BadValue: "InvalidInstancePropertyFilterValue", Inventory: true}); err != nil {
		return nil, err
	}
	return map[string]any{"InstanceProperties": []any{}}, nil
}
