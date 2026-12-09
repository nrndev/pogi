package cloudformation

import (
	"encoding/json"
	"strconv"
	"strings"

	"github.com/nrndev/pogi/internal/core"
)

// The resource handlers CloudFormation deploys with, for Cloud Control. A
// resource made here belongs to no stack; its generated names carry "ccapi".

func (s *Service) handlerCtx(account, region, typ string) *pctx {
	logical := typ[strings.LastIndex(typ, ":")+1:]
	return &pctx{s: s, account: account, region: region, stack: "ccapi", logical: logical, typ: typ,
		stackID: core.ARN("cloudformation", region, account, "stack/ccapi/"+account)}
}

// HasHandler says whether pogi deploys the resource type for real (not a placeholder).
func (s *Service) HasHandler(typ string) bool { return providers[typ] != nil }

// CreateResource creates a resource of a type from its properties and returns its physical id and attributes.
func (s *Service) CreateResource(account, region, typ string, props map[string]any) (string, map[string]any, error) {
	p := providers[typ]
	if p == nil {
		return "", nil, validation("pogi has no handler for %s", typ)
	}
	return p.create(s.handlerCtx(account, region, typ), props)
}

// UpdateResource applies new properties to a resource. replace says it cannot be updated in place: the caller
// creates a new one and deletes this one.
func (s *Service) UpdateResource(account, region, typ, physical string, old, props map[string]any) (attrs map[string]any, replace bool, err error) {
	p := providers[typ]
	if p == nil {
		return nil, false, validation("pogi has no handler for %s", typ)
	}
	if p.update == nil {
		return nil, true, nil
	}
	return p.update(s.handlerCtx(account, region, typ), physical, old, props)
}

// DeleteResource deletes a resource by its physical id.
func (s *Service) DeleteResource(account, region, typ, physical string, props map[string]any) error {
	p := providers[typ]
	if p == nil {
		return validation("pogi has no handler for %s", typ)
	}
	return p.del(s.handlerCtx(account, region, typ), physical, props)
}

// listers find the resources of a type however they were made, for Cloud Control's ListResources:
// physical id -> the properties known from the owning service. A type without one lists only what Cloud Control made.
var listers = map[string]func(c *pctx) map[string]map[string]any{
	"AWS::SQS::Queue": func(c *pctx) map[string]map[string]any {
		var out struct{ QueueUrls []string }
		res := map[string]map[string]any{}
		if c.call("AmazonSQS", "ListQueues", map[string]any{}, &out) == nil {
			for _, u := range out.QueueUrls {
				name := lastSegment(u)
				res[u] = map[string]any{"QueueUrl": u, "QueueName": name, "Arn": c.arn("sqs", name)}
			}
		}
		return res
	},
	"AWS::DynamoDB::Table": func(c *pctx) map[string]map[string]any {
		res := map[string]map[string]any{}
		next := ""
		for {
			var out struct {
				TableNames             []string
				LastEvaluatedTableName string
			}
			in := map[string]any{}
			if next != "" {
				in["ExclusiveStartTableName"] = next
			}
			if c.call("DynamoDB_20120810", "ListTables", in, &out) != nil {
				return res
			}
			for _, n := range out.TableNames {
				res[n] = map[string]any{"TableName": n}
			}
			if next = out.LastEvaluatedTableName; next == "" {
				return res
			}
		}
	},
	"AWS::SSM::Parameter": func(c *pctx) map[string]map[string]any {
		res := map[string]map[string]any{}
		next := ""
		for {
			var out struct {
				Parameters []struct{ Name, Type string }
				NextToken  string
			}
			in := map[string]any{}
			if next != "" {
				in["NextToken"] = next
			}
			if c.call("AmazonSSM", "DescribeParameters", in, &out) != nil {
				return res
			}
			for _, p := range out.Parameters {
				res[p.Name] = map[string]any{"Name": p.Name, "Type": p.Type}
			}
			if next = out.NextToken; next == "" {
				return res
			}
		}
	},
	"AWS::Logs::LogGroup": func(c *pctx) map[string]map[string]any {
		res := map[string]map[string]any{}
		next := ""
		for {
			var out struct {
				LogGroups []struct{ LogGroupName, Arn string }
				NextToken string
			}
			in := map[string]any{}
			if next != "" {
				in["nextToken"] = next
			}
			if c.call("Logs_20140328", "DescribeLogGroups", in, &out) != nil {
				return res
			}
			for _, g := range out.LogGroups {
				res[g.LogGroupName] = map[string]any{"LogGroupName": g.LogGroupName, "Arn": g.Arn}
			}
			if next = out.NextToken; next == "" {
				return res
			}
		}
	},
}

// ListResources lists the resources of a type found in their own service.
// ok is false when pogi cannot list the type that way.
func (s *Service) ListResources(account, region, typ string) (res map[string]map[string]any, ok bool) {
	l := listers[typ]
	if l == nil {
		return nil, false
	}
	return l(s.handlerCtx(account, region, typ)), true
}

// readers read one resource of a type from its own service, however it was made, in Cloud Control's
// property names (nil: the resource is not there). A type without one is known only by what Cloud Control made.
var readers = map[string]func(c *pctx, id string) map[string]any{
	"AWS::SQS::Queue": func(c *pctx, url string) map[string]any {
		var out struct{ Attributes map[string]string }
		if c.call("AmazonSQS", "GetQueueAttributes", map[string]any{"QueueUrl": url, "AttributeNames": []string{"All"}}, &out) != nil {
			return nil
		}
		a := out.Attributes
		res := map[string]any{"QueueUrl": url, "QueueName": lastSegment(url), "Arn": a["QueueArn"]}
		for _, k := range []string{"DelaySeconds", "MaximumMessageSize", "MessageRetentionPeriod", "ReceiveMessageWaitTimeSeconds", "VisibilityTimeout", "KmsDataKeyReusePeriodSeconds"} {
			if n, err := strconv.Atoi(a[k]); err == nil {
				res[k] = n
			}
		}
		for _, k := range []string{"FifoQueue", "ContentBasedDeduplication", "SqsManagedSseEnabled"} {
			if b, err := strconv.ParseBool(a[k]); err == nil && (b || k == "SqsManagedSseEnabled") {
				res[k] = b
			}
		}
		for _, k := range []string{"KmsMasterKeyId", "DeduplicationScope", "FifoThroughputLimit"} {
			if a[k] != "" {
				res[k] = a[k]
			}
		}
		for _, k := range []string{"RedrivePolicy", "RedriveAllowPolicy"} {
			var v any
			if json.Unmarshal([]byte(a[k]), &v) == nil && a[k] != "" {
				res[k] = v
			}
		}
		return res
	},
	"AWS::SSM::Parameter": func(c *pctx, name string) map[string]any {
		var got struct {
			Parameter struct{ Name, Type, Value, DataType, ARN string }
		}
		if c.call("AmazonSSM", "GetParameter", map[string]any{"Name": name}, &got) != nil {
			return nil
		}
		res := map[string]any{"Name": got.Parameter.Name, "Type": got.Parameter.Type, "Value": got.Parameter.Value, "DataType": got.Parameter.DataType, "Arn": got.Parameter.ARN}
		var tags struct{ TagList []struct{ Key, Value string } }
		if c.call("AmazonSSM", "ListTagsForResource", map[string]any{"ResourceType": "Parameter", "ResourceId": name}, &tags) == nil && len(tags.TagList) > 0 {
			m := map[string]any{}
			for _, t := range tags.TagList {
				m[t.Key] = t.Value
			}
			res["Tags"] = m
		}
		var d struct {
			Parameters []struct{ Description, AllowedPattern, Tier string }
		}
		in := map[string]any{"ParameterFilters": []map[string]any{{"Key": "Name", "Option": "Equals", "Values": []string{name}}}}
		if c.call("AmazonSSM", "DescribeParameters", in, &d) == nil && len(d.Parameters) > 0 {
			for k, v := range map[string]string{"Description": d.Parameters[0].Description, "AllowedPattern": d.Parameters[0].AllowedPattern, "Tier": d.Parameters[0].Tier} {
				if v != "" {
					res[k] = v
				}
			}
		}
		return res
	},
	"AWS::DynamoDB::Table": func(c *pctx, name string) map[string]any {
		var out struct {
			Table struct {
				TableName, TableArn  string
				KeySchema            []map[string]any
				AttributeDefinitions []map[string]any
				BillingModeSummary   struct{ BillingMode string }
			}
		}
		if c.call("DynamoDB_20120810", "DescribeTable", map[string]any{"TableName": name}, &out) != nil {
			return nil
		}
		t := out.Table
		res := map[string]any{"TableName": t.TableName, "Arn": t.TableArn, "KeySchema": t.KeySchema, "AttributeDefinitions": t.AttributeDefinitions}
		if t.BillingModeSummary.BillingMode != "" {
			res["BillingMode"] = t.BillingModeSummary.BillingMode
		}
		return res
	},
	"AWS::S3::Bucket": func(c *pctx, name string) map[string]any {
		if c.rest("s3", "HEAD", "/"+name, nil, nil) != nil {
			return nil
		}
		return map[string]any{"BucketName": name, "Arn": "arn:aws:s3:::" + name}
	},
	"AWS::Logs::LogGroup": func(c *pctx, name string) map[string]any {
		var out struct {
			LogGroups []struct {
				LogGroupName, Arn string
				RetentionInDays   int
			}
		}
		if c.call("Logs_20140328", "DescribeLogGroups", map[string]any{"logGroupNamePrefix": name}, &out) != nil {
			return nil
		}
		for _, g := range out.LogGroups {
			if g.LogGroupName == name {
				res := map[string]any{"LogGroupName": name, "Arn": g.Arn}
				if g.RetentionInDays > 0 {
					res["RetentionInDays"] = g.RetentionInDays
				}
				return res
			}
		}
		return nil
	},
}

// ReadResource reads a resource from its own service. handled is false when pogi cannot read the type that way;
// props is nil when the resource is not there.
func (s *Service) ReadResource(account, region, typ, id string) (props map[string]any, handled bool) {
	r := readers[typ]
	if r == nil {
		return nil, false
	}
	return r(s.handlerCtx(account, region, typ), id), true
}
