package test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/smithy-go"
	"github.com/nrndev/pogi"
	"github.com/nrndev/pogi/internal/awstest"
	"github.com/nrndev/pogi/internal/azure/arm"
	"github.com/nrndev/pogi/internal/azure/armtest"
	"github.com/nrndev/pogi/internal/core"
)

// Azure resources whose name is a DNS name are held once across subscriptions: a second subscription gets the
// conflict Azure gives, checkNameAvailability says so, and a delete in one subscription leaves the other's alone.
func TestAzureGlobalNames(t *testing.T) {
	e := armtest.Start(t, pogi.Config{AMQPPort: -1}, "azblob", "keyvault", "eventhubs", "servicebus", "azappconfig")
	h := e.Srv.Hub
	c := &core.Ctx{Hub: h, Internal: true}
	const sub1, sub2 = core.AzureSubscription, "22222222-2222-2222-2222-222222222222"
	id := func(sub, ns, typ, name string) arm.ID {
		i, ok := arm.ParseID("/subscriptions/" + sub + "/resourceGroups/rg/providers/" + ns + "/" + typ + "/" + name)
		if !ok {
			t.Fatal("bad id")
		}
		return i
	}
	for _, r := range []struct{ ns, typ, name, code string }{
		{"Microsoft.Storage", "storageAccounts", "shared1", "StorageAccountAlreadyTaken"},
		{"Microsoft.KeyVault", "vaults", "shared-kv", "VaultAlreadyExists"},
		{"Microsoft.EventHub", "namespaces", "shared-eh", "Conflict"},
		{"Microsoft.ServiceBus", "namespaces", "shared-sb", "Conflict"},
		{"Microsoft.AppConfiguration", "configurationStores", "shared-ac", "Conflict"},
	} {
		t.Run(r.ns, func(t *testing.T) {
			p := arm.Lookup(h, r.ns+"/"+r.typ)
			body := map[string]any{"location": "eastus", "properties": map[string]any{}, "sku": map[string]any{"name": "standard"}}
			if _, err := p.Put(c, id(sub1, r.ns, r.typ, r.name), body); err != nil {
				t.Fatal(err)
			}
			if _, err := p.Put(c, id(sub2, r.ns, r.typ, r.name), body); err == nil {
				t.Fatal("a second subscription took the name")
			} else if ce := core.AsError(err); ce.Status != http.StatusConflict || ce.Code != r.code {
				t.Errorf("conflict = %d %s, want 409 %s", ce.Status, ce.Code, r.code)
			}
			check := arm.Lookup(h, r.ns).Actions["checkNameAvailability"]
			for name, want := range map[string]bool{r.name: false, "free-" + r.name: true} {
				out, err := check(c, id(sub2, r.ns, r.typ, name), map[string]any{"name": name, "type": r.ns + "/" + r.typ})
				if err != nil || out.(map[string]any)["nameAvailable"] != want {
					t.Errorf("checkNameAvailability(%s) = %v %v, want %v", name, out, err, want)
				}
			}
			if err := p.Delete(c, id(sub2, r.ns, r.typ, r.name)); err != nil {
				t.Fatal(err)
			}
			if _, err := p.Get(c, id(sub1, r.ns, r.typ, r.name)); err != nil {
				t.Errorf("a delete in the other subscription removed it: %v", err)
			}
		})
	}
}

// What the console can create, made in account A, is not in account B's list; the owner still sees it.
// S3 bucket names are shared by every account on purpose, as on AWS.
func TestAWSAccountsAreApart(t *testing.T) {
	srv := pogi.Start(t, pogi.Config{Services: []string{"sqs", "sns", "dynamodb", "kinesis", "secretsmanager", "ssm", "logs", "events",
		"stepfunctions", "kms", "iam", "ecr", "ecs", "s3"}})
	const a, b = "111111111111", "222222222222"
	call := func(account, target, op string, in any) string {
		t.Helper()
		var out json.RawMessage
		if err := srv.Hub.Call(account, "us-east-1", target, op, in, &out); err != nil {
			t.Fatalf("%s %s as %s: %v", target, op, account, err)
		}
		return string(out)
	}
	pass := `{"StartAt":"a","States":{"a":{"Type":"Pass","End":true}}}`
	for _, c := range []struct {
		name, target, create string
		in                   any
		list, find           string // find is what the create answers with, "" for the name
	}{
		{"sqs", "AmazonSQS", "CreateQueue", map[string]any{"QueueName": "iso-q"}, "ListQueues", ""},
		{"sns", "AmazonSimpleNotificationService", "CreateTopic", map[string]any{"Name": "iso-t"}, "ListTopics", ""},
		{"dynamodb", "DynamoDB_20120810", "CreateTable", map[string]any{"TableName": "iso-t", "BillingMode": "PAY_PER_REQUEST",
			"AttributeDefinitions": []map[string]string{{"AttributeName": "id", "AttributeType": "S"}},
			"KeySchema":            []map[string]string{{"AttributeName": "id", "KeyType": "HASH"}}}, "ListTables", ""},
		{"kinesis", "Kinesis_20131202", "CreateStream", map[string]any{"StreamName": "iso-s", "ShardCount": 1}, "ListStreams", ""},
		{"secretsmanager", "secretsmanager", "CreateSecret", map[string]any{"Name": "iso-secret", "SecretString": "x"}, "ListSecrets", ""},
		{"ssm", "AmazonSSM", "PutParameter", map[string]any{"Name": "/iso/p", "Value": "x", "Type": "String"}, "DescribeParameters", ""},
		{"logs", "Logs_20140328", "CreateLogGroup", map[string]any{"logGroupName": "iso-group"}, "DescribeLogGroups", ""},
		{"events", "AWSEvents", "CreateEventBus", map[string]any{"Name": "iso-bus"}, "ListEventBuses", ""},
		{"stepfunctions", "AWSStepFunctions", "CreateStateMachine", map[string]any{"name": "iso-sm", "definition": pass, "roleArn": "arn:aws:iam::" + a + ":role/r"}, "ListStateMachines", ""},
		{"kms", "TrentService", "CreateKey", map[string]any{}, "ListKeys", "KeyId"},
		{"iam user", "AWSIdentityManagementV20100508", "CreateUser", map[string]any{"UserName": "iso-user"}, "ListUsers", ""},
		{"iam role", "AWSIdentityManagementV20100508", "CreateRole", map[string]any{"RoleName": "iso-role", "AssumeRolePolicyDocument": `{"Version":"2012-10-17","Statement":[]}`}, "ListRoles", ""},
		{"ecr", "AmazonEC2ContainerRegistry_V20150921", "CreateRepository", map[string]any{"repositoryName": "iso-repo"}, "DescribeRepositories", ""},
		{"ecs", "AmazonEC2ContainerServiceV20141113", "CreateCluster", map[string]any{"clusterName": "iso-cluster"}, "ListClusters", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			created := call(a, c.target, c.create, c.in)
			token := ""
			if c.find != "" {
				var m map[string]map[string]any
				json.Unmarshal([]byte(created), &m)
				for _, v := range m {
					token, _ = v[c.find].(string)
				}
			} else {
				for _, v := range c.in.(map[string]any) {
					if s, ok := v.(string); ok && strings.HasPrefix(strings.TrimPrefix(s, "/"), "iso") {
						token = s
					}
				}
			}
			if token == "" {
				t.Fatalf("nothing to look for in %s", created)
			}
			if got := call(b, c.target, c.list, map[string]any{}); strings.Contains(got, token) {
				t.Errorf("account B lists %s: %s", token, got)
			}
			if got := call(a, c.target, c.list, map[string]any{}); !strings.Contains(got, token) {
				t.Errorf("the owner does not list %s: %s", token, got)
			}
		})
	}

	// S3: another account may not take a bucket name, and does not list the bucket.
	s3a := s3.NewFromConfig(awstest.ConfigAs(t, srv.URL, a, "x", ""), func(o *s3.Options) { o.UsePathStyle = true })
	s3b := s3.NewFromConfig(awstest.ConfigAs(t, srv.URL, b, "x", ""), func(o *s3.Options) { o.UsePathStyle = true })
	ctx := context.Background()
	if _, err := s3a.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: aws.String("iso-bucket")}); err != nil {
		t.Fatal(err)
	}
	var ae smithy.APIError
	if _, err := s3b.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: aws.String("iso-bucket")}); !errors.As(err, &ae) || ae.ErrorCode() != "BucketAlreadyExists" {
		t.Errorf("another account's CreateBucket = %v, want BucketAlreadyExists", err)
	}
	if l, err := s3b.ListBuckets(ctx, &s3.ListBucketsInput{}); err != nil || len(l.Buckets) != 0 {
		t.Errorf("account B lists %v (%v)", l, err)
	}
}
