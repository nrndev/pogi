package iam_test

import (
	"context"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/aws/aws-sdk-go-v2/service/sns"
	"github.com/aws/aws-sdk-go-v2/service/sqs"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	ststypes "github.com/aws/aws-sdk-go-v2/service/sts/types"

	iamsvc "github.com/nrndev/pogi/internal/aws/iam"
	kmssvc "github.com/nrndev/pogi/internal/aws/kms"
	secretssvc "github.com/nrndev/pogi/internal/aws/secretsmanager"
	snssvc "github.com/nrndev/pogi/internal/aws/sns"
	sqssvc "github.com/nrndev/pogi/internal/aws/sqs"
	stssvc "github.com/nrndev/pogi/internal/aws/sts"
	"github.com/nrndev/pogi/internal/awstest"
	"github.com/nrndev/pogi/internal/core"
)

const (
	acctA, acctB, acctC = "111111111111", "222222222222", "333333333333"
	rootArn             = "arn:aws:iam::%s:root"
)

// multi starts pogi with the IAM-aware services and returns the root client config of each account.
func multi(t *testing.T) (*core.Hub, func(account string) aws.Config, *iamsvc.Service, string) {
	t.Helper()
	var svc *iamsvc.Service
	h, url := core.ServeTest(t,
		func(h *core.Hub) core.Service { svc = iamsvc.New(h); return svc },
		func(h *core.Hub) core.Service { return sqssvc.New(h) },
		func(h *core.Hub) core.Service { return snssvc.New(h) },
		func(h *core.Hub) core.Service { return kmssvc.New(h) },
		func(h *core.Hub) core.Service { return secretssvc.New(h) },
		func(h *core.Hub) core.Service { return stssvc.New(h) })
	h.Cfg.IAM = "strict"
	return h, func(a string) aws.Config { return awstest.ConfigAs(t, url, a, "test", "") }, svc, url
}

func denied(err error) bool { return err != nil && strings.Contains(err.Error(), "is not authorized") }

func TestTrustPolicy(t *testing.T) {
	ctx := context.Background()
	h, root, _, url := multi(t)
	trust := fmt.Sprintf(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"`+rootArn+`"},"Action":"sts:AssumeRole","Condition":{"StringEquals":{"sts:ExternalId":"s3cret"}}}]}`, acctB)
	role := must(iam.NewFromConfig(root(acctA)).CreateRole(ctx, &iam.CreateRoleInput{RoleName: aws.String("deploy"), AssumeRolePolicyDocument: aws.String(trust)}))
	assume := func(account, external string, secs int32) error {
		in := &sts.AssumeRoleInput{RoleArn: role.Role.Arn, RoleSessionName: aws.String("s")}
		if external != "" {
			in.ExternalId = aws.String(external)
		}
		if secs != 0 {
			in.DurationSeconds = aws.Int32(secs)
		}
		_, err := sts.NewFromConfig(root(account)).AssumeRole(ctx, in)
		return err
	}
	if err := assume(acctB, "s3cret", 0); err != nil {
		t.Fatalf("B with the right ExternalId: %v", err)
	}
	for name, err := range map[string]error{"wrong ExternalId": assume(acctB, "nope", 0), "no ExternalId": assume(acctB, "", 0), "account C": assume(acctC, "s3cret", 0)} {
		if !denied(err) {
			t.Errorf("%s: want AccessDenied, got %v", name, err)
		}
	}

	// the duration limit holds in every mode, and for a caller the trust policy allows
	for _, mode := range []string{"strict", "soft", "off"} {
		h.Cfg.IAM = mode
		if err := assume(acctB, "s3cret", 7200); err == nil || !strings.Contains(err.Error(), "MaxSessionDuration") {
			t.Errorf("%s: 7200 seconds on a 3600 role: %v", mode, err)
		}
	}
	h.Cfg.IAM = "strict"
	must(iam.NewFromConfig(root(acctA)).UpdateRole(ctx, &iam.UpdateRoleInput{RoleName: aws.String("deploy"), MaxSessionDuration: aws.Int32(7200)}))
	if err := assume(acctB, "s3cret", 7200); err != nil {
		t.Errorf("7200 seconds after raising the limit: %v", err)
	}

	// a role named directly needs no identity policy in its own account; naming the account needs one
	a := iam.NewFromConfig(root(acctA))
	must(a.CreateUser(ctx, &iam.CreateUserInput{UserName: aws.String("ann")}))
	key := must(a.CreateAccessKey(ctx, &iam.CreateAccessKeyInput{UserName: aws.String("ann")})).AccessKey
	ann := sts.NewFromConfig(awstest.ConfigAs(t, url, *key.AccessKeyId, *key.SecretAccessKey, ""))
	named := fmt.Sprintf(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::%s:user/ann"},"Action":"sts:AssumeRole"}]}`, acctA)
	byAcct := fmt.Sprintf(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"`+rootArn+`"},"Action":"sts:AssumeRole"}]}`, acctA)
	for name, doc := range map[string]string{"by-name": named, "by-account": byAcct} {
		must(a.CreateRole(ctx, &iam.CreateRoleInput{RoleName: aws.String(name), AssumeRolePolicyDocument: aws.String(doc)}))
	}
	try := func(role string) error {
		_, err := ann.AssumeRole(ctx, &sts.AssumeRoleInput{RoleArn: aws.String(fmt.Sprintf("arn:aws:iam::%s:role/%s", acctA, role)), RoleSessionName: aws.String("s")})
		return err
	}
	if err := try("by-name"); err != nil {
		t.Errorf("trust policy names the user: %v", err)
	}
	if err := try("by-account"); !denied(err) {
		t.Errorf("trust policy names the account, the user has no identity Allow: %v", err)
	}
	must(a.PutUserPolicy(ctx, &iam.PutUserPolicyInput{UserName: aws.String("ann"), PolicyName: aws.String("p"),
		PolicyDocument: aws.String(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"sts:AssumeRole","Resource":"*"}]}`)}))
	if err := try("by-account"); err != nil {
		t.Errorf("trust names the account and the user may assume roles: %v", err)
	}
	if err := try("by-name"); err != nil {
		t.Errorf("by name still works: %v", err)
	}
	// a role the user's account has no Allow for in trust is refused even with the identity Allow
	must(a.CreateUser(ctx, &iam.CreateUserInput{UserName: aws.String("bob")})) // a trust policy can only name a user that exists
	must(a.CreateRole(ctx, &iam.CreateRoleInput{RoleName: aws.String("others"), AssumeRolePolicyDocument: aws.String(fmt.Sprintf(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::%s:user/bob"},"Action":"sts:AssumeRole"}]}`, acctA))}))
	if err := try("others"); !denied(err) {
		t.Errorf("trust names another user: %v", err)
	}

	// a trust policy with * and a condition
	star := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRole","Condition":{"StringEquals":{"sts:ExternalId":"open"}}}]}`
	must(a.CreateRole(ctx, &iam.CreateRoleInput{RoleName: aws.String("star"), AssumeRolePolicyDocument: aws.String(star)}))
	call := func(account, ext string) error {
		_, err := sts.NewFromConfig(root(account)).AssumeRole(ctx, &sts.AssumeRoleInput{RoleArn: aws.String("arn:aws:iam::" + acctA + ":role/star"), RoleSessionName: aws.String("s"), ExternalId: aws.String(ext)})
		return err
	}
	if err := call(acctC, "open"); err != nil {
		t.Errorf("* with the right condition: %v", err)
	}
	if err := call(acctC, "closed"); !denied(err) {
		t.Errorf("* with the wrong condition: %v", err)
	}

	// a role deleted while its session is in use: the session loses its rights
	must(a.AttachRolePolicy(ctx, &iam.AttachRolePolicyInput{RoleName: aws.String("by-name"), PolicyArn: aws.String("arn:aws:iam::aws:policy/AmazonSQSFullAccess")}))
	cr := must(ann.AssumeRole(ctx, &sts.AssumeRoleInput{RoleArn: aws.String("arn:aws:iam::" + acctA + ":role/by-name"), RoleSessionName: aws.String("s")})).Credentials
	sess := sqs.NewFromConfig(awstest.ConfigAs(t, url, *cr.AccessKeyId, *cr.SecretAccessKey, *cr.SessionToken))
	if _, err := sess.ListQueues(ctx, &sqs.ListQueuesInput{}); err != nil {
		t.Fatalf("session before deleting its role: %v", err)
	}
	must(a.DetachRolePolicy(ctx, &iam.DetachRolePolicyInput{RoleName: aws.String("by-name"), PolicyArn: aws.String("arn:aws:iam::aws:policy/AmazonSQSFullAccess")}))
	must(a.DeleteRole(ctx, &iam.DeleteRoleInput{RoleName: aws.String("by-name")}))
	if _, err := sess.ListQueues(ctx, &sqs.ListQueuesInput{}); !denied(err) {
		t.Errorf("session after its role was deleted: %v", err)
	}
}

// queuePolicy lets account B send to the queue.
func queuePolicy(arn, who string) string {
	return fmt.Sprintf(`{"Version":"2012-10-17","Statement":[{"Sid":"AllowB","Effect":"Allow","Principal":{"AWS":"%s"},"Action":"sqs:SendMessage","Resource":"%s"}]}`, who, arn)
}

func TestCrossAccount(t *testing.T) {
	ctx := context.Background()
	h, root, svc, _ := multi(t)
	a, b, c := sqs.NewFromConfig(root(acctA)), sqs.NewFromConfig(root(acctB)), sqs.NewFromConfig(root(acctC))
	q := must(a.CreateQueue(ctx, &sqs.CreateQueueInput{QueueName: aws.String("orders")}))
	arn := fmt.Sprintf("arn:aws:sqs:us-east-1:%s:orders", acctA)
	send := func(cl *sqs.Client) error {
		_, err := cl.SendMessage(ctx, &sqs.SendMessageInput{QueueUrl: q.QueueUrl, MessageBody: aws.String("hi")})
		return err
	}
	recv := func(cl *sqs.Client) error {
		_, err := cl.ReceiveMessage(ctx, &sqs.ReceiveMessageInput{QueueUrl: q.QueueUrl})
		return err
	}

	// a queue with no policy refuses other accounts
	if err := send(b); !denied(err) {
		t.Fatalf("B on a queue with no policy: %v", err)
	}
	// a malformed policy is refused when it is stored
	_, err := a.SetQueueAttributes(ctx, &sqs.SetQueueAttributesInput{QueueUrl: q.QueueUrl, Attributes: map[string]string{"Policy": `{"Statement":[{"Effect":"Allow"}]}`}})
	if err == nil {
		t.Fatal("a policy with no Action or Principal was stored")
	}
	must(a.SetQueueAttributes(ctx, &sqs.SetQueueAttributesInput{QueueUrl: q.QueueUrl, Attributes: map[string]string{"Policy": queuePolicy(arn, fmt.Sprintf(rootArn, acctB))}}))

	// soft mode must record exactly what strict refuses
	calls := map[string]func() error{
		"A sends": func() error { return send(a) }, "B sends": func() error { return send(b) }, "C sends": func() error { return send(c) },
		"B receives": func() error { return recv(b) }, "A receives": func() error { return recv(a) },
	}
	strict, soft := map[string]bool{}, map[string]bool{}
	for name, f := range calls {
		strict[name] = denied(f())
	}
	h.Cfg.IAM = "soft"
	for name, f := range calls {
		if err := f(); err != nil {
			t.Errorf("soft mode refused %s: %v", name, err)
		}
		soft[name] = strings.HasPrefix(h.Requests.Query(0, 1, "sqs", "", false)[0].IAM, "deny")
	}
	h.Cfg.IAM = "off"
	for name, f := range calls {
		if err := f(); err != nil {
			t.Errorf("off mode refused %s: %v", name, err)
		}
	}
	h.Cfg.IAM = "strict"
	want := map[string]bool{"A sends": false, "B sends": false, "C sends": true, "B receives": true, "A receives": false}
	for name := range calls {
		if strict[name] != want[name] || soft[name] != strict[name] {
			t.Errorf("%s: strict refuses %v, soft records %v, want %v", name, strict[name], soft[name], want[name])
		}
	}

	// two accounts with a queue of the same name
	qb := must(b.CreateQueue(ctx, &sqs.CreateQueueInput{QueueName: aws.String("orders")}))
	if _, err := b.SendMessage(ctx, &sqs.SendMessageInput{QueueUrl: qb.QueueUrl, MessageBody: aws.String("mine")}); err != nil {
		t.Errorf("B on its own queue of the same name: %v", err)
	}
	if _, err := c.SendMessage(ctx, &sqs.SendMessageInput{QueueUrl: qb.QueueUrl, MessageBody: aws.String("x")}); !denied(err) {
		t.Errorf("C on B's queue: %v", err)
	}

	// the explanation names the statement
	d := svc.Explain(h, iamsvc.Query{Principal: fmt.Sprintf(rootArn, acctB), Action: "sqs:SendMessage", Resource: arn})
	if d.Decision != "allowed" || d.By != "" && !strings.Contains(d.By, "AllowB") {
		t.Errorf("explain B: %+v", d)
	}
	d = svc.Explain(h, iamsvc.Query{Principal: fmt.Sprintf(rootArn, acctC), Action: "sqs:SendMessage", Resource: arn})
	if d.Decision != "implicitDeny" || !strings.Contains(d.Reason, "no resource-based policy") {
		t.Errorf("explain C: %+v", d)
	}
	// an IAM user in B needs its own Allow as well as the queue policy
	bi := iam.NewFromConfig(root(acctB))
	must(bi.CreateUser(ctx, &iam.CreateUserInput{UserName: aws.String("bo")}))
	userArn := "arn:aws:iam::" + acctB + ":user/bo"
	must(a.SetQueueAttributes(ctx, &sqs.SetQueueAttributesInput{QueueUrl: q.QueueUrl, Attributes: map[string]string{"Policy": queuePolicy(arn, userArn)}}))
	if d := svc.Explain(h, iamsvc.Query{Principal: userArn, Action: "sqs:SendMessage", Resource: arn}); d.Decision != "implicitDeny" || !strings.Contains(d.Reason, "identity-based") {
		t.Errorf("B's user with no identity Allow: %+v", d)
	}
	must(bi.PutUserPolicy(ctx, &iam.PutUserPolicyInput{UserName: aws.String("bo"), PolicyName: aws.String("send"),
		PolicyDocument: aws.String(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"sqs:SendMessage","Resource":"*"}]}`)}))
	d = svc.Explain(h, iamsvc.Query{Principal: userArn, Action: "sqs:SendMessage", Resource: arn})
	if d.Decision != "allowed" || !strings.Contains(d.By, "the inline policy `send`") {
		t.Errorf("B's user with both sides: %+v", d)
	}
}

// userCfg makes an access key for an IAM user and returns a client config signed with it.
func userCfg(t *testing.T, url string, ia *iam.Client, name string) aws.Config {
	k := must(ia.CreateAccessKey(context.Background(), &iam.CreateAccessKeyInput{UserName: aws.String(name)})).AccessKey
	return awstest.ConfigAs(t, url, *k.AccessKeyId, *k.SecretAccessKey, "")
}

func TestKMSSNSSecrets(t *testing.T) {
	ctx := context.Background()
	h, root, _, url := multi(t)
	allowB := func(action, resource string) string {
		return fmt.Sprintf(`{"Version":"2012-10-17","Statement":[{"Sid":"root","Effect":"Allow","Principal":{"AWS":"`+rootArn+`"},"Action":"*","Resource":"*"},`+
			`{"Sid":"AllowB","Effect":"Allow","Principal":{"AWS":"`+rootArn+`"},"Action":"%s","Resource":"%s"}]}`, acctA, acctB, action, resource)
	}

	// KMS: the key policy decides
	ka, kb := kms.NewFromConfig(root(acctA)), kms.NewFromConfig(root(acctB))
	key := must(ka.CreateKey(ctx, &kms.CreateKeyInput{})).KeyMetadata
	encrypt := func() error {
		_, err := kb.Encrypt(ctx, &kms.EncryptInput{KeyId: key.Arn, Plaintext: []byte("x")})
		return err
	}
	if !denied(encrypt()) {
		t.Error("B used A's key before the key policy named it")
	}
	if _, err := ka.PutKeyPolicy(ctx, &kms.PutKeyPolicyInput{KeyId: key.KeyId, PolicyName: aws.String("default"), Policy: aws.String(`{"Version":"2012-10-17"}`)}); err == nil {
		t.Error("a key policy with no statements was stored")
	}
	must(ka.PutKeyPolicy(ctx, &kms.PutKeyPolicyInput{KeyId: key.KeyId, PolicyName: aws.String("default"), Policy: aws.String(allowB("kms:Encrypt", "*"))}))
	if err := encrypt(); err != nil {
		t.Errorf("B after the key policy names it: %v", err)
	}
	// a key policy that does not name the account does not let its identity policies work
	h.Cfg.IAM = "strict"
	only := fmt.Sprintf(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::%s:user/nobody"},"Action":"kms:*","Resource":"*"}]}`, acctA)
	must(ka.PutKeyPolicy(ctx, &kms.PutKeyPolicyInput{KeyId: key.KeyId, PolicyName: aws.String("default"), Policy: aws.String(only)}))
	ia := iam.NewFromConfig(root(acctA))
	must(ia.CreateUser(ctx, &iam.CreateUserInput{UserName: aws.String("kim")}))
	must(ia.PutUserPolicy(ctx, &iam.PutUserPolicyInput{UserName: aws.String("kim"), PolicyName: aws.String("p"),
		PolicyDocument: aws.String(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"kms:*","Resource":"*"}]}`)}))
	kim := kms.NewFromConfig(userCfg(t, url, ia, "kim"))
	if _, err := kim.Encrypt(ctx, &kms.EncryptInput{KeyId: key.Arn, Plaintext: []byte("x")}); !denied(err) {
		t.Errorf("a key policy that does not name the account, an identity Allow: %v", err)
	}

	// SNS
	sa, sb := sns.NewFromConfig(root(acctA)), sns.NewFromConfig(root(acctB))
	topic := must(sa.CreateTopic(ctx, &sns.CreateTopicInput{Name: aws.String("alerts")})).TopicArn
	publish := func() error {
		_, err := sb.Publish(ctx, &sns.PublishInput{TopicArn: topic, Message: aws.String("m")})
		return err
	}
	if !denied(publish()) {
		t.Error("B published to A's topic with the default policy")
	}
	must(sa.AddPermission(ctx, &sns.AddPermissionInput{TopicArn: topic, Label: aws.String("AllowB"), AWSAccountId: []string{acctB}, ActionName: []string{"Publish"}}))
	if err := publish(); err != nil {
		t.Errorf("B after AddPermission: %v", err)
	}
	if _, err := sa.Publish(ctx, &sns.PublishInput{TopicArn: topic, Message: aws.String("m")}); err != nil {
		t.Errorf("A on its own topic: %v", err)
	}

	// Secrets Manager
	ma, mb := secretsmanager.NewFromConfig(root(acctA)), secretsmanager.NewFromConfig(root(acctB))
	sec := must(ma.CreateSecret(ctx, &secretsmanager.CreateSecretInput{Name: aws.String("db"), SecretString: aws.String("pw")}))
	get := func() error {
		_, err := mb.GetSecretValue(ctx, &secretsmanager.GetSecretValueInput{SecretId: sec.ARN})
		return err
	}
	if !denied(get()) {
		t.Error("B read A's secret with no resource policy")
	}
	if _, err := ma.PutResourcePolicy(ctx, &secretsmanager.PutResourcePolicyInput{SecretId: sec.ARN, ResourcePolicy: aws.String(`{"Statement":[{"Effect":"Allow"}]}`)}); err == nil {
		t.Error("a malformed secret policy was stored")
	}
	must(ma.PutResourcePolicy(ctx, &secretsmanager.PutResourcePolicyInput{SecretId: sec.ARN, ResourcePolicy: aws.String(
		fmt.Sprintf(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"`+rootArn+`"},"Action":"secretsmanager:GetSecretValue","Resource":"*"}]}`, acctB))}))
	if err := get(); err != nil {
		t.Errorf("B after the resource policy names it: %v", err)
	}
}

func TestSessionPolicy(t *testing.T) {
	ctx := context.Background()
	_, root, _, url := multi(t)
	a := iam.NewFromConfig(root(acctA))
	trust := fmt.Sprintf(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"`+rootArn+`"},"Action":"sts:AssumeRole"}]}`, acctA)
	role := must(a.CreateRole(ctx, &iam.CreateRoleInput{RoleName: aws.String("q"), AssumeRolePolicyDocument: aws.String(trust)}))
	must(a.AttachRolePolicy(ctx, &iam.AttachRolePolicyInput{RoleName: aws.String("q"), PolicyArn: aws.String("arn:aws:iam::aws:policy/AmazonSQSFullAccess")}))
	narrow := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"sqs:ListQueues","Resource":"*"}]}`
	as := func(in sts.AssumeRoleInput) *sqs.Client {
		in.RoleArn, in.RoleSessionName = role.Role.Arn, aws.String("s")
		c := must(sts.NewFromConfig(root(acctA)).AssumeRole(ctx, &in)).Credentials
		return sqs.NewFromConfig(awstest.ConfigAs(t, url, *c.AccessKeyId, *c.SecretAccessKey, *c.SessionToken))
	}
	create := func(cl *sqs.Client, name string) error {
		_, err := cl.CreateQueue(ctx, &sqs.CreateQueueInput{QueueName: aws.String(name)})
		return err
	}
	if err := create(as(sts.AssumeRoleInput{}), "free"); err != nil {
		t.Fatalf("no session policy: %v", err)
	}
	limited := as(sts.AssumeRoleInput{Policy: aws.String(narrow)})
	if err := create(limited, "cut"); !denied(err) {
		t.Errorf("session policy allows only ListQueues, CreateQueue: %v", err)
	}
	if _, err := limited.ListQueues(ctx, &sqs.ListQueuesInput{}); err != nil {
		t.Errorf("ListQueues under the session policy: %v", err)
	}
	// a session policy cannot grant more than the role has
	wide := as(sts.AssumeRoleInput{Policy: aws.String(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}`)})
	if err := create(wide, "ok"); err != nil {
		t.Errorf("wide session policy: %v", err)
	}
	if _, err := wide.ListQueues(ctx, &sqs.ListQueuesInput{}); err != nil {
		t.Error(err)
	}
	other := as(sts.AssumeRoleInput{Policy: aws.String(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:*","Resource":"*"}]}`)})
	if err := create(other, "nope"); !denied(err) {
		t.Errorf("session policy for another service: %v", err)
	}
	// managed policy ARNs work the same way; an unknown one is refused
	pol := must(a.CreatePolicy(ctx, &iam.CreatePolicyInput{PolicyName: aws.String("lq"), PolicyDocument: aws.String(narrow)}))
	byArn := as(sts.AssumeRoleInput{PolicyArns: []ststypes.PolicyDescriptorType{{Arn: pol.Policy.Arn}}})
	if err := create(byArn, "arn-cut"); !denied(err) {
		t.Errorf("PolicyArns session: %v", err)
	}
	if _, err := sts.NewFromConfig(root(acctA)).AssumeRole(ctx, &sts.AssumeRoleInput{RoleArn: role.Role.Arn, RoleSessionName: aws.String("s"), Policy: aws.String(`{"Statement":[{"Effect":"Allow"}]}`)}); err == nil {
		t.Error("a malformed session policy was accepted")
	}
	// a federated user gets the user's rights cut down to the session policy
	must(a.CreateUser(ctx, &iam.CreateUserInput{UserName: aws.String("fed")}))
	k := must(a.CreateAccessKey(ctx, &iam.CreateAccessKeyInput{UserName: aws.String("fed")})).AccessKey
	must(a.PutUserPolicy(ctx, &iam.PutUserPolicyInput{UserName: aws.String("fed"), PolicyName: aws.String("p"), PolicyDocument: aws.String(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["sqs:*","sts:GetFederationToken"],"Resource":"*"}]}`)}))
	ft := must(sts.NewFromConfig(awstest.ConfigAs(t, url, *k.AccessKeyId, *k.SecretAccessKey, "")).GetFederationToken(ctx, &sts.GetFederationTokenInput{Name: aws.String("web"), Policy: aws.String(narrow)})).Credentials
	fed := sqs.NewFromConfig(awstest.ConfigAs(t, url, *ft.AccessKeyId, *ft.SecretAccessKey, *ft.SessionToken))
	if _, err := fed.ListQueues(ctx, &sqs.ListQueuesInput{}); err != nil {
		t.Errorf("federated user ListQueues: %v", err)
	}
	if err := create(fed, "fed-cut"); !denied(err) {
		t.Errorf("federated user CreateQueue: %v", err)
	}
}

func TestFederatedTrust(t *testing.T) {
	ctx := context.Background()
	h, root, _, _ := multi(t)
	const issuer = "token.actions.githubusercontent.com"
	trust := fmt.Sprintf(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Federated":"arn:aws:iam::%s:oidc-provider/%s"},`+
		`"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"%s:sub":"repo:acme/app:ref:refs/heads/main"}}}]}`, acctA, issuer, issuer)
	role := must(iam.NewFromConfig(root(acctA)).CreateRole(ctx, &iam.CreateRoleInput{RoleName: aws.String("gha"), AssumeRolePolicyDocument: aws.String(trust)}))
	token := func(iss, sub string) string {
		e := base64.RawURLEncoding.EncodeToString
		return e([]byte(`{"alg":"none"}`)) + "." + e([]byte(fmt.Sprintf(`{"iss":"https://%s","sub":"%s","aud":"sts.amazonaws.com"}`, iss, sub))) + "."
	}
	anon := sts.NewFromConfig(root(acctC)) // the call is unsigned; the SDK sends no credentials
	call := func(tok string) error {
		_, err := anon.AssumeRoleWithWebIdentity(ctx, &sts.AssumeRoleWithWebIdentityInput{RoleArn: role.Role.Arn, RoleSessionName: aws.String("s"), WebIdentityToken: aws.String(tok)})
		return err
	}
	if err := call(token(issuer, "repo:acme/app:ref:refs/heads/main")); err != nil {
		t.Errorf("the right repo: %v", err)
	}
	if err := call(token(issuer, "repo:acme/other:ref:refs/heads/main")); !denied(err) {
		t.Errorf("another repo: %v", err)
	}
	if err := call(token("evil.example.com", "repo:acme/app:ref:refs/heads/main")); !denied(err) {
		t.Errorf("another provider: %v", err)
	}
	h.Cfg.IAM = "soft"
	if err := call(token(issuer, "repo:acme/other:ref:refs/heads/main")); err != nil {
		t.Errorf("soft mode refused: %v", err)
	}
	if e := h.Requests.Query(0, 1, "sts", "", false); len(e) != 1 || !strings.HasPrefix(e[0].IAM, "deny sts:AssumeRoleWithWebIdentity") {
		t.Errorf("soft mode did not record the refusal: %+v", e)
	}
}
