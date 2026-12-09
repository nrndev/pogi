package ecs_test

import (
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ecs"
	"github.com/aws/aws-sdk-go-v2/service/ecs/types"
)

// A deleted cluster stays visible as INACTIVE; calls that change a cluster leave statistics out.
func TestClusterDeletedShowsInactive(t *testing.T) {
	_, _, c := setup(t)
	created := must(c.CreateCluster(ctx, &ecs.CreateClusterInput{ClusterName: aws.String("gone")}))
	if len(created.Cluster.Statistics) != 0 {
		t.Fatalf("CreateCluster statistics: %v", created.Cluster.Statistics)
	}
	must(c.DeleteCluster(ctx, &ecs.DeleteClusterInput{Cluster: aws.String("gone")}))
	d := must(c.DescribeClusters(ctx, &ecs.DescribeClustersInput{Clusters: []string{"gone"}}))
	if len(d.Clusters) != 1 || *d.Clusters[0].Status != "INACTIVE" || len(d.Failures) != 0 {
		t.Fatalf("describe deleted cluster: %+v", d)
	}
	_, err := c.RunTask(ctx, &ecs.RunTaskInput{Cluster: aws.String("gone"), TaskDefinition: aws.String("x:1")})
	wantErr(t, err, "ClusterNotFoundException")
	full := must(c.CreateCluster(ctx, &ecs.CreateClusterInput{ClusterName: aws.String("gone")}))
	if *full.Cluster.Status != "ACTIVE" {
		t.Fatal("a deleted cluster's name can be used again")
	}
}

// Task definitions are refused for what AWS refuses, and show AWS's defaults.
func TestTaskDefinitionRules(t *testing.T) {
	_, _, c := setup(t)
	reg := func(cd types.ContainerDefinition, mod func(*ecs.RegisterTaskDefinitionInput)) (*ecs.RegisterTaskDefinitionOutput, error) {
		in := &ecs.RegisterTaskDefinitionInput{Family: aws.String("f"), ContainerDefinitions: []types.ContainerDefinition{cd}}
		if mod != nil {
			mod(in)
		}
		return c.RegisterTaskDefinition(ctx, in)
	}
	base := types.ContainerDefinition{Name: aws.String("a"), Image: aws.String("busybox"), Memory: aws.Int32(64)}
	bad := map[string]func(*ecs.RegisterTaskDefinitionInput){
		"cpu":    func(in *ecs.RegisterTaskDefinitionInput) { in.Cpu = aws.String("64") },
		"volume": func(in *ecs.RegisterTaskDefinitionInput) { in.Volumes = []types.Volume{{Name: aws.String("bad vol!")}} },
		"links": func(in *ecs.RegisterTaskDefinitionInput) {
			in.NetworkMode = types.NetworkModeAwsvpc
			in.ContainerDefinitions[0].Links = []string{"b"}
		},
		"hostport": func(in *ecs.RegisterTaskDefinitionInput) {
			in.NetworkMode = types.NetworkModeAwsvpc
			in.ContainerDefinitions[0].PortMappings = []types.PortMapping{{ContainerPort: aws.Int32(80), HostPort: aws.Int32(8080)}}
		},
		"mount": func(in *ecs.RegisterTaskDefinitionInput) {
			in.ContainerDefinitions[0].MountPoints = []types.MountPoint{{SourceVolume: aws.String("nope"), ContainerPath: aws.String("/d")}}
		},
	}
	for name, mod := range bad {
		_, err := reg(base, mod)
		wantErr(t, err, "ClientException")
		if err == nil {
			t.Fatal(name)
		}
	}
	out := must(reg(base, nil)).TaskDefinition
	cd := out.ContainerDefinitions[0]
	if cd.Cpu != 0 || cd.Environment == nil || cd.PortMappings == nil || !*cd.Essential || out.Volumes == nil || out.PlacementConstraints == nil {
		t.Fatalf("defaults missing: %+v", out)
	}
	if len(out.Compatibilities) != 1 || out.Compatibilities[0] != types.CompatibilityEc2 { // no network mode named: EC2 only
		t.Fatalf("compatibilities: %v", out.Compatibilities)
	}
}

// CreateService refuses what AWS refuses; an EXTERNAL service needs no task definition.
func TestCreateServiceRules(t *testing.T) {
	_, _, c := setup(t)
	must(c.CreateCluster(ctx, &ecs.CreateClusterInput{ClusterName: aws.String("c")}))
	td := must(c.RegisterTaskDefinition(ctx, &ecs.RegisterTaskDefinitionInput{Family: aws.String("web"),
		ContainerDefinitions: []types.ContainerDefinition{{Name: aws.String("app"), Image: aws.String("alpine"), Memory: aws.Int32(64)}}})).TaskDefinition
	mk := func(mod func(*ecs.CreateServiceInput)) error {
		in := &ecs.CreateServiceInput{Cluster: aws.String("c"), ServiceName: aws.String("s"), TaskDefinition: td.TaskDefinitionArn, DesiredCount: aws.Int32(0)}
		mod(in)
		_, err := c.CreateService(ctx, in)
		return err
	}
	wantErr(t, mk(func(in *ecs.CreateServiceInput) {
		in.LaunchType = types.LaunchTypeEc2
		in.PlatformVersion = aws.String("1.4.0")
	}), "InvalidParameterException")
	wantErr(t, mk(func(in *ecs.CreateServiceInput) {
		in.DeploymentConfiguration = &types.DeploymentConfiguration{MaximumPercent: aws.Int32(50)}
	}), "InvalidParameterException")
	wantErr(t, mk(func(in *ecs.CreateServiceInput) { in.TaskDefinition = aws.String("ghost:1") }), "ClientException")
	svc := must(c.CreateService(ctx, &ecs.CreateServiceInput{Cluster: aws.String("c"), ServiceName: aws.String("ext"), DesiredCount: aws.Int32(0),
		DeploymentController: &types.DeploymentController{Type: types.DeploymentControllerTypeExternal}})).Service
	if svc.RoleArn == nil || svc.ResourceManagementType == "" {
		t.Fatalf("service defaults: %+v", svc)
	}
}

// A protected service task is not stopped by scale-in; protection can be read, refused for standalone tasks and expires.
func TestTaskProtection(t *testing.T) {
	t.Setenv("DOCKER_HOST", "unix:///nonexistent")
	_, _, c := setup(t)
	must(c.CreateCluster(ctx, &ecs.CreateClusterInput{ClusterName: aws.String("c")}))
	td := must(c.RegisterTaskDefinition(ctx, &ecs.RegisterTaskDefinitionInput{Family: aws.String("web"),
		ContainerDefinitions: []types.ContainerDefinition{{Name: aws.String("app"), Image: aws.String("alpine"), Memory: aws.Int32(64)}}})).TaskDefinition
	must(c.CreateService(ctx, &ecs.CreateServiceInput{Cluster: aws.String("c"), ServiceName: aws.String("s"), TaskDefinition: td.TaskDefinitionArn, DesiredCount: aws.Int32(1)}))
	var arn string
	for range 50 {
		if l := must(c.ListTasks(ctx, &ecs.ListTasksInput{Cluster: aws.String("c")})); len(l.TaskArns) > 0 {
			arn = l.TaskArns[0]
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if arn == "" {
		t.Fatal("service started no task")
	}
	got := must(c.GetTaskProtection(ctx, &ecs.GetTaskProtectionInput{Cluster: aws.String("c"), Tasks: []string{arn}}))
	if got.ProtectedTasks[0].ProtectionEnabled {
		t.Fatal("protection starts off")
	}
	_, err := c.UpdateTaskProtection(ctx, &ecs.UpdateTaskProtectionInput{Cluster: aws.String("c"), Tasks: []string{arn}, ProtectionEnabled: true, ExpiresInMinutes: aws.Int32(0)})
	wantErr(t, err, "InvalidParameterException")
	up := must(c.UpdateTaskProtection(ctx, &ecs.UpdateTaskProtectionInput{Cluster: aws.String("c"), Tasks: []string{arn}, ProtectionEnabled: true, ExpiresInMinutes: aws.Int32(5)}))
	if !up.ProtectedTasks[0].ProtectionEnabled || up.ProtectedTasks[0].ExpirationDate == nil || len(up.Failures) != 0 {
		t.Fatalf("update: %+v", up)
	}
	must(c.UpdateService(ctx, &ecs.UpdateServiceInput{Cluster: aws.String("c"), Service: aws.String("s"), DesiredCount: aws.Int32(0)}))
	time.Sleep(2500 * time.Millisecond) // the reconcile loop runs every second
	if d := must(c.DescribeTasks(ctx, &ecs.DescribeTasksInput{Cluster: aws.String("c"), Tasks: []string{arn}})).Tasks[0]; *d.DesiredStatus == "STOPPED" {
		t.Fatal("scale-in stopped a protected task")
	}
	must(c.UpdateTaskProtection(ctx, &ecs.UpdateTaskProtectionInput{Cluster: aws.String("c"), Tasks: []string{arn}, ProtectionEnabled: false}))
	time.Sleep(2500 * time.Millisecond)
	if d := must(c.DescribeTasks(ctx, &ecs.DescribeTasksInput{Cluster: aws.String("c"), Tasks: []string{arn}})).Tasks[0]; *d.DesiredStatus != "STOPPED" {
		t.Fatal("scale-in did not stop the task once protection was off")
	}
	solo := must(c.RunTask(ctx, &ecs.RunTaskInput{Cluster: aws.String("c"), TaskDefinition: td.TaskDefinitionArn, LaunchType: types.LaunchTypeEc2})).Tasks[0]
	r := must(c.UpdateTaskProtection(ctx, &ecs.UpdateTaskProtectionInput{Cluster: aws.String("c"), Tasks: []string{*solo.TaskArn}, ProtectionEnabled: true}))
	if len(r.Failures) != 1 || *r.Failures[0].Reason != "TASK_NOT_VALID" {
		t.Fatalf("standalone task: %+v", r)
	}
}

// Express Gateway calls are checked like AWS checks them.
func TestExpressGatewayErrors(t *testing.T) {
	_, _, c := setup(t)
	_, err := c.CreateExpressGatewayService(ctx, &ecs.CreateExpressGatewayServiceInput{InfrastructureRoleArn: aws.String("arn:aws:iam::000000000000:role/r"),
		PrimaryContainer: &types.ExpressGatewayContainer{Image: aws.String("nginx")}})
	wantErr(t, err, "InvalidParameterException")
	_, err = c.DescribeExpressGatewayService(ctx, &ecs.DescribeExpressGatewayServiceInput{ServiceArn: aws.String("arn:aws:ecs:" + c.Options().Region + ":000000000000:service/nocluster/svc")})
	wantErr(t, err, "ClusterNotFoundException")
}

// A daemon task definition can be registered, listed, described and deleted; a daemon keeps a revision and a deployment for each change.
func TestDaemons(t *testing.T) {
	_, _, c := setup(t)
	reg := func(family string) string {
		return *must(c.RegisterDaemonTaskDefinition(ctx, &ecs.RegisterDaemonTaskDefinitionInput{Family: aws.String(family),
			ContainerDefinitions: []types.DaemonContainerDefinition{{Name: aws.String("agent"), Image: aws.String("busybox"), Memory: aws.Int32(64)}}})).DaemonTaskDefinitionArn
	}
	td1, td2 := reg("agent"), reg("agent")
	l := must(c.ListDaemonTaskDefinitions(ctx, &ecs.ListDaemonTaskDefinitionsInput{Family: aws.String("agent"), Revision: types.DaemonTaskDefinitionRevisionFilterLastRegistered}))
	if len(l.DaemonTaskDefinitions) != 1 || *l.DaemonTaskDefinitions[0].Arn != td2 {
		t.Fatalf("LAST_REGISTERED: %+v", l.DaemonTaskDefinitions)
	}
	must(c.DeleteDaemonTaskDefinition(ctx, &ecs.DeleteDaemonTaskDefinitionInput{DaemonTaskDefinition: aws.String(td1)}))
	d := must(c.DescribeDaemonTaskDefinition(ctx, &ecs.DescribeDaemonTaskDefinitionInput{DaemonTaskDefinition: aws.String(td1)}))
	if d.DaemonTaskDefinition.Status == types.DaemonTaskDefinitionStatusActive {
		t.Fatal("a deleted revision is no longer ACTIVE")
	}
	_, err := c.DescribeDaemonTaskDefinition(ctx, &ecs.DescribeDaemonTaskDefinitionInput{DaemonTaskDefinition: aws.String("agent:99")})
	wantErr(t, err, "ClientException")

	cl := must(c.CreateCluster(ctx, &ecs.CreateClusterInput{ClusterName: aws.String("c")})).Cluster
	_, err = c.CreateDaemon(ctx, &ecs.CreateDaemonInput{DaemonName: aws.String("d"), ClusterArn: aws.String("nope"), DaemonTaskDefinitionArn: aws.String(td2), CapacityProviderArns: []string{"cp"}})
	wantErr(t, err, "ClusterNotFoundException")
	created := must(c.CreateDaemon(ctx, &ecs.CreateDaemonInput{DaemonName: aws.String("d"), ClusterArn: cl.ClusterArn, DaemonTaskDefinitionArn: aws.String(td2), CapacityProviderArns: []string{"cp"}}))
	up := must(c.UpdateDaemon(ctx, &ecs.UpdateDaemonInput{DaemonArn: created.DaemonArn, DaemonTaskDefinitionArn: aws.String(td2), CapacityProviderArns: []string{"cp"}}))
	deps := must(c.ListDaemonDeployments(ctx, &ecs.ListDaemonDeploymentsInput{DaemonArn: created.DaemonArn}))
	if len(deps.DaemonDeployments) != 2 || *up.DeploymentArn == *created.DeploymentArn {
		t.Fatalf("deployments: %+v", deps.DaemonDeployments)
	}
	revs := must(c.DescribeDaemonRevisions(ctx, &ecs.DescribeDaemonRevisionsInput{DaemonRevisionArns: []string{*deps.DaemonDeployments[0].TargetDaemonRevisionArn}}))
	if len(revs.DaemonRevisions) != 1 {
		t.Fatalf("revisions: %+v", revs)
	}
	del := must(c.DeleteDaemon(ctx, &ecs.DeleteDaemonInput{DaemonArn: created.DaemonArn}))
	if del.Status != types.DaemonStatusDeleteInProgress {
		t.Fatalf("delete status %s", del.Status)
	}
	_, err = c.UpdateDaemon(ctx, &ecs.UpdateDaemonInput{DaemonArn: created.DaemonArn, DaemonTaskDefinitionArn: aws.String(td2), CapacityProviderArns: []string{"cp"}})
	wantErr(t, err, "InvalidParameterException")
}

func TestAttributes(t *testing.T) {
	t.Setenv("DOCKER_HOST", "unix:///nonexistent")
	_, _, c := setup(t)
	must(c.CreateCluster(ctx, &ecs.CreateClusterInput{ClusterName: aws.String("c")}))
	a := []types.Attribute{{Name: aws.String("k"), Value: aws.String("v")}}
	_, err := c.PutAttributes(ctx, &ecs.PutAttributesInput{Cluster: aws.String("c"), Attributes: a})
	wantErr(t, err, "InvalidParameterException") // no TargetType for a bare id
	a[0].TargetId = aws.String("nope")
	a[0].TargetType = types.TargetTypeContainerInstance
	_, err = c.PutAttributes(ctx, &ecs.PutAttributesInput{Cluster: aws.String("c"), Attributes: a})
	wantErr(t, err, "TargetNotFoundException")
	_, err = c.PutAttributes(ctx, &ecs.PutAttributesInput{Cluster: aws.String("none"), Attributes: a})
	wantErr(t, err, "ClusterNotFoundException")
}

func TestServiceDeploymentArnChecks(t *testing.T) {
	_, _, c := setup(t)
	bad := "arn:aws:ecs:us-east-1:000000000000:service-deployment/c/s/11111111-2222-3333-4444-555555555555"
	_, err := c.DescribeServiceDeployments(ctx, &ecs.DescribeServiceDeploymentsInput{ServiceDeploymentArns: []string{bad}})
	wantErr(t, err, "InvalidParameterException")
	_, err = c.StopServiceDeployment(ctx, &ecs.StopServiceDeploymentInput{ServiceDeploymentArn: aws.String(bad)})
	wantErr(t, err, "InvalidParameterException")
	_, err = c.DescribeServiceRevisions(ctx, &ecs.DescribeServiceRevisionsInput{ServiceRevisionArns: []string{"arn:aws:ecs:us-east-1:000000000000:service-revision/nope/s/1"}})
	wantErr(t, err, "ClusterNotFoundException")
}

func TestListAndUpdateChecks(t *testing.T) {
	_, _, c := setup(t)
	must(c.CreateCluster(ctx, &ecs.CreateClusterInput{ClusterName: aws.String("c")}))
	_, err := c.ListServices(ctx, &ecs.ListServicesInput{Cluster: aws.String("c"), NextToken: aws.String("short")})
	wantErr(t, err, "InvalidParameterException")
	_, err = c.DescribeServices(ctx, &ecs.DescribeServicesInput{Cluster: aws.String("c"), Services: []string{"a", "a"}})
	wantErr(t, err, "InvalidParameterException")
	_, err = c.UpdateService(ctx, &ecs.UpdateServiceInput{Cluster: aws.String("c"), Service: aws.String("none"),
		DeploymentConfiguration: &types.DeploymentConfiguration{MinimumHealthyPercent: aws.Int32(150)}})
	wantErr(t, err, "ServiceNotFoundException") // the service is looked up first
	_, err = c.SubmitTaskStateChange(ctx, &ecs.SubmitTaskStateChangeInput{Cluster: aws.String("nope"), Task: aws.String("t"), Status: aws.String("RUNNING")})
	wantErr(t, err, "ClientException")
}
