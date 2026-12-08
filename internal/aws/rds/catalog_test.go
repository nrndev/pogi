package rds_test

import (
	"strings"
	"testing"
	"time"
)

// TestOptionGroups: create, add an option, copy, refuse a duplicate, delete and fail as RDS words it.
func TestOptionGroups(t *testing.T) {
	_, _, base := setup(t, true)
	mk := []string{"Action", "CreateOptionGroup", "OptionGroupName", "og1", "EngineName", "mysql", "MajorEngineVersion", "8.0", "OptionGroupDescription", "d"}
	ok(t, base, nil, mk...)
	if _, body := call(t, base, mk...); !strings.Contains(body, "An option group named og1 already exists.") {
		t.Fatalf("duplicate: %s", body)
	}
	fails(t, base, 400, "InvalidParameterValue", "Action", "ModifyOptionGroup", "OptionGroupName", "og1")
	ok(t, base, nil, "Action", "ModifyOptionGroup", "OptionGroupName", "og1", "OptionsToInclude.OptionConfiguration.1.OptionName", "MARIADB_AUDIT_PLUGIN")
	ok(t, base, nil, "Action", "CopyOptionGroup", "SourceOptionGroupIdentifier", "og1", "TargetOptionGroupIdentifier", "og2", "TargetOptionGroupDescription", "c")
	body := ok(t, base, nil, "Action", "DescribeOptionGroups", "OptionGroupName", "og2")
	if !strings.Contains(body, "<OptionName>MARIADB_AUDIT_PLUGIN</OptionName>") {
		t.Fatalf("copy lost the option: %s", body)
	}
	fails(t, base, 400, "InvalidParameterCombination", "Action", "DescribeOptionGroups", "MajorEngineVersion", "8.0")
	ok(t, base, nil, "Action", "DeleteOptionGroup", "OptionGroupName", "og1")
	fails(t, base, 404, "OptionGroupNotFoundFault", "Action", "DeleteOptionGroup", "OptionGroupName", "og1")
	// an instance refuses an option group that does not exist, and keeps one that does
	inst := []string{"Action", "CreateDBInstance", "DBInstanceIdentifier", "i1", "DBInstanceClass", "db.t3.micro", "Engine", "mysql",
		"MasterUsername", "u", "MasterUserPassword", "password1", "OptionGroupName", "nope"}
	fails(t, base, 404, "OptionGroupNotFoundFault", inst...)
	ok(t, base, nil, append(inst[:len(inst)-1:len(inst)-1], "og2")...)
	fails(t, base, 400, "InvalidOptionGroupStateFault", "Action", "DeleteOptionGroup", "OptionGroupName", "og2")
}

// TestSecurityGroupsAndSubscriptions: DB security groups refuse changes as on a VPC account; a subscription
// needs a real source and keeps a repeated source once.
func TestSecurityGroupsAndSubscriptions(t *testing.T) {
	_, _, base := setup(t, true)
	sg := []string{"Action", "CreateDBSecurityGroup", "DBSecurityGroupName", "sg1", "DBSecurityGroupDescription", "d"}
	ok(t, base, nil, sg...)
	fails(t, base, 400, "DBSecurityGroupAlreadyExists", sg...)
	fails(t, base, 400, "InvalidParameterValue", "Action", "AuthorizeDBSecurityGroupIngress", "DBSecurityGroupName", "sg1", "CIDRIP", "10.0.0.0/32")
	fails(t, base, 404, "DBSecurityGroupNotFound", "Action", "AuthorizeDBSecurityGroupIngress", "DBSecurityGroupName", "no", "CIDRIP", "10.0.0.0/32")
	if body := ok(t, base, nil, "Action", "DescribeDBSecurityGroups"); !strings.Contains(body, "<IPRanges></IPRanges>") {
		t.Fatalf("an empty list is written empty: %s", body)
	}

	sub := []string{"Action", "CreateEventSubscription", "SubscriptionName", "s1", "SnsTopicArn", "arn:aws:sns:us-east-1:000000000000:t", "SourceType", "db-security-group"}
	ok(t, base, nil, sub...)
	fails(t, base, 400, "SubscriptionAlreadyExist", sub...)
	add := []string{"Action", "AddSourceIdentifierToSubscription", "SubscriptionName", "s1", "SourceIdentifier", "sg1"}
	ok(t, base, nil, add...)
	ok(t, base, nil, add...)
	body := ok(t, base, nil, "Action", "DescribeEventSubscriptions", "SubscriptionName", "s1")
	if strings.Count(body, "<SourceId>sg1</SourceId>") != 1 {
		t.Fatalf("source added twice: %s", body)
	}
	fails(t, base, 404, "SourceNotFound", "Action", "AddSourceIdentifierToSubscription", "SubscriptionName", "s1", "SourceIdentifier", "ghost")
	ok(t, base, nil, "Action", "DeleteEventSubscription", "SubscriptionName", "s1")
	fails(t, base, 404, "SubscriptionNotFound", "Action", "ModifyEventSubscription", "SubscriptionName", "s1")
}

// TestInstanceRules: create and modify checks that RDS makes before it accepts a call.
func TestInstanceRules(t *testing.T) {
	_, _, base := setup(t, true)
	mk := func(extra ...string) []string {
		return append([]string{"Action", "CreateDBInstance", "DBInstanceIdentifier", "r1", "DBInstanceClass", "db.t3.micro", "Engine", "postgres",
			"MasterUsername", "u", "MasterUserPassword", "password1", "AllocatedStorage", "20"}, extra...)
	}
	fails(t, base, 400, "InvalidParameterValue", mk("MasterUsername", "rdsadmin")...)
	fails(t, base, 400, "InvalidParameterValue", mk("DBInstanceClass", "db.nope.huge")...)
	fails(t, base, 400, "InvalidParameterValue", mk("MasterUserPassword", strings.Repeat("a", 129))...)
	fails(t, base, 400, "StorageTypeNotSupported", mk("StorageType", "turbo")...)
	fails(t, base, 400, "InvalidParameterCombination", mk("StorageType", "gp3", "AllocatedStorage", "5")...)
	ok(t, base, nil, mk()...)
	if body := ok(t, base, nil, "Action", "DescribeDBInstances"); strings.Contains(body, "<PendingModifiedValues><AllocatedStorage>") {
		t.Fatalf("a new instance has nothing pending: %s", body)
	}
	fails(t, base, 400, "InvalidParameterCombination", "Action", "ModifyDBInstance", "DBInstanceIdentifier", "r1", "AllocatedStorage", "10")
	fails(t, base, 400, "InvalidParameterCombination", "Action", "ModifyDBInstance", "DBInstanceIdentifier", "r1", "Engine", "mysql")
	fails(t, base, 400, "InvalidParameterValue", "Action", "RebootDBInstance", "DBInstanceIdentifier", "r1", "ForceFailover", "true")
	body := ok(t, base, nil, "Action", "ModifyDBInstance", "DBInstanceIdentifier", "r1", "DBInstanceClass", "db.t3.small")
	if !strings.Contains(body, "<PendingModifiedValues><DBInstanceClass>db.t3.small</DBInstanceClass>") {
		t.Fatalf("a deferred class change is pending: %s", body)
	}
	body = ok(t, base, nil, "Action", "ModifyDBInstance", "DBInstanceIdentifier", "r1", "DBInstanceClass", "db.t3.small", "ApplyImmediately", "true")
	if strings.Contains(body, "<PendingModifiedValues><DBInstanceClass>") || !strings.Contains(body, "<DBInstanceClass>db.t3.small</DBInstanceClass>") {
		t.Fatalf("ApplyImmediately applies and clears: %s", body)
	}
	// a subnet group needs two zones
	fails(t, base, 400, "DBSubnetGroupDoesNotCoverEnoughAZs", "Action", "CreateDBSubnetGroup", "DBSubnetGroupName", "one", "DBSubnetGroupDescription", "d",
		"SubnetIds.SubnetIdentifier.1", "s1")
}

// TestGlobalAndEndpoints: a global cluster holds its member, refuses delete while not empty, and a custom
// endpoint refuses a duplicate.
func TestGlobalAndEndpoints(t *testing.T) {
	_, _, base := setup(t, true)
	ok(t, base, nil, "Action", "CreateGlobalCluster", "GlobalClusterIdentifier", "g1", "Engine", "aurora-postgresql")
	fails(t, base, 400, "GlobalClusterAlreadyExistsFault", "Action", "CreateGlobalCluster", "GlobalClusterIdentifier", "g1", "Engine", "aurora-postgresql")
	ok(t, base, nil, "Action", "CreateDBCluster", "DBClusterIdentifier", "c1", "Engine", "aurora-postgresql", "MasterUsername", "u",
		"MasterUserPassword", "password1", "GlobalClusterIdentifier", "g1")
	fails(t, base, 400, "InvalidGlobalClusterStateFault", "Action", "DeleteGlobalCluster", "GlobalClusterIdentifier", "g1")
	ep := []string{"Action", "CreateDBClusterEndpoint", "DBClusterIdentifier", "c1", "DBClusterEndpointIdentifier", "e1", "EndpointType", "READER"}
	ok(t, base, nil, ep...)
	fails(t, base, 400, "DBClusterEndpointAlreadyExistsFault", ep...)
	fails(t, base, 400, "InvalidDBClusterStateFault", "Action", "FailoverDBCluster", "DBClusterIdentifier", "c1")
	ok(t, base, nil, "Action", "DeleteDBCluster", "DBClusterIdentifier", "c1", "SkipFinalSnapshot", "true")
	ok(t, base, nil, "Action", "DeleteGlobalCluster", "GlobalClusterIdentifier", "g1")
}

// TestExportTaskRules: StartExportTask names a bad table, a missing snapshot and a missing role as RDS does,
// and CancelExportTask refuses a task that does not exist.
func TestExportTaskRules(t *testing.T) {
	_, _, base := setup(t, true)
	start := []string{"Action", "StartExportTask", "ExportTaskIdentifier", "x1", "SourceArn", "arn:aws:rds:us-east-1:000000000000:snapshot:nope",
		"S3BucketName", "b", "IamRoleArn", "arn:aws:iam::000000000000:role/r", "KmsKeyId", "k"}
	fails(t, base, 404, "DBSnapshotNotFound", start...)
	fails(t, base, 400, "InvalidParameterValue", append(start, "ExportOnly.member.1", "my-db")...)
	fails(t, base, 404, "ExportTaskNotFound", "Action", "CancelExportTask", "ExportTaskIdentifier", "ghost")
	if body := ok(t, base, nil, "Action", "DescribeExportTasks", "ExportTaskIdentifier", "ghost"); !strings.Contains(body, "<ExportTasks/>") {
		t.Fatalf("an empty list is written empty: %s", body)
	}
	fails(t, base, 400, "InvalidParameterValue", "Action", "DescribeExportTasks", "MaxRecords", "5")
}

// TestProxies: a proxy shows "creating" at first and refuses a change then; its default target group and endpoint
// exist; a pool with idle above max is refused.
func TestProxies(t *testing.T) {
	_, _, base := setup(t, true)
	ok(t, base, nil, "Action", "CreateDBProxy", "DBProxyName", "p1", "EngineFamily", "MYSQL", "RoleArn", "arn:aws:iam::000000000000:role/r",
		"VpcSubnetIds.member.1", "subnet-a", "VpcSubnetIds.member.2", "subnet-b")
	fails(t, base, 400, "DBProxyAlreadyExistsFault", "Action", "CreateDBProxy", "DBProxyName", "p1", "EngineFamily", "MYSQL",
		"RoleArn", "arn:aws:iam::000000000000:role/r", "VpcSubnetIds.member.1", "subnet-a", "VpcSubnetIds.member.2", "subnet-b")
	fails(t, base, 400, "InvalidDBProxyStateFault", "Action", "ModifyDBProxy", "DBProxyName", "p1", "DebugLogging", "true")
	fails(t, base, 404, "DBProxyNotFoundFault", "Action", "DescribeDBProxyTargetGroups", "DBProxyName", "ghost")
	if body := ok(t, base, nil, "Action", "DescribeDBProxyTargets", "DBProxyName", "p1"); !strings.Contains(body, "<Targets/>") {
		t.Fatalf("a new proxy has no targets: %s", body)
	}
	time.Sleep(1600 * time.Millisecond)
	fails(t, base, 400, "InvalidParameterCombination", "Action", "ModifyDBProxyTargetGroup", "DBProxyName", "p1", "TargetGroupName", "default",
		"ConnectionPoolConfig.MaxConnectionsPercent", "40", "ConnectionPoolConfig.MaxIdleConnectionsPercent", "80")
	if body := ok(t, base, nil, "Action", "DescribeDBProxyEndpoints", "DBProxyName", "p1"); !strings.Contains(body, "<IsDefault>true</IsDefault>") {
		t.Fatalf("a proxy has a default endpoint: %s", body)
	}
}
