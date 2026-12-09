package opensearch_test

import (
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	aos "github.com/aws/aws-sdk-go-v2/service/opensearch"
	"github.com/aws/aws-sdk-go-v2/service/opensearch/types"
)

func TestApplications(t *testing.T) {
	_, client, _, _ := setup(t)
	_, err := client.GetDefaultApplicationSetting(ctx, &aos.GetDefaultApplicationSettingInput{})
	isErr[*types.ResourceNotFoundException](t, err)
	_, err = client.PutDefaultApplicationSetting(ctx, &aos.PutDefaultApplicationSettingInput{
		ApplicationArn: aws.String("arn:aws:opensearch:us-east-1:000000000000:application/none"), SetAsDefault: aws.Bool(true)})
	isErr[*types.ResourceNotFoundException](t, err) // no application at all

	app := must(client.CreateApplication(ctx, &aos.CreateApplicationInput{Name: aws.String("dash")}))(t)
	_, err = client.CreateApplication(ctx, &aos.CreateApplicationInput{Name: aws.String("dash")})
	isErr[*types.ConflictException](t, err)
	if got := must(client.GetApplication(ctx, &aos.GetApplicationInput{Id: app.Id}))(t); got.Status != "ACTIVE" || *got.Arn != *app.Arn {
		t.Fatalf("get %+v", got)
	}

	must(client.PutDefaultApplicationSetting(ctx, &aos.PutDefaultApplicationSettingInput{ApplicationArn: app.Arn, SetAsDefault: aws.Bool(true)}))(t)
	if d := must(client.GetDefaultApplicationSetting(ctx, &aos.GetDefaultApplicationSettingInput{}))(t); *d.ApplicationArn != *app.Arn {
		t.Fatalf("default %+v", d)
	}
	_, err = client.PutDefaultApplicationSetting(ctx, &aos.PutDefaultApplicationSettingInput{
		ApplicationArn: aws.String("arn:aws:opensearch:us-east-1:000000000000:application/other"), SetAsDefault: aws.Bool(true)})
	isErr[*types.ResourceNotFoundException](t, err) // some application exists, not this one

	// a capability cannot be removed while it is being created
	must(client.RegisterCapability(ctx, &aos.RegisterCapabilityInput{ApplicationId: app.Id, CapabilityName: aws.String("ai-capability"),
		CapabilityConfig: &types.CapabilityBaseRequestConfigMemberAiConfig{Value: types.AIConfig{}}}))(t)
	_, err = client.DeregisterCapability(ctx, &aos.DeregisterCapabilityInput{ApplicationId: app.Id, CapabilityName: aws.String("ai-capability")})
	isErr[*types.ConflictException](t, err)
	eventually(t, "the capability to be ready", 10*time.Second, func() bool {
		_, err := client.DeregisterCapability(ctx, &aos.DeregisterCapabilityInput{ApplicationId: app.Id, CapabilityName: aws.String("ai-capability")})
		return err == nil
	})

	must(client.DeleteApplication(ctx, &aos.DeleteApplicationInput{Id: app.Id}))(t)
	must(client.DeleteApplication(ctx, &aos.DeleteApplicationInput{Id: app.Id}))(t) // again: still 200
	_, err = client.GetApplication(ctx, &aos.GetApplicationInput{Id: app.Id})
	isErr[*types.ResourceNotFoundException](t, err)
	if _, err := client.GetDefaultApplicationSetting(ctx, &aos.GetDefaultApplicationSettingInput{}); err == nil {
		t.Fatal("the default went with its application")
	}
}

func TestReservedOfferings(t *testing.T) {
	_, client, _, _ := setup(t)
	p1 := must(client.DescribeReservedInstanceOfferings(ctx, &aos.DescribeReservedInstanceOfferingsInput{MaxResults: 2}))(t)
	if len(p1.ReservedInstanceOfferings) != 2 || p1.NextToken == nil {
		t.Fatalf("first page %+v", p1)
	}
	p2 := must(client.DescribeReservedInstanceOfferings(ctx, &aos.DescribeReservedInstanceOfferingsInput{MaxResults: 2, NextToken: p1.NextToken}))(t)
	if len(p2.ReservedInstanceOfferings) != 2 || *p2.ReservedInstanceOfferings[0].ReservedInstanceOfferingId == *p1.ReservedInstanceOfferings[0].ReservedInstanceOfferingId {
		t.Fatalf("second page %+v", p2)
	}
	id := p1.ReservedInstanceOfferings[0].ReservedInstanceOfferingId
	one := must(client.DescribeReservedInstanceOfferings(ctx, &aos.DescribeReservedInstanceOfferingsInput{ReservedInstanceOfferingId: id}))(t)
	if len(one.ReservedInstanceOfferings) != 1 {
		t.Fatalf("one offering: %+v", one)
	}
	none := aws.String("12345678-1234-1234-1234-123456789012")
	_, err := client.DescribeReservedInstanceOfferings(ctx, &aos.DescribeReservedInstanceOfferingsInput{ReservedInstanceOfferingId: none})
	isErr[*types.ResourceNotFoundException](t, err)
	_, err = client.PurchaseReservedInstanceOffering(ctx, &aos.PurchaseReservedInstanceOfferingInput{ReservedInstanceOfferingId: none, ReservationName: aws.String("r")})
	isErr[*types.ResourceNotFoundException](t, err)
	must(client.PurchaseReservedInstanceOffering(ctx, &aos.PurchaseReservedInstanceOfferingInput{ReservedInstanceOfferingId: id, ReservationName: aws.String("r")}))(t)
	if got := must(client.DescribeReservedInstances(ctx, &aos.DescribeReservedInstancesInput{}))(t).ReservedInstances; len(got) != 1 || *got[0].ReservationName != "r" {
		t.Fatalf("reservations %+v", got)
	}
}

func TestVpcEndpointErrors(t *testing.T) {
	_, client, _, _ := setup(t)
	if l := must(client.ListVpcEndpoints(ctx, &aos.ListVpcEndpointsInput{}))(t).VpcEndpointSummaryList; len(l) != 0 {
		t.Fatalf("endpoints %+v", l)
	}
	_, err := client.CreateVpcEndpoint(ctx, &aos.CreateVpcEndpointInput{DomainArn: aws.String("arn:aws:es:us-east-1:000000000000:domain/none"),
		VpcOptions: &types.VPCOptions{SubnetIds: []string{"subnet-00000000"}}})
	isErr[*types.ValidationException](t, err)
	_, err = client.DeleteVpcEndpoint(ctx, &aos.DeleteVpcEndpointInput{VpcEndpointId: aws.String("aos-doesnotexist0001")})
	isErr[*types.ResourceNotFoundException](t, err)
	d := must(client.DescribeVpcEndpoints(ctx, &aos.DescribeVpcEndpointsInput{VpcEndpointIds: []string{"aos-doesnotexist0001"}}))(t)
	if len(d.VpcEndpoints) != 0 || len(d.VpcEndpointErrors) != 1 {
		t.Fatalf("describe %+v", d)
	}
}

func TestMigrations(t *testing.T) {
	_, client, _, _ := setup(t)
	opts := func(arn, typ string) *types.MigrationOptions {
		return &types.MigrationOptions{Source: &types.MigrationSource{DatasourceArn: aws.String(arn)}, Workspace: &types.MigrationWorkspace{Type: aws.String(typ), CreateWorkspace: aws.Bool(true)}}
	}
	collection := "arn:aws:aoss:us-east-1:000000000000:collection/abc"
	_, err := client.StartMigration(ctx, &aos.StartMigrationInput{ApplicationId: aws.String("app1"), MigrationOptions: opts("arn:aws:es:us-east-1:000000000000:domain/d", "default")})
	isErr[*types.ValidationException](t, err)
	_, err = client.StartMigration(ctx, &aos.StartMigrationInput{ApplicationId: aws.String("noapp"), MigrationOptions: opts(collection, "SEARCH")})
	isErr[*types.ResourceNotFoundException](t, err)
	app := must(client.CreateApplication(ctx, &aos.CreateApplicationInput{Name: aws.String("mig")}))(t)
	m := must(client.StartMigration(ctx, &aos.StartMigrationInput{ApplicationId: app.Id, MigrationOptions: opts(collection, "SEARCH")}))(t)
	if got := must(client.GetMigration(ctx, &aos.GetMigrationInput{MigrationId: m.MigrationId}))(t); *got.ApplicationId != *app.Id {
		t.Fatalf("migration %+v", got)
	}
}
