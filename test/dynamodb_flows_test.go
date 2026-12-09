package test

import (
	"context"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	ddbtypes "github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
	"github.com/aws/aws-sdk-go-v2/service/kinesis"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/nrndev/pogi"
	"github.com/nrndev/pogi/internal/awstest"
)

// DynamoDB talks to the real Kinesis and S3 of pogi: item changes reach a Kinesis stream, and an export
// to S3 can be imported again as a new table.
func TestDynamoDBKinesisExportImport(t *testing.T) {
	ctx := context.Background()
	srv := pogi.Start(t, pogi.Config{Services: []string{"dynamodb", "kinesis", "s3"}})
	cfg := awstest.Config(t, srv.URL)
	db, ks, bk := dynamodb.NewFromConfig(cfg), kinesis.NewFromConfig(cfg), s3.NewFromConfig(cfg)
	key := func(id string) map[string]ddbtypes.AttributeValue {
		return map[string]ddbtypes.AttributeValue{"id": &ddbtypes.AttributeValueMemberS{Value: id}}
	}
	tbl, err := db.CreateTable(ctx, &dynamodb.CreateTableInput{TableName: aws.String("src"), BillingMode: ddbtypes.BillingModePayPerRequest,
		AttributeDefinitions: []ddbtypes.AttributeDefinition{{AttributeName: aws.String("id"), AttributeType: ddbtypes.ScalarAttributeTypeS}},
		KeySchema:            []ddbtypes.KeySchemaElement{{AttributeName: aws.String("id"), KeyType: ddbtypes.KeyTypeHash}}})
	if err != nil {
		t.Fatal(err)
	}
	arn := *tbl.TableDescription.TableArn

	// Kinesis destination: a put reaches the stream.
	if _, err := ks.CreateStream(ctx, &kinesis.CreateStreamInput{StreamName: aws.String("changes"), ShardCount: aws.Int32(1)}); err != nil {
		t.Fatal(err)
	}
	stream, err := ks.DescribeStreamSummary(ctx, &kinesis.DescribeStreamSummaryInput{StreamName: aws.String("changes")})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.EnableKinesisStreamingDestination(ctx, &dynamodb.EnableKinesisStreamingDestinationInput{TableName: aws.String("src"), StreamArn: stream.StreamDescriptionSummary.StreamARN}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.EnableKinesisStreamingDestination(ctx, &dynamodb.EnableKinesisStreamingDestinationInput{TableName: aws.String("src"), StreamArn: stream.StreamDescriptionSummary.StreamARN}); err == nil {
		t.Error("a second Enable on an active destination was accepted")
	}
	item := key("a")
	item["note"] = &ddbtypes.AttributeValueMemberS{Value: "hello"}
	if _, err := db.PutItem(ctx, &dynamodb.PutItemInput{TableName: aws.String("src"), Item: item}); err != nil {
		t.Fatal(err)
	}
	it, err := ks.GetShardIterator(ctx, &kinesis.GetShardIteratorInput{StreamName: aws.String("changes"), ShardId: aws.String("shardId-000000000000"), ShardIteratorType: "TRIM_HORIZON"})
	if err != nil {
		t.Fatal(err)
	}
	recs, err := ks.GetRecords(ctx, &kinesis.GetRecordsInput{ShardIterator: it.ShardIterator})
	if err != nil || len(recs.Records) != 1 || !strings.Contains(string(recs.Records[0].Data), `"eventName":"INSERT"`) || !strings.Contains(string(recs.Records[0].Data), "hello") {
		t.Fatalf("kinesis records = %v, %v", recs, err)
	}

	// Export needs point-in-time recovery, then writes to the bucket.
	if _, err := bk.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: aws.String("exports")}); err != nil {
		t.Fatal(err)
	}
	exp := &dynamodb.ExportTableToPointInTimeInput{TableArn: aws.String(arn), S3Bucket: aws.String("exports"), ClientToken: aws.String("tok-1")}
	if _, err := db.ExportTableToPointInTime(ctx, exp); err == nil || !strings.Contains(err.Error(), "Point in time recovery is not enabled") {
		t.Fatalf("export without PITR: %v", err)
	}
	if _, err := db.UpdateContinuousBackups(ctx, &dynamodb.UpdateContinuousBackupsInput{TableName: aws.String("src"),
		PointInTimeRecoverySpecification: &ddbtypes.PointInTimeRecoverySpecification{PointInTimeRecoveryEnabled: aws.Bool(true)}}); err != nil {
		t.Fatal(err)
	}
	out, err := db.ExportTableToPointInTime(ctx, exp)
	if err != nil || out.ExportDescription.ExportStatus != ddbtypes.ExportStatusInProgress {
		t.Fatalf("export = %v, %v", out, err)
	}
	other := *exp
	other.S3Prefix = aws.String("other")
	if _, err := db.ExportTableToPointInTime(ctx, &other); err == nil || !strings.Contains(err.Error(), "ExportConflictException") {
		t.Errorf("same token, other parameters: %v", err)
	}
	d, err := db.DescribeExport(ctx, &dynamodb.DescribeExportInput{ExportArn: out.ExportDescription.ExportArn})
	if err != nil || d.ExportDescription.ExportStatus != ddbtypes.ExportStatusCompleted || *d.ExportDescription.ItemCount != 1 {
		t.Fatalf("describe export = %v, %v", d, err)
	}
	manifest, err := bk.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String("exports"), Key: d.ExportDescription.ExportManifest})
	if err != nil {
		t.Fatalf("manifest: %v", err)
	}
	io.Copy(io.Discard, manifest.Body)
	manifest.Body.Close()
	data := strings.TrimSuffix(*d.ExportDescription.ExportManifest, "manifest-summary.json") + "data/"
	list, _ := bk.ListObjectsV2(ctx, &s3.ListObjectsV2Input{Bucket: aws.String("exports"), Prefix: aws.String(data)})
	if len(list.Contents) != 1 {
		t.Fatalf("data files under %s: %v", data, list.Contents)
	}

	// Import the export as a new table.
	imp, err := db.ImportTable(ctx, &dynamodb.ImportTableInput{InputFormat: ddbtypes.InputFormatDynamodbJson, InputCompressionType: ddbtypes.InputCompressionTypeGzip,
		S3BucketSource: &ddbtypes.S3BucketSource{S3Bucket: aws.String("exports"), S3KeyPrefix: aws.String(data)},
		TableCreationParameters: &ddbtypes.TableCreationParameters{TableName: aws.String("copy"), BillingMode: ddbtypes.BillingModePayPerRequest,
			AttributeDefinitions: []ddbtypes.AttributeDefinition{{AttributeName: aws.String("id"), AttributeType: ddbtypes.ScalarAttributeTypeS}},
			KeySchema:            []ddbtypes.KeySchemaElement{{AttributeName: aws.String("id"), KeyType: ddbtypes.KeyTypeHash}}}})
	if err != nil {
		t.Fatal(err)
	}
	di, err := db.DescribeImport(ctx, &dynamodb.DescribeImportInput{ImportArn: imp.ImportTableDescription.ImportArn})
	if err != nil || di.ImportTableDescription.ImportStatus != ddbtypes.ImportStatusCompleted || di.ImportTableDescription.ImportedItemCount != 1 {
		t.Fatalf("describe import = %v, %v", di, err)
	}
	got, err := db.GetItem(ctx, &dynamodb.GetItemInput{TableName: aws.String("copy"), Key: key("a")})
	if err != nil || got.Item["note"] == nil {
		t.Fatalf("imported item = %v, %v", got, err)
	}

	// An export to a bucket that is not there fails, as AWS reports it.
	missing := &dynamodb.ExportTableToPointInTimeInput{TableArn: aws.String(arn), S3Bucket: aws.String("no-such-bucket"), ClientToken: aws.String("tok-2")}
	m, err := db.ExportTableToPointInTime(ctx, missing)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(10 * time.Millisecond)
	dm, _ := db.DescribeExport(ctx, &dynamodb.DescribeExportInput{ExportArn: m.ExportDescription.ExportArn})
	if dm.ExportDescription.ExportStatus != ddbtypes.ExportStatusFailed || aws.ToString(dm.ExportDescription.FailureCode) != "S3NoSuchBucket" {
		t.Errorf("export to a missing bucket = %v", dm.ExportDescription)
	}
}
