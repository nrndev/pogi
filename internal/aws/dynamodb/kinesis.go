package dynamodb

import (
	"encoding/json"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// Kinesis streaming destinations: every item change of the table is also put on the Kinesis data stream.

// kinesisDest is one destination of a table. Status is what Describe shows: ACTIVE or DISABLED.
type kinesisDest struct {
	StreamArn string `json:"streamArn"`
	Status    string `json:"status"`
	Precision string `json:"precision"`
}

const invalidState = "Table is not in a valid state to enable Kinesis Streaming Destination: "

// kinesisTable finds the table of a Kinesis destination call. Unlike the data calls it takes only a table
// ARN of this region, and says what is wrong with a bad one.
func (s *Service) kinesisTable(c *core.Ctx, name string) (*Table, error) {
	if name == "" {
		return nil, errVal("The parameter 'TableName' is required but was not present in the request")
	}
	if strings.HasPrefix(name, "arn:") {
		_, region, _, res, _ := core.ParseARN(name)
		switch {
		case !strings.HasPrefix(res, "table/"):
			return nil, errVal("1 validation error detected: Invalid resource type in '%s'", name)
		case region != c.Region:
			return nil, errVal("1 validation error detected: Invalid AWS region in '%s'", name)
		}
	}
	return s.table(c, name)
}

func (t *Table) dest(arn string) *kinesisDest {
	for i := range t.Kinesis {
		if t.Kinesis[i].StreamArn == arn {
			return &t.Kinesis[i]
		}
	}
	return nil
}

func (s *Service) describeKinesis(c *core.Ctx, in *tableInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, err := s.kinesisTable(c, in.TableName)
	if err != nil {
		return nil, err
	}
	ds := []map[string]any{}
	for _, d := range t.Kinesis {
		ds = append(ds, map[string]any{"StreamArn": d.StreamArn, "DestinationStatus": d.Status, "ApproximateCreationDateTimePrecision": d.Precision})
	}
	return map[string]any{"TableName": t.Name, "KinesisDataStreamDestinations": ds}, nil
}

type kinesisConfig struct{ ApproximateCreationDateTimePrecision string }

func (s *Service) enableKinesis(c *core.Ctx, in *struct {
	TableName, StreamArn                string
	EnableKinesisStreamingConfiguration *kinesisConfig
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, err := s.kinesisTable(c, in.TableName)
	if err != nil {
		return nil, err
	}
	prec := "MILLISECOND"
	if cf := in.EnableKinesisStreamingConfiguration; cf != nil && cf.ApproximateCreationDateTimePrecision != "" {
		prec = cf.ApproximateCreationDateTimePrecision
	}
	switch d := t.dest(in.StreamArn); {
	case d != nil && d.Status == "ACTIVE":
		return nil, errVal(invalidState + "EnableKinesisStreamingDestination must be DISABLED or ENABLE_FAILED to perform ENABLE operation.")
	case d != nil:
		d.Status, d.Precision = "ACTIVE", prec
	default:
		t.Kinesis = append(t.Kinesis, kinesisDest{in.StreamArn, "ACTIVE", prec})
	}
	s.journalTable(t)
	return map[string]any{"TableName": t.Name, "StreamArn": in.StreamArn, "DestinationStatus": "ENABLING",
		"EnableKinesisStreamingConfiguration": map[string]any{"ApproximateCreationDateTimePrecision": prec}}, nil
}

func (s *Service) disableKinesis(c *core.Ctx, in *struct{ TableName, StreamArn string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, err := s.kinesisTable(c, in.TableName)
	if err != nil {
		return nil, err
	}
	d := t.dest(in.StreamArn)
	if d == nil || d.Status != "ACTIVE" {
		return nil, errVal(invalidState + "KinesisStreamingDestination must be ACTIVE to perform DISABLE operation.")
	}
	d.Status = "DISABLED"
	s.journalTable(t)
	return map[string]any{"TableName": t.Name, "StreamArn": in.StreamArn, "DestinationStatus": "DISABLING"}, nil
}

func (s *Service) updateKinesis(c *core.Ctx, in *struct {
	TableName, StreamArn                string
	UpdateKinesisStreamingConfiguration kinesisConfig
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, err := s.kinesisTable(c, in.TableName)
	if err != nil {
		return nil, err
	}
	prec := in.UpdateKinesisStreamingConfiguration.ApproximateCreationDateTimePrecision
	d := t.dest(in.StreamArn)
	switch {
	case d == nil || d.Status != "ACTIVE":
		return nil, errVal(invalidState+"No streaming destination with streamArn: %s found for table with tableName: %s", in.StreamArn, t.Name)
	case prec == d.Precision:
		return nil, errVal("Invalid Request: Precision is already set to the desired value of %s for tableId: %s, kdsArn: %s", prec, t.ID, in.StreamArn)
	}
	d.Precision = prec
	s.journalTable(t)
	return map[string]any{"TableName": t.Name, "StreamArn": in.StreamArn, "DestinationStatus": "UPDATING",
		"UpdateKinesisStreamingConfiguration": map[string]any{"ApproximateCreationDateTimePrecision": prec}}, nil
}

// toKinesis puts one item change on every active destination of the table; lock held. A stream that
// is gone or full loses the record, as a destination in the ENABLE_FAILED state would.
func (s *Service) toKinesis(t *Table, old, new Item) {
	var src Item
	name := "MODIFY"
	switch {
	case old == nil:
		name, src = "INSERT", new
	case new == nil:
		name, src = "REMOVE", old
	default:
		src = new
	}
	if s.hub == nil {
		return
	}
	keys := pick(src, keyNames(t.Keys)...)
	id := core.NewID()
	for _, d := range t.Kinesis {
		if d.Status != "ACTIVE" {
			continue
		}
		at := time.Now().UnixMilli()
		if d.Precision == "MICROSECOND" {
			at = time.Now().UnixMicro()
		}
		dy := map[string]any{"ApproximateCreationDateTime": at, "Keys": keys, "SizeBytes": itemSize(keys) + itemSize(new) + itemSize(old)}
		if new != nil {
			dy["NewImage"] = new
		}
		if old != nil {
			dy["OldImage"] = old
		}
		body, _ := json.Marshal(map[string]any{"awsRegion": t.Region, "eventID": id, "eventName": name, "userIdentity": nil,
			"recordFormat": "application/json", "tableName": t.Name, "dynamodb": dy, "eventSource": "aws:dynamodb"})
		s.hub.Deliver(d.StreamArn, &core.Message{Body: string(body), GroupID: t.key(src), From: t.arn()})
	}
}
