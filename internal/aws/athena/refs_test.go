package athena_test

import (
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/glue"
	gluetypes "github.com/aws/aws-sdk-go-v2/service/glue/types"
)

// A query that names a missing schema or table fails as Trino words it, before the engine (and Docker) is needed.
func TestMissingReferencesFailBeforeTheEngine(t *testing.T) {
	e := setup(t, false)
	must(e.g.CreateDatabase(ctx, &glue.CreateDatabaseInput{DatabaseInput: &gluetypes.DatabaseInput{Name: aws.String("shop")}}))
	for _, c := range []struct{ db, sql, want string }{
		{"", "SELECT * FROM nodb.t", "SCHEMA_NOT_FOUND: line 1:15: Schema 'nodb' does not exist"},
		{"nodb", `SELECT count(*) FROM "t"`, "SCHEMA_NOT_FOUND: line 1:22: Schema 'nodb' does not exist"},
		{"", "SELECT * FROM shop.nope", "TABLE_NOT_FOUND: line 1:15: Table 'awsdatacatalog.shop.nope' does not exist"},
		{"shop", "WITH x AS (SELECT 1 a) SELECT extract(year FROM current_date), a FROM x JOIN shop.nope n ON true", "TABLE_NOT_FOUND: line 1:78: Table 'awsdatacatalog.shop.nope' does not exist"},
	} {
		if got := e.failed(t, c.db, c.sql); got != c.want {
			t.Errorf("%s: %q, want %q", c.sql, got, c.want)
		}
	}
}
