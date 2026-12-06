package cosmos_test

import (
	"testing"

	"github.com/nrndev/pogi"
	"github.com/nrndev/pogi/internal/azure/arm"
	"github.com/nrndev/pogi/internal/azure/armtest"
	"github.com/nrndev/pogi/internal/core"
)

// A resource put through the resource manager is a row of the console's table and can be inspected.
func TestConsoleListsARMResource(t *testing.T) {
	e := armtest.Start(t, pogi.Config{}, "cosmos")
	h := e.Srv.Hub
	id, _ := arm.ParseID("/subscriptions/" + core.AzureSubscription + "/resourceGroups/rg1/providers/Microsoft.DocumentDB/databaseAccounts/acct1")
	body := map[string]any{"location": "eastus", "properties": map[string]any{}}
	if _, err := arm.Lookup(h, "Microsoft.DocumentDB/databaseAccounts").Put(&core.Ctx{Hub: h, Internal: true}, id, body); err != nil {
		t.Fatal(err)
	}
	b := h.Service("cosmos").(core.Browsable)
	var rows [][]string
	var cols []string
	for _, tb := range b.Resources() {
		if tb.Name == "Accounts" {
			rows, cols = tb.Rows, tb.Columns
		}
	}
	if len(rows) != 1 || rows[0][0] != "acct1" || cols[1] != "Resource group" || cols[2] != "Location" || rows[0][1] != "rg1" || rows[0][2] != "eastus" {
		t.Fatalf("columns %v rows %v", cols, rows)
	}
	if h.Service("cosmos").(core.Inspectable).Inspect("Accounts", "acct1") == nil || h.Service("cosmos").(core.Inspectable).Inspect("Accounts", "nope") != nil {
		t.Fatal("inspect finds the resource and only it")
	}
}

// A database made through one database account is neither seen by another account nor lets it take the name.
func TestDatabasesPerAccount(t *testing.T) {
	e := armtest.Start(t, pogi.Config{}, "cosmos")
	h := e.Srv.Hub
	c := &core.Ctx{Hub: h, Internal: true}
	id := func(acct, rest string) arm.ID {
		i, ok := arm.ParseID("/subscriptions/" + core.AzureSubscription + "/resourceGroups/rg1/providers/Microsoft.DocumentDB/databaseAccounts/" + acct + rest)
		if !ok {
			t.Fatal("bad id")
		}
		return i
	}
	dbs := arm.Lookup(h, "Microsoft.DocumentDB/databaseAccounts/sqlDatabases")
	for _, a := range []string{"a1", "a2"} {
		if _, err := arm.Lookup(h, "Microsoft.DocumentDB/databaseAccounts").Put(c, id(a, ""), map[string]any{"location": "eastus", "properties": map[string]any{}}); err != nil {
			t.Fatal(err)
		}
	}
	db := map[string]any{"properties": map[string]any{"resource": map[string]any{"id": "orders"}}}
	if _, err := dbs.Put(c, id("a1", "/sqlDatabases/orders"), db); err != nil {
		t.Fatal(err)
	}
	if got, _ := dbs.List(c, id("a2", "")); len(got) != 0 {
		t.Errorf("a2 lists %d databases of a1", len(got))
	}
	if _, err := dbs.Get(c, id("a2", "/sqlDatabases/orders")); err == nil {
		t.Error("a2 reads a1's database")
	}
	if _, err := dbs.Put(c, id("a2", "/sqlDatabases/orders"), db); err == nil {
		t.Error("a2 took a1's database name")
	}
	if got, _ := dbs.List(c, id("a1", "")); len(got) != 1 {
		t.Errorf("a1 lists %d databases, want 1", len(got))
	}
}
