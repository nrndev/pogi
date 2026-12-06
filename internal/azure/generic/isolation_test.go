package generic_test

import (
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/to"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/dns/armdns"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/resources/armresources"
	"github.com/nrndev/pogi"
	"github.com/nrndev/pogi/internal/azure/armtest"
)

// A resource made in subscription A is not in subscription B, and B may use the same name.
// armres keys every stored type by the subscription in the ID, so DNS stands for all of them.
func TestSubscriptionsAreApart(t *testing.T) {
	e := armtest.Start(t, pogi.Config{}, "azdns")
	const sub2 = "22222222-2222-2222-2222-222222222222"
	a := armtest.Must(armdns.NewZonesClient(sub, e.Cred, e.Opts))
	b := armtest.Must(armdns.NewZonesClient(sub2, e.Cred, e.Opts))
	armtest.Must(armtest.Must(armresources.NewResourceGroupsClient(sub2, e.Cred, e.Opts)).CreateOrUpdate(ctx, rg, armresources.ResourceGroup{Location: to.Ptr("eastus")}, nil))
	armtest.Must(a.CreateOrUpdate(ctx, rg, "example.test", armdns.Zone{Location: to.Ptr("global")}, nil))

	if _, err := b.Get(ctx, rg, "example.test", nil); err == nil {
		t.Error("subscription B reads A's zone")
	}
	pager := b.NewListByResourceGroupPager(rg, nil)
	for pager.More() {
		if page := armtest.Must(pager.NextPage(ctx)); len(page.Value) != 0 {
			t.Errorf("subscription B lists %d zones of A", len(page.Value))
		}
	}
	armtest.Must(b.CreateOrUpdate(ctx, rg, "example.test", armdns.Zone{Location: to.Ptr("global"), Tags: map[string]*string{"sub": to.Ptr("b")}}, nil))
	if z := armtest.Must(a.Get(ctx, rg, "example.test", nil)).Zone; len(z.Tags) != 0 {
		t.Errorf("B's create changed A's zone: %v", z.Tags)
	}
}
