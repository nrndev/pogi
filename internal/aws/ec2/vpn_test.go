package ec2

import "testing"

func TestVpnLiveOfHidesDeleted(t *testing.T) {
	v := &vpnState{Customers: map[string]*CustomerGateway{
		"cgw-1": {State: "available"},
		"cgw-2": {State: "deleted"},
	}}
	if _, err := v.customer("cgw-1"); err != nil {
		t.Fatalf("live gateway: %v", err)
	}
	for _, id := range []string{"cgw-2", "cgw-3"} {
		if _, err := v.customer(id); err == nil {
			t.Fatalf("%s should be NotFound", id)
		}
	}
}
