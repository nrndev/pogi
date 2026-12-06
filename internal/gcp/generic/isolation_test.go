package generic_test

import (
	"testing"

	cm "google.golang.org/api/certificatemanager/v1"
	"google.golang.org/api/dns/v1"
	"google.golang.org/api/file/v1"
)

// A resource made in project A is not in project B's list, and B can use the same name.
// The engine keys every API by the project in the URL, so these three stand for all of them.
func TestProjectsAreApart(t *testing.T) {
	srv := start(t)
	d := must(dns.NewService(ctx, opts(srv, "/")...))
	must(d.ManagedZones.Create("proj-a", &dns.ManagedZone{Name: "zone", DnsName: "a.example."}).Do())
	if l := must(d.ManagedZones.List("proj-b").Do()); len(l.ManagedZones) != 0 {
		t.Errorf("dns: project B lists %d zones of A", len(l.ManagedZones))
	}
	_, err := d.ManagedZones.Get("proj-b", "zone").Do()
	wantCode(t, err, 404, "zone")
	must(d.ManagedZones.Create("proj-b", &dns.ManagedZone{Name: "zone", DnsName: "b.example."}).Do()) // the same name is free in B
	if l := must(d.ManagedZones.List("proj-a").Do()); len(l.ManagedZones) != 1 || l.ManagedZones[0].DnsName != "a.example." {
		t.Errorf("dns: project A lists %+v", l.ManagedZones)
	}

	c := must(cm.NewService(ctx, opts(srv, "/certificatemanager/")...))
	must(c.Projects.Locations.CertificateMaps.Create("projects/proj-a/locations/global", &cm.CertificateMap{}).CertificateMapId("map1").Do())
	if l := must(c.Projects.Locations.CertificateMaps.List("projects/proj-b/locations/global").Do()); len(l.CertificateMaps) != 0 {
		t.Errorf("certificatemanager: project B lists %d maps of A", len(l.CertificateMaps))
	}

	f := must(file.NewService(ctx, opts(srv, "/file/")...))
	in := &file.Instance{Tier: "BASIC_HDD", FileShares: []*file.FileShareConfig{{Name: "share", CapacityGb: 1024}},
		Networks: []*file.NetworkConfig{{Network: "default", Modes: []string{"MODE_IPV4"}}}}
	must(f.Projects.Locations.Instances.Create("projects/proj-a/locations/us-central1-a", in).InstanceId("fs1").Do())
	if l := must(f.Projects.Locations.Instances.List("projects/proj-b/locations/us-central1-a").Do()); len(l.Instances) != 0 {
		t.Errorf("file: project B lists %d instances of A", len(l.Instances))
	}
}
