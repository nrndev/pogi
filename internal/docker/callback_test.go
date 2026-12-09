package docker

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The relay carries an HTTP call from its own address to pogi's loopback listener, and Close ends it.
func TestRelayCarriesCalls(t *testing.T) {
	pogi := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "hello "+r.URL.Path) }))
	defer pogi.Close()
	_, port, _ := net.SplitHostPort(pogi.Listener.Addr().String())
	c := New(Options{})
	_, loop, _ := net.ParseCIDR("127.0.0.0/8")
	addr, err := c.relay("127.0.0.1", port, loop) // a stand-in for the bridge gateway and its subnet
	if err != nil {
		t.Fatal(err)
	}
	if again, _ := c.relay("127.0.0.1", port, loop); again != addr {
		t.Fatalf("second relay for the same port got %s, want %s", again, addr)
	}
	resp, err := http.Get("http://" + addr + "/authn")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(b) != "hello /authn" {
		t.Fatalf("got %q", b)
	}
	c.Close()
	if conn, err := net.Dial("tcp", addr); err == nil {
		conn.Close()
		t.Fatal("relay still listens after Close")
	}
}

// A caller from outside the pogi network's subnet is refused: its connection closes with no answer.
func TestRelayRefusesOutsiders(t *testing.T) {
	pogi := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "hello") }))
	defer pogi.Close()
	_, port, _ := net.SplitHostPort(pogi.Listener.Addr().String())
	c := New(Options{})
	defer c.Close()
	_, other, _ := net.ParseCIDR("10.0.0.0/8") // this test calls from 127.0.0.1, outside it
	addr, err := c.relay("127.0.0.1", port, other)
	if err != nil {
		t.Fatal(err)
	}
	if resp, err := http.Get("http://" + addr + "/"); err == nil {
		resp.Body.Close()
		t.Fatal("a caller from outside the subnet got an answer")
	}
}

// Behind a VM (not native Linux, or nested) Callback is the engine's host address; on a
// network without an IPv4 gateway it fails with a clear error.
func TestCallbackAddressAndNoGateway(t *testing.T) {
	srv, c := failEngine(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/networks/") { // the path carries the API version: /v1.54/networks/…
			io.WriteString(w, `{"IPAM":{"Config":[{"Subnet":"fd00::/64","Gateway":"fd00::1"}]}}`)
		}
	})
	_ = srv
	got, err := c.Callback(context.Background(), "7644")
	if c.HostAddr() != "127.0.0.1" { // this machine is not native Linux
		if err != nil || got != "host.docker.internal:7644" {
			t.Fatalf("got %q, %v", got, err)
		}
		return
	}
	if err == nil || !strings.Contains(err.Error(), "no IPv4 gateway") {
		t.Fatalf("got %q, %v", got, err)
	}
}
