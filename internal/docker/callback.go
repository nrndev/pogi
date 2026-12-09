package docker

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
)

// Callback returns the host:port at which a container on the pogi network calls pogi's
// listener on 127.0.0.1:port (a webhook, for one).
//
// Behind a VM, or nested, that is HostAddr. On a native Linux engine the container's
// 127.0.0.1 is itself and its bridge cannot reach pogi's loopback, so pogi opens one more
// listener, on the pogi network's gateway address only, and relays it to 127.0.0.1:port.
// It accepts only callers whose address is inside the pogi network, so containers on other
// networks and other machines (one that routes to the bridge through this host) are refused.
// Host networking is not used for such a container (it would touch the host's iptables and ports).
func (c *Client) Callback(ctx context.Context, port string) (string, error) {
	if h := c.HostAddr(); h != "127.0.0.1" {
		return net.JoinHostPort(h, port), nil
	}
	if err := c.ensureNetwork(ctx); err != nil {
		return "", err
	}
	var nw struct {
		IPAM struct {
			Config []struct{ Gateway, Subnet string }
		}
	}
	if err := c.do(ctx, "GET", "/networks/"+c.opt.Network, nil, &nw); err != nil {
		return "", err
	}
	for _, cfg := range nw.IPAM.Config {
		_, subnet, err := net.ParseCIDR(cfg.Subnet)
		if ip := net.ParseIP(cfg.Gateway); ip != nil && ip.To4() != nil && err == nil {
			return c.relay(cfg.Gateway, port, subnet)
		}
	}
	return "", errors.New("the " + c.opt.Network + " network has no IPv4 gateway address")
}

// relay listens on gateway (once per target port) and copies each connection from inside subnet
// to 127.0.0.1:port.
func (c *Client) relay(gateway, port string, subnet *net.IPNet) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	key := gateway + "/" + port
	if a, ok := c.relays[key]; ok {
		return a, nil
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(gateway, "0"))
	if err != nil {
		return "", err
	}
	go serveRelay(ln, net.JoinHostPort("127.0.0.1", port), subnet)
	if c.relays == nil {
		c.relays = map[string]string{}
	}
	c.relays[key] = ln.Addr().String()
	c.relayLns = append(c.relayLns, ln)
	return ln.Addr().String(), nil
}

// serveRelay copies every connection ln accepts from inside subnet to target, until ln is closed.
// A connection from anywhere else is closed at once.
func serveRelay(ln net.Listener, target string, subnet *net.IPNet) {
	for {
		in, err := ln.Accept()
		if err != nil {
			return
		}
		if a, ok := in.RemoteAddr().(*net.TCPAddr); !ok || !subnet.Contains(a.IP) {
			in.Close()
			continue
		}
		go func() {
			defer in.Close()
			out, err := net.Dial("tcp", target)
			if err != nil {
				return
			}
			defer out.Close()
			var wg sync.WaitGroup
			wg.Go(func() { io.Copy(out, in); out.(*net.TCPConn).CloseWrite() })
			io.Copy(in, out)
			in.(*net.TCPConn).CloseWrite()
			wg.Wait()
		}()
	}
}
