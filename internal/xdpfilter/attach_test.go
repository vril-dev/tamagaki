//go:build linux

package xdpfilter

import (
	"net"
	"testing"
	"time"
)

// TestAttachLoopback attaches the filter to the loopback interface and sends
// real UDP packets through it. Only the source address 127.0.0.2 is denied, so
// other loopback traffic on the machine is not affected.
func TestAttachLoopback(t *testing.T) {
	f := loadForTest(t)
	if err := f.Apply(Ruleset{Entries: []Entry{deny("127.0.0.2/32")}}); err != nil {
		t.Fatal(err)
	}
	mode, err := f.Attach("lo", AttachAuto)
	if err != nil {
		t.Skipf("cannot attach XDP to lo here: %v", err)
	}
	t.Logf("attached to lo in %v mode", mode)

	ln, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	send := func(src net.IP, msg string) {
		t.Helper()
		c, err := net.DialUDP("udp4", &net.UDPAddr{IP: src}, ln.LocalAddr().(*net.UDPAddr))
		if err != nil {
			t.Fatalf("dial from %v: %v", src, err)
		}
		defer c.Close()
		if _, err := c.Write([]byte(msg)); err != nil {
			t.Fatalf("send from %v: %v", src, err)
		}
	}
	send(net.IPv4(127, 0, 0, 2), "denied")
	send(net.IPv4(127, 0, 0, 3), "allowed")

	buf := make([]byte, 64)
	ln.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err := ln.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("no packet arrived: %v", err)
	}
	if got := string(buf[:n]); got != "allowed" {
		t.Fatalf("first packet = %q, want %q (the denied one got through)", got, "allowed")
	}

	c, err := f.Counters()
	if err != nil {
		t.Fatal(err)
	}
	if c[DropDenyRule] < 1 {
		t.Fatalf("drop_deny_rule = %d, want at least 1", c[DropDenyRule])
	}

	if err := f.Detach("lo"); err != nil {
		t.Fatalf("Detach: %v", err)
	}
	send(net.IPv4(127, 0, 0, 2), "after detach")
	ln.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err = ln.ReadFromUDP(buf)
	if err != nil || string(buf[:n]) != "after detach" {
		t.Fatalf("after Detach: got %q, %v; want the packet to arrive", buf[:n], err)
	}
}
