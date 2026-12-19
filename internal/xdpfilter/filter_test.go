//go:build linux

package xdpfilter

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"os"
	"testing"

	"github.com/cilium/ebpf"
)

const (
	xdpDrop = 1
	xdpPass = 2
)

// loadForTest loads the filter, or skips the test when this environment
// cannot load BPF programs (no root, no CAP_BPF, or BPF disabled).
func loadForTest(t *testing.T) *Filter {
	t.Helper()
	f, err := Load()
	if err != nil {
		if errors.Is(err, os.ErrPermission) || errors.Is(err, ebpf.ErrNotSupported) {
			t.Skipf("cannot load BPF here (run as root to test): %v", err)
		}
		t.Fatalf("Load: %v", err)
	}
	t.Cleanup(func() { f.Close() })
	return f
}

type frame struct {
	vlans []uint16 // outer first; each is a TPID
	src   netip.Addr
	proto uint16 // used when src is invalid (non-IP frames)
	trunc int    // bytes to cut from the end
}

func (fr frame) bytes() []byte {
	b := make([]byte, 12) // dst and src MAC, zero
	ethType := func(v uint16) { b = binary.BigEndian.AppendUint16(b, v) }
	for _, tpid := range fr.vlans {
		ethType(tpid)
		b = binary.BigEndian.AppendUint16(b, 100) // VLAN id
	}
	switch {
	case fr.src.Is4():
		ethType(0x0800)
		ip := make([]byte, 20)
		ip[0] = 0x45
		binary.BigEndian.PutUint16(ip[2:], 20)
		ip[8] = 64
		ip[9] = 17
		s := fr.src.As4()
		copy(ip[12:16], s[:])
		copy(ip[16:20], []byte{192, 0, 2, 1})
		b = append(b, ip...)
	case fr.src.Is6():
		ethType(0x86dd)
		ip := make([]byte, 40)
		ip[0] = 0x60
		ip[6] = 17
		ip[7] = 64
		s := fr.src.As16()
		copy(ip[8:24], s[:])
		ip[39] = 1
		b = append(b, ip...)
	default:
		ethType(fr.proto)
		b = append(b, make([]byte, 28)...)
	}
	b = append(b, make([]byte, 18)...) // payload
	if fr.trunc > 0 {
		b = b[:len(b)-fr.trunc]
	}
	return b
}

func run(t *testing.T, f *Filter, fr frame) uint32 {
	t.Helper()
	ret, err := f.Program().Run(&ebpf.RunOptions{Data: fr.bytes()})
	if err != nil {
		if errors.Is(err, os.ErrPermission) || errors.Is(err, ebpf.ErrNotSupported) {
			t.Skipf("BPF_PROG_TEST_RUN not available here: %v", err)
		}
		t.Fatalf("Run: %v", err)
	}
	return ret
}

func ip(s string) netip.Addr    { return netip.MustParseAddr(s) }
func pfx(s string) netip.Prefix { return netip.MustParsePrefix(s) }
func deny(s string) Entry       { return Entry{Prefix: pfx(s), Drop: true} }
func allow(s string) Entry      { return Entry{Prefix: pfx(s)} }
func verdictName(v uint32) string {
	switch v {
	case xdpDrop:
		return "DROP"
	case xdpPass:
		return "PASS"
	}
	return "other"
}

func TestNoRulesetPassesEverything(t *testing.T) {
	f := loadForTest(t)
	if got := run(t, f, frame{src: ip("203.0.113.9")}); got != xdpPass {
		t.Fatalf("got %s, want PASS", verdictName(got))
	}
	c, err := f.Counters()
	if err != nil {
		t.Fatal(err)
	}
	if c[PassNoRule] != 1 {
		t.Fatalf("pass_no_rule = %d, want 1", c[PassNoRule])
	}
}

func TestVerdicts(t *testing.T) {
	denylist := Ruleset{Entries: []Entry{
		deny("192.0.2.0/24"),
		allow("192.0.2.10/32"), // longer prefix wins
		deny("2001:db8:bad::/48"),
	}}
	allowlist := Ruleset{DefaultDrop: true, Entries: []Entry{
		allow("198.51.100.0/24"),
		allow("2001:db8::/32"),
		deny("2001:db8:dead::/48"),
	}}
	tests := []struct {
		name    string
		rs      Ruleset
		fr      frame
		want    uint32
		counter Counter
	}{
		{"deny v4", denylist, frame{src: ip("192.0.2.7")}, xdpDrop, DropDenyRule},
		{"allow exception v4", denylist, frame{src: ip("192.0.2.10")}, xdpPass, PassAllowRule},
		{"default pass v4", denylist, frame{src: ip("198.51.100.1")}, xdpPass, PassDefault},
		{"deny v6", denylist, frame{src: ip("2001:db8:bad::1")}, xdpDrop, DropDenyRule},
		{"default pass v6", denylist, frame{src: ip("2001:db8::1")}, xdpPass, PassDefault},
		{"vlan deny", denylist, frame{vlans: []uint16{0x8100}, src: ip("192.0.2.7")}, xdpDrop, DropDenyRule},
		{"qinq deny", denylist, frame{vlans: []uint16{0x88a8, 0x8100}, src: ip("2001:db8:bad::2")}, xdpDrop, DropDenyRule},
		{"arp passes", denylist, frame{proto: 0x0806}, xdpPass, PassNonIP},
		{"truncated v4 passes", denylist, frame{src: ip("192.0.2.7"), trunc: 30}, xdpPass, PassMalformed},
		{"allowlist v4 allowed", allowlist, frame{src: ip("198.51.100.20")}, xdpPass, PassAllowRule},
		{"allowlist v4 default drop", allowlist, frame{src: ip("203.0.113.1")}, xdpDrop, DropDefault},
		{"allowlist v6 allowed", allowlist, frame{src: ip("2001:db8:1::1")}, xdpPass, PassAllowRule},
		{"allowlist v6 deny inside allow", allowlist, frame{src: ip("2001:db8:dead::1")}, xdpDrop, DropDenyRule},
		{"allowlist v6 default drop", allowlist, frame{src: ip("2001:db9::1")}, xdpDrop, DropDefault},
		{"allowlist arp passes", allowlist, frame{proto: 0x0806}, xdpPass, PassNonIP},
		{"allowlist vlan allowed", allowlist, frame{vlans: []uint16{0x8100}, src: ip("198.51.100.20")}, xdpPass, PassAllowRule},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := loadForTest(t)
			if err := f.Apply(tc.rs); err != nil {
				t.Fatalf("Apply: %v", err)
			}
			if got := run(t, f, tc.fr); got != tc.want {
				t.Fatalf("got %s, want %s", verdictName(got), verdictName(tc.want))
			}
			c, err := f.Counters()
			if err != nil {
				t.Fatal(err)
			}
			for i, v := range c {
				want := uint64(0)
				if Counter(i) == tc.counter {
					want = 1
				}
				if v != want {
					t.Errorf("%v = %d, want %d", Counter(i), v, want)
				}
			}
		})
	}
}

func TestExplicitDefaultOverridesMode(t *testing.T) {
	f := loadForTest(t)
	// Allowlist mode, but all IPv4 explicitly allowed: only IPv6 is limited.
	if err := f.Apply(Ruleset{DefaultDrop: true, Entries: []Entry{allow("0.0.0.0/0")}}); err != nil {
		t.Fatal(err)
	}
	if got := run(t, f, frame{src: ip("203.0.113.1")}); got != xdpPass {
		t.Fatalf("v4: got %s, want PASS", verdictName(got))
	}
	if got := run(t, f, frame{src: ip("2001:db8::1")}); got != xdpDrop {
		t.Fatalf("v6: got %s, want DROP", verdictName(got))
	}
}

func TestReloadReplacesRules(t *testing.T) {
	f := loadForTest(t)
	src := frame{src: ip("192.0.2.7")}
	if err := f.Apply(Ruleset{Entries: []Entry{deny("192.0.2.0/24")}}); err != nil {
		t.Fatal(err)
	}
	if got := run(t, f, src); got != xdpDrop {
		t.Fatalf("before reload: got %s, want DROP", verdictName(got))
	}
	if err := f.Apply(Ruleset{Entries: []Entry{deny("203.0.113.0/24")}}); err != nil {
		t.Fatal(err)
	}
	if got := run(t, f, src); got != xdpPass {
		t.Fatalf("after reload: got %s, want PASS", verdictName(got))
	}
	// A bad ruleset is refused and the current rules stay.
	if err := f.Apply(Ruleset{Entries: []Entry{deny("192.0.2.1/24")}}); err == nil {
		t.Fatal("Apply accepted a prefix with host bits set")
	}
	if got := run(t, f, frame{src: ip("203.0.113.5")}); got != xdpDrop {
		t.Fatalf("after refused reload: got %s, want DROP", verdictName(got))
	}
}

func TestRulesetEntries(t *testing.T) {
	// Pure Go; needs no privileges.
	tests := []struct {
		name    string
		rs      Ruleset
		wantErr bool
		wantLen int
	}{
		{"defaults only", Ruleset{}, false, 2},
		{"one rule", Ruleset{Entries: []Entry{deny("192.0.2.0/24")}}, false, 3},
		{"explicit default replaces built-in", Ruleset{Entries: []Entry{deny("::/0")}}, false, 2},
		{"host bits", Ruleset{Entries: []Entry{deny("192.0.2.1/24")}}, true, 0},
		{"mapped v6", Ruleset{Entries: []Entry{deny("::ffff:192.0.2.0/120")}}, true, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.rs.entries()
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tc.wantErr)
			}
			if err == nil && len(got) != tc.wantLen {
				t.Fatalf("len = %d, want %d", len(got), tc.wantLen)
			}
		})
	}
	k := keyFor(pfx("192.0.2.0/24"))
	if k.Prefixlen != 120 || k.Addr[10] != 0xff || k.Addr[11] != 0xff || k.Addr[12] != 192 {
		t.Fatalf("IPv4 key = %+v, want ::ffff:192.0.2.0/120", k)
	}
}
