//go:build linux

package xdpfilter

import (
	"errors"
	"net"
	"os"
	"os/exec"
	"slices"
	"testing"
	"time"
)

// These tests attach the filter to the loopback interface and send real UDP
// packets through it. Only the sources 127.0.0.2 and 127.0.0.3 are ever
// denied, so other loopback traffic on the machine is not affected.

type udpProbe struct {
	t  *testing.T
	ln *net.UDPConn
}

func newProbe(t *testing.T) *udpProbe {
	t.Helper()
	ln, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return &udpProbe{t: t, ln: ln}
}

// arrives sends one datagram from src and reports whether it was delivered.
func (p *udpProbe) arrives(src net.IP) bool {
	p.t.Helper()
	c, err := net.DialUDP("udp4", &net.UDPAddr{IP: src}, p.ln.LocalAddr().(*net.UDPAddr))
	if err != nil {
		p.t.Fatalf("dial from %v: %v", src, err)
	}
	defer c.Close()
	msg := src.String() + time.Now().String()
	if _, err := c.Write([]byte(msg)); err != nil {
		p.t.Fatalf("send from %v: %v", src, err)
	}
	buf := make([]byte, 128)
	deadline := time.Now().Add(500 * time.Millisecond)
	for {
		p.ln.SetReadDeadline(deadline)
		n, _, err := p.ln.ReadFromUDP(buf)
		if err != nil {
			return false
		}
		if string(buf[:n]) == msg {
			return true
		}
	}
}

var (
	src2 = net.IPv4(127, 0, 0, 2)
	src3 = net.IPv4(127, 0, 0, 3)
)

func attachLo(t *testing.T, f *Filter) AttachMode {
	t.Helper()
	mode, err := f.Attach("lo", AttachAuto)
	if err != nil {
		t.Skipf("cannot attach XDP to lo here: %v", err)
	}
	return mode
}

func TestAttachLoopback(t *testing.T) {
	f := loadForTest(t)
	if err := f.Apply(Ruleset{Entries: []Entry{deny("127.0.0.2/32")}}); err != nil {
		t.Fatal(err)
	}
	t.Logf("attached to lo in %v mode", attachLo(t, f))
	p := newProbe(t)

	if p.arrives(src2) {
		t.Fatal("packet from the denied source arrived")
	}
	if !p.arrives(src3) {
		t.Fatal("packet from another source was dropped")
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
	if !p.arrives(src2) {
		t.Fatal("after Detach the packet still did not arrive")
	}
}

// pinDirForTest returns a fresh directory on the BPF filesystem, or skips.
func pinDirForTest(t *testing.T) string {
	t.Helper()
	if err := preparePinDir("/sys/fs/bpf"); err != nil {
		t.Skipf("no BPF filesystem here: %v", err)
	}
	dir, err := os.MkdirTemp("/sys/fs/bpf", "tamagaki-test-")
	if err != nil {
		t.Skipf("cannot create a pin directory: %v", err)
	}
	t.Cleanup(func() { Remove(dir) })
	return dir
}

func openPinned(t *testing.T, dir string) *Filter {
	t.Helper()
	f, err := Open(Options{PinDir: dir})
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			t.Skipf("cannot load BPF here: %v", err)
		}
		t.Fatalf("Open: %v", err)
	}
	return f
}

// TestPinnedSurvivesExit checks that a pinned filter keeps filtering after
// its process lets go, that the next process takes it over without a gap,
// and that Remove takes it away.
func TestPinnedSurvivesExit(t *testing.T) {
	dir := pinDirForTest(t)
	p := newProbe(t)

	// First "process": install rules, attach, let go without detaching.
	f1 := openPinned(t, dir)
	if err := f1.Apply(Ruleset{Entries: []Entry{deny("127.0.0.2/32")}}); err != nil {
		t.Fatal(err)
	}
	if mode := attachLo(t, f1); mode == AttachPinned {
		t.Fatal("first attach reported a pinned attachment")
	}
	if err := f1.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if p.arrives(src2) {
		t.Fatal("after Close the filter was gone: denied packet arrived")
	}

	// Second "process": reuses the pinned maps (rules and counters).
	f2 := openPinned(t, dir)
	if p.arrives(src2) {
		t.Fatal("after reopening, the pinned rules were not in force")
	}
	c, err := f2.Counters()
	if err != nil {
		t.Fatal(err)
	}
	if c[DropDenyRule] < 2 {
		t.Fatalf("pinned counters: drop_deny_rule = %d, want at least 2", c[DropDenyRule])
	}
	if mode := attachLo(t, f2); mode != AttachPinned {
		t.Fatalf("second attach mode = %v, want the pinned attachment", mode)
	}
	if err := f2.Apply(Ruleset{Entries: []Entry{deny("127.0.0.3/32")}}); err != nil {
		t.Fatal(err)
	}
	if !p.arrives(src2) || p.arrives(src3) {
		t.Fatal("new rules not in force after takeover")
	}
	if err := f2.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Explicit removal.
	done, err := Remove(dir)
	if err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if !slices.Equal(done, []string{"lo"}) {
		t.Fatalf("Remove detached %v, want [lo]", done)
	}
	if !p.arrives(src3) {
		t.Fatal("after Remove the packet still did not arrive")
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("pin directory still exists: %v", err)
	}
}

func TestDetachOthers(t *testing.T) {
	dir := pinDirForTest(t)
	p := newProbe(t)
	f := openPinned(t, dir)
	if err := f.Apply(Ruleset{Entries: []Entry{deny("127.0.0.2/32")}}); err != nil {
		t.Fatal(err)
	}
	attachLo(t, f)
	f.Close()

	// A later process that is configured for other interfaces only.
	g := openPinned(t, dir)
	defer g.Close()
	done, err := g.DetachOthers([]string{"eth0"})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(done, []string{"lo"}) {
		t.Fatalf("DetachOthers = %v, want [lo]", done)
	}
	if !p.arrives(src2) {
		t.Fatal("stale attachment on lo was not removed")
	}
}

// ipLink runs "ip link ..." and skips the test when that does not work here
// (no ip command, or a kernel without the dummy driver).
func ipLink(t *testing.T, args ...string) {
	t.Helper()
	if out, err := exec.Command("ip", append([]string{"link"}, args...)...).CombinedOutput(); err != nil {
		t.Skipf("ip link %v: %v: %s", args, err, out)
	}
}

func addDummy(t *testing.T, name string) {
	t.Helper()
	ipLink(t, "add", "name", name, "type", "dummy")
	t.Cleanup(func() { exec.Command("ip", "link", "del", name).Run() })
}

// attachPinned runs the startup sequence of a process configured for names.
func attachPinned(t *testing.T, dir string, names ...string) (stale []string, modes []AttachMode) {
	t.Helper()
	f := openPinned(t, dir)
	defer f.Close()
	stale, err := f.DetachOthers(names)
	if err != nil {
		t.Fatalf("DetachOthers: %v", err)
	}
	for _, name := range names {
		mode, err := f.Attach(name, AttachGeneric)
		if err != nil {
			t.Fatalf("Attach(%s): %v", name, err)
		}
		modes = append(modes, mode)
	}
	return stale, modes
}

func checkPinnedTo(t *testing.T, dir string, names ...string) {
	t.Helper()
	for _, name := range names {
		if on, err := pinnedTo(dir, name); err != nil || !on {
			t.Fatalf("pinned attachment for %s is on that device = %v, %v; want true", name, on, err)
		}
	}
}

// TestPinnedDottedName covers VLAN-style names, which the BPF filesystem does
// not accept as they are.
func TestPinnedDottedName(t *testing.T) {
	dir := pinDirForTest(t)
	addDummy(t, "tmgk0.100")

	attachPinned(t, dir, "tmgk0.100")
	checkPinnedTo(t, dir, "tmgk0.100")
	stale, modes := attachPinned(t, dir, "tmgk0.100")
	if len(stale) != 0 || !slices.Equal(modes, []AttachMode{AttachPinned}) {
		t.Fatalf("second start: stale %v, modes %v; want a takeover", stale, modes)
	}
	done, err := Remove(dir)
	if err != nil || !slices.Equal(done, []string{"tmgk0.100"}) {
		t.Fatalf("Remove = %v, %v", done, err)
	}
}

// TestPinnedInterfaceRecreated covers an interface that was removed and came
// back under the same name, like a USB adapter.
func TestPinnedInterfaceRecreated(t *testing.T) {
	dir := pinDirForTest(t)
	addDummy(t, "tmgk0")
	attachPinned(t, dir, "tmgk0")

	ipLink(t, "del", "tmgk0")
	addDummy(t, "tmgk0")
	stale, modes := attachPinned(t, dir, "tmgk0")
	if !slices.Equal(stale, []string{"tmgk0"}) || !slices.Equal(modes, []AttachMode{AttachGeneric}) {
		t.Fatalf("stale %v, modes %v; want the old attachment replaced", stale, modes)
	}
	checkPinnedTo(t, dir, "tmgk0")
}

// TestPinnedInterfacesSwapped covers two interfaces that traded names.
func TestPinnedInterfacesSwapped(t *testing.T) {
	dir := pinDirForTest(t)
	addDummy(t, "tmgk0")
	addDummy(t, "tmgk1")
	attachPinned(t, dir, "tmgk0", "tmgk1")

	ipLink(t, "set", "tmgk0", "name", "tmgk2")
	ipLink(t, "set", "tmgk1", "name", "tmgk0")
	ipLink(t, "set", "tmgk2", "name", "tmgk1")

	f := openPinned(t, dir)
	if _, err := f.Attach("tmgk0", AttachGeneric); err == nil {
		t.Fatal("Attach took over an attachment that is on another device")
	}
	f.Close()

	attachPinned(t, dir, "tmgk0", "tmgk1")
	checkPinnedTo(t, dir, "tmgk0", "tmgk1")
}
