//go:build linux

package xdpfilter

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
)

// Rule value bits. Keep in sync with bpf/xdp_filter.c.
const (
	ruleDrop    uint32 = 1 << 0
	ruleDefault uint32 = 1 << 1
)

// MaxRules is the number of rule entries the kernel trie can hold, including
// the two default entries (RULES_MAX_ENTRIES in bpf/xdp_filter.c).
const MaxRules = 16384

// Entry is one source-prefix rule.
type Entry struct {
	Prefix netip.Prefix
	Drop   bool
}

// Ruleset is a complete set of rules. It is applied as a whole.
type Ruleset struct {
	// DefaultDrop is the verdict for a source address that matches no entry:
	// true for an allowlist, false for a denylist.
	DefaultDrop bool
	Entries     []Entry
}

// AttachMode selects how the program is attached to an interface.
type AttachMode int

const (
	// AttachAuto tries native (driver) mode first and falls back to generic.
	AttachAuto AttachMode = iota
	// AttachNative requires native (driver) mode.
	AttachNative
	// AttachGeneric uses generic (skb) mode.
	AttachGeneric
)

func (m AttachMode) String() string {
	switch m {
	case AttachNative:
		return "native"
	case AttachGeneric:
		return "generic"
	default:
		return "auto"
	}
}

// Filter is the loaded XDP program with its maps and attachments.
type Filter struct {
	mu    sync.Mutex
	objs  xdpfilterObjects
	inner *ebpf.MapSpec
	trie  *ebpf.Map // the trie currently in the rules slot
	links map[string]link.Link
}

// Load loads the program and its maps into the kernel. Nothing is attached
// yet and no rules are set: until Apply is called, every packet passes.
func Load() (*Filter, error) {
	// Kernels before 5.11 charge BPF memory to RLIMIT_MEMLOCK.
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("remove memlock limit: %w", err)
	}
	spec, err := loadXdpfilter()
	if err != nil {
		return nil, err
	}
	inner := spec.Maps[xdpfilterMapRules].InnerMap
	if inner == nil {
		return nil, errors.New("rules map has no inner map definition")
	}
	f := &Filter{inner: inner.Copy(), links: map[string]link.Link{}}
	if err := spec.LoadAndAssign(&f.objs, nil); err != nil {
		var verr *ebpf.VerifierError
		if errors.As(err, &verr) {
			return nil, fmt.Errorf("load program: %+v", verr)
		}
		return nil, fmt.Errorf("load program: %w", err)
	}
	return f, nil
}

// Program returns the loaded XDP program (for tests and inspection).
func (f *Filter) Program() *ebpf.Program { return f.objs.XdpFilter }

// lpmKey is struct lpm_key in bpf/xdp_filter.c.
type lpmKey struct {
	Prefixlen uint32
	Addr      [16]byte
}

func keyFor(p netip.Prefix) lpmKey {
	addr := p.Addr()
	bits := p.Bits()
	if addr.Is4() {
		addr = netip.AddrFrom16(addr.As16()) // ::ffff:a.b.c.d
		bits += 96
	}
	return lpmKey{Prefixlen: uint32(bits), Addr: addr.As16()}
}

var (
	defaultV4 = netip.MustParsePrefix("0.0.0.0/0")
	defaultV6 = netip.MustParsePrefix("::/0")
)

// entries turns a ruleset into trie entries. The default entries come first;
// an explicit entry for the same prefix replaces its default.
func (rs Ruleset) entries() (map[lpmKey]uint32, error) {
	def := uint32(ruleDefault)
	if rs.DefaultDrop {
		def |= ruleDrop
	}
	out := map[lpmKey]uint32{keyFor(defaultV4): def, keyFor(defaultV6): def}
	for _, e := range rs.Entries {
		if !e.Prefix.IsValid() {
			return nil, fmt.Errorf("invalid prefix %v", e.Prefix)
		}
		if e.Prefix != e.Prefix.Masked() {
			return nil, fmt.Errorf("prefix %v has host bits set", e.Prefix)
		}
		if e.Prefix.Addr().Is4In6() {
			return nil, fmt.Errorf("prefix %v: write IPv4-mapped addresses in IPv4 form", e.Prefix)
		}
		v := uint32(0)
		if e.Drop {
			v = ruleDrop
		}
		out[keyFor(e.Prefix)] = v
	}
	if len(out) > MaxRules {
		return nil, fmt.Errorf("%d rules, the limit is %d", len(out), MaxRules)
	}
	return out, nil
}

// Apply builds a new rule trie and swaps it in with one map update, so the
// change is atomic for packets. On error the current rules stay in place.
func (f *Filter) Apply(rs Ruleset) error {
	entries, err := rs.entries()
	if err != nil {
		return err
	}
	trie, err := ebpf.NewMap(f.inner)
	if err != nil {
		return fmt.Errorf("create rule trie: %w", err)
	}
	for k, v := range entries {
		if err := trie.Put(k, v); err != nil {
			trie.Close()
			return fmt.Errorf("add rule %v: %w", k, err)
		}
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.objs.Rules.Put(uint32(0), trie); err != nil {
		trie.Close()
		return fmt.Errorf("install rule trie: %w", err)
	}
	// The kernel keeps the old trie alive until running programs are done
	// with it; closing our handle only drops our reference.
	if f.trie != nil {
		f.trie.Close()
	}
	f.trie = trie
	return nil
}

// Attach attaches the program to the named interface and returns the mode in
// use. The attachment is a BPF link: it goes away when Detach or Close is
// called, or when the process exits.
func (f *Filter) Attach(ifname string, mode AttachMode) (AttachMode, error) {
	iface, err := net.InterfaceByName(ifname)
	if err != nil {
		return mode, fmt.Errorf("interface %q: %w", ifname, err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.links[ifname]; ok {
		return mode, fmt.Errorf("interface %q: already attached", ifname)
	}

	try := func(flags link.XDPAttachFlags) (link.Link, error) {
		return link.AttachXDP(link.XDPOptions{
			Program:   f.objs.XdpFilter,
			Interface: iface.Index,
			Flags:     flags,
		})
	}
	var l link.Link
	used := mode
	switch mode {
	case AttachNative:
		l, err = try(link.XDPDriverMode)
	case AttachGeneric:
		l, err = try(link.XDPGenericMode)
	default:
		used = AttachNative
		l, err = try(link.XDPDriverMode)
		if err != nil {
			nativeErr := err
			used = AttachGeneric
			l, err = try(link.XDPGenericMode)
			if err != nil {
				err = fmt.Errorf("native: %v; generic: %w", nativeErr, err)
			}
		}
	}
	if err != nil {
		return mode, fmt.Errorf("attach to %q: %w", ifname, err)
	}
	f.links[ifname] = l
	return used, nil
}

// Detach removes the program from the named interface.
func (f *Filter) Detach(ifname string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	l, ok := f.links[ifname]
	if !ok {
		return fmt.Errorf("interface %q: not attached", ifname)
	}
	delete(f.links, ifname)
	return l.Close()
}

// Counter identifies one packet counter. Keep in sync with bpf/xdp_filter.c.
type Counter int

const (
	PassNonIP Counter = iota
	PassMalformed
	PassNoRule
	PassAllowRule
	PassDefault
	DropDenyRule
	DropDefault
	numCounters
)

var counterNames = [...]string{
	PassNonIP:     "pass_non_ip",
	PassMalformed: "pass_malformed",
	PassNoRule:    "pass_no_rule",
	PassAllowRule: "pass_allow_rule",
	PassDefault:   "pass_default",
	DropDenyRule:  "drop_deny_rule",
	DropDefault:   "drop_default",
}

func (c Counter) String() string {
	if c >= 0 && int(c) < len(counterNames) {
		return counterNames[c]
	}
	return fmt.Sprintf("counter_%d", int(c))
}

// Counters holds packet counts summed over all CPUs.
type Counters [numCounters]uint64

// Counters reads the packet counters.
func (f *Filter) Counters() (Counters, error) {
	var out Counters
	for i := range out {
		var perCPU []uint64
		if err := f.objs.Counters.Lookup(uint32(i), &perCPU); err != nil {
			return out, fmt.Errorf("read counter %v: %w", Counter(i), err)
		}
		for _, v := range perCPU {
			out[i] += v
		}
	}
	return out, nil
}

// Close detaches the program from every interface and releases the maps.
func (f *Filter) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	var errs []error
	for name, l := range f.links {
		if err := l.Close(); err != nil {
			errs = append(errs, fmt.Errorf("detach %q: %w", name, err))
		}
		delete(f.links, name)
	}
	if f.trie != nil {
		errs = append(errs, f.trie.Close())
		f.trie = nil
	}
	errs = append(errs, f.objs.Close())
	return errors.Join(errs...)
}
