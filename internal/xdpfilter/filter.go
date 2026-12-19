//go:build linux

package xdpfilter

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"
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
	case AttachPinned:
		return "pinned"
	default:
		return "auto"
	}
}

// Filter is the loaded XDP program with its maps and attachments.
type Filter struct {
	mu     sync.Mutex
	objs   xdpfilterObjects
	inner  *ebpf.MapSpec
	trie   *ebpf.Map // our handle on the trie in the rules slot, if we made it
	links  map[string]link.Link
	pinDir string
}

// Options controls how the filter is loaded.
type Options struct {
	// PinDir is a directory on a BPF filesystem (usually under
	// /sys/fs/bpf). When set, the maps and the interface attachments are
	// pinned there, so the filter keeps running after the process exits or
	// crashes, and the next Open picks them up again. Empty means nothing
	// is pinned and everything is removed when the process exits.
	PinDir string
}

// Pinned object names inside PinDir.
const (
	pinRules      = "rules"
	pinCounters   = "counters"
	pinLinkPrefix = "link_"
)

// linkPinName returns the pin name for an interface's attachment. The BPF
// filesystem refuses names with a dot (VLAN interfaces such as eth0.100), so a
// dot is stored as ":", which interface names cannot contain.
func linkPinName(ifname string) string {
	return pinLinkPrefix + strings.ReplaceAll(ifname, ".", ":")
}

// Load loads an unpinned filter. See Open.
func Load() (*Filter, error) { return Open(Options{}) }

// Open loads the program into the kernel. With Options.PinDir, maps already
// pinned there are reused, so the rules a previous process installed stay in
// force until Apply replaces them. Nothing is attached yet. Without a pinned
// rule set, every packet passes until Apply is called.
func Open(opts Options) (*Filter, error) {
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
	f := &Filter{inner: inner.Copy(), links: map[string]link.Link{}, pinDir: opts.PinDir}

	var copts ebpf.CollectionOptions
	if opts.PinDir != "" {
		if err := preparePinDir(opts.PinDir); err != nil {
			return nil, err
		}
		spec.Maps[xdpfilterMapRules].Pinning = ebpf.PinByName
		spec.Maps[xdpfilterMapCounters].Pinning = ebpf.PinByName
		copts.Maps.PinPath = opts.PinDir
	}
	if err := spec.LoadAndAssign(&f.objs, &copts); err != nil {
		var verr *ebpf.VerifierError
		switch {
		case errors.As(err, &verr):
			return nil, fmt.Errorf("load program: %+v", verr)
		case errors.Is(err, ebpf.ErrMapIncompatible):
			return nil, fmt.Errorf("maps pinned in %s do not match this version; remove them first: %w", opts.PinDir, err)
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

// AttachPinned is reported by Attach when an attachment pinned by an
// earlier process was taken over instead of making a new one.
const AttachPinned AttachMode = -1

// Attach attaches the program to the named interface and returns the mode in
// use. The attachment is a BPF link. Unpinned, it goes away when Detach or
// Close is called or the process exits. Pinned (Options.PinDir), it stays
// until Detach or Remove; if an earlier process left one for this interface,
// it is switched to this process's program in one step and reused. Call
// DetachOthers first: a pinned attachment that belongs to another device is an
// error here.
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

	pinPath := ""
	if f.pinDir != "" {
		pinPath = filepath.Join(f.pinDir, linkPinName(ifname))
		if l, err := link.LoadPinnedLink(pinPath, nil); err == nil {
			if on, err := attachedTo(l, ifname); err != nil || !on {
				l.Close()
				if err == nil {
					err = errors.New("it belongs to another device")
				}
				return mode, fmt.Errorf("interface %q: check pinned attachment: %w", ifname, err)
			}
			if err := l.Update(f.objs.XdpFilter); err != nil {
				l.Close()
				return mode, fmt.Errorf("interface %q: switch pinned attachment to the new program: %w", ifname, err)
			}
			f.links[ifname] = l
			return AttachPinned, nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return mode, fmt.Errorf("interface %q: open pinned attachment: %w", ifname, err)
		}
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
	if pinPath != "" {
		if err := l.Pin(pinPath); err != nil {
			l.Close()
			return mode, fmt.Errorf("interface %q: pin attachment: %w", ifname, err)
		}
	}
	f.links[ifname] = l
	return used, nil
}

// Detach removes the program from the named interface, pinned or not.
func (f *Filter) Detach(ifname string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	l, ok := f.links[ifname]
	if !ok {
		return fmt.Errorf("interface %q: not attached", ifname)
	}
	delete(f.links, ifname)
	return unpinAndClose(l)
}

// DetachOthers detaches pinned attachments left by an earlier process that do
// not protect an interface in keep, and returns the names they were pinned
// under. That is the case when the name is not in keep, and also when the
// interface was removed, re-created or renamed since: the attachment follows
// the device, not the name.
func (f *Filter) DetachOthers(keep []string) ([]string, error) {
	if f.pinDir == "" {
		return nil, nil
	}
	names, err := pinnedLinks(f.pinDir)
	if err != nil {
		return nil, err
	}
	var done []string
	var errs []error
	for _, name := range names {
		if slices.Contains(keep, name) {
			on, err := pinnedTo(f.pinDir, name)
			if err != nil {
				errs = append(errs, fmt.Errorf("interface %q: %w", name, err))
				continue
			}
			if on {
				continue
			}
		}
		if err := removeLink(f.pinDir, name); err != nil {
			errs = append(errs, fmt.Errorf("interface %q: %w", name, err))
			continue
		}
		done = append(done, name)
	}
	return done, errors.Join(errs...)
}

// pinnedTo reports whether the attachment pinned for ifname is on the device
// that has this name now.
func pinnedTo(dir, ifname string) (bool, error) {
	l, err := link.LoadPinnedLink(filepath.Join(dir, linkPinName(ifname)), nil)
	if err != nil {
		return false, err
	}
	defer l.Close()
	return attachedTo(l, ifname)
}

// attachedTo reports whether l is on the device named ifname. An attachment
// whose device is gone reports interface index 0.
func attachedTo(l link.Link, ifname string) (bool, error) {
	info, err := l.Info()
	if err != nil {
		return false, err
	}
	xdp := info.XDP()
	if xdp == nil {
		return false, errors.New("not an XDP attachment")
	}
	iface, err := net.InterfaceByName(ifname)
	if err != nil {
		return false, nil // no such interface now
	}
	return int(xdp.Ifindex) == iface.Index, nil
}

// Remove detaches every attachment pinned in pinDir and removes the pinned
// maps and the directory, returning the detached interface names. A process
// that still holds the filter open keeps it running until it exits.
func Remove(pinDir string) ([]string, error) {
	names, err := pinnedLinks(pinDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var done []string
	var errs []error
	for _, name := range names {
		if err := removeLink(pinDir, name); err != nil {
			errs = append(errs, fmt.Errorf("interface %q: %w", name, err))
			continue
		}
		done = append(done, name)
	}
	for _, m := range []string{pinRules, pinCounters} {
		if err := os.Remove(filepath.Join(pinDir, m)); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	if len(errs) == 0 {
		if err := os.Remove(pinDir); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return done, errors.Join(errs...)
}

// pinnedLinks returns the interface names that have an attachment pinned in dir.
func pinnedLinks(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if name, ok := strings.CutPrefix(e.Name(), pinLinkPrefix); ok {
			names = append(names, strings.ReplaceAll(name, ":", "."))
		}
	}
	return names, nil
}

func removeLink(dir, ifname string) error {
	l, err := link.LoadPinnedLink(filepath.Join(dir, linkPinName(ifname)), nil)
	if err != nil {
		return err
	}
	return unpinAndClose(l)
}

func unpinAndClose(l link.Link) error {
	// Unpin does nothing for an attachment that was never pinned.
	return errors.Join(l.Unpin(), l.Close())
}

// bpfFSMagic is BPF_FS_MAGIC from include/uapi/linux/magic.h.
const bpfFSMagic = 0xcafe4a11

// preparePinDir makes sure dir is on a BPF filesystem and exists. If dir is
// under /sys/fs/bpf and nothing is mounted there yet, a BPF filesystem is
// mounted, as minimal systems often do not mount one at boot.
func preparePinDir(dir string) error {
	const bpffs = "/sys/fs/bpf"
	dir = filepath.Clean(dir)
	if dir == bpffs || strings.HasPrefix(dir, bpffs+"/") {
		var st unix.Statfs_t
		if err := unix.Statfs(bpffs, &st); err != nil {
			return fmt.Errorf("%s: %w", bpffs, err)
		}
		if st.Type != bpfFSMagic {
			if err := unix.Mount("bpf", bpffs, "bpf", 0, "mode=0700"); err != nil {
				return fmt.Errorf("mount a BPF filesystem on %s: %w", bpffs, err)
			}
		}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	var st unix.Statfs_t
	if err := unix.Statfs(dir, &st); err != nil {
		return fmt.Errorf("%s: %w", dir, err)
	}
	if st.Type != bpfFSMagic {
		return fmt.Errorf("%s is not on a BPF filesystem (mount one with: mount -t bpf bpf <dir>)", dir)
	}
	return nil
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

// Close releases this process's handles. Unpinned attachments are removed;
// pinned ones, and the pinned maps, stay in the kernel and keep filtering.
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
