// Package config reads the tamagakid configuration file.
//
// The format is one directive per line. "#" starts a comment; blank lines are
// ignored. Directives:
//
//	interface <name>             attach to this interface (repeatable, at least one)
//	mode allowlist|denylist      verdict for addresses that match no rule
//	xdp_mode auto|native|generic how to attach (default auto)
//	stats_interval <duration>    log counters this often, e.g. 60s (default 0 = off)
//	allow <address or prefix>    pass packets from this source
//	deny <address or prefix>     drop packets from this source
//
// When several rules match a source address, the longest prefix wins.
package config

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strings"
	"time"
)

// Mode is the verdict for a source address that matches no rule.
type Mode int

const (
	// Denylist passes unmatched sources.
	Denylist Mode = iota
	// Allowlist drops unmatched sources.
	Allowlist
)

func (m Mode) String() string {
	if m == Allowlist {
		return "allowlist"
	}
	return "denylist"
}

// XDPMode selects how the program is attached.
type XDPMode int

const (
	XDPAuto XDPMode = iota
	XDPNative
	XDPGeneric
)

func (m XDPMode) String() string {
	switch m {
	case XDPNative:
		return "native"
	case XDPGeneric:
		return "generic"
	default:
		return "auto"
	}
}

// Action is what a rule does.
type Action int

const (
	Allow Action = iota
	Deny
)

func (a Action) String() string {
	if a == Deny {
		return "deny"
	}
	return "allow"
}

// Rule is one allow or deny line.
type Rule struct {
	Prefix netip.Prefix
	Action Action
	Line   int
}

// Config is a parsed configuration file.
type Config struct {
	Interfaces    []string
	Mode          Mode
	XDPMode       XDPMode
	StatsInterval time.Duration
	Rules         []Rule
}

var directives = map[string]bool{
	"interface": true, "mode": true, "xdp_mode": true, "stats_interval": true,
	"allow": true, "deny": true,
}

// MaxRules is the largest number of allow and deny lines accepted. Two more
// entries are reserved in the kernel for the per-family defaults.
const MaxRules = 16384 - 2

// Load reads and parses the file at path.
func Load(path string) (*Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	cfg, err := Parse(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return cfg, nil
}

// Parse parses a configuration. All problems are reported together, each
// with its line number.
func Parse(r io.Reader) (*Config, error) {
	cfg := &Config{}
	var errs []error
	seen := map[netip.Prefix]Rule{}
	setOnce := map[string]int{}
	bad := func(line int, format string, args ...any) {
		errs = append(errs, fmt.Errorf("line %d: %s", line, fmt.Sprintf(format, args...)))
	}

	sc := bufio.NewScanner(r)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		text := sc.Text()
		if i := strings.IndexByte(text, '#'); i >= 0 {
			text = text[:i]
		}
		fields := strings.Fields(text)
		if len(fields) == 0 {
			continue
		}
		key, args := fields[0], fields[1:]
		if !directives[key] {
			bad(lineNo, "unknown directive %q", key)
			continue
		}
		if len(args) != 1 {
			bad(lineNo, "%q takes exactly one value", key)
			continue
		}
		val := args[0]

		switch key {
		case "mode", "xdp_mode", "stats_interval":
			if prev, ok := setOnce[key]; ok {
				bad(lineNo, "%q already set on line %d", key, prev)
				continue
			}
			setOnce[key] = lineNo
		}

		switch key {
		case "interface":
			if len(val) > 15 || strings.ContainsAny(val, "/:") {
				bad(lineNo, "invalid interface name %q", val)
				continue
			}
			dup := false
			for _, name := range cfg.Interfaces {
				dup = dup || name == val
			}
			if dup {
				bad(lineNo, "interface %q listed twice", val)
				continue
			}
			cfg.Interfaces = append(cfg.Interfaces, val)
		case "mode":
			switch val {
			case "denylist":
				cfg.Mode = Denylist
			case "allowlist":
				cfg.Mode = Allowlist
			default:
				bad(lineNo, "mode must be allowlist or denylist, not %q", val)
			}
		case "xdp_mode":
			switch val {
			case "auto":
				cfg.XDPMode = XDPAuto
			case "native":
				cfg.XDPMode = XDPNative
			case "generic":
				cfg.XDPMode = XDPGeneric
			default:
				bad(lineNo, "xdp_mode must be auto, native or generic, not %q", val)
			}
		case "stats_interval":
			d, err := time.ParseDuration(val)
			if err != nil || d < 0 {
				bad(lineNo, "invalid stats_interval %q", val)
				continue
			}
			if d > 0 && d < time.Second {
				bad(lineNo, "stats_interval must be at least 1s")
				continue
			}
			cfg.StatsInterval = d
		case "allow", "deny":
			p, err := parsePrefix(val)
			if err != nil {
				bad(lineNo, "%v", err)
				continue
			}
			action := Allow
			if key == "deny" {
				action = Deny
			}
			if prev, ok := seen[p]; ok {
				if prev.Action != action {
					bad(lineNo, "%v is %s here but %s on line %d", p, action, prev.Action, prev.Line)
				}
				continue // same rule twice is harmless
			}
			r := Rule{Prefix: p, Action: action, Line: lineNo}
			seen[p] = r
			cfg.Rules = append(cfg.Rules, r)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}

	if len(cfg.Interfaces) == 0 {
		errs = append(errs, errors.New("no interface given"))
	}
	if len(cfg.Rules) > MaxRules {
		errs = append(errs, fmt.Errorf("%d rules, the limit is %d", len(cfg.Rules), MaxRules))
	}
	if cfg.Mode == Allowlist {
		hasAllow := false
		for _, r := range cfg.Rules {
			if r.Action == Allow {
				hasAllow = true
				break
			}
		}
		if !hasAllow {
			// Almost certainly a mistake: it would cut every IP connection,
			// including the one used to manage the device.
			errs = append(errs, errors.New("mode allowlist needs at least one allow rule"))
		}
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return cfg, nil
}

// parsePrefix accepts an address ("192.0.2.1", "2001:db8::1") or a prefix
// ("192.0.2.0/24"). Host bits must be zero so that a typo is not silently
// widened or narrowed.
func parsePrefix(s string) (netip.Prefix, error) {
	var p netip.Prefix
	if strings.Contains(s, "/") {
		var err error
		p, err = netip.ParsePrefix(s)
		if err != nil {
			return p, fmt.Errorf("invalid prefix %q", s)
		}
	} else {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return p, fmt.Errorf("invalid address %q", s)
		}
		if a.Zone() != "" {
			return p, fmt.Errorf("%q: zones are not allowed", s)
		}
		p = netip.PrefixFrom(a, a.BitLen())
	}
	if p.Addr().Is4In6() {
		return p, fmt.Errorf("%q: write IPv4-mapped addresses in IPv4 form", s)
	}
	if p != p.Masked() {
		return p, fmt.Errorf("%q has host bits set; did you mean %v?", s, p.Masked())
	}
	return p, nil
}
