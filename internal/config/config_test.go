package config

import (
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestParseFull(t *testing.T) {
	in := `
# example
interface eth0
interface wlan0   # second NIC
mode allowlist
xdp_mode generic
stats_interval 30s

allow 192.0.2.0/24
allow 2001:db8::1
deny  192.0.2.66
allow 192.0.2.0/24   # repeated, ignored
`
	cfg, err := Parse(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(cfg.Interfaces, ","); got != "eth0,wlan0" {
		t.Errorf("interfaces = %s", got)
	}
	if cfg.Mode != Allowlist || cfg.XDPMode != XDPGeneric || cfg.StatsInterval != 30*time.Second {
		t.Errorf("mode=%v xdp_mode=%v stats=%v", cfg.Mode, cfg.XDPMode, cfg.StatsInterval)
	}
	want := []Rule{
		{netip.MustParsePrefix("192.0.2.0/24"), Allow, 9},
		{netip.MustParsePrefix("2001:db8::1/128"), Allow, 10},
		{netip.MustParsePrefix("192.0.2.66/32"), Deny, 11},
	}
	if len(cfg.Rules) != len(want) {
		t.Fatalf("rules = %+v", cfg.Rules)
	}
	for i := range want {
		if cfg.Rules[i] != want[i] {
			t.Errorf("rule %d = %+v, want %+v", i, cfg.Rules[i], want[i])
		}
	}
}

func TestParseDefaults(t *testing.T) {
	cfg, err := Parse(strings.NewReader("interface eth0\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Mode != Denylist || cfg.XDPMode != XDPAuto || cfg.StatsInterval != 0 || len(cfg.Rules) != 0 {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
}

func TestParseErrors(t *testing.T) {
	tests := []struct {
		name, in, want string
	}{
		{"no interface", "deny 192.0.2.1\n", "no interface"},
		{"unknown directive", "interface eth0\nblock\n", `line 2: unknown directive "block"`},
		{"missing value", "interface eth0\ndeny\n", "exactly one value"},
		{"extra value", "interface eth0\ndeny 192.0.2.1 192.0.2.2\n", "exactly one value"},
		{"bad mode", "interface eth0\nmode block\n", "mode must be"},
		{"bad xdp_mode", "interface eth0\nxdp_mode fast\n", "xdp_mode must be"},
		{"mode twice", "interface eth0\nmode denylist\nmode allowlist\n", "already set on line 2"},
		{"bad address", "interface eth0\ndeny 192.0.2.300\n", "invalid address"},
		{"bad prefix", "interface eth0\ndeny 192.0.2.0/33\n", "invalid prefix"},
		{"host bits", "interface eth0\ndeny 192.0.2.1/24\n", "did you mean 192.0.2.0/24"},
		{"zone", "interface eth0\ndeny fe80::1%eth0\n", "zones are not allowed"},
		{"mapped", "interface eth0\ndeny ::ffff:192.0.2.1\n", "IPv4 form"},
		{"conflict", "interface eth0\nallow 192.0.2.1\ndeny 192.0.2.1/32\n", "on line 2"},
		{"allowlist without allow", "interface eth0\nmode allowlist\ndeny 192.0.2.1\n", "needs at least one allow"},
		{"duplicate interface", "interface eth0\ninterface eth0\n", "listed twice"},
		{"bad interface", "interface this-name-is-too-long\n", "invalid interface"},
		{"bad interval", "interface eth0\nstats_interval soon\n", "invalid stats_interval"},
		{"short interval", "interface eth0\nstats_interval 10ms\n", "at least 1s"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse(strings.NewReader(tc.in))
			if err == nil {
				t.Fatalf("no error, want one containing %q", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q does not contain %q", err, tc.want)
			}
		})
	}
}

func TestParseReportsAllErrors(t *testing.T) {
	_, err := Parse(strings.NewReader("interface eth0\ndeny nope\nallow 10.0.0.1/8\n"))
	if err == nil {
		t.Fatal("want an error")
	}
	for _, want := range []string{"line 2", "line 3"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not mention %s", err, want)
		}
	}
}

func TestTooManyRules(t *testing.T) {
	var b strings.Builder
	b.WriteString("interface eth0\n")
	for i := 0; i <= MaxRules; i++ {
		a := netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)})
		b.WriteString("deny " + a.String() + "\n")
	}
	_, err := Parse(strings.NewReader(b.String()))
	if err == nil || !strings.Contains(err.Error(), "the limit is") {
		t.Fatalf("err = %v, want a limit error", err)
	}
}
