//go:build linux

package main

import (
	"errors"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vril-dev/tamagaki/internal/config"
	"github.com/vril-dev/tamagaki/internal/xdpfilter"
)

func TestRulesetFromConfig(t *testing.T) {
	cfg, err := config.Parse(strings.NewReader("interface eth0\nmode allowlist\nallow 192.0.2.0/24\ndeny 192.0.2.9\n"))
	if err != nil {
		t.Fatal(err)
	}
	rs := ruleset(cfg)
	if !rs.DefaultDrop {
		t.Error("allowlist mode must drop by default")
	}
	if len(rs.Entries) != 2 || rs.Entries[0].Drop || !rs.Entries[1].Drop {
		t.Errorf("entries = %+v", rs.Entries)
	}
	if got := summary(cfg); !strings.Contains(got, "mode=allowlist") || !strings.Contains(got, "allow=1 deny=1") {
		t.Errorf("summary = %q", got)
	}
}

// TestRunMissingInterface checks that a missing interface is an error, but
// that the interfaces after it are protected all the same.
func TestRunMissingInterface(t *testing.T) {
	// An interface of its own: the tests of internal/xdpfilter run at the same
	// time and use lo, and an interface takes only one XDP program.
	const ifname = "tmgkrun0"
	if out, err := exec.Command("ip", "link", "add", "name", ifname, "type", "dummy").CombinedOutput(); err != nil {
		t.Skipf("cannot add a dummy interface here: %v: %s", err, out)
	}
	t.Cleanup(func() { exec.Command("ip", "link", "del", ifname).Run() })
	cfg, err := config.Parse(strings.NewReader("interface nosuch0\ninterface " + ifname + "\ndeny 192.0.2.0/24\n"))
	if err != nil {
		t.Fatal(err)
	}
	pinDir := filepath.Join("/sys/fs/bpf", "tamagaki-run-test")
	t.Cleanup(func() { xdpfilter.Remove(pinDir) })
	var out strings.Builder
	err = run(slog.New(slog.NewTextHandler(&out, nil)), "", pinDir, cfg)
	if errors.Is(err, os.ErrPermission) {
		t.Skipf("cannot load BPF here (run as root to test): %v", err)
	}
	if err == nil || !strings.Contains(err.Error(), "1 of 2 interfaces") {
		t.Fatalf("run = %v, want an error about 1 of 2 interfaces\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "interface=nosuch0") {
		t.Errorf("the log does not name the missing interface:\n%s", out.String())
	}
	done, err := xdpfilter.Remove(pinDir)
	if err != nil || len(done) != 1 || done[0] != ifname {
		t.Fatalf("attachments left by run = %v, %v; want [%s]", done, err, ifname)
	}
}
