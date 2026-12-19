//go:build linux

package main

import (
	"strings"
	"testing"

	"github.com/vril-dev/tamagaki/internal/config"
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
