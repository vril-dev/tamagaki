//go:build linux

// Command tamagakid loads tamagaki's XDP source-address filter, attaches it to
// the configured interfaces and keeps its rules in step with the config file.
//
// The program, its maps and the interface attachments are pinned on the BPF
// filesystem (-pin-dir), so filtering goes on when tamagakid stops or crashes.
// The next start takes the pinned filter over without a gap. Only
// "tamagakid -detach" removes it.
//
// Signals:
//
//	SIGHUP           reload the config file and replace the rules atomically
//	SIGUSR1          log the packet counters
//	SIGINT, SIGTERM  log the counters and exit (the pinned filter stays)
package main

import (
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/vril-dev/tamagaki/internal/config"
	"github.com/vril-dev/tamagaki/internal/xdpfilter"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

const (
	defaultConfig = "/etc/tamagaki/tamagakid.conf"
	defaultPinDir = "/sys/fs/bpf/tamagaki"
)

func main() {
	configPath := flag.String("config", defaultConfig, "path to the config file")
	pinDir := flag.String("pin-dir", defaultPinDir, "BPF filesystem directory for the pinned filter (empty: do not pin)")
	check := flag.Bool("check", false, "check the config file and exit")
	detach := flag.Bool("detach", false, "remove the pinned filter from all interfaces and exit")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Println("tamagakid", version)
		return
	}
	if flag.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "tamagakid: unexpected argument %q\n", flag.Arg(0))
		os.Exit(2)
	}
	if *detach {
		if *pinDir == "" {
			fmt.Fprintln(os.Stderr, "tamagakid: -detach needs -pin-dir")
			os.Exit(2)
		}
		names, err := xdpfilter.Remove(*pinDir)
		for _, name := range names {
			fmt.Println("detached", name)
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "tamagakid: %v\n", err)
			os.Exit(1)
		}
		if len(names) == 0 {
			fmt.Println("nothing pinned in", *pinDir)
		}
		return
	}

	cfg, err := config.Load(*configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "tamagakid: %v\n", err)
		os.Exit(1)
	}
	if *check {
		fmt.Print(summary(cfg))
		return
	}

	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	if err := run(log, *configPath, *pinDir, cfg); err != nil {
		log.Error("exiting", "err", err)
		os.Exit(1)
	}
}

func summary(cfg *config.Config) string {
	var allow, deny int
	for _, r := range cfg.Rules {
		if r.Action == config.Deny {
			deny++
		} else {
			allow++
		}
	}
	return fmt.Sprintf("config OK: interfaces=%s mode=%s xdp_mode=%s allow=%d deny=%d\n",
		strings.Join(cfg.Interfaces, ","), cfg.Mode, cfg.XDPMode, allow, deny)
}

func ruleset(cfg *config.Config) xdpfilter.Ruleset {
	rs := xdpfilter.Ruleset{DefaultDrop: cfg.Mode == config.Allowlist}
	for _, r := range cfg.Rules {
		rs.Entries = append(rs.Entries, xdpfilter.Entry{Prefix: r.Prefix, Drop: r.Action == config.Deny})
	}
	return rs
}

func attachMode(m config.XDPMode) xdpfilter.AttachMode {
	switch m {
	case config.XDPNative:
		return xdpfilter.AttachNative
	case config.XDPGeneric:
		return xdpfilter.AttachGeneric
	default:
		return xdpfilter.AttachAuto
	}
}

func run(log *slog.Logger, path, pinDir string, cfg *config.Config) error {
	// Catch signals from the start, so that a reload sent during startup does
	// not end the process.
	sigs := make(chan os.Signal, 4)
	signal.Notify(sigs, syscall.SIGHUP, syscall.SIGUSR1, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigs)

	filter, err := xdpfilter.Open(xdpfilter.Options{PinDir: pinDir})
	if err != nil {
		return err
	}
	defer func() {
		err := filter.Close()
		switch {
		case err != nil:
			log.Warn("cleanup", "err", err)
		case pinDir != "":
			log.Info("stopped; the pinned filter stays attached", "pin_dir", pinDir)
		default:
			log.Info("detached")
		}
	}()

	// Rules go in before the program is attached, so no packet is ever
	// judged without them. A pinned filter from an earlier run keeps its
	// rules in force until this point.
	if err := filter.Apply(ruleset(cfg)); err != nil {
		return err
	}
	// This comes before attaching: when two interfaces swapped names, the old
	// attachment would still occupy the device.
	stale, err := filter.DetachOthers(cfg.Interfaces)
	for _, name := range stale {
		log.Info("removed an attachment whose interface left the config or was replaced", "interface", name)
	}
	if err != nil {
		log.Warn("remove outdated attachments", "err", err)
	}
	failed := 0
	for _, name := range cfg.Interfaces {
		mode, err := filter.Attach(name, attachMode(cfg.XDPMode))
		if err != nil {
			// Go on, so that one missing interface does not leave the
			// others without a filter.
			log.Error("attach", "interface", name, "err", err)
			failed++
			continue
		}
		if mode == xdpfilter.AttachPinned {
			log.Info("took over the pinned attachment", "interface", name)
		} else {
			log.Info("attached", "interface", name, "xdp_mode", mode, "pinned", pinDir != "")
		}
	}
	if failed > 0 {
		return fmt.Errorf("%d of %d interfaces have no filter", failed, len(cfg.Interfaces))
	}
	log.Info("started", "version", version, "mode", cfg.Mode, "rules", len(cfg.Rules))

	var tick <-chan time.Time
	if cfg.StatsInterval > 0 {
		t := time.NewTicker(cfg.StatsInterval)
		defer t.Stop()
		tick = t.C
	}

	for {
		select {
		case <-tick:
			logCounters(log, filter)
		case sig := <-sigs:
			switch sig {
			case syscall.SIGHUP:
				cfg = reload(log, filter, path, cfg)
			case syscall.SIGUSR1:
				logCounters(log, filter)
			default:
				log.Info("stopping", "signal", sig.String())
				logCounters(log, filter)
				return nil
			}
		}
	}
}

// reload applies a changed config. If the new file is invalid, the running
// rules stay as they are and the old config is kept.
func reload(log *slog.Logger, filter *xdpfilter.Filter, path string, old *config.Config) *config.Config {
	cfg, err := config.Load(path)
	if err != nil {
		log.Error("reload failed, keeping the current rules", "err", err)
		return old
	}
	if err := filter.Apply(ruleset(cfg)); err != nil {
		log.Error("reload failed, keeping the current rules", "err", err)
		return old
	}
	if !slices.Equal(cfg.Interfaces, old.Interfaces) || cfg.XDPMode != old.XDPMode {
		log.Warn("interface and xdp_mode changes take effect after a restart")
		cfg.Interfaces, cfg.XDPMode = old.Interfaces, old.XDPMode
	}
	if cfg.StatsInterval != old.StatsInterval {
		log.Warn("stats_interval changes take effect after a restart")
		cfg.StatsInterval = old.StatsInterval
	}
	log.Info("reloaded", "mode", cfg.Mode, "rules", len(cfg.Rules))
	return cfg
}

func logCounters(log *slog.Logger, filter *xdpfilter.Filter) {
	c, err := filter.Counters()
	if err != nil {
		log.Error("read counters", "err", err)
		return
	}
	attrs := make([]any, 0, 2*len(c))
	for i, v := range c {
		attrs = append(attrs, xdpfilter.Counter(i).String(), v)
	}
	log.Info("counters", attrs...)
}
