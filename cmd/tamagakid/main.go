//go:build linux

// Command tamagakid loads tamagaki's XDP source-address filter, attaches it to
// the configured interfaces and keeps its rules in step with the config file.
//
// Signals:
//
//	SIGHUP           reload the config file and replace the rules atomically
//	SIGUSR1          log the packet counters
//	SIGINT, SIGTERM  log the counters, detach and exit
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

const defaultConfig = "/etc/tamagaki/tamagakid.conf"

func main() {
	configPath := flag.String("config", defaultConfig, "path to the config file")
	check := flag.Bool("check", false, "check the config file and exit")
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
	if err := run(log, *configPath, cfg); err != nil {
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

func run(log *slog.Logger, path string, cfg *config.Config) error {
	filter, err := xdpfilter.Load()
	if err != nil {
		return err
	}
	defer func() {
		if err := filter.Close(); err != nil {
			log.Warn("cleanup", "err", err)
		} else {
			log.Info("detached")
		}
	}()

	// Rules go in before the program is attached, so no packet is ever
	// judged without them.
	if err := filter.Apply(ruleset(cfg)); err != nil {
		return err
	}
	for _, name := range cfg.Interfaces {
		mode, err := filter.Attach(name, attachMode(cfg.XDPMode))
		if err != nil {
			return err
		}
		log.Info("attached", "interface", name, "xdp_mode", mode)
	}
	log.Info("started", "version", version, "mode", cfg.Mode, "rules", len(cfg.Rules))

	sigs := make(chan os.Signal, 4)
	signal.Notify(sigs, syscall.SIGHUP, syscall.SIGUSR1, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigs)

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
