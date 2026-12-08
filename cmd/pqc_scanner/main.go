// Command pqc_scanner scans networks for TCP services so their
// cryptography can be checked for post-quantum safety.
//
// By default it scans the IPv4 networks of this machine's interfaces on
// a set of common TLS/SSH ports. Pass -config to scan the networks and
// ports listed in a JSON file instead.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"os/signal"
	"time"

	"github.com/mmd93ee/pqc_scanner/internal/config"
	"github.com/mmd93ee/pqc_scanner/internal/netinfo"
	"github.com/mmd93ee/pqc_scanner/internal/scanner"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	if err := run(os.Args[1:]); err != nil {
		if !errors.Is(err, flag.ErrHelp) {
			fmt.Fprintln(os.Stderr, "error:", err)
		}
		os.Exit(1)
	}
}

func run(args []string) error {
	fs := flag.NewFlagSet("pqc_scanner", flag.ContinueOnError)
	configPath := fs.String("config", "", "path to a JSON config file listing networks and ports (default: local networks)")
	timeout := fs.Duration("timeout", time.Second, "per-connection timeout")
	concurrency := fs.Int("concurrency", 256, "maximum connections in flight")
	maxHosts := fs.Int("max-hosts", 65536, "refuse to scan more than this many hosts in total")
	showVersion := fs.Bool("version", false, "print version and exit")
	verbose := fs.Bool("v", false, "verbose output")
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "Usage: pqc_scanner [flags]\n\nFlags:\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *showVersion {
		fmt.Println(version)
		return nil
	}
	if fs.NArg() != 0 {
		fs.Usage()
		return fmt.Errorf("unexpected arguments: %v", fs.Args())
	}

	networks, ports, err := targets(*configPath)
	if err != nil {
		return err
	}
	if *verbose {
		fmt.Fprintf(os.Stderr, "scanning networks %v on ports %v\n", networks, ports)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	s := scanner.New(scanner.Options{
		Timeout:     *timeout,
		Concurrency: *concurrency,
		MaxHosts:    *maxHosts,
		Verbose:     *verbose,
	})
	findings, err := s.Scan(ctx, networks, ports)
	for _, f := range findings {
		fmt.Println(f)
	}
	return err
}

// targets returns the networks and ports to scan: from the config file
// if one is given, otherwise this machine's local networks and the
// default ports.
func targets(configPath string) ([]netip.Prefix, []int, error) {
	if configPath != "" {
		cfg, err := config.Load(configPath)
		if err != nil {
			return nil, nil, err
		}
		nets := make([]netip.Prefix, len(cfg.Networks))
		for i, n := range cfg.Networks {
			nets[i] = n.Prefix
		}
		return nets, cfg.Ports, nil
	}
	nets, err := netinfo.LocalIPv4Networks()
	if err != nil {
		return nil, nil, fmt.Errorf("finding local networks: %w", err)
	}
	if len(nets) == 0 {
		return nil, nil, errors.New("no local IPv4 networks found; use -config to name networks to scan")
	}
	return nets, config.DefaultPorts, nil
}
