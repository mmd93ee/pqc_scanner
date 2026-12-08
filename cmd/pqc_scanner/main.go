// Let the TLS client talk to old or badly configured servers so they can
// be reported rather than skipped: RSA keys under 1024 bits and
// certificates with negative serial numbers are otherwise rejected.
//go:debug rsa1024min=0
//go:debug x509negativeserial=1

// Command pqc_scanner scans networks for TCP services and reports the
// encryption each one offers, with a focus on post-quantum safety.
//
// By default it scans the IPv4 networks of this machine's interfaces on
// a set of common TLS/SSH ports. Pass -config to scan the networks and
// ports listed in a JSON file instead. Each open port is then probed to
// identify the service, its TLS versions, cipher suites, key exchange
// groups and certificate, or its SSH algorithms.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/mmd93ee/pqc_scanner/internal/config"
	"github.com/mmd93ee/pqc_scanner/internal/netinfo"
	"github.com/mmd93ee/pqc_scanner/internal/probe"
	"github.com/mmd93ee/pqc_scanner/internal/resolve"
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
	configPath := fs.String("config", "", "path to a JSON config file listing networks, hosts and ports (default: local networks)")
	dnsServer := fs.String("dns-server", "", "DNS server for name and reverse lookups, as ip or ip:port (default: config's dns_server, else the system resolver)")
	dnsTimeout := fs.Duration("dns-timeout", 3*time.Second, "timeout for each DNS lookup")
	noReverse := fs.Bool("no-reverse-dns", false, "do not look up DNS names for the addresses found")
	portsFlag := fs.String("ports", "", "ports for targets that give none, as a list such as 22,443,8000-8100; also replaces the config's top-level ports")
	timeout := fs.Duration("timeout", time.Second, "per-connection timeout for the port scan")
	concurrency := fs.Int("concurrency", 256, "maximum connections in flight during the port scan")
	portsOnly := fs.Bool("ports-only", false, "only list open ports; do not probe services")
	probeTimeout := fs.Duration("probe-timeout", 5*time.Second, "per-connection timeout when probing a service")
	bannerTimeout := fs.Duration("banner-timeout", 2*time.Second, "how long to wait for a service to send a greeting")
	probeConcurrency := fs.Int("probe-concurrency", 32, "maximum ports probed at once")
	jsonOut := fs.Bool("json", false, "write results as JSON")
	maxHosts := fs.Int("max-hosts", 65536, "refuse to scan more than this many hosts in total")
	showVersion := fs.Bool("version", false, "print version and exit")
	verbose := fs.Bool("v", false, "verbose output")
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "Usage: pqc_scanner [flags] [target ...]\n\n%s\n\nFlags:\n", targetHelp)
		fs.PrintDefaults()
	}
	targetArgs, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if *showVersion {
		fmt.Println(version)
		return nil
	}

	var portsOverride []int
	if *portsFlag != "" {
		if portsOverride, err = config.ParsePorts(*portsFlag); err != nil {
			return fmt.Errorf("-ports: %w", err)
		}
	}
	pl, err := loadPlan(*configPath, len(targetArgs) > 0, portsOverride)
	if err != nil {
		return err
	}
	cliHosts, err := parseTargets(targetArgs, pl.ports)
	if err != nil {
		return err
	}
	pl.hosts = append(pl.hosts, cliHosts...)
	if *dnsServer != "" {
		pl.dnsServer = *dnsServer
	}
	dnsAddr, err := config.DNSServerAddr(pl.dnsServer)
	if err != nil {
		return err
	}
	res := resolve.New(dnsAddr, *dnsTimeout)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	logf := func(format string, a ...any) {
		if *verbose {
			fmt.Fprintf(os.Stderr, format+"\n", a...)
		}
	}

	// Look up each host name.
	var (
		hostTargets []probe.Target // every name/address/port to check
		unresolved  []probe.Result
	)
	for _, h := range pl.hosts {
		addrs := []netip.Addr{h.Address}
		if !h.Address.IsValid() {
			var lookupErr error
			addrs, lookupErr = res.Lookup(ctx, h.Name)
			if lookupErr != nil {
				fmt.Fprintf(os.Stderr, "warning: cannot look up %s: %v\n", h.Name, lookupErr)
				unresolved = append(unresolved, probe.Result{Hostname: h.Name, Service: "unknown", Error: "DNS lookup failed: " + lookupErr.Error()})
				continue
			}
		}
		logf("%s -> %v on ports %v", h.label(), addrs, h.ports)
		for _, a := range addrs {
			for _, port := range h.ports {
				hostTargets = append(hostTargets, probe.Target{Addr: netip.AddrPortFrom(a, uint16(port)), Name: h.Name})
			}
		}
	}

	s := scanner.New(scanner.Options{
		Timeout:     *timeout,
		Concurrency: *concurrency,
		MaxHosts:    *maxHosts,
		Verbose:     *verbose,
	})

	// Port scan: networks, then the hosts' addresses.
	var targets []probe.Target
	var scanErr error
	if len(pl.networks) > 0 {
		logf("scanning networks %v on ports %v", pl.networks, pl.ports)
		findings, err := s.Scan(ctx, pl.networks, pl.ports)
		scanErr = err
		for _, f := range findings {
			targets = append(targets, probe.Target{Addr: f.Addr})
		}
	}
	if len(hostTargets) > 0 && scanErr == nil {
		addrs := make([]netip.AddrPort, len(hostTargets))
		for i, t := range hostTargets {
			addrs[i] = t.Addr
		}
		findings, err := s.ScanAddrs(ctx, addrs)
		scanErr = err
		open := map[netip.AddrPort]bool{}
		for _, f := range findings {
			open[f.Addr] = true
		}
		for _, t := range hostTargets {
			if open[t.Addr] {
				targets = append(targets, t)
			}
		}
	}
	logf("found %d open ports", len(targets))

	var results []probe.Result
	if *portsOnly {
		for _, t := range targets {
			results = append(results, probe.Result{Addr: t.Addr, Hostname: t.Name})
		}
	} else {
		logf("probing %d services", len(targets))
		results = probe.ProbeAll(ctx, targets, probe.Options{
			Timeout:       *probeTimeout,
			BannerTimeout: *bannerTimeout,
		}, *probeConcurrency)
	}

	if !*noReverse && len(results) > 0 {
		var addrs []netip.Addr
		seen := map[netip.Addr]bool{}
		for _, r := range results {
			if a := r.Addr.Addr(); !seen[a] {
				seen[a] = true
				addrs = append(addrs, a)
			}
		}
		logf("looking up reverse DNS for %d addresses", len(addrs))
		names := res.ReverseAll(ctx, addrs, 16)
		for i := range results {
			results[i].ReverseDNS = names[results[i].Addr.Addr()]
		}
	}
	results = append(results, unresolved...)

	switch {
	case *portsOnly && *jsonOut:
		type openPort struct {
			Addr       string   `json:"address"`
			Hostname   string   `json:"hostname,omitempty"`
			ReverseDNS []string `json:"reverse_dns,omitempty"`
			Error      string   `json:"error,omitempty"`
		}
		out := []openPort{}
		for _, r := range results {
			op := openPort{Hostname: r.Hostname, ReverseDNS: r.ReverseDNS, Error: r.Error}
			if r.Addr.IsValid() {
				op.Addr = r.Addr.String()
			}
			out = append(out, op)
		}
		err = writeJSON(out)
	case *portsOnly:
		for _, r := range results {
			if !r.Addr.IsValid() {
				fmt.Printf("%s\terror\t%s\n", r.Hostname, r.Error)
				continue
			}
			line := r.Addr.String() + "\topen"
			if r.Hostname != "" {
				line += "\t" + r.Hostname
			}
			if len(r.ReverseDNS) > 0 {
				line += "\t(reverse DNS: " + strings.Join(r.ReverseDNS, ", ") + ")"
			}
			fmt.Println(line)
		}
	case *jsonOut:
		if results == nil {
			results = []probe.Result{}
		}
		err = writeJSON(results)
	default:
		probe.WriteText(os.Stdout, results)
	}
	if err != nil {
		return err
	}
	if scanErr != nil {
		return scanErr
	}
	return ctx.Err()
}

func writeJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// plan is what to scan.
type plan struct {
	networks  []netip.Prefix
	ports     []int
	hosts     []hostPlan
	dnsServer string
}

type hostPlan struct {
	Name    string
	Address netip.Addr
	ports   []int
}

// loadPlan reads the config file if one is given. Otherwise, if there are
// command-line targets, it plans only those (added by the caller);
// failing that, it plans a scan of this machine's local networks. ports,
// if set, replaces the top-level and default ports.
func loadPlan(configPath string, haveTargets bool, ports []int) (*plan, error) {
	if configPath != "" {
		cfg, err := config.Load(configPath)
		if err != nil {
			return nil, err
		}
		if ports != nil {
			cfg.Ports = ports
		}
		pl := &plan{ports: cfg.Ports, dnsServer: cfg.DNSServer}
		for _, n := range cfg.Networks {
			pl.networks = append(pl.networks, n.Prefix)
		}
		for _, h := range cfg.Hosts {
			pl.hosts = append(pl.hosts, hostPlan{Name: h.Name, Address: h.Address, ports: cfg.HostPorts(h)})
		}
		return pl, nil
	}
	if ports == nil {
		ports = config.DefaultPorts
	}
	if haveTargets {
		return &plan{ports: ports}, nil
	}
	nets, err := netinfo.LocalIPv4Networks()
	if err != nil {
		return nil, fmt.Errorf("finding local networks: %w", err)
	}
	if len(nets) == 0 {
		return nil, errors.New("no local IPv4 networks found; give targets or use -config")
	}
	return &plan{networks: nets, ports: ports}, nil
}
