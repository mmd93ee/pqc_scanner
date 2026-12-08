// Command pqc_testbed runs fake services on this machine for testing
// pqc_scanner. Each profile is either a good post-quantum setup (pq-ok)
// or has one specific weakness. Services run on the standard ports by
// default; use -port-offset to move them above 1024 so root is not
// needed.
//
// Examples:
//
//	pqc_testbed -list
//	pqc_testbed -profile pq-ok -port-offset 10000
//	pqc_testbed -profile no-pq-kex -port-offset 10000 -write-config testbed.json
//	pqc_testbed -serve 9443=https:legacy-tls,9022=ssh:pq-ok,9025=smtp:plaintext
//	pqc_testbed -matrix 20000
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"

	"github.com/mmd93ee/pqc_scanner/internal/testbed"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		if !errors.Is(err, flag.ErrHelp) {
			fmt.Fprintln(os.Stderr, "error:", err)
		}
		os.Exit(1)
	}
}

// spec is one service to start.
type spec struct {
	port     int
	protocol string
	profile  *testbed.Profile
}

func run(args []string) error {
	fs := flag.NewFlagSet("pqc_testbed", flag.ContinueOnError)
	profileName := fs.String("profile", "pq-ok", "profile for the standard ports (see -list)")
	listen := fs.String("listen", "127.0.0.1", "address to listen on")
	offset := fs.Int("port-offset", 0, "add this to every standard port (e.g. 10000 puts HTTPS on 10443)")
	serve := fs.String("serve", "", "run only these services: comma-separated port=protocol[:profile]")
	matrix := fs.Int("matrix", 0, "run every profile at once from this base port: profile N gets https, ssh and smtp on base+10N, +1 and +2")
	writeConfig := fs.String("write-config", "", "write a pqc_scanner config file for the running services to this path")
	list := fs.Bool("list", false, "list profiles and protocols, then exit")
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "Usage: pqc_testbed [flags]\n\nRuns fake services on this machine for testing pqc_scanner.\n\nFlags:\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		fs.Usage()
		return fmt.Errorf("unexpected arguments: %v", fs.Args())
	}
	if *list {
		printProfiles()
		return nil
	}
	if net.ParseIP(*listen) == nil {
		return fmt.Errorf("-listen must be an IP address, got %q", *listen)
	}

	defaultProfile, err := testbed.Lookup(*profileName)
	if err != nil {
		return err
	}
	var specs []spec
	switch {
	case *serve != "" && *matrix != 0:
		return errors.New("use only one of -serve and -matrix")
	case *serve != "":
		specs, err = parseServe(*serve, defaultProfile)
	case *matrix != 0:
		specs, err = matrixSpecs(*matrix)
	default:
		specs, err = standardSpecs(defaultProfile, *offset)
	}
	if err != nil {
		return err
	}

	var running []*testbed.Instance
	defer func() {
		for _, in := range running {
			in.Close()
		}
	}()
	for _, s := range specs {
		addr := net.JoinHostPort(*listen, strconv.Itoa(s.port))
		in, err := testbed.Start(addr, s.protocol, s.profile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "skipping %s %s: %v%s\n", addr, s.protocol, err, bindHint(err, s.port))
			continue
		}
		running = append(running, in)
	}
	if len(running) == 0 {
		return errors.New("no services could be started")
	}

	printRunning(running)
	if *writeConfig != "" {
		if err := writeScannerConfig(*writeConfig, *listen, running); err != nil {
			return err
		}
		fmt.Printf("\nWrote scanner config to %s\n", *writeConfig)
	}
	fmt.Println("\nPress Ctrl-C to stop.")

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	<-sig
	return nil
}

func standardSpecs(p *testbed.Profile, offset int) ([]spec, error) {
	var out []spec
	for _, s := range testbed.StandardServices {
		port := s.Port + offset
		if port < 1 || port > 65535 {
			return nil, fmt.Errorf("-port-offset %d moves port %d out of range", offset, s.Port)
		}
		out = append(out, spec{port, s.Protocol, p})
	}
	return out, nil
}

func matrixSpecs(base int) ([]spec, error) {
	names := testbed.ProfileNames()
	if base < 1 || base+10*len(names) > 65535 {
		return nil, fmt.Errorf("-matrix base port %d out of range", base)
	}
	var out []spec
	for i, name := range names {
		p := testbed.Profiles[name]
		port := base + 10*i
		out = append(out, spec{port, "https", p}, spec{port + 1, "ssh", p}, spec{port + 2, "smtp", p})
	}
	return out, nil
}

// parseServe parses "9443=https:legacy-tls,9022=ssh".
func parseServe(s string, def *testbed.Profile) ([]spec, error) {
	var out []spec
	for _, item := range strings.Split(s, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		portStr, rest, ok := strings.Cut(item, "=")
		if !ok {
			return nil, fmt.Errorf("-serve entry %q: want port=protocol[:profile]", item)
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			return nil, fmt.Errorf("-serve entry %q: invalid port", item)
		}
		proto, profName, hasProfile := strings.Cut(rest, ":")
		p := def
		if hasProfile {
			if p, err = testbed.Lookup(profName); err != nil {
				return nil, fmt.Errorf("-serve entry %q: %w", item, err)
			}
		}
		out = append(out, spec{port, strings.ToLower(proto), p})
	}
	if len(out) == 0 {
		return nil, errors.New("-serve lists no services")
	}
	return out, nil
}

func bindHint(err error, port int) string {
	switch {
	case port < 1024 && errors.Is(err, syscall.EACCES):
		return " (ports below 1024 need root: try -port-offset 10000)"
	case errors.Is(err, syscall.EADDRINUSE):
		return " (port already in use)"
	}
	return ""
}

func printProfiles() {
	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "PROFILE\tDESCRIPTION")
	for _, name := range testbed.ProfileNames() {
		p := testbed.Profiles[name]
		fmt.Fprintf(w, "%s\t%s\n", name, p.Description)
		fmt.Fprintf(w, "\t  scanner should report: %s\n", p.Expect)
	}
	w.Flush()
	fmt.Printf("\nProtocols: %s\n", strings.Join(testbed.Protocols, ", "))
	fmt.Println("\nStandard ports:")
	for _, s := range testbed.StandardServices {
		fmt.Printf("  %5d  %s\n", s.Port, s.Protocol)
	}
}

func printRunning(running []*testbed.Instance) {
	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "ADDRESS\tPROTOCOL\tPROFILE")
	seen := map[string]bool{}
	var profiles []string
	for _, in := range running {
		fmt.Fprintf(w, "%s\t%s\t%s\n", in.Addr, in.Protocol, in.Profile.Name)
		if !seen[in.Profile.Name] {
			seen[in.Profile.Name] = true
			profiles = append(profiles, in.Profile.Name)
		}
	}
	w.Flush()
	fmt.Println()
	for _, name := range profiles {
		p := testbed.Profiles[name]
		fmt.Printf("%s: %s\n  scanner should report: %s\n", name, p.Description, p.Expect)
	}
}

func writeScannerConfig(path, listen string, running []*testbed.Instance) error {
	bits := 32
	if strings.Contains(listen, ":") {
		bits = 128
	}
	var ports []int
	for _, in := range running {
		_, portStr, _ := net.SplitHostPort(in.Addr)
		port, _ := strconv.Atoi(portStr)
		ports = append(ports, port)
	}
	sort.Ints(ports)
	cfg := map[string]any{
		"networks": []string{fmt.Sprintf("%s/%d", listen, bits)},
		"ports":    ports,
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}
