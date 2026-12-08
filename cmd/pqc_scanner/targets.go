package main

import (
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"strings"

	"github.com/mmd93ee/pqc_scanner/internal/config"
)

const targetHelp = `Targets (optional, any number):
  name                      a DNS name, on the default ports (or -ports)
  name:443                  a name on one port
  name:443,8443,8000-8100   a name on a list of ports and ranges
  name@192.0.2.10:443       connect to this address, but send the name (SNI and
                            Host header), e.g. to test a site before DNS points at it
  192.0.2.10:443            an IP address, without a name
  [2001:db8::1]:443         an IPv6 address (brackets needed with a port)

Without -config only the targets are scanned. With -config they are scanned
as well as the config's networks and hosts. With neither, this machine's
local networks are scanned.`

// parseTarget parses a command-line target (see targetHelp). ports is nil
// when the target names none.
func parseTarget(s string) (hostPlan, error) {
	orig := s
	fail := func(format string, a ...any) (hostPlan, error) {
		return hostPlan{}, fmt.Errorf("target %q: %s", orig, fmt.Sprintf(format, a...))
	}
	s = strings.TrimSpace(s)
	if s == "" {
		return fail("empty")
	}

	var h hostPlan
	name, rest, hasAt := strings.Cut(s, "@")
	if !hasAt {
		rest, name = s, ""
	}

	// Split rest into address-or-name and ports.
	var hostStr, portStr string
	switch {
	case strings.HasPrefix(rest, "["):
		end := strings.Index(rest, "]")
		if end < 0 {
			return fail("missing ]")
		}
		hostStr = rest[1:end]
		after := rest[end+1:]
		if after != "" {
			if !strings.HasPrefix(after, ":") {
				return fail("unexpected %q after ]", after)
			}
			portStr = after[1:]
		}
		if _, err := netip.ParseAddr(hostStr); err != nil {
			return fail("brackets must hold an IPv6 address")
		}
	default:
		if _, err := netip.ParseAddr(rest); err == nil {
			hostStr = rest // a bare IP, including IPv6 without a port
		} else if i := strings.LastIndex(rest, ":"); i >= 0 {
			hostStr, portStr = rest[:i], rest[i+1:]
			if strings.Contains(hostStr, ":") {
				return fail("put IPv6 addresses in brackets when giving a port, e.g. [2001:db8::1]:443")
			}
		} else {
			hostStr = rest
		}
	}

	if hasAt {
		if strings.TrimSpace(name) == "" {
			return fail("missing name before @")
		}
		addr, err := netip.ParseAddr(hostStr)
		if err != nil {
			return fail("%q after @ must be an IP address", hostStr)
		}
		h.Address = addr.Unmap()
	} else if addr, err := netip.ParseAddr(hostStr); err == nil {
		h.Address = addr.Unmap()
	} else {
		name = hostStr
	}

	if name != "" {
		name = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
		if _, err := netip.ParseAddr(name); err == nil {
			return fail("the part before @ must be a name, not an IP address")
		}
		if !config.ValidHostname(name) {
			return fail("invalid name %q", name)
		}
		h.Name = name
	}

	if portStr != "" {
		ports, err := config.ParsePorts(portStr)
		if err != nil {
			return fail("%v", err)
		}
		h.ports = ports
	} else if strings.HasSuffix(rest, ":") {
		return fail("missing port after :")
	}
	return h, nil
}

// parseTargets parses every target, filling in defaultPorts where a
// target gives none.
func parseTargets(args []string, defaultPorts []int) ([]hostPlan, error) {
	var out []hostPlan
	var errs []error
	for _, a := range args {
		h, err := parseTarget(a)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if h.ports == nil {
			h.ports = defaultPorts
		}
		out = append(out, h)
	}
	return out, errors.Join(errs...)
}

// label is how a host is shown in progress messages.
func (h hostPlan) label() string {
	switch {
	case h.Name != "" && h.Address.IsValid():
		return h.Name + "@" + h.Address.String()
	case h.Name != "":
		return h.Name
	}
	return h.Address.String()
}

// parseArgs parses flags and returns the targets, allowing flags and
// targets in any order. Everything after "--" is a target.
func parseArgs(fs *flag.FlagSet, args []string) ([]string, error) {
	var targets []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		rest := fs.Args()
		if len(rest) == 0 {
			return targets, nil
		}
		if consumed := len(args) - len(rest); consumed > 0 && args[consumed-1] == "--" {
			return append(targets, rest...), nil
		}
		targets = append(targets, rest[0])
		args = rest[1:]
	}
}
