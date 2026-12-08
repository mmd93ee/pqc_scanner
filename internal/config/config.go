// Package config loads and validates scanner configuration.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

// DefaultPorts are scanned when no ports are configured. They are common
// TCP ports for services that use TLS or SSH.
var DefaultPorts = []int{22, 443, 465, 636, 993, 995, 8443}

// Config is the scanner configuration read from a JSON file. At least one
// of Networks and Hosts must be given.
type Config struct {
	// Networks are the networks to scan.
	Networks []Network `json:"networks"`
	// Hosts are DNS names to scan. Each is looked up and its addresses
	// scanned, and the name is sent as the TLS server name (SNI) and the
	// HTTP Host header, so services behind a proxy that routes by name
	// are reached.
	Hosts []Host `json:"hosts"`
	// Ports are the TCP ports to scan on every network, and on every host
	// that does not list its own.
	Ports PortList `json:"ports"`
	// DNSServer is the DNS server for name and reverse lookups, as
	// "ip" or "ip:port". Empty means the system resolver.
	DNSServer string `json:"dns_server"`
}

// Host is a DNS name to scan. In JSON it is either a name string
// ("www.example.com") or an object:
//
//	{"name": "www.example.com", "ports": [443, "8000-8100"], "address": "192.0.2.10"}
//
// ports overrides the top-level ports for this host. address skips the
// DNS lookup and connects there instead, still sending the name, which is
// useful for testing a site before DNS points at it.
type Host struct {
	Name    string     `json:"name"`
	Ports   PortList   `json:"ports,omitempty"`
	Address netip.Addr `json:"address,omitempty"`
}

// UnmarshalJSON accepts a name string or an object.
func (h *Host) UnmarshalJSON(data []byte) error {
	data = bytes.TrimSpace(data)
	if len(data) > 0 && data[0] == '"' {
		*h = Host{}
		return json.Unmarshal(data, &h.Name)
	}
	type plain Host
	var v plain
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&v); err != nil {
		return fmt.Errorf("invalid host entry: %w", err)
	}
	*h = Host(v)
	return nil
}

// ValidHostname reports whether name looks like a DNS name.
func ValidHostname(name string) bool { return validHostname(name) }

func validHostname(name string) bool {
	name = strings.TrimSuffix(name, ".")
	if name == "" || len(name) > 253 {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
				return false
			}
		}
	}
	return true
}

// DNSServerAddr returns the DNS server as host:port, adding port 53 if
// none is given, or "" for the system resolver.
func DNSServerAddr(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", nil
	}
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.String(), nil
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return netip.AddrPortFrom(a, 53).String(), nil
	}
	return "", fmt.Errorf("invalid DNS server %q: want an IP address, optionally with :port", s)
}

// PortList is a list of TCP ports. In JSON each entry is a port number
// (443), a port as a string ("443"), or an inclusive range as a string
// ("8000-8100"). Ranges are expanded when the list is read.
type PortList []int

// UnmarshalJSON reads port numbers and "start-end" ranges.
func (pl *PortList) UnmarshalJSON(data []byte) error {
	var entries []json.RawMessage
	if err := json.Unmarshal(data, &entries); err != nil {
		return fmt.Errorf(`"ports" must be a list: %w`, err)
	}
	var out []int
	for _, raw := range entries {
		var num int
		if err := json.Unmarshal(raw, &num); err == nil {
			if err := checkPort(num); err != nil {
				return err
			}
			out = append(out, num)
			continue
		}
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			return fmt.Errorf("invalid port entry %s: must be a number or a \"start-end\" range", raw)
		}
		ports, err := parsePortSpec(s)
		if err != nil {
			return err
		}
		out = append(out, ports...)
	}
	*pl = out
	return nil
}

// ParsePorts parses a comma-separated list of ports and ranges, such as
// "443,8443,8000-8100", removing duplicates.
func ParsePorts(s string) ([]int, error) {
	var out []int
	for _, part := range strings.Split(s, ",") {
		if strings.TrimSpace(part) == "" {
			return nil, fmt.Errorf("invalid port list %q", s)
		}
		ports, err := parsePortSpec(part)
		if err != nil {
			return nil, err
		}
		out = append(out, ports...)
	}
	return dedupe(out), nil
}

// parsePortSpec parses "443" or "8000-8100" into the ports it covers.
func parsePortSpec(spec string) ([]int, error) {
	s := strings.TrimSpace(spec)
	lo, hi, isRange := strings.Cut(s, "-")
	start, err := strconv.Atoi(strings.TrimSpace(lo))
	if err != nil {
		return nil, fmt.Errorf("invalid port %q", spec)
	}
	end := start
	if isRange {
		if end, err = strconv.Atoi(strings.TrimSpace(hi)); err != nil {
			return nil, fmt.Errorf("invalid port range %q", spec)
		}
	}
	if err := checkPort(start); err != nil {
		return nil, err
	}
	if err := checkPort(end); err != nil {
		return nil, err
	}
	if start > end {
		return nil, fmt.Errorf("invalid port range %q: start is greater than end", spec)
	}
	ports := make([]int, 0, end-start+1)
	for p := start; p <= end; p++ {
		ports = append(ports, p)
	}
	return ports, nil
}

func checkPort(p int) error {
	if p < 1 || p > 65535 {
		return fmt.Errorf("port %d out of range 1-65535", p)
	}
	return nil
}

// Network is a network address with its subnet. In JSON it is either a
// CIDR string ("192.168.1.0/24") or an object with "network" and
// "subnet" fields, where subnet is a dotted mask ("255.255.255.0") or a
// prefix length ("24" or 24).
type Network struct {
	Prefix netip.Prefix
}

func (n Network) String() string { return n.Prefix.String() }

// MarshalJSON writes the network as a CIDR string.
func (n Network) MarshalJSON() ([]byte, error) {
	return json.Marshal(n.Prefix.String())
}

// UnmarshalJSON accepts either a CIDR string or a {"network","subnet"} object.
func (n *Network) UnmarshalJSON(data []byte) error {
	data = bytes.TrimSpace(data)
	if len(data) > 0 && data[0] == '"' {
		var s string
		if err := json.Unmarshal(data, &s); err != nil {
			return err
		}
		p, err := netip.ParsePrefix(strings.TrimSpace(s))
		if err != nil {
			return fmt.Errorf("invalid network %q: %w", s, err)
		}
		n.Prefix = p.Masked()
		return nil
	}

	var obj struct {
		Network string          `json:"network"`
		Subnet  json.RawMessage `json:"subnet"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&obj); err != nil {
		return fmt.Errorf("invalid network entry: %w", err)
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(obj.Network))
	if err != nil {
		return fmt.Errorf("invalid network address %q: %w", obj.Network, err)
	}
	addr = addr.Unmap()
	bits, err := parseSubnet(obj.Subnet, addr)
	if err != nil {
		return fmt.Errorf("network %s: %w", addr, err)
	}
	p, err := addr.Prefix(bits)
	if err != nil {
		return fmt.Errorf("network %s: %w", addr, err)
	}
	n.Prefix = p
	return nil
}

// parseSubnet turns a subnet value (dotted mask, or prefix length as a
// number or string) into a prefix length for addr.
func parseSubnet(raw json.RawMessage, addr netip.Addr) (int, error) {
	if len(raw) == 0 {
		return 0, errors.New(`missing "subnet"`)
	}
	var num int
	if err := json.Unmarshal(raw, &num); err == nil {
		return checkBits(num, addr)
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return 0, fmt.Errorf("subnet must be a mask or prefix length: %w", err)
	}
	s = strings.TrimPrefix(strings.TrimSpace(s), "/")
	if num, err := strconv.Atoi(s); err == nil {
		return checkBits(num, addr)
	}
	mask, err := netip.ParseAddr(s)
	if err != nil || !mask.Is4() || !addr.Is4() {
		return 0, fmt.Errorf("invalid subnet %q", s)
	}
	b := mask.As4()
	ones, total := net.IPv4Mask(b[0], b[1], b[2], b[3]).Size()
	if total == 0 {
		return 0, fmt.Errorf("subnet %q is not a contiguous mask", s)
	}
	return ones, nil
}

func checkBits(bits int, addr netip.Addr) (int, error) {
	if bits < 0 || bits > addr.BitLen() {
		return 0, fmt.Errorf("prefix length %d out of range for %s", bits, addr)
	}
	return bits, nil
}

// Load reads and validates a JSON config file. Unknown fields are rejected
// so typos are caught early. If no ports are given, DefaultPorts is used.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading config: %w", err)
	}
	return Parse(data)
}

// Parse decodes and validates JSON config data.
func Parse(data []byte) (*Config, error) {
	var c Config
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("parsing config: %w", err)
	}
	if len(c.Ports) == 0 {
		c.Ports = append([]int(nil), DefaultPorts...)
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

// Validate checks that the config is usable.
func (c *Config) Validate() error {
	if len(c.Networks) == 0 && len(c.Hosts) == 0 {
		return errors.New(`config: list at least one entry in "networks" or "hosts"`)
	}
	for _, n := range c.Networks {
		if !n.Prefix.IsValid() {
			return errors.New("config: invalid network entry")
		}
	}
	for _, p := range c.Ports {
		if err := checkPort(p); err != nil {
			return fmt.Errorf("config: %w", err)
		}
	}
	c.Ports = dedupe(c.Ports)
	for i := range c.Hosts {
		h := &c.Hosts[i]
		h.Name = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h.Name), "."))
		if _, err := netip.ParseAddr(h.Name); err == nil {
			return fmt.Errorf(`config: host %q is an IP address; put it in "networks" as %s/32, or give a name`, h.Name, h.Name)
		}
		if !validHostname(h.Name) {
			return fmt.Errorf("config: invalid host name %q", h.Name)
		}
		for _, p := range h.Ports {
			if err := checkPort(p); err != nil {
				return fmt.Errorf("config: host %s: %w", h.Name, err)
			}
		}
		h.Ports = dedupe(h.Ports)
		if h.Address.IsValid() {
			h.Address = h.Address.Unmap()
		}
	}
	if _, err := DNSServerAddr(c.DNSServer); err != nil {
		return fmt.Errorf("config: %w", err)
	}
	return nil
}

// HostPorts returns the ports to scan on h: its own, or the top-level ones.
func (c *Config) HostPorts(h Host) []int {
	if len(h.Ports) > 0 {
		return h.Ports
	}
	return c.Ports
}

func dedupe(ports []int) []int {
	seen := make(map[int]bool, len(ports))
	out := ports[:0]
	for _, p := range ports {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}
