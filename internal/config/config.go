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

// Config is the scanner configuration read from a JSON file.
type Config struct {
	// Networks are the networks to scan.
	Networks []Network `json:"networks"`
	// Ports are the TCP ports to scan on every host.
	Ports []int `json:"ports"`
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
	if len(c.Networks) == 0 {
		return errors.New(`config: "networks" must list at least one network`)
	}
	for _, n := range c.Networks {
		if !n.Prefix.IsValid() {
			return errors.New("config: invalid network entry")
		}
	}
	for _, p := range c.Ports {
		if p < 1 || p > 65535 {
			return fmt.Errorf("config: port %d out of range 1-65535", p)
		}
	}
	c.Ports = dedupe(c.Ports)
	return nil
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
