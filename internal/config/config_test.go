package config

import (
	"reflect"
	"testing"
)

func TestParse(t *testing.T) {
	data := []byte(`{
		"networks": [
			"192.168.1.17/24",
			{"network": "10.0.0.0", "subnet": "255.255.255.128"},
			{"network": "172.16.5.0", "subnet": 28},
			{"network": "172.16.6.0", "subnet": "/30"}
		],
		"ports": [443, 8443, 443]
	}`)
	c, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, n := range c.Networks {
		got = append(got, n.String())
	}
	want := []string{"192.168.1.0/24", "10.0.0.0/25", "172.16.5.0/28", "172.16.6.0/30"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("networks = %v, want %v", got, want)
	}
	if !reflect.DeepEqual(c.Ports, PortList{443, 8443}) {
		t.Errorf("ports = %v, want [443 8443]", c.Ports)
	}
}

func TestParseDefaultPorts(t *testing.T) {
	c, err := Parse([]byte(`{"networks": ["10.0.0.0/30"]}`))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual([]int(c.Ports), DefaultPorts) {
		t.Errorf("ports = %v, want defaults %v", c.Ports, DefaultPorts)
	}
}

func TestParseErrors(t *testing.T) {
	cases := map[string]string{
		"no networks":      `{"ports": [443]}`,
		"ip as host":       `{"hosts": ["192.0.2.1"]}`,
		"bad host name":    `{"hosts": ["not a name"]}`,
		"empty host":       `{"hosts": [""]}`,
		"host bad port":    `{"hosts": [{"name": "a.example", "ports": [0]}]}`,
		"host bad address": `{"hosts": [{"name": "a.example", "address": "nope"}]}`,
		"host unknown key": `{"hosts": [{"name": "a.example", "port": [443]}]}`,
		"bad dns server":   `{"hosts": ["a.example"], "dns_server": "dns.example"}`,
		"bad cidr":         `{"networks": ["10.0.0.0/33"]}`,
		"bad mask":         `{"networks": [{"network": "10.0.0.0", "subnet": "255.0.255.0"}]}`,
		"missing subnet":   `{"networks": [{"network": "10.0.0.0"}]}`,
		"bad port":         `{"networks": ["10.0.0.0/30"], "ports": [70000]}`,
		"port zero":        `{"networks": ["10.0.0.0/30"], "ports": [0]}`,
		"range reversed":   `{"networks": ["10.0.0.0/30"], "ports": ["100-90"]}`,
		"range too high":   `{"networks": ["10.0.0.0/30"], "ports": ["65530-65536"]}`,
		"range garbage":    `{"networks": ["10.0.0.0/30"], "ports": ["80-abc"]}`,
		"open range":       `{"networks": ["10.0.0.0/30"], "ports": ["80-"]}`,
		"bool port":        `{"networks": ["10.0.0.0/30"], "ports": [true]}`,
		"ports not a list": `{"networks": ["10.0.0.0/30"], "ports": "443"}`,
		"unknown field":    `{"networks": ["10.0.0.0/30"], "port": [443]}`,
		"unknown in entry": `{"networks": [{"network": "10.0.0.0", "subnet": 24, "x": 1}]}`,
	}
	for name, in := range cases {
		if _, err := Parse([]byte(in)); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestParsePortRanges(t *testing.T) {
	c, err := Parse([]byte(`{
		"networks": ["10.0.0.0/30"],
		"ports": [22, "443", "8000-8003", " 9000 - 9001 ", "8002-8004", "65535-65535"]
	}`))
	if err != nil {
		t.Fatal(err)
	}
	want := PortList{22, 443, 8000, 8001, 8002, 8003, 9000, 9001, 8004, 65535}
	if !reflect.DeepEqual(c.Ports, want) {
		t.Errorf("ports = %v, want %v", c.Ports, want)
	}
}

func TestParseHosts(t *testing.T) {
	c, err := Parse([]byte(`{
		"hosts": [
			"WWW.Example.com.",
			{"name": "api.example.com", "ports": [8443, "9000-9001"]},
			{"name": "staging.example.com", "address": "127.0.0.1"}
		],
		"ports": [443],
		"dns_server": "192.0.2.53"
	}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Networks) != 0 || len(c.Hosts) != 3 {
		t.Fatalf("networks = %v, hosts = %v", c.Networks, c.Hosts)
	}
	if c.Hosts[0].Name != "www.example.com" {
		t.Errorf("name = %q, want lower case without trailing dot", c.Hosts[0].Name)
	}
	if got := c.HostPorts(c.Hosts[0]); !reflect.DeepEqual(got, []int{443}) {
		t.Errorf("www ports = %v, want top-level [443]", got)
	}
	if got := c.HostPorts(c.Hosts[1]); !reflect.DeepEqual(got, []int{8443, 9000, 9001}) {
		t.Errorf("api ports = %v", got)
	}
	if c.Hosts[2].Address.String() != "127.0.0.1" {
		t.Errorf("address = %v", c.Hosts[2].Address)
	}
	if addr, _ := DNSServerAddr(c.DNSServer); addr != "192.0.2.53:53" {
		t.Errorf("dns server = %q, want 192.0.2.53:53", addr)
	}
}

func TestDNSServerAddr(t *testing.T) {
	for in, want := range map[string]string{"": "", "10.0.0.1": "10.0.0.1:53", "10.0.0.1:5353": "10.0.0.1:5353", "::1": "[::1]:53", "[::1]:5353": "[::1]:5353"} {
		if got, err := DNSServerAddr(in); err != nil || got != want {
			t.Errorf("DNSServerAddr(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
}

func TestParsePorts(t *testing.T) {
	got, err := ParsePorts("443, 8443,8000-8002,443")
	if err != nil {
		t.Fatal(err)
	}
	if want := []int{443, 8443, 8000, 8001, 8002}; !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	for _, bad := range []string{"", "443,", "abc", "0", "10-5", "70000"} {
		if _, err := ParsePorts(bad); err == nil {
			t.Errorf("ParsePorts(%q): expected error", bad)
		}
	}
}
