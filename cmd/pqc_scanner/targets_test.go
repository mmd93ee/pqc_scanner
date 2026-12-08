package main

import (
	"flag"
	"io"
	"reflect"
	"testing"
)

func TestParseTarget(t *testing.T) {
	cases := []struct {
		in    string
		name  string
		addr  string
		ports []int
	}{
		{"www.example.com", "www.example.com", "", nil},
		{"WWW.Example.com.:443", "www.example.com", "", []int{443}},
		{"mail.example.com:25,465,587", "mail.example.com", "", []int{25, 465, 587}},
		{"app.example.com:8000-8002", "app.example.com", "", []int{8000, 8001, 8002}},
		{"site.example.com@192.0.2.10:443", "site.example.com", "192.0.2.10", []int{443}},
		{"site.example.com@192.0.2.10", "site.example.com", "192.0.2.10", nil},
		{"site.example.com@[2001:db8::1]:443", "site.example.com", "2001:db8::1", []int{443}},
		{"192.0.2.10:22", "", "192.0.2.10", []int{22}},
		{"192.0.2.10", "", "192.0.2.10", nil},
		{"[2001:db8::1]:443", "", "2001:db8::1", []int{443}},
		{"2001:db8::1", "", "2001:db8::1", nil},
		{"localhost:10443", "localhost", "", []int{10443}},
	}
	for _, c := range cases {
		h, err := parseTarget(c.in)
		if err != nil {
			t.Errorf("%q: %v", c.in, err)
			continue
		}
		var addr string
		if h.Address.IsValid() {
			addr = h.Address.String()
		}
		if h.Name != c.name || addr != c.addr || !reflect.DeepEqual(h.ports, c.ports) {
			t.Errorf("%q = name %q addr %q ports %v; want %q %q %v", c.in, h.Name, addr, h.ports, c.name, c.addr, c.ports)
		}
	}
}

func TestParseTargetErrors(t *testing.T) {
	for _, in := range []string{
		"", "bad name:443", "example.com:", "example.com:0", "example.com:abc",
		"example.com:10-5", "2001:db8::1:443x", "[2001:db8::1", "[example.com]:443",
		"@192.0.2.1:443", "example.com@notanip:443", "192.0.2.1@192.0.2.2:443",
		"example.com:443,",
	} {
		if h, err := parseTarget(in); err == nil {
			t.Errorf("%q: expected error, got %+v", in, h)
		}
	}
}

func TestParseTargetsDefaultPorts(t *testing.T) {
	hs, err := parseTargets([]string{"a.example.com", "b.example.com:22"}, []int{443, 8443})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(hs[0].ports, []int{443, 8443}) || !reflect.DeepEqual(hs[1].ports, []int{22}) {
		t.Errorf("ports = %v, %v", hs[0].ports, hs[1].ports)
	}
	if _, err := parseTargets([]string{"ok.example.com", "bad name", "x:0"}, nil); err == nil {
		t.Error("expected errors")
	}
}

func TestParseArgsInterspersed(t *testing.T) {
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	v := fs.Bool("v", false, "")
	cfg := fs.String("config", "", "")
	targets, err := parseArgs(fs, []string{"-v", "a.example.com", "-config", "c.json", "b.example.com:443", "--", "-odd", "c.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if !*v || *cfg != "c.json" {
		t.Errorf("v = %v, config = %q", *v, *cfg)
	}
	if want := []string{"a.example.com", "b.example.com:443", "-odd", "c.example.com"}; !reflect.DeepEqual(targets, want) {
		t.Errorf("targets = %v, want %v", targets, want)
	}
}
