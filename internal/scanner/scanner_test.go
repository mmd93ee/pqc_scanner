package scanner

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"testing"
	"time"
)

func TestHosts(t *testing.T) {
	cases := map[string][]string{
		"10.0.0.0/30":  {"10.0.0.1", "10.0.0.2"},
		"10.0.0.0/31":  {"10.0.0.0", "10.0.0.1"},
		"10.0.0.5/32":  {"10.0.0.5"},
		"10.0.0.77/29": {"10.0.0.73", "10.0.0.74", "10.0.0.75", "10.0.0.76", "10.0.0.77", "10.0.0.78"},
	}
	for in, want := range cases {
		p := netip.MustParsePrefix(in)
		var got []string
		for a := range Hosts(p) {
			got = append(got, a.String())
		}
		if len(got) != len(want) {
			t.Errorf("%s: got %v, want %v", in, got, want)
			continue
		}
		for i := range got {
			if got[i] != want[i] {
				t.Errorf("%s: got %v, want %v", in, got, want)
				break
			}
		}
		if c := HostCount(p); c != len(want) {
			t.Errorf("%s: HostCount = %d, want %d", in, c, len(want))
		}
	}
}

func TestScanFindsOpenPort(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	open := ln.Addr().(*net.TCPAddr).Port

	// Find a port that is closed by opening and closing a listener.
	l2, _ := net.Listen("tcp", "127.0.0.1:0")
	closed := l2.Addr().(*net.TCPAddr).Port
	l2.Close()

	s := New(Options{Timeout: 500 * time.Millisecond})
	got, err := s.Scan(context.Background(), []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}, []int{open, closed})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Addr.Port() != uint16(open) {
		t.Fatalf("got %v, want only port %s open", got, strconv.Itoa(open))
	}
}

func TestScanMaxHosts(t *testing.T) {
	s := New(Options{MaxHosts: 100})
	_, err := s.Scan(context.Background(), []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}, []int{443})
	if err == nil {
		t.Fatal("expected error for too many hosts")
	}
}

func TestScanNoInput(t *testing.T) {
	s := New(Options{})
	if _, err := s.Scan(context.Background(), nil, []int{443}); err == nil {
		t.Error("expected error for no networks")
	}
	if _, err := s.Scan(context.Background(), []netip.Prefix{netip.MustParsePrefix("10.0.0.1/32")}, nil); err == nil {
		t.Error("expected error for no ports")
	}
}

func TestScanAddrs(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	open := netip.MustParseAddrPort(ln.Addr().String())
	l2, _ := net.Listen("tcp", "127.0.0.1:0")
	closed := netip.MustParseAddrPort(l2.Addr().String())
	l2.Close()

	got, err := New(Options{Timeout: 500 * time.Millisecond}).ScanAddrs(context.Background(), []netip.AddrPort{open, closed, open})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Addr != open {
		t.Fatalf("got %v, want only %v (once)", got, open)
	}
}
