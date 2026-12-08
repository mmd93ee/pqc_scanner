// Package scanner holds the core scanning logic.
package scanner

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"sync"
	"time"
)

// Options configures a Scanner.
type Options struct {
	// Timeout is the per-connection dial timeout.
	Timeout time.Duration
	// Concurrency is the maximum number of connections in flight.
	Concurrency int
	// MaxHosts caps the total number of hosts a scan may cover, to stop
	// an oversized network from being swept by mistake.
	MaxHosts int
	Verbose  bool
}

// Finding is a single result reported by a scan.
type Finding struct {
	Addr netip.AddrPort
	Open bool
}

func (f Finding) String() string {
	state := "closed"
	if f.Open {
		state = "open"
	}
	return fmt.Sprintf("%s\t%s", f.Addr, state)
}

// Scanner runs scans against targets.
type Scanner struct {
	opts Options
	dial func(ctx context.Context, network, address string) (net.Conn, error)
}

// New returns a Scanner with the given options, filling in defaults.
func New(opts Options) *Scanner {
	if opts.Timeout <= 0 {
		opts.Timeout = time.Second
	}
	if opts.Concurrency <= 0 {
		opts.Concurrency = 256
	}
	if opts.MaxHosts <= 0 {
		opts.MaxHosts = 65536
	}
	d := &net.Dialer{Timeout: opts.Timeout}
	return &Scanner{opts: opts, dial: d.DialContext}
}

// Scan connects to every port on every host in networks and returns the
// open ones, sorted by address and port.
func (s *Scanner) Scan(ctx context.Context, networks []netip.Prefix, ports []int) ([]Finding, error) {
	if len(networks) == 0 {
		return nil, errors.New("no networks to scan")
	}
	if len(ports) == 0 {
		return nil, errors.New("no ports to scan")
	}
	total := 0
	for _, n := range networks {
		c := HostCount(n)
		if c > s.opts.MaxHosts-total {
			return nil, fmt.Errorf("networks cover more than %d hosts; narrow them or raise the limit", s.opts.MaxHosts)
		}
		total += c
	}

	targets := make(chan netip.AddrPort)
	var (
		mu       sync.Mutex
		findings []Finding
		wg       sync.WaitGroup
	)
	for i := 0; i < s.opts.Concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ap := range targets {
				if s.probe(ctx, ap) {
					mu.Lock()
					findings = append(findings, Finding{Addr: ap, Open: true})
					mu.Unlock()
				}
			}
		}()
	}

feed:
	for _, n := range networks {
		for addr := range Hosts(n) {
			for _, p := range ports {
				select {
				case targets <- netip.AddrPortFrom(addr, uint16(p)):
				case <-ctx.Done():
					break feed
				}
			}
		}
	}
	close(targets)
	wg.Wait()

	sort.Slice(findings, func(i, j int) bool {
		return findings[i].Addr.Compare(findings[j].Addr) < 0
	})
	return findings, ctx.Err()
}

func (s *Scanner) probe(ctx context.Context, ap netip.AddrPort) bool {
	ctx, cancel := context.WithTimeout(ctx, s.opts.Timeout)
	defer cancel()
	conn, err := s.dial(ctx, "tcp", net.JoinHostPort(ap.Addr().String(), strconv.Itoa(int(ap.Port()))))
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

// HostCount returns how many host addresses Hosts yields for p, saturating
// at a large value for very big networks.
func HostCount(p netip.Prefix) int {
	hostBits := p.Addr().BitLen() - p.Bits()
	if hostBits >= 31 {
		return 1 << 31
	}
	n := 1 << hostBits
	if p.Addr().Is4() && hostBits >= 2 {
		n -= 2 // network and broadcast addresses
	}
	return n
}

// Hosts yields the usable host addresses in p. For IPv4 networks larger
// than /31 the network and broadcast addresses are skipped.
func Hosts(p netip.Prefix) func(yield func(netip.Addr) bool) {
	return func(yield func(netip.Addr) bool) {
		p = p.Masked()
		addr := p.Addr()
		skipEnds := addr.Is4() && p.Bits() <= 30
		if skipEnds {
			addr = addr.Next()
		}
		for addr.IsValid() && p.Contains(addr) {
			next := addr.Next()
			if skipEnds && (!next.IsValid() || !p.Contains(next)) {
				return // addr is the broadcast address
			}
			if !yield(addr) {
				return
			}
			addr = next
		}
	}
}
