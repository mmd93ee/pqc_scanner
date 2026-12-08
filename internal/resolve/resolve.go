// Package resolve looks up DNS names and reverse (PTR) names, through the
// system resolver or a chosen DNS server.
package resolve

import (
	"context"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"
)

// Resolver does forward and reverse lookups.
type Resolver struct {
	r       *net.Resolver
	timeout time.Duration
}

// New returns a Resolver. server is "ip:port" for a specific DNS server,
// or "" for the system resolver. timeout bounds each lookup.
func New(server string, timeout time.Duration) *Resolver {
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	r := net.DefaultResolver
	if server != "" {
		r = &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, network, server)
			},
		}
	}
	return &Resolver{r: r, timeout: timeout}
}

// Lookup returns the IPv4 and IPv6 addresses for name, IPv4 first.
func (r *Resolver) Lookup(ctx context.Context, name string) ([]netip.Addr, error) {
	ctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	addrs, err := r.r.LookupNetIP(ctx, "ip", name)
	if err != nil {
		return nil, err
	}
	seen := map[netip.Addr]bool{}
	var out []netip.Addr
	for _, a := range addrs {
		a = a.Unmap()
		if !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Is4() && !out[j].Is4() })
	return out, nil
}

// Reverse returns the PTR names for addr, without trailing dots, or nil.
func (r *Resolver) Reverse(ctx context.Context, addr netip.Addr) []string {
	ctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	names, err := r.r.LookupAddr(ctx, addr.String())
	if err != nil {
		return nil
	}
	for i, n := range names {
		names[i] = strings.TrimSuffix(n, ".")
	}
	return names
}

// ReverseAll looks up PTR names for each address, up to concurrency at once.
func (r *Resolver) ReverseAll(ctx context.Context, addrs []netip.Addr, concurrency int) map[netip.Addr][]string {
	if concurrency <= 0 {
		concurrency = 16
	}
	out := make(map[netip.Addr][]string, len(addrs))
	var (
		mu  sync.Mutex
		wg  sync.WaitGroup
		sem = make(chan struct{}, concurrency)
	)
	for _, a := range addrs {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			if names := r.Reverse(ctx, a); len(names) > 0 {
				mu.Lock()
				out[a] = names
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return out
}
