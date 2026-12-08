// Package probe connects to an open TCP port and works out what is
// listening there: the service, and the encryption it offers (TLS
// versions, cipher suites, key exchange groups, certificate, SSH
// algorithms), with a focus on post-quantum readiness.
package probe

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"
)

// Options configures probing.
type Options struct {
	// Timeout bounds each connection, including its handshake.
	Timeout time.Duration
	// BannerTimeout is how long to wait for a service to speak first
	// (SSH, SMTP, FTP, IMAP and POP3 do; TLS and HTTP do not).
	BannerTimeout time.Duration
}

func (o Options) withDefaults() Options {
	if o.Timeout <= 0 {
		o.Timeout = 5 * time.Second
	}
	if o.BannerTimeout <= 0 {
		o.BannerTimeout = 2 * time.Second
	}
	return o
}

// Result describes what was found on one port.
type Result struct {
	Addr netip.AddrPort `json:"address"`
	// Service is a best guess: ssh, smtp, imap, pop3, ftp, https, http,
	// tls (TLS but not HTTP) or unknown.
	Service string `json:"service"`
	// Banner is the first line the service sent, if it spoke first.
	Banner string `json:"banner,omitempty"`
	// Server is the HTTP Server header, if any.
	Server string   `json:"http_server,omitempty"`
	TLS    *TLSInfo `json:"tls,omitempty"`
	SSH    *SSHInfo `json:"ssh,omitempty"`
	// Notes are findings worth attention, most about quantum safety.
	Notes []string `json:"notes,omitempty"`
	Error string   `json:"error,omitempty"`
}

type prober struct {
	addr string
	port uint16
	opts Options
}

func (p *prober) dial(ctx context.Context) (net.Conn, error) {
	d := net.Dialer{Timeout: p.opts.Timeout}
	conn, err := d.DialContext(ctx, "tcp", p.addr)
	if err != nil {
		return nil, err
	}
	conn.SetDeadline(time.Now().Add(p.opts.Timeout))
	return conn, nil
}

// Probe identifies the service on ap and the encryption it supports.
func Probe(ctx context.Context, ap netip.AddrPort, opts Options) Result {
	p := &prober{addr: ap.String(), port: ap.Port(), opts: opts.withDefaults()}
	r := Result{Addr: ap, Service: "unknown"}

	banner, err := p.readBanner(ctx)
	if err != nil {
		r.Error = err.Error()
		return r
	}

	switch {
	case strings.HasPrefix(banner, "SSH-"):
		r.Service = "ssh"
		r.Banner = firstLine(banner)
		info, err := p.probeSSH(ctx)
		if err != nil {
			r.Error = "ssh: " + err.Error()
		}
		r.SSH = info

	case banner != "":
		r.Banner = firstLine(banner)
		st := classify(banner, p.port)
		if st == nil {
			break
		}
		r.Service = st.service
		info, err := p.probeTLS(ctx, st)
		switch {
		case errors.Is(err, errNoStartTLS):
			// Plain-text service; reported by assess.
		case err != nil:
			r.Error = st.name + ": " + err.Error()
		}
		r.TLS = info

	default:
		info, err := p.probeTLS(ctx, nil)
		if err == nil {
			r.Service = "tls"
			r.TLS = info
			if greeting := p.readTLSBanner(ctx); greeting != "" {
				// Mail or FTP over implicit TLS (smtps, imaps, pop3s, ftps).
				r.Banner = firstLine(greeting)
				if st := classify(greeting, p.port); st != nil {
					r.Service = st.service + "s"
				}
			} else if server, ok := p.probeHTTP(ctx, true); ok {
				r.Service, r.Server = "https", server
			}
		} else if server, ok := p.probeHTTP(ctx, false); ok {
			r.Service, r.Server = "http", server
		}
	}

	r.Notes = assess(&r)
	return r
}

// readBanner returns what the service sends unprompted within
// BannerTimeout, or "" if it stays silent.
func (p *prober) readBanner(ctx context.Context) (string, error) {
	conn, err := p.dial(ctx)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	conn.SetReadDeadline(time.Now().Add(p.opts.BannerTimeout))
	buf := make([]byte, 1024)
	n, err := conn.Read(buf)
	if n == 0 && err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
		// Closed or reset without speaking: treat as silent.
		return "", nil
	}
	return string(buf[:n]), nil
}

func firstLine(s string) string {
	s, _, _ = strings.Cut(s, "\n")
	return strings.TrimSpace(s)
}

// ProbeAll probes each address with up to concurrency probes at once and
// returns the results in the same order as addrs.
func ProbeAll(ctx context.Context, addrs []netip.AddrPort, opts Options, concurrency int) []Result {
	if concurrency <= 0 {
		concurrency = 32
	}
	results := make([]Result, len(addrs))
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup
	for i, ap := range addrs {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			results[i] = Probe(ctx, ap, opts)
		}()
	}
	wg.Wait()
	return results
}
