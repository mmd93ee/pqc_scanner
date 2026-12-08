package probe

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// TLSInfo describes a port's TLS support.
type TLSInfo struct {
	// StartTLS names the plain-text upgrade used, if any (e.g. "SMTP STARTTLS").
	StartTLS string `json:"starttls,omitempty"`
	// Versions lists each TLS version tried and whether the server accepted it.
	Versions []VersionResult `json:"versions"`
	// Groups lists key exchange groups tried at the highest supported
	// version and whether the server accepted each.
	Groups []GroupResult `json:"key_exchange_groups"`
	// PostQuantumKeyExchange is true if the server accepts a hybrid
	// post-quantum key exchange (X25519MLKEM768).
	PostQuantumKeyExchange bool      `json:"post_quantum_key_exchange"`
	Certificate            *CertInfo `json:"certificate,omitempty"`
	// ServerName is the name sent with SNI, if any.
	ServerName string `json:"server_name,omitempty"`
	// When a server name was sent, whether the certificate covers it and
	// whether it chains to a trusted root (system roots).
	CertificateMatchesName *bool  `json:"certificate_matches_name,omitempty"`
	CertificateTrusted     *bool  `json:"certificate_trusted,omitempty"`
	TrustError             string `json:"trust_error,omitempty"`
}

// VersionResult is the outcome of offering a single TLS version.
type VersionResult struct {
	Version     string `json:"version"`
	Supported   bool   `json:"supported"`
	CipherSuite string `json:"cipher_suite,omitempty"`
	Insecure    bool   `json:"insecure_cipher_suite,omitempty"`
}

// GroupResult is the outcome of offering a single key exchange group.
type GroupResult struct {
	Group       string `json:"group"`
	PostQuantum bool   `json:"post_quantum"`
	Supported   bool   `json:"supported"`
}

// CertInfo summarises the server's leaf certificate.
type CertInfo struct {
	Subject            string    `json:"subject"`
	Issuer             string    `json:"issuer"`
	DNSNames           []string  `json:"dns_names,omitempty"`
	KeyAlgorithm       string    `json:"key_algorithm"`
	KeyBits            int       `json:"key_bits,omitempty"`
	SignatureAlgorithm string    `json:"signature_algorithm"`
	NotBefore          time.Time `json:"not_before"`
	NotAfter           time.Time `json:"not_after"`
	SelfSigned         bool      `json:"self_signed"`
}

var tlsVersions = []uint16{tls.VersionTLS10, tls.VersionTLS11, tls.VersionTLS12, tls.VersionTLS13}

var tlsGroups = []struct {
	id   tls.CurveID
	name string
	pq   bool
}{
	{tls.X25519MLKEM768, "X25519MLKEM768", true},
	{tls.X25519, "X25519", false},
	{tls.CurveP256, "P-256", false},
	{tls.CurveP384, "P-384", false},
	{tls.CurveP521, "P-521", false},
}

// allSuites offers every TLS 1.0-1.2 suite Go implements, including
// insecure ones, so weak servers can still be identified.
var allSuites, ecdheSuites = func() (all, ecdhe []uint16) {
	for _, list := range [][]*tls.CipherSuite{tls.CipherSuites(), tls.InsecureCipherSuites()} {
		for _, s := range list {
			all = append(all, s.ID)
			if strings.HasPrefix(s.Name, "TLS_ECDHE_") {
				ecdhe = append(ecdhe, s.ID)
			}
		}
	}
	return all, ecdhe
}()

var insecureSuite = func() map[uint16]bool {
	m := map[uint16]bool{}
	for _, s := range tls.InsecureCipherSuites() {
		m[s.ID] = true
	}
	return m
}()

func (p *prober) tlsConfig(minV, maxV uint16) *tls.Config {
	return &tls.Config{
		// The scanner inspects certificates; it does not trust them.
		InsecureSkipVerify: true,
		// Send the DNS name, if any, so name-based proxies pick the right site.
		ServerName:   p.name,
		MinVersion:   minV,
		MaxVersion:   maxV,
		CipherSuites: allSuites,
	}
}

// handshake connects (running any STARTTLS upgrade), completes a TLS
// handshake with cfg and returns the connection state.
func (p *prober) handshake(ctx context.Context, st *startTLS, cfg *tls.Config) (*tls.Conn, error) {
	conn, err := p.dial(ctx)
	if err != nil {
		return nil, err
	}
	if st != nil {
		if err := st.run(conn, bufio.NewReader(conn)); err != nil {
			conn.Close()
			return nil, err
		}
	}
	tc := tls.Client(conn, cfg)
	if err := tc.HandshakeContext(ctx); err != nil {
		conn.Close()
		return nil, err
	}
	return tc, nil
}

func (p *prober) tryHandshake(ctx context.Context, st *startTLS, cfg *tls.Config) (tls.ConnectionState, bool) {
	tc, err := p.handshake(ctx, st, cfg)
	if err != nil {
		return tls.ConnectionState{}, false
	}
	defer tc.Close()
	return tc.ConnectionState(), true
}

// probeTLS checks whether the port speaks TLS (after st's upgrade, if
// given) and, if so, which versions and groups it supports.
func (p *prober) probeTLS(ctx context.Context, st *startTLS) (*TLSInfo, error) {
	tc, err := p.handshake(ctx, st, p.tlsConfig(tls.VersionTLS10, tls.VersionTLS13))
	if err != nil {
		return nil, err
	}
	state := tc.ConnectionState()
	tc.Close()

	info := &TLSInfo{ServerName: p.name}
	if st != nil {
		info.StartTLS = st.name
	}
	if len(state.PeerCertificates) > 0 {
		leaf := state.PeerCertificates[0]
		info.Certificate = certInfo(leaf)
		if p.name != "" {
			matches := leaf.VerifyHostname(p.name) == nil
			info.CertificateMatchesName = &matches
			inter := x509.NewCertPool()
			for _, c := range state.PeerCertificates[1:] {
				inter.AddCert(c)
			}
			_, err := leaf.Verify(x509.VerifyOptions{DNSName: p.name, Intermediates: inter})
			trusted := err == nil
			info.CertificateTrusted = &trusted
			if err != nil {
				info.TrustError = err.Error()
			}
		}
	}

	var highest uint16
	for _, v := range tlsVersions {
		vr := VersionResult{Version: tls.VersionName(v)}
		if s, ok := p.tryHandshake(ctx, st, p.tlsConfig(v, v)); ok {
			vr.Supported = true
			vr.CipherSuite = tls.CipherSuiteName(s.CipherSuite)
			vr.Insecure = insecureSuite[s.CipherSuite]
			highest = v
		}
		info.Versions = append(info.Versions, vr)
	}
	if highest == 0 {
		highest = state.Version
	}

	// Offer one group at a time. Below TLS 1.3, only offer ECDHE suites
	// so a non-ECDHE suite cannot make every group look supported.
	for _, g := range tlsGroups {
		cfg := p.tlsConfig(highest, highest)
		cfg.CurvePreferences = []tls.CurveID{g.id}
		if highest < tls.VersionTLS13 {
			cfg.CipherSuites = ecdheSuites
		}
		_, ok := p.tryHandshake(ctx, st, cfg)
		info.Groups = append(info.Groups, GroupResult{Group: g.name, PostQuantum: g.pq, Supported: ok})
		if ok && g.pq {
			info.PostQuantumKeyExchange = true
		}
	}
	return info, nil
}

// readTLSBanner completes a TLS handshake and returns what the service
// sends unprompted within BannerTimeout, or "".
func (p *prober) readTLSBanner(ctx context.Context) string {
	tc, err := p.handshake(ctx, nil, p.tlsConfig(tls.VersionTLS10, tls.VersionTLS13))
	if err != nil {
		return ""
	}
	defer tc.Close()
	tc.SetReadDeadline(time.Now().Add(p.opts.BannerTimeout))
	buf := make([]byte, 1024)
	n, _ := tc.Read(buf)
	return string(buf[:n])
}

// probeHTTP sends a GET request (over TLS if useTLS) and reports the
// Server header if the reply is HTTP.
func (p *prober) probeHTTP(ctx context.Context, useTLS bool) (server string, ok bool) {
	var conn interface {
		Write([]byte) (int, error)
		Read([]byte) (int, error)
		Close() error
	}
	if useTLS {
		tc, err := p.handshake(ctx, nil, p.tlsConfig(tls.VersionTLS10, tls.VersionTLS13))
		if err != nil {
			return "", false
		}
		conn = tc
	} else {
		c, err := p.dial(ctx)
		if err != nil {
			return "", false
		}
		conn = c
	}
	defer conn.Close()

	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "/", nil)
	host := p.addr
	if p.name != "" {
		host = p.name
	}
	if _, err := fmt.Fprintf(conn, "GET / HTTP/1.0\r\nHost: %s\r\nUser-Agent: pqc_scanner\r\nConnection: close\r\n\r\n", host); err != nil {
		return "", false
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		return "", false
	}
	resp.Body.Close()
	return resp.Header.Get("Server"), true
}

func certInfo(c *x509.Certificate) *CertInfo {
	ci := &CertInfo{
		Subject:            c.Subject.String(),
		Issuer:             c.Issuer.String(),
		DNSNames:           c.DNSNames,
		SignatureAlgorithm: c.SignatureAlgorithm.String(),
		NotBefore:          c.NotBefore,
		NotAfter:           c.NotAfter,
		SelfSigned:         c.Subject.String() == c.Issuer.String(),
	}
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		ci.KeyAlgorithm, ci.KeyBits = "RSA", k.N.BitLen()
	case *ecdsa.PublicKey:
		ci.KeyAlgorithm, ci.KeyBits = "ECDSA "+k.Curve.Params().Name, k.Curve.Params().BitSize
	case ed25519.PublicKey:
		ci.KeyAlgorithm, ci.KeyBits = "Ed25519", 256
	default:
		ci.KeyAlgorithm = c.PublicKeyAlgorithm.String()
	}
	return ci
}
