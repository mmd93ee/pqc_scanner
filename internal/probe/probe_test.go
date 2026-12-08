package probe

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

var testOpts = Options{Timeout: 3 * time.Second, BannerTimeout: 300 * time.Millisecond}

func addrOf(t *testing.T, a string) Target {
	t.Helper()
	ap, err := netip.ParseAddrPort(a)
	if err != nil {
		t.Fatal(err)
	}
	return Target{Addr: ap}
}

func selfSignedCert(t *testing.T) tls.Certificate {
	t.Helper()
	return certFor(t, "test.local")
}

func certFor(t *testing.T, name string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		DNSNames:     []string{name},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func supported(info *TLSInfo) map[string]bool {
	m := map[string]bool{}
	for _, v := range info.Versions {
		m[v.Version] = v.Supported
	}
	for _, g := range info.Groups {
		m[g.Group] = g.Supported
	}
	return m
}

func hasNote(r Result, substr string) bool {
	for _, n := range r.Notes {
		if strings.Contains(n, substr) {
			return true
		}
	}
	return false
}

func TestProbeHTTPS(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "test-server/1.0")
	}))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	defer srv.Close()

	r := Probe(context.Background(), addrOf(t, srv.Listener.Addr().String()), testOpts)
	if r.Service != "https" || r.Server != "test-server/1.0" {
		t.Fatalf("service = %q server = %q, want https test-server/1.0 (error %q)", r.Service, r.Server, r.Error)
	}
	s := supported(r.TLS)
	want := map[string]bool{"TLS 1.0": false, "TLS 1.1": false, "TLS 1.2": true, "TLS 1.3": true, "X25519MLKEM768": true, "X25519": true}
	for k, v := range want {
		if s[k] != v {
			t.Errorf("%s supported = %v, want %v", k, s[k], v)
		}
	}
	if !r.TLS.PostQuantumKeyExchange {
		t.Error("expected post-quantum key exchange")
	}
	if r.TLS.Certificate == nil || r.TLS.Certificate.KeyAlgorithm == "" {
		t.Error("expected certificate details")
	}
	if hasNote(r, "No post-quantum key exchange") {
		t.Errorf("unexpected PQ note: %v", r.Notes)
	}
	if !hasNote(r, "not quantum-safe") {
		t.Errorf("expected certificate note: %v", r.Notes)
	}
}

func TestProbeTLS12OnlyNoPQ(t *testing.T) {
	cert := selfSignedCert(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS12,
	})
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
			go func() {
				defer c.Close()
				c.(*tls.Conn).Handshake()
				io.Copy(io.Discard, c)
			}()
		}
	}()

	r := Probe(context.Background(), addrOf(t, ln.Addr().String()), testOpts)
	if r.Service != "tls" {
		t.Fatalf("service = %q, want tls (error %q)", r.Service, r.Error)
	}
	s := supported(r.TLS)
	if !s["TLS 1.2"] || s["TLS 1.3"] || s["X25519MLKEM768"] || !s["P-256"] {
		t.Errorf("unexpected support: %v", s)
	}
	if r.TLS.Certificate.KeyAlgorithm != "ECDSA P-256" || !r.TLS.Certificate.SelfSigned {
		t.Errorf("certificate = %+v", r.TLS.Certificate)
	}
	if !hasNote(r, "TLS 1.3 is not supported") {
		t.Errorf("expected TLS 1.3 note: %v", r.Notes)
	}
}

func TestProbeHTTP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "plain/2")
	}))
	defer srv.Close()
	r := Probe(context.Background(), addrOf(t, srv.Listener.Addr().String()), testOpts)
	if r.Service != "http" || r.Server != "plain/2" || r.TLS != nil {
		t.Fatalf("got %+v", r)
	}
	if !hasNote(r, "Unencrypted HTTP") {
		t.Errorf("notes = %v", r.Notes)
	}
}

// serve runs handle for each connection until the test ends.
func serve(t *testing.T, handle func(net.Conn)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				c.SetDeadline(time.Now().Add(5 * time.Second))
				handle(c)
			}()
		}
	}()
	return ln.Addr().String()
}

func nameList(names ...string) []byte {
	s := strings.Join(names, ",")
	b := binary.BigEndian.AppendUint32(nil, uint32(len(s)))
	return append(b, s...)
}

func TestProbeSSH(t *testing.T) {
	payload := append([]byte{sshMsgKexInit}, make([]byte, 16)...)
	for _, l := range [][]string{
		{"mlkem768x25519-sha256", "sntrup761x25519-sha512@openssh.com", "curve25519-sha256"},
		{"ssh-ed25519", "rsa-sha2-512"},
		{"chacha20-poly1305@openssh.com", "aes256-ctr"}, {"chacha20-poly1305@openssh.com", "aes256-ctr"},
		{"hmac-sha2-256"}, {"hmac-sha2-256"},
		{"none"}, {"none"}, {}, {},
	} {
		payload = append(payload, nameList(l...)...)
	}
	payload = append(payload, 0, 0, 0, 0, 0)
	const pad = 4
	packet := binary.BigEndian.AppendUint32(nil, uint32(len(payload)+pad+1))
	packet = append(packet, pad)
	packet = append(packet, payload...)
	packet = append(packet, make([]byte, pad)...)

	addr := serve(t, func(c net.Conn) {
		io.WriteString(c, "SSH-2.0-OpenSSH_9.9\r\n")
		line, err := bufio.NewReader(c).ReadString('\n')
		if err != nil || !strings.HasPrefix(line, "SSH-2.0-") {
			return
		}
		c.Write(packet)
		io.Copy(io.Discard, c)
	})

	r := Probe(context.Background(), addrOf(t, addr), testOpts)
	if r.Service != "ssh" || r.SSH == nil {
		t.Fatalf("got %+v", r)
	}
	if r.Banner != "SSH-2.0-OpenSSH_9.9" {
		t.Errorf("banner = %q", r.Banner)
	}
	if got := r.SSH.PostQuantumKex; len(got) != 2 {
		t.Errorf("post-quantum kex = %v", got)
	}
	if strings.Join(r.SSH.HostKeyAlgorithms, ",") != "ssh-ed25519,rsa-sha2-512" {
		t.Errorf("host keys = %v", r.SSH.HostKeyAlgorithms)
	}
	if hasNote(r, "no post-quantum key exchange") {
		t.Errorf("unexpected note: %v", r.Notes)
	}
}

func TestProbeSMTPStartTLS(t *testing.T) {
	cert := selfSignedCert(t)
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}}
	addr := serve(t, func(c net.Conn) {
		br := bufio.NewReader(c)
		io.WriteString(c, "220 mail.test ESMTP ready\r\n")
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				return
			}
			switch {
			case strings.HasPrefix(line, "EHLO"):
				io.WriteString(c, "250-mail.test\r\n250-PIPELINING\r\n250 STARTTLS\r\n")
			case strings.HasPrefix(line, "STARTTLS"):
				io.WriteString(c, "220 go ahead\r\n")
				tc := tls.Server(c, cfg)
				if tc.Handshake() == nil {
					io.Copy(io.Discard, tc)
				}
				return
			default:
				io.WriteString(c, "500 what\r\n")
			}
		}
	})

	r := Probe(context.Background(), addrOf(t, addr), testOpts)
	if r.Service != "smtp" || r.TLS == nil {
		t.Fatalf("got %+v", r)
	}
	if r.TLS.StartTLS != "SMTP STARTTLS" || !r.TLS.PostQuantumKeyExchange {
		t.Errorf("tls = %+v", r.TLS)
	}
}

func TestProbeSMTPNoStartTLS(t *testing.T) {
	addr := serve(t, func(c net.Conn) {
		br := bufio.NewReader(c)
		io.WriteString(c, "220 mail.test ESMTP\r\n")
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				return
			}
			if strings.HasPrefix(line, "EHLO") {
				io.WriteString(c, "250-mail.test\r\n250 PIPELINING\r\n")
			} else {
				io.WriteString(c, "500 what\r\n")
			}
		}
	})
	r := Probe(context.Background(), addrOf(t, addr), testOpts)
	if r.Service != "smtp" || r.TLS != nil || r.Error != "" {
		t.Fatalf("got %+v", r)
	}
	if !hasNote(r, "STARTTLS is not offered") {
		t.Errorf("notes = %v", r.Notes)
	}
}

func TestProbeSilent(t *testing.T) {
	addr := serve(t, func(c net.Conn) { io.Copy(io.Discard, c) })
	opts := testOpts
	opts.Timeout = 500 * time.Millisecond
	r := Probe(context.Background(), addrOf(t, addr), opts)
	if r.Service != "unknown" || r.TLS != nil || r.SSH != nil {
		t.Fatalf("got %+v", r)
	}
}

func TestProbeAllKeepsOrder(t *testing.T) {
	a := serve(t, func(c net.Conn) { io.WriteString(c, "SSH-2.0-x\r\n") })
	b := serve(t, func(c net.Conn) { io.WriteString(c, "+OK pop ready\r\n") })
	rs := ProbeAll(context.Background(), []Target{addrOf(t, a), addrOf(t, b)}, testOpts, 2)
	if rs[0].Service != "ssh" || rs[1].Service != "pop3" {
		t.Fatalf("services = %q, %q", rs[0].Service, rs[1].Service)
	}
}

// TestProbeByName checks that the name is sent as SNI and Host header, so a
// server hosting several sites returns the right certificate and page.
func TestProbeByName(t *testing.T) {
	certs := map[string]tls.Certificate{
		"pq.example.test":     certFor(t, "pq.example.test"),
		"legacy.example.test": certFor(t, "legacy.example.test"),
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "site-"+r.Host)
	}))
	srv.TLS = &tls.Config{
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			cfg := &tls.Config{MinVersion: tls.VersionTLS12}
			switch hello.ServerName {
			case "legacy.example.test":
				cfg.MaxVersion = tls.VersionTLS12
			case "pq.example.test":
			default:
				cfg.CurvePreferences = []tls.CurveID{tls.X25519}
			}
			if c, ok := certs[hello.ServerName]; ok {
				cfg.Certificates = []tls.Certificate{c}
			} else {
				cfg.Certificates = []tls.Certificate{certFor(t, "default.example.test")}
			}
			return cfg, nil
		},
	}
	srv.StartTLS()
	defer srv.Close()
	ap := addrOf(t, srv.Listener.Addr().String()).Addr

	pq := Probe(context.Background(), Target{Addr: ap, Name: "pq.example.test"}, testOpts)
	if pq.Hostname != "pq.example.test" || pq.Server != "site-pq.example.test" {
		t.Errorf("pq: hostname %q server %q", pq.Hostname, pq.Server)
	}
	if !pq.TLS.PostQuantumKeyExchange || pq.TLS.ServerName != "pq.example.test" {
		t.Errorf("pq: tls = %+v", pq.TLS)
	}
	if pq.TLS.Certificate.Subject != "CN=pq.example.test" || !*pq.TLS.CertificateMatchesName {
		t.Errorf("pq: certificate %q, matches %v", pq.TLS.Certificate.Subject, *pq.TLS.CertificateMatchesName)
	}
	if *pq.TLS.CertificateTrusted || !hasNote(pq, "not trusted") {
		t.Errorf("pq: self-signed certificate should be untrusted; notes %v", pq.Notes)
	}

	legacy := Probe(context.Background(), Target{Addr: ap, Name: "legacy.example.test"}, testOpts)
	if legacy.Server != "site-legacy.example.test" || !hasNote(legacy, "TLS 1.3 is not supported") {
		t.Errorf("legacy: server %q notes %v", legacy.Server, legacy.Notes)
	}

	other := Probe(context.Background(), Target{Addr: ap, Name: "other.example.test"}, testOpts)
	if !hasNote(other, "does not cover other.example.test") || other.TLS.PostQuantumKeyExchange {
		t.Errorf("other: notes %v", other.Notes)
	}

	noName := Probe(context.Background(), Target{Addr: ap}, testOpts)
	if noName.TLS.CertificateMatchesName != nil || noName.TLS.CertificateTrusted != nil {
		t.Error("no name: certificate should not be checked against a name")
	}
}
