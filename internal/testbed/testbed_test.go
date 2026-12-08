package testbed

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/mmd93ee/pqc_scanner/internal/probe"
)

// want is what the scanner should report for a profile.
type want struct {
	tlsNotes []string // notes expected on TLS services
	sshNotes []string // notes expected on SSH
	pqTLS    bool     // TLS post-quantum key exchange expected
	pqSSH    bool     // SSH post-quantum key exchange expected
	notNotes []string // notes that must not appear on any service
}

var wants = map[string]want{
	"pq-ok": {
		tlsNotes: []string{"not quantum-safe"},
		pqTLS:    true, pqSSH: true,
		notNotes: []string{"No post-quantum", "no post-quantum", "TLS 1.0", "insecure", "expired", "weak"},
	},
	"no-pq-kex":    {tlsNotes: []string{"No post-quantum key exchange"}, sshNotes: []string{"no post-quantum key exchange"}},
	"tls12-only":   {tlsNotes: []string{"TLS 1.3 is not supported"}, sshNotes: []string{"no post-quantum key exchange"}},
	"legacy-tls":   {tlsNotes: []string{"TLS 1.0 is enabled", "TLS 1.1 is enabled"}, sshNotes: []string{"weak cipher aes128-cbc", "weak cipher 3des-cbc"}, pqTLS: true},
	"rsa-kex":      {tlsNotes: []string{"RSA key exchange"}, pqTLS: true, pqSSH: true, notNotes: []string{"insecure cipher suite"}},
	"weak-cipher":  {tlsNotes: []string{"insecure cipher suite TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA"}, sshNotes: []string{"weak cipher 3des-cbc"}, pqTLS: true, pqSSH: true},
	"weak-cert":    {tlsNotes: []string{"only 1024 bits", "weak algorithm SHA1-RSA"}, pqTLS: true, pqSSH: true},
	"expired-cert": {tlsNotes: []string{"Certificate expired"}, pqTLS: true, pqSSH: true},
	"plaintext":    {sshNotes: []string{"no post-quantum key exchange"}},
}

// wantService is the service name the scanner should give each protocol.
func wantService(protocol string, plaintext bool) string {
	if !plaintext {
		return protocol
	}
	switch protocol {
	case "https":
		return "http"
	case "smtps", "imaps", "pop3s":
		return strings.TrimSuffix(protocol, "s")
	case "tls":
		return "unknown"
	}
	return protocol
}

func TestEveryProfileOnEveryProtocol(t *testing.T) {
	if testing.Short() {
		t.Skip("slow: probes 90 services")
	}
	for _, name := range ProfileNames() {
		p := Profiles[name]
		w, ok := wants[name]
		if !ok {
			t.Fatalf("no expectations for profile %s", name)
		}
		for _, proto := range Protocols {
			t.Run(name+"/"+proto, func(t *testing.T) {
				t.Parallel()
				in, err := Start("127.0.0.1:0", proto, p)
				if err != nil {
					t.Fatal(err)
				}
				defer in.Close()

				ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				defer cancel()
				r := probe.Probe(ctx, probe.Target{Addr: netip.MustParseAddrPort(in.Addr)}, probe.Options{
					Timeout:       5 * time.Second,
					BannerTimeout: 300 * time.Millisecond,
				})
				if r.Error != "" {
					t.Fatalf("probe error: %s", r.Error)
				}
				if got, exp := r.Service, wantService(proto, p.Plaintext); got != exp {
					t.Errorf("service = %q, want %q", got, exp)
				}

				notes := strings.Join(r.Notes, "\n")
				var expect []string
				switch {
				case r.SSH != nil:
					expect = w.sshNotes
					if got := len(r.SSH.PostQuantumKex) > 0; got != w.pqSSH {
						t.Errorf("SSH post-quantum kex = %v, want %v", got, w.pqSSH)
					}
				case r.TLS != nil:
					expect = w.tlsNotes
					if r.TLS.PostQuantumKeyExchange != w.pqTLS {
						t.Errorf("TLS post-quantum key exchange = %v, want %v", r.TLS.PostQuantumKeyExchange, w.pqTLS)
					}
				case p.Plaintext:
					switch proto {
					case "https":
						expect = []string{"Unencrypted HTTP"}
					case "smtp", "smtps", "imap", "imaps", "pop3", "pop3s", "ftp":
						expect = []string{"STARTTLS is not offered"}
					}
				default:
					t.Fatalf("no TLS or SSH details: %+v", r)
				}
				for _, n := range expect {
					if !strings.Contains(notes, n) {
						t.Errorf("missing note %q; notes:\n%s", n, notes)
					}
				}
				for _, n := range w.notNotes {
					if strings.Contains(notes, n) {
						t.Errorf("unexpected note %q; notes:\n%s", n, notes)
					}
				}
			})
		}
	}
}

func TestKexInitPacketAlignment(t *testing.T) {
	pkt := kexInitPacket(Profiles["pq-ok"].SSH)
	if len(pkt)%8 != 0 {
		t.Errorf("packet length %d is not a multiple of 8", len(pkt))
	}
	if pad := int(pkt[4]); pad < 4 {
		t.Errorf("padding %d is below 4", pad)
	}
}

func TestLookup(t *testing.T) {
	if _, err := Lookup("pq-ok"); err != nil {
		t.Error(err)
	}
	if _, err := Lookup("nope"); err == nil {
		t.Error("expected error for unknown profile")
	}
	if ProfileNames()[0] != "pq-ok" {
		t.Error("pq-ok should be listed first")
	}
}

// TestVirtualHosts checks that one https service gives each name its own
// profile, and that the scanner reaches them by name.
func TestVirtualHosts(t *testing.T) {
	in, err := StartVirtual("127.0.0.1:0", "https", Profiles["no-pq-kex"], map[string]*Profile{
		"pq.example.test":     Profiles["pq-ok"],
		"legacy.example.test": Profiles["legacy-tls"],
	})
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	ap := netip.MustParseAddrPort(in.Addr)
	opts := probe.Options{Timeout: 5 * time.Second, BannerTimeout: 300 * time.Millisecond}

	pq := probe.Probe(context.Background(), probe.Target{Addr: ap, Name: "pq.example.test"}, opts)
	if pq.Server != "pqc_testbed (pq-ok)" || !pq.TLS.PostQuantumKeyExchange || !*pq.TLS.CertificateMatchesName {
		t.Errorf("pq.example.test: server %q, tls %+v", pq.Server, pq.TLS)
	}
	legacy := probe.Probe(context.Background(), probe.Target{Addr: ap, Name: "legacy.example.test"}, opts)
	if legacy.Server != "pqc_testbed (legacy-tls)" || !strings.Contains(strings.Join(legacy.Notes, "\n"), "TLS 1.0 is enabled") {
		t.Errorf("legacy.example.test: server %q, notes %v", legacy.Server, legacy.Notes)
	}
	def := probe.Probe(context.Background(), probe.Target{Addr: ap}, opts)
	if def.Server != "pqc_testbed (no-pq-kex)" || def.TLS.PostQuantumKeyExchange {
		t.Errorf("no name: server %q, pq %v", def.Server, def.TLS.PostQuantumKeyExchange)
	}

	if _, err := StartVirtual("127.0.0.1:0", "ssh", Profiles["pq-ok"], map[string]*Profile{"a.test": Profiles["pq-ok"]}); err == nil {
		t.Error("expected error for virtual hosts on ssh")
	}
	if _, err := StartVirtual("127.0.0.1:0", "https", Profiles["pq-ok"], map[string]*Profile{"a.test": Profiles["plaintext"]}); err == nil {
		t.Error("expected error for a plaintext virtual host")
	}
}
