// Package testbed runs fake TLS, SSH, mail and FTP services on the local
// machine. Each service follows a profile that shows either a good
// post-quantum setup or one specific weakness, so the scanner can be
// tested against known answers.
package testbed

import (
	"crypto/tls"
	"fmt"
	"sort"
	"strings"
)

// Profile is a set of behaviours applied to every service started with it.
type Profile struct {
	Name        string
	Description string
	// Expect is what the scanner should report for this profile.
	Expect string

	MinTLS, MaxTLS uint16
	// Groups are the key exchange groups the server accepts; nil means
	// Go's default, which includes the hybrid post-quantum X25519MLKEM768.
	Groups []tls.CurveID
	// CipherSuites restricts TLS 1.0-1.2 suites; nil means Go's default.
	CipherSuites []uint16
	Cert         CertSpec
	// Plaintext serves every service without TLS and without STARTTLS.
	Plaintext bool
	SSH       SSHSpec
}

// CertSpec describes the certificate a profile serves.
type CertSpec struct {
	Key     string // "ecdsa-p256", "rsa-2048" or "rsa-1024"
	SHA1    bool   // sign with SHA-1 instead of SHA-256
	Expired bool
}

// SSHSpec lists the algorithms the fake SSH server offers.
type SSHSpec struct {
	Kex, HostKeys, Ciphers, MACs []string
}

var (
	sshPQ = SSHSpec{
		Kex:      []string{"mlkem768x25519-sha256", "sntrup761x25519-sha512@openssh.com", "curve25519-sha256"},
		HostKeys: []string{"ssh-ed25519", "rsa-sha2-512"},
		Ciphers:  []string{"chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com", "aes128-ctr"},
		MACs:     []string{"hmac-sha2-256-etm@openssh.com", "hmac-sha2-512-etm@openssh.com"},
	}
	sshClassical = SSHSpec{
		Kex:      []string{"curve25519-sha256", "ecdh-sha2-nistp256", "diffie-hellman-group16-sha512"},
		HostKeys: sshPQ.HostKeys,
		Ciphers:  sshPQ.Ciphers,
		MACs:     sshPQ.MACs,
	}
	sshLegacy = SSHSpec{
		Kex:      []string{"diffie-hellman-group14-sha1", "diffie-hellman-group1-sha1"},
		HostKeys: []string{"ssh-rsa"},
		Ciphers:  []string{"aes128-cbc", "3des-cbc", "aes128-ctr"},
		MACs:     []string{"hmac-sha1"},
	}
	sshWeakCipher = SSHSpec{
		Kex:      sshPQ.Kex,
		HostKeys: sshPQ.HostKeys,
		Ciphers:  []string{"3des-cbc", "aes128-cbc"},
		MACs:     sshPQ.MACs,
	}
	classicalGroups = []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384}
	ecdsaCert       = CertSpec{Key: "ecdsa-p256"}
	rsaCert         = CertSpec{Key: "rsa-2048"}
)

// Profiles are the available profiles, keyed by name. pq-ok is the good
// case; each other profile has one weakness and is otherwise like pq-ok.
var Profiles = map[string]*Profile{
	"pq-ok": {
		Description: "Post-quantum ready: TLS 1.2-1.3 with X25519MLKEM768 key exchange; SSH offers mlkem768x25519 and sntrup761x25519",
		Expect:      "post-quantum key exchange on TLS and SSH; only the certificate note (classical certificates are all that exist in practice today)",
		MinTLS:      tls.VersionTLS12, MaxTLS: tls.VersionTLS13,
		Cert: ecdsaCert, SSH: sshPQ,
	},
	"no-pq-kex": {
		Description: "TLS 1.3 without X25519MLKEM768 (X25519, P-256 and P-384 only); SSH has only classical key exchange",
		Expect:      `"No post-quantum key exchange" on TLS and SSH`,
		MinTLS:      tls.VersionTLS12, MaxTLS: tls.VersionTLS13, Groups: classicalGroups,
		Cert: ecdsaCert, SSH: sshClassical,
	},
	"tls12-only": {
		Description: "TLS 1.2 is the highest version, so post-quantum key exchange is impossible",
		Expect:      `"TLS 1.3 is not supported"`,
		MinTLS:      tls.VersionTLS12, MaxTLS: tls.VersionTLS12,
		Cert: ecdsaCert, SSH: sshClassical,
	},
	"legacy-tls": {
		Description: "TLS 1.0 and 1.1 enabled alongside TLS 1.2-1.3; SSH offers SHA-1 key exchange and CBC ciphers",
		Expect:      `"TLS 1.0 is enabled", "TLS 1.1 is enabled"; SSH weak cipher notes`,
		MinTLS:      tls.VersionTLS10, MaxTLS: tls.VersionTLS13,
		Cert: rsaCert, SSH: sshLegacy,
	},
	"rsa-kex": {
		Description: "TLS 1.2 uses RSA key exchange (TLS_RSA_WITH_AES_128_GCM_SHA256): no forward secrecy",
		Expect:      `"uses RSA key exchange (no forward secrecy)" for TLS 1.2`,
		MinTLS:      tls.VersionTLS12, MaxTLS: tls.VersionTLS13,
		CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_128_GCM_SHA256},
		Cert:         rsaCert, SSH: sshPQ,
	},
	"weak-cipher": {
		Description: "TLS 1.2 uses 3DES (TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA); SSH offers only 3DES and AES-CBC",
		Expect:      `"insecure cipher suite" for TLS 1.2; SSH weak cipher notes`,
		MinTLS:      tls.VersionTLS12, MaxTLS: tls.VersionTLS13,
		CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA},
		Cert:         rsaCert, SSH: sshWeakCipher,
	},
	"weak-cert": {
		Description: "Certificate has a 1024-bit RSA key and a SHA-1 signature",
		Expect:      `"RSA key is only 1024 bits" and "signed with weak algorithm SHA1-RSA"`,
		MinTLS:      tls.VersionTLS12, MaxTLS: tls.VersionTLS13,
		Cert: CertSpec{Key: "rsa-1024", SHA1: true}, SSH: sshPQ,
	},
	"expired-cert": {
		Description: "Certificate expired a year ago",
		Expect:      `"Certificate expired"`,
		MinTLS:      tls.VersionTLS12, MaxTLS: tls.VersionTLS13,
		Cert: CertSpec{Key: "ecdsa-p256", Expired: true}, SSH: sshPQ,
	},
	"plaintext": {
		Description: "No encryption: HTTP instead of HTTPS, no STARTTLS, and plain text on TLS ports",
		Expect:      `"Unencrypted HTTP" and "STARTTLS is not offered"`,
		Plaintext:   true, SSH: sshClassical,
	},
}

func init() {
	for name, p := range Profiles {
		p.Name = name
	}
}

// ProfileNames returns the profile names with pq-ok first, then the rest
// alphabetically.
func ProfileNames() []string {
	var names []string
	for n := range Profiles {
		if n != "pq-ok" {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	return append([]string{"pq-ok"}, names...)
}

// Lookup returns the named profile.
func Lookup(name string) (*Profile, error) {
	if p, ok := Profiles[name]; ok {
		return p, nil
	}
	return nil, fmt.Errorf("unknown profile %q (known: %s)", name, strings.Join(ProfileNames(), ", "))
}
