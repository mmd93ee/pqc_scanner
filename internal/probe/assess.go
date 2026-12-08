package probe

import (
	"fmt"
	"strings"
	"time"
)

// assess turns a result into findings worth attention.
func assess(r *Result) []string {
	var notes []string
	add := func(format string, a ...any) { notes = append(notes, fmt.Sprintf(format, a...)) }

	switch {
	case r.SSH != nil:
		if len(r.SSH.PostQuantumKex) == 0 {
			add("SSH offers no post-quantum key exchange (e.g. mlkem768x25519-sha256): traffic can be recorded now and decrypted later")
		}
		add("SSH host keys use classical signatures, which are not quantum-safe")
		for _, c := range r.SSH.Ciphers {
			if strings.Contains(c, "cbc") || c == "3des-cbc" || strings.HasPrefix(c, "arcfour") {
				add("SSH offers weak cipher %s", c)
			}
		}

	case r.TLS != nil:
		t := r.TLS
		var tls13 bool
		for _, v := range t.Versions {
			if !v.Supported {
				continue
			}
			switch v.Version {
			case "TLS 1.0", "TLS 1.1":
				add("%s is enabled; it is deprecated", v.Version)
			case "TLS 1.3":
				tls13 = true
			}
			rsaKex := strings.HasPrefix(v.CipherSuite, "TLS_RSA_")
			if rsaKex {
				add("%s negotiates %s, which uses RSA key exchange (no forward secrecy)", v.Version, v.CipherSuite)
			}
			// Go lists every RSA key exchange suite as insecure; only repeat
			// the warning when the cipher itself is weak too.
			if v.Insecure && (!rsaKex || strings.Contains(v.CipherSuite, "RC4") || strings.Contains(v.CipherSuite, "3DES")) {
				add("%s negotiates insecure cipher suite %s", v.Version, v.CipherSuite)
			}
		}
		switch {
		case !tls13:
			add("TLS 1.3 is not supported, so post-quantum key exchange is not possible")
		case !t.PostQuantumKeyExchange:
			add("No post-quantum key exchange (X25519MLKEM768): traffic can be recorded now and decrypted later")
		}
		if c := t.Certificate; c != nil {
			add("Certificate key %s is not quantum-safe", keyDesc(c))
			if c.KeyAlgorithm == "RSA" && c.KeyBits < 2048 {
				add("Certificate RSA key is only %d bits", c.KeyBits)
			}
			if strings.Contains(c.SignatureAlgorithm, "SHA1") || strings.Contains(c.SignatureAlgorithm, "MD5") {
				add("Certificate is signed with weak algorithm %s", c.SignatureAlgorithm)
			}
			if time.Now().After(c.NotAfter) {
				add("Certificate expired on %s", c.NotAfter.Format("2006-01-02"))
			}
		}
		if t.CertificateMatchesName != nil && !*t.CertificateMatchesName {
			add("Certificate does not cover %s", t.ServerName)
		} else if t.CertificateTrusted != nil && !*t.CertificateTrusted {
			add("Certificate is not trusted: %s", t.TrustError)
		}

	case r.Service == "http":
		add("Unencrypted HTTP")
	case r.Service == "smtp" || r.Service == "imap" || r.Service == "pop3" || r.Service == "ftp":
		if r.Error == "" {
			add("Unencrypted %s: STARTTLS is not offered", strings.ToUpper(r.Service))
		}
	}
	return notes
}

func keyDesc(c *CertInfo) string {
	if c.KeyBits > 0 && c.KeyAlgorithm == "RSA" {
		return fmt.Sprintf("RSA-%d", c.KeyBits)
	}
	return c.KeyAlgorithm
}
