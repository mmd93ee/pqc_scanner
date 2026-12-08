package testbed

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"sync"
	"time"
)

var (
	certMu    sync.Mutex
	certCache = map[string]*tls.Config{}
)

// DefaultName is the certificate name used when a profile is not serving
// a particular host name.
func (p *Profile) DefaultName() string { return p.Name + ".pqc-testbed.local" }

// TLSConfig returns the server TLS configuration for p with a certificate
// for its default name.
func (p *Profile) TLSConfig() (*tls.Config, error) { return p.TLSConfigFor(p.DefaultName()) }

// TLSConfigFor returns the server TLS configuration for p with a
// certificate for name, generating it on first use.
func (p *Profile) TLSConfigFor(name string) (*tls.Config, error) {
	certMu.Lock()
	defer certMu.Unlock()
	key := p.Name + "|" + name
	if cfg, ok := certCache[key]; ok {
		return cfg, nil
	}
	cert, err := makeCert(name, p.Cert)
	if err != nil {
		return nil, fmt.Errorf("profile %s: %w", p.Name, err)
	}
	cfg := &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       p.MinTLS,
		MaxVersion:       p.MaxTLS,
		CurvePreferences: p.Groups,
		CipherSuites:     p.CipherSuites,
	}
	certCache[key] = cfg
	return cfg, nil
}

func makeCert(name string, spec CertSpec) (tls.Certificate, error) {
	var (
		key crypto.Signer
		err error
	)
	switch spec.Key {
	case "ecdsa-p256", "":
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "rsa-2048":
		key, err = rsa.GenerateKey(rand.Reader, 2048)
	case "rsa-1024":
		key, err = rsa.GenerateKey(rand.Reader, 1024)
	default:
		return tls.Certificate{}, fmt.Errorf("unknown key type %q", spec.Key)
	}
	if err != nil {
		return tls.Certificate{}, err
	}

	notBefore, notAfter := time.Now().Add(-time.Hour), time.Now().AddDate(1, 0, 0)
	if spec.Expired {
		notBefore, notAfter = time.Now().AddDate(-2, 0, 0), time.Now().AddDate(-1, 0, 0)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: name, Organization: []string{"pqc_testbed"}},
		DNSNames:     []string{name, "localhost"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if spec.SHA1 {
		tmpl.SignatureAlgorithm = x509.SHA1WithRSA
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}
