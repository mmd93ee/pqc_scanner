package testbed

import (
	"bufio"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Protocols are the services the testbed can run.
var Protocols = []string{"ssh", "ftp", "smtp", "smtps", "pop3", "pop3s", "imap", "imaps", "https", "tls"}

// Service is a protocol on a port.
type Service struct {
	Port     int
	Protocol string
}

// StandardServices are the usual ports for each protocol.
var StandardServices = []Service{
	{21, "ftp"}, {22, "ssh"}, {25, "smtp"}, {110, "pop3"}, {143, "imap"},
	{443, "https"}, {465, "smtps"}, {587, "smtp"}, {636, "tls"},
	{993, "imaps"}, {995, "pop3s"}, {8443, "https"},
}

const connTimeout = 30 * time.Second

// Instance is one running service.
type Instance struct {
	Addr     string
	Protocol string
	Profile  *Profile
	ln       net.Listener
	http     *http.Server
	wg       sync.WaitGroup
}

// Close stops the service.
func (in *Instance) Close() error {
	var err error
	if in.http != nil {
		err = in.http.Close()
	} else {
		err = in.ln.Close()
	}
	in.wg.Wait()
	return err
}

// Start runs protocol on addr (host:port) following profile p.
func Start(addr, protocol string, p *Profile) (*Instance, error) {
	return StartVirtual(addr, protocol, p, nil)
}

// StartVirtual is like Start, but an https service also hosts the named
// sites in vhosts. Each is chosen by the TLS server name (SNI) and HTTP
// Host header, as a reverse proxy does, and follows its own profile with
// a certificate for its name. Other names get profile p.
func StartVirtual(addr, protocol string, p *Profile, vhosts map[string]*Profile) (*Instance, error) {
	if len(vhosts) > 0 && protocol != "https" {
		return nil, fmt.Errorf("virtual hosts need protocol https, not %s", protocol)
	}
	if len(vhosts) > 0 && p.Plaintext {
		return nil, fmt.Errorf("virtual hosts need TLS; profile %s is plaintext", p.Name)
	}
	for name, vp := range vhosts {
		if vp.Plaintext {
			return nil, fmt.Errorf("virtual host %s: profile %s is plaintext; virtual hosts need TLS", name, vp.Name)
		}
		if _, err := vp.TLSConfigFor(name); err != nil {
			return nil, err
		}
	}
	cfg, err := p.TLSConfig()
	if err != nil {
		return nil, err
	}
	if len(vhosts) > 0 {
		base := cfg
		cfg = base.Clone()
		cfg.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			name := strings.ToLower(hello.ServerName)
			if vp, ok := vhosts[name]; ok {
				return vp.TLSConfigFor(name)
			}
			return base, nil
		}
	}
	var handle func(net.Conn, *tls.Config, *Profile)
	switch protocol {
	case "ssh":
		handle = serveSSH
	case "smtp", "smtps":
		handle = serveSMTP
	case "imap", "imaps":
		handle = serveIMAP
	case "pop3", "pop3s":
		handle = servePOP3
	case "ftp":
		handle = serveFTP
	case "tls":
		handle = serveTLS
	case "https":
	default:
		return nil, fmt.Errorf("unknown protocol %q (known: %s)", protocol, strings.Join(Protocols, ", "))
	}

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	in := &Instance{Addr: ln.Addr().String(), Protocol: protocol, Profile: p, ln: ln}

	if protocol == "https" {
		in.http = &http.Server{
			Handler:     httpHandler(p, vhosts),
			ReadTimeout: connTimeout,
			ErrorLog:    discardLog,
		}
		l := ln
		if !p.Plaintext {
			l = tls.NewListener(ln, cfg)
		}
		in.wg.Add(1)
		go func() {
			defer in.wg.Done()
			in.http.Serve(l)
		}()
		return in, nil
	}

	// Implicit TLS: the handshake comes before the protocol greeting.
	implicit := protocol == "smtps" || protocol == "imaps" || protocol == "pop3s" || protocol == "tls"
	in.wg.Add(1)
	go func() {
		defer in.wg.Done()
		var conns sync.WaitGroup
		defer conns.Wait()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			conns.Add(1)
			go func() {
				defer conns.Done()
				defer c.Close()
				c.SetDeadline(time.Now().Add(connTimeout))
				if implicit && !p.Plaintext {
					tc := tls.Server(c, cfg)
					if tc.Handshake() != nil {
						return
					}
					c = tc
				}
				handle(c, cfg, p)
			}()
		}
	}()
	return in, nil
}

func httpHandler(def *Profile, vhosts map[string]*Profile) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := def
		host := r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		if vp, ok := vhosts[strings.ToLower(host)]; ok {
			p = vp
		}
		w.Header().Set("Server", "pqc_testbed ("+p.Name+")")
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprintf(w, "pqc_testbed profile %s\n%s\nScanner should report: %s\n", p.Name, p.Description, p.Expect)
	})
}

// session is a line-based conversation that can be upgraded to TLS.
type session struct {
	conn net.Conn
	br   *bufio.Reader
	cfg  *tls.Config
	p    *Profile
}

func newSession(c net.Conn, cfg *tls.Config, p *Profile) *session {
	return &session{conn: c, br: bufio.NewReader(c), cfg: cfg, p: p}
}

func (s *session) send(lines ...string) {
	for _, l := range lines {
		io.WriteString(s.conn, l+"\r\n")
	}
}

func (s *session) read() (string, error) {
	line, err := s.br.ReadString('\n')
	return strings.TrimRight(line, "\r\n"), err
}

func (s *session) isTLS() bool {
	_, ok := s.conn.(*tls.Conn)
	return ok
}

// canUpgrade reports whether STARTTLS (or similar) should be offered.
func (s *session) canUpgrade() bool { return !s.p.Plaintext && !s.isTLS() }

func (s *session) upgrade() error {
	tc := tls.Server(s.conn, s.cfg)
	if err := tc.Handshake(); err != nil {
		return err
	}
	s.conn, s.br = tc, bufio.NewReader(tc)
	return nil
}

func verb(line string) (string, string) {
	v, rest, _ := strings.Cut(line, " ")
	return strings.ToUpper(v), rest
}

func serveSMTP(c net.Conn, cfg *tls.Config, p *Profile) {
	s := newSession(c, cfg, p)
	s.send("220 pqc_testbed ESMTP ready (" + p.Name + ")")
	for {
		line, err := s.read()
		if err != nil {
			return
		}
		switch v, _ := verb(line); v {
		case "EHLO":
			lines := []string{"pqc_testbed", "PIPELINING", "8BITMIME"}
			if s.canUpgrade() {
				lines = append(lines, "STARTTLS")
			}
			for i, l := range lines {
				sep := "-"
				if i == len(lines)-1 {
					sep = " "
				}
				s.send("250" + sep + l)
			}
		case "HELO", "NOOP", "RSET":
			s.send("250 OK")
		case "STARTTLS":
			if !s.canUpgrade() {
				s.send("502 5.5.1 STARTTLS not available")
				continue
			}
			s.send("220 2.0.0 Ready to start TLS")
			if s.upgrade() != nil {
				return
			}
		case "QUIT":
			s.send("221 2.0.0 Bye")
			return
		default:
			s.send("502 5.5.2 Command not recognised")
		}
	}
}

func serveIMAP(c net.Conn, cfg *tls.Config, p *Profile) {
	s := newSession(c, cfg, p)
	caps := func() string {
		if s.canUpgrade() {
			return "IMAP4rev1 STARTTLS LOGINDISABLED"
		}
		return "IMAP4rev1"
	}
	s.send("* OK [CAPABILITY " + caps() + "] pqc_testbed IMAP ready (" + p.Name + ")")
	for {
		line, err := s.read()
		if err != nil {
			return
		}
		tag, rest, _ := strings.Cut(line, " ")
		switch v, _ := verb(rest); v {
		case "CAPABILITY":
			s.send("* CAPABILITY "+caps(), tag+" OK CAPABILITY completed")
		case "NOOP":
			s.send(tag + " OK NOOP completed")
		case "STARTTLS":
			if !s.canUpgrade() {
				s.send(tag + " BAD STARTTLS not available")
				continue
			}
			s.send(tag + " OK Begin TLS negotiation now")
			if s.upgrade() != nil {
				return
			}
		case "LOGOUT":
			s.send("* BYE pqc_testbed logging out", tag+" OK LOGOUT completed")
			return
		default:
			s.send(tag + " BAD Command not recognised")
		}
	}
}

func servePOP3(c net.Conn, cfg *tls.Config, p *Profile) {
	s := newSession(c, cfg, p)
	s.send("+OK pqc_testbed POP3 ready (" + p.Name + ")")
	for {
		line, err := s.read()
		if err != nil {
			return
		}
		switch v, _ := verb(line); v {
		case "CAPA":
			s.send("+OK Capability list follows", "USER", "TOP")
			if s.canUpgrade() {
				s.send("STLS")
			}
			s.send(".")
		case "NOOP":
			s.send("+OK")
		case "STLS":
			if !s.canUpgrade() {
				s.send("-ERR STLS not available")
				continue
			}
			s.send("+OK Begin TLS negotiation")
			if s.upgrade() != nil {
				return
			}
		case "QUIT":
			s.send("+OK Bye")
			return
		default:
			s.send("-ERR Command not recognised")
		}
	}
}

func serveFTP(c net.Conn, cfg *tls.Config, p *Profile) {
	s := newSession(c, cfg, p)
	s.send("220 pqc_testbed FTP ready (" + p.Name + ")")
	for {
		line, err := s.read()
		if err != nil {
			return
		}
		switch v, arg := verb(line); v {
		case "FEAT":
			s.send("211-Features:")
			if s.canUpgrade() {
				s.send(" AUTH TLS")
			}
			s.send(" UTF8", "211 End")
		case "AUTH":
			if !s.canUpgrade() || !(strings.EqualFold(arg, "TLS") || strings.EqualFold(arg, "SSL")) {
				s.send("502 AUTH not available")
				continue
			}
			s.send("234 AUTH TLS successful")
			if s.upgrade() != nil {
				return
			}
		case "NOOP":
			s.send("200 OK")
		case "QUIT":
			s.send("221 Bye")
			return
		default:
			s.send("502 Command not implemented")
		}
	}
}

// serveTLS holds the connection open after the handshake (done by
// Start), like LDAPS waiting for a request. In the plaintext profile
// there is no handshake, so it is a silent plain-text service.
func serveTLS(c net.Conn, _ *tls.Config, _ *Profile) {
	io.Copy(io.Discard, c)
}

// serveSSH sends a version line and a KEXINIT listing the profile's
// algorithms, then waits for the client to hang up. It does not
// complete a key exchange.
func serveSSH(c net.Conn, _ *tls.Config, p *Profile) {
	io.WriteString(c, "SSH-2.0-pqc_testbed_"+p.Name+"\r\n")
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil || !strings.HasPrefix(line, "SSH-") {
		return
	}
	c.Write(kexInitPacket(p.SSH))
	io.Copy(io.Discard, c)
}

func kexInitPacket(spec SSHSpec) []byte {
	payload := []byte{20} // SSH_MSG_KEXINIT
	payload = append(payload, make([]byte, 16)...)
	for _, list := range [][]string{
		spec.Kex, spec.HostKeys,
		spec.Ciphers, spec.Ciphers,
		spec.MACs, spec.MACs,
		{"none"}, {"none"},
		nil, nil,
	} {
		s := strings.Join(list, ",")
		payload = binary.BigEndian.AppendUint32(payload, uint32(len(s)))
		payload = append(payload, s...)
	}
	payload = append(payload, 0, 0, 0, 0, 0) // first_kex_packet_follows, reserved

	// Pad so the packet is a multiple of 8 bytes with at least 4 bytes of padding.
	pad := 8 - (5+len(payload))%8
	if pad < 4 {
		pad += 8
	}
	packet := binary.BigEndian.AppendUint32(nil, uint32(1+len(payload)+pad))
	packet = append(packet, byte(pad))
	packet = append(packet, payload...)
	return append(packet, make([]byte, pad)...)
}

var discardLog = log.New(io.Discard, "", 0)
