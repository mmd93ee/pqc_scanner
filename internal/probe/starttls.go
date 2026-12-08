package probe

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"strings"
)

// errNoStartTLS means the service works but does not offer to upgrade to TLS.
var errNoStartTLS = errors.New("STARTTLS not offered")

// startTLS upgrades a plain-text protocol connection so a TLS handshake
// can follow. run reads the greeting itself.
type startTLS struct {
	service string // service name for the report
	name    string // how the upgrade is named, e.g. "SMTP STARTTLS"
	run     func(conn net.Conn, br *bufio.Reader) error
}

var (
	smtpStartTLS = &startTLS{"smtp", "SMTP STARTTLS", runSMTP}
	imapStartTLS = &startTLS{"imap", "IMAP STARTTLS", runIMAP}
	pop3StartTLS = &startTLS{"pop3", "POP3 STLS", runPOP3}
	ftpStartTLS  = &startTLS{"ftp", "FTP AUTH TLS", runFTP}
)

// classify picks the protocol from a greeting banner, or nil if unknown.
func classify(banner string, port uint16) *startTLS {
	upper := strings.ToUpper(banner)
	switch {
	case strings.HasPrefix(banner, "* OK"):
		return imapStartTLS
	case strings.HasPrefix(banner, "+OK"):
		return pop3StartTLS
	case strings.HasPrefix(banner, "220"):
		if strings.Contains(upper, "FTP") || port == 21 {
			return ftpStartTLS
		}
		return smtpStartTLS
	}
	return nil
}

// readReply reads a numbered reply (SMTP and FTP style, possibly
// multi-line "250-..." then "250 ...") and checks its code.
func readReply(br *bufio.Reader, want string) ([]string, error) {
	var lines []string
	for len(lines) < 100 {
		line, err := br.ReadString('\n')
		if err != nil {
			return lines, err
		}
		line = strings.TrimRight(line, "\r\n")
		lines = append(lines, line)
		if len(line) < 3 {
			return lines, fmt.Errorf("unexpected reply %q", line)
		}
		if len(line) == 3 || line[3] == ' ' {
			if line[:3] != want {
				return lines, fmt.Errorf("unexpected reply %q", line)
			}
			return lines, nil
		}
		// A '-' after the code means more lines follow. FTP may also send
		// free-form lines inside a multi-line reply; keep reading.
	}
	return lines, errors.New("reply too long")
}

func runSMTP(conn net.Conn, br *bufio.Reader) error {
	if _, err := readReply(br, "220"); err != nil {
		return err
	}
	fmt.Fprintf(conn, "EHLO pqc-scanner.invalid\r\n")
	lines, err := readReply(br, "250")
	if err != nil {
		return err
	}
	offered := false
	for _, l := range lines {
		if len(l) > 4 && strings.EqualFold(strings.Fields(l[4:] + " x")[0], "STARTTLS") {
			offered = true
		}
	}
	if !offered {
		return errNoStartTLS
	}
	fmt.Fprintf(conn, "STARTTLS\r\n")
	_, err = readReply(br, "220")
	return err
}

func runFTP(conn net.Conn, br *bufio.Reader) error {
	if _, err := readReply(br, "220"); err != nil {
		return err
	}
	fmt.Fprintf(conn, "AUTH TLS\r\n")
	lines, err := readReply(br, "234")
	if err != nil && len(lines) > 0 {
		return errNoStartTLS
	}
	return err
}

func runIMAP(conn net.Conn, br *bufio.Reader) error {
	line, err := br.ReadString('\n')
	if err != nil {
		return err
	}
	if !strings.HasPrefix(line, "* OK") {
		return fmt.Errorf("unexpected greeting %q", strings.TrimSpace(line))
	}
	fmt.Fprintf(conn, "a001 STARTTLS\r\n")
	for i := 0; i < 100; i++ {
		line, err := br.ReadString('\n')
		if err != nil {
			return err
		}
		if strings.HasPrefix(line, "a001 ") {
			if strings.HasPrefix(line, "a001 OK") {
				return nil
			}
			return errNoStartTLS
		}
	}
	return errors.New("no reply to STARTTLS")
}

func runPOP3(conn net.Conn, br *bufio.Reader) error {
	line, err := br.ReadString('\n')
	if err != nil {
		return err
	}
	if !strings.HasPrefix(line, "+OK") {
		return fmt.Errorf("unexpected greeting %q", strings.TrimSpace(line))
	}
	fmt.Fprintf(conn, "STLS\r\n")
	line, err = br.ReadString('\n')
	if err != nil {
		return err
	}
	if !strings.HasPrefix(line, "+OK") {
		return errNoStartTLS
	}
	return nil
}
