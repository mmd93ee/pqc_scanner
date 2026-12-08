package probe

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
)

// SSHInfo lists the algorithms an SSH server offers in its KEXINIT message.
type SSHInfo struct {
	KexAlgorithms     []string `json:"kex_algorithms"`
	HostKeyAlgorithms []string `json:"host_key_algorithms"`
	Ciphers           []string `json:"ciphers"`
	MACs              []string `json:"macs"`
	// PostQuantumKex lists the offered key exchanges that are hybrid
	// post-quantum (e.g. mlkem768x25519-sha256, sntrup761x25519-sha512).
	PostQuantumKex []string `json:"post_quantum_kex,omitempty"`
}

const sshMsgKexInit = 20

// probeSSH exchanges version lines and reads the server's KEXINIT, which
// is sent in the clear before any key exchange.
func (p *prober) probeSSH(ctx context.Context) (*SSHInfo, error) {
	conn, err := p.dial(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	br := bufio.NewReader(conn)

	// Servers may send other lines before the version line.
	for i := 0; ; i++ {
		if i == 20 {
			return nil, errors.New("no SSH version line")
		}
		line, err := br.ReadString('\n')
		if err != nil {
			return nil, err
		}
		if strings.HasPrefix(line, "SSH-") {
			break
		}
	}
	if _, err := io.WriteString(conn, "SSH-2.0-pqc_scanner\r\n"); err != nil {
		return nil, err
	}

	var hdr [5]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return nil, fmt.Errorf("reading KEXINIT: %w", err)
	}
	length := binary.BigEndian.Uint32(hdr[:4])
	padding := uint32(hdr[4])
	if length < padding+1 || length > 256*1024 {
		return nil, errors.New("invalid SSH packet length")
	}
	body := make([]byte, length-1)
	if _, err := io.ReadFull(br, body); err != nil {
		return nil, fmt.Errorf("reading KEXINIT: %w", err)
	}
	return parseKexInit(body[:len(body)-int(padding)])
}

// parseKexInit decodes a KEXINIT payload (RFC 4253 section 7.1).
func parseKexInit(payload []byte) (*SSHInfo, error) {
	if len(payload) < 17 || payload[0] != sshMsgKexInit {
		return nil, errors.New("first SSH packet is not KEXINIT")
	}
	rest := payload[17:] // message type + 16-byte cookie
	var lists [8][]string
	for i := range lists {
		if len(rest) < 4 {
			return nil, errors.New("truncated KEXINIT")
		}
		n := binary.BigEndian.Uint32(rest)
		rest = rest[4:]
		if uint32(len(rest)) < n {
			return nil, errors.New("truncated KEXINIT")
		}
		if n > 0 {
			lists[i] = strings.Split(string(rest[:n]), ",")
		}
		rest = rest[n:]
	}
	info := &SSHInfo{
		KexAlgorithms:     lists[0],
		HostKeyAlgorithms: lists[1],
		Ciphers:           lists[2], // client to server; servers normally offer the same both ways
		MACs:              lists[4],
	}
	for _, k := range info.KexAlgorithms {
		if isPQKex(k) {
			info.PostQuantumKex = append(info.PostQuantumKex, k)
		}
	}
	return info, nil
}

func isPQKex(name string) bool {
	n := strings.ToLower(name)
	return strings.Contains(n, "mlkem") || strings.Contains(n, "sntrup") || strings.Contains(n, "kyber")
}
