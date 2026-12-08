package resolve

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"
)

// fakeDNS answers every A query with 192.0.2.7 and every PTR query with
// "host.test.", over UDP.
func fakeDNS(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 512)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			q := buf[:n]
			if len(q) < 12 {
				continue
			}
			// Find the end of the question name.
			i := 12
			for i < len(q) && q[i] != 0 {
				i += int(q[i]) + 1
			}
			if i+5 > len(q) {
				continue
			}
			qtype := binary.BigEndian.Uint16(q[i+1:])
			question := q[12 : i+5]

			resp := append([]byte{}, q[:2]...) // ID
			resp = append(resp, 0x81, 0x80)    // response, recursion available
			resp = append(resp, 0, 1)          // 1 question
			var answer []byte
			switch qtype {
			case 1: // A
				answer = []byte{0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 7}
			case 12: // PTR
				rdata := []byte{4, 'h', 'o', 's', 't', 4, 't', 'e', 's', 't', 0}
				answer = append([]byte{0xc0, 12, 0, 12, 0, 1, 0, 0, 0, 60, 0, byte(len(rdata))}, rdata...)
			}
			if answer != nil {
				resp = append(resp, 0, 1) // 1 answer
			} else {
				resp = append(resp, 0, 0)
			}
			resp = append(resp, 0, 0, 0, 0) // no authority or additional
			resp = append(resp, question...)
			resp = append(resp, answer...)
			pc.WriteTo(resp, from)
		}
	}()
	return pc.LocalAddr().String()
}

func TestCustomServer(t *testing.T) {
	r := New(fakeDNS(t), 2*time.Second)
	ctx := context.Background()

	addrs, err := r.Lookup(ctx, "www.pqc-scanner-test.invalid")
	if err != nil {
		t.Fatal(err)
	}
	if len(addrs) != 1 || addrs[0] != netip.MustParseAddr("192.0.2.7") {
		t.Errorf("Lookup = %v, want [192.0.2.7]", addrs)
	}

	names := r.ReverseAll(ctx, []netip.Addr{netip.MustParseAddr("192.0.2.7")}, 2)
	if got := names[netip.MustParseAddr("192.0.2.7")]; len(got) != 1 || got[0] != "host.test" {
		t.Errorf("Reverse = %v, want [host.test]", got)
	}
}

func TestLocalhost(t *testing.T) {
	addrs, err := New("", time.Second).Lookup(context.Background(), "localhost")
	if err != nil {
		t.Skipf("localhost does not resolve here: %v", err)
	}
	if len(addrs) == 0 || !addrs[0].IsLoopback() {
		t.Errorf("Lookup(localhost) = %v", addrs)
	}
}
