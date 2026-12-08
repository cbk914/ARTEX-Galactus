package sandbox

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"strconv"
	"testing"
)

func TestTorDialerConnectsOnlyToValidatedPinnedIP(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		c, err := listener.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		greeting := make([]byte, 3)
		if _, err := io.ReadFull(c, greeting); err != nil {
			return
		}
		_, _ = c.Write([]byte{0x05, 0x00})
		req := make([]byte, 10)
		if _, err := io.ReadFull(c, req); err != nil {
			return
		}
		if req[0] == 0x05 && req[1] == 0x01 && req[3] == 0x01 {
			_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		}
	}()

	ip := netip.MustParseAddr("93.184.216.34")
	p, err := NewEgressPolicy("tor-test", nil, []string{ip.String() + "/32"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	p.Dialer = NewTorDialer(listener.Addr().String())
	conn, _, err := p.DialPinned(context.Background(), ip.String(), 443, "test")
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()

	if _, _, err := p.DialPinned(context.Background(), "93.184.216.35", 443, "test"); err == nil {
		t.Fatal("out-of-scope address was allowed through Tor")
	}
}

func TestTorResolverUsesSocksResolveExtension(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		c, err := listener.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		greeting := make([]byte, 3)
		if _, err := io.ReadFull(c, greeting); err != nil {
			return
		}
		_, _ = c.Write([]byte{0x05, 0x00})
		var header [5]byte
		if _, err := io.ReadFull(c, header[:]); err != nil {
			return
		}
		host := make([]byte, int(header[4]))
		if _, err := io.ReadFull(c, host); err != nil {
			return
		}
		port := make([]byte, 2)
		if _, err := io.ReadFull(c, port); err != nil {
			return
		}
		if header[1] != 0xF0 || string(host) != "target.example" || binary.BigEndian.Uint16(port) != 0 {
			return
		}
		_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 93, 184, 216, 34, 0, 0})
	}()

	resolver := NewTorResolver(listener.Addr().String())
	ips, err := resolver(context.Background(), "target.example")
	if err != nil {
		t.Fatal(err)
	}
	if len(ips) != 1 || ips[0].String() != "93.184.216.34" {
		t.Fatalf("Tor resolver returned %v", ips)
	}
}

func TestTorDialerRejectsNonPinnedTarget(t *testing.T) {
	dial := NewTorDialer("127.0.0.1:9050")
	_, err := dial(context.Background(), "tcp", net.JoinHostPort("target.example", strconv.Itoa(443)))
	if err == nil {
		t.Fatal("Tor dialer accepted a hostname instead of a policy-pinned IP")
	}
}
