// Package netroute decides how ARTEX opens connections to the outside world:
// directly, or through Tor when ARTEX_NETWORK_MODE=tor. This file is the
// minimal SOCKS5 client it uses: CONNECT to an IP address and Tor's RESOLVE
// extension (command 0xF0), so no hostname is ever resolved outside Tor.
package netroute

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"time"
)

// TorConnect opens a TCP connection to ip:port through the Tor SOCKS proxy at
// proxyAddr. The address must already be resolved and checked: Tor is only
// the transport.
func TorConnect(ctx context.Context, proxyAddr string, ip netip.Addr, port uint16) (net.Conn, error) {
	conn, err := torSocket(ctx, proxyAddr)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			_ = conn.Close()
		}
	}()
	if err := torGreeting(conn); err != nil {
		return nil, err
	}
	request := []byte{0x05, 0x01, 0x00}
	if ip.Is4() {
		request = append(request, 0x01)
		v := ip.As4()
		request = append(request, v[:]...)
	} else {
		request = append(request, 0x04)
		v := ip.As16()
		request = append(request, v[:]...)
	}
	var p [2]byte
	binary.BigEndian.PutUint16(p[:], port)
	request = append(request, p[:]...)
	if _, err := conn.Write(request); err != nil {
		return nil, fmt.Errorf("send Tor SOCKS CONNECT: %w", err)
	}
	if _, err := torReply(conn); err != nil {
		return nil, err
	}
	if deadline, hasDeadline := ctx.Deadline(); hasDeadline {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Time{})
	}
	ok = true
	return conn, nil
}

// TorResolve resolves host to one address with Tor's SOCKS5 RESOLVE
// extension, so the lookup leaves through a Tor exit and not through the
// resolvers of the host.
func TorResolve(ctx context.Context, proxyAddr, host string) (netip.Addr, error) {
	host = strings.TrimSuffix(strings.TrimSpace(host), ".")
	if host == "" || len(host) > 255 || strings.ContainsAny(host, "\x00/\\") {
		return netip.Addr{}, errors.New("invalid hostname for Tor resolution")
	}
	conn, err := torSocket(ctx, proxyAddr)
	if err != nil {
		return netip.Addr{}, err
	}
	defer conn.Close()
	if err := torGreeting(conn); err != nil {
		return netip.Addr{}, err
	}
	request := []byte{0x05, 0xF0, 0x00, 0x03, byte(len(host))}
	request = append(request, host...)
	request = append(request, 0x00, 0x00)
	if _, err := conn.Write(request); err != nil {
		return netip.Addr{}, fmt.Errorf("send Tor SOCKS RESOLVE: %w", err)
	}
	ip, err := torReply(conn)
	if err != nil {
		return netip.Addr{}, err
	}
	return ip, nil
}

func torSocket(ctx context.Context, proxyAddr string) (net.Conn, error) {
	if strings.TrimSpace(proxyAddr) == "" {
		return nil, errors.New("Tor SOCKS address is empty")
	}
	conn, err := (&net.Dialer{Timeout: 15 * time.Second}).DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("connect to Tor SOCKS proxy: %w", err)
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	}
	return conn, nil
}

func torGreeting(conn net.Conn) error {
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return fmt.Errorf("send Tor SOCKS greeting: %w", err)
	}
	var response [2]byte
	if _, err := io.ReadFull(conn, response[:]); err != nil {
		return fmt.Errorf("read Tor SOCKS greeting: %w", err)
	}
	if response != [2]byte{0x05, 0x00} {
		return fmt.Errorf("Tor SOCKS proxy rejected unauthenticated greeting: %x", response)
	}
	return nil
}

func torReply(conn net.Conn) (netip.Addr, error) {
	header := make([]byte, 4)
	if _, err := io.ReadFull(conn, header); err != nil {
		return netip.Addr{}, fmt.Errorf("read Tor SOCKS reply: %w", err)
	}
	if header[0] != 0x05 || header[1] != 0x00 {
		return netip.Addr{}, fmt.Errorf("Tor SOCKS request failed with reply %x", header[1])
	}
	var raw []byte
	switch header[3] {
	case 0x01:
		raw = make([]byte, 4)
	case 0x04:
		raw = make([]byte, 16)
	case 0x03:
		var n [1]byte
		if _, err := io.ReadFull(conn, n[:]); err != nil {
			return netip.Addr{}, err
		}
		raw = make([]byte, int(n[0]))
	default:
		return netip.Addr{}, fmt.Errorf("Tor SOCKS reply has invalid address type %d", header[3])
	}
	if _, err := io.ReadFull(conn, raw); err != nil {
		return netip.Addr{}, err
	}
	var port [2]byte
	if _, err := io.ReadFull(conn, port[:]); err != nil {
		return netip.Addr{}, err
	}
	if header[3] == 0x03 {
		return netip.Addr{}, errors.New("Tor SOCKS RESOLVE returned a hostname, not an IP")
	}
	ip, ok := netip.AddrFromSlice(raw)
	if !ok || !ip.IsValid() {
		return netip.Addr{}, errors.New("Tor SOCKS reply returned an invalid IP")
	}
	return ip.Unmap(), nil
}
