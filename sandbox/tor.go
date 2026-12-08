package sandbox

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/netroute"
)

// NewTorResolver resolves hostnames with Tor's SOCKS5 RESOLVE extension, so
// task-scope DNS lookups do not leave through the Docker host's resolver.
func NewTorResolver(proxyAddr string) func(context.Context, string) ([]netip.Addr, error) {
	return func(ctx context.Context, host string) ([]netip.Addr, error) {
		ip, err := netroute.TorResolve(ctx, proxyAddr, host)
		if err != nil {
			return nil, err
		}
		return []netip.Addr{ip}, nil
	}
}

// NewTorDialer returns a context-aware SOCKS5 CONNECT dialer. Callers must
// pass a policy-validated, pinned IP as addr; Tor is only the transport.
func NewTorDialer(proxyAddr string) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if network != "tcp" && network != "tcp4" && network != "tcp6" {
			return nil, fmt.Errorf("Tor dialer does not support network %q", network)
		}
		host, portText, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("invalid Tor target %q: %w", addr, err)
		}
		ip, err := netip.ParseAddr(strings.Trim(host, "[]"))
		if err != nil {
			return nil, fmt.Errorf("Tor target must be a pinned IP address: %w", err)
		}
		port, err := strconv.Atoi(portText)
		if err != nil || port < 1 || port > 65535 {
			return nil, fmt.Errorf("invalid Tor target port %q", portText)
		}
		return netroute.TorConnect(ctx, proxyAddr, ip.Unmap(), uint16(port))
	}
}
