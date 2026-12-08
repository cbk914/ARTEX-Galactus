package netroute

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"time"
)

// Environment of the switch. ARTEX_NETWORK_MODE is "tor" or "direct"; unset
// means Tor when ARTEX_TOR_SOCKS_ADDR is set, so a deployment that only set
// the address keeps the behaviour it had. ARTEX_TOR_BYPASS lists hosts
// (exact name or ".suffix") and CIDRs that stay direct in Tor mode, such as a
// local LLM or an SMTP relay that refuses Tor exits.
const (
	EnvMode    = "ARTEX_NETWORK_MODE"
	EnvTorAddr = "ARTEX_TOR_SOCKS_ADDR"
	EnvBypass  = "ARTEX_TOR_BYPASS"

	ModeDirect = "direct"
	ModeTor    = "tor"
)

// ErrTorRequired is wrapped by every refusal of Tor mode: a datagram, or a
// destination that only a direct connection could reach.
var ErrTorRequired = errors.New("ARTEX_NETWORK_MODE=tor")

type config struct {
	mode        string
	torAddr     string
	bypassHosts []string
	bypassNets  []netip.Prefix
	err         error
}

var current atomic.Pointer[config]

func init() {
	cfg := fromEnv(os.Getenv)
	current.Store(cfg)
	installDefaults()
}

// Configure reads the environment again. Processes call it after changing
// their environment in tests; production relies on init.
func Configure() error {
	cfg := fromEnv(os.Getenv)
	current.Store(cfg)
	installDefaults()
	return cfg.err
}

// SetForTest installs a configuration and returns a function that restores
// the previous one.
func SetForTest(mode, torAddr, bypass string) func() {
	prev := current.Load()
	env := map[string]string{EnvMode: mode, EnvTorAddr: torAddr, EnvBypass: bypass}
	current.Store(fromEnv(func(k string) string { return env[k] }))
	return func() { current.Store(prev) }
}

func fromEnv(getenv func(string) string) *config {
	cfg := &config{
		mode:    strings.ToLower(strings.TrimSpace(getenv(EnvMode))),
		torAddr: strings.TrimSpace(getenv(EnvTorAddr)),
	}
	switch cfg.mode {
	case "":
		cfg.mode = ModeDirect
		if cfg.torAddr != "" {
			cfg.mode = ModeTor
		}
	case ModeDirect, ModeTor:
	default:
		// An unknown value must not silently mean direct: fail closed.
		cfg.err = fmt.Errorf("%s=%q is not tor or direct", EnvMode, cfg.mode)
		cfg.mode = ModeTor
	}
	if cfg.mode == ModeTor && cfg.torAddr == "" && cfg.err == nil {
		cfg.err = fmt.Errorf("%s=tor needs %s (host:port of the Tor SOCKS proxy)", EnvMode, EnvTorAddr)
	}
	for _, item := range strings.Split(getenv(EnvBypass), ",") {
		item = strings.ToLower(strings.TrimSpace(item))
		if item == "" {
			continue
		}
		if p, err := netip.ParsePrefix(item); err == nil {
			cfg.bypassNets = append(cfg.bypassNets, p.Masked())
			continue
		}
		if a, err := netip.ParseAddr(item); err == nil {
			cfg.bypassNets = append(cfg.bypassNets, netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()))
			continue
		}
		cfg.bypassHosts = append(cfg.bypassHosts, strings.TrimSuffix(item, "."))
	}
	return cfg
}

// Err returns the configuration error, if any. While it is set every
// connection Tor mode would carry fails: processes log it at startup.
func Err() error { return current.Load().err }

// Enabled reports whether ARTEX runs in Tor mode.
func Enabled() bool { return current.Load().mode == ModeTor }

// Mode returns "tor" or "direct".
func Mode() string { return current.Load().mode }

// TorAddr returns the Tor SOCKS address in Tor mode, "" otherwise.
func TorAddr() string {
	c := current.Load()
	if c.mode != ModeTor {
		return ""
	}
	return c.torAddr
}

// ProxyURL is the proxy a child process or a proxy-aware client should use in
// Tor mode: socks5h, so the client hands the hostname to Tor instead of
// resolving it. "" in direct mode.
func ProxyURL() string {
	if a := TorAddr(); a != "" {
		return "socks5h://" + a
	}
	return ""
}

// ProxyURLRemoteDNS is ProxyURL for clients that only accept the socks5
// scheme but still send hostnames to the proxy (Chromium, golang.org/x/net/proxy).
func ProxyURLRemoteDNS() string {
	if a := TorAddr(); a != "" {
		return "socks5://" + a
	}
	return ""
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// Bypass reports whether host stays direct in Tor mode: loopback, private,
// link-local and CGNAT addresses, names without a dot (Docker service names
// such as postgres or tor), local suffixes, and ARTEX_TOR_BYPASS. Tor exits
// cannot reach those anyway; everything else goes through Tor.
func Bypass(host string) bool {
	return current.Load().bypass(host)
}

func (c *config) bypass(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(strings.Trim(strings.TrimSpace(host), "[]"), "."))
	if host == "" {
		return false
	}
	if a, err := netip.ParseAddr(host); err == nil {
		return c.internalAddr(a)
	}
	if host == "localhost" || !strings.Contains(host, ".") {
		return true
	}
	for _, s := range []string{".localhost", ".local", ".internal", ".lan", ".home.arpa"} {
		if strings.HasSuffix(host, s) {
			return true
		}
	}
	for _, b := range c.bypassHosts {
		if strings.HasPrefix(b, ".") {
			if strings.HasSuffix(host, b) || host == b[1:] {
				return true
			}
		} else if host == b {
			return true
		}
	}
	return false
}

func (c *config) internalAddr(a netip.Addr) bool {
	if a.Zone() != "" {
		return true
	}
	a = a.Unmap()
	if a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() ||
		a.IsInterfaceLocalMulticast() || a.IsUnspecified() || cgnat.Contains(a) {
		return true
	}
	for _, p := range c.bypassNets {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// DialFunc is the shape of net.Dialer.DialContext.
type DialFunc = func(ctx context.Context, network, addr string) (net.Conn, error)

// DialContext returns the dial function of d (nil: a dialer with the settings
// of http.DefaultTransport) under the switch. In direct mode it is
// d.DialContext. In Tor mode a TCP connection to a public destination goes
// through Tor: a hostname is resolved by Tor, d.Control (the SSRF guard of the
// caller) checks the resolved address as it would a direct one, and Tor
// connects to that address. A destination Bypass accepts is dialled by d; a
// public name that resolves to an internal address, a datagram to a public
// destination and a failure to reach Tor are refused: Tor mode never falls
// back to a direct connection.
func DialContext(d *net.Dialer) DialFunc {
	if d == nil {
		d = &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		c := current.Load()
		if c.mode != ModeTor || strings.HasPrefix(network, "unix") {
			return d.DialContext(ctx, network, addr)
		}
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		if c.bypass(host) {
			return d.DialContext(ctx, network, addr)
		}
		if c.err != nil {
			return nil, fmt.Errorf("%w: %v", ErrTorRequired, c.err)
		}
		switch network {
		case "tcp", "tcp4", "tcp6":
		default:
			return nil, fmt.Errorf("%w: %s to %s refused, Tor carries TCP only", ErrTorRequired, network, addr)
		}
		p, err := parsePort(port)
		if err != nil {
			return nil, err
		}
		if d.Timeout > 0 {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, d.Timeout)
			defer cancel()
		}
		ip, err := c.resolveOne(ctx, host, network)
		if err != nil {
			return nil, err
		}
		if d.Control != nil {
			if err := d.Control(network, net.JoinHostPort(ip.String(), port), nil); err != nil {
				return nil, err
			}
		}
		conn, err := TorConnect(ctx, c.torAddr, ip, p)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrTorRequired, err)
		}
		// The connection outlives the dial: drop the dial deadline TorConnect
		// may have set from ctx.
		_ = conn.SetDeadline(time.Time{})
		return conn, nil
	}
}

func parsePort(s string) (uint16, error) {
	var n int
	if _, err := fmt.Sscanf(s, "%d", &n); err != nil || n < 1 || n > 65535 || fmt.Sprint(n) != s {
		return 0, fmt.Errorf("invalid port %q", s)
	}
	return uint16(n), nil
}

// resolveOne returns the address to connect to for host in Tor mode.
func (c *config) resolveOne(ctx context.Context, host, network string) (netip.Addr, error) {
	host = strings.Trim(host, "[]")
	if a, err := netip.ParseAddr(host); err == nil {
		return a.Unmap(), nil
	}
	ip, err := TorResolve(ctx, c.torAddr, host)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("%w: resolve %s through Tor: %v", ErrTorRequired, host, err)
	}
	if c.internalAddr(ip) {
		return netip.Addr{}, fmt.Errorf("%w: %s resolves to the internal address %s, which Tor cannot reach", ErrTorRequired, host, ip)
	}
	if (network == "tcp4" && !ip.Is4()) || (network == "tcp6" && !ip.Is6()) {
		return netip.Addr{}, fmt.Errorf("%w: %s has no %s address through Tor", ErrTorRequired, host, network)
	}
	return ip, nil
}

// LookupNetIP resolves host like net.DefaultResolver.LookupNetIP (network
// "ip", "ip4" or "ip6"), through Tor for a public name in Tor mode. Tor's
// RESOLVE returns one address.
func LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	c := current.Load()
	if c.mode != ModeTor || c.bypass(host) {
		return net.DefaultResolver.LookupNetIP(ctx, network, host)
	}
	if c.err != nil {
		return nil, fmt.Errorf("%w: %v", ErrTorRequired, c.err)
	}
	if a, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		return []netip.Addr{a}, nil
	}
	ip, err := TorResolve(ctx, c.torAddr, host)
	if err != nil {
		return nil, &net.DNSError{Err: "resolve through Tor: " + err.Error(), Name: host, IsNotFound: false}
	}
	if (network == "ip4" && !ip.Is4()) || (network == "ip6" && !ip.Is6()) {
		return nil, &net.DNSError{Err: "no such host through Tor for " + network, Name: host, IsNotFound: true}
	}
	return []netip.Addr{ip}, nil
}

// CheckDatagram refuses UDP to a public destination in Tor mode.
func CheckDatagram(host string) error {
	c := current.Load()
	if c.mode != ModeTor || c.bypass(host) {
		return nil
	}
	return fmt.Errorf("%w: UDP to %s refused, Tor carries TCP only", ErrTorRequired, host)
}

// ChildEnv returns the proxy variables a child process gets in Tor mode, so
// tools that honour them send their traffic to Tor. A tool that ignores them
// is not covered; see docs/security/NETWORK-MODE.md.
func ChildEnv() []string {
	u := ProxyURL()
	if u == "" {
		return nil
	}
	noProxy := "localhost,127.0.0.1,::1,.local,.internal,.localhost"
	return []string{
		"ALL_PROXY=" + u, "all_proxy=" + u,
		"HTTP_PROXY=" + u, "http_proxy=" + u,
		"HTTPS_PROXY=" + u, "https_proxy=" + u,
		"NO_PROXY=" + noProxy, "no_proxy=" + noProxy,
	}
}

// installDefaults routes http.DefaultTransport, and every transport cloned
// from it afterwards, and the process resolver through the switch.
func installDefaults() {
	if t, ok := http.DefaultTransport.(*http.Transport); ok {
		t.DialContext = DialContext(&net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second})
	}
	installResolver()
}

// LogStartup prints the mode once, and the configuration error if any.
func LogStartup(process string) {
	c := current.Load()
	switch {
	case c.err != nil:
		log.Printf("[netroute] %s: %v; every outside connection is refused until it is fixed", process, c.err)
	case c.mode == ModeTor:
		log.Printf("[netroute] %s: network mode tor via %s (bypass: internal addresses%s)", process, c.torAddr, bypassSummary(c))
	default:
		log.Printf("[netroute] %s: network mode direct", process)
	}
}

func bypassSummary(c *config) string {
	if len(c.bypassHosts)+len(c.bypassNets) == 0 {
		return ""
	}
	parts := append([]string{}, c.bypassHosts...)
	for _, p := range c.bypassNets {
		parts = append(parts, p.String())
	}
	return ", " + strings.Join(parts, ", ")
}

// Resolver adapts LookupNetIP to the resolver interfaces that take a value
// with a LookupNetIP method (net.DefaultResolver's shape).
type Resolver struct{}

// LookupNetIP is netroute.LookupNetIP.
func (Resolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	return LookupNetIP(ctx, network, host)
}

// Dialer adapts DialContext to interfaces that take a value with a
// DialContext method (net.Dialer's shape).
type Dialer struct{ D *net.Dialer }

// DialContext dials through the switch with the settings of d.D.
func (d Dialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return DialContext(d.D)(ctx, network, addr)
}
