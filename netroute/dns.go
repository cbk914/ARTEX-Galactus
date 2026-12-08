package netroute

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// origResolver is the resolver the process started with, restored in direct
// mode.
var origResolver = net.DefaultResolver

// installResolver replaces net.DefaultResolver in Tor mode, the resolver of
// every lookup and of every dial by name that does not bring its own. It
// answers in process instead of sending the query to the configured DNS
// server:
//   - a name Bypass accepts (a Docker service, a local suffix, ARTEX_TOR_BYPASS)
//     is forwarded to the configured server unchanged;
//   - an A question for any other name is answered with Tor's RESOLVE;
//   - every other question for such a name (AAAA, MX, TXT, ...) gets an empty
//     answer or REFUSED, since Tor cannot carry it.
//
// So a client that bypasses DialContext still cannot leak a lookup. It can
// still connect directly to an address it learnt: only DialContext routes
// connections.
func installResolver() {
	if !Enabled() {
		net.DefaultResolver = origResolver
		return
	}
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: dialDNS}
}

func dialDNS(ctx context.Context, network, server string) (net.Conn, error) {
	return &dnsConn{server: server, ready: make(chan struct{})}, nil
}

// dnsConn is the in-process DNS server one Go resolver exchange talks to. It
// implements net.PacketConn, so the resolver frames messages as datagrams.
type dnsConn struct {
	server   string
	mu       sync.Mutex
	reply    []byte
	ready    chan struct{}
	once     sync.Once
	deadline time.Time
	closed   bool
}

var errDNSClosed = errors.New("netroute: DNS exchange closed")

func (c *dnsConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	deadline := c.deadline
	c.mu.Unlock()
	ctx := context.Background()
	if !deadline.IsZero() {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, deadline)
		defer cancel()
	}
	reply := answer(ctx, c.server, b)
	c.mu.Lock()
	c.reply = reply
	c.mu.Unlock()
	c.once.Do(func() { close(c.ready) })
	return len(b), nil
}

func (c *dnsConn) Read(b []byte) (int, error) {
	c.mu.Lock()
	deadline := c.deadline
	c.mu.Unlock()
	var timer <-chan time.Time
	if !deadline.IsZero() {
		t := time.NewTimer(time.Until(deadline))
		defer t.Stop()
		timer = t.C
	}
	select {
	case <-c.ready:
	case <-timer:
		return 0, timeoutError{}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.reply == nil {
		return 0, errDNSClosed
	}
	n := copy(b, c.reply)
	c.reply = nil
	return n, nil
}

func (c *dnsConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, err := c.Read(b)
	return n, c.RemoteAddr(), err
}

func (c *dnsConn) WriteTo(b []byte, _ net.Addr) (int, error) { return c.Write(b) }

func (c *dnsConn) Close() error {
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
	c.once.Do(func() { close(c.ready) })
	return nil
}

func (c *dnsConn) LocalAddr() net.Addr  { return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)} }
func (c *dnsConn) RemoteAddr() net.Addr { return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 53} }

func (c *dnsConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	c.deadline = t
	c.mu.Unlock()
	return nil
}
func (c *dnsConn) SetReadDeadline(t time.Time) error  { return c.SetDeadline(t) }
func (c *dnsConn) SetWriteDeadline(t time.Time) error { return nil }

type timeoutError struct{}

func (timeoutError) Error() string   { return "netroute: DNS timeout" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }

// answer returns the reply to the DNS query q.
func answer(ctx context.Context, server string, q []byte) []byte {
	var p dnsmessage.Parser
	h, err := p.Start(q)
	if err != nil {
		return nil
	}
	question, err := p.Question()
	if err != nil {
		return reply(h, nil, dnsmessage.RCodeFormatError, nil)
	}
	name := strings.TrimSuffix(question.Name.String(), ".")
	c := current.Load()
	if c.mode != ModeTor || c.bypass(name) {
		if out, err := forward(ctx, server, q); err == nil {
			return out
		}
		return reply(h, &question, dnsmessage.RCodeServerFailure, nil)
	}
	if c.err != nil {
		return reply(h, &question, dnsmessage.RCodeServerFailure, nil)
	}
	switch question.Type {
	case dnsmessage.TypeA:
		ip, err := TorResolve(ctx, c.torAddr, name)
		if err != nil {
			if strings.Contains(err.Error(), "reply 4") {
				return reply(h, &question, dnsmessage.RCodeNameError, nil)
			}
			return reply(h, &question, dnsmessage.RCodeServerFailure, nil)
		}
		if !ip.Is4() {
			return reply(h, &question, dnsmessage.RCodeSuccess, nil)
		}
		return reply(h, &question, dnsmessage.RCodeSuccess, &ip)
	case dnsmessage.TypeAAAA:
		// Tor's RESOLVE answers one address, IPv4 when there is one: the A
		// question covers the name. An empty answer, not an error, keeps
		// dual-stack lookups working.
		return reply(h, &question, dnsmessage.RCodeSuccess, nil)
	default:
		return reply(h, &question, dnsmessage.RCodeRefused, nil)
	}
}

func reply(h dnsmessage.Header, q *dnsmessage.Question, rcode dnsmessage.RCode, a *netip.Addr) []byte {
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{
		ID: h.ID, Response: true, OpCode: h.OpCode, RecursionDesired: h.RecursionDesired,
		RecursionAvailable: true, RCode: rcode,
	})
	b.EnableCompression()
	if err := b.StartQuestions(); err != nil {
		return nil
	}
	if q != nil {
		if err := b.Question(*q); err != nil {
			return nil
		}
		if a != nil {
			if err := b.StartAnswers(); err != nil {
				return nil
			}
			hdr := dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60}
			if err := b.AResource(hdr, dnsmessage.AResource{A: a.As4()}); err != nil {
				return nil
			}
		}
	}
	out, err := b.Finish()
	if err != nil {
		return nil
	}
	return out
}

// forward sends q to the configured server, for names that stay direct.
func forward(ctx context.Context, server string, q []byte) ([]byte, error) {
	d := net.Dialer{Timeout: 5 * time.Second}
	conn, err := d.DialContext(ctx, "udp", server)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	}
	if _, err := conn.Write(q); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}
