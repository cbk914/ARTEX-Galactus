package netroute

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// fakeTor is a SOCKS5 server that answers RESOLVE (0xF0) with resolveTo and
// CONNECT with a connection that writes "via-tor". It records every request.
type fakeTor struct {
	ln        net.Listener
	resolveTo netip.Addr
	mu        sync.Mutex
	resolved  []string
	connected []string
}

func startFakeTor(t *testing.T, resolveTo string) *fakeTor {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeTor{ln: ln, resolveTo: netip.MustParseAddr(resolveTo)}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go f.serve(c)
		}
	}()
	return f
}

func (f *fakeTor) serve(c net.Conn) {
	defer c.Close()
	greeting := make([]byte, 3)
	if _, err := io.ReadFull(c, greeting); err != nil {
		return
	}
	_, _ = c.Write([]byte{0x05, 0x00})
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(c, hdr); err != nil {
		return
	}
	var target string
	switch hdr[3] {
	case 0x01:
		b := make([]byte, 4)
		_, _ = io.ReadFull(c, b)
		target = netip.AddrFrom4([4]byte(b)).String()
	case 0x04:
		b := make([]byte, 16)
		_, _ = io.ReadFull(c, b)
		target = netip.AddrFrom16([16]byte(b)).String()
	case 0x03:
		n := make([]byte, 1)
		_, _ = io.ReadFull(c, n)
		b := make([]byte, int(n[0]))
		_, _ = io.ReadFull(c, b)
		target = string(b)
	}
	port := make([]byte, 2)
	_, _ = io.ReadFull(c, port)
	ok := []byte{0x05, 0x00, 0x00, 0x01}
	switch hdr[1] {
	case 0xF0:
		f.mu.Lock()
		f.resolved = append(f.resolved, target)
		f.mu.Unlock()
		if target == "nxdomain.example" {
			_, _ = c.Write([]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}
		a := f.resolveTo.As4()
		_, _ = c.Write(append(append(ok, a[:]...), 0, 0))
	case 0x01:
		f.mu.Lock()
		f.connected = append(f.connected, target)
		f.mu.Unlock()
		_, _ = c.Write(append(ok, 0, 0, 0, 0, 0, 0))
		_, _ = c.Write([]byte("via-tor"))
	}
}

func (f *fakeTor) seen() (resolved, connected []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string{}, f.resolved...), append([]string{}, f.connected...)
}

func directListener(t *testing.T) (string, func() int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var mu sync.Mutex
	n := 0
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			n++
			mu.Unlock()
			_, _ = c.Write([]byte("direct"))
			c.Close()
		}
	}()
	return ln.Addr().String(), func() int { mu.Lock(); defer mu.Unlock(); return n }
}

func readAll(t *testing.T, c net.Conn) string {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	b, _ := io.ReadAll(io.LimitReader(c, 64))
	return string(b)
}

func TestDirectModeDialsDirectly(t *testing.T) {
	defer SetForTest("direct", "", "")()
	addr, count := directListener(t)
	c, err := DialContext(nil)(context.Background(), "tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if got := readAll(t, c); got != "direct" || count() != 1 {
		t.Fatalf("direct dial got %q, %d connections", got, count())
	}
	if Enabled() || ProxyURL() != "" || ChildEnv() != nil {
		t.Fatal("direct mode reports Tor")
	}
}

func TestTorModeResolvesAndConnectsThroughTor(t *testing.T) {
	tor := startFakeTor(t, "93.184.216.34")
	defer SetForTest("tor", tor.ln.Addr().String(), "")()
	c, err := DialContext(nil)(context.Background(), "tcp", "target.example:443")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if got := readAll(t, c); got != "via-tor" {
		t.Fatalf("got %q", got)
	}
	resolved, connected := tor.seen()
	if strings.Join(resolved, ",") != "target.example" || strings.Join(connected, ",") != "93.184.216.34" {
		t.Fatalf("resolved=%v connected=%v", resolved, connected)
	}
	ips, err := LookupNetIP(context.Background(), "ip", "other.example")
	if err != nil || len(ips) != 1 || ips[0].String() != "93.184.216.34" {
		t.Fatalf("LookupNetIP = %v, %v", ips, err)
	}
}

func TestTorModeKeepsInternalDestinationsDirect(t *testing.T) {
	tor := startFakeTor(t, "93.184.216.34")
	defer SetForTest("tor", tor.ln.Addr().String(), "llm.example.com,.corp.example,203.0.113.0/24")()
	addr, count := directListener(t)
	c, err := DialContext(nil)(context.Background(), "tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if count() != 1 {
		t.Fatal("loopback destination did not stay direct")
	}
	for host, want := range map[string]bool{
		"postgres": true, "tor": true, "localhost": true, "host.docker.internal": true, "printer.local": true,
		"10.1.2.3": true, "172.20.0.5": true, "192.168.1.1": true, "100.64.1.1": true, "169.254.169.254": true,
		"fe80::1": true, "fd00::1": true, "::1": true, "[::1]": true,
		"llm.example.com": true, "a.corp.example": true, "corp.example": true, "203.0.113.9": true,
		"example.com": false, "8.8.8.8": false, "2001:4860:4860::8888": false, "notllm.example.com": false,
	} {
		if got := Bypass(host); got != want {
			t.Errorf("Bypass(%q) = %v, want %v", host, got, want)
		}
	}
	if _, connected := tor.seen(); len(connected) != 0 {
		t.Fatalf("internal dial went through Tor: %v", connected)
	}
}

func TestTorModeAppliesTheCallerGuardToTheResolvedAddress(t *testing.T) {
	tor := startFakeTor(t, "93.184.216.34")
	defer SetForTest("tor", tor.ln.Addr().String(), "")()
	var checked string
	d := &net.Dialer{Control: func(_, address string, _ syscall.RawConn) error {
		checked = address
		return errors.New("blocked by guard")
	}}
	if _, err := DialContext(d)(context.Background(), "tcp", "target.example:443"); err == nil || !strings.Contains(err.Error(), "blocked by guard") {
		t.Fatalf("guard not applied: %v", err)
	}
	if checked != "93.184.216.34:443" {
		t.Fatalf("guard saw %q", checked)
	}
	if _, connected := tor.seen(); len(connected) != 0 {
		t.Fatal("a refused address was still connected")
	}
}

func TestTorModeRefusesWhatOnlyADirectConnectionCouldDo(t *testing.T) {
	tor := startFakeTor(t, "10.0.0.7")
	defer SetForTest("tor", tor.ln.Addr().String(), "")()
	if _, err := DialContext(nil)(context.Background(), "tcp", "rebind.example:80"); !errors.Is(err, ErrTorRequired) {
		t.Fatalf("public name resolving to a private address: %v", err)
	}
	if _, err := DialContext(nil)(context.Background(), "udp", "8.8.8.8:53"); !errors.Is(err, ErrTorRequired) {
		t.Fatalf("UDP to a public address: %v", err)
	}
	if err := CheckDatagram("8.8.8.8"); !errors.Is(err, ErrTorRequired) {
		t.Fatalf("CheckDatagram public: %v", err)
	}
	if err := CheckDatagram("10.0.0.1"); err != nil {
		t.Fatalf("CheckDatagram internal: %v", err)
	}
}

func TestTorModeNeverFallsBackToDirect(t *testing.T) {
	dead, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := dead.Addr().String()
	dead.Close()
	defer SetForTest("tor", deadAddr, "")()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := DialContext(nil)(ctx, "tcp", "93.184.216.34:443"); !errors.Is(err, ErrTorRequired) {
		t.Fatalf("Tor down: %v", err)
	}
	if _, err := LookupNetIP(ctx, "ip", "example.com"); err == nil {
		t.Fatal("lookup succeeded with Tor down")
	}
}

func TestConfigurationErrorsFailClosed(t *testing.T) {
	for _, tc := range []struct{ mode, addr string }{{"tor", ""}, {"onion", "127.0.0.1:9050"}, {"TOR ", ""}} {
		restore := SetForTest(tc.mode, tc.addr, "")
		if Err() == nil || !Enabled() {
			t.Errorf("mode %q addr %q: err=%v enabled=%v", tc.mode, tc.addr, Err(), Enabled())
		}
		if _, err := DialContext(nil)(context.Background(), "tcp", "93.184.216.34:443"); !errors.Is(err, ErrTorRequired) {
			t.Errorf("mode %q: public dial not refused: %v", tc.mode, err)
		}
		restore()
	}
	restore := SetForTest("", "tor:9050", "")
	if !Enabled() || Err() != nil || ProxyURL() != "socks5h://tor:9050" || TorAddr() != "tor:9050" {
		t.Fatal("an address alone must mean Tor mode")
	}
	restore()
	restore = SetForTest("direct", "tor:9050", "")
	if Enabled() || TorAddr() != "" {
		t.Fatal("direct must win over an address")
	}
	restore()
}

func dnsQuery(t *testing.T, name string, qtype dnsmessage.Type) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 0x1234, RecursionDesired: true})
	_ = b.StartQuestions()
	_ = b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name + "."), Type: qtype, Class: dnsmessage.ClassINET})
	out, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func parseReply(t *testing.T, b []byte) (dnsmessage.RCode, []string) {
	t.Helper()
	var p dnsmessage.Parser
	h, err := p.Start(b)
	if err != nil {
		t.Fatal(err)
	}
	_ = p.SkipAllQuestions()
	var ips []string
	for {
		rh, err := p.AnswerHeader()
		if err != nil {
			break
		}
		if rh.Type == dnsmessage.TypeA {
			a, _ := p.AResource()
			ips = append(ips, netip.AddrFrom4(a.A).String())
		} else {
			_ = p.SkipAnswer()
		}
	}
	return h.RCode, ips
}

func TestCatchAllResolverKeepsLookupsInsideTor(t *testing.T) {
	tor := startFakeTor(t, "93.184.216.34")
	defer SetForTest("tor", tor.ln.Addr().String(), "")()
	// A fake upstream DNS server for names that stay direct.
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	var forwarded []string
	var fmu sync.Mutex
	go func() {
		buf := make([]byte, 512)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			var p dnsmessage.Parser
			h, _ := p.Start(buf[:n])
			q, _ := p.Question()
			fmu.Lock()
			forwarded = append(forwarded, q.Name.String())
			fmu.Unlock()
			ip := netip.MustParseAddr("172.18.0.5")
			_, _ = pc.WriteTo(reply(h, &q, dnsmessage.RCodeSuccess, &ip), from)
		}
	}()
	ctx := context.Background()
	server := pc.LocalAddr().String()

	rc, ips := parseReply(t, answer(ctx, server, dnsQuery(t, "target.example", dnsmessage.TypeA)))
	if rc != dnsmessage.RCodeSuccess || strings.Join(ips, ",") != "93.184.216.34" {
		t.Fatalf("A through Tor: %v %v", rc, ips)
	}
	if rc, ips := parseReply(t, answer(ctx, server, dnsQuery(t, "target.example", dnsmessage.TypeAAAA))); rc != dnsmessage.RCodeSuccess || len(ips) != 0 {
		t.Fatalf("AAAA: %v %v", rc, ips)
	}
	if rc, _ := parseReply(t, answer(ctx, server, dnsQuery(t, "target.example", dnsmessage.TypeMX))); rc != dnsmessage.RCodeRefused {
		t.Fatalf("MX: %v", rc)
	}
	if rc, _ := parseReply(t, answer(ctx, server, dnsQuery(t, "nxdomain.example", dnsmessage.TypeA))); rc != dnsmessage.RCodeNameError {
		t.Fatalf("NXDOMAIN: %v", rc)
	}
	if rc, ips := parseReply(t, answer(ctx, server, dnsQuery(t, "postgres", dnsmessage.TypeA))); rc != dnsmessage.RCodeSuccess || strings.Join(ips, ",") != "172.18.0.5" {
		t.Fatalf("internal name: %v %v", rc, ips)
	}
	fmu.Lock()
	got := strings.Join(forwarded, ",")
	fmu.Unlock()
	if got != "postgres." {
		t.Fatalf("names sent to the configured DNS server: %q (only internal names may go there)", got)
	}

	// The process resolver uses the same answers.
	installResolver()
	defer func() { net.DefaultResolver = origResolver }()
	addrs, err := net.DefaultResolver.LookupHost(ctx, "process.example")
	if err != nil || strings.Join(addrs, ",") != "93.184.216.34" {
		t.Fatalf("process resolver: %v %v", addrs, err)
	}
	if _, err := net.DefaultResolver.LookupMX(ctx, "process.example"); err == nil {
		t.Fatal("MX lookup succeeded in Tor mode")
	}
}

func TestChildEnvUsesRemoteDNS(t *testing.T) {
	defer SetForTest("tor", "tor:9050", "")()
	env := strings.Join(ChildEnv(), "\n")
	for _, want := range []string{"ALL_PROXY=socks5h://tor:9050", "HTTPS_PROXY=socks5h://tor:9050", "NO_PROXY="} {
		if !strings.Contains(env, want) {
			t.Errorf("ChildEnv lacks %q", want)
		}
	}
}
