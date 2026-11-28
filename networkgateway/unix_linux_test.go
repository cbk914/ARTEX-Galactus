//go:build linux

package networkgateway

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/networkpolicy"
)

type fixedUnixGate struct{ target, peer string }

func (g fixedUnixGate) Dial(ctx context.Context, campaignID int64, network, target string) (net.Conn, error) {
	if campaignID != 9 || network != "tcp" || target != g.target {
		return nil, networkpolicy.ErrDenied
	}
	return (&net.Dialer{}).DialContext(ctx, "tcp", g.peer)
}

func unixConnect(t *testing.T, socketPath, target string) (net.Conn, *bufio.Reader, string) {
	t.Helper()
	conn, err := net.DialTimeout("unix", socketPath, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(conn)
	status, err := reader.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if line == "\r\n" {
			return conn, reader, status
		}
	}
}

func TestGatewayUnixAllowsOnlyCampaignBoundConnect(t *testing.T) {
	peer, closePeer := localEcho(t)
	defer closePeer()
	target := "approved.test:443"
	gateway, err := New(9, fixedUnixGate{target: target, peer: peer}, func(context.Context, networkpolicy.Denial) error { return nil }, Limits{MaxDuration: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "gateway.sock")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- ServeUnix(ctx, path, gateway) }()
	stopped := false
	defer func() {
		cancel()
		if !stopped {
			<-done
		}
	}()
	for i := 0; i < 100; i++ {
		if _, err := os.Lstat(path); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != 0o600 {
		select {
		case serveErr := <-done:
			stopped = true
			t.Fatalf("gateway listener failed before creating socket: %v", serveErr)
		default:
		}
		t.Fatalf("gateway socket was not private: %v, %v", info, err)
	}
	client, reader, status := unixConnect(t, path, target)
	if !strings.Contains(status, "200 Connection Established") {
		t.Fatalf("approved CONNECT: %q", status)
	}
	if _, err := client.Write([]byte("PING")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(reader, buf); err != nil || string(buf) != "PING" {
		t.Fatalf("approved tunnel: %q %v", buf, err)
	}
	denied, _, status := unixConnect(t, path, "unapproved.test:443")
	denied.Close()
	if !strings.Contains(status, "403 Forbidden") {
		t.Fatalf("unapproved CONNECT: %q", status)
	}
	cancel()
	if err := client.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Read(make([]byte, 1)); err == nil {
		t.Fatal("active tunnel stayed open after gateway shutdown")
	}
	client.Close()
}

func TestGatewayUnixRejectsUnsafeSocketPaths(t *testing.T) {
	if err := validateGatewaySocketPath("gateway.sock"); err == nil {
		t.Fatal("accepted relative socket path")
	}
	dir := t.TempDir()
	if err := validateGatewaySocketPath(filepath.Join(dir, "other.sock")); err == nil {
		t.Fatal("accepted unexpected socket basename")
	}
	path := filepath.Join(dir, "gateway.sock")
	if err := os.WriteFile(path, []byte("existing"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := validateGatewaySocketPath(path); err == nil {
		t.Fatal("accepted an occupied socket path")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := validateGatewaySocketPath(path); err == nil {
		t.Fatal("accepted writable socket directory")
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "alias")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	if err := validateGatewaySocketPath(filepath.Join(link, "gateway.sock")); err == nil {
		t.Fatal("accepted symlinked socket directory")
	}
}

func TestGatewayUnixBoundsIncompleteHeaderConnections(t *testing.T) {
	gateway, err := New(9, fixedUnixGate{}, func(context.Context, networkpolicy.Denial) error { return nil }, Limits{MaxConcurrent: 1})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "gateway.sock")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- ServeUnix(ctx, path, gateway) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("stop gateway: %v", err)
		}
	}()
	for i := 0; i < 100; i++ {
		if _, err := os.Lstat(path); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	// Six partial headers fill the accepted-connection budget for one tunnel
	// slot. They never enter the CONNECT handler or consume its tunnel slot.
	var held []net.Conn
	defer func() {
		for _, conn := range held {
			conn.Close()
		}
	}()
	for i := 0; i < 6; i++ {
		conn, err := net.DialTimeout("unix", path, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, conn)
		if _, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: "); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(100 * time.Millisecond)
	queued, err := net.DialTimeout("unix", path, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer queued.Close()
	if _, err := io.WriteString(queued, "GET / HTTP/1.1\r\nHost: local\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	if err := queued.SetReadDeadline(time.Now().Add(200 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if _, err := bufio.NewReader(queued).ReadString('\n'); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("excess connection was served while the accepted budget was full: %v", err)
	}
	if err := held[0].Close(); err != nil {
		t.Fatal(err)
	}
	if err := queued.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	status, err := bufio.NewReader(queued).ReadString('\n')
	if err != nil || !strings.Contains(status, "405 Method Not Allowed") {
		t.Fatalf("queued connection did not resume after release: %q, %v", status, err)
	}
}

func TestGatewayPeerListenerRejectsWrongUID(t *testing.T) {
	path := filepath.Join(t.TempDir(), "peer.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	guarded := gatewayPeerListener{listener, uint32(os.Geteuid() + 1)}
	done := make(chan error, 1)
	go func() { _, err := guarded.Accept(); done <- err }()
	client, err := net.DialTimeout("unix", path, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if err := client.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("wrong UID connection was not closed: %v", err)
	}
	listener.Close()
	if err := <-done; err == nil {
		t.Fatal("closed listener unexpectedly accepted a peer")
	}
}
