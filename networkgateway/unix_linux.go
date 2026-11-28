//go:build linux

package networkgateway

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"golang.org/x/net/netutil"
)

// ServeUnix exposes one campaign gateway to a same-UID executor through a
// private, pre-created socket directory. The broker must give only that
// campaign's sandbox a read-only mount of the directory.
func ServeUnix(ctx context.Context, socketPath string, gateway *Gateway) error {
	if gateway == nil {
		return errors.New("campaign gateway is required")
	}
	if err := validateGatewaySocketPath(socketPath); err != nil {
		return err
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: socketPath, Net: "unix"})
	if err != nil {
		return err
	}
	defer listener.Close()
	if err := os.Chmod(socketPath, 0o600); err != nil {
		return err
	}
	serveCtx, cancelServe := context.WithCancel(ctx)
	defer cancelServe()
	server := &http.Server{
		Handler:           gateway,
		BaseContext:       func(net.Listener) context.Context { return serveCtx },
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       15 * time.Second,
		MaxHeaderBytes:    8 << 10,
	}
	done := make(chan error, 1)
	// Tunnel slots do not count peers stalled before a complete HTTP header.
	// Bound those accepted sockets as well, including idle keep-alive peers.
	peers := netutil.LimitListener(gatewayPeerListener{listener, uint32(os.Geteuid())}, gateway.limits.MaxConcurrent*2+4)
	go func() { done <- server.Serve(peers) }()
	select {
	case err := <-done:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			_ = server.Close()
			return err
		}
		<-done
		return nil
	}
}

func validateGatewaySocketPath(path string) error {
	if !filepath.IsAbs(path) || filepath.Base(path) != "gateway.sock" {
		return errors.New("gateway requires an absolute gateway.sock path")
	}
	if _, err := os.Lstat(path); err == nil {
		return errors.New("gateway socket path already exists")
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	dir := filepath.Dir(path)
	for current := dir; ; current = filepath.Dir(current) {
		info, err := os.Lstat(current)
		if err != nil {
			return err
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || !info.IsDir() {
			return fmt.Errorf("gateway socket ancestor %q is not a directory", current)
		}
		if current == dir {
			if stat.Uid != uint32(os.Geteuid()) || info.Mode().Perm() != 0o700 {
				return errors.New("gateway socket directory must be owned by the gateway UID and mode 0700")
			}
		} else if info.Mode().Perm()&0o022 != 0 && !(stat.Uid == 0 && info.Mode()&os.ModeSticky != 0) {
			return fmt.Errorf("gateway socket ancestor %q is writable by another identity", current)
		}
		if current == filepath.Dir(current) {
			break
		}
	}
	return nil
}

type gatewayPeerListener struct {
	*net.UnixListener
	uid uint32
}

func (l gatewayPeerListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.AcceptUnix()
		if err != nil {
			return nil, err
		}
		uid, err := gatewayPeerUID(conn)
		if err == nil && uid == l.uid {
			return conn, nil
		}
		_ = conn.Close()
	}
}

func gatewayPeerUID(conn *net.UnixConn) (uint32, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, err
	}
	var uid uint32
	var controlErr error
	if err := raw.Control(func(fd uintptr) {
		cred, err := syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
		if err != nil {
			controlErr = err
			return
		}
		uid = cred.Uid
	}); err != nil {
		return 0, err
	}
	return uid, controlErr
}
