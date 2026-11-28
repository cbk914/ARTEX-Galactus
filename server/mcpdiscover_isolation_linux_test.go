//go:build linux

package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestStdioMCPDoesNotStartOnHostDuringTaskIsolation(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "started")
	args, err := json.Marshal([]string{"-c", "printf started > " + shellQuote(marker)})
	if err != nil {
		t.Fatal(err)
	}
	server := &db.MCPServer{Name: "synthetic", Transport: "stdio", Command: "sh", Args: args}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	client, err := connectMCP(ctx, server, ExecPrivilege{}, true)
	if client != nil {
		_ = client.Close()
		t.Fatal("isolated mode returned a host stdio MCP client")
	}
	if err == nil || !strings.Contains(err.Error(), "sandbox-backed MCP transport is required") {
		t.Fatalf("isolated mode did not explain the missing boundary: %v", err)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("isolated mode started a host process: %v", err)
	}

	// The existing non-isolated mode still launches the configured command.
	client, controlErr := connectMCP(ctx, server, ExecPrivilege{}, false)
	if controlErr == nil && client != nil {
		defer client.Close()
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		if body, err := os.ReadFile(marker); err == nil && string(body) == "started" {
			break
		} else if time.Now().After(deadline) {
			t.Fatalf("non-isolated MCP command did not start: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestRemoteMCPDoesNotDialDuringTaskIsolation(t *testing.T) {
	var requests atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()
	for _, transport := range []string{"http", "sse"} {
		t.Run(transport, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			client, err := connectMCP(ctx, &db.MCPServer{Name: "synthetic", Transport: transport, URL: target.URL}, ExecPrivilege{}, true)
			if client != nil {
				_ = client.Close()
				t.Fatal("isolated mode returned a remote MCP client")
			}
			if err == nil || !strings.Contains(err.Error(), "sandbox-backed MCP transport is required") {
				t.Fatalf("isolated mode did not refuse remote MCP: %v", err)
			}
		})
	}
	if got := requests.Load(); got != 0 {
		t.Fatalf("isolated mode contacted shared remote MCP %d times", got)
	}
}
