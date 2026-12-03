package sandbox

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestDockerSandboxE2EWorkdir verifies that a nested intent CWD is the
// container path and that a relative artifact lands in that intent directory.
func TestDockerSandboxE2EWorkdir(t *testing.T) {
	if os.Getenv("ARTEX_SANDBOX_DOCKER_TEST") != "1" {
		t.Skip("set ARTEX_SANDBOX_DOCKER_TEST=1 after building local worker and proxy images")
	}
	workspaceRoot := t.TempDir()
	auditRoot := t.TempDir()
	taskID := fmt.Sprintf("wd-%d", time.Now().UnixNano())
	taskDir := filepath.Join(workspaceRoot, taskID)
	intentDir := filepath.Join(taskDir, "i1")
	for _, dir := range []string{workspaceRoot, auditRoot, taskDir, intentDir} {
		if err := os.MkdirAll(dir, 0o777); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, 0o777); err != nil {
			t.Fatal(err)
		}
	}
	backend := NewDockerBackend(DockerConfig{
		SocketPath:        "/var/run/docker.sock",
		WorkerImage:       DefaultWorkerImage,
		ProxyImage:        DefaultProxyImage,
		WorkspaceRoot:     workspaceRoot,
		HostWorkspaceRoot: workspaceRoot,
		AuditRoot:         auditRoot,
		HostAuditRoot:     auditRoot,
		TaskNetPrefix:     "artex-test-workdir-",
		EgressNet:         "artex-test-workdir-egress-net",
	})
	t.Cleanup(func() {
		_ = backend.Delete(context.Background(), taskID)
		backend.removeNetwork(context.Background(), "artex-test-workdir-egress-net")
	})
	result, err := backend.Exec(context.Background(), taskID, ExecRequest{
		Argv:      []string{"bash", "-c", "pwd; printf 'intent-cwd' > marker.txt"},
		Workdir:   "/workspace/i1",
		TimeoutMS: 30000,
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(result.Stdout) != "/workspace/i1" {
		t.Fatalf("pwd = %q, want /workspace/i1", result.Stdout)
	}
	data, err := os.ReadFile(filepath.Join(intentDir, "marker.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "intent-cwd" {
		t.Fatalf("artifact = %q", data)
	}
	if _, err := os.Stat(filepath.Join(taskDir, "marker.txt")); !os.IsNotExist(err) {
		t.Fatalf("artifact escaped the intent directory: %v", err)
	}
}
