//go:build !windows

package server

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPrivateUploadFileLockCrossProcess(t *testing.T) {
	if childRoot := os.Getenv("ARTEX_TEST_PRIVATE_UPLOAD_LOCK_CHILD"); childRoot != "" {
		root, err := os.OpenRoot(childRoot)
		if err != nil {
			t.Fatal(err)
		}
		defer root.Close()
		unlock, err := acquirePrivateUploadFileLock(t.Context(), root)
		if err != nil {
			t.Fatal(err)
		}
		defer unlock()
		fmt.Fprintln(os.Stdout, "LOCKED")
		_, _ = io.Copy(io.Discard, os.Stdin)
		return
	}
	dataDir := t.TempDir()
	root, err := openPrivateTaskUploadRoot(dataDir, 7, 70, true)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	privateDir := filepath.Join(dataDir, privateTaskUploadsDir, "tasks", "7", "70")
	cmd := exec.Command(os.Args[0], "-test.run=^TestPrivateUploadFileLockCrossProcess$")
	cmd.Env = append(os.Environ(), "ARTEX_TEST_PRIVATE_UPLOAD_LOCK_CHILD="+privateDir)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = stdin.Close()
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	})
	ready := make(chan error, 1)
	go func() {
		line, err := bufio.NewReader(stdout).ReadString('\n')
		if err == nil && strings.TrimSpace(line) != "LOCKED" {
			err = fmt.Errorf("unexpected child response %q", line)
		}
		ready <- err
	}()
	select {
	case err := <-ready:
		if err != nil {
			t.Fatalf("child did not lock: %v; %s", err, stderr.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("child did not acquire private upload lock")
	}
	waitCtx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if release, err := acquirePrivateUploadFileLock(waitCtx, root); !errors.Is(err, context.DeadlineExceeded) {
		if release != nil {
			release()
		}
		t.Fatalf("another process held the lock, got %v", err)
	}
	if err := stdin.Close(); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("lock child failed: %v; %s", err, stderr.String())
	}
	unlock, err := acquirePrivateUploadFileLock(t.Context(), root)
	if err != nil {
		t.Fatalf("lock was not released after process exit: %v", err)
	}
	unlock()
}

func TestPrivateUploadFileLockRejectsHardlink(t *testing.T) {
	dataDir := t.TempDir()
	root, err := openPrivateTaskUploadRoot(dataDir, 7, 70, true)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	outside := filepath.Join(t.TempDir(), "sentinel")
	if err := os.WriteFile(outside, []byte("unchanged"), 0o600); err != nil {
		t.Fatal(err)
	}
	linked := filepath.Join(dataDir, privateTaskUploadsDir, "tasks", "7", "70", privateUploadAdmissionLock)
	if err := os.Link(outside, linked); err != nil {
		t.Skipf("hardlinks unavailable: %v", err)
	}
	if release, err := acquirePrivateUploadFileLock(t.Context(), root); err == nil {
		release()
		t.Fatal("hardlinked admission file was accepted")
	}
	data, err := os.ReadFile(outside)
	if err != nil || string(data) != "unchanged" {
		t.Fatalf("outside sentinel changed: %q %v", data, err)
	}
}
