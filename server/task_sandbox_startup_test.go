package server

import (
	"context"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestNewServerInstallsTaskSandboxController(t *testing.T) {
	dataDir := t.TempDir()
	m, err := NewManager(dataDir, "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	backend := &sandboxBackendRecorder{created: make(map[int64]int)}
	s, err := newServer(ctx, m, t.TempDir(), dataDir, t.TempDir(), backend, func(context.Context) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	if s.taskSandboxes == nil || s.taskSandboxes.broker != backend {
		t.Fatal("task sandbox controller was not installed during server construction")
	}
	hostTools, _ := s.hostTools()
	for _, tool := range hostTools {
		if tool.Name() == "traffic_search" || tool.Name() == "list_tasks" || tool.Name() == "create_skill" {
			t.Fatalf("isolated startup exposed host tool %s", tool.Name())
		}
	}
	cancel()
	waitCtx, stop := context.WithTimeout(context.Background(), 10*time.Second)
	defer stop()
	if err := s.Wait(waitCtx); err != nil {
		t.Fatalf("stop server: %v", err)
	}
	s.FlushLLMHealth()
}
