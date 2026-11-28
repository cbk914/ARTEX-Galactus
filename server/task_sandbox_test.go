package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandboxbroker"
)

type sandboxTaskStore struct {
	mu   sync.Mutex
	rows map[int64]*db.Task
	err  error
}

func (s *sandboxTaskStore) GetTask(id int64) (*db.Task, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return nil, s.err
	}
	if row := s.rows[id]; row != nil {
		copy := *row
		return &copy, nil
	}
	return nil, nil
}

func (s *sandboxTaskStore) ListTasks() ([]*db.Task, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return nil, s.err
	}
	var rows []*db.Task
	for _, row := range s.rows {
		copy := *row
		rows = append(rows, &copy)
	}
	return rows, nil
}

type sandboxBackendRecorder struct {
	mu          sync.Mutex
	created     map[int64]int
	ran         []string
	put         []string
	putFail     bool
	uploaded    []string
	uploadBytes []byte
	lastInput   []byte
	lastCommand string
	runOutput   string
	exitCode    int
	removed     []string
	removeFail  bool
	onCreate    func()
}

type sandboxFileBackend struct{ *sandboxBackendRecorder }

type boundBackendRecorder struct {
	*sandboxBackendRecorder
	boundMu  sync.Mutex
	bindings map[int64]string
	handles  map[int64]string
	onRebind func()
}

func (b *boundBackendRecorder) CreateBound(ctx context.Context, id int64, binding string) (string, bool, error) {
	b.boundMu.Lock()
	defer b.boundMu.Unlock()
	if handle := b.handles[id]; handle != "" {
		if b.bindings[id] != binding {
			return "", false, errors.New("campaign binding changed")
		}
		if b.onRebind != nil {
			b.onRebind()
		}
		return handle, false, nil
	}
	handle, err := b.sandboxBackendRecorder.Create(ctx, id)
	if err != nil {
		return "", false, err
	}
	b.bindings[id] = binding
	b.handles[id] = handle
	return handle, true, nil
}

func (b *boundBackendRecorder) LookupBound(_ context.Context, id int64, binding string) (string, bool, error) {
	b.boundMu.Lock()
	defer b.boundMu.Unlock()
	handle := b.handles[id]
	if handle == "" {
		return "", false, nil
	}
	if b.bindings[id] != binding {
		return "", false, errors.New("campaign binding changed")
	}
	return handle, true, nil
}

func (b *boundBackendRecorder) Remove(ctx context.Context, handle string) error {
	if err := b.sandboxBackendRecorder.Remove(ctx, handle); err != nil {
		return err
	}
	b.boundMu.Lock()
	defer b.boundMu.Unlock()
	for id, owned := range b.handles {
		if owned == handle {
			delete(b.handles, id)
			delete(b.bindings, id)
		}
	}
	return nil
}

func (b *sandboxFileBackend) RunInput(_ context.Context, handle, command string, input []byte) (string, error) {
	if command != "mkdir -p /campaign/main && cd /campaign/main && /bin/sh -c '/app/artex __artex-sandbox-filetool'" || handle != "handle-7" {
		return "", errors.New("unexpected sandbox file command")
	}
	var req agent.SandboxFileToolRequest
	if err := json.Unmarshal(input, &req); err != nil || req.Name != "Read" || req.SandboxDir != "main" {
		return "", errors.New("invalid sandbox file request")
	}
	return `{"text":"private file result","is_error":false}`, nil
}

func (b *sandboxBackendRecorder) Create(_ context.Context, id int64) (string, error) {
	b.mu.Lock()
	b.created[id]++
	hook := b.onCreate
	b.mu.Unlock()
	if hook != nil {
		hook()
	}
	return fmt.Sprintf("handle-%d", id), nil
}

func (b *sandboxBackendRecorder) CreateBound(ctx context.Context, id int64, _ string) (string, bool, error) {
	handle, err := b.Create(ctx, id)
	return handle, err == nil, err
}

func (b *sandboxBackendRecorder) LookupBound(context.Context, int64, string) (string, bool, error) {
	return "", false, nil
}

func (b *sandboxBackendRecorder) Run(_ context.Context, handle, command string) (string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.ran = append(b.ran, handle+":"+command)
	if b.exitCode != 0 {
		if b.runOutput != "" {
			return b.runOutput, &sandboxbroker.CommandExitError{Code: b.exitCode}
		}
		return "sandbox diagnostic\n", &sandboxbroker.CommandExitError{Code: b.exitCode}
	}
	if b.runOutput != "" {
		return b.runOutput, nil
	}
	return handle, nil
}

func (b *sandboxBackendRecorder) RunInput(_ context.Context, handle, command string, input []byte) (string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.ran = append(b.ran, handle+":"+command+":"+string(input))
	b.lastInput = append([]byte(nil), input...)
	b.lastCommand = command
	if b.exitCode != 0 {
		if b.runOutput != "" {
			return b.runOutput, &sandboxbroker.CommandExitError{Code: b.exitCode}
		}
		return "sandbox diagnostic\n", &sandboxbroker.CommandExitError{Code: b.exitCode}
	}
	if b.runOutput != "" {
		return b.runOutput, nil
	}
	return handle, nil
}

func (b *sandboxBackendRecorder) PutArtifact(_ context.Context, handle, name string, _ []byte) (string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.putFail {
		return "", errors.New("synthetic private artifact failure")
	}
	b.put = append(b.put, handle+":"+name)
	return "digest", nil
}

func (b *sandboxBackendRecorder) PutUpload(_ context.Context, handle, name string, input io.Reader, size int64, digest string) error {
	data, err := io.ReadAll(io.LimitReader(input, size+1))
	if err != nil {
		return err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.uploaded = append(b.uploaded, handle+":"+name+":"+digest)
	b.uploadBytes = append([]byte(nil), data...)
	return nil
}

func (b *sandboxBackendRecorder) Remove(ctx context.Context, handle string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.removeFail {
		return errors.New("synthetic removal failure")
	}
	b.removed = append(b.removed, handle)
	return nil
}

func newSandboxTestController(t *testing.T) (*taskSandboxController, *sandboxTaskStore, *sandboxBackendRecorder, *bool) {
	t.Helper()
	store := &sandboxTaskStore{rows: map[int64]*db.Task{7: {ID: 7, ExplorationID: 70}, 8: {ID: 8, ExplorationID: 80}}}
	backend := &sandboxBackendRecorder{created: make(map[int64]int)}
	admit := true
	c, err := newTaskSandboxController(store, backend, func(string) (func(), bool) {
		if !admit {
			return nil, false
		}
		return func() {}, true
	}, []byte(strings.Repeat("k", 32)))
	if err != nil {
		t.Fatal(err)
	}
	return c, store, backend, &admit
}

func TestTaskSandboxRebindsAfterControllerRestartOnlyForSameAuthority(t *testing.T) {
	store := &sandboxTaskStore{rows: map[int64]*db.Task{7: {ID: 7, ExplorationID: 70}}}
	backend := &boundBackendRecorder{
		sandboxBackendRecorder: &sandboxBackendRecorder{created: make(map[int64]int)},
		bindings:               make(map[int64]string),
		handles:                make(map[int64]string),
	}
	admit := func(string) (func(), bool) { return func() {}, true }
	key := []byte(strings.Repeat("k", 32))
	info := agent.RunInfo{TaskID: 7, ExplorationID: 70}
	first, err := newTaskSandboxController(store, backend, admit, key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := first.Run(context.Background(), info, "first"); err != nil {
		t.Fatal(err)
	}
	restarted, err := newTaskSandboxController(store, backend, admit, key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := restarted.Run(context.Background(), info, "after restart"); err != nil {
		t.Fatalf("same task/exploration failed to rebind: %v", err)
	}
	backend.sandboxBackendRecorder.mu.Lock()
	created := backend.created[7]
	backend.sandboxBackendRecorder.mu.Unlock()
	if created != 1 {
		t.Fatalf("restart created %d sandboxes for one campaign", created)
	}
	cancelCtx, cancel := context.WithCancel(context.Background())
	backend.boundMu.Lock()
	backend.onRebind = cancel
	backend.boundMu.Unlock()
	canceled, err := newTaskSandboxController(store, backend, admit, key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := canceled.Run(cancelCtx, info, "canceled rebind"); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled rebind: %v", err)
	}
	backend.boundMu.Lock()
	backend.onRebind = nil
	backend.boundMu.Unlock()
	backend.sandboxBackendRecorder.mu.Lock()
	removed := len(backend.removed)
	backend.sandboxBackendRecorder.mu.Unlock()
	if removed != 0 {
		t.Fatalf("canceled rebind retired an existing sandbox: removals=%d", removed)
	}
	wrongKey, err := newTaskSandboxController(store, backend, admit, []byte(strings.Repeat("z", 32)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wrongKey.Run(context.Background(), info, "wrong key"); err == nil {
		t.Fatal("different durable key recovered the sandbox")
	}
	store.mu.Lock()
	store.rows[7].ExplorationID = 71
	store.mu.Unlock()
	differentExploration, err := newTaskSandboxController(store, backend, admit, key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := differentExploration.Run(context.Background(), agent.RunInfo{TaskID: 7, ExplorationID: 71}, "wrong exploration"); err == nil {
		t.Fatal("different exploration recovered the sandbox")
	}
}

func TestTaskSandboxStartupReconcilesOnlyBoundTerminalTasks(t *testing.T) {
	store := &sandboxTaskStore{rows: map[int64]*db.Task{
		7: {ID: 7, ExplorationID: 70, Status: "running"},
		8: {ID: 8, ExplorationID: 80, Status: "running"},
	}}
	backend := &boundBackendRecorder{
		sandboxBackendRecorder: &sandboxBackendRecorder{created: make(map[int64]int)},
		bindings:               make(map[int64]string),
		handles:                make(map[int64]string),
	}
	admit := func(string) (func(), bool) { return func() {}, true }
	key := []byte(strings.Repeat("k", 32))
	first, err := newTaskSandboxController(store, backend, admit, key)
	if err != nil {
		t.Fatal(err)
	}
	for _, info := range []agent.RunInfo{{TaskID: 7, ExplorationID: 70}, {TaskID: 8, ExplorationID: 80}} {
		if _, err := first.Run(context.Background(), info, "before restart"); err != nil {
			t.Fatal(err)
		}
	}
	store.mu.Lock()
	store.rows[7].Status = "done"
	store.mu.Unlock()
	wrongKey, err := newTaskSandboxController(store, backend, admit, []byte(strings.Repeat("z", 32)))
	if err != nil {
		t.Fatal(err)
	}
	if err := wrongKey.reconcileTerminalAtStartup(context.Background()); err == nil {
		t.Fatal("changed durable key retired a terminal sandbox")
	}
	backend.sandboxBackendRecorder.mu.Lock()
	if len(backend.removed) != 0 {
		t.Fatal("changed durable key removed a sandbox")
	}
	backend.sandboxBackendRecorder.mu.Unlock()
	restarted, err := newTaskSandboxController(store, backend, admit, key)
	if err != nil {
		t.Fatal(err)
	}
	backend.sandboxBackendRecorder.mu.Lock()
	backend.removeFail = true
	backend.sandboxBackendRecorder.mu.Unlock()
	if err := restarted.reconcileTerminalAtStartup(context.Background()); err == nil {
		t.Fatal("startup accepted failed terminal sandbox removal")
	}
	backend.sandboxBackendRecorder.mu.Lock()
	backend.removeFail = false
	backend.sandboxBackendRecorder.mu.Unlock()
	if err := restarted.reconcileTerminalAtStartup(context.Background()); err != nil {
		t.Fatal(err)
	}
	backend.sandboxBackendRecorder.mu.Lock()
	removed := append([]string(nil), backend.removed...)
	backend.sandboxBackendRecorder.mu.Unlock()
	if len(removed) != 1 || removed[0] != "handle-7" {
		t.Fatalf("startup retired wrong sandboxes: %v", removed)
	}
	if _, err := restarted.Run(context.Background(), agent.RunInfo{TaskID: 8, ExplorationID: 80}, "after restart"); err != nil {
		t.Fatalf("active task could not rebind: %v", err)
	}
	backend.sandboxBackendRecorder.mu.Lock()
	created := backend.created[8]
	backend.sandboxBackendRecorder.mu.Unlock()
	if created != 1 {
		t.Fatalf("active sandbox recreated %d times", created)
	}
}

func TestTaskSandboxInteractiveLeaseForPausedTask(t *testing.T) {
	c, store, backend, admit := newSandboxTestController(t)
	ctx := context.Background()
	store.mu.Lock()
	store.rows[7].Paused = true
	store.mu.Unlock()
	info := agent.RunInfo{TaskID: 7, ExplorationID: 70, Interactive: true}
	if _, err := c.Run(ctx, info, "true"); err == nil {
		t.Fatal("interactive command ran without a lease")
	}
	if _, err := c.BeginInteractive(ctx, agent.RunInfo{TaskID: 7, ExplorationID: 71, Interactive: true}); err == nil {
		t.Fatal("another exploration acquired the lease")
	}
	release, err := c.BeginInteractive(ctx, info)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Run(ctx, info, "true"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Run(ctx, agent.RunInfo{TaskID: 7, ExplorationID: 70, IntentID: 1, Interactive: true}, "true"); err == nil {
		t.Fatal("worker used the interactive lease")
	}
	if _, err := c.Run(ctx, agent.RunInfo{TaskID: 7, ExplorationID: 70}, "true"); err == nil {
		t.Fatal("planner ran while the task was paused")
	}
	*admit = false
	if _, err := c.BeginInteractive(ctx, info); err == nil {
		t.Fatal("lease crossed the deletion barrier")
	}
	*admit = true
	if err := release(); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Run(ctx, info, "true"); err == nil {
		t.Fatal("interactive command ran after lease release")
	}
	backend.mu.Lock()
	defer backend.mu.Unlock()
	if len(backend.ran) != 1 {
		t.Fatalf("unexpected broker commands: %v", backend.ran)
	}
}

func TestTaskSandboxInteractiveLeaseRetainsTerminalSandboxUntilRelease(t *testing.T) {
	c, store, backend, _ := newSandboxTestController(t)
	ctx := context.Background()
	info := agent.RunInfo{TaskID: 7, ExplorationID: 70, Interactive: true}
	store.mu.Lock()
	store.rows[7].Status = "done"
	store.mu.Unlock()
	release, err := c.BeginInteractive(ctx, info)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Run(ctx, info, "true"); err != nil {
		t.Fatal(err)
	}
	if err := c.RetireTerminalTask(ctx, 7); err != nil {
		t.Fatal(err)
	}
	backend.mu.Lock()
	removedBeforeRelease := len(backend.removed)
	backend.mu.Unlock()
	if removedBeforeRelease != 0 {
		t.Fatal("retired a sandbox during an interactive turn")
	}
	if err := release(); err != nil {
		t.Fatal(err)
	}
	backend.mu.Lock()
	defer backend.mu.Unlock()
	if len(backend.removed) != 1 || backend.removed[0] != "handle-7" {
		t.Fatalf("terminal sandbox was not retired: %v", backend.removed)
	}
	if _, ok := c.entries[7]; ok {
		t.Fatal("terminal sandbox handle survived release")
	}
}

func TestTaskSandboxInteractiveLeaseReleaseIsIdempotent(t *testing.T) {
	c, store, backend, _ := newSandboxTestController(t)
	ctx := context.Background()
	info := agent.RunInfo{TaskID: 7, ExplorationID: 70, Interactive: true}
	store.mu.Lock()
	store.rows[7].Status = "done"
	store.mu.Unlock()
	first, err := c.BeginInteractive(ctx, info)
	if err != nil {
		t.Fatal(err)
	}
	second, err := c.BeginInteractive(ctx, info)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Run(ctx, info, "true"); err != nil {
		t.Fatal(err)
	}
	if err := first(); err != nil {
		t.Fatal(err)
	}
	if err := first(); err != nil {
		t.Fatalf("repeated release failed: %v", err)
	}
	var repeated sync.WaitGroup
	for i := 0; i < 8; i++ {
		repeated.Add(1)
		go func() {
			defer repeated.Done()
			if err := first(); err != nil {
				t.Errorf("concurrent repeated release failed: %v", err)
			}
		}()
	}
	repeated.Wait()
	if _, err := c.Run(ctx, info, "still authorized"); err != nil {
		t.Fatalf("repeated first release revoked the second lease: %v", err)
	}
	backend.mu.Lock()
	removedBeforeSecond := len(backend.removed)
	backend.mu.Unlock()
	if removedBeforeSecond != 0 {
		t.Fatal("repeated first release retired a sandbox during the second turn")
	}
	if err := second(); err != nil {
		t.Fatal(err)
	}
	backend.mu.Lock()
	defer backend.mu.Unlock()
	if len(backend.removed) != 1 {
		t.Fatalf("terminal sandbox retirement count = %d, want 1", len(backend.removed))
	}
}

func TestTaskSandboxUploadBindsTaskExplorationAndHandle(t *testing.T) {
	controller, _, backend, admit := newSandboxTestController(t)
	valid := agent.RunInfo{TaskID: 7, ExplorationID: 70}
	digest := strings.Repeat("a", 64)
	if err := controller.UploadAttachment(context.Background(), agent.RunInfo{TaskID: 7, ExplorationID: 71}, "report.txt", strings.NewReader("synthetic"), 9, digest); err == nil {
		t.Fatal("accepted upload for another exploration")
	}
	if len(backend.uploaded) != 0 || len(backend.created) != 0 {
		t.Fatal("unauthorized upload reached broker")
	}
	if err := controller.UploadAttachment(context.Background(), valid, "análisis final.txt", strings.NewReader("synthetic"), 9, digest); err != nil {
		t.Fatal(err)
	}
	if len(backend.uploaded) != 1 || backend.uploaded[0] != "handle-7:análisis final.txt:"+digest || string(backend.uploadBytes) != "synthetic" {
		t.Fatalf("upload was not bound to task handle: %+v", backend)
	}
	*admit = false
	if err := controller.UploadAttachment(context.Background(), valid, "second.txt", strings.NewReader("synthetic"), 9, digest); err == nil || len(backend.uploaded) != 1 {
		t.Fatal("upload crossed task deletion barrier")
	}
}

func TestTaskSandboxRejectsUnverifiedIdentityAndLifecycle(t *testing.T) {
	c, store, backend, admit := newSandboxTestController(t)
	ctx := context.Background()
	valid := agent.RunInfo{TaskID: 7, ExplorationID: 70}
	for _, info := range []agent.RunInfo{
		{}, {TaskID: 7}, {ExplorationID: 70},
		{TaskID: 7, ExplorationID: 80}, {TaskID: 9, ExplorationID: 90},
		{TaskID: 7, ExplorationID: 70, SessionID: "chat"},
	} {
		if _, err := c.Run(ctx, info, "true"); err == nil {
			t.Fatalf("accepted unverified identity %+v", info)
		}
	}
	for _, mutate := range []func(*db.Task){
		func(row *db.Task) { row.Paused = true },
		func(row *db.Task) { row.Queued = true },
		func(row *db.Task) { row.Status = "done" },
		func(row *db.Task) { row.ExplorationID = 71 },
	} {
		store.mu.Lock()
		store.rows[7] = &db.Task{ID: 7, ExplorationID: 70}
		mutate(store.rows[7])
		store.mu.Unlock()
		if _, err := c.Run(ctx, valid, "true"); err == nil {
			t.Fatal("accepted task after authority changed")
		}
	}
	store.mu.Lock()
	store.rows[7] = &db.Task{ID: 7, ExplorationID: 70}
	store.err = errors.New("database unavailable")
	store.mu.Unlock()
	if _, err := c.Run(ctx, valid, "true"); err == nil {
		t.Fatal("accepted task while database was unavailable")
	}
	store.mu.Lock()
	store.err = nil
	store.mu.Unlock()
	*admit = false
	if _, err := c.Run(ctx, valid, "true"); err == nil {
		t.Fatal("accepted task after deletion barrier closed")
	}
	backend.mu.Lock()
	defer backend.mu.Unlock()
	if len(backend.created) != 0 || len(backend.ran) != 0 {
		t.Fatalf("denied task reached broker: creates=%v runs=%v", backend.created, backend.ran)
	}
}

func TestTaskSandboxBindsHandleAndRechecksBeforeReuse(t *testing.T) {
	c, store, backend, _ := newSandboxTestController(t)
	ctx := context.Background()
	info := agent.RunInfo{TaskID: 7, ExplorationID: 70}
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if output, err := c.Run(ctx, info, "true"); err != nil || output != "handle-7" {
				t.Errorf("run: %q %v", output, err)
			}
		}()
	}
	wg.Wait()
	if digest, err := c.PutArtifact(ctx, info, "fixture", []byte("synthetic")); err != nil || digest != "digest" {
		t.Fatalf("artifact: %q %v", digest, err)
	}
	if output, err := c.RunInput(ctx, info, "cat", []byte("stdin")); err != nil || output != "handle-7" {
		t.Fatalf("stdin run: %q %v", output, err)
	}
	if output, err := c.Run(ctx, agent.RunInfo{TaskID: 8, ExplorationID: 80}, "true"); err != nil || output != "handle-8" {
		t.Fatalf("other task: %q %v", output, err)
	}
	store.mu.Lock()
	store.rows[7] = &db.Task{ID: 7, ExplorationID: 71}
	store.mu.Unlock()
	if _, err := c.Run(ctx, agent.RunInfo{TaskID: 7, ExplorationID: 71}, "true"); err == nil {
		t.Fatal("reused a handle after task exploration changed")
	}
	store.mu.Lock()
	delete(store.rows, 7)
	store.mu.Unlock()
	if _, err := c.Run(ctx, info, "true"); err == nil {
		t.Fatal("reused a handle after task deletion")
	}
	backend.mu.Lock()
	defer backend.mu.Unlock()
	if backend.created[7] != 1 || backend.created[8] != 1 || len(backend.ran) != 14 || len(backend.put) != 1 || backend.put[0] != "handle-7:fixture" {
		t.Fatalf("incorrect campaign binding: creates=%v runs=%v put=%v", backend.created, backend.ran, backend.put)
	}
}

func TestTaskSandboxRemovalRetainsFailedCleanupForRetry(t *testing.T) {
	c, _, backend, _ := newSandboxTestController(t)
	ctx := context.Background()
	if _, err := c.Run(ctx, agent.RunInfo{TaskID: 7, ExplorationID: 70}, "true"); err != nil {
		t.Fatal(err)
	}
	backend.removeFail = true
	if err := c.RemoveTask(ctx, 7); err == nil {
		t.Fatal("failed cleanup was reported as successful")
	}
	backend.removeFail = false
	if err := c.RemoveTask(ctx, 7); err != nil {
		t.Fatal(err)
	}
	backend.mu.Lock()
	defer backend.mu.Unlock()
	if len(backend.removed) != 1 || backend.removed[0] != "handle-7" {
		t.Fatalf("unexpected sandbox removal: %v", backend.removed)
	}
}

func TestTaskSandboxRechecksLifecycleAfterCreation(t *testing.T) {
	c, store, backend, _ := newSandboxTestController(t)
	backend.onCreate = func() {
		store.mu.Lock()
		store.rows[7].Paused = true
		store.mu.Unlock()
	}
	if _, err := c.Run(context.Background(), agent.RunInfo{TaskID: 7, ExplorationID: 70}, "true"); err == nil {
		t.Fatal("ran a command after task paused during sandbox creation")
	}
	backend.mu.Lock()
	defer backend.mu.Unlock()
	if len(backend.ran) != 0 {
		t.Fatalf("paused task reached broker execution: %v", backend.ran)
	}
	if len(backend.removed) != 1 || backend.removed[0] != "handle-7" {
		t.Fatalf("unadmitted sandbox was retained: %v", backend.removed)
	}
}

func TestTaskSandboxRetriesFailedRetirementBeforeReuse(t *testing.T) {
	c, store, backend, _ := newSandboxTestController(t)
	info := agent.RunInfo{TaskID: 7, ExplorationID: 70}
	backend.removeFail = true
	backend.onCreate = func() {
		store.mu.Lock()
		store.rows[7].Paused = true
		store.mu.Unlock()
	}
	if _, err := c.Run(context.Background(), info, "first"); err == nil {
		t.Fatal("ran a command after task paused during creation")
	}
	store.mu.Lock()
	store.rows[7].Paused = false
	store.mu.Unlock()
	if _, err := c.Run(context.Background(), info, "second"); err == nil {
		t.Fatal("reused a sandbox whose retirement failed")
	}
	backend.mu.Lock()
	if backend.created[7] != 1 || len(backend.ran) != 0 {
		backend.mu.Unlock()
		t.Fatal("failed retirement allowed another create or execution")
	}
	backend.removeFail = false
	backend.onCreate = nil
	backend.mu.Unlock()
	if _, err := c.Run(context.Background(), info, "third"); err != nil {
		t.Fatal(err)
	}
	backend.mu.Lock()
	defer backend.mu.Unlock()
	if backend.created[7] != 2 || len(backend.removed) != 1 || len(backend.ran) != 1 || backend.ran[0] != "handle-7:mkdir -p /campaign/main && cd /campaign/main && /bin/sh -c 'third'" {
		t.Fatalf("retirement retry did not create a fresh sandbox: creates=%v removed=%v runs=%v", backend.created, backend.removed, backend.ran)
	}
}

func TestTaskSandboxRetiresAfterCreateContextCancellation(t *testing.T) {
	c, _, backend, _ := newSandboxTestController(t)
	ctx, cancel := context.WithCancel(context.Background())
	backend.onCreate = cancel
	_, err := c.Run(ctx, agent.RunInfo{TaskID: 7, ExplorationID: 70}, "never")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled creation: %v", err)
	}
	backend.mu.Lock()
	defer backend.mu.Unlock()
	if len(backend.ran) != 0 || len(backend.removed) != 1 || backend.removed[0] != "handle-7" {
		t.Fatalf("cancelled creation left a sandbox: runs=%v removed=%v", backend.ran, backend.removed)
	}
}

func TestTaskSandboxReleasesTerminalCapacityBeforeNewTask(t *testing.T) {
	c, store, backend, _ := newSandboxTestController(t)
	ctx := context.Background()
	first := agent.RunInfo{TaskID: 7, ExplorationID: 70}
	second := agent.RunInfo{TaskID: 8, ExplorationID: 80}
	if _, err := c.Run(ctx, first, "first"); err != nil {
		t.Fatal(err)
	}
	store.mu.Lock()
	store.rows[7].Status = "done"
	store.mu.Unlock()
	if _, err := c.Run(ctx, second, "second"); err != nil {
		t.Fatal(err)
	}
	backend.mu.Lock()
	if len(backend.removed) != 1 || backend.removed[0] != "handle-7" || backend.created[8] != 1 {
		backend.mu.Unlock()
		t.Fatalf("terminal sandbox retained: removed=%v created=%v", backend.removed, backend.created)
	}
	backend.mu.Unlock()
	store.mu.Lock()
	store.rows[7].Status = "running"
	store.mu.Unlock()
	if _, err := c.Run(ctx, first, "revived"); err != nil {
		t.Fatal(err)
	}
	backend.mu.Lock()
	defer backend.mu.Unlock()
	if backend.created[7] != 2 || len(backend.removed) != 1 {
		t.Fatalf("revived task did not receive a fresh sandbox: created=%v removed=%v", backend.created, backend.removed)
	}
}

func TestTaskSandboxTerminalCleanupFailureBlocksNewCreate(t *testing.T) {
	c, store, backend, _ := newSandboxTestController(t)
	ctx := context.Background()
	if _, err := c.Run(ctx, agent.RunInfo{TaskID: 7, ExplorationID: 70}, "first"); err != nil {
		t.Fatal(err)
	}
	store.mu.Lock()
	store.rows[7].Status = "done"
	store.mu.Unlock()
	backend.mu.Lock()
	backend.removeFail = true
	backend.mu.Unlock()
	second := agent.RunInfo{TaskID: 8, ExplorationID: 80}
	if _, err := c.Run(ctx, second, "blocked"); err == nil {
		t.Fatal("created a sandbox after terminal cleanup failed")
	}
	backend.mu.Lock()
	if backend.created[8] != 0 {
		backend.mu.Unlock()
		t.Fatal("new task reached broker create despite failed retirement")
	}
	backend.removeFail = false
	backend.mu.Unlock()
	if _, err := c.Run(ctx, second, "retry"); err != nil {
		t.Fatal(err)
	}
}

func TestTaskSandboxDelayedTerminalCleanupCannotRetireRevivedRun(t *testing.T) {
	c, store, backend, _ := newSandboxTestController(t)
	info := agent.RunInfo{TaskID: 7, ExplorationID: 70}
	ctx := context.Background()
	if _, err := c.Run(ctx, info, "first"); err != nil {
		t.Fatal(err)
	}
	store.mu.Lock()
	store.rows[7].Status = "done"
	store.mu.Unlock()
	if err := c.RetireTerminalTask(ctx, 7); err != nil {
		t.Fatal(err)
	}
	store.mu.Lock()
	store.rows[7].Status = "running"
	store.mu.Unlock()
	if _, err := c.Run(ctx, info, "revived"); err != nil {
		t.Fatal(err)
	}
	// Model a terminal callback that was queued for the previous run but only
	// executes after the task has received a fresh sandbox.
	if err := c.RetireTerminalTask(ctx, 7); err != nil {
		t.Fatal(err)
	}
	backend.mu.Lock()
	defer backend.mu.Unlock()
	if backend.created[7] != 2 || len(backend.removed) != 1 || backend.removed[0] != "handle-7" || len(backend.ran) != 2 {
		t.Fatalf("late terminal cleanup removed a live run: created=%v removed=%v ran=%v", backend.created, backend.removed, backend.ran)
	}
}

func TestTaskSandboxFileToolBindsVerifiedTask(t *testing.T) {
	c, store, backend, _ := newSandboxTestController(t)
	c.broker = &sandboxFileBackend{backend}
	req := agent.SandboxFileToolRequest{Name: "Read", Input: json.RawMessage(`{"file_path":"report.txt"}`), WorkingDir: "/app/data/tasks/7/main", MaxOutputChars: 30000}
	info := agent.RunInfo{TaskID: 7, ExplorationID: 70}
	result, err := c.RunFileTool(context.Background(), info, req)
	if err != nil || result.IsError || result.Flatten() != "private file result" {
		t.Fatalf("sandbox file result: %+v, %v", result, err)
	}
	store.mu.Lock()
	store.rows[7].Status = "done"
	store.mu.Unlock()
	if _, err := c.RunFileTool(context.Background(), info, req); err == nil {
		t.Fatal("terminal task reached sandbox file command")
	}
	backend.mu.Lock()
	defer backend.mu.Unlock()
	if backend.created[7] != 1 {
		t.Fatalf("unexpected sandbox creation: %v", backend.created)
	}
}

func TestTaskSandboxCommandsUseIntentWorkingDirectory(t *testing.T) {
	c, _, backend, _ := newSandboxTestController(t)
	info := agent.RunInfo{TaskID: 7, ExplorationID: 70, IntentID: 3}
	if _, err := c.Run(context.Background(), info, "pwd"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.RunInput(context.Background(), info, "cat", []byte("payload")); err != nil {
		t.Fatal(err)
	}
	backend.mu.Lock()
	defer backend.mu.Unlock()
	if len(backend.ran) != 2 || backend.ran[0] != "handle-7:mkdir -p /campaign/i3 && cd /campaign/i3 && /bin/sh -c 'pwd'" || backend.ran[1] != "handle-7:mkdir -p /campaign/i3 && cd /campaign/i3 && /bin/sh -c 'cat':payload" {
		t.Fatalf("wrong worker directory: %v", backend.ran)
	}
	if _, err := taskSandboxCommand(agent.RunInfo{IntentID: -1}, "pwd"); err == nil {
		t.Fatal("negative intent selected a sandbox directory")
	}
}

func TestTaskSandboxOutputUsesPrivateArtifactAndTaskAuthority(t *testing.T) {
	c, store, backend, _ := newSandboxTestController(t)
	info := agent.RunInfo{TaskID: 7, ExplorationID: 70}
	path, err := c.StoreOutput(context.Background(), info, []byte("synthetic private output"))
	if err != nil || !strings.HasPrefix(path, "/artifacts/output-") || !strings.HasSuffix(path, ".txt") {
		t.Fatalf("private output path=%q err=%v", path, err)
	}
	backend.mu.Lock()
	if len(backend.put) != 1 || backend.put[0] != "handle-7:"+strings.TrimPrefix(path, "/artifacts/") {
		backend.mu.Unlock()
		t.Fatalf("wrong broker artifact: %v", backend.put)
	}
	backend.mu.Unlock()
	store.mu.Lock()
	store.rows[7].Status = "done"
	store.mu.Unlock()
	if _, err := c.StoreOutput(context.Background(), info, []byte("later")); err == nil {
		t.Fatal("terminal task stored output")
	}
	backend.mu.Lock()
	defer backend.mu.Unlock()
	if len(backend.put) != 1 {
		t.Fatalf("terminal task reached artifact store: %v", backend.put)
	}
}
