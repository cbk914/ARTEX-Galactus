package server

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"sync"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandboxbroker"
	actool "github.com/Autumn-27/norma/tool"
)

// taskSandboxBackend is the trusted control-plane client, never an agent tool.
// Its opaque handles must not be returned to a model or accepted from a request.
type taskSandboxBackend interface {
	CreateBound(context.Context, int64, string) (string, bool, error)
	LookupBound(context.Context, int64, string) (string, bool, error)
	Run(context.Context, string, string) (string, error)
	RunInput(context.Context, string, string, []byte) (string, error)
	PutArtifact(context.Context, string, string, []byte) (string, error)
	PutUpload(context.Context, string, string, io.Reader, int64, string) error
	Remove(context.Context, string) error
}

var _ taskSandboxBackend = (*sandboxbroker.Client)(nil)
var _ agent.TaskFileRunner = (*taskSandboxController)(nil)
var _ agent.TaskOutputStorer = (*taskSandboxController)(nil)

type taskSandboxStore interface {
	GetTask(int64) (*db.Task, error)
	ListTasks() ([]*db.Task, error)
}

type taskSandboxEntry struct {
	mu            sync.Mutex
	handle        string
	expID         int64
	closed        bool
	retirePending bool
}

type taskInteractiveLease struct {
	explorationID int64
	count         int
}

// taskSandboxController binds a live task and its exploration to one broker
// handle. It is a control-plane primitive; ARTEX tool paths are not migrated to
// it yet. Admission must use Engine.beginTaskOperation/decInflight so a task
// deletion cannot race a broker operation.
type taskSandboxController struct {
	store       taskSandboxStore
	broker      taskSandboxBackend
	bindingKey  []byte
	admit       func(string) (func(), bool)
	mu          sync.Mutex
	entries     map[int64]*taskSandboxEntry
	interactive map[int64]taskInteractiveLease
}

func newTaskSandboxController(store taskSandboxStore, broker taskSandboxBackend, admit func(string) (func(), bool), secret []byte) (*taskSandboxController, error) {
	if store == nil || broker == nil || admit == nil || len(secret) < 32 {
		return nil, errors.New("task sandbox requires a task store, broker, deletion barrier and durable secret")
	}
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte("ARTEX task sandbox binding key v1"))
	return &taskSandboxController{store: store, broker: broker, admit: admit, bindingKey: mac.Sum(nil), entries: make(map[int64]*taskSandboxEntry), interactive: make(map[int64]taskInteractiveLease)}, nil
}

func (c *taskSandboxController) bindingToken(info agent.RunInfo) string {
	var ids [16]byte
	binary.BigEndian.PutUint64(ids[:8], uint64(info.TaskID))
	binary.BigEndian.PutUint64(ids[8:], uint64(info.ExplorationID))
	mac := hmac.New(sha256.New, c.bindingKey)
	_, _ = mac.Write(ids[:])
	return hex.EncodeToString(mac.Sum(nil))
}

// verifyActiveHandles checks that the broker still owns each handle retained
// by this controller. It never creates a sandbox or exposes a handle to HTTP.
func (c *taskSandboxController) verifyActiveHandles(ctx context.Context) error {
	if c == nil {
		return errors.New("task sandbox controller is unavailable")
	}
	c.mu.Lock()
	type activeEntry struct {
		taskID int64
		entry  *taskSandboxEntry
	}
	entries := make([]activeEntry, 0, len(c.entries))
	for id, entry := range c.entries {
		entries = append(entries, activeEntry{taskID: id, entry: entry})
	}
	c.mu.Unlock()
	for _, active := range entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		if active.entry == nil {
			return errors.New("task sandbox registry contains a nil entry")
		}
		active.entry.mu.Lock()
		handle, explorationID, closed := active.entry.handle, active.entry.expID, active.entry.closed
		active.entry.mu.Unlock()
		if closed || handle == "" {
			continue
		}
		if c.broker == nil || explorationID <= 0 || len(c.bindingKey) == 0 {
			return errors.New("task sandbox handle has no verifiable binding")
		}
		binding := c.bindingToken(agent.RunInfo{TaskID: active.taskID, ExplorationID: explorationID})
		owned, found, err := c.broker.LookupBound(ctx, active.taskID, binding)
		if err != nil || !found || owned != handle {
			return errors.New("task sandbox handle is absent or changed")
		}
	}
	return ctx.Err()
}

// newTaskSandboxController connects the controller to the real task deletion
// barrier. The caller must supply a client for a verified root-only socket.
func (s *Server) newTaskSandboxController(broker taskSandboxBackend) (*taskSandboxController, error) {
	if s == nil || s.m == nil || s.m.pg == nil || s.engine == nil {
		return nil, errors.New("task sandbox requires an initialized server")
	}
	return newTaskSandboxController(s.m.pg, broker, func(id string) (func(), bool) {
		if !s.engine.beginTaskOperation(id) {
			return nil, false
		}
		return func() { s.engine.decInflight(id) }, true
	}, s.jwtKey)
}

// reconcileTerminalAtStartup frees sandboxes left behind by an ARTEX-only
// crash before task runtimes or other startup workers can use the broker. It
// never creates a sandbox and requires the original task/exploration binding.
// Deleted task rows cannot be recovered this way and remain a broker-owned
// cleanup responsibility.
func (c *taskSandboxController) reconcileTerminalAtStartup(ctx context.Context) error {
	rows, err := c.store.ListTasks()
	if err != nil {
		return fmt.Errorf("list tasks for sandbox reconciliation: %w", err)
	}
	for _, row := range rows {
		if row == nil || row.ID <= 0 || row.ExplorationID <= 0 || !db.IsTerminal(row.Status) {
			continue
		}
		binding := c.bindingToken(agent.RunInfo{TaskID: row.ID, ExplorationID: row.ExplorationID})
		handle, found, err := c.broker.LookupBound(ctx, row.ID, binding)
		if err != nil {
			return fmt.Errorf("look up terminal task sandbox: %w", err)
		}
		if !found {
			continue
		}
		current, err := c.store.GetTask(row.ID)
		if err != nil {
			return fmt.Errorf("recheck terminal task sandbox: %w", err)
		}
		if current != nil && (current.ExplorationID != row.ExplorationID || !db.IsTerminal(current.Status)) {
			continue
		}
		if err := c.broker.Remove(ctx, handle); err != nil {
			return fmt.Errorf("retire recovered terminal task sandbox: %w", err)
		}
	}
	return nil
}

// BeginInteractive pins a human main-agent turn to one task and exploration.
// It does not create a sandbox. Every later tool call still crosses the task
// deletion barrier and rechecks the task row before using a handle.
func (c *taskSandboxController) BeginInteractive(ctx context.Context, info agent.RunInfo) (func() error, error) {
	if c == nil || c.store == nil || c.admit == nil || !info.Interactive || info.IntentID != 0 || info.TaskID <= 0 || info.ExplorationID <= 0 || info.SessionID != "" {
		return nil, errors.New("invalid interactive sandbox authority")
	}
	id := strconv.FormatInt(info.TaskID, 10)
	releaseOperation, ok := c.admit(id)
	if !ok || releaseOperation == nil {
		return nil, errors.New("interactive sandbox task is being deleted")
	}
	defer releaseOperation()
	row, err := c.store.GetTask(info.TaskID)
	if err != nil || row == nil || row.ID != info.TaskID || row.ExplorationID != info.ExplorationID {
		return nil, errors.New("interactive sandbox task authority denied")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	for {
		c.mu.Lock()
		entry := c.entries[info.TaskID]
		if entry == nil {
			err := c.addInteractiveLocked(info)
			c.mu.Unlock()
			if err != nil {
				return nil, err
			}
			break
		}
		c.mu.Unlock()
		entry.mu.Lock()
		c.mu.Lock()
		if c.entries[info.TaskID] != entry {
			c.mu.Unlock()
			entry.mu.Unlock()
			continue
		}
		err := c.addInteractiveLocked(info)
		c.mu.Unlock()
		entry.mu.Unlock()
		if err != nil {
			return nil, err
		}
		break
	}
	// The returned release may be called by more than one cleanup path. Each
	// lease must decrement the shared count at most once, including when two
	// releases race or terminal sandbox retirement fails.
	var releaseOnce sync.Once
	var releaseErr error
	return func() error {
		releaseOnce.Do(func() {
			releaseErr = c.releaseInteractive(info)
		})
		return releaseErr
	}, nil
}

func (c *taskSandboxController) releaseInteractive(info agent.RunInfo) error {
	c.mu.Lock()
	lease := c.interactive[info.TaskID]
	if lease.count == 0 || lease.explorationID != info.ExplorationID {
		c.mu.Unlock()
		return errors.New("interactive sandbox lease changed")
	}
	lease.count--
	if lease.count == 0 {
		delete(c.interactive, info.TaskID)
	} else {
		c.interactive[info.TaskID] = lease
	}
	c.mu.Unlock()
	if lease.count != 0 {
		return nil
	}
	cleanupCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return c.RetireTerminalTask(cleanupCtx, info.TaskID)
}

// addInteractiveLocked is called with c.mu held. A revived task cannot reuse a
// lease belonging to a different exploration under the same task ID.
func (c *taskSandboxController) addInteractiveLocked(info agent.RunInfo) error {
	lease := c.interactive[info.TaskID]
	if lease.count != 0 && lease.explorationID != info.ExplorationID {
		return errors.New("interactive sandbox exploration changed")
	}
	lease.explorationID = info.ExplorationID
	lease.count++
	c.interactive[info.TaskID] = lease
	return nil
}

func (c *taskSandboxController) authorizedTask(info agent.RunInfo) (*db.Task, error) {
	if info.TaskID <= 0 || info.ExplorationID <= 0 || info.SessionID != "" {
		return nil, errors.New("task sandbox requires explicit task and exploration identity")
	}
	row, err := c.store.GetTask(info.TaskID)
	if err != nil {
		return nil, fmt.Errorf("verify task sandbox authority: %w", err)
	}
	if row == nil || row.ID != info.TaskID || row.ExplorationID != info.ExplorationID {
		return nil, errors.New("task sandbox authority denied")
	}
	if row.Paused || row.Queued || db.IsTerminal(row.Status) {
		if !info.Interactive || info.IntentID != 0 {
			return nil, errors.New("task sandbox authority denied")
		}
		c.mu.Lock()
		lease := c.interactive[info.TaskID]
		c.mu.Unlock()
		if lease.count == 0 || lease.explorationID != info.ExplorationID {
			return nil, errors.New("interactive task sandbox lease is required")
		}
	}
	return row, nil
}

func (c *taskSandboxController) operate(ctx context.Context, info agent.RunInfo, fn func(string) (string, error)) (string, error) {
	if c == nil || c.store == nil || c.broker == nil || c.admit == nil {
		return "", errors.New("task sandbox unavailable")
	}
	if info.TaskID <= 0 || info.ExplorationID <= 0 || info.SessionID != "" {
		return "", errors.New("task sandbox requires explicit task and exploration identity")
	}
	id := strconv.FormatInt(info.TaskID, 10)
	release, ok := c.admit(id)
	if !ok || release == nil {
		return "", errors.New("task sandbox operation not admitted")
	}
	defer release()
	if _, err := c.authorizedTask(info); err != nil {
		return "", err
	}
	// Finished tasks must release broker capacity before a new task creates a
	// sandbox. Do this before locking the current entry so concurrent new tasks
	// cannot wait on one another's entry locks.
	c.mu.Lock()
	current := c.entries[info.TaskID]
	c.mu.Unlock()
	needsCapacity := current == nil
	if current != nil {
		current.mu.Lock()
		needsCapacity = current.handle == ""
		current.mu.Unlock()
	}
	if needsCapacity {
		if err := c.retireTerminal(ctx, info.TaskID); err != nil {
			return "", err
		}
	}
	c.mu.Lock()
	entry := c.entries[info.TaskID]
	if entry == nil {
		entry = &taskSandboxEntry{}
		c.entries[info.TaskID] = entry
	}
	c.mu.Unlock()
	entry.mu.Lock()
	defer entry.mu.Unlock()
	if entry.closed {
		return "", errors.New("task sandbox was removed")
	}
	if entry.retirePending {
		if err := c.retireCreated(entry); err != nil {
			return "", err
		}
	}
	if entry.expID != 0 && entry.expID != info.ExplorationID {
		return "", errors.New("task sandbox exploration changed")
	}
	// Recheck after waiting for an in-flight operation. A pause or task-status
	// transition must not reuse a previously admitted handle.
	if _, err := c.authorizedTask(info); err != nil {
		return "", err
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	created := false
	if entry.handle == "" {
		entry.expID = info.ExplorationID
		handle, fresh, err := c.broker.CreateBound(ctx, info.TaskID, c.bindingToken(info))
		if err != nil {
			return "", err
		}
		if handle == "" {
			return "", errors.New("broker returned empty sandbox handle")
		}
		entry.handle = handle
		created = fresh
	}
	if _, err := c.authorizedTask(info); err != nil {
		if created {
			return "", errors.Join(err, c.retireCreated(entry))
		}
		return "", err
	}
	if err := ctx.Err(); err != nil {
		if created {
			return "", errors.Join(err, c.retireCreated(entry))
		}
		return "", err
	}
	return fn(entry.handle)
}

// retireTerminal frees capacity held by settled tasks while preserving active
// and paused sandboxes. A failed lookup or removal leaves the handle tracked
// and prevents a new creation with uncertain ownership.
func (c *taskSandboxController) retireTerminal(ctx context.Context, except int64) error {
	c.mu.Lock()
	ids := make([]int64, 0, len(c.entries))
	for id := range c.entries {
		if id != except {
			ids = append(ids, id)
		}
	}
	c.mu.Unlock()
	for _, id := range ids {
		if err := c.RetireTerminalTask(ctx, id); err != nil {
			return err
		}
	}
	return nil
}

// RetireTerminalTask removes only the handle observed for a terminal, deleted
// or exploration-changed task. A delayed terminal callback cannot remove a
// freshly created sandbox after the task has been revived.
func (c *taskSandboxController) RetireTerminalTask(ctx context.Context, id int64) error {
	if c == nil || id <= 0 {
		return errors.New("invalid terminal task sandbox retirement")
	}
	c.mu.Lock()
	entry := c.entries[id]
	c.mu.Unlock()
	if entry == nil {
		return nil
	}
	entry.mu.Lock()
	defer entry.mu.Unlock()
	if entry.closed || entry.handle == "" {
		return nil
	}
	row, err := c.store.GetTask(id)
	if err != nil {
		return fmt.Errorf("check task sandbox retirement: %w", err)
	}
	if row != nil && row.ExplorationID == entry.expID {
		if !db.IsTerminal(row.Status) {
			return nil
		}
		c.mu.Lock()
		lease := c.interactive[id]
		c.mu.Unlock()
		if lease.count != 0 && lease.explorationID == entry.expID {
			return nil
		}
	}
	if err := c.broker.Remove(ctx, entry.handle); err != nil {
		return fmt.Errorf("retire terminal task sandbox: %w", err)
	}
	entry.closed = true
	c.mu.Lock()
	if c.entries[id] == entry {
		delete(c.entries, id)
	}
	c.mu.Unlock()
	return nil
}

// retireCreated removes a sandbox that was created but never admitted to run.
// Cleanup uses its own deadline because the caller's context may already be
// cancelled. A failed removal blocks reuse until it can be retried.
func (c *taskSandboxController) retireCreated(entry *taskSandboxEntry) error {
	if entry.handle == "" {
		entry.retirePending = false
		return nil
	}
	entry.retirePending = true
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := c.broker.Remove(ctx, entry.handle); err != nil {
		return fmt.Errorf("retire unadmitted task sandbox: %w", err)
	}
	entry.handle = ""
	entry.retirePending = false
	return nil
}

func (c *taskSandboxController) Run(ctx context.Context, info agent.RunInfo, command string) (string, error) {
	wrapped, err := taskSandboxCommand(info, command)
	if err != nil {
		return "", err
	}
	return c.operate(ctx, info, func(handle string) (string, error) { return c.broker.Run(ctx, handle, wrapped) })
}

func (c *taskSandboxController) RunInput(ctx context.Context, info agent.RunInfo, command string, input []byte) (string, error) {
	wrapped, err := taskSandboxCommand(info, command)
	if err != nil {
		return "", err
	}
	return c.operate(ctx, info, func(handle string) (string, error) { return c.broker.RunInput(ctx, handle, wrapped, input) })
}

func taskSandboxRunDir(info agent.RunInfo) (string, error) {
	if info.IntentID < 0 {
		return "", errors.New("invalid task sandbox intent")
	}
	if info.IntentID == 0 {
		return "main", nil
	}
	return "i" + strconv.FormatInt(info.IntentID, 10), nil
}

func taskSandboxCommand(info agent.RunInfo, command string) (string, error) {
	if command == "" {
		return "", errors.New("empty task sandbox command")
	}
	dir, err := taskSandboxRunDir(info)
	if err != nil {
		return "", err
	}
	path := "/campaign/" + dir
	// Keep the caller's shell operators inside a child shell. Otherwise a
	// command containing "||" could run from /campaign after mkdir/cd fails.
	return "mkdir -p " + path + " && cd " + path + " && /bin/sh -c " + shellQuote(command), nil
}

func (c *taskSandboxController) PutArtifact(ctx context.Context, info agent.RunInfo, name string, data []byte) (string, error) {
	return c.operate(ctx, info, func(handle string) (string, error) { return c.broker.PutArtifact(ctx, handle, name, data) })
}

// UploadAttachment binds a validated server-side stream to the live task's
// opaque sandbox handle. Only the control plane may call this method.
func (c *taskSandboxController) UploadAttachment(ctx context.Context, info agent.RunInfo, name string, input io.Reader, size int64, digest string) error {
	_, err := c.operate(ctx, info, func(handle string) (string, error) {
		return "", c.broker.PutUpload(ctx, handle, name, input, size, digest)
	})
	return err
}

// StoreOutput keeps long shell output in a random, immutable file on the
// campaign-private artifact tmpfs. A model cannot choose its name or handle.
func (c *taskSandboxController) StoreOutput(ctx context.Context, info agent.RunInfo, data []byte) (string, error) {
	if len(data) == 0 || len(data) > 1<<20 {
		return "", errors.New("invalid task sandbox output size")
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", err
	}
	name := "output-" + hex.EncodeToString(nonce[:]) + ".txt"
	if _, err := c.PutArtifact(ctx, info, name, data); err != nil {
		return "", err
	}
	return "/artifacts/" + name, nil
}

func (c *taskSandboxController) RunFileTool(ctx context.Context, info agent.RunInfo, req agent.SandboxFileToolRequest) (actool.Result, error) {
	if req.Name == "" || len(req.Input) == 0 || req.WorkingDir == "" || req.MaxOutputChars < 1 {
		return actool.Result{}, errors.New("invalid task sandbox file request")
	}
	dir, err := taskSandboxRunDir(info)
	if err != nil {
		return actool.Result{}, err
	}
	req.SandboxDir = dir
	if req.MaxOutputChars > 512<<10 {
		req.MaxOutputChars = 512 << 10
	}
	body, err := json.Marshal(req)
	if err != nil || len(body) > 1<<20 {
		return actool.Result{}, errors.New("task sandbox file request exceeds stdin limit")
	}
	output, err := c.RunInput(ctx, info, agent.SandboxFileToolCommand, body)
	if err != nil {
		return actool.Result{}, err
	}
	var result agent.SandboxFileToolResponse
	if err := json.Unmarshal([]byte(output), &result); err != nil {
		return actool.Result{}, errors.New("invalid task sandbox file response")
	}
	if result.IsError {
		return actool.Errorf(result.Text), nil
	}
	return actool.Text(result.Text), nil
}

// RemoveTask is called after the task deletion barrier has drained operations.
// A failed removal retains the handle so cleanup can be retried explicitly.
func (c *taskSandboxController) RemoveTask(ctx context.Context, taskID int64) error {
	if c == nil || taskID <= 0 {
		return errors.New("invalid task sandbox removal")
	}
	c.mu.Lock()
	entry := c.entries[taskID]
	c.mu.Unlock()
	if entry == nil {
		return nil
	}
	entry.mu.Lock()
	defer entry.mu.Unlock()
	if entry.closed {
		return nil
	}
	if entry.handle != "" {
		if err := c.broker.Remove(ctx, entry.handle); err != nil {
			return err
		}
	}
	entry.closed = true
	c.mu.Lock()
	if c.entries[taskID] == entry {
		delete(c.entries, taskID)
	}
	c.mu.Unlock()
	return nil
}

// removeTaskSandbox runs only after the task row has been deleted and its
// in-process agents have stopped. A disconnected HTTP client cannot cancel
// this bounded cleanup. A failure is returned as an auditable cleanup warning.
func (s *Server) removeTaskSandbox(taskID string) error {
	if s.taskSandboxes == nil {
		return nil
	}
	id, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil || id <= 0 {
		return errors.New("invalid task sandbox cleanup identity")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := s.taskSandboxes.RemoveTask(ctx, id); err != nil {
		return fmt.Errorf("remove task sandbox: %w", err)
	}
	return nil
}
