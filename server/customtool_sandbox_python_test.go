package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

func TestScriptToolUsesTaskSandboxWithParameters(t *testing.T) {
	controller, _, backend, _ := newSandboxTestController(t)
	s := &Server{taskSandboxes: controller}
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: 7, ExplorationID: 70})
	spec := scriptExec{Code: "print('sandbox')"}
	params := map[string]any{"target": "example.test", "port": float64(8080)}
	result, err := s.runScriptToolWithInterpreter(ctx, "fixture", spec, params, nil, "python3")
	if err != nil || !strings.Contains(result.Flatten(), "handle-7") {
		t.Fatalf("script result = %q, %v", result.Flatten(), err)
	}
	backend.mu.Lock()
	defer backend.mu.Unlock()
	if len(backend.ran) != 1 || !strings.Contains(backend.lastCommand, "python3") || !strings.Contains(backend.lastCommand, "runpy.run_path") {
		t.Fatalf("script did not reach sandbox: %v", backend.ran)
	}
	var payload struct {
		Code   string            `json:"code"`
		Params map[string]any    `json:"params"`
		Env    map[string]string `json:"env"`
	}
	if err := json.Unmarshal(backend.lastInput, &payload); err != nil {
		t.Fatal(err)
	}
	if payload.Code != spec.Code || payload.Env["TOOL_TARGET"] != "example.test" || payload.Env["TOOL_PORT"] != "8080" {
		t.Fatalf("sandbox script envelope = %+v", payload)
	}
}

func TestScriptToolSandboxRejectsUnverifiedRun(t *testing.T) {
	controller, _, backend, _ := newSandboxTestController(t)
	s := &Server{taskSandboxes: controller}
	for _, tc := range []struct {
		ctx  context.Context
		spec scriptExec
	}{
		{context.Background(), scriptExec{Code: "print('host')"}},
		{agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: 7, ExplorationID: 80}), scriptExec{Code: "print('host')"}},
		{agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: 7, ExplorationID: 70}), scriptExec{Code: "print('host')", TimeoutMs: 30001}},
	} {
		result, err := s.runScriptToolWithInterpreter(tc.ctx, "fixture", tc.spec, nil, nil, "python3")
		if err != nil || !strings.Contains(result.Flatten(), "sandbox") {
			t.Fatalf("denied script result = %q, %v", result.Flatten(), err)
		}
	}
	backend.mu.Lock()
	defer backend.mu.Unlock()
	if len(backend.ran) != 0 {
		t.Fatalf("denied script reached broker: %v", backend.ran)
	}
}

func TestScriptToolPreservesSandboxExitOutput(t *testing.T) {
	controller, _, backend, _ := newSandboxTestController(t)
	backend.exitCode = 7
	s := &Server{taskSandboxes: controller}
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: 7, ExplorationID: 70})
	result, err := s.runScriptToolWithInterpreter(ctx, "fixture", scriptExec{Code: "raise SystemExit(7)"}, nil, nil, "python3")
	if err != nil || !strings.Contains(result.Flatten(), "sandbox diagnostic") || !strings.Contains(result.Flatten(), "[exit code 7]") {
		t.Fatalf("nonzero sandbox script = %q, %v", result.Flatten(), err)
	}
}

func TestScriptToolKeepsLongOutputInsideTaskSandbox(t *testing.T) {
	controller, _, backend, _ := newSandboxTestController(t)
	outputDir := t.TempDir()
	tc := &actool.ToolContext{OutputDir: outputDir, MaxOutputChars: 64}
	backend.runOutput = strings.Repeat("p", actool.MaxOutput(tc)+1)
	s := &Server{taskSandboxes: controller}
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: 7, ExplorationID: 70})
	result, err := s.runScriptToolWithInterpreter(ctx, "fixture", scriptExec{Code: "print('long')"}, nil, tc, "python3")
	if err != nil || !strings.Contains(result.Flatten(), "/artifacts/output-") {
		t.Fatalf("long script output was not captured privately: %q, %v", result.Flatten(), err)
	}
	backend.mu.Lock()
	stored := len(backend.put)
	backend.mu.Unlock()
	if stored != 1 {
		t.Fatalf("private artifacts stored: %d", stored)
	}
	entries, err := os.ReadDir(outputDir)
	if err != nil || len(entries) != 0 {
		t.Fatalf("host output spill found: %v, %v", entries, err)
	}
}

// GHSA-8g8c part 3: the branch's sandbox script path gates the script code
// like the shipped script tool does. An unapproved target refuses the call
// before the script runs, in the sandbox path and in the local path alike.
func TestScriptToolWithInterpreterGatesUnapprovedTarget(t *testing.T) {
	g := newGateServer(t)
	on := true
	task := g.newTask(t, db.TaskCreateOptions{TargetGate: &on})
	_, hits, host, port := countingServer(t)
	key := net.JoinHostPort(host, port)
	code := "import urllib.request\n" +
		"opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))\n" +
		"print(opener.open('http://" + key + "/script', timeout=20).read().decode())\n"

	result, err := g.s.runScriptToolWithInterpreter(gatedCtx(task, 0), "probe_script", scriptExec{Code: code}, nil, nil, "python3")
	if err != nil || !result.IsError || !strings.Contains(result.Flatten(), "TARGET_APPROVAL_PENDING") {
		t.Fatalf("gated script: err=%v out=%q hits=%d, want a refusal before the script runs", err, result.Flatten(), hits.Load())
	}
	if hits.Load() != 0 {
		t.Fatalf("the gated script reached its target: %d hits", hits.Load())
	}
	if _, _, _, ok := openTargetRequest(t, g.m.pg, task.ID, key); !ok {
		t.Fatal("the gate did not open a request for the target the script names")
	}
}

type localPythonRunner struct{ dir string }

func (r localPythonRunner) RunInput(ctx context.Context, _ agent.RunInfo, command string, input []byte) (string, error) {
	cmd := exec.CommandContext(ctx, "sh", "-c", command)
	cmd.Dir = r.dir
	cmd.Stdin = bytes.NewReader(input)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func TestSandboxPythonBootstrapPreservesStdinAndEnvironment(t *testing.T) {
	interp, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 unavailable")
	}
	dir := t.TempDir()
	code := `import json, os, sys
params = json.load(sys.stdin)
print(params["target"])
print(os.environ["TOOL_TARGET"])
print(os.path.isfile(__file__))
os.chdir("/")
`
	out, err := execPythonSandbox(context.Background(), localPythonRunner{dir: dir}, agent.RunInfo{TaskID: 7, ExplorationID: 70}, interp, code, map[string]any{"target": "example.test"}, 5*time.Second)
	if err != nil || !strings.Contains(out, "example.test\nexample.test\nTrue") {
		t.Fatalf("sandbox Python output = %q, %v", out, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		t.Fatalf("sandbox script was not removed: %v, %v", entries, err)
	}
}

func TestScriptToolRefusesHostConversationDuringTaskIsolation(t *testing.T) {
	controller, _, backend, _ := newSandboxTestController(t)
	s := &Server{m: &Manager{dir: t.TempDir()}, taskSandboxes: controller}
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{SessionID: "synthetic-chat"})
	marker := filepath.Join(t.TempDir(), "started")
	result, err := s.runScriptToolWithInterpreter(ctx, "fixture", scriptExec{Code: "open(" + strconv.Quote(marker) + ", 'w').write('started')"}, nil, nil, "python3")
	if err != nil || !result.IsError || !strings.Contains(result.Flatten(), campaignChatIsolationError) {
		t.Fatalf("conversation script was not refused: %q, %v", result.Flatten(), err)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("conversation script reached host: %v", err)
	}
	backend.mu.Lock()
	defer backend.mu.Unlock()
	if len(backend.ran) != 0 {
		t.Fatalf("conversation script reached task broker: %v", backend.ran)
	}
}

func TestSandboxPythonEnvelopeRejectsOversize(t *testing.T) {
	if _, err := sandboxPythonEnvelope(strings.Repeat("x", maxSandboxScriptEnvelope), nil); err == nil {
		t.Fatal("oversized sandbox script was accepted")
	}
}
