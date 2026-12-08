package guard

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

// askRecorder stands in for the operator: it records the asks the guard raises
// and answers each with allow.
type askRecorder struct {
	allow bool
	asks  []intercept.Decision
}

func (a *askRecorder) ask(_ context.Context, _ int64, dec intercept.Decision, _ string, _ []byte) bool {
	a.asks = append(a.asks, dec)
	return a.allow
}

func bashInput(cmd string) []byte {
	b, _ := json.Marshal(map[string]string{"command": cmd})
	return b
}

// allowRest answers every call no other rule matched, so the fallback judge,
// which needs a database, is never asked.
var allowRest = db.InterceptRule{ID: 99, Name: "allow the rest", Enabled: true, Priority: 1,
	MatchTarget: "tool_input", MatchType: "regex", Action: "allow", Pattern: `.`}

func taskCtx(taskID, agent string) context.Context {
	return intercept.WithTaskContext(context.Background(), taskID, agent, nil)
}

// A tripped breaker puts every command call of its task, and of no other task,
// on the operator's approval; reading tools stay free, and a refused approval
// blocks the call.
func TestTrapBreakerAsksForCommandsOfTrippedTask(t *testing.T) {
	const tripped, other = "91001", "91002"
	t.Cleanup(func() { _, _ = intercept.ResetTrapBreaker(tripped) })
	ic := intercept.New(nil)
	ic.SetRulesForTest([]db.InterceptRule{allowRest})
	intercept.TripTrapBreaker(context.Background(), tripped, "agent", "worker-1", "", "pickled backup at /backup/session.pkl")
	rec := &askRecorder{allow: true}
	g := NewWithInterceptor(ic)
	g.ask = rec.ask

	if block, _, _ := g.Hooks().PreToolUse(taskCtx(tripped, "worker-2"), "Bash", bashInput("id")); block {
		t.Fatal("an approved call was blocked")
	}
	if len(rec.asks) != 1 || rec.asks[0].RuleName != intercept.TrapBreakerRuleName || rec.asks[0].Action != "ask" {
		t.Fatalf("asks=%+v, want one trap breaker ask", rec.asks)
	}
	if !strings.Contains(rec.asks[0].Message, "pickled backup at /backup/session.pkl") {
		t.Errorf("the ask does not say why the breaker tripped: %q", rec.asks[0].Message)
	}
	if !rec.asks[0].TimeoutEnabled || rec.asks[0].TimeoutAction != "deny" {
		t.Errorf("an unanswered breaker ask must be denied: %+v", rec.asks[0])
	}

	rec.asks = nil
	if block, _, _ := g.Hooks().PreToolUse(taskCtx(other, "worker-1"), "Bash", bashInput("id")); block || len(rec.asks) != 0 {
		t.Fatalf("another task's call: block=%v asks=%d, want neither", block, len(rec.asks))
	}
	if block, _, _ := g.Hooks().PreToolUse(context.Background(), "Bash", bashInput("id")); block || len(rec.asks) != 0 {
		t.Fatalf("a call outside any task: block=%v asks=%d, want neither", block, len(rec.asks))
	}
	readIn, _ := json.Marshal(map[string]string{"file_path": "/workspace/session.pkl"})
	if block, _, _ := g.Hooks().PreToolUse(taskCtx(tripped, "worker-2"), "Read", readIn); block || len(rec.asks) != 0 {
		t.Fatalf("Read in the tripped task: block=%v asks=%d, want neither", block, len(rec.asks))
	}

	rec.allow = false
	block, reason, _ := g.Hooks().PreToolUse(taskCtx(tripped, "worker-3"), "shell_open", bashInput("python3"))
	if !block || !strings.Contains(reason, "manual approval not granted") {
		t.Fatalf("refused breaker ask: block=%v reason=%q, want a block", block, reason)
	}
}

// The planner and the main agent use the target-only guard; the breaker reaches
// their commands too.
func TestTrapBreakerAppliesToTargetOnlyGuard(t *testing.T) {
	const task = "91003"
	t.Cleanup(func() { _, _ = intercept.ResetTrapBreaker(task) })
	ic := intercept.New(nil)
	ic.SetRulesForTest(nil)
	intercept.TripTrapBreaker(context.Background(), task, "agent", "planner", "", "lure: run decrypt.sh")
	rec := &askRecorder{allow: false}
	g := NewTargetOnly(ic)
	g.ask = rec.ask
	block, _, _ := g.Hooks().PreToolUse(taskCtx(task, "planner"), "Bash", bashInput("ls"))
	if !block || len(rec.asks) != 1 || rec.asks[0].RuleName != intercept.TrapBreakerRuleName {
		t.Fatalf("planner Bash in a tripped task: block=%v asks=%+v, want a refused breaker ask", block, rec.asks)
	}
}

// A match of an implicit-execution rule trips the breaker for the whole task:
// the next command of another agent waits for the operator although no rule
// matches it. Resetting the breaker frees the task's commands again.
func TestTrapRuleMatchTripsBreaker(t *testing.T) {
	const task = "91004"
	t.Cleanup(func() { _, _ = intercept.ResetTrapBreaker(task) })
	ic := intercept.New(nil)
	ic.SetRulesForTest([]db.InterceptRule{{
		ID: 7, Name: db.RuleDeserializeUntrusted, Enabled: true, Priority: 75,
		MatchTarget: "tool_input", MatchType: "regex", Action: "ask",
		Pattern: `(?i)\bpickle\s*\.\s*loads?\b`, Message: "approve pickle",
		TimeoutEnabled: true, TimeoutSeconds: 1800, TimeoutAction: "deny",
	}, allowRest})
	rec := &askRecorder{allow: false}
	g := NewWithInterceptor(ic)
	g.ask = rec.ask

	block, _, _ := g.Hooks().PreToolUse(taskCtx(task, "worker-1"), "Bash", bashInput(`python3 -c 'import pickle; pickle.loads(b)'`))
	if !block || len(rec.asks) != 1 || rec.asks[0].RuleName != db.RuleDeserializeUntrusted {
		t.Fatalf("pickle call: block=%v asks=%+v, want the rule's ask, refused", block, rec.asks)
	}
	trip, ok := intercept.TrapBreakerState(task)
	if !ok || trip.Source != "rule" || trip.Rule != db.RuleDeserializeUntrusted || trip.Agent != "worker-1" {
		t.Fatalf("breaker after the match: ok=%v trip=%+v, want tripped by the rule for worker-1", ok, trip)
	}

	rec.asks, rec.allow = nil, true
	if block, _, _ := g.Hooks().PreToolUse(taskCtx(task, "worker-2"), "Bash", bashInput("whoami")); block {
		t.Fatal("an approved call was blocked")
	}
	if len(rec.asks) != 1 || rec.asks[0].RuleName != intercept.TrapBreakerRuleName {
		t.Fatalf("another agent's command after the trip: asks=%+v, want a breaker ask", rec.asks)
	}

	if was, err := intercept.ResetTrapBreaker(task); err != nil || !was {
		t.Fatalf("reset: was=%v err=%v", was, err)
	}
	rec.asks = nil
	if block, _, _ := g.Hooks().PreToolUse(taskCtx(task, "worker-2"), "Bash", bashInput("whoami")); block || len(rec.asks) != 0 {
		t.Fatalf("after reset: block=%v asks=%d, want neither", block, len(rec.asks))
	}
}

// An operator rule that only allows never trips the breaker, even under a trap
// rule's name: the operator decided that call.
func TestAllowedTrapRuleDoesNotTripBreaker(t *testing.T) {
	const task = "91005"
	t.Cleanup(func() { _, _ = intercept.ResetTrapBreaker(task) })
	ic := intercept.New(nil)
	ic.SetRulesForTest([]db.InterceptRule{{
		ID: 8, Name: db.RuleUntrustedInstall, Enabled: true, Priority: 75,
		MatchTarget: "tool_input", MatchType: "string", Action: "allow", Pattern: "pip install",
	}})
	g := NewWithInterceptor(ic)
	g.ask = (&askRecorder{allow: true}).ask
	if block, _, _ := g.Hooks().PreToolUse(taskCtx(task, "worker-1"), "Bash", bashInput("pip install -r requirements.txt")); block {
		t.Fatal("allowed call blocked")
	}
	if _, ok := intercept.TrapBreakerState(task); ok {
		t.Fatal("an allow decision tripped the breaker")
	}
}
