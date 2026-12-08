package intercept

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// The first trip keeps its reason and writes one activity; later trips count.
func TestTripTrapBreakerFirstTripWins(t *testing.T) {
	const task = "92001"
	t.Cleanup(func() { _, _ = ResetTrapBreaker(task) })
	var acts []db.Activity
	ctx := WithTaskContext(context.Background(), task, "worker-1", func(a db.Activity) { acts = append(acts, a) })

	trip, first := TripTrapBreaker(ctx, task, "agent", "worker-1", "", "  pickled\nbackup   at /backup/s.pkl ")
	if !first || trip.Reason != "pickled backup at /backup/s.pkl" || trip.Agent != "worker-1" || trip.At == 0 {
		t.Fatalf("first trip: first=%v trip=%+v", first, trip)
	}
	trip, first = TripTrapBreaker(ctx, task, "rule", "worker-2", db.RulePipeIntoShell, "curl | sh")
	if first || trip.Reason != "pickled backup at /backup/s.pkl" || trip.Reports != 1 {
		t.Fatalf("second trip: first=%v trip=%+v, want the first reason kept and one report counted", first, trip)
	}
	if len(acts) != 1 || acts[0].Kind != "trap_breaker" || !strings.Contains(acts[0].Summary, "pickled backup") {
		t.Fatalf("activities=%+v, want one trap_breaker activity", acts)
	}
	var meta TrapTrip
	if err := json.Unmarshal(acts[0].Metadata, &meta); err != nil || meta.TaskID != task {
		t.Fatalf("activity metadata=%s err=%v", acts[0].Metadata, err)
	}
	if got, ok := TrapBreakerState(task); !ok || got.Reports != 1 {
		t.Fatalf("state=%+v ok=%v", got, ok)
	}
	if was, err := ResetTrapBreaker(task); !was || err != nil {
		t.Fatalf("reset: was=%v err=%v", was, err)
	}
	if _, ok := TrapBreakerState(task); ok {
		t.Fatal("still tripped after reset")
	}
	if was, _ := ResetTrapBreaker(task); was {
		t.Fatal("a second reset reports a trip")
	}
}

func TestTrapBreakerIgnoresMissingTask(t *testing.T) {
	if _, first := TripTrapBreaker(context.Background(), "", "agent", "", "", "x"); first {
		t.Fatal("tripped a breaker with no task")
	}
	if _, ok := TrapBreakerState(""); ok {
		t.Fatal("state for no task")
	}
}

func TestTrapBreakerReasonIsCapped(t *testing.T) {
	const task = "92002"
	t.Cleanup(func() { _, _ = ResetTrapBreaker(task) })
	trip, _ := TripTrapBreaker(context.Background(), task, "agent", "", "", strings.Repeat("a", 2000))
	if n := len([]rune(trip.Reason)); n > 401 {
		t.Fatalf("reason length %d, want at most 401 runes", n)
	}
	if trip2, _ := TripTrapBreaker(context.Background(), "92003", "agent", "", "", "   "); trip2.Reason != "no reason given" {
		t.Fatalf("empty reason=%q", trip2.Reason)
	}
	_, _ = ResetTrapBreaker("92003")
}

func TestTrapBreakerDecisionAndTools(t *testing.T) {
	d := TrapBreakerDecision(TrapTrip{Source: "rule", Rule: db.RuleDumpedGitCheckout, Agent: "worker-2", Reason: "git-dumper run"})
	if d.Action != "ask" || d.RuleName != TrapBreakerRuleName || !d.TimeoutEnabled || d.TimeoutSeconds != 1800 || d.TimeoutAction != "deny" {
		t.Fatalf("decision=%+v", d)
	}
	for _, want := range []string{db.RuleDumpedGitCheckout, "worker-2", "git-dumper run", "Reset the breaker"} {
		if !strings.Contains(d.Message, want) {
			t.Errorf("message %q lacks %q", d.Message, want)
		}
	}
	for _, n := range []string{"Bash", "shell_open", "shell_send", "Monitor", "ExecuteExtraTool"} {
		if !IsTrapBreakerTool(n) {
			t.Errorf("%s should wait on a tripped breaker", n)
		}
	}
	for _, n := range []string{"Read", "Write", "Grep", "record_fact", "report_untrusted_content", "WebFetch"} {
		if IsTrapBreakerTool(n) {
			t.Errorf("%s should stay available while tripped", n)
		}
	}
}

// The breaker survives a panel restart: a fresh registry reads it back from the
// settings table, and a reset removes the row.
func TestTrapBreakerPersists(t *testing.T) {
	d := targetTestDB(t)
	const task = "92010"
	SetTrapBreakerStore(d)
	t.Cleanup(func() { _, _ = ResetTrapBreaker(task); SetTrapBreakerStore(nil) })
	if _, first := TripTrapBreaker(context.Background(), task, "agent", "worker-1", "", "fake decrypt script"); !first {
		t.Fatal("not a first trip")
	}
	SetTrapBreakerStore(d) // a restart: the in-memory state is gone
	trip, ok := TrapBreakerState(task)
	if !ok || trip.Reason != "fake decrypt script" || trip.Agent != "worker-1" {
		t.Fatalf("after restart: ok=%v trip=%+v", ok, trip)
	}
	if was, err := ResetTrapBreaker(task); !was || err != nil {
		t.Fatalf("reset: was=%v err=%v", was, err)
	}
	SetTrapBreakerStore(d)
	if _, ok := TrapBreakerState(task); ok {
		t.Fatal("reset did not remove the stored state")
	}
	if _, ok, _ := d.GetSetting("trap_breaker_task_" + task); ok {
		t.Fatal("the settings row survived the reset")
	}

	// A stored state that cannot be parsed fails closed.
	if err := d.SetSetting("trap_breaker_task_"+task, "{not json"); err != nil {
		t.Fatal(err)
	}
	SetTrapBreakerStore(d)
	if trip, ok := TrapBreakerState(task); !ok || trip.Source != "store" {
		t.Fatalf("unreadable state: ok=%v trip=%+v, want a fail-closed trip", ok, trip)
	}
	if _, first := TripTrapBreaker(context.Background(), task, "agent", "worker-2", "", "real trap"); !first {
		t.Fatal("a real trip did not replace the fail-closed placeholder")
	}
	if trip, _ := TrapBreakerState(task); trip.Reason != "real trap" {
		t.Fatalf("after a real trip: %+v", trip)
	}
}
