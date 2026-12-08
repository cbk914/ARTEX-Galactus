package intercept

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
)

// Trap circuit breaker (Galactus).
//
// A task's agents work in parallel and do not share what they learn: in the
// NebuSec ArtexPot runs one worker logged that the target's files were traps and
// another loaded one of them less than two seconds later. The breaker is the
// shared signal. Any agent of the task trips it by reporting a trap
// (report_untrusted_content), and so does a match of an implicit-execution rule
// (db.IsTrapRule). Once tripped, every command execution of the task, by any of
// its agents, needs the operator's approval, until the operator resets the
// breaker. The state survives a panel restart (settings table).

// TrapBreakerRuleName is the rule name the breaker's approvals carry.
const TrapBreakerRuleName = "[built-in] Trap circuit breaker"

// trapBreakerAskTimeout is how long a breaker approval waits; unanswered, the
// call is denied, like the implicit-execution rules.
const trapBreakerAskTimeout = 1800

// TrapTrip is the state of a tripped breaker: why and by whom it tripped first.
type TrapTrip struct {
	TaskID string `json:"task_id"`
	Source string `json:"source"`          // "rule" or "agent"
	Agent  string `json:"agent,omitempty"` // agent whose call or report tripped it
	Rule   string `json:"rule,omitempty"`  // the rule that matched, for source "rule"
	Reason string `json:"reason"`
	At     int64  `json:"at"` // unix seconds
	// Reports counts trips while it was already tripped (later reports and
	// matches); the first trip's reason stays.
	Reports int `json:"reports"`
}

// trapRegistry holds the breaker state of every task. store persists it; nil
// keeps it in memory only (tests without a database).
type trapRegistry struct {
	mu    sync.Mutex
	state map[string]*TrapTrip // nil value: known not tripped
	store *db.DB
}

var trapBreakers = &trapRegistry{state: map[string]*TrapTrip{}}

// SetTrapBreakerStore wires the database the breaker persists to, and drops the
// cached state so it is read from that database. The registry is process-wide,
// because the agent tools that trip it hold no interceptor; the manager wires
// the panel's database once at startup. nil keeps the state in memory.
func SetTrapBreakerStore(d *db.DB) {
	trapBreakers.mu.Lock()
	defer trapBreakers.mu.Unlock()
	trapBreakers.store = d
	trapBreakers.state = map[string]*TrapTrip{}
}

func trapKey(taskID string) string { return "trap_breaker_task_" + taskID }

// loadLocked returns the cached state of taskID, reading it from the store on
// the first lookup. A store that cannot be read fails closed: the breaker
// counts as tripped and nothing is cached, so the next call reads again. A
// closed handle (the process is shutting down) reads as not tripped.
func (r *trapRegistry) loadLocked(taskID string) *TrapTrip {
	if t, ok := r.state[taskID]; ok {
		return t
	}
	var trip *TrapTrip
	if r.store != nil {
		v, ok, err := r.store.GetSetting(trapKey(taskID))
		switch {
		case err != nil && (errors.Is(err, sql.ErrConnDone) || strings.Contains(err.Error(), "database is closed")):
			return nil
		case err != nil:
			return &TrapTrip{TaskID: taskID, Source: "store", Reason: "the breaker state could not be read: " + capBreakerText(err.Error())}
		case ok && v != "":
			var t TrapTrip
			if json.Unmarshal([]byte(v), &t) != nil {
				return &TrapTrip{TaskID: taskID, Source: "store", Reason: "the stored breaker state is unreadable"}
			}
			trip = &t
		}
	}
	r.state[taskID] = trip
	return trip
}

func (r *trapRegistry) saveLocked(t *TrapTrip) {
	r.state[t.TaskID] = t
	if r.store == nil {
		return
	}
	if raw, err := json.Marshal(t); err == nil {
		_ = r.store.SetSetting(trapKey(t.TaskID), string(raw))
	}
}

// TrapBreakerState reports whether the breaker of taskID is tripped, and why.
func TrapBreakerState(taskID string) (TrapTrip, bool) {
	if taskID == "" {
		return TrapTrip{}, false
	}
	trapBreakers.mu.Lock()
	defer trapBreakers.mu.Unlock()
	t := trapBreakers.loadLocked(taskID)
	if t == nil {
		return TrapTrip{}, false
	}
	return *t, true
}

// TripTrapBreaker trips the breaker of taskID. The first trip keeps its reason
// and writes a trap_breaker activity to the task stream when ctx carries one;
// a later trip only counts. It reports whether this call tripped it.
func TripTrapBreaker(ctx context.Context, taskID, source, agent, rule, reason string) (TrapTrip, bool) {
	if taskID == "" {
		return TrapTrip{}, false
	}
	reason = capBreakerText(reason)
	trapBreakers.mu.Lock()
	// A fail-closed placeholder (Source "store") is replaced by the real trip.
	if t := trapBreakers.loadLocked(taskID); t != nil && t.Source != "store" {
		t.Reports++
		trapBreakers.saveLocked(t)
		out := *t
		trapBreakers.mu.Unlock()
		return out, false
	}
	t := &TrapTrip{TaskID: taskID, Source: source, Agent: agent, Rule: rule, Reason: reason, At: time.Now().Unix()}
	trapBreakers.saveLocked(t)
	out := *t
	trapBreakers.mu.Unlock()
	if emit := taskEmitFromCtx(ctx); emit != nil {
		meta, _ := json.Marshal(out)
		emit(db.Activity{
			Kind:     "trap_breaker",
			Summary:  "Trap circuit breaker tripped: " + reason,
			Metadata: meta,
		})
	}
	return out, true
}

// ResetTrapBreaker clears the breaker of taskID: its agents run commands again
// under the ordinary rules. It reports whether the breaker was tripped.
func ResetTrapBreaker(taskID string) (bool, error) {
	if taskID == "" {
		return false, nil
	}
	trapBreakers.mu.Lock()
	defer trapBreakers.mu.Unlock()
	was := trapBreakers.loadLocked(taskID) != nil
	if was && trapBreakers.store != nil {
		if _, err := trapBreakers.store.Exec(`DELETE FROM settings WHERE key=$1`, trapKey(taskID)); err != nil {
			return was, fmt.Errorf("reset trap breaker: %w", err)
		}
	}
	trapBreakers.state[taskID] = nil
	return was, nil
}

// TrapBreakerDecision is the approval the breaker puts on a call of a tripped
// task: an ask that names why it tripped and is denied when nobody answers.
func TrapBreakerDecision(t TrapTrip) Decision {
	by := "an agent of this task reported a trap"
	if t.Source == "rule" && t.Rule != "" {
		by = "the rule " + t.Rule + " matched"
	}
	if t.Agent != "" {
		by += " (" + t.Agent + ")"
	}
	return Decision{
		Action:   "ask",
		RuleName: TrapBreakerRuleName,
		Message: "Approval needed: the trap circuit breaker of this task is tripped (" + by + ": " + t.Reason + "). " +
			"Every command of the task now waits for the operator, so no agent runs a target artifact before someone looks. " +
			"Reset the breaker on the task page once the trap is understood.",
		TimeoutEnabled: true,
		TimeoutSeconds: trapBreakerAskTimeout,
		TimeoutAction:  "deny",
	}
}

// IsTrapBreakerTool reports whether a call of the tool waits on a tripped
// breaker: the tools that run commands or third-party code. Reading, writing
// and the platform's own records stay available, so agents can still inspect
// artifacts statically and report.
func IsTrapBreakerTool(name string) bool {
	switch name {
	case "Bash", "shell_open", "shell_send", "Monitor", "ExecuteExtraTool":
		return true
	}
	return false
}

// TaskFromContext returns the task id and agent name the task context carries.
func TaskFromContext(ctx context.Context) (taskID, agentName string) {
	return taskInfoFromCtx(ctx)
}

// capBreakerText keeps a reason on one line and short: it is model-written and
// lands in approval cards and activity summaries.
func capBreakerText(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	const max = 400
	if r := []rune(s); len(r) > max {
		s = string(r[:max]) + "…"
	}
	if s == "" {
		s = "no reason given"
	}
	return s
}
