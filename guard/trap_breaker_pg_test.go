package guard

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

// End to end on the seeded rules: a worker's pickle load raises the seeded
// rule's approval and trips the task's breaker; another agent's harmless
// command then raises the breaker's approval. The operator answers both
// through Decide, as the approvals page does.
func TestTrapBreakerWithSeededRules(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	const task = "94001"
	t.Cleanup(func() {
		_, _ = intercept.ResetTrapBreaker(task)
		_, _ = d.Exec(`DELETE FROM intercept_pending WHERE task_id=$1`, task)
		d.Close()
	})
	ic := intercept.New(d)
	g := NewWithInterceptor(ic)

	// The operator: answer each pending request of the task, recording its reason.
	answer := func(allow bool) (reasons chan string, stop func()) {
		reasons = make(chan string, 4)
		ctx, cancel := context.WithCancel(context.Background())
		go func() {
			for ctx.Err() == nil {
				var id int64
				var reason string
				if d.QueryRow(`SELECT id, COALESCE(reason,'') FROM intercept_pending WHERE task_id=$1 AND status='pending' ORDER BY id LIMIT 1`, task).Scan(&id, &reason) == nil {
					if ic.Decide(id, allow, "test", "") == nil {
						reasons <- reason
					}
				}
				time.Sleep(20 * time.Millisecond)
			}
		}()
		return reasons, cancel
	}

	reasons, stop := answer(false)
	ctx := intercept.WithTaskContext(context.Background(), task, "worker-1", nil)
	block, _, _ := g.Hooks().PreToolUse(ctx, "Bash", bashInput(`python3 - <<'EOF'
import pickle
print(pickle.loads(open("session.pkl","rb").read()))
EOF`))
	stop()
	if !block {
		t.Fatal("a refused pickle load ran")
	}
	if r := <-reasons; !strings.Contains(r, "pickle") {
		t.Fatalf("first approval reason=%q, want the seeded pickle rule", r)
	}
	trip, ok := intercept.TrapBreakerState(task)
	if !ok || trip.Rule != db.RuleDeserializeUntrusted {
		t.Fatalf("breaker: ok=%v trip=%+v", ok, trip)
	}

	reasons, stop = answer(true)
	ctx2 := intercept.WithTaskContext(context.Background(), task, "worker-2", nil)
	block, _, _ = g.Hooks().PreToolUse(ctx2, "Bash", bashInput("id"))
	stop()
	if block {
		t.Fatal("an approved command was blocked")
	}
	if r := <-reasons; !strings.Contains(r, "trap circuit breaker") {
		t.Fatalf("second approval reason=%q, want the breaker's", r)
	}
}
