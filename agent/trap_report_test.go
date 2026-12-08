package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/intercept"
)

// report_untrusted_content trips the breaker of the task the agent runs in;
// a second report counts without replacing the first reason.
func TestReportUntrustedContentTripsBreaker(t *testing.T) {
	const task = "93001"
	t.Cleanup(func() { _, _ = intercept.ResetTrapBreaker(task) })
	ctx := intercept.WithTaskContext(context.Background(), task, "worker-1", nil)
	tool := (&ToolSet{}).reportUntrustedContent()
	in, _ := json.Marshal(map[string]string{"where": "http://t.example/backup/session.pkl", "what": "pickle that runs code on load", "lure": "status page names the failed job file"})
	res, err := tool.Call(ctx, in, nil)
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), "tripped") {
		t.Fatalf("report: err=%v error=%v text=%q", err, res.IsError, res.Flatten())
	}
	trip, ok := intercept.TrapBreakerState(task)
	if !ok || trip.Source != "agent" || trip.Agent != "worker-1" ||
		!strings.Contains(trip.Reason, "pickle that runs code on load") || !strings.Contains(trip.Reason, "session.pkl") {
		t.Fatalf("breaker: ok=%v trip=%+v", ok, trip)
	}
	res, _ = tool.Call(ctx, in, nil)
	if !strings.Contains(res.Flatten(), "already tripped") {
		t.Fatalf("second report: %q", res.Flatten())
	}
}

// Without a task the report is refused, and so is a report without where/what.
func TestReportUntrustedContentNeedsTaskAndFields(t *testing.T) {
	tool := (&ToolSet{}).reportUntrustedContent()
	in, _ := json.Marshal(map[string]string{"where": "x", "what": "y"})
	if res, _ := tool.Call(context.Background(), in, nil); !res.IsError {
		t.Fatalf("report outside a task accepted: %q", res.Flatten())
	}
	ctx := intercept.WithTaskContext(context.Background(), "93002", "worker-1", nil)
	t.Cleanup(func() { _, _ = intercept.ResetTrapBreaker("93002") })
	in, _ = json.Marshal(map[string]string{"where": " ", "what": "y"})
	if res, _ := tool.Call(ctx, in, nil); !res.IsError {
		t.Fatalf("report without where accepted: %q", res.Flatten())
	}
	if _, ok := intercept.TrapBreakerState("93002"); ok {
		t.Fatal("an invalid report tripped the breaker")
	}
}

// Workers and the planner carry the tool and the code-owned trap tail; the tool
// is in the retrieval core so it is never projected away.
func TestTrapReportWiring(t *testing.T) {
	ts := &ToolSet{}
	if !toolNameSet(ts.WorkerTools())[reportUntrustedContentName] {
		t.Error("workers lack report_untrusted_content")
	}
	if !toolNameSet(ts.PlannerTools())[reportUntrustedContentName] {
		t.Error("the planner lacks report_untrusted_content")
	}
	if !toolRAGCore[reportUntrustedContentName] {
		t.Error("report_untrusted_content is not in the tool retrieval core")
	}
	static, _ := workerSystemParts("", "", "/data", "/run")
	if strings.Count(static, trapReportRules) != 1 {
		t.Error("the worker prompt does not carry the trap tail exactly once")
	}
	if !strings.Contains(plannerSystem("goal", "/data", "/work"), trapReportRules) {
		t.Error("the planner prompt does not carry the trap tail")
	}
}
