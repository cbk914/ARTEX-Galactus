package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Autumn-27/artex/intercept"
)

func callTrapBreaker(s *Server, method, id string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "/api/tasks/"+id+"/trap-breaker", nil)
	r.SetPathValue("id", id)
	w := httptest.NewRecorder()
	if method == http.MethodDelete {
		s.resetTaskTrapBreaker(w, r)
	} else {
		s.taskTrapBreaker(w, r)
	}
	return w
}

func TestTaskTrapBreakerEndpoints(t *testing.T) {
	const id = "95001"
	intercept.SetTrapBreakerStore(nil) // in memory: other tests leave a closed database wired
	t.Cleanup(func() { _, _ = intercept.ResetTrapBreaker(id) })
	s := &Server{m: &Manager{tasks: map[string]*Task{id: {ID: id}}}}

	var got struct {
		Tripped    bool               `json:"tripped"`
		WasTripped bool               `json:"was_tripped"`
		Trip       intercept.TrapTrip `json:"trip"`
	}
	read := func(w *httptest.ResponseRecorder) {
		t.Helper()
		if w.Code != 200 {
			t.Fatalf("status=%d body=%s", w.Code, w.Body)
		}
		got.Tripped, got.WasTripped, got.Trip = false, false, intercept.TrapTrip{}
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
	}

	read(callTrapBreaker(s, http.MethodGet, id))
	if got.Tripped {
		t.Fatal("a fresh task reports a tripped breaker")
	}
	intercept.TripTrapBreaker(context.Background(), id, "agent", "worker-1", "", "fake decrypt script")
	read(callTrapBreaker(s, http.MethodGet, id))
	if !got.Tripped || got.Trip.Reason != "fake decrypt script" || got.Trip.Agent != "worker-1" {
		t.Fatalf("after a trip: %+v", got)
	}
	read(callTrapBreaker(s, http.MethodDelete, id))
	if got.Tripped || !got.WasTripped {
		t.Fatalf("reset: %+v", got)
	}
	read(callTrapBreaker(s, http.MethodGet, id))
	if got.Tripped {
		t.Fatal("still tripped after the reset")
	}
	for _, m := range []string{http.MethodGet, http.MethodDelete} {
		if w := callTrapBreaker(s, m, "95999"); w.Code != 404 {
			t.Errorf("%s on an unknown task: status=%d, want 404", m, w.Code)
		}
	}
}
