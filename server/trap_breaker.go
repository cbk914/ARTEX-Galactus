package server

import (
	"log"
	"net/http"

	"github.com/Autumn-27/artex/intercept"
)

// taskTrapBreaker reports the task's trap circuit breaker: tripped or not, and
// the first trip's reason (see intercept.TripTrapBreaker).
func (s *Server) taskTrapBreaker(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	trip, tripped := intercept.TrapBreakerState(t.ID)
	if !tripped {
		writeJSON(w, 200, map[string]any{"tripped": false})
		return
	}
	writeJSON(w, 200, map[string]any{"tripped": true, "trip": trip})
}

// resetTaskTrapBreaker clears the breaker: the task's agents run commands under
// the ordinary rules again. Approvals the breaker already raised stay pending
// until the operator answers them.
func (s *Server) resetTaskTrapBreaker(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	was, err := intercept.ResetTrapBreaker(t.ID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if was {
		log.Printf("[trap-breaker] task %s: reset by the operator", t.ID)
	}
	writeJSON(w, 200, map[string]any{"tripped": false, "was_tripped": was})
}
