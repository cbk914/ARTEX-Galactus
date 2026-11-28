package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

func TestHTTPToolDoesNotUseHostNetworkDuringTaskIsolation(t *testing.T) {
	var calls atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = w.Write([]byte("synthetic response"))
	}))
	defer target.Close()
	spec, err := json.Marshal(httpExec{Method: "GET", URL: target.URL})
	if err != nil {
		t.Fatal(err)
	}
	isolated := &Server{taskSandboxes: &taskSandboxController{}}
	result, err := isolated.runHTTPTool(context.Background(), "synthetic", spec, nil, &actool.ToolContext{})
	if err != nil || !result.IsError || !strings.Contains(result.Flatten(), "campaign isolation") {
		t.Fatalf("isolated HTTP tool result: %v, %q", err, result.Flatten())
	}
	if got := calls.Load(); got != 0 {
		t.Fatalf("isolated HTTP tool contacted the host endpoint %d times", got)
	}
	ordinary := &Server{}
	result, err = ordinary.runHTTPTool(context.Background(), "synthetic", spec, nil, &actool.ToolContext{})
	if err != nil || result.IsError || !strings.Contains(result.Flatten(), "synthetic response") {
		t.Fatalf("ordinary HTTP tool changed: %v, %q", err, result.Flatten())
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("ordinary HTTP tool contacted the host endpoint %d times, want 1", got)
	}
}
