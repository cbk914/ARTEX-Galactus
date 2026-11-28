package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSessionUploadRefusedDuringTaskIsolation(t *testing.T) {
	s := &Server{taskSandboxes: &taskSandboxController{}}
	req := httptest.NewRequest(http.MethodPost, "/api/chat/upload?scope=session&id=conv-1", nil)
	rec := httptest.NewRecorder()
	s.chatUpload(rec, req)
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), campaignChatIsolationError) {
		t.Fatalf("session upload response = %d %q", rec.Code, rec.Body.String())
	}
}
