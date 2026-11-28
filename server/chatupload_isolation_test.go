package server

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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

func TestStagingUploadRefusedDuringTaskIsolationBeforeCreatingDraft(t *testing.T) {
	dataDir := t.TempDir()
	s := &Server{taskSandboxes: &taskSandboxController{}, m: &Manager{dir: dataDir}}
	req := httptest.NewRequest(http.MethodPost, "/api/chat/upload?scope=staging&id=draft-1", strings.NewReader("synthetic upload"))
	rec := httptest.NewRecorder()
	s.chatUpload(rec, req)
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), preTaskUploadIsolationError) {
		t.Fatalf("staging upload response = %d %q", rec.Code, rec.Body.String())
	}
	if _, err := os.Stat(filepath.Join(dataDir, "drafts", "draft-1")); !os.IsNotExist(err) {
		t.Fatalf("staging upload touched host draft: %v", err)
	}
}

func TestConversationSendRefusedDuringTaskIsolation(t *testing.T) {
	s := &Server{taskSandboxes: &taskSandboxController{}}
	req := httptest.NewRequest(http.MethodPost, "/api/conversations/1/messages", strings.NewReader(`{"message":"run"}`))
	rec := httptest.NewRecorder()
	s.pgSendConversationMessage(rec, req)
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), campaignChatIsolationError) {
		t.Fatalf("conversation response = %d %q", rec.Code, rec.Body.String())
	}
}
