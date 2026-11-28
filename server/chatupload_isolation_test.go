package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/Autumn-27/artex/agent"
)

func TestIsolatedTaskUploadStagesOutsideExecutorRunDirectory(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("native Windows private-directory ownership is fail-closed pending ACL verification")
	}
	dataDir := t.TempDir()
	m := &Manager{dir: dataDir, tasks: map[string]*Task{"7": {ID: "7", ExpID: 70}}}
	s := &Server{m: m, engine: NewEngine(m), taskSandboxes: &taskSandboxController{}}
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	part, err := form.CreateFormFile("file", "report.txt")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write([]byte("synthetic report")); err != nil {
		t.Fatal(err)
	}
	if err := form.Close(); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/chat/upload?scope=task&id=7", &body)
	req.Header.Set("Content-Type", form.FormDataContentType())
	rec := httptest.NewRecorder()
	s.chatUpload(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", rec.Code, rec.Body.String())
	}
	var result struct {
		Attachments []chatAttachment `json:"attachments"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil || len(result.Attachments) != 1 || len(result.Attachments[0].SHA256) != 64 || !validPrivateUploadID(result.Attachments[0].ID) {
		t.Fatalf("upload response=%q err=%v", rec.Body.String(), err)
	}
	if _, err := os.Stat(filepath.Join(dataDir, "tasks", "7", "main", "uploads", "report.txt")); !os.IsNotExist(err) {
		t.Fatalf("upload entered executor run directory: %v", err)
	}
	privateFile := filepath.Join(dataDir, privateTaskUploadsDir, "tasks", "7", "70", "uploads", "report.txt")
	if info, err := os.Stat(privateFile); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("private upload permissions: info=%v err=%v", info, err)
	}
	root, err := openPrivateTaskUploadRoot(dataDir, 7, 70, false)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	canonical, err := validatePrivateTaskChatAttachmentsRoot(req.Context(), root, 7, 70, result.Attachments)
	if err != nil || len(canonical) != 1 || canonical[0].SHA256 != result.Attachments[0].SHA256 {
		t.Fatalf("private upload validation=%+v err=%v", canonical, err)
	}
	if _, err := validatePrivateTaskChatAttachmentsRoot(req.Context(), root, 7, 71, result.Attachments); err == nil {
		t.Fatal("another exploration validated the upload reference")
	}
	forged := append([]chatAttachment(nil), result.Attachments...)
	forged[0].ID = strings.Repeat("0", 32)
	if _, err := validatePrivateTaskChatAttachmentsRoot(req.Context(), root, 7, 70, forged); err == nil {
		t.Fatal("forged upload reference was accepted")
	}
	c, _, backend, _ := newSandboxTestController(t)
	if err := c.transferTaskChatAttachmentsRoot(req.Context(), agent.RunInfo{TaskID: 7, ExplorationID: 70, Interactive: true}, root, canonical); err != nil {
		t.Fatal(err)
	}
	backend.mu.Lock()
	if len(backend.uploaded) != 1 || string(backend.uploadBytes) != "synthetic report" {
		backend.mu.Unlock()
		t.Fatal("private upload did not reach the campaign handle")
	}
	backend.mu.Unlock()
	if _, err := openPrivateTaskUploadRoot(dataDir, 7, 71, false); err == nil {
		t.Fatal("another exploration opened the task upload store")
	}
	metadataPath := filepath.Join(dataDir, privateTaskUploadsDir, "tasks", "7", "70", "metadata", result.Attachments[0].ID+".json")
	if info, err := os.Stat(metadataPath); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("private metadata permissions: info=%v err=%v", info, err)
	}
	if err := os.WriteFile(metadataPath, []byte(`{"id":"corrupt"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := validatePrivateTaskChatAttachmentsRoot(req.Context(), root, 7, 70, result.Attachments); err == nil {
		t.Fatal("corrupted private metadata was accepted")
	}
}

func TestNativeWindowsPrivateTaskUploadFailsClosed(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows ACL policy")
	}
	dataDir := t.TempDir()
	if _, err := openPrivateTaskUploadRoot(dataDir, 7, 70, true); err == nil {
		t.Fatal("private upload opened without Windows ACL verification")
	}
	if _, err := os.Stat(filepath.Join(dataDir, privateTaskUploadsDir)); !os.IsNotExist(err) {
		t.Fatalf("failed admission created a private upload directory: %v", err)
	}
}

func TestPrivateTaskUploadRejectsHardlinkedContentAndMetadata(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("native Windows private-directory ownership is fail-closed pending ACL verification")
	}
	dataDir := t.TempDir()
	root, err := openPrivateTaskUploadRoot(dataDir, 7, 70, true)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	content := []byte("synthetic private upload")
	file, err := root.OpenFile("uploads/report.txt", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.Write(content); err != nil {
		file.Close()
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(content)
	att := chatAttachment{Name: "report.txt", Path: "uploads/report.txt", Size: int64(len(content)), SHA256: hex.EncodeToString(digest[:])}
	att.ID, err = writePrivateTaskUploadMetadata(root, 7, 70, att)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := privateTaskUploadUsage(root); err != nil {
		t.Fatal(err)
	}
	if _, err := validatePrivateTaskChatAttachmentsRoot(t.Context(), root, 7, 70, []chatAttachment{att}); err != nil {
		t.Fatalf("normal private upload was refused: %v", err)
	}
	base := filepath.Join(dataDir, privateTaskUploadsDir, "tasks", "7", "70")
	for _, rel := range []string{filepath.Join("uploads", att.Name), filepath.Join("metadata", att.ID+".json")} {
		t.Run(rel, func(t *testing.T) {
			outside := filepath.Join(t.TempDir(), "alias")
			if err := os.Link(filepath.Join(base, rel), outside); err != nil {
				t.Skipf("hardlinks unavailable: %v", err)
			}
			defer os.Remove(outside)
			if _, _, err := privateTaskUploadUsage(root); err == nil {
				t.Fatal("linked private entry counted as safe retained storage")
			}
			if _, err := validatePrivateTaskChatAttachmentsRoot(t.Context(), root, 7, 70, []chatAttachment{att}); err == nil {
				t.Fatal("linked private entry accepted for task chat")
			}
			if rel == filepath.Join("uploads", att.Name) {
				controller, _, _, _ := newSandboxTestController(t)
				if err := controller.transferTaskChatAttachmentsRoot(t.Context(), agent.RunInfo{TaskID: 7, ExplorationID: 70, Interactive: true}, root, []chatAttachment{att}); err == nil {
					t.Fatal("linked private upload reached the campaign broker")
				}
			}
		})
	}
}

func TestIsolatedTaskUploadBatchFailureRemovesPrivateMetadata(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("native Windows private-directory ownership is fail-closed pending ACL verification")
	}
	dataDir := t.TempDir()
	m := &Manager{dir: dataDir, tasks: map[string]*Task{"7": {ID: "7", ExpID: 70}}}
	s := &Server{m: m, engine: NewEngine(m), taskSandboxes: &taskSandboxController{}}
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	for _, name := range []string{"valid.txt", ".."} {
		part, err := form.CreateFormFile("file", name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := part.Write([]byte("synthetic")); err != nil {
			t.Fatal(err)
		}
	}
	if err := form.Close(); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/chat/upload?scope=task&id=7", &body)
	req.Header.Set("Content-Type", form.FormDataContentType())
	rec := httptest.NewRecorder()
	s.chatUpload(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status=%d body=%q", rec.Code, rec.Body.String())
	}
	base := filepath.Join(dataDir, privateTaskUploadsDir, "tasks", "7", "70")
	for _, child := range []string{"uploads", "metadata"} {
		entries, err := os.ReadDir(filepath.Join(base, child))
		if err != nil || len(entries) != 0 {
			t.Fatalf("failed batch left %s entries: %v, err=%v", child, entries, err)
		}
	}
}

func TestIsolatedTaskUploadRefusesRetainedFileQuota(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("native Windows private-directory ownership is fail-closed pending ACL verification")
	}
	dataDir := t.TempDir()
	root, err := openPrivateTaskUploadRoot(dataDir, 7, 70, true)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < privateTaskUploadMaxFiles; i++ {
		file, err := root.OpenFile(fmt.Sprintf("uploads/file-%03d", i), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		if err := file.Close(); err != nil {
			t.Fatal(err)
		}
	}
	root.Close()
	m := &Manager{dir: dataDir, tasks: map[string]*Task{"7": {ID: "7", ExpID: 70}}}
	s := &Server{m: m, engine: NewEngine(m), taskSandboxes: &taskSandboxController{}}
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	part, err := form.CreateFormFile("file", "extra.txt")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write([]byte("synthetic")); err != nil {
		t.Fatal(err)
	}
	if err := form.Close(); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/chat/upload?scope=task&id=7", &body)
	req.Header.Set("Content-Type", form.FormDataContentType())
	rec := httptest.NewRecorder()
	s.chatUpload(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge || !strings.Contains(rec.Body.String(), "quota exceeded") {
		t.Fatalf("status=%d body=%q", rec.Code, rec.Body.String())
	}
	if _, err := os.Stat(filepath.Join(dataDir, privateTaskUploadsDir, "tasks", "7", "70", "uploads", "extra.txt")); !os.IsNotExist(err) {
		t.Fatalf("quota rejection left an uploaded file: %v", err)
	}
}

func TestIsolatedTaskUploadFullQuotaRejectsBeforeReadingBody(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("native Windows private-directory ownership is fail-closed pending ACL verification")
	}
	dataDir := t.TempDir()
	root, err := openPrivateTaskUploadRoot(dataDir, 7, 70, true)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < privateTaskUploadMaxFiles; i++ {
		file, err := root.OpenFile(fmt.Sprintf("uploads/file-%03d", i), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		if err := file.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if err := root.Close(); err != nil {
		t.Fatal(err)
	}
	m := &Manager{dir: dataDir, tasks: map[string]*Task{"7": {ID: "7", ExpID: 70}}}
	s := &Server{m: m, engine: NewEngine(m), taskSandboxes: &taskSandboxController{}}
	body := &countedUploadBody{}
	r := httptest.NewRequest(http.MethodPost, "/api/chat/upload?scope=task&id=7", body)
	r.Header.Set("Content-Type", "multipart/form-data; boundary=fixture")
	w := httptest.NewRecorder()
	s.chatUpload(w, r)
	if w.Code != http.StatusRequestEntityTooLarge || body.reads != 0 {
		t.Fatalf("full quota response=%d body reads=%d body=%q", w.Code, body.reads, w.Body.String())
	}
}

func TestIsolatedTaskUploadFullByteQuotaRejectsBeforeReadingBody(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("native Windows private-directory ownership is fail-closed pending ACL verification")
	}
	dataDir := t.TempDir()
	root, err := openPrivateTaskUploadRoot(dataDir, 7, 70, true)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4; i++ {
		file, err := root.OpenFile(fmt.Sprintf("uploads/sparse-%d", i), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		if err := file.Truncate(maxChatUpload); err != nil {
			file.Close()
			t.Fatal(err)
		}
		if err := file.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if err := root.Close(); err != nil {
		t.Fatal(err)
	}
	m := &Manager{dir: dataDir, tasks: map[string]*Task{"7": {ID: "7", ExpID: 70}}}
	s := &Server{m: m, engine: NewEngine(m), taskSandboxes: &taskSandboxController{}}
	body := &countedUploadBody{}
	r := httptest.NewRequest(http.MethodPost, "/api/chat/upload?scope=task&id=7", body)
	r.Header.Set("Content-Type", "multipart/form-data; boundary=fixture")
	w := httptest.NewRecorder()
	s.chatUpload(w, r)
	if w.Code != http.StatusRequestEntityTooLarge || body.reads != 0 {
		t.Fatalf("full byte quota response=%d body reads=%d body=%q", w.Code, body.reads, w.Body.String())
	}
}

func TestPrivateTaskUploadUsageCountsRetainedBytes(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("native Windows private-directory ownership is fail-closed pending ACL verification")
	}
	root, err := openPrivateTaskUploadRoot(t.TempDir(), 7, 70, true)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	for i := 0; i < 4; i++ {
		file, err := root.OpenFile(fmt.Sprintf("uploads/sparse-%d", i), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		if err := file.Truncate(maxChatUpload); err != nil {
			file.Close()
			t.Fatal(err)
		}
		if err := file.Close(); err != nil {
			t.Fatal(err)
		}
	}
	count, bytes, err := privateTaskUploadUsage(root)
	if err != nil || count != 4 || bytes != privateTaskUploadMaxBytes {
		t.Fatalf("retained storage: count=%d bytes=%d err=%v", count, bytes, err)
	}
}

func TestIsolatedTaskUploadConcurrentRequestsCannotExceedFileQuota(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("native Windows private-directory ownership is fail-closed pending ACL verification")
	}
	dataDir := t.TempDir()
	root, err := openPrivateTaskUploadRoot(dataDir, 7, 70, true)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < privateTaskUploadMaxFiles-1; i++ {
		file, err := root.OpenFile(fmt.Sprintf("uploads/existing-%03d", i), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		if err := file.Close(); err != nil {
			t.Fatal(err)
		}
	}
	root.Close()
	m := &Manager{dir: dataDir, tasks: map[string]*Task{"7": {ID: "7", ExpID: 70}}}
	s := &Server{m: m, engine: NewEngine(m), taskSandboxes: &taskSandboxController{}}
	start := make(chan struct{})
	var wg sync.WaitGroup
	results := make([]int, 2)
	for i := range results {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			var body bytes.Buffer
			form := multipart.NewWriter(&body)
			part, err := form.CreateFormFile("file", fmt.Sprintf("new-%d.txt", i))
			if err != nil {
				results[i] = -1
				return
			}
			if _, err := part.Write([]byte("synthetic")); err != nil {
				results[i] = -1
				return
			}
			if err := form.Close(); err != nil {
				results[i] = -1
				return
			}
			req := httptest.NewRequest(http.MethodPost, "/api/chat/upload?scope=task&id=7", &body)
			req.Header.Set("Content-Type", form.FormDataContentType())
			rec := httptest.NewRecorder()
			<-start
			s.chatUpload(rec, req)
			results[i] = rec.Code
		}(i)
	}
	close(start)
	wg.Wait()
	if !((results[0] == http.StatusOK && results[1] == http.StatusRequestEntityTooLarge) || (results[1] == http.StatusOK && results[0] == http.StatusRequestEntityTooLarge)) {
		t.Fatalf("concurrent upload statuses = %v", results)
	}
	entries, err := os.ReadDir(filepath.Join(dataDir, privateTaskUploadsDir, "tasks", "7", "70", "uploads"))
	if err != nil || len(entries) != privateTaskUploadMaxFiles {
		t.Fatalf("retained upload count=%d err=%v", len(entries), err)
	}
}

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
