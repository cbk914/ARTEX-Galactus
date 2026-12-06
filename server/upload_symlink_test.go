package server

import (
	"os"
	"path/filepath"
	"testing"
)

func TestUniqueUploadPathSkipsDanglingSymlink(t *testing.T) {
	dir := t.TempDir()
	dangling := filepath.Join(dir, "note.txt")
	if err := os.Symlink(filepath.Join(dir, "nonexistent"), dangling); err != nil {
		t.Skipf("symlink: %v", err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	f, got, err := createUniqueChatFile(root, "note.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if got != "note-1.txt" {
		t.Fatalf("got %s, want note-1.txt", got)
	}
}
