package server

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	pgdb "github.com/Autumn-27/artex/db"
	"github.com/klauspost/compress/zstd"
)

type swappingArchiveReader struct {
	*os.File
	replacement []byte
	swapped     bool
}

func (r *swappingArchiveReader) Seek(offset int64, whence int) (int64, error) {
	if offset == 0 && whence == io.SeekStart && !r.swapped {
		r.swapped = true
		if err := r.File.Truncate(0); err != nil {
			return 0, err
		}
		if _, err := r.File.WriteAt(r.replacement, 0); err != nil {
			return 0, err
		}
	}
	return r.File.Seek(offset, whence)
}

func syntheticTaskArchive(t *testing.T, content string) []byte {
	t.Helper()
	var out bytes.Buffer
	encoder, err := zstd.NewWriter(&out)
	if err != nil {
		t.Fatal(err)
	}
	tarWriter := tar.NewWriter(encoder)
	if err := tarWriter.WriteHeader(&tar.Header{Name: "payload.txt", Mode: 0o600, Size: int64(len(content))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tarWriter.Write([]byte(content)); err != nil {
		t.Fatal(err)
	}
	if err := tarWriter.Close(); err != nil {
		t.Fatal(err)
	}
	if err := encoder.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func TestTaskArchiveRejectsPackageMutationAfterChecksumVerification(t *testing.T) {
	trusted := syntheticTaskArchive(t, "trusted payload")
	forged := syntheticTaskArchive(t, "forged payload")
	sum := sha256.Sum256(trusted)
	expected := hex.EncodeToString(sum[:])
	root := t.TempDir()
	path := filepath.Join(root, "package.tar.zst")
	if err := os.WriteFile(path, trusted, 0o600); err != nil {
		t.Fatal(err)
	}
	control, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	controlDest := filepath.Join(root, "control")
	controlErr := extractTaskArchiveReaderContext(context.Background(), control, expected, controlDest)
	if err := errors.Join(controlErr, control.Close()); err != nil {
		t.Fatalf("legitimate package failed: %v", err)
	}
	content, err := os.ReadFile(filepath.Join(controlDest, "payload.txt"))
	if err != nil || string(content) != "trusted payload" {
		t.Fatalf("legitimate package content=%q err=%v", content, err)
	}
	file, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	reader := &swappingArchiveReader{File: file, replacement: forged}
	err = extractTaskArchiveReaderContext(context.Background(), reader, expected, filepath.Join(root, "mutated"))
	closeErr := file.Close()
	if closeErr != nil {
		t.Fatal(closeErr)
	}
	if !reader.swapped || err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("post-verification package swap: swapped=%v err=%v", reader.swapped, err)
	}
	if err := os.WriteFile(path, trusted, 0o600); err != nil {
		t.Fatal(err)
	}
	file, err = os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	reader = &swappingArchiveReader{File: file, replacement: append(append([]byte(nil), trusted...), []byte("unverified suffix")...)}
	err = extractTaskArchiveReaderContext(context.Background(), reader, expected, filepath.Join(root, "suffix"))
	closeErr = file.Close()
	if closeErr != nil {
		t.Fatal(closeErr)
	}
	if !reader.swapped || err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("post-verification suffix mutation: swapped=%v err=%v", reader.swapped, err)
	}
}

func TestTaskArchivePackageRejectsOverflowSizeBeforeCopy(t *testing.T) {
	var compressed bytes.Buffer
	encoder, err := zstd.NewWriter(&compressed)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(encoder)
	if err := tw.WriteHeader(&tar.Header{Name: "small.txt", Mode: 0o600, Size: 1}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	if err := tw.WriteHeader(&tar.Header{Name: "huge.txt", Mode: 0o600, Size: math.MaxInt64}); err != nil {
		t.Fatal(err)
	}
	// The incomplete body is intentional: extraction must reject the declared
	// size before attempting to copy it or consuming the rest of the stream.
	_ = tw.Close()
	if err := encoder.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "oversized.tar.zst")
	if err := os.WriteFile(path, compressed.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := extractTaskArchivePackage(path, "", t.TempDir()); err == nil || !strings.Contains(err.Error(), "extraction safety limits") {
		t.Fatalf("oversized header error = %v, want extraction safety limits", err)
	}
}

func TestTaskArchivePackageFilesRoundTrip(t *testing.T) {
	dataDir := t.TempDir()
	taskID := "42"
	explorationID := int64(73)
	// The task directory packs whole: the main agent's run directory and a worker's.
	taskFile := filepath.Join(dataDir, "tasks", taskID, "main", "uploads", "evidence.txt")
	workerFile := filepath.Join(dataDir, "tasks", taskID, "i7", "notes.txt")
	// The task's command-output spills are packed with it, and those of another task stay.
	spillFile := filepath.Join(agent.TaskSpillDir(dataDir, taskID), "output-1-1.txt")
	unrelatedSpill := filepath.Join(agent.TaskSpillDir(dataDir, "43"), "output-1-2.txt")
	transcriptFile := filepath.Join(dataDir, "transcripts", "exp73-worker-1.jsonl")
	unrelatedTranscript := filepath.Join(dataDir, "transcripts", "exp74-worker-1.jsonl")
	for path, body := range map[string]string{
		taskFile:            "task evidence",
		workerFile:          "worker notes",
		spillFile:           "spilled output",
		unrelatedSpill:      "leave me hot",
		transcriptFile:      "transcript",
		unrelatedTranscript: "leave me hot",
	} {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	stage, err := stageTaskArchiveFiles(dataDir, 1, taskID, explorationID)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{taskFile, workerFile, spillFile, filepath.Dir(spillFile)} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("task file %s still hot after staging: %v", path, err)
		}
	}
	if _, err := os.Stat(unrelatedSpill); err != nil {
		t.Fatalf("the spill of another task was staged: %v", err)
	}
	if _, err := os.Stat(transcriptFile); !os.IsNotExist(err) {
		t.Fatalf("task transcript still hot after staging: %v", err)
	}
	if _, err := os.Stat(unrelatedTranscript); err != nil {
		t.Fatalf("unrelated transcript was staged: %v", err)
	}

	archivePath := taskArchivePath(dataDir, 1, taskID)
	streamPath := filepath.Join(stage.payload, filepath.FromSlash(pgdb.TaskArchiveLLMRecordsPath))
	if err := os.MkdirAll(filepath.Dir(streamPath), archiveDirMode); err != nil {
		t.Fatal(err)
	}
	streamBody := []byte("{\"id\":1,\"raw_request\":\"large\"}\n")
	if err := os.WriteFile(streamPath, streamBody, archiveFileMode); err != nil {
		t.Fatal(err)
	}
	snapshot := &pgdb.TaskArchiveSnapshot{
		FormatVersion: pgdb.TaskArchiveFormatVersion, TaskID: 42, ExplorationID: explorationID,
		StreamedTables: map[string]string{"llm_records": pgdb.TaskArchiveLLMRecordsPath},
	}
	original, compressed, checksum, err := writeTaskArchivePackage(archivePath, stage.payload, snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if original == 0 || compressed == 0 || checksum == "" {
		t.Fatalf("invalid package metrics original=%d compressed=%d checksum=%q", original, compressed, checksum)
	}
	if err := stage.commit(); err != nil {
		t.Fatal(err)
	}
	extracted := filepath.Join(dataDir, "restore")
	if err := extractTaskArchivePackage(archivePath, checksum, extracted); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(filepath.Join(extracted, filepath.FromSlash(pgdb.TaskArchiveLLMRecordsPath))); err != nil || !bytes.Equal(got, streamBody) {
		t.Fatalf("streamed LLM archive payload=%q err=%v", got, err)
	}
	// The package holds the run directories under files/tasks/<id>/.
	for _, rel := range []string{filepath.Join("main", "uploads", "evidence.txt"), filepath.Join("i7", "notes.txt")} {
		if _, err := os.Stat(filepath.Join(extracted, "files", "tasks", taskID, rel)); err != nil {
			t.Fatalf("package entry files/tasks/%s/%s: %v", taskID, rel, err)
		}
	}
	installed, err := installTaskArchiveFiles(dataDir, extracted, taskID, 1, ExecPrivilege{})
	if err != nil {
		t.Fatal(err)
	}
	if err := installed.commit(); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{taskFile: "task evidence", workerFile: "worker notes", spillFile: "spilled output", transcriptFile: "transcript"} {
		got, err := os.ReadFile(path)
		if err != nil || string(got) != want {
			t.Fatalf("restored %s = %q, %v; want %q", path, got, err, want)
		}
	}
	if err := extractTaskArchivePackage(archivePath, "deadbeef", filepath.Join(dataDir, "bad-checksum")); err == nil {
		t.Fatal("checksum mismatch was accepted")
	}
}

func TestTaskArchivePackageRejectsSymlink(t *testing.T) {
	dataDir := t.TempDir()
	payload := filepath.Join(dataDir, "payload")
	if err := os.MkdirAll(payload, archiveDirMode); err != nil {
		t.Fatal(err)
	}
	regular := filepath.Join(payload, "keep.txt")
	if err := os.WriteFile(regular, []byte("keep me"), archiveFileMode); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(regular, filepath.Join(payload, "link.txt")); err != nil {
		t.Skipf("symlink unsupported on this platform: %v", err)
	}

	archivePath := filepath.Join(dataDir, "archive.tar.zst")
	snapshot := &pgdb.TaskArchiveSnapshot{FormatVersion: pgdb.TaskArchiveFormatVersion, TaskID: 42}
	_, _, _, err := writeTaskArchivePackage(archivePath, payload, snapshot)
	if err == nil || !strings.Contains(err.Error(), "unsupported symlink") {
		t.Fatalf("archive error = %v, want unsupported symlink", err)
	}
	for _, path := range []string{archivePath, archivePath + ".partial"} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatalf("rejected archive left %s: %v", path, err)
		}
	}
	if got, err := os.ReadFile(regular); err != nil || string(got) != "keep me" {
		t.Fatalf("source changed: %q, %v", got, err)
	}
}

func TestTaskArchiveManifestHardlinkDoesNotMutateOutside(t *testing.T) {
	base := t.TempDir()
	payload := filepath.Join(base, "payload")
	if err := os.Mkdir(payload, archiveDirMode); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(base, "private.txt")
	if err := os.WriteFile(outside, []byte("PRIVATE_SENTINEL"), archiveFileMode); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(outside, filepath.Join(payload, "manifest.json")); err != nil {
		t.Skipf("hardlinks unavailable: %v", err)
	}
	archivePath := filepath.Join(base, "archive.tar.zst")
	snapshot := &pgdb.TaskArchiveSnapshot{FormatVersion: pgdb.TaskArchiveFormatVersion, TaskID: 42}
	if _, _, _, err := writeTaskArchivePackage(archivePath, payload, snapshot); err != nil {
		t.Fatalf("package archive: %v", err)
	}
	if body, err := os.ReadFile(outside); err != nil || string(body) != "PRIVATE_SENTINEL" {
		t.Fatalf("archive manifest changed an outside hardlink target: %q, %v", body, err)
	}
}

func TestTaskArchivePackageRejectsLinkedPayloadRoot(t *testing.T) {
	base := t.TempDir()
	outside := filepath.Join(base, "outside")
	if err := os.Mkdir(outside, archiveDirMode); err != nil {
		t.Fatal(err)
	}
	manifest := filepath.Join(outside, "manifest.json")
	if err := os.WriteFile(manifest, []byte("PRIVATE_SENTINEL"), archiveFileMode); err != nil {
		t.Fatal(err)
	}
	payload := filepath.Join(base, "payload")
	if err := os.Symlink(outside, payload); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	snapshot := &pgdb.TaskArchiveSnapshot{FormatVersion: pgdb.TaskArchiveFormatVersion, TaskID: 42}
	if _, _, _, err := writeTaskArchivePackage(filepath.Join(base, "archive.tar.zst"), payload, snapshot); err == nil {
		t.Fatal("archive accepted a symlinked payload root")
	}
	if body, err := os.ReadFile(manifest); err != nil || string(body) != "PRIVATE_SENTINEL" {
		t.Fatalf("linked payload root changed an outside manifest: %q, %v", body, err)
	}
}

func TestTaskArchiveStageJournalRollsBackInterruptedMoves(t *testing.T) {
	dataDir := t.TempDir()
	taskFile := filepath.Join(dataDir, "tasks", "42", "main", "evidence.txt")
	transcriptFile := filepath.Join(dataDir, "transcripts", "exp73-worker.jsonl")
	for _, path := range []string{taskFile, transcriptFile} {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(path), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	stage, err := stageTaskArchiveFiles(dataDir, 9, "42", 73)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(stage.root, "journal.json"))
	if err != nil {
		t.Fatal(err)
	}
	var journal archiveStageJournal
	if err := json.Unmarshal(raw, &journal); err != nil {
		t.Fatal(err)
	}
	if len(journal.Moves) != 2 {
		t.Fatalf("journal moves=%d, want 2", len(journal.Moves))
	}
	recovered := &taskArchiveFileStage{root: stage.root, payload: stage.payload, journal: journal}
	if err := recovered.rollback(); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{taskFile, transcriptFile} {
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("interrupted archive did not restore %s: %v", path, err)
		}
	}
}

func TestTaskArchiveRestoreJournalRollsBackInterruptedInstall(t *testing.T) {
	dataDir := t.TempDir()
	extracted := filepath.Join(dataDir, "archives", "tasks", ".restore", "11-test")
	source := filepath.Join(extracted, "files", "tasks", "42", "main", "evidence.txt")
	if err := os.MkdirAll(filepath.Dir(source), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(source, []byte("evidence"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := installTaskArchiveFiles(dataDir, extracted, "42", 11, ExecPrivilege{})
	if err != nil {
		t.Fatal(err)
	}
	destination := filepath.Join(dataDir, "tasks", "42", "main", "evidence.txt")
	if _, err := os.Stat(destination); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(extracted, "restore-journal.json"))
	if err != nil {
		t.Fatal(err)
	}
	var journal archiveRestoreJournal
	if err := json.Unmarshal(raw, &journal); err != nil {
		t.Fatal(err)
	}
	if journal.ArchiveID != 11 || len(journal.Moves) != 1 {
		t.Fatalf("unexpected restore journal: %+v", journal)
	}
	recovered := &taskArchiveRestoreFiles{extracted: extracted, moves: journal.Moves}
	if err := recovered.rollback(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(destination); !os.IsNotExist(err) {
		t.Fatalf("hot destination remains after restore rollback: %v", err)
	}
	if got, err := os.ReadFile(source); err != nil || string(got) != "evidence" {
		t.Fatalf("restore source=%q err=%v", got, err)
	}
}

func TestTaskArchiveDeletePackageCanResumeFromStagedPath(t *testing.T) {
	dataDir := t.TempDir()
	archivePath := taskArchivePath(dataDir, 21, "42")
	if err := os.MkdirAll(filepath.Dir(archivePath), archiveDirMode); err != nil {
		t.Fatal(err)
	}
	staged := archivePath + ".deleting-21"
	if err := os.WriteFile(staged, []byte("archive"), archiveFileMode); err != nil {
		t.Fatal(err)
	}
	got, moved, err := stageTaskArchivePackageDelete(archivePath, 21)
	if err != nil || !moved || got != staged {
		t.Fatalf("resume staged package path=%q moved=%v err=%v", got, moved, err)
	}
}

func TestTaskArchivePackageRejectsTraversal(t *testing.T) {
	var compressed bytes.Buffer
	encoder, err := zstd.NewWriter(&compressed)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(encoder)
	content := []byte("escape")
	if err := tw.WriteHeader(&tar.Header{Name: "../escape.txt", Mode: 0o600, Size: int64(len(content))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(content); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := encoder.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "malicious.tar.zst")
	if err := os.WriteFile(path, compressed.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	if err := extractTaskArchivePackage(path, "", root); err == nil {
		t.Fatal("path traversal archive was accepted")
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(root), "escape.txt")); !os.IsNotExist(err) {
		t.Fatalf("traversal wrote outside destination: %v", err)
	}
}

func TestTaskArchiveExtractCannotFollowDestinationSymlink(t *testing.T) {
	var compressed bytes.Buffer
	encoder, err := zstd.NewWriter(&compressed)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(encoder)
	content := []byte("synthetic archive content")
	if err := tw.WriteHeader(&tar.Header{Name: "linked/new.txt", Mode: 0o600, Size: int64(len(content))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(content); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := encoder.Close(); err != nil {
		t.Fatal(err)
	}
	base := t.TempDir()
	path := filepath.Join(base, "fixture.tar.zst")
	if err := os.WriteFile(path, compressed.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	destination := filepath.Join(base, "restore")
	outside := filepath.Join(base, "outside")
	for _, dir := range []string{destination, outside} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(outside, filepath.Join(destination, "linked")); err != nil {
		t.Skipf("symlink fixture unavailable: %v", err)
	}
	if err := extractTaskArchivePackage(path, "", destination); err == nil {
		t.Fatal("archive followed a destination symlink")
	}
	if _, err := os.Stat(filepath.Join(outside, "new.txt")); !os.IsNotExist(err) {
		t.Fatalf("archive wrote outside restore root: %v", err)
	}
}

func TestTaskArchiveExtractRejectsLinkedDestinationRoot(t *testing.T) {
	var compressed bytes.Buffer
	encoder, err := zstd.NewWriter(&compressed)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(encoder)
	content := []byte("synthetic archive content")
	if err := tw.WriteHeader(&tar.Header{Name: "new.txt", Mode: 0o600, Size: int64(len(content))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(content); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := encoder.Close(); err != nil {
		t.Fatal(err)
	}
	base := t.TempDir()
	archive := filepath.Join(base, "fixture.tar.zst")
	if err := os.WriteFile(archive, compressed.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(base, "outside")
	if err := os.Mkdir(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, "sentinel.txt"), []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	destination := filepath.Join(base, "restore")
	if err := os.Symlink(outside, destination); err != nil {
		t.Skipf("directory symlink unavailable: %v", err)
	}
	if err := extractTaskArchivePackage(archive, "", destination); err == nil {
		t.Fatal("archive accepted a linked extraction root")
	}
	if _, err := os.Stat(filepath.Join(outside, "new.txt")); !os.IsNotExist(err) {
		t.Fatalf("archive wrote through linked extraction root: %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(outside, "sentinel.txt")); err != nil || string(got) != "original" {
		t.Fatalf("outside sentinel changed: %q, %v", got, err)
	}
}
